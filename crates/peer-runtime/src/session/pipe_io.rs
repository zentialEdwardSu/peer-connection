use super::{
    Command, Error, MAX_PAYLOAD_LEN, Pipe, PipeReader, PipeWriter, Reader, Request, TcpWriter,
    WRITE_REQUEST_BYTES, Writer, await_actor, submit,
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) type Pending = Pin<Box<dyn Future<Output = Result<(), Error>> + Send + Sync>>;

fn as_io(error: Error) -> io::Error {
    match error {
        Error::Io(e) => e,
        Error::Disconnected => io::Error::new(io::ErrorKind::BrokenPipe, error),
        Error::Rejected { .. } => io::Error::new(io::ErrorKind::ConnectionReset, error),
        _ => io::Error::other(error),
    }
}

impl AsyncRead for PipeReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match &mut self.0 {
            Reader::Tcp(reader) => reader
                .poll_consume(cx, |bytes| {
                    let count = bytes.len().min(buf.remaining());
                    let (a, b) = bytes.as_slices();
                    let first = count.min(a.len());
                    buf.put_slice(&a[..first]);
                    buf.put_slice(&b[..count - first]);
                    bytes.drain(..count);
                    (count, ())
                })
                .map(|result| result.map(|_| ()).map_err(as_io)),
            #[cfg(feature = "quic")]
            Reader::Quic(stream, signals) => {
                if !signals.lifetime.live() {
                    return Poll::Ready(Err(as_io(Error::Disconnected)));
                }
                Pin::new(stream).poll_read(cx, buf)
            }
        }
    }
}

impl Drop for TcpWriter {
    fn drop(&mut self) {
        if !self.finished {
            self.guard.abandon();
        }
    }
}

impl TcpWriter {
    pub(super) fn drain(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        if let Some(task) = &mut self.pending {
            let result = ready!(task.as_mut().poll(cx));
            self.pending = None;
            self.finished = self.finishing && result.is_ok();
            self.finishing = false;
            result?;
        }
        Poll::Ready(Ok(()))
    }

    pub(super) fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        ready!(self.drain(cx))?;
        if self.finished {
            return Poll::Ready(Ok(()));
        }
        let id = self.guard.id;
        let requests = self.requests.clone();
        self.finishing = true;
        self.pending = Some(Box::pin(async move {
            submit(&requests, Command::Fin(id)).await
        }));
        self.drain(cx)
    }

    // A pending poll never reports a previous caller's bytes as a new write.
    fn buffer_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        ready!(self.drain(cx)).map_err(as_io)?;
        if self.finished {
            return Poll::Ready(Err(as_io(Error::Disconnected)));
        }
        let count = bytes.len().min(WRITE_REQUEST_BYTES);
        if count == 0 {
            return Poll::Ready(Ok(0));
        }
        let requests = self.requests.clone();
        let id = self.guard.id;
        let wake = self.actor_ready.clone();
        let blocks = bytes[..count]
            .chunks(MAX_PAYLOAD_LEN)
            .map(<[u8]>::to_vec)
            .collect();
        self.pending = Some(Box::pin(async move {
            let (answer, pending) = tokio::sync::oneshot::channel();
            requests
                .send(Request::Write(id, blocks, answer))
                .await
                .map_err(|_| Error::Disconnected)?;
            await_actor(pending, &wake).await
        }));
        if let Poll::Ready(Err(err)) = self.drain(cx) {
            return Poll::Ready(Err(as_io(err)));
        }
        Poll::Ready(Ok(count))
    }
}

impl AsyncWrite for PipeWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            Writer::Tcp(writer) => writer.buffer_write(cx, buf),
            #[cfg(feature = "quic")]
            Writer::Quic(stream, signals) => {
                if !signals.lifetime.live() {
                    return Poll::Ready(Err(as_io(Error::Disconnected)));
                }
                Pin::new(stream).poll_write(cx, buf)
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            Writer::Tcp(writer) => writer.drain(cx).map_err(as_io),
            #[cfg(feature = "quic")]
            Writer::Quic(stream, _) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            Writer::Tcp(writer) => writer.poll_finish(cx).map_err(as_io),
            #[cfg(feature = "quic")]
            Writer::Quic(stream, _) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

impl AsyncRead for Pipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}
