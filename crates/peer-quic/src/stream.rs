use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::OwnedSemaphorePermit,
};

const ABORT: quinn::VarInt = quinn::VarInt::from_u32(1);

/// An admitted, ordered QUIC bidirectional stream.
pub struct Stream {
    pub(crate) recv: RecvStream,
    pub(crate) send: SendStream,
}

impl Stream {
    pub(crate) fn new(
        (send, recv): (quinn::SendStream, quinn::RecvStream),
        permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        let permit = permit.map(Arc::new);
        Self {
            recv: RecvStream {
                inner: recv,
                finished: false,
                _permit: permit.clone(),
            },
            send: SendStream {
                inner: send,
                finished: false,
                _permit: permit,
            },
        }
    }

    pub(crate) fn prioritize(&self) {
        let _ = self.send.inner.set_priority(1);
    }

    pub(crate) fn abort(mut self, code: quinn::VarInt) {
        let _ = self.recv.inner.stop(code);
        let _ = self.send.inner.reset(code);
        self.recv.finished = true;
        self.send.finished = true;
    }

    /// Separates the receive and send directions. Each direction can close independently.
    #[must_use]
    pub fn into_parts(self) -> (RecvStream, SendStream) {
        (self.recv, self.send)
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// A receive direction. Dropping it with unread data sends `STOP_SENDING`.
pub struct RecvStream {
    inner: quinn::RecvStream,
    finished: bool,
    _permit: Option<Arc<OwnedSemaphorePermit>>,
}

impl AsyncRead for RecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let has_room = buf.remaining() != 0;
        let result = AsyncRead::poll_read(Pin::new(&mut self.inner), cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && has_room && before == buf.filled().len() {
            self.finished = true;
        }
        result
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.inner.stop(ABORT);
        }
    }
}

/// A send direction. Explicit shutdown sends FIN. Dropping it unfinished resets it.
pub struct SendStream {
    inner: quinn::SendStream,
    finished: bool,
    _permit: Option<Arc<OwnedSemaphorePermit>>,
}

impl AsyncWrite for SendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.inner), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.inner), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = AsyncWrite::poll_shutdown(Pin::new(&mut self.inner), cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.finished = true;
        }
        result
    }
}

impl Drop for SendStream {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.inner.reset(ABORT);
        }
    }
}
