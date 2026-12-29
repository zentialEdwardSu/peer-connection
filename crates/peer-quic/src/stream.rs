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

/// Transport reset on incomplete stream teardown, outside the rejection-code range.
pub const STREAM_ABORT: u32 = 0x02_0001;
const ABORT: quinn::VarInt = quinn::VarInt::from_u32(STREAM_ABORT);
const STOP_READING: quinn::VarInt = quinn::VarInt::from_u32(0x02_0000);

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

    pub(crate) fn pipe_id(&self) -> u64 {
        let id = self.send.inner.id();
        id.index() * 2 + if id.initiator().is_client() { 1 } else { 2 }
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

    /// Reads available bytes into caller-owned storage. Zero marks EOF for a nonempty buffer.
    ///
    /// # Errors
    ///
    /// Returns a stream error on reset or connection loss.
    pub async fn read_into(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv.read_into(buf).await
    }

    /// Reads an ordered chunk of at most the specified size.
    ///
    /// # Errors
    ///
    /// Returns an error on reset, connection loss, or a zero maximum size.
    pub async fn read_chunk(&mut self, max_length: usize) -> io::Result<Option<bytes::Bytes>> {
        self.recv.read_chunk(max_length).await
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

impl RecvStream {
    /// Reads available bytes into caller-owned storage. Zero marks EOF for a nonempty buffer.
    ///
    /// # Errors
    ///
    /// Returns a stream error on reset or connection loss.
    pub async fn read_into(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(read) = self.inner.read(buf).await? {
            return Ok(read);
        }
        self.finished = true;
        Ok(0)
    }

    /// Reads an ordered chunk of at most the specified size without copying.
    ///
    /// # Errors
    ///
    /// Returns an error on reset, connection loss, or a zero maximum size.
    pub async fn read_chunk(&mut self, max_length: usize) -> io::Result<Option<bytes::Bytes>> {
        if max_length == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let chunk = self.inner.read_chunk(max_length, true).await?;
        self.finished |= chunk.is_none();
        Ok(chunk.map(|chunk| chunk.bytes))
    }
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
            let _ = self.inner.stop(STOP_READING);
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
