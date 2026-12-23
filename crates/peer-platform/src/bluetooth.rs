//! Reliable BR/EDR byte streams for use beneath application authentication.

use std::{
    fmt,
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::JoinHandle,
};

/// Numeric Bluetooth Classic device address in display order (most significant byte first).
/// Obtain this address independently of a BLE scan address.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct BluetoothAddress([u8; 6]);

impl BluetoothAddress {
    /// Constructs a Classic address, rejecting unavailable and placeholder addresses.
    ///
    /// # Errors
    /// Returns `InvalidInput` for a reserved or privacy-placeholder address.
    pub fn new(bytes: [u8; 6]) -> io::Result<Self> {
        if matches!(
            bytes,
            [0 | 2, 0, 0, 0, 0, 0] | [255, 255, 255, 255, 255, 255]
        ) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unavailable Bluetooth address",
            ));
        }
        Ok(Self(bytes))
    }

    /// Address octets in display order.
    #[must_use]
    pub const fn bytes(self) -> [u8; 6] {
        self.0
    }
}

impl fmt::Display for BluetoothAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [first, second, third, fourth, fifth, sixth] = self.0;
        write!(
            f,
            "{first:02X}:{second:02X}:{third:02X}:{fourth:02X}:{fifth:02X}:{sixth:02X}"
        )
    }
}

/// RFCOMM service UUID in RFC 4122 network byte order.
pub type RfcommService = [u8; 16];

/// Peer Connection's application-specific Classic SDP UUID in network order.
pub const DEFAULT_SERVICE: RfcommService = [
    0x88, 0xb1, 0xe8, 0x5f, 0x46, 0x36, 0x4d, 0x45, 0x8b, 0xf1, 0x14, 0x88, 0x27, 0xe9, 0x44, 0x0e,
];

/// Endpoint obtained through authenticated configuration or control-plane exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RfcommEndpoint {
    /// Peer radio's Classic address.
    pub address: BluetoothAddress,
    /// SDP service to resolve on that radio.
    pub service: RfcommService,
}

/// Checks that a service can identify a published SDP record.
///
/// # Errors
/// Returns `InvalidInput` for the nil UUID.
pub fn validate_service(service: RfcommService) -> io::Result<()> {
    if service == [0; 16] {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty RFCOMM service UUID",
        ))
    } else {
        Ok(())
    }
}

/// An ordered, reliable, bidirectional stream. Application identity must be authenticated separately.
pub trait ReliableBluetoothStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ReliableBluetoothStream for T {}

/// Owned transport accepted from or connected to an RFCOMM endpoint.
pub type BoxBluetoothStream = Box<dyn ReliableBluetoothStream>;

/// Cancellable operation driven on the caller's Tokio runtime.
pub type RfcommFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// Owned SDP registration and secure RFCOMM listener.
pub trait RfcommListener: Send + Sync {
    /// Address that peers can dial, if the OS or authorized host configuration supplies it.
    fn local_address(&self) -> Option<BluetoothAddress>;
    /// UUID of the registered SDP service.
    fn service(&self) -> RfcommService;
    /// SDP endpoint when the host's Classic address is known.
    fn endpoint(&self) -> Option<RfcommEndpoint> {
        Some(RfcommEndpoint {
            address: self.local_address()?,
            service: self.service(),
        })
    }
    /// Accepts a socket with OS link authentication and encryption. Implementations may
    /// close the registration when a pending accept is cancelled.
    fn accept(&self) -> RfcommFuture<'_, BoxBluetoothStream>;
}

/// OS adapter for secure, SDP-based RFCOMM. Bluetooth pairing may involve system UI.
pub trait RfcommProvider: Send + Sync {
    /// Check an existing system bond without initiating a pairing prompt.
    /// An adapter without this capability cannot auto-dial an advertised address.
    fn is_bonded(&self, _address: BluetoothAddress) -> RfcommFuture<'_, bool> {
        Box::pin(async { Ok(false) })
    }

    /// Allocates a channel and registers its service with SDP until the listener is dropped.
    fn listen(&self, service: RfcommService) -> RfcommFuture<'_, Box<dyn RfcommListener>>;
    /// Resolves the service with SDP and connects with OS link authentication and encryption.
    fn dial(&self, endpoint: RfcommEndpoint) -> RfcommFuture<'_, BoxBluetoothStream>;
}

/// Blocking RFCOMM socket used by platform adapters. One read and one write may run concurrently.
pub trait BlockingRfcommSocket: Send + Sync + 'static {
    /// Reads from the OS stream, returning zero on EOF.
    ///
    /// # Errors
    /// Returns an OS read or disconnect error.
    fn read(&self, buffer: &mut [u8]) -> io::Result<usize>;
    /// Writes the entire bounded buffer to the OS stream.
    ///
    /// # Errors
    /// Returns an OS write or disconnect error.
    fn write_all(&self, buffer: &[u8]) -> io::Result<()>;
    /// Closes the socket and interrupts any blocked I/O. Must be safe to call more than once.
    fn close(&self);
}

const BLOCK_SIZE: usize = 16 * 1024;
type ReadTask = JoinHandle<io::Result<Vec<u8>>>;

/// Tokio adapter with one bounded read and write in flight. Dropping it closes the OS socket.
/// Flushing waits for physical writes to complete. Shutdown disables further local writes;
/// upper layers convey half-close with their own protocol records.
pub struct BufferedRfcommStream {
    socket: Arc<dyn BlockingRfcommSocket>,
    reading: Option<ReadTask>,
    pending: Vec<u8>,
    offset: usize,
    eof: bool,
    writing: Option<JoinHandle<io::Result<()>>>,
    write_closed: bool,
    write_error: Option<io::ErrorKind>,
}

impl BufferedRfcommStream {
    /// Wraps a connected blocking socket. Stream I/O must run inside a Tokio runtime.
    #[must_use]
    pub fn new(socket: Arc<dyn BlockingRfcommSocket>) -> Self {
        Self {
            socket,
            reading: None,
            pending: Vec::new(),
            offset: 0,
            eof: false,
            writing: None,
            write_closed: false,
            write_error: None,
        }
    }
}

impl Drop for BufferedRfcommStream {
    fn drop(&mut self) {
        self.socket.close();
    }
}

impl AsyncRead for BufferedRfcommStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof || buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.offset == self.pending.len() && self.reading.is_none() {
            let socket = self.socket.clone();
            let mut bytes = std::mem::take(&mut self.pending);
            bytes.resize(buffer.remaining().min(BLOCK_SIZE), 0);
            self.offset = 0;
            self.reading = Some(tokio::task::spawn_blocking(move || {
                let count = socket.read(&mut bytes)?;
                if count > bytes.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid RFCOMM read length",
                    ));
                }
                bytes.truncate(count);
                Ok(bytes)
            }));
        }
        if let Some(task) = self.reading.as_mut() {
            let result = ready!(Pin::new(task).poll(cx));
            self.reading = None;
            self.pending = result.map_err(io::Error::other)??;
            self.eof = self.pending.is_empty();
        }
        let count = (self.pending.len() - self.offset).min(buffer.remaining());
        buffer.put_slice(&self.pending[self.offset..self.offset + count]);
        self.offset += count;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for BufferedRfcommStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if self.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = buffer.len().min(BLOCK_SIZE);
        let bytes = buffer[..count].to_vec();
        let socket = self.socket.clone();
        self.writing = Some(tokio::task::spawn_blocking(move || {
            socket.write_all(&bytes)
        }));
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(kind) = self.write_error {
            return Poll::Ready(Err(kind.into()));
        }
        if let Some(task) = self.writing.as_mut() {
            let result = ready!(Pin::new(task).poll(cx))
                .map_err(io::Error::other)
                .and_then(std::convert::identity);
            self.writing = None;
            if let Err(error) = result {
                self.write_error = Some(error.kind());
                return Poll::Ready(Err(error));
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        self.write_closed = true;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::poll_fn,
        sync::{Mutex, mpsc},
        time::Duration,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct MockSocket {
        incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
        producer: mpsc::Sender<Vec<u8>>,
        received: mpsc::Sender<()>,
        outgoing: mpsc::Sender<Vec<u8>>,
        write_ready: Mutex<mpsc::Receiver<()>>,
        release_writer: mpsc::Sender<()>,
    }

    impl BlockingRfcommSocket for MockSocket {
        fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
            let packet = self
                .incoming
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(3))
                .map_err(io::Error::other)?;
            buffer[..packet.len()].copy_from_slice(&packet);
            let _ = self.received.send(());
            Ok(packet.len())
        }

        fn write_all(&self, buffer: &[u8]) -> io::Result<()> {
            self.outgoing
                .send(buffer.to_vec())
                .map_err(io::Error::other)?;
            self.write_ready
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(3))
                .map_err(io::Error::other)
        }

        fn close(&self) {
            let _ = self.producer.send(Vec::new());
            let _ = self.release_writer.send(());
        }
    }

    #[test]
    fn bounded_writes_and_cancelled_read_preserve_stream_order() {
        let (producer, incoming) = mpsc::channel();
        let (received, reads) = mpsc::channel();
        let (outgoing, packets) = mpsc::channel();
        let (release_writer, write_ready) = mpsc::channel();
        let socket = Arc::new(MockSocket {
            incoming: Mutex::new(incoming),
            producer: producer.clone(),
            received,
            outgoing,
            write_ready: Mutex::new(write_ready),
            release_writer: release_writer.clone(),
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut stream = BufferedRfcommStream::new(socket);
            assert_eq!(
                stream.write(&vec![5; BLOCK_SIZE + 1]).await.unwrap(),
                BLOCK_SIZE
            );
            assert_eq!(
                packets.recv_timeout(Duration::from_secs(1)).unwrap(),
                vec![5; BLOCK_SIZE]
            );
            poll_fn(|cx| {
                assert!(Pin::new(&mut stream).poll_write(cx, &[6]).is_pending());
                assert!(Pin::new(&mut stream).poll_flush(cx).is_pending());
                let mut scratch = [0; 8];
                let mut buffer = ReadBuf::new(&mut scratch);
                assert!(
                    Pin::new(&mut stream)
                        .poll_read(cx, &mut buffer)
                        .is_pending()
                );
                Poll::Ready(())
            })
            .await;

            producer.send(vec![1, 2, 3]).unwrap();
            let mut first = [0; 2];
            stream.read_exact(&mut first).await.unwrap();
            assert_eq!(first, [1, 2]);
            assert_eq!(stream.read_u8().await.unwrap(), 3);
            reads.recv_timeout(Duration::from_secs(1)).unwrap();

            release_writer.send(()).unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
            assert_eq!(
                stream.write(&[6]).await.unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );

            poll_fn(|cx| {
                let mut scratch = [0; 8];
                assert!(
                    Pin::new(&mut stream)
                        .poll_read(cx, &mut ReadBuf::new(&mut scratch))
                        .is_pending()
                );
                Poll::Ready(())
            })
            .await;
            drop(stream);
            reads
                .recv_timeout(Duration::from_secs(1))
                .expect("drop unblocks the pending read");
        });
    }
}
