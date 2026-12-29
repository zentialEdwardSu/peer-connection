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

/// Dedicated SDP service for application pairing on platforms supporting unbonded peers.
/// This UUID is never used by the system-paired service.
pub const APPLICATION_SERVICE: RfcommService =
    0xc3a52106_0991_40d1_9e4c_0c049e7c7d35_u128.to_be_bytes();

/// Local, explicit choice of Bluetooth connection policy. Both policies require
/// SDK identity authentication and end-to-end TLS before admitting application data.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BluetoothPairingMode {
    /// Require OS-authenticated and encrypted RFCOMM in addition to SDK trust.
    #[default]
    System,
    /// Use a separate service for devices the OS allows to communicate without
    /// a system bond. Treat the underlying byte stream as untrusted.
    Application,
}

impl BluetoothPairingMode {
    /// SDP UUID for this policy, also carried in authenticated GATT offers.
    #[must_use]
    pub const fn default_service(self) -> RfcommService {
        match self {
            Self::System => DEFAULT_SERVICE,
            Self::Application => APPLICATION_SERVICE,
        }
    }

    /// Check the service before starting a listener, inquiry, or dial. A remote
    /// advertisement can never opt the local application into another mode.
    ///
    /// # Errors
    /// Rejects the nil service and conflicting service/mode combinations.
    pub fn validate_service(self, service: RfcommService) -> io::Result<()> {
        validate_service(service)?;
        if (service == APPLICATION_SERVICE) != (self == Self::Application) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RFCOMM service does not match the selected Bluetooth pairing mode",
            ));
        }
        Ok(())
    }
}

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

/// A Classic radio exposing the requested service according to SDP.
/// Neither the address nor the optional display name authenticates an SDK peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClassicDevice {
    /// Address obtained from Classic inquiry, with the service found on that radio.
    pub endpoint: RfcommEndpoint,
    /// Friendly name supplied by the OS, when available.
    pub name: Option<String>,
}

/// One explicitly requested Classic inquiry. Drop it to stop collecting results.
/// Implementations must not turn on system discoverability without consent.
pub trait ClassicInquiry: Send {
    /// Wait for the next service, or return `None` at the end of this inquiry.
    fn next(&mut self) -> RfcommFuture<'_, Option<ClassicDevice>>;
}

/// Owned SDP registration and RFCOMM listener for the provider's selected mode.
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
    /// Accepts a stream with the listener's link policy. Implementations may close
    /// the registration when a pending accept is cancelled.
    fn accept(&self) -> RfcommFuture<'_, BoxBluetoothStream>;
}

/// OS adapter for SDP-based RFCOMM. The SDK authenticates the stream independently.
pub trait RfcommProvider: Send + Sync {
    /// A provider has one fixed local policy. Existing providers require an
    /// authenticated OS link and never opt into application pairing implicitly.
    fn pairing_mode(&self) -> BluetoothPairingMode {
        BluetoothPairingMode::System
    }

    /// Whether a listener can supply a local Classic address for an authenticated
    /// endpoint offer. Devices with an OS-hidden address can still dial a peer
    /// or publish a service that other devices locate using Classic inquiry.
    fn can_offer_endpoint(&self) -> bool {
        true
    }

    /// Start Classic inquiry and filter by the given SDP service. Adapters may
    /// support connecting to known endpoints without supporting discovery.
    fn inquire(&self, _service: RfcommService) -> RfcommFuture<'_, Box<dyn ClassicInquiry>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Classic inquiry is unavailable on this adapter",
            ))
        })
    }

    /// Check an existing system bond without initiating a pairing prompt.
    /// In system mode an adapter without this capability cannot automatically redial.
    fn is_bonded(&self, _address: BluetoothAddress) -> RfcommFuture<'_, bool> {
        Box::pin(async { Ok(false) })
    }

    /// Allocates a channel and registers its service with SDP until the listener is dropped.
    fn listen(&self, service: RfcommService) -> RfcommFuture<'_, Box<dyn RfcommListener>>;
    /// Resolves the service with SDP and connects under the selected link policy.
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
type ReadTask = JoinHandle<io::Result<(Vec<u8>, usize)>>;
type WriteTask = JoinHandle<io::Result<Vec<u8>>>;

/// Tokio adapter with one bounded read and write in flight. Dropping it closes the OS socket.
/// Flushing waits for physical writes to complete. Shutdown disables further local writes;
/// upper layers convey half-close with their own protocol records.
pub struct BufferedRfcommStream {
    socket: Arc<dyn BlockingRfcommSocket>,
    reading: Option<ReadTask>,
    pending: Vec<u8>,
    available: usize,
    offset: usize,
    eof: bool,
    writing: Option<WriteTask>,
    write_buffer: Vec<u8>,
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
            available: 0,
            offset: 0,
            eof: false,
            writing: None,
            write_buffer: Vec::new(),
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
        if self.offset == self.available && self.reading.is_none() {
            let socket = self.socket.clone();
            let mut bytes = std::mem::take(&mut self.pending);
            // Read any available bytes in one OS call, even for a small TLS
            // header. Preserve the remainder for the next caller and reuse
            // the initialized allocation across short RFCOMM packets.
            bytes.resize(BLOCK_SIZE, 0);
            self.offset = 0;
            self.available = 0;
            self.reading = Some(tokio::task::spawn_blocking(move || {
                let count = socket.read(&mut bytes)?;
                if count > bytes.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid RFCOMM read length",
                    ));
                }
                Ok((bytes, count))
            }));
        }
        if let Some(task) = self.reading.as_mut() {
            let result = ready!(Pin::new(task).poll(cx));
            self.reading = None;
            let (bytes, count) = result.map_err(io::Error::other)??;
            self.pending = bytes;
            self.available = count;
            self.eof = count == 0;
        }
        let count = (self.available - self.offset).min(buffer.remaining());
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
        let mut bytes = std::mem::take(&mut self.write_buffer);
        bytes.clear();
        bytes.extend_from_slice(&buffer[..count]);
        let socket = self.socket.clone();
        self.writing = Some(tokio::task::spawn_blocking(move || {
            socket.write_all(&bytes)?;
            Ok(bytes)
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
            match result {
                Ok(bytes) => self.write_buffer = bytes,
                Err(error) => {
                    self.write_error = Some(error.kind());
                    return Poll::Ready(Err(error));
                }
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

    #[test]
    fn application_service_is_reserved_and_system_is_the_default() {
        use BluetoothPairingMode::{Application, System};
        assert_eq!(BluetoothPairingMode::default(), System);
        assert_eq!(System.default_service(), DEFAULT_SERVICE);
        assert_eq!(Application.default_service(), APPLICATION_SERVICE);
        for mode in [System, Application] {
            mode.validate_service(mode.default_service()).unwrap();
            assert!(mode.validate_service([0; 16]).is_err());
        }
        System.validate_service([7; 16]).unwrap();
        assert!(Application.validate_service([7; 16]).is_err());
        assert!(Application.validate_service(DEFAULT_SERVICE).is_err());
        assert!(System.validate_service(APPLICATION_SERVICE).is_err());
    }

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

            // A one-byte read must not force a second native read for the rest.
            producer.send(vec![0x44; 1024]).unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 0x44);
            let mut packet = [0; 1023];
            stream.read_exact(&mut packet).await.unwrap();
            assert_eq!(packet, [0x44; 1023]);
            reads.recv_timeout(Duration::from_secs(1)).unwrap();
            assert!(reads.try_recv().is_err());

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
