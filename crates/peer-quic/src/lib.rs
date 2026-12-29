#![forbid(unsafe_code)]

//! Authenticated V5 Control and Pipe streams on Quinn UDP endpoints.

mod admission;
mod plain_udp;
mod stream;
mod udp;

use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

use peer_proto::{Decoder, Frame, MessageType, QuicStream};
use peer_security::{ALPN, Identity, PeerId, PinStore, peer_id_from_spki};
use quinn::{
    Runtime as _,
    crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig},
};
use rustls::pki_types::CertificateDer;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex, Semaphore, mpsc},
    time::{Instant, timeout, timeout_at},
};

use admission::{ControlDecision, PipeDecision, PipeManager, SharedOffer};
pub use quinn::ConnectionStats;
pub use stream::{RecvStream, STREAM_ABORT, SendStream, Stream};
pub use udp::{UdpBackend, UdpBufferConfig};

const CLOSE: quinn::VarInt = quinn::VarInt::from_u32(1);
const SIMULTANEOUS: quinn::VarInt = quinn::VarInt::from_u32(2);
const MIN_WINDOW: u32 = 1024;
const MAX_WINDOW: u32 = 1024 * 1024;
const MAX_CONNECTION_WINDOW: u32 = 64 * 1024 * 1024;
const MAX_UDP_BUFFER: usize = 64 * 1024 * 1024;
const MAX_PIPES: u32 = 128;
const MAX_TIMEOUT: Duration = Duration::from_secs(300);
const REJECT_BASE: u32 = 0x01_0000;
const FRAME_HEADER: u32 = 16;
const OPEN_LEN: u32 = FRAME_HEADER + 128;
const REPLY_LEN: u32 = FRAME_HEADER + 258;

/// Per-connection resource and admission limits.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Total simultaneous pending and admitted pipes, in both directions.
    pub max_pipes: u32,
    /// QUIC receive credit per stream, from 1 KiB to 1 MiB.
    pub stream_window: u32,
    /// Connection receive window. Unset derives it from the pipe and stream limits.
    pub receive_window: Option<u32>,
    /// Connection send limit. Unset uses the effective connection receive window.
    pub send_window: Option<u32>,
    /// UDP backend choice, independent of admission and window limits.
    pub udp_backend: UdpBackend,
    /// UDP socket buffer targets.
    pub udp_buffers: UdpBufferConfig,
    /// Whether to use the compact inbound connection quotas.
    pub compact_admission: bool,
    /// Time permitted for TLS handshake and outbound Control setup, up to 300 seconds.
    pub connect_timeout: Duration,
    /// Time permitted for each inbound admission or outbound Pipe setup, up to 300 seconds.
    pub admission_timeout: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_pipes: 16,
            stream_window: 32 * 1024,
            receive_window: None,
            send_window: None,
            udp_backend: UdpBackend::Auto,
            udp_buffers: UdpBufferConfig::default(),
            compact_admission: false,
            connect_timeout: Duration::from_secs(10),
            admission_timeout: Duration::from_secs(5),
        }
    }
}

impl Config {
    /// SDK profile with 1 MiB per stream and independent 2 MiB connection windows.
    #[must_use]
    pub fn local(compact: bool) -> Self {
        Self {
            max_pipes: if compact {
                4
            } else {
                Self::default().max_pipes
            },
            stream_window: 1024 * 1024,
            receive_window: Some(2 * 1024 * 1024),
            send_window: Some(2 * 1024 * 1024),
            udp_buffers: UdpBufferConfig {
                receive: Some(if cfg!(any(target_os = "linux", target_os = "android")) {
                    2 * 1024 * 1024
                } else {
                    1024 * 1024
                }),
                send: Some(1024 * 1024),
                allow_force: true,
            },
            compact_admission: compact,
            ..Self::default()
        }
    }

    /// Effective connection receive window in bytes.
    #[must_use]
    pub fn connection_receive_window(self) -> u64 {
        self.receive_window.map_or_else(
            || u64::from(self.stream_window) * (2 * u64::from(self.max_pipes) + 1),
            u64::from,
        )
    }

    /// Effective connection send window in bytes.
    #[must_use]
    pub fn connection_send_window(self) -> u64 {
        self.send_window
            .map_or_else(|| self.connection_receive_window(), u64::from)
    }

    /// Initial receive credit advertised per stream, in bytes.
    ///
    /// When at least three pipes are allowed, cap two unread streams' combined
    /// credit to leave room for another stream and control traffic. The reserve
    /// accounts for Quinn's connection credit update threshold plus up to 64 KiB
    /// of additional headroom. The minimum stream credit still applies to small
    /// connection windows.
    #[must_use]
    pub fn effective_stream_receive_window(self) -> u32 {
        let Some(connection) = self.receive_window.filter(|_| self.max_pipes >= 3) else {
            return self.stream_window;
        };
        let update_threshold = connection / 8;
        let headroom = (64 * 1024).min(update_threshold);
        let per_stream = (connection - update_threshold - headroom) / 2;
        self.stream_window.min(per_stream.max(MIN_WINDOW))
    }

    fn transport(self, inbound_bidi: u32) -> quinn::TransportConfig {
        let mut transport = quinn::TransportConfig::default();
        let window = quinn::VarInt::from_u32(self.effective_stream_receive_window());
        transport
            .max_concurrent_bidi_streams(inbound_bidi.into())
            .max_concurrent_uni_streams(0_u32.into())
            .stream_receive_window(window)
            .receive_window(
                quinn::VarInt::try_from(self.connection_receive_window())
                    .unwrap_or(quinn::VarInt::MAX),
            )
            .send_window(self.connection_send_window())
            .datagram_receive_buffer_size(None)
            .datagram_send_buffer_size(0);
        transport
    }
}

/// QUIC connection, admission, or stream setup failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A configured limit was out of range.
    #[error("invalid QUIC limits")]
    Config,
    /// A socket or stream I/O operation failed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// A QUIC TLS configuration could not be constructed.
    #[error(transparent)]
    Tls(#[from] quinn::crypto::rustls::NoInitialCipherSuite),
    /// Starting an outbound connection failed.
    #[error(transparent)]
    Connect(#[from] quinn::ConnectError),
    /// The QUIC connection failed or closed.
    #[error(transparent)]
    Connection(#[from] quinn::ConnectionError),
    /// The endpoint closed before accepting a connection.
    #[error("QUIC endpoint closed")]
    Closed,
    /// No UDP response, a QUIC version mismatch, or explicit pre-authentication refusal.
    #[error("QUIC peer unavailable before authentication")]
    Unavailable,
    /// The remote peer selected the other direction during simultaneous dialing.
    #[error("QUIC connection lost simultaneous dial arbitration")]
    SimultaneousDial,
    /// The deadline expired.
    #[error("QUIC operation timed out")]
    Timeout,
    /// The handshake did not authenticate the required peer and ALPN.
    #[error("QUIC peer authentication failed")]
    Authentication,
    /// An invalid preface, admission message, or unexpected stream was seen.
    #[error("invalid QUIC stream preface or admission message")]
    Protocol,
    /// Application data or FIN preceded admission.
    #[error("QUIC stream data preceded admission")]
    EarlyData,
    /// All pipe slots are in use.
    #[error("QUIC pipe limit reached")]
    AtCapacity,
    /// The peer declined the pipe.
    #[error("QUIC pipe rejected ({code}): {message}")]
    Rejected {
        /// Application rejection code.
        code: u16,
        /// Peer-supplied explanation when received in a framed rejection.
        message: String,
    },
}

impl Error {
    /// Whether a pinned TCP retry may follow this pre-authentication transport failure.
    #[must_use]
    pub fn allows_tcp_fallback(&self) -> bool {
        matches!(self, Self::Unavailable)
    }
}

/// Pinned mutual TLS client credentials scoped to a single remote identity.
#[derive(Clone)]
pub struct ClientTls {
    config: Arc<QuicClientConfig>,
    tcp: Arc<rustls::ClientConfig>,
    expected: PeerId,
}

impl ClientTls {
    /// Uses the local identity and a live pin store to authenticate the expected peer.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer is unknown or TLS setup fails.
    pub fn new(
        identity: &Identity,
        pins: &PinStore,
        expected: PeerId,
    ) -> Result<Self, peer_security::Error> {
        Self::with_policy(
            identity,
            pins,
            expected,
            peer_security::TlsPolicy::default(),
        )
    }

    /// Uses pinned mutual TLS with the selected suite policy.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown peer or failed TLS configuration.
    pub fn with_policy(
        identity: &Identity,
        pins: &PinStore,
        expected: PeerId,
        policy: peer_security::TlsPolicy,
    ) -> Result<Self, peer_security::Error> {
        let config = peer_security::client_config_with_policy(identity, pins, expected, policy)?;
        Ok(Self {
            config: Arc::new(
                QuicClientConfig::try_from(config.clone())
                    .map_err(|error| rustls::Error::General(error.to_string()))?,
            ),
            tcp: config,
            expected,
        })
    }

    /// Returns the same pinned TLS settings for a TCP connection.
    #[must_use]
    pub fn tcp_config(&self) -> Arc<rustls::ClientConfig> {
        self.tcp.clone()
    }
}

/// Mutual TLS server credentials that require a live client identity pin.
#[derive(Clone)]
pub struct ServerTls(Arc<rustls::ServerConfig>);

impl ServerTls {
    /// Uses the local identity and a live pin store to authenticate incoming peers.
    ///
    /// # Errors
    ///
    /// Returns an error if TLS setup fails.
    pub fn new(identity: &Identity, pins: &PinStore) -> Result<Self, peer_security::Error> {
        Self::with_policy(identity, pins, peer_security::TlsPolicy::default())
    }

    /// Uses pinned mutual TLS with the selected suite policy.
    ///
    /// # Errors
    ///
    /// Returns an error if TLS configuration fails.
    pub fn with_policy(
        identity: &Identity,
        pins: &PinStore,
        policy: peer_security::TlsPolicy,
    ) -> Result<Self, peer_security::Error> {
        peer_security::server_config_with_policy(identity, pins, policy).map(Self)
    }

    /// Returns the same pinned TLS settings for the TCP listener.
    #[must_use]
    pub fn tcp_config(&self) -> Arc<rustls::ServerConfig> {
        self.0.clone()
    }
}

/// QUIC factory attached to a caller-supplied UDP socket.
#[derive(Clone)]
pub struct Endpoint {
    inner: quinn::Endpoint,
    incoming: Arc<std::sync::OnceLock<Mutex<Incoming>>>,
    config: Config,
}

type Incoming = mpsc::Receiver<Result<PendingConnection, Error>>;

impl Endpoint {
    /// Adopts a bound UDP socket on the current Tokio runtime.
    ///
    /// Supply [`ServerTls`] to receive incoming connections. Auto requires a factory
    /// to retry initialization, since the native backend may change socket options.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, configuration, runtime, or socket.
    pub fn new(
        socket: UdpSocket,
        server: Option<ServerTls>,
        config: Config,
    ) -> Result<Self, Error> {
        if config.udp_backend == UdpBackend::Auto {
            return Err(Error::Config);
        }
        let mut socket = Some(socket);
        Self::from_socket_factory(
            |_| {
                socket
                    .take()
                    .ok_or_else(|| io::ErrorKind::Unsupported.into())
            },
            server,
            config,
        )
    }

    /// Uses the SDK's four-pipe compact profile.
    ///
    /// # Errors
    ///
    /// Returns an error if the socket or TLS endpoint cannot be initialized.
    pub fn compact(socket: UdpSocket, server: Option<ServerTls>) -> Result<Self, Error> {
        Self::local(socket, server, true)
    }

    /// Builds an endpoint with the specified SDK profile.
    ///
    /// # Errors
    ///
    /// Returns an error if the socket or TLS endpoint cannot be initialized.
    pub fn local(
        socket: UdpSocket,
        server: Option<ServerTls>,
        compact: bool,
    ) -> Result<Self, Error> {
        Self::new(
            socket,
            server,
            Config {
                udp_backend: UdpBackend::Native,
                ..Config::local(compact)
            },
        )
    }

    /// Builds an SDK endpoint with a route-bound socket factory.
    ///
    /// # Errors
    ///
    /// Returns an error if the factory, socket or TLS endpoint fails.
    pub fn local_from(
        factory: impl FnMut(Option<SocketAddr>) -> io::Result<UdpSocket>,
        server: Option<ServerTls>,
        compact: bool,
    ) -> Result<Self, Error> {
        Self::from_socket_factory(factory, server, Config::local(compact))
    }

    /// Builds a QUIC endpoint from freshly bound sockets on the current Tokio runtime.
    ///
    /// The factory binds the selected route on every call. On the first call there
    /// is no address constraint, while a retry must bind the exact original address.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, a failed bind or mismatch on retry, or
    /// if the runtime, TLS configuration, or chosen UDP backend fails.
    pub fn from_socket_factory(
        mut factory: impl FnMut(Option<SocketAddr>) -> io::Result<UdpSocket>,
        server: Option<ServerTls>,
        config: Config,
    ) -> Result<Self, Error> {
        if !(1..=MAX_PIPES).contains(&config.max_pipes)
            || !(MIN_WINDOW..=MAX_WINDOW).contains(&config.stream_window)
            || [config.receive_window, config.send_window]
                .into_iter()
                .flatten()
                .any(|window| !(MIN_WINDOW..=MAX_CONNECTION_WINDOW).contains(&window))
            || [config.udp_buffers.receive, config.udp_buffers.send]
                .into_iter()
                .flatten()
                .any(|bytes| !(1..=MAX_UDP_BUFFER).contains(&bytes))
            || config.admission_timeout.is_zero()
            || config.connect_timeout.is_zero()
            || config.admission_timeout > MAX_TIMEOUT
            || config.connect_timeout > MAX_TIMEOUT
        {
            return Err(Error::Config);
        }

        let server = server
            .map(|tls| -> Result<_, Error> {
                let mut server =
                    quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls.0)?));
                server.transport_config(Arc::new(config.transport(1)));
                server.migration(false);
                if config.compact_admission {
                    server
                        .max_incoming(4)
                        .incoming_buffer_size(16 * 1024)
                        .incoming_buffer_size_total(64 * 1024);
                }
                Ok(server)
            })
            .transpose()?;
        tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let runtime = Arc::new(quinn::TokioRuntime);
        let mut endpoint = quinn::EndpointConfig::default();
        let socket = prepare_udp(&mut factory, config, &mut endpoint, |socket| {
            runtime.wrap_udp_socket(socket)
        })?;
        let inner = quinn::Endpoint::new_with_abstract_socket(endpoint, server, socket, runtime)?;
        Ok(Self {
            inner,
            config,
            incoming: Arc::default(),
        })
    }

    /// Returns the configured resource limits and window settings.
    #[must_use]
    pub fn config(&self) -> Config {
        self.config
    }

    /// Returns the bound UDP address.
    ///
    /// # Errors
    ///
    /// Returns a socket error if the address is unavailable.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// Stops accepting and closes all connections on this endpoint.
    pub fn close(&self) {
        self.inner.close(CLOSE, b"endpoint closed");
    }

    /// Authenticates the expected peer and waits for Control admission.
    ///
    /// # Errors
    ///
    /// Returns an error if the handshake, identity check, or admission fails.
    pub async fn connect(&self, addr: SocketAddr, tls: ClientTls) -> Result<Connection, Error> {
        self.connect_with_auth_deadline(addr, tls, Instant::now() + self.config.connect_timeout)
            .await
    }

    /// Authenticates the peer with a separate, possibly shorter handshake deadline.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unavailable`] for a handshake transport timeout. A Control
    /// admission timeout after successful TLS authentication returns [`Error::Timeout`].
    pub async fn connect_with_auth_deadline(
        &self,
        addr: SocketAddr,
        tls: ClientTls,
        auth_deadline: Instant,
    ) -> Result<Connection, Error> {
        let deadline = Instant::now() + self.config.connect_timeout;
        let mut client = quinn::ClientConfig::new(tls.config);
        client.transport_config(Arc::new(self.config.transport(0)));
        let auth_deadline = auth_deadline.min(deadline);
        let mut connecting = self
            .inner
            .connect_with(client, addr, "peer-connection.invalid")?;
        timeout_at(auth_deadline, connecting.handshake_data())
            .await
            .map_err(|_| Error::Unavailable)?
            .map_err(pre_authentication_error)?;
        // QUIC has responded. Further TLS or Control failures are terminal.
        let inner = Unadmitted(
            timeout_at(auth_deadline, connecting)
                .await
                .map_err(|_| Error::Timeout)??,
            false,
        );
        // ClientTls can only be constructed with a verifier restricted to the expected pin.
        check_alpn(&inner.0)?;
        timeout_at(deadline, async {
            let mut control = Stream::new(inner.0.open_bi().await?, None);
            control.prioritize();
            control
                .write_all(&QuicStream::Control.encode())
                .await
                .map_err(control_error)?;
            let accepted = read_frame(&mut control, FRAME_HEADER)
                .await
                .map_err(|error| {
                    if let Some(quinn::ConnectionError::ApplicationClosed(close)) =
                        inner.0.close_reason()
                        && close.error_code == SIMULTANEOUS
                    {
                        Error::SimultaneousDial
                    } else {
                        error
                    }
                })?;
            if accepted.message_type() != MessageType::Pong
                || accepted.request_id() != 0
                || !accepted.payload().is_empty()
            {
                return Err(Error::Protocol);
            }
            let (connection, manager) =
                Connection::new(inner, tls.expected, control, self.config, false);
            tokio::spawn(manager.run());
            Ok(connection)
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Receives an authenticated Control request for the runtime to authorize.
    ///
    /// # Errors
    ///
    /// Returns an error for a closed endpoint, invalid preface, or failed handshake.
    pub async fn accept(&self) -> Result<PendingConnection, Error> {
        let ready = self.incoming.get_or_init(|| {
            let limit = if self.config.compact_admission { 4 } else { 16 };
            let (send, receive) = mpsc::channel(limit);
            let endpoint = self.inner.clone();
            let config = self.config;
            tokio::spawn(async move {
                let mut tasks = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        biased;
                        () = send.closed() => break,
                        _ = tasks.join_next(), if !tasks.is_empty() => {},
                        next = endpoint.accept(), if tasks.len() < limit => {
                            let Some(next) = next else { break };
                            let ready = send.clone();
                            tasks.spawn(async move {
                                let result = Self::handshake(next, config).await;
                                let _ = ready.send(result).await;
                            });
                        }
                    }
                }
            });
            Mutex::new(receive)
        });
        ready.lock().await.recv().await.ok_or(Error::Closed)?
    }

    async fn handshake(
        incoming: quinn::Incoming,
        config: Config,
    ) -> Result<PendingConnection, Error> {
        let (inner, peer) = timeout(config.connect_timeout, async {
            let inner = Unadmitted(incoming.await?, false);
            let peer = authenticated_peer(&inner.0)?;
            Ok::<_, Error>((inner, peer))
        })
        .await
        .map_err(|_| Error::Timeout)??;
        let deadline = Instant::now() + config.admission_timeout;
        let control = timeout_at(deadline, async {
            let mut control = Stream::new(inner.0.accept_bi().await?, None);
            control.prioritize();
            if read_preface(&mut control).await? != QuicStream::Control {
                return Err(Error::Protocol);
            }
            Ok::<_, Error>(control)
        })
        .await
        .map_err(|_| Error::Timeout)??;
        let offer = SharedOffer::new();
        tokio::spawn(admission::run_inbound(
            inner,
            peer,
            control,
            config,
            deadline,
            offer.clone(),
        ));
        Ok(PendingConnection { peer, offer })
    }
}

fn prepare_udp(
    factory: &mut impl FnMut(Option<SocketAddr>) -> io::Result<UdpSocket>,
    config: Config,
    endpoint: &mut quinn::EndpointConfig,
    wrap_native: impl FnOnce(UdpSocket) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>>,
) -> Result<Arc<dyn quinn::AsyncUdpSocket>, Error> {
    let socket = factory(None)?;
    let addr = socket.local_addr()?;
    udp::tune(&socket, config.udp_buffers);
    let socket = match config.udp_backend {
        UdpBackend::Plain => plain_socket(socket, endpoint)?,
        backend => match wrap_native(socket) {
            Ok(socket) => socket,
            Err(error) if backend == UdpBackend::Auto && udp::native_unsupported(&error) => {
                let fresh = factory(Some(addr))?;
                if fresh.local_addr()? != addr {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "QUIC socket retry changed its bound address",
                    )
                    .into());
                }
                udp::tune(&fresh, config.udp_buffers);
                plain_socket(fresh, endpoint)?
            }
            Err(error) => return Err(error.into()),
        },
    };
    Ok(socket)
}

fn plain_socket(
    socket: UdpSocket,
    config: &mut quinn::EndpointConfig,
) -> Result<Arc<dyn quinn::AsyncUdpSocket>, Error> {
    config
        .max_udp_payload_size(1232)
        .map_err(|_| Error::Config)?;
    socket.set_nonblocking(true)?;
    Ok(Arc::new(plain_udp::PlainUdp(
        tokio::net::UdpSocket::from_std(socket)?,
    )))
}

fn pre_authentication_error(error: quinn::ConnectionError) -> Error {
    match error {
        quinn::ConnectionError::TimedOut | quinn::ConnectionError::VersionMismatch => {
            Error::Unavailable
        }
        quinn::ConnectionError::ConnectionClosed(ref close)
            if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED =>
        {
            Error::Unavailable
        }
        other => other.into(),
    }
}

fn control_error(error: io::Error) -> Error {
    if let Some(quinn::WriteError::ConnectionLost(quinn::ConnectionError::ApplicationClosed(close))) =
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<quinn::WriteError>())
        && close.error_code == SIMULTANEOUS
    {
        return Error::SimultaneousDial;
    }
    Error::Io(error)
}

fn check_alpn(connection: &quinn::Connection) -> Result<(), Error> {
    let handshake = connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok())
        .ok_or(Error::Authentication)?;
    if handshake.protocol.as_deref() != Some(ALPN) {
        return Err(Error::Authentication);
    }
    Ok(())
}

fn authenticated_peer(connection: &quinn::Connection) -> Result<PeerId, Error> {
    check_alpn(connection)?;
    let keys = connection
        .peer_identity()
        .and_then(|data| data.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or(Error::Authentication)?;
    let [key] = keys.as_slice() else {
        return Err(Error::Authentication);
    };
    peer_id_from_spki(key.as_ref()).map_err(|_| Error::Authentication)
}

struct Unadmitted(quinn::Connection, bool);

impl Drop for Unadmitted {
    fn drop(&mut self) {
        if !self.1 {
            self.0.close(CLOSE, b"control admission failed");
        }
    }
}

async fn read_preface(stream: &mut Stream) -> Result<QuicStream, Error> {
    QuicStream::decode(&[stream.read_u8().await?]).map_err(|_| Error::Protocol)
}

async fn read_frame(stream: &mut Stream, max_len: u32) -> Result<Frame, Error> {
    let len = stream.read_u32().await?;
    if len > max_len - 4 {
        return Err(Error::Protocol);
    }
    let mut bytes = vec![0; len as usize + 4];
    bytes[..4].copy_from_slice(&len.to_be_bytes());
    stream.read_exact(&mut bytes[4..]).await?;
    Decoder::new()
        .decode(&mut bytes.as_slice())
        .map_err(|_| Error::Protocol)?
        .ok_or(Error::Protocol)
}

async fn write_frame(
    stream: &mut Stream,
    kind: MessageType,
    id: u64,
    payload: Vec<u8>,
) -> Result<(), Error> {
    let frame = Frame::new(kind, id, payload).map_err(|_| Error::Protocol)?;
    Ok(stream.write_all(&frame.encode()).await?)
}

/// An authenticated Control request awaiting a runtime decision.
pub struct PendingConnection {
    peer: PeerId,
    offer: Arc<SharedOffer<ControlDecision, Connection>>,
}

impl PendingConnection {
    /// Returns the identity proven by the QUIC handshake.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.peer
    }

    /// Acknowledges Control admission and enables the native Pipe streams.
    ///
    /// # Errors
    ///
    /// Returns an error if admission expired, the peer sent early data,
    /// or the connection failed.
    pub async fn accept(self) -> Result<Connection, Error> {
        self.offer.submit(ControlDecision::Accept).await
    }

    /// Rejects the request and closes the unadmitted connection.
    pub fn reject(self) {
        drop(self);
    }

    /// Signals that the other dial direction was selected by simultaneous dial arbitration.
    pub fn reject_simultaneous(self) {
        self.offer.reject_simultaneous();
    }
}

impl Drop for PendingConnection {
    fn drop(&mut self) {
        self.offer.abandon();
    }
}

/// One authenticated and admitted QUIC carrier.
pub struct Connection {
    inner: quinn::Connection,
    peer: PeerId,
    control: Option<Stream>,
    pipes: Arc<Semaphore>,
    config: Config,
    offers: Mutex<admission::PipeOffers>,
}

impl Connection {
    fn new(
        mut pending: Unadmitted,
        peer: PeerId,
        control: Stream,
        config: Config,
        inbound: bool,
    ) -> (Self, PipeManager) {
        pending.1 = true;
        let inner = pending.0.clone();
        inner.set_max_concurrent_bi_streams((config.max_pipes + u32::from(inbound)).into());
        let pipes = Arc::new(Semaphore::new(config.max_pipes as usize));
        let (manager, offers) = PipeManager::new(inner.clone(), pipes.clone(), config);
        (
            Self {
                inner,
                peer,
                control: Some(control),
                pipes,
                config,
                offers: Mutex::new(offers),
            },
            manager,
        )
    }

    /// Returns the latest QUIC path and packet statistics.
    #[must_use]
    pub fn stats(&self) -> ConnectionStats {
        self.inner.stats()
    }

    /// Channel binding scoped to the peer session migration protocol.
    ///
    /// # Errors
    /// Fails if the TLS handshake has no usable exporter.
    pub fn session_binding(&self) -> Result<[u8; 32], Error> {
        let mut out = [0; 32];
        self.inner
            .export_keying_material(&mut out, b"EXPORTER-peer-path-v1", b"")
            .map_err(|_| Error::Authentication)?;
        Ok(out)
    }

    /// Returns the identity proven by the QUIC handshake.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.peer
    }

    /// Takes ownership of the unique admitted Control stream.
    pub fn take_control(&mut self) -> Option<Stream> {
        self.control.take()
    }

    /// Closes the QUIC carrier and every stream on it.
    pub fn close(&self) {
        // Quinn's explicit close replaces a terminal error with LocallyClosed.
        // A Pipe still draining after path teardown needs the transport's reason.
        if !self.is_closed() {
            self.inner.close(CLOSE, b"carrier closed");
        }
    }

    /// Checks whether the carrier is closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.close_reason().is_some()
    }

    /// Waits for the carrier to close and returns the reason.
    pub async fn closed(&self) -> Error {
        self.inner.closed().await.into()
    }

    /// Opens a new named pipe and waits for peer admission.
    ///
    /// The request ID identifies the admission exchange on this stream.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid name, exhausted quota, rejection,
    /// timeout, or a failed carrier.
    pub async fn open_pipe(&self, name: &str) -> Result<Stream, Error> {
        if !(1..=128).contains(&name.len()) {
            return Err(Error::Protocol);
        }
        let permit = self
            .pipes
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::AtCapacity)?;
        timeout(self.config.admission_timeout, async {
            let raw = self.inner.open_bi().await?;
            let mut stream = Stream::new(raw, Some(permit));
            let id = stream.pipe_id();
            let open = Frame::new(MessageType::PipeOpen, id, name.as_bytes().to_vec())
                .map_err(|_| Error::Protocol)?;
            let preface = QuicStream::Pipe.encode();
            let mut request =
                Vec::with_capacity(preface.len() + FRAME_HEADER as usize + name.len());
            request.extend_from_slice(&preface);
            open.encode_into(&mut request);
            stream
                .write_all(&request)
                .await
                .map_err(|error| pipe_rejection(Error::Io(error)))?;
            let reply = read_frame(&mut stream, REPLY_LEN)
                .await
                .map_err(pipe_rejection)?;
            if reply.request_id() != id {
                return Err(Error::Protocol);
            }
            match reply.message_type() {
                MessageType::PipeAccept => Ok(stream),
                MessageType::PipeReject => {
                    let (code, message) = reply.status().ok_or(Error::Protocol)?;
                    Err(Error::Rejected {
                        code,
                        message: message.to_owned(),
                    })
                }
                _ => Err(Error::Protocol),
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Receives a named pipe request. Its bytes remain inaccessible pending admission.
    ///
    /// Multiple callers can receive requests concurrently. A peer that stalls
    /// while writing one preface does not delay completion of other prefaces.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed data, admission exhaustion, a timeout,
    /// or a failed carrier. Stream-specific errors allow accepting another pipe.
    pub async fn accept_pipe(&self) -> Result<PendingPipe, Error> {
        match self.offers.lock().await.recv().await {
            Some(result) => result,
            None => Err(self
                .inner
                .close_reason()
                .map_or(Error::Closed, Error::Connection)),
        }
    }
}

/// Returns the peer's application code from a native stream reset or stop.
#[must_use]
pub fn stream_reset_code(error: &io::Error) -> Option<u64> {
    let source = error.get_ref()?;
    if let Some(quinn::ReadError::Reset(code)) = source.downcast_ref::<quinn::ReadError>() {
        return Some(code.into_inner());
    }
    if let Some(quinn::WriteError::Stopped(code)) = source.downcast_ref::<quinn::WriteError>() {
        return Some(code.into_inner());
    }
    None
}

fn pipe_rejection(error: Error) -> Error {
    if let Error::Io(io) = &error
        && let Some(reset) = stream_reset_code(io)
        && let Some(code) = reset.checked_sub(u64::from(REJECT_BASE))
        && let Ok(code) = u16::try_from(code)
        && code != 0
    {
        return Error::Rejected {
            code,
            message: String::new(),
        };
    }
    error
}

/// A named pipe whose payload remains behind the admission boundary.
pub struct PendingPipe {
    name: String,
    offer: Arc<SharedOffer<PipeDecision, Option<Stream>>>,
}

impl PendingPipe {
    /// Returns the requested pipe name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Admits the pipe and exposes its independent byte stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer sent early data, the deadline expired, or
    /// the stream closed.
    pub async fn accept(self) -> Result<Stream, Error> {
        self.offer
            .submit(PipeDecision::Accept)
            .await?
            .ok_or(Error::Closed)
    }

    /// Rejects a pipe with a nonzero code and up to 256 UTF-8 message bytes.
    /// Native reset and stop frames carry the code only.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid rejection details or failed admission.
    pub async fn reject(self, code: u16, message: &str) -> Result<(), Error> {
        if code == 0 || message.len() > 256 {
            return Err(Error::Protocol);
        }
        self.offer.submit(PipeDecision::Reject(code)).await?;
        Ok(())
    }
}

impl Drop for PendingPipe {
    fn drop(&mut self) {
        self.offer.reject_unclaimed();
    }
}

#[cfg(test)]
mod tests;
