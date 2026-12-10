//! Authenticated V5 Control and Pipe streams on Quinn UDP endpoints.

mod plain_udp;
mod stream;

use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

use peer_proto::{Decoder, Frame, MessageType, QuicStream};
use peer_security::{ALPN, Identity, PeerId, PinStore, peer_id_from_spki};
use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use rustls::pki_types::CertificateDer;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Semaphore, oneshot},
    time::{Instant, timeout, timeout_at},
};

pub use peer_proto::QuicAttachment;
pub use stream::{RecvStream, SendStream, Stream};

const CLOSE: quinn::VarInt = quinn::VarInt::from_u32(1);
const MIN_WINDOW: u32 = 1024;
const MAX_WINDOW: u32 = 1024 * 1024;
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
            connect_timeout: Duration::from_secs(10),
            admission_timeout: Duration::from_secs(5),
        }
    }
}

impl Config {
    fn transport(self, inbound_bidi: u32) -> quinn::TransportConfig {
        let mut transport = quinn::TransportConfig::default();
        let window = quinn::VarInt::from_u32(self.stream_window);
        let connection_window = u64::from(self.stream_window) * u64::from(2 * self.max_pipes + 1);
        transport
            .max_concurrent_bidi_streams(inbound_bidi.into())
            .max_concurrent_uni_streams(0_u32.into())
            .stream_receive_window(window)
            .receive_window(
                quinn::VarInt::try_from(connection_window).unwrap_or(quinn::VarInt::MAX),
            )
            .send_window(connection_window)
            .datagram_receive_buffer_size(None)
            .datagram_send_buffer_size(0);
        transport
    }
}

/// Authenticated request on the client's sole Control stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Preface {
    /// Start a session directly on QUIC.
    Direct,
    /// Add this carrier to a preexisting session.
    Attach(QuicAttachment),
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

/// Pinned mutual TLS client credentials scoped to a single remote identity.
#[derive(Clone)]
pub struct ClientTls {
    config: Arc<rustls::ClientConfig>,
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
        Ok(Self {
            config: peer_security::client_config(identity, pins, expected)?,
            expected,
        })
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
        peer_security::server_config(identity, pins).map(Self)
    }
}

/// QUIC factory attached to a caller-supplied UDP socket.
#[derive(Clone)]
pub struct Endpoint {
    inner: quinn::Endpoint,
    config: Config,
}

impl Endpoint {
    /// Adopts a bound UDP socket on the current Tokio runtime.
    ///
    /// Supply [`ServerTls`] to receive incoming connections.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, configuration, runtime, or socket.
    pub fn new(
        socket: UdpSocket,
        server: Option<ServerTls>,
        config: Config,
    ) -> Result<Self, Error> {
        Self::build(socket, server, config, false)
    }

    /// Uses four pipes, 16 KiB stream windows and plain UDP without ancillary options.
    ///
    /// # Errors
    /// Returns an error if the socket or TLS endpoint cannot be initialized.
    pub fn compact(socket: UdpSocket, server: Option<ServerTls>) -> Result<Self, Error> {
        Self::build(
            socket,
            server,
            Config {
                max_pipes: 4,
                stream_window: 16 * 1024,
                ..Config::default()
            },
            true,
        )
    }

    fn build(
        socket: UdpSocket,
        server: Option<ServerTls>,
        config: Config,
        compact: bool,
    ) -> Result<Self, Error> {
        if !(1..=MAX_PIPES).contains(&config.max_pipes)
            || !(MIN_WINDOW..=MAX_WINDOW).contains(&config.stream_window)
            || config.admission_timeout.is_zero()
            || config.connect_timeout.is_zero()
            || config.admission_timeout > MAX_TIMEOUT
            || config.connect_timeout > MAX_TIMEOUT
        {
            return Err(Error::Config);
        }
        let server = server
            .map(|tls| -> Result<_, Error> {
                let mut tls = (*tls.0).clone();
                tls.max_early_data_size = 0;
                tls.send_half_rtt_data = false;
                tls.send_tls13_tickets = 0;
                tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
                let mut server =
                    quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
                server.transport_config(Arc::new(config.transport(1)));
                server.migration(false);
                if compact {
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
        let inner = if compact || plain_udp::legacy_kernel() {
            endpoint
                .max_udp_payload_size(1232)
                .map_err(|_| Error::Config)?;
            socket.set_nonblocking(true)?;
            let udp = plain_udp::PlainUdp(tokio::net::UdpSocket::from_std(socket)?);
            quinn::Endpoint::new_with_abstract_socket(endpoint, server, Arc::new(udp), runtime)?
        } else {
            quinn::Endpoint::new(endpoint, server, socket, runtime)?
        };
        Ok(Self { inner, config })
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
    pub async fn connect(
        &self,
        addr: SocketAddr,
        tls: ClientTls,
        preface: Preface,
    ) -> Result<Connection, Error> {
        timeout(self.config.connect_timeout, async {
            let mut config = (*tls.config).clone();
            config.resumption = rustls::client::Resumption::disabled();
            config.enable_early_data = false;
            let mut client =
                quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config)?));
            client.transport_config(Arc::new(self.config.transport(0)));
            let inner = self
                .inner
                .connect_with(client, addr, "peer-connection.invalid")?
                .await?;
            let inner = Unadmitted(inner, false);
            let peer = authenticated_peer(&inner.0)?;
            if peer != tls.expected {
                return Err(Error::Authentication);
            }
            let mut control = Stream::new(inner.0.open_bi().await?, None);
            control.prioritize();
            let wire = match preface {
                Preface::Direct => QuicStream::Control,
                Preface::Attach(attachment) if attachment.generation != 0 => {
                    QuicStream::Attach(attachment)
                }
                Preface::Attach(_) => return Err(Error::Protocol),
            };
            control
                .write_all(&wire.encode().map_err(|_| Error::Protocol)?)
                .await?;
            let accepted = read_frame(&mut control, FRAME_HEADER).await?;
            if accepted.message_type() != MessageType::Pong
                || accepted.request_id() != 0
                || !accepted.payload().is_empty()
            {
                return Err(Error::Protocol);
            }
            Ok(Connection::new(inner, peer, control, self.config, false))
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
        let incoming = self.inner.accept().await.ok_or(Error::Closed)?;
        let (inner, peer) = timeout(self.config.connect_timeout, async {
            let inner = Unadmitted(incoming.await?, false);
            let peer = authenticated_peer(&inner.0)?;
            Ok::<_, Error>((inner, peer))
        })
        .await
        .map_err(|_| Error::Timeout)??;
        let deadline = Instant::now() + self.config.admission_timeout;
        let (mut control, preface) = timeout_at(deadline, async {
            let mut control = Stream::new(inner.0.accept_bi().await?, None);
            control.prioritize();
            let preface = match read_preface(&mut control).await? {
                QuicStream::Control => Preface::Direct,
                QuicStream::Attach(attachment) => Preface::Attach(attachment),
                QuicStream::Pipe => return Err(Error::Protocol),
            };
            Ok::<_, Error>((control, preface))
        })
        .await
        .map_err(|_| Error::Timeout)??;
        let (decision, response) = oneshot::channel();
        let (result, admitted) = oneshot::channel();
        let config = self.config;
        tokio::spawn(async move {
            let outcome = timeout_at(deadline, async {
                wait_for_decision(&mut control, response).await?;
                if Instant::now() >= deadline {
                    return Err(Error::Timeout);
                }
                write_frame(&mut control, MessageType::Pong, 0, Vec::new()).await?;
                Ok(Connection::new(inner, peer, control, config, true))
            })
            .await
            .unwrap_or(Err(Error::Timeout));
            let _ = result.send(outcome);
        });
        Ok(PendingConnection {
            peer,
            preface,
            decision,
            admitted,
        })
    }
}

fn authenticated_peer(connection: &quinn::Connection) -> Result<PeerId, Error> {
    let handshake = connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok())
        .ok_or(Error::Authentication)?;
    if handshake.protocol.as_deref() != Some(ALPN) {
        return Err(Error::Authentication);
    }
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
    let kind = stream.read_u8().await?;
    let len = QuicStream::encoded_len(kind).map_err(|_| Error::Protocol)?;
    let mut bytes = vec![kind; len];
    stream.read_exact(&mut bytes[1..]).await?;
    QuicStream::decode(&bytes).map_err(|_| Error::Protocol)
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

async fn wait_for_decision<T>(
    stream: &mut Stream,
    decision: oneshot::Receiver<T>,
) -> Result<T, Error> {
    tokio::select! {
        biased;
        incoming = stream.read_u8() => {
            match incoming {
                Ok(_) => Err(Error::EarlyData),
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Err(Error::EarlyData),
                Err(error) => Err(error.into()),
            }
        }
        result = decision => result.map_err(|_| Error::Closed),
    }
}

/// An authenticated Control request awaiting a runtime decision.
pub struct PendingConnection {
    peer: PeerId,
    preface: Preface,
    decision: oneshot::Sender<()>,
    admitted: oneshot::Receiver<Result<Connection, Error>>,
}

impl PendingConnection {
    /// Returns the identity proven by the QUIC handshake.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.peer
    }

    /// Returns the authenticated peer's request.
    #[must_use]
    pub fn preface(&self) -> Preface {
        self.preface
    }

    /// Acknowledges Control admission and enables the native Pipe streams.
    ///
    /// # Errors
    ///
    /// Returns an error if admission expired, the peer sent early data,
    /// or the connection failed.
    pub async fn accept(self) -> Result<Connection, Error> {
        let _ = self.decision.send(());
        self.admitted.await.map_err(|_| Error::Closed)?
    }

    /// Rejects the request and closes the unadmitted connection.
    pub fn reject(self) {
        drop(self);
    }
}

/// One authenticated and admitted QUIC carrier.
pub struct Connection {
    inner: quinn::Connection,
    peer: PeerId,
    control: Option<Stream>,
    pipes: Arc<Semaphore>,
    config: Config,
}

impl Connection {
    fn new(
        mut pending: Unadmitted,
        peer: PeerId,
        control: Stream,
        config: Config,
        inbound: bool,
    ) -> Self {
        pending.1 = true;
        let inner = pending.0.clone();
        inner.set_max_concurrent_bi_streams((config.max_pipes + u32::from(inbound)).into());
        Self {
            inner,
            peer,
            control: Some(control),
            pipes: Arc::new(Semaphore::new(config.max_pipes as usize)),
            config,
        }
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
        self.inner.close(CLOSE, b"carrier closed");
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
            let id = raw.0.id().index() + 1;
            let mut stream = Stream::new(raw, Some(permit));
            let mut request = QuicStream::Pipe.encode().map_err(|_| Error::Protocol)?;
            let open = Frame::new(MessageType::PipeOpen, id, name.as_bytes().to_vec())
                .map_err(|_| Error::Protocol)?;
            request.extend_from_slice(&open.encode());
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
                    let payload = reply.payload();
                    let code = u16::from_be_bytes([payload[0], payload[1]]);
                    let message =
                        String::from_utf8(payload[2..].to_vec()).map_err(|_| Error::Protocol)?;
                    Err(Error::Rejected { code, message })
                }
                _ => Err(Error::Protocol),
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Receives a named pipe request. Its bytes remain inaccessible pending admission.
    ///
    /// Multiple callers can receive requests concurrently, so a peer that
    /// stalls while writing one preface does not delay other prefaces.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed data, admission exhaustion, a timeout,
    /// or a failed carrier. Stream-specific errors allow accepting another pipe.
    pub async fn accept_pipe(&self) -> Result<PendingPipe, Error> {
        let raw = self.inner.accept_bi().await?;
        let Ok(permit) = self.pipes.clone().try_acquire_owned() else {
            drop(Stream::new(raw, None));
            return Err(Error::AtCapacity);
        };
        let mut stream = Stream::new(raw, Some(permit));
        let deadline = Instant::now() + self.config.admission_timeout;
        let (id, name) = timeout_at(deadline, async {
            if read_preface(&mut stream).await? != QuicStream::Pipe {
                return Err(Error::Protocol);
            }
            let frame = read_frame(&mut stream, OPEN_LEN).await?;
            if frame.message_type() != MessageType::PipeOpen {
                return Err(Error::Protocol);
            }
            let id = frame.request_id();
            let name = String::from_utf8(frame.into_payload()).map_err(|_| Error::Protocol)?;
            Ok((id, name))
        })
        .await
        .map_err(|_| Error::Timeout)??;
        let (decision, response) = oneshot::channel();
        let (result, admitted) = oneshot::channel();
        tokio::spawn(async move {
            let outcome = timeout_at(deadline, async {
                let decision = wait_for_decision(&mut stream, response).await?;
                if Instant::now() >= deadline {
                    return Err(Error::Timeout);
                }
                match decision {
                    PipeDecision::Accept => {
                        write_frame(&mut stream, MessageType::PipeAccept, id, Vec::new()).await?;
                        Ok(Some(stream))
                    }
                    PipeDecision::Reject(code) => {
                        stream.abort(quinn::VarInt::from_u32(REJECT_BASE + u32::from(code)));
                        Ok(None)
                    }
                }
            })
            .await
            .unwrap_or(Err(Error::Timeout));
            let _ = result.send(outcome);
        });
        Ok(PendingPipe {
            name,
            decision,
            admitted,
        })
    }
}

enum PipeDecision {
    Accept,
    Reject(u16),
}

fn pipe_rejection(error: Error) -> Error {
    if let Error::Io(io) = &error
        && let Some(source) = io.get_ref()
    {
        let reset = match source.downcast_ref::<quinn::ReadError>() {
            Some(quinn::ReadError::Reset(code)) => Some(*code),
            _ => match source.downcast_ref::<quinn::WriteError>() {
                Some(quinn::WriteError::Stopped(code)) => Some(*code),
                _ => None,
            },
        };
        if let Some(reset) = reset
            && let Some(code) = reset.into_inner().checked_sub(u64::from(REJECT_BASE))
            && let Ok(code) = u16::try_from(code)
            && code != 0
        {
            return Error::Rejected {
                code,
                message: String::new(),
            };
        }
    }
    error
}

/// A named pipe whose payload remains behind the admission boundary.
pub struct PendingPipe {
    name: String,
    decision: oneshot::Sender<PipeDecision>,
    admitted: oneshot::Receiver<Result<Option<Stream>, Error>>,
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
        let _ = self.decision.send(PipeDecision::Accept);
        self.admitted
            .await
            .map_err(|_| Error::Closed)?
            .and_then(|stream| stream.ok_or(Error::Closed))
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
        let _ = self.decision.send(PipeDecision::Reject(code));
        self.admitted.await.map_err(|_| Error::Closed)??;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
