use std::{
    fs, io,
    net::SocketAddr,
    num::NonZeroU16,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use peer_core::Role;
use peer_security::{Identity, Pairing, PendingPin, PinStore};
use rustls::{CommonState, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex as AsyncMutex, Semaphore, mpsc, watch},
    task::{JoinHandle, spawn_blocking},
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::wireless::SocketRoute;
use crate::{Candidate, ConnectedPeer, Error, PeerId, discovery, lock, random, session};

#[cfg(feature = "quic")]
pub(crate) mod multipath;

const NORMAL: &[u8; 5] = b"PCV5\x00";
const PAIR: &[u8; 5] = b"PCV5\x01";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const INVITATION_DURATION: Duration = Duration::from_secs(120);
const INVITATION_INTERVAL: Duration = Duration::from_secs(2);
const HANDSHAKES: usize = 32;
const INCOMING_SESSIONS: usize = 32;

struct State {
    compact: bool,
    identity: Identity,
    pins: PinStore,
    admissions: AsyncMutex<Admissions>,
    epoch: watch::Sender<u64>,
    #[cfg(feature = "quic")]
    grants: Mutex<crate::attach::AttachRegistry<std::sync::Weak<multipath::Paths>>>,
}

#[derive(Default)]
struct Admissions {
    sessions: Vec<(PeerId, watch::Sender<bool>)>,
}

/// Device identity, persistent peer trust, and active V5 connections.
#[derive(Clone)]
pub struct PeerRuntime(Arc<State>, SocketRoute);

impl PeerRuntime {
    /// Opens or creates the device's durable state directory.
    ///
    /// Call once per state directory and share the returned runtime across
    /// clients and hosts. On Windows, choose a directory with a user-private ACL.
    ///
    /// # Errors
    ///
    /// Returns an error if identity or pin state cannot be opened.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, Error> {
        Self::open_with(directory.as_ref(), false, Identity::load_or_generate)
    }

    /// Opens a device with bounded embedded-host handshake and QUIC budgets.
    ///
    /// # Errors
    /// Returns an error if the identity or pin store cannot be opened.
    pub fn open_compact(directory: impl AsRef<Path>) -> Result<Self, Error> {
        Self::open_with(directory.as_ref(), true, Identity::load_or_generate)
    }

    fn handshake_slots(&self) -> usize {
        if self.0.compact { 2 } else { HANDSHAKES }
    }

    #[cfg(feature = "quic")]
    fn quic_endpoint(
        &self,
        socket: std::net::UdpSocket,
        tls: Option<peer_quic::ServerTls>,
    ) -> Result<peer_quic::Endpoint, Error> {
        let result = if self.0.compact {
            peer_quic::Endpoint::compact(socket, tls)
        } else {
            peer_quic::Endpoint::new(socket, tls, peer_quic::Config::default())
        };
        Ok(result?)
    }

    /// Opens a device with an OS-wrapped persistent identity.
    ///
    /// # Errors
    /// Returns an error if the OS cannot protect or recover the device key.
    pub fn open_protected(
        directory: impl AsRef<Path>,
        protection: &dyn peer_platform::KeyProtection,
    ) -> Result<Self, Error> {
        Self::open_with(directory.as_ref(), false, |path| {
            Identity::load_or_generate_protected(path, protection)
        })
    }

    fn open_with(
        directory: &Path,
        compact: bool,
        load_identity: impl FnOnce(&Path) -> Result<Identity, peer_security::Error>,
    ) -> Result<Self, Error> {
        private_directory(directory)?;
        let (epoch, _) = watch::channel(0);
        Ok(Self(
            Arc::new(State {
                compact,
                identity: load_identity(&directory.join("identity"))?,
                pins: PinStore::open(&directory.join("pins"))?,
                admissions: AsyncMutex::default(),
                epoch,
                #[cfg(feature = "quic")]
                grants: Mutex::default(),
            }),
            SocketRoute::default(),
        ))
    }

    /// Returns this scope's lease so callers can read its address and group credentials,
    /// observe loss, or explicitly close the OS network and report cleanup errors.
    #[must_use]
    pub fn wireless_lease(&self) -> Option<&dyn peer_platform::WirelessLease> {
        self.1.lease()
    }

    pub(crate) fn scoped(&self, route: SocketRoute) -> Self {
        Self(self.0.clone(), route)
    }

    /// Returns the device's stable public identity.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.0.identity.peer_id()
    }

    /// Checks whether the device has a durable pin for this peer.
    #[must_use]
    pub fn is_pinned(&self, peer: PeerId) -> bool {
        self.0.pins.contains(peer)
    }

    /// Creates a client using this device's identity and pins.
    #[must_use]
    pub fn client(&self) -> Client {
        Client {
            runtime: self.clone(),
        }
    }

    /// Binds a TCP host to the local address.
    ///
    /// # Errors
    ///
    /// Returns a socket error if the address cannot be bound.
    pub async fn host(&self, address: SocketAddr) -> Result<Host, Error> {
        self.bind_host(
            address,
            #[cfg(feature = "quic")]
            false,
        )
        .await
    }

    /// Binds a host supporting TCP pairing, pinned TCP and QUIC sessions.
    ///
    /// Uses the same address and port for TCP and UDP.
    ///
    /// # Errors
    ///
    /// Returns an error if either socket cannot be bound or configured.
    #[cfg(feature = "quic")]
    pub async fn host_quic(&self, address: SocketAddr) -> Result<Host, Error> {
        self.bind_host(address, true).await
    }

    async fn bind_host(
        &self,
        address: SocketAddr,
        #[cfg(feature = "quic")] with_quic: bool,
    ) -> Result<Host, Error> {
        let listener = self.1.listen(address).await?;
        let address = listener.local_addr()?;
        let (incoming, accepted) =
            mpsc::channel(if self.0.compact { 4 } else { INCOMING_SESSIONS });
        let (shutdown, stop) = watch::channel(false);
        self.1.watch(&shutdown);
        let pairing = Arc::new(Mutex::new(Invitations::default()));
        let tasks = self.clone();
        let invitations = pairing.clone();
        #[cfg(feature = "quic")]
        let quic_addr = if with_quic {
            let config = peer_quic::ServerTls::new(&self.0.identity, &self.0.pins)?;
            let socket = self.1.udp(address).await?;
            let endpoint = self.quic_endpoint(socket, Some(config))?;
            let address = endpoint.local_addr()?;
            tokio::spawn(multipath::serve(
                self.clone(),
                endpoint,
                incoming.clone(),
                stop.clone(),
            ));
            Some(address)
        } else {
            None
        };
        tokio::spawn(async move {
            serve(
                tasks,
                listener,
                incoming,
                invitations,
                stop,
                #[cfg(feature = "quic")]
                quic_addr,
            )
            .await;
        });
        Ok(Host {
            route: self.1.clone(),
            address,
            #[cfg(feature = "quic")]
            quic_addr,
            pairing,
            accepted,
            shutdown,
            discovery: None,
        })
    }

    /// Removes a stored pin, closes live connections to the peer, and prevents
    /// connections already authenticating at the time of removal from opening.
    /// A handshake that overlaps a revocation must be retried. Incoming
    /// handshakes do not yet have an authenticated peer identity.
    ///
    /// # Errors
    ///
    /// Returns a pin persistence error if the new trust state could not be
    /// stored durably.
    pub async fn revoke(&self, peer: PeerId) -> Result<bool, Error> {
        let runtime = self.clone();
        blocking(move || {
            let mut admissions = runtime.0.admissions.blocking_lock();
            let result = runtime.0.pins.revoke(peer);
            if !runtime.0.pins.contains(peer) {
                runtime.0.epoch.send_modify(|epoch| *epoch += 1);
                admissions.sessions.retain(|(id, cancellation)| {
                    if *id == peer {
                        cancellation.send_replace(true);
                        false
                    } else {
                        !cancellation.is_closed()
                    }
                });
                #[cfg(feature = "quic")]
                lock(&runtime.0.grants).revoke(peer);
            }
            Ok(result?)
        })
        .await
    }

    fn register(
        &self,
        epoch: u64,
        peer: PeerId,
        admissions: &mut Admissions,
    ) -> Result<watch::Receiver<bool>, Error> {
        self.1.check()?;
        if epoch != *self.0.epoch.borrow() || !self.0.pins.contains(peer) {
            return Err(Error::UntrustedPeer);
        }
        let (cancel, cancellation) = watch::channel(false);
        self.1.watch(&cancel);
        admissions
            .sessions
            .retain(|(_, sender)| !sender.is_closed());
        admissions.sessions.push((peer, cancel));
        Ok(cancellation)
    }

    async fn admit(&self, epoch: u64, peer: PeerId) -> Result<watch::Receiver<bool>, Error> {
        let mut admissions = self.0.admissions.lock().await;
        self.register(epoch, peer, &mut admissions)
    }

    async fn commit(
        &self,
        epoch: u64,
        authenticated: peer_security::AuthenticatedPin,
        deadline: Instant,
        invitation: Option<InvitationClaim>,
    ) -> Result<watch::Receiver<bool>, Error> {
        let runtime = self.clone();
        blocking(move || {
            let mut admissions = runtime.0.admissions.blocking_lock();
            runtime.1.check()?;
            if epoch != *runtime.0.epoch.borrow() {
                return Err(Error::UntrustedPeer);
            }
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            if let Some(claim) = invitation
                && !lock(&claim.invites).claim(claim.expires)
            {
                return Err(Error::InvitationUnavailable);
            }
            let peer = authenticated.peer_id();
            runtime.0.pins.commit(authenticated)?;
            runtime.register(epoch, peer, &mut admissions)
        })
        .await
    }
}

/// A short-lived, single-use code to share with the intended pairing peer.
pub struct Invitation {
    code: String,
    expires: Instant,
}

impl Invitation {
    /// The six-digit code to share through an out-of-band channel.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }

    /// The local time at which the invitation closes.
    #[must_use]
    pub fn expires_at(&self) -> Instant {
        self.expires
    }
}

struct Offered {
    invitation: Invitation,
    taken: bool,
}

struct InvitationClaim {
    invites: Arc<Mutex<Invitations>>,
    expires: Instant,
}

#[derive(Default)]
struct Invitations {
    offer: Option<Offered>,
    last_opened: Option<Instant>,
}

impl Invitations {
    fn take(&mut self) -> Result<Invitation, Error> {
        let offer = self.offer.as_mut().ok_or(Error::InvitationUnavailable)?;
        if offer.taken || Instant::now() >= offer.invitation.expires {
            return Err(Error::InvitationUnavailable);
        }
        offer.taken = true;
        Ok(Invitation {
            code: std::mem::take(&mut offer.invitation.code),
            expires: offer.invitation.expires,
        })
    }

    fn claim(&mut self, expires: Instant) -> bool {
        let current = self.offer.as_ref().is_some_and(|offer| {
            offer.taken && offer.invitation.expires == expires && Instant::now() < expires
        });
        if current {
            self.offer = None;
        }
        current
    }
}

/// Listens for normal pinned sessions and explicitly authorized pairing.
pub struct Host {
    route: SocketRoute,
    address: SocketAddr,
    #[cfg(feature = "quic")]
    quic_addr: Option<SocketAddr>,
    pairing: Arc<Mutex<Invitations>>,
    accepted: mpsc::Receiver<ConnectedPeer>,
    shutdown: watch::Sender<bool>,
    discovery: Option<JoinHandle<()>>,
}

impl Host {
    /// The bound TCP address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Returns the bound UDP address for direct QUIC and attachment, if enabled.
    #[cfg(feature = "quic")]
    #[must_use]
    pub fn quic_addr(&self) -> Option<SocketAddr> {
        self.quic_addr
    }

    /// Opens a two-minute, single-attempt invitation. An in-flight invitation
    /// is invalidated when a new invitation replaces it.
    ///
    /// # Errors
    ///
    /// Returns an error if invitations are being opened too frequently or the
    /// operating system cannot provide randomness.
    pub fn open_invitation(&self) -> Result<Invitation, Error> {
        let mut invitations = lock(&self.pairing);
        let now = Instant::now();
        if invitations
            .last_opened
            .is_some_and(|last| now.duration_since(last) < INVITATION_INTERVAL)
        {
            return Err(Error::InvitationUnavailable);
        }
        let code = generate_code()?;
        let expires = now + INVITATION_DURATION;
        invitations.last_opened = Some(now);
        invitations.offer = Some(Offered {
            invitation: Invitation {
                code: code.clone(),
                expires,
            },
            taken: false,
        });
        Ok(Invitation { code, expires })
    }

    /// Closes any outstanding pairing invitation.
    pub fn close_invitation(&self) {
        lock(&self.pairing).offer = None;
    }

    /// Receives the next mutually authenticated connection.
    pub async fn accept(&mut self) -> Option<ConnectedPeer> {
        while let Some(connected) = self.accepted.recv().await {
            if connected.is_live() {
                return Some(connected);
            }
        }
        None
    }

    /// Starts answering discovery probes at the supplied UDP address.
    ///
    /// # Errors
    ///
    /// Returns a socket error if the address cannot be bound.
    pub async fn enable_discovery(&mut self, address: SocketAddr) -> Result<SocketAddr, Error> {
        let socket = UdpSocket::from_std(self.route.udp(address).await?)?;
        let address = socket.local_addr()?;
        let port = NonZeroU16::new(self.address.port())
            .ok_or(Error::Protocol("TCP listener returned an invalid port"))?;
        let route = self.route.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                () = route.lost() => (),
                () = discovery::announce(socket, port) => (),
            }
        });
        if let Some(previous) = self.discovery.replace(task) {
            previous.abort();
        }
        Ok(address)
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        self.close_invitation();
        if let Some(discovery) = self.discovery.take() {
            discovery.abort();
        }
    }
}

fn generate_code() -> Result<String, Error> {
    const NUMBER_OF_CODES: u32 = 1_000_000;
    let uniform_upper = u32::MAX - u32::MAX % NUMBER_OF_CODES;
    loop {
        let mut bytes = [0; 4];
        random(&mut bytes)?;
        let number = u32::from_le_bytes(bytes);
        if number < uniform_upper {
            return Ok(format!("{:06}", number % NUMBER_OF_CODES));
        }
    }
}

/// Opens V5 connections using a manually supplied or discovered endpoint.
#[derive(Clone)]
pub struct Client {
    runtime: PeerRuntime,
}

impl Client {
    /// Probes a UDP address and collects untrusted TCP candidates for the window.
    ///
    /// # Errors
    ///
    /// Returns a socket or randomness error if discovery cannot be performed.
    pub async fn discover(
        &self,
        target: SocketAddr,
        window: Duration,
    ) -> Result<Vec<Candidate>, Error> {
        let route = &self.runtime.1;
        tokio::select! {
            biased;
            () = route.lost() => Err(Error::Disconnected),
            result = discovery::probe(route, target, window) => result,
        }
    }

    /// Opens a TLS connection to the explicitly selected pinned peer.
    ///
    /// # Errors
    ///
    /// Returns an error on timeout, trust failure, or a transport error.
    pub async fn connect(
        &self,
        endpoint: SocketAddr,
        peer: PeerId,
    ) -> Result<ConnectedPeer, Error> {
        let mut revoked = self.runtime.0.epoch.subscribe();
        let epoch = *revoked.borrow_and_update();
        tokio::select! {
            biased;
            () = self.runtime.1.lost() => Err(Error::Disconnected),
            _ = revoked.changed() => Err(Error::UntrustedPeer),
            result = timeout(HANDSHAKE_TIMEOUT, self.connect_pinned(endpoint, peer, epoch)) => {
                result.map_err(|_| Error::Timeout)?
            }
        }
    }

    /// Opens a direct QUIC session with the selected, already pinned peer.
    ///
    /// # Errors
    ///
    /// Returns an error on timeout, trust failure, or a transport error.
    #[cfg(feature = "quic")]
    pub async fn connect_quic(
        &self,
        endpoint: SocketAddr,
        peer: PeerId,
    ) -> Result<ConnectedPeer, Error> {
        multipath::connect_direct(&self.runtime, endpoint, peer).await
    }

    /// Uses an out-of-band invitation code to perform offline pairing, persist
    /// mutually authenticated pins, and open the first session.
    ///
    /// # Errors
    ///
    /// Returns an error on timeout, failed pairing or TLS, or a transport error.
    pub async fn pair(&self, endpoint: SocketAddr, code: &str) -> Result<ConnectedPeer, Error> {
        let mut revoked = self.runtime.0.epoch.subscribe();
        let epoch = *revoked.borrow_and_update();
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        tokio::select! {
            biased;
            () = self.runtime.1.lost() => Err(Error::Disconnected),
            _ = revoked.changed() => Err(Error::UntrustedPeer),
            result = timeout_at(deadline, self.connect_pairing(endpoint, code, epoch, deadline)) => {
                result.map_err(|_| Error::Timeout)?
            }
        }
    }

    async fn connect_pinned(
        &self,
        endpoint: SocketAddr,
        peer: PeerId,
        epoch: u64,
    ) -> Result<ConnectedPeer, Error> {
        let runtime = &self.runtime;
        if !runtime.is_pinned(peer) {
            return Err(Error::UntrustedPeer);
        }
        let config = peer_security::client_config(&runtime.0.identity, &runtime.0.pins, peer)?;
        let mut socket = runtime.1.connect(endpoint).await?;
        socket.write_all(NORMAL).await?;
        let mut tls = TlsConnector::from(config)
            .connect(server_name(), socket)
            .await?;
        if authenticated_peer(tls.get_ref().1)? != peer {
            return Err(Error::UntrustedPeer);
        }
        let cancellation = runtime.admit(epoch, peer).await?;
        let mut ready = [0; 16];
        tls.read_exact(&mut ready).await?;
        if ready_frame() != ready {
            return Err(Error::Protocol("expected authenticated server readiness"));
        }
        Ok(session::spawn_with(
            peer,
            Role::Client,
            tls,
            cancellation,
            &runtime.1,
            #[cfg(feature = "quic")]
            multipath::PathSetup::Client {
                runtime: runtime.clone(),
                address: endpoint,
            },
        ))
    }

    async fn connect_pairing(
        &self,
        endpoint: SocketAddr,
        code: &str,
        epoch: u64,
        deadline: Instant,
    ) -> Result<ConnectedPeer, Error> {
        let runtime = &self.runtime;
        let code = code.to_owned();
        let local = runtime.peer_id();
        let pairing = blocking(move || {
            Ok(Pairing::start(
                peer_security::Role::Initiator,
                &code,
                local,
            )?)
        })
        .await?;
        let mut socket = runtime.1.connect(endpoint).await?;
        socket.write_all(PAIR).await?;
        let pending = pair_client(pairing, &mut socket).await?;
        let config = peer_security::pending_client_config(&runtime.0.identity, &pending)?;
        let peer = pending.peer_id();
        let mut tls = TlsConnector::from(config)
            .connect(server_name(), socket)
            .await?;
        if authenticated_peer(tls.get_ref().1)? != peer {
            return Err(Error::UntrustedPeer);
        }
        send_pair(&mut tls, 7, &[]).await?;
        receive_pair::<0>(&mut tls, 8).await?;
        let cancellation = runtime
            .commit(
                epoch,
                pending.authenticate(tls.get_ref().1)?,
                deadline,
                None,
            )
            .await?;
        Ok(session::spawn_with(
            peer,
            Role::Client,
            tls,
            cancellation,
            &runtime.1,
            #[cfg(feature = "quic")]
            multipath::PathSetup::Client {
                runtime: runtime.clone(),
                address: endpoint,
            },
        ))
    }
}

async fn serve(
    runtime: PeerRuntime,
    listener: TcpListener,
    incoming: mpsc::Sender<ConnectedPeer>,
    pairing: Arc<Mutex<Invitations>>,
    mut stop: watch::Receiver<bool>,
    #[cfg(feature = "quic")] quic_addr: Option<SocketAddr>,
) {
    let handshakes = Arc::new(Semaphore::new(runtime.handshake_slots()));
    loop {
        let accepted = tokio::select! {
            biased;
            _ = stop.changed() => break,
            result = listener.accept() => result,
        };
        let Ok((socket, _)) = accepted else {
            break;
        };
        let Ok(slot) = handshakes.clone().try_acquire_owned() else {
            continue;
        };
        let Ok(delivery) = incoming.clone().try_reserve_owned() else {
            continue;
        };
        let mut revoked = runtime.0.epoch.subscribe();
        let epoch = *revoked.borrow_and_update();
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let runtime = runtime.clone();
        let pairing = pairing.clone();
        let mut stop = stop.clone();
        tokio::spawn(async move {
            let result = tokio::select! {
                biased;
                _ = stop.changed() => return,
                _ = revoked.changed() => return,
                result = timeout_at(deadline, accept(&runtime, epoch, socket, &pairing, deadline, #[cfg(feature = "quic")] quic_addr)) => result,
            };
            drop(slot);
            if let Ok(Ok(connected)) = result {
                delivery.send(connected);
            }
        });
    }
}

async fn accept(
    runtime: &PeerRuntime,
    epoch: u64,
    mut socket: TcpStream,
    pairing: &Arc<Mutex<Invitations>>,
    deadline: Instant,
    #[cfg(feature = "quic")] quic_addr: Option<SocketAddr>,
) -> Result<ConnectedPeer, Error> {
    socket.set_nodelay(true)?;
    let mut mode = [0; 5];
    socket.read_exact(&mut mode).await?;
    match &mode {
        NORMAL => {
            accept_pinned(
                runtime,
                epoch,
                socket,
                #[cfg(feature = "quic")]
                quic_addr,
            )
            .await
        }
        PAIR => {
            let invite = lock(pairing).take()?;
            let deadline = deadline.min(invite.expires);
            timeout_at(
                deadline,
                accept_pairing(
                    runtime,
                    epoch,
                    socket,
                    pairing.clone(),
                    invite,
                    deadline,
                    #[cfg(feature = "quic")]
                    quic_addr,
                ),
            )
            .await
            .map_err(|_| Error::Timeout)?
        }
        _ => Err(Error::Protocol("unexpected V5 TCP preamble")),
    }
}

async fn accept_pinned(
    runtime: &PeerRuntime,
    epoch: u64,
    socket: TcpStream,
    #[cfg(feature = "quic")] quic_addr: Option<SocketAddr>,
) -> Result<ConnectedPeer, Error> {
    let config = peer_security::server_config(&runtime.0.identity, &runtime.0.pins)?;
    let mut tls = TlsAcceptor::from(config).accept(socket).await?;
    let peer = authenticated_peer(tls.get_ref().1)?;
    let cancellation = runtime.admit(epoch, peer).await?;
    tls.write_all(&ready_frame()).await?;
    tls.flush().await?;
    Ok(session::spawn_with(
        peer,
        Role::Server,
        tls,
        cancellation,
        &runtime.1,
        #[cfg(feature = "quic")]
        multipath::PathSetup::server(runtime, quic_addr),
    ))
}

async fn accept_pairing(
    runtime: &PeerRuntime,
    epoch: u64,
    mut socket: TcpStream,
    invites: Arc<Mutex<Invitations>>,
    invite: Invitation,
    deadline: Instant,
    #[cfg(feature = "quic")] quic_addr: Option<SocketAddr>,
) -> Result<ConnectedPeer, Error> {
    let local = runtime.peer_id();
    let expires = invite.expires;
    let pairing = blocking(move || {
        Ok(Pairing::start(
            peer_security::Role::Responder,
            invite.code(),
            local,
        )?)
    })
    .await?;
    let pending = pair_server(pairing, &mut socket).await?;
    let peer = pending.peer_id();
    let config = peer_security::pending_server_config(&runtime.0.identity, &pending)?;
    let mut tls = TlsAcceptor::from(config).accept(socket).await?;
    receive_pair::<0>(&mut tls, 7).await?;
    let claim = InvitationClaim { invites, expires };
    let cancellation = runtime
        .commit(
            epoch,
            pending.authenticate(tls.get_ref().1)?,
            deadline,
            Some(claim),
        )
        .await?;
    send_pair(&mut tls, 8, &[]).await?;
    Ok(session::spawn_with(
        peer,
        Role::Server,
        tls,
        cancellation,
        &runtime.1,
        #[cfg(feature = "quic")]
        multipath::PathSetup::server(runtime, quic_addr),
    ))
}

async fn pair_client(pairing: Pairing, socket: &mut TcpStream) -> Result<PendingPin, Error> {
    send_pair(socket, 1, &pairing.hello()).await?;
    let hello = receive_pair(socket, 2).await?;
    let exchange = blocking(move || Ok(pairing.receive_hello(&hello)?)).await?;
    send_pair(socket, 3, &exchange.point()).await?;
    let point = receive_pair(socket, 4).await?;
    let confirm = blocking(move || Ok(exchange.receive(&point)?)).await?;
    send_pair(socket, 5, &confirm.tag()).await?;
    Ok(confirm.verify(&receive_pair(socket, 6).await?)?)
}

async fn pair_server(pairing: Pairing, socket: &mut TcpStream) -> Result<PendingPin, Error> {
    let hello = receive_pair(socket, 1).await?;
    send_pair(socket, 2, &pairing.hello()).await?;
    let exchange = blocking(move || Ok(pairing.receive_hello(&hello)?)).await?;
    let point = receive_pair(socket, 3).await?;
    send_pair(socket, 4, &exchange.point()).await?;
    let confirm = blocking(move || Ok(exchange.receive(&point)?)).await?;
    let tag = receive_pair(socket, 5).await?;
    let local_tag = confirm.tag();
    let pending = confirm.verify(&tag)?;
    send_pair(socket, 6, &local_tag).await?;
    Ok(pending)
}

async fn send_pair(
    stream: &mut (impl AsyncWrite + Unpin),
    opcode: u8,
    body: &[u8],
) -> Result<(), Error> {
    let mut payload = Vec::with_capacity(1 + body.len());
    payload.push(opcode);
    payload.extend_from_slice(body);
    let frame = peer_proto::Frame::new(peer_proto::MessageType::Pair, 0, payload)?;
    stream.write_all(&frame.encode()).await?;
    stream.flush().await?;
    Ok(())
}

async fn receive_pair<const N: usize>(
    stream: &mut (impl AsyncRead + Unpin),
    opcode: u8,
) -> Result<[u8; N], Error> {
    let mut wire_header = [0; 17];
    stream.read_exact(&mut wire_header).await?;
    let frame = peer_proto::Frame::new(peer_proto::MessageType::Pair, 0, vec![opcode; N + 1])?;
    if wire_header != frame.encode()[..17] {
        return Err(Error::Protocol("unexpected pairing frame"));
    }
    let mut payload = [0; N];
    stream.read_exact(&mut payload).await?;
    Ok(payload)
}

fn server_name() -> ServerName<'static> {
    ServerName::try_from("peer-connection.invalid").expect("static V5 TLS server name")
}

fn authenticated_peer(tls: &CommonState) -> Result<PeerId, Error> {
    if tls.alpn_protocol() != Some(peer_security::ALPN) {
        return Err(Error::Protocol("V5 TLS ALPN not negotiated"));
    }
    let spki = tls
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or(Error::UntrustedPeer)?;
    Ok(peer_security::peer_id_from_spki(spki.as_ref())?)
}

fn ready_frame() -> Vec<u8> {
    peer_proto::Frame::new(peer_proto::MessageType::Pong, 0, Vec::new())
        .expect("empty frame fits")
        .encode()
}

async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    spawn_blocking(operation).await.map_err(io::Error::other)?
}

fn private_directory(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

        builder.mode(0o700).create(path)?;
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "state directory must be private to the device user",
            ));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    builder.create(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime(parent: &Path, name: &str) -> PeerRuntime {
        PeerRuntime::open(parent.join(name)).unwrap()
    }

    #[tokio::test]
    async fn pairing_requires_an_open_invitation_and_one_guess_consumes_it() {
        timeout(Duration::from_secs(5), async {
            let directory = tempfile::tempdir().unwrap();
            let server = runtime(directory.path(), "server");
            let local = runtime(directory.path(), "local");
            let host = server.host("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let endpoint = host.local_addr();
            let client = local.client();
            assert!(client.pair(endpoint, "123456").await.is_err());
            assert!(!server.is_pinned(local.peer_id()));
            assert!(!local.is_pinned(server.peer_id()));

            let invitation = host.open_invitation().unwrap();
            let wrong_code = if invitation.code() == "123456" {
                "123457"
            } else {
                "123456"
            };
            assert!(client.pair(endpoint, wrong_code).await.is_err());
            assert!(client.pair(endpoint, invitation.code()).await.is_err());
            assert!(!server.is_pinned(local.peer_id()));
            assert!(!local.is_pinned(server.peer_id()));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn closing_an_invitation_before_tls_commit_keeps_both_stores_empty() {
        timeout(Duration::from_secs(5), async {
            let directory = tempfile::tempdir().unwrap();
            let server = runtime(directory.path(), "server");
            let local = runtime(directory.path(), "local");
            let host = server.host("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let invite = host.open_invitation().unwrap();

            let mut socket = TcpStream::connect(host.local_addr()).await.unwrap();
            socket.write_all(PAIR).await.unwrap();
            let pairing = Pairing::start(
                peer_security::Role::Initiator,
                invite.code(),
                local.peer_id(),
            )
            .unwrap();
            let pending = pair_client(pairing, &mut socket).await.unwrap();
            let config = peer_security::pending_client_config(&local.0.identity, &pending).unwrap();
            let mut tls = TlsConnector::from(config)
                .connect(server_name(), socket)
                .await
                .unwrap();
            host.close_invitation();
            send_pair(&mut tls, 7, &[]).await.unwrap();
            assert!(receive_pair::<0>(&mut tls, 8).await.is_err());
            assert!(!server.is_pinned(local.peer_id()));
            assert!(!local.is_pinned(server.peer_id()));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn revocation_closes_an_in_progress_pairing_before_it_can_pin() {
        timeout(Duration::from_secs(5), async {
            let directory = tempfile::tempdir().unwrap();
            let server = runtime(directory.path(), "server");
            let local = runtime(directory.path(), "local");
            let host = server.host("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let invite = host.open_invitation().unwrap();

            let mut socket = TcpStream::connect(host.local_addr()).await.unwrap();
            socket.write_all(PAIR).await.unwrap();
            let pairing = Pairing::start(
                peer_security::Role::Initiator,
                invite.code(),
                local.peer_id(),
            )
            .unwrap();
            let _pending = pair_client(pairing, &mut socket).await.unwrap();
            assert!(!server.revoke(local.peer_id()).await.unwrap());
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            assert!(!server.is_pinned(local.peer_id()));
            assert!(!local.is_pinned(server.peer_id()));
        })
        .await
        .unwrap();
    }
}
