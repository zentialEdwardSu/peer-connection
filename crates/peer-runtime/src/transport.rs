use std::{
    collections::HashMap,
    fs, io,
    net::SocketAddr,
    num::NonZeroU16,
    path::Path,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use peer_core::{Carrier, Role};
use peer_security::{Identity, Pairing, PendingPin, PinStore, TlsPolicy};
use rustls::{CommonState, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex as AsyncMutex, Semaphore, mpsc, watch},
    task::{JoinHandle, spawn_blocking},
    time::{Instant, timeout_at},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::wireless::SocketRoute;
use crate::{Candidate, ConnectedPeer, Error, PeerId, discovery, lock, random, session};

pub(crate) mod first_pair;
#[cfg(feature = "quic")]
pub(crate) mod multipath;
mod provisioning;

pub use provisioning::BleProvisioner;

const NORMAL: &[u8; 5] = b"PCV5\x00";
const PAIR: &[u8; 5] = b"PCV5\x01";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(feature = "quic")]
const QUIC_AUTH_BUDGET: Duration = Duration::from_secs(1);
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
    dials: Mutex<HashMap<DialKey, Weak<Dial>>>,
}

#[derive(Default)]
struct Admissions {
    sessions: Vec<(PeerId, watch::Sender<bool>)>,
}

/// Device identity, persistent peer trust, and active V5 connections.
#[derive(Clone)]
pub struct PeerRuntime(Arc<State>, SocketRoute, Arc<TransportConfig>);

#[cfg(feature = "quic")]
type ClientTls = peer_quic::ClientTls;
#[cfg(not(feature = "quic"))]
type ClientTls = Arc<rustls::ClientConfig>;

struct TransportConfig {
    tls_policy: TlsPolicy,
    tcp_server: TlsAcceptor,
    #[cfg(feature = "quic")]
    quic_server: peer_quic::ServerTls,
    #[cfg(feature = "quic")]
    quic: peer_quic::Config,
    clients: Arc<Mutex<HashMap<PeerId, ClientTls>>>,
    #[cfg(feature = "quic")]
    v4_endpoint: AsyncMutex<Option<CachedEndpoint>>,
    #[cfg(feature = "quic")]
    v6_endpoint: AsyncMutex<Option<CachedEndpoint>>,
}

#[cfg(feature = "quic")]
struct CachedEndpoint {
    executor: tokio::runtime::Id,
    endpoint: peer_quic::Endpoint,
    _eviction: watch::Sender<()>,
}

impl TransportConfig {
    fn new(
        identity: &Identity,
        pins: &PinStore,
        tls_policy: TlsPolicy,
        #[cfg(feature = "quic")] quic: peer_quic::Config,
    ) -> Result<Self, Error> {
        #[cfg(feature = "quic")]
        let quic_server = peer_quic::ServerTls::with_policy(identity, pins, tls_policy)?;
        Ok(Self {
            tls_policy,
            #[cfg(feature = "quic")]
            tcp_server: TlsAcceptor::from(quic_server.tcp_config()),
            #[cfg(not(feature = "quic"))]
            tcp_server: TlsAcceptor::from(peer_security::server_config_with_policy(
                identity, pins, tls_policy,
            )?),
            #[cfg(feature = "quic")]
            quic_server,
            #[cfg(feature = "quic")]
            quic,
            clients: Arc::default(),
            #[cfg(feature = "quic")]
            v4_endpoint: AsyncMutex::default(),
            #[cfg(feature = "quic")]
            v6_endpoint: AsyncMutex::default(),
        })
    }

    fn scoped(&self) -> Self {
        Self {
            tls_policy: self.tls_policy,
            tcp_server: self.tcp_server.clone(),
            #[cfg(feature = "quic")]
            quic_server: self.quic_server.clone(),
            #[cfg(feature = "quic")]
            quic: self.quic,
            clients: self.clients.clone(),
            #[cfg(feature = "quic")]
            v4_endpoint: AsyncMutex::default(),
            #[cfg(feature = "quic")]
            v6_endpoint: AsyncMutex::default(),
        }
    }
}

impl PeerRuntime {
    pub(crate) fn close_owned_wireless(&self) -> io::Result<()> {
        self.1.close_owned_wireless()
    }

    pub(crate) async fn route_lost(&self) {
        self.1.lost().await;
    }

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

    /// Returns a runtime with the supplied TLS session policy.
    ///
    /// # Errors
    ///
    /// Returns an error if the TLS configuration cannot be constructed.
    pub fn with_tls_policy(&self, policy: TlsPolicy) -> Result<Self, Error> {
        Ok(Self(
            self.0.clone(),
            self.1.clone(),
            Arc::new(TransportConfig::new(
                &self.0.identity,
                &self.0.pins,
                policy,
                #[cfg(feature = "quic")]
                self.2.quic,
            )?),
        ))
    }

    /// Returns a runtime with the supplied QUIC limits and UDP backend settings.
    #[cfg(feature = "quic")]
    #[must_use]
    pub fn with_quic_config(&self, config: peer_quic::Config) -> Self {
        let mut transport = self.2.scoped();
        transport.quic = config;
        Self(self.0.clone(), self.1.clone(), Arc::new(transport))
    }

    #[cfg(feature = "quic")]
    async fn quic_endpoint(
        &self,
        address: SocketAddr,
        tls: Option<peer_quic::ServerTls>,
    ) -> Result<peer_quic::Endpoint, Error> {
        let route = self.1.clone();
        let config = self.2.quic;
        let handle = tokio::runtime::Handle::current();
        blocking(move || {
            let _guard = handle.enter();
            peer_quic::Endpoint::from_socket_factory(
                |bound| route.bind_udp(bound.unwrap_or(address)),
                tls,
                config,
            )
            .map_err(Error::Quic)
        })
        .await
    }

    #[cfg(feature = "quic")]
    async fn dial_endpoint(&self, ipv4: bool) -> Result<peer_quic::Endpoint, Error> {
        let (cache, address) = if ipv4 {
            (&self.2.v4_endpoint, SocketAddr::from(([0, 0, 0, 0], 0)))
        } else {
            (&self.2.v6_endpoint, SocketAddr::from(([0; 8], 0)))
        };
        self.1.check()?;
        let executor = tokio::runtime::Handle::current().id();
        let mut cached = cache.lock().await;
        if let Some(cached) = &*cached
            && cached.executor == executor
        {
            return Ok(cached.endpoint.clone());
        }
        let endpoint = self.quic_endpoint(address, None).await?;
        self.1.check()?;
        let (eviction, mut lifetime) = watch::channel(());
        if self.1.lease_bound() {
            let route = self.1.clone();
            let stop = endpoint.clone();
            let config = Arc::downgrade(&self.2);
            tokio::spawn(async move {
                tokio::select! {
                    () = route.lost() => (),
                    _ = lifetime.changed() => return,
                }
                stop.close();
                if let Some(config) = config.upgrade() {
                    let cache = if ipv4 {
                        &config.v4_endpoint
                    } else {
                        &config.v6_endpoint
                    };
                    let mut cached = cache.lock().await;
                    if cached
                        .as_ref()
                        .is_some_and(|entry| entry.executor == executor)
                    {
                        cached.take();
                    }
                }
            });
        }
        *cached = Some(CachedEndpoint {
            executor,
            endpoint: endpoint.clone(),
            _eviction: eviction,
        });
        Ok(endpoint)
    }

    fn client_tls(&self, peer: PeerId) -> Result<ClientTls, Error> {
        let mut clients = lock(&self.2.clients);
        if let Some(tls) = clients.get(&peer) {
            return Ok(tls.clone());
        }
        #[cfg(feature = "quic")]
        let tls = peer_quic::ClientTls::with_policy(
            &self.0.identity,
            &self.0.pins,
            peer,
            self.2.tls_policy,
        )?;
        #[cfg(not(feature = "quic"))]
        let tls = peer_security::client_config_with_policy(
            &self.0.identity,
            &self.0.pins,
            peer,
            self.2.tls_policy,
        )?;
        // Bound cached configurations across a long-lived device's pin history.
        if clients.len() >= 128 {
            clients.clear();
        }
        clients.insert(peer, tls.clone());
        Ok(tls)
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
        let identity = load_identity(&directory.join("identity"))?;
        let pins = PinStore::open(&directory.join("pins"))?;
        let config = TransportConfig::new(
            &identity,
            &pins,
            TlsPolicy::default(),
            #[cfg(feature = "quic")]
            peer_quic::Config::local(compact),
        )?;
        Ok(Self(
            Arc::new(State {
                compact,
                identity,
                pins,
                admissions: AsyncMutex::default(),
                epoch,
                dials: Mutex::default(),
            }),
            SocketRoute::default(),
            Arc::new(config),
        ))
    }

    /// Returns this scope's lease so callers can read its address and group credentials,
    /// observe loss, or explicitly close the OS network and report cleanup errors.
    #[must_use]
    pub fn wireless_lease(&self) -> Option<&dyn peer_platform::WirelessLease> {
        self.1.lease()
    }

    pub(crate) fn scoped(&self, route: SocketRoute) -> Self {
        Self(self.0.clone(), route, Arc::new(self.2.scoped()))
    }

    /// Checks whether a session uses this exact network scope.
    #[must_use]
    pub fn matches_route(&self, peer: &ConnectedPeer) -> bool {
        self.1.same_route(&peer.route)
    }

    /// Checks whether an existing authenticated session satisfies an explicit route and carrier.
    #[must_use]
    pub fn can_reuse(
        &self,
        session: &ConnectedPeer,
        peer: PeerId,
        policy: TransportPolicy,
    ) -> bool {
        session.peer_id() == peer
            && self.is_pinned(peer)
            && self.matches_route(session)
            && session.is_live()
            && match policy {
                TransportPolicy::Auto => true,
                TransportPolicy::QuicOnly => session.control_route().carrier == Carrier::Quic,
                TransportPolicy::TcpOnly => session.control_route().carrier == Carrier::Tcp,
            }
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

    /// Current pinned public IDs and whether each has BLE resumption material.
    #[must_use]
    pub fn paired_peers(&self) -> Vec<(PeerId, bool)> {
        self.0.pins.paired_peers()
    }

    /// Create a D1 page using current trust. A zero nonce requests a fresh random nonce.
    /// A directed hint carries the low nonce bits and a short tag or random filler.
    /// An optional target ID selects a local key and is never transmitted.
    ///
    /// # Errors
    /// Fails on invalid input, unavailable entropy or unusable pins.
    pub fn discovery_hint(
        &self,
        flags: u8,
        nonce: [u8; 4],
        page: usize,
        target: Option<(u16, Option<PeerId>)>,
    ) -> io::Result<peer_platform::D1Hint> {
        self.0
            .pins
            .discovery_hint(&self.0.identity, flags, nonce, page, target)
    }

    /// Return possible local matches only. Require Noise before trusting an identity.
    ///
    /// # Errors
    /// Fails when resumption material cannot be read.
    pub fn discovery_matches(&self, hint: peer_platform::D1Hint) -> io::Result<Vec<PeerId>> {
        self.0.pins.discovery_matches(&self.0.identity, hint)
    }

    pub(crate) fn bootstrap_identity(&self) -> (&Identity, &PinStore) {
        (&self.0.identity, &self.0.pins)
    }

    pub(crate) fn trust_epoch(&self) -> u64 {
        *self.0.epoch.borrow()
    }

    pub(crate) fn lan_source(&self) -> Option<std::net::IpAddr> {
        self.1.lan_source()
    }

    pub(crate) fn check_route(&self) -> io::Result<()> {
        self.1.check()
    }

    pub(crate) async fn with_bootstrap_admission<T>(
        &self,
        operation: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        let _admission = self.0.admissions.lock().await;
        self.1.check()?;
        operation()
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
            None,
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
        self.bind_host(address, None, true).await
    }

    pub(crate) async fn host_pinned(
        &self,
        address: SocketAddr,
        peer: PeerId,
        quic: bool,
    ) -> Result<Host, Error> {
        #[cfg(not(feature = "quic"))]
        let _ = quic;
        self.bind_host(
            address,
            Some(peer),
            #[cfg(feature = "quic")]
            quic,
        )
        .await
    }

    async fn bind_host(
        &self,
        address: SocketAddr,
        expected: Option<PeerId>,
        #[cfg(feature = "quic")] with_quic: bool,
    ) -> Result<Host, Error> {
        let listener = self.1.listen(address).await?;
        let address = listener.local_addr()?;
        let (incoming, accepted) =
            mpsc::channel(if self.0.compact { 4 } else { INCOMING_SESSIONS });
        let (shutdown, stop) = watch::channel(false);
        let (start, mut ready) = watch::channel(expected.is_none());
        self.1.watch(&shutdown);
        let pairing = Arc::new(Mutex::new(Invitations::default()));
        let tasks = self.clone();
        let invitations = pairing.clone();
        let mut listeners = Vec::with_capacity(2);
        #[cfg(feature = "quic")]
        let quic = if with_quic {
            match self
                .quic_endpoint(address, Some(self.2.quic_server.clone()))
                .await
            {
                Ok(endpoint) => Some(endpoint),
                Err(Error::Quic(peer_quic::Error::Io(_))) if expected.is_some() => {
                    self.check_route()?;
                    None
                }
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        #[cfg(feature = "quic")]
        let (quic_addr, quic_udp) = if let Some(endpoint) = quic {
            let address = endpoint.local_addr()?;
            let udp = endpoint.udp_report();
            let mut ready = ready.clone();
            let runtime = self.clone();
            let incoming = incoming.clone();
            let stop = stop.clone();
            listeners.push(tokio::spawn(async move {
                if ready.wait_for(|active| *active).await.is_ok() {
                    multipath::serve(runtime, endpoint, incoming, expected, stop).await;
                }
            }));
            (Some(address), Some(udp))
        } else {
            (None, None)
        };
        listeners.push(tokio::spawn(async move {
            if ready.wait_for(|active| *active).await.is_ok() {
                serve(tasks, listener, incoming, invitations, expected, stop).await;
            }
        }));
        Ok(Host {
            listeners,
            route: self.1.clone(),
            address,
            #[cfg(feature = "quic")]
            quic_addr,
            #[cfg(feature = "quic")]
            quic_udp,
            pairing,
            accepted,
            shutdown,
            start,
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

/// A handle for issuing and invalidating invitations on a running host.
#[derive(Clone)]
pub struct InvitationIssuer {
    pairing: Arc<Mutex<Invitations>>,
    shutdown: watch::Receiver<bool>,
}

impl InvitationIssuer {
    /// Opens a two-minute, single-attempt invitation. An in-flight invitation
    /// is invalidated when a new invitation replaces it.
    ///
    /// # Errors
    ///
    /// Returns an error if invitations are being opened too frequently or the
    /// operating system cannot provide randomness.
    pub fn open_invitation(&self) -> Result<Invitation, Error> {
        let mut invitations = lock(&self.pairing);
        if *self.shutdown.borrow() {
            return Err(Error::InvitationUnavailable);
        }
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
}

/// Listens for normal pinned sessions and explicitly authorized pairing.
pub struct Host {
    listeners: Vec<JoinHandle<()>>,
    route: SocketRoute,
    address: SocketAddr,
    #[cfg(feature = "quic")]
    quic_addr: Option<SocketAddr>,
    #[cfg(feature = "quic")]
    quic_udp: Option<peer_quic::UdpReport>,
    pairing: Arc<Mutex<Invitations>>,
    accepted: mpsc::Receiver<ConnectedPeer>,
    shutdown: watch::Sender<bool>,
    start: watch::Sender<bool>,
    discovery: Option<JoinHandle<()>>,
}

impl Host {
    pub(crate) async fn shutdown(mut self) -> io::Result<()> {
        self.shutdown.send_replace(true);
        // Release any pinned listener still waiting for admission. Its stop flag
        // is already set, so it cannot admit a new peer.
        self.activate();
        self.accepted.close();
        if let Some(task) = self.discovery.take() {
            task.abort();
            let _ = task.await;
        }
        let mut result = Ok(());
        for task in self.listeners.drain(..) {
            if let Err(error) = task.await {
                result = Err(io::Error::other(error));
            }
        }
        result
    }

    pub(crate) fn activate(&self) {
        self.start.send_replace(true);
    }

    pub(crate) fn matches_runtime(&self, runtime: &PeerRuntime) -> bool {
        self.route.same_route(&runtime.1.identity()) && !*self.shutdown.borrow()
    }

    /// The bound TCP address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Returns the bound UDP address for QUIC sessions, if enabled.
    #[cfg(feature = "quic")]
    #[must_use]
    pub fn quic_addr(&self) -> Option<SocketAddr> {
        self.quic_addr
    }

    /// Returns the selected UDP backend and applied socket settings for QUIC.
    #[cfg(feature = "quic")]
    #[must_use]
    pub fn quic_udp_report(&self) -> Option<peer_quic::UdpReport> {
        self.quic_udp
    }

    /// Kind of local interface on which this host listens.
    #[must_use]
    pub fn path_kind(&self) -> crate::PathKind {
        self.route.path_kind()
    }

    /// Returns a handle for managing pairing while the host accepts sessions.
    #[must_use]
    pub fn invitation_issuer(&self) -> InvitationIssuer {
        InvitationIssuer {
            pairing: self.pairing.clone(),
            shutdown: self.shutdown.subscribe(),
        }
    }

    /// Opens a two-minute, single-attempt invitation.
    ///
    /// # Errors
    /// Returns an error if the host has stopped, issuance is rate-limited,
    /// or the operating system cannot provide randomness.
    pub fn open_invitation(&self) -> Result<Invitation, Error> {
        self.invitation_issuer().open_invitation()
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

/// Carrier preference for a new pinned session.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum TransportPolicy {
    /// Prefer QUIC where available and use TCP when UDP cannot reach the peer.
    #[default]
    Auto,
    /// Require a direct QUIC connection.
    QuicOnly,
    /// Require a TCP connection.
    TcpOnly,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct DialKey {
    scope: usize,
    transport: usize,
    epoch: u64,
    peer: PeerId,
    address: SocketAddr,
    policy: TransportPolicy,
}

enum PinnedDial {
    Connected(ConnectedPeer),
    Yield,
}

type DialResult = Result<ConnectedPeer, Arc<Error>>;

struct Dial {
    result: watch::Sender<Option<DialResult>>,
    incoming: watch::Sender<IncomingDial>,
    tcp: AtomicBool,
}

enum IncomingDial {
    Idle,
    Admitting,
    Admitted(ConnectedPeer),
    OutboundWon,
}

struct IncomingAdmission(Arc<Dial>);

impl IncomingAdmission {
    fn offer(self, connected: ConnectedPeer) {
        self.0
            .incoming
            .send_replace(IncomingDial::Admitted(connected));
    }
}

impl Drop for IncomingAdmission {
    fn drop(&mut self) {
        self.0.incoming.send_if_modified(|state| {
            if matches!(state, IncomingDial::Admitting) {
                *state = IncomingDial::Idle;
                return true;
            }
            false
        });
    }
}

impl Dial {
    fn new(policy: TransportPolicy) -> Self {
        Self {
            result: watch::channel(None).0,
            incoming: watch::channel(IncomingDial::Idle).0,
            tcp: AtomicBool::new(!cfg!(feature = "quic") || policy == TransportPolicy::TcpOnly),
        }
    }

    fn reserve_incoming(self: Arc<Self>) -> Option<IncomingAdmission> {
        let reserved = self.incoming.send_if_modified(|state| {
            if matches!(state, IncomingDial::Idle) {
                *state = IncomingDial::Admitting;
                return true;
            }
            false
        });
        reserved.then(|| IncomingAdmission(self))
    }

    async fn admitted(&self) -> Result<ConnectedPeer, Error> {
        let mut incoming = self.incoming.subscribe();
        let state = incoming
            .wait_for(|state| matches!(state, IncomingDial::Admitted(_)))
            .await
            .map_err(|_| Error::Disconnected)?;
        if let IncomingDial::Admitted(peer) = &*state
            && peer.is_live()
        {
            return Ok(peer.clone());
        }
        Err(Error::Disconnected)
    }

    async fn finish(&self, outbound: Result<PinnedDial, Error>) -> Result<ConnectedPeer, Error> {
        let outbound = match outbound {
            Ok(PinnedDial::Yield) => return self.admitted().await,
            Ok(PinnedDial::Connected(peer)) => Ok(peer),
            Err(error) => Err(error),
        };
        let mut incoming = self.incoming.subscribe();
        loop {
            let mut winner = None;
            self.incoming.send_if_modified(|state| match state {
                IncomingDial::Idle | IncomingDial::OutboundWon => {
                    winner = Some(None);
                    *state = IncomingDial::OutboundWon;
                    true
                }
                IncomingDial::Admitted(peer) => {
                    winner = Some(Some(peer.clone()));
                    false
                }
                IncomingDial::Admitting => false,
            });
            match winner {
                Some(Some(peer)) => {
                    return peer.is_live().then_some(peer).ok_or(Error::Disconnected);
                }
                Some(None) => return outbound,
                None => {
                    // Inbound readiness can reach the remote peer before the
                    // local admission task publishes its ConnectedPeer.
                    incoming
                        .wait_for(|state| !matches!(state, IncomingDial::Admitting))
                        .await
                        .map_err(|_| Error::Disconnected)?;
                }
            }
        }
    }
}

impl PeerRuntime {
    fn inbound_dial(&self, peer: PeerId, carrier: Carrier) -> Option<Arc<Dial>> {
        let dials = lock(&self.0.dials);
        let epoch = *self.0.epoch.borrow();
        let transport = Arc::as_ptr(&self.2) as usize;
        dials
            .iter()
            .filter(|(key, _)| {
                key.scope == self.1.scope_id()
                    && key.peer == peer
                    && key.epoch == epoch
                    && key.transport == transport
            })
            .filter_map(|(key, attempt)| {
                let attempt = attempt.upgrade()?;
                (attempt.tcp.load(Ordering::Acquire) == (carrier == Carrier::Tcp)
                    && attempt.result.borrow().is_none()
                    && attempt.result.receiver_count() > 0)
                    .then_some((key.address, attempt))
            })
            .min_by_key(|(address, _)| *address)
            .map(|(_, attempt)| attempt)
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

    /// Opens a pinned connection with automatic carrier selection.
    ///
    /// # Errors
    ///
    /// Returns an error on timeout, trust failure, or a transport error.
    pub async fn connect(
        &self,
        endpoint: SocketAddr,
        peer: PeerId,
    ) -> Result<ConnectedPeer, Error> {
        self.connect_with_policy(endpoint, peer, TransportPolicy::Auto)
            .await
    }

    /// Opens a pinned connection using the requested carrier policy.
    ///
    /// # Errors
    ///
    /// Returns an error on timeout, trust failure, or a transport error.
    pub async fn connect_with_policy(
        &self,
        endpoint: SocketAddr,
        peer: PeerId,
        policy: TransportPolicy,
    ) -> Result<ConnectedPeer, Error> {
        let runtime = &self.runtime;
        runtime.1.check()?;
        let epoch = *runtime.0.epoch.borrow();
        if !runtime.is_pinned(peer) {
            return Err(Error::UntrustedPeer);
        }
        #[cfg(not(feature = "quic"))]
        if policy == TransportPolicy::QuicOnly {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "QUIC is disabled",
            )));
        }
        let endpoint = runtime.1.destination(endpoint)?;
        let key = DialKey {
            scope: runtime.1.scope_id(),
            transport: Arc::as_ptr(&runtime.2) as usize,
            epoch,
            peer,
            address: endpoint,
            policy,
        };
        let mut result = {
            let mut dials = lock(&runtime.0.dials);
            if let Some(dial) = dials
                .get(&key)
                .and_then(Weak::upgrade)
                .filter(|dial| dial.result.receiver_count() > 0)
            {
                dial.result.subscribe()
            } else {
                let dial = Arc::new(Dial::new(policy));
                let result = dial.result.subscribe();
                dials.insert(key, Arc::downgrade(&dial));
                let client = self.clone();
                tokio::spawn(async move {
                    let result = tokio::select! {
                        biased;
                        () = dial.result.closed() => None,
                        result = client.run_pinned_dial(key, &dial) => Some(result.map_err(Arc::new)),
                    };
                    let mut dials = lock(&client.runtime.0.dials);
                    if dials
                        .get(&key)
                        .is_some_and(|entry| entry.ptr_eq(&Arc::downgrade(&dial)))
                    {
                        dials.remove(&key);
                    }
                    if let Some(result) = result {
                        dial.result.send_replace(Some(result));
                    }
                });
                result
            }
        };
        let value = result
            .wait_for(Option::is_some)
            .await
            .map_err(|_| Error::Disconnected)?
            .clone()
            .ok_or(Error::Disconnected)?;
        drop(result);
        value.map_err(Error::from_dial)
    }

    async fn run_pinned_dial(&self, key: DialKey, dial: &Dial) -> Result<ConnectedPeer, Error> {
        let mut revoked = self.runtime.0.epoch.subscribe();
        let epoch = *revoked.borrow_and_update();
        if epoch != key.epoch {
            return Err(Error::UntrustedPeer);
        }
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        tokio::select! {
            biased;
            () = self.runtime.1.lost() => Err(Error::Disconnected),
            _ = revoked.changed() => Err(Error::UntrustedPeer),
            () = tokio::time::sleep_until(deadline) => Err(Error::Timeout),
            result = dial.admitted() => result,
            result = async {
                dial.finish(self.connect_preferred(key, dial, epoch).await).await
            } => result,
        }
    }

    async fn connect_preferred(
        &self,
        key: DialKey,
        dial: &Dial,
        epoch: u64,
    ) -> Result<PinnedDial, Error> {
        #[cfg(feature = "quic")]
        if key.policy != TransportPolicy::TcpOnly {
            let auth_deadline =
                (key.policy == TransportPolicy::Auto).then(|| Instant::now() + QUIC_AUTH_BUDGET);
            match multipath::connect_direct(
                &self.runtime,
                key.address,
                key.peer,
                epoch,
                auth_deadline,
            )
            .await
            {
                Err(Error::Quic(error))
                    if auth_deadline.is_some() && error.allows_tcp_fallback() => {}
                Err(Error::Quic(peer_quic::Error::SimultaneousDial)) => {
                    return Ok(PinnedDial::Yield);
                }
                result => return result.map(PinnedDial::Connected),
            }
        }
        dial.tcp.store(true, Ordering::Release);
        self.connect_pinned(key.address, key.peer, epoch).await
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
        self.connect_with_policy(endpoint, peer, TransportPolicy::QuicOnly)
            .await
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
    ) -> Result<PinnedDial, Error> {
        let runtime = &self.runtime;
        if !runtime.is_pinned(peer) {
            return Err(Error::UntrustedPeer);
        }
        let config = runtime.client_tls(peer)?;
        #[cfg(feature = "quic")]
        let config = config.tcp_config();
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
        if simultaneous_frame() == ready {
            return Ok(PinnedDial::Yield);
        }
        if ready_frame() != ready {
            return Err(Error::Protocol("expected authenticated server readiness"));
        }
        Ok(PinnedDial::Connected(session::spawn_with(
            peer,
            Role::Client,
            tls,
            cancellation,
            &runtime.1,
            #[cfg(feature = "quic")]
            multipath::PathSetup::TcpOnly,
        )))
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
        let mut tls = TlsConnector::from(config)
            .connect(server_name(), socket)
            .await?;
        let authenticated = pending.authenticate(tls.get_ref().1)?;
        let peer = authenticated.peer_id();
        send_pair(&mut tls, 7, &[]).await?;
        receive_pair::<0>(&mut tls, 8).await?;
        let cancellation = runtime.commit(epoch, authenticated, deadline, None).await?;
        Ok(session::spawn_with(
            peer,
            Role::Client,
            tls,
            cancellation,
            &runtime.1,
            #[cfg(feature = "quic")]
            multipath::PathSetup::TcpOnly,
        ))
    }
}

async fn serve(
    runtime: PeerRuntime,
    listener: TcpListener,
    incoming: mpsc::Sender<ConnectedPeer>,
    pairing: Arc<Mutex<Invitations>>,
    expected: Option<PeerId>,
    mut stop: watch::Receiver<bool>,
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
                result = timeout_at(deadline, accept(&runtime, epoch, socket, &pairing, expected, deadline)) => result,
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
    expected: Option<PeerId>,
    deadline: Instant,
) -> Result<ConnectedPeer, Error> {
    socket.set_nodelay(true)?;
    let mut mode = [0; 5];
    socket.read_exact(&mut mode).await?;
    match &mode {
        NORMAL => accept_pinned(runtime, epoch, socket, expected).await,
        PAIR if expected.is_none() => {
            let invite = lock(pairing).take()?;
            let deadline = deadline.min(invite.expires);
            timeout_at(
                deadline,
                accept_pairing(runtime, epoch, socket, pairing.clone(), invite, deadline),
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
    expected: Option<PeerId>,
) -> Result<ConnectedPeer, Error> {
    let mut tls = runtime.2.tcp_server.accept(socket).await?;
    let peer = authenticated_peer(tls.get_ref().1)?;
    if expected.is_some_and(|expected| expected != peer) {
        return Err(Error::UntrustedPeer);
    }
    let cancellation = runtime.admit(epoch, peer).await?;
    let attempt = match runtime.inbound_dial(peer, Carrier::Tcp) {
        Some(_) if runtime.peer_id() < peer => {
            tls.write_all(&simultaneous_frame()).await?;
            tls.flush().await?;
            return Err(Error::Disconnected);
        }
        Some(attempt) => Some(attempt.reserve_incoming().ok_or(Error::Disconnected)?),
        None => None,
    };
    tls.write_all(&ready_frame()).await?;
    tls.flush().await?;
    let connected = session::spawn_with(
        peer,
        Role::Server,
        tls,
        cancellation,
        &runtime.1,
        #[cfg(feature = "quic")]
        multipath::PathSetup::TcpOnly,
    );
    if let Some(attempt) = attempt {
        attempt.offer(connected.clone());
    }
    Ok(connected)
}

async fn accept_pairing(
    runtime: &PeerRuntime,
    epoch: u64,
    mut socket: TcpStream,
    invites: Arc<Mutex<Invitations>>,
    invite: Invitation,
    deadline: Instant,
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
        multipath::PathSetup::TcpOnly,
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

fn simultaneous_frame() -> Vec<u8> {
    peer_proto::Frame::new(peer_proto::MessageType::Ping, 0, Vec::new())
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
    use tokio::time::timeout;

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
