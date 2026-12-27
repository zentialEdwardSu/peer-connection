//! An authenticated V5 pipe carries a replaceable path. Application frames are
//! decoded exactly once by the persistent inner session, even across QUIC/TCP.
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use peer_core::{LinkRoute, Role};
use peer_platform::{
    BleRole, LocalInterfaceLease, PathKind,
    bluetooth::{BluetoothAddress, RfcommEndpoint, RfcommProvider, RfcommService},
};
use ring::{digest, hmac};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{mpsc, watch},
    task::JoinSet,
    time::{sleep, timeout},
};

use super::{
    ConnectedPeer, Error, Host, PeerId, PeerRuntime, SocketRoute, TransportPolicy,
    rfcomm::BluetoothHost,
};
use crate::{
    Event, Pipe,
    bootstrap::HandoffSession,
    continuity::{self, Controller, PathState},
    session,
};

const SERVICE: &str = "peer.session/1";
const MAGIC: &[u8; 4] = b"PCM1";
const JOIN: &[u8; 4] = b"PCJ1";
const MAX_EXTRA: usize = 8;
const ADDR_START: usize = 55 + MAX_EXTRA * 7;
const HELLO_SIZE: usize = ADDR_START + 6;
const HANDSHAKE: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_millis(300);
const UPGRADE: Duration = Duration::from_secs(5);
const TCP: u8 = 1;
const QUIC: u8 = 2;
const RFCOMM: u8 = 4;
const IP: u8 = if cfg!(feature = "quic") {
    TCP | QUIC
} else {
    TCP
};

/// Extra routes authorized for logical sessions. A route is considered only
/// when the peer also advertises it over an authenticated channel.
#[derive(Clone)]
pub struct SessionPaths {
    automatic_bluetooth: bool,
    interfaces: Vec<(Arc<dyn LocalInterfaceLease>, RemoteIp)>,
    bluetooth: Option<(
        Arc<dyn RfcommProvider>,
        RfcommService,
        Option<RfcommEndpoint>,
    )>,
    recovery: Duration,
}

#[derive(Clone, Copy)]
enum RemoteIp {
    Exact(Ipv4Addr),
    PickerLan { local: Ipv4Addr, mask: u32 },
}

impl RemoteIp {
    fn allows(self, peer: Ipv4Addr) -> bool {
        match self {
            Self::Exact(allowed) => peer == allowed,
            Self::PickerLan { local, mask } => {
                let addr = u32::from(peer);
                peer != local
                    && !peer.is_multicast()
                    && !peer.is_unspecified()
                    && !peer.is_broadcast()
                    && (addr ^ u32::from(local)) & mask == 0
                    && (mask == u32::MAX - 1 || (addr & !mask != 0 && addr & !mask != !mask))
            }
        }
    }
}

pub(super) type Options = SessionPaths;

impl Default for SessionPaths {
    fn default() -> Self {
        Self {
            automatic_bluetooth: true,
            interfaces: Vec::new(),
            bluetooth: None,
            recovery: Duration::from_secs(30),
        }
    }
}

impl SessionPaths {
    /// Permit a second already authorized IP interface (including Wi-Fi Direct).
    /// The peer address must match the peer's advertised listener on that interface.
    ///
    /// # Errors
    /// Rejects unsupported interfaces, invalid endpoints and excessive route counts.
    pub fn with_interface(
        mut self,
        interface: Arc<dyn LocalInterfaceLease>,
        peer: Ipv4Addr,
    ) -> io::Result<Self> {
        if self.interfaces.len() >= MAX_EXTRA
            || !interface.local_addr().is_ipv4()
            || peer.is_unspecified()
            || peer.is_multicast()
            || peer.is_broadcast()
            || interface.path_kind() == PathKind::Bluetooth
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.interfaces.push((interface, RemoteIp::Exact(peer)));
        Ok(self)
    }

    /// Allow a secure Bluetooth service. Dial a configured, authorized Classic
    /// endpoint or a bonded device the authenticated peer advertises.
    #[must_use]
    pub fn with_bluetooth(
        mut self,
        provider: Arc<dyn RfcommProvider>,
        service: RfcommService,
        remote: Option<RfcommEndpoint>,
    ) -> Self {
        self.bluetooth = Some((provider, service, remote));
        self.automatic_bluetooth = false;
        self
    }

    /// Disable Classic data paths independently of the BLE discovery switch.
    #[must_use]
    pub fn without_bluetooth(mut self) -> Self {
        self.bluetooth = None;
        self.automatic_bluetooth = false;
        self
    }

    /// Set the maximum time without an active path (up to five minutes).
    #[must_use]
    pub fn with_recovery_timeout(mut self, duration: Duration) -> Self {
        self.recovery = duration.clamp(Duration::from_millis(1), Duration::from_secs(300));
        self
    }
}

impl PeerRuntime {
    /// A direct Wi-Fi handoff can return to the picker's authorized LAN.
    /// A narrower explicit peer allow-list always takes precedence.
    pub(crate) fn with_picker_lan(
        &self,
        interface: Arc<dyn LocalInterfaceLease>,
        prefix: u8,
    ) -> Self {
        let IpAddr::V4(local) = interface.local_addr() else {
            return self.clone();
        };
        let mut paths = self.2.mobile.clone();
        if !(1..=31).contains(&prefix)
            || interface.path_kind() != PathKind::Lan
            || local.is_unspecified()
            || local.is_broadcast()
            || local.is_multicast()
            || interface.is_lost()
            || paths.interfaces.len() >= MAX_EXTRA
            || paths.interfaces.iter().any(|(other, _)| {
                other.local_addr() == interface.local_addr()
                    && other.interface_index() == interface.interface_index()
            })
        {
            return self.clone();
        }
        let mask = u32::MAX << (32 - prefix);
        paths
            .interfaces
            .push((interface, RemoteIp::PickerLan { local, mask }));
        self.with_session_paths(paths)
    }

    pub(crate) fn with_default_rfcomm(&self, provider: Option<Arc<dyn RfcommProvider>>) -> Self {
        if self.2.mobile.automatic_bluetooth
            && let Some(provider) = provider
        {
            self.with_session_paths(self.2.mobile.clone().with_bluetooth(
                provider,
                peer_platform::bluetooth::DEFAULT_SERVICE,
                None,
            ))
        } else {
            self.clone()
        }
    }

    /// Customize the paths and recovery deadline of subsequent logical sessions.
    /// Nearby connections negotiate and recover automatically with the defaults.
    #[must_use]
    pub fn with_session_paths(&self, paths: SessionPaths) -> Self {
        let mut config = self.2.scoped();
        config.mobile = paths;
        Self(self.0.clone(), self.1.clone(), Arc::new(config))
    }

    /// Promote a fresh, exclusively owned authenticated connection to a logical
    /// session. Both sides must explicitly support this extension. Supply the
    /// original IP endpoint for automatic redial, or None for Bluetooth.
    ///
    /// # Errors
    /// Fails if the peer does not confirm the same session or trust was withdrawn.
    pub async fn start_session(
        &self,
        peer: ConnectedPeer,
        remote: Option<SocketAddr>,
    ) -> Result<HandoffSession, Error> {
        if peer
            .binding
            .as_ref()
            .is_none_or(|(_, owner)| !owner.matches(self))
        {
            return Err(Error::UntrustedPeer);
        }
        if !peer.claim_for_promotion() {
            return Err(Error::Protocol(
                "session promotion requires exclusive ownership",
            ));
        }
        self.promote_nearby(peer, None, BleRole::Central, &[], remote)
            .await
    }

    /// Respond to a matching `start_session`. Listeners are dedicated to this
    /// session, to allow replacement paths without a second application accept.
    ///
    /// # Errors
    /// Fails if identity, channel binding or protocol negotiation fails.
    pub async fn accept_session(
        &self,
        peer: ConnectedPeer,
        host: Option<Host>,
        bluetooth: Option<BluetoothHost>,
    ) -> Result<HandoffSession, Error> {
        if peer
            .binding
            .as_ref()
            .is_none_or(|(_, owner)| !owner.matches(self))
        {
            return Err(Error::UntrustedPeer);
        }
        if !peer.claim_for_promotion() {
            return Err(Error::Protocol(
                "session promotion requires exclusive ownership",
            ));
        }
        self.promote(peer, Side::Server(host, bluetooth), &[]).await
    }

    pub(crate) async fn promote_nearby(
        &self,
        peer: ConnectedPeer,
        host: Option<Host>,
        role: BleRole,
        binding: &[u8],
        remote: Option<SocketAddr>,
    ) -> Result<HandoffSession, Error> {
        if self.is_temporary() {
            // Keep the physical connection only. Replacing a lost path would
            // extend consent past the lifetime of the original invitation.
            if !self.is_pinned(peer.peer_id()) || !self.matches_route(&peer) {
                return Err(Error::UntrustedPeer);
            }
            if let Some(host) = host {
                host.shutdown().await?;
            }
            let session = peer.clone();
            let cleanup = tokio::spawn(async move {
                session.wait_closed().await;
                Ok(())
            });
            return Ok(HandoffSession::managed(peer, role, cleanup, None));
        }
        let side = match role {
            BleRole::Central => Side::Client(remote),
            BleRole::Peripheral => Side::Server(host, None),
        };
        Box::pin(self.promote(peer, side, binding)).await
    }

    async fn promote(
        &self,
        peer: ConnectedPeer,
        side: Side,
        binding: &[u8],
    ) -> Result<HandoffSession, Error> {
        let id = peer.peer_id();
        let epoch = self.trust_epoch();
        let role = side.role();
        let initial = (peer.path_kind(), peer.control_route());
        let (shared, owner) = peer
            .binding
            .as_ref()
            .ok_or(Error::Protocol("missing channel binding"))?;
        if !owner.matches(self) || !self.is_pinned(id) {
            return Err(Error::UntrustedPeer);
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, shared.as_ref());
        let (path, work) = timeout(HANDSHAKE, async {
            let mut path = Tunnel::open(peer, role).await?;
            let mut work = Work::prepare(self, id, side).await?;
            work.negotiate(self, &mut path.pipe, &key, binding).await?;
            Ok::<_, Error>((path, work))
        })
        .await
        .map_err(|_| Error::Timeout)??;
        // A physical lease owns only its own connection. Revocation still
        // closes every session sharing this identity, including while suspended.
        let detached = self.scoped(SocketRoute::default());
        let cancellation = detached.admit(epoch, id).await?;
        let (stream, controller) = continuity::start(path, 0, self.2.mobile.recovery);
        let (route, current) = watch::channel(initial);
        let logical = session::spawn_with(
            id,
            role,
            stream,
            cancellation,
            &detached.1,
            detached.0.compact,
            #[cfg(feature = "quic")]
            super::multipath::PathSetup::TcpOnly,
        );
        logical.track_route(current);
        let session = logical.clone();
        let supervisor = Supervisor {
            id,
            controller,
            key,
            route,
        };
        let (single_path, mut restricted) = watch::channel(false);
        let cleanup = tokio::spawn(async move {
            let mut listeners = JoinSet::new();
            let stop_recovery = tokio::select! {
                biased;
                Ok(_) = restricted.wait_for(|fixed| *fixed) => true,
                () = session.wait_closed() => false,
                () = supervisor.run(work, &mut listeners) => false,
            };
            if stop_recovery {
                // Dropping the supervisor future cancels pending dials. Stop
                // replacement listeners too, but leave the current path alive.
                listeners.shutdown().await;
                let mut state = supervisor.controller.subscribe();
                tokio::select! {
                    _ = state.wait_for(|status| !matches!(status, PathState::Active(_))) => {},
                    () = session.wait_closed() => {},
                }
            }
            supervisor.controller.shutdown();
            listeners.shutdown().await;
            supervisor.controller.wait_closed().await;
            Ok(())
        });
        let role = if role == Role::Client {
            BleRole::Central
        } else {
            BleRole::Peripheral
        };
        Ok(HandoffSession::managed(
            logical,
            role,
            cleanup,
            Some(single_path),
        ))
    }
}

enum Side {
    Client(Option<SocketAddr>),
    Server(Option<Host>, Option<BluetoothHost>),
}

impl Side {
    fn role(&self) -> Role {
        match self {
            Self::Client(_) => Role::Client,
            Self::Server(..) => Role::Server,
        }
    }
}

struct Tunnel {
    peer: ConnectedPeer,
    pipe: Pipe,
}

impl Tunnel {
    async fn open(peer: ConnectedPeer, role: Role) -> Result<Self, Error> {
        let pipe = match role {
            Role::Client => peer.open_pipe(SERVICE).await?,
            Role::Server => match peer.next_event().await {
                Some(Event::Pipe(offer)) if offer.name() == SERVICE => offer.accept().await?,
                _ => return Err(Error::Protocol("missing logical session request")),
            },
        };
        Ok(Self { peer, pipe })
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.peer.close();
    }
}

impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_read(cx, dst)
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}

enum Dial {
    Ip(PeerRuntime, SocketAddr, TransportPolicy),
    Bluetooth(PeerRuntime, Arc<dyn RfcommProvider>, RfcommEndpoint),
}

fn priority(kind: PathKind) -> u8 {
    match kind {
        PathKind::Lan | PathKind::Usb => 0,
        PathKind::DirectWifi | PathKind::Hotspot => 1,
        PathKind::Bluetooth => 2,
    }
}

impl Dial {
    fn rank(&self) -> u8 {
        match self {
            Self::Ip(rt, ..) => priority(rt.1.path_kind()),
            Self::Bluetooth(..) => priority(PathKind::Bluetooth),
        }
    }

    async fn connect(&self, id: PeerId) -> Result<ConnectedPeer, Error> {
        match self {
            Self::Ip(rt, addr, policy) => rt.client().connect_with_policy(*addr, id, *policy).await,
            Self::Bluetooth(rt, provider, endpoint) => {
                if let Some((_, _, None)) = &rt.2.mobile.bluetooth
                    && !timeout(Duration::from_secs(1), provider.is_bonded(endpoint.address))
                        .await
                        .is_ok_and(|result| matches!(result, Ok(true)))
                {
                    return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
                }
                rt.client()
                    .connect_bluetooth(provider.as_ref(), *endpoint, id)
                    .await
            }
        }
    }
}

enum Work {
    Dial {
        primary: Option<SocketAddr>,
        candidates: Vec<Dial>,
    },
    Listen {
        primary: Option<Host>,
        extra: Vec<Host>,
        bluetooth: Option<BluetoothHost>,
    },
}

fn ip_flags(host: &Host) -> u8 {
    #[cfg(feature = "quic")]
    if host.quic_addr().is_some() {
        return IP;
    }
    #[cfg(not(feature = "quic"))]
    let _ = host;
    TCP
}

fn policy(flags: u8) -> TransportPolicy {
    if flags & IP & QUIC != 0 {
        TransportPolicy::Auto
    } else {
        TransportPolicy::TcpOnly
    }
}

impl Work {
    async fn prepare(rt: &PeerRuntime, peer: PeerId, side: Side) -> Result<Self, Error> {
        let (primary, mut bluetooth) = match side {
            Side::Client(primary) => {
                return Ok(Self::Dial {
                    primary,
                    candidates: vec![],
                });
            }
            Side::Server(host, bluetooth) => (host, bluetooth),
        };
        if let Some(host) = &primary {
            if !host.matches_runtime(rt) {
                return Err(Error::Protocol(
                    "session listener belongs to a different route",
                ));
            }
            host.close_invitation();
        }
        if bluetooth.is_none()
            && let Some((provider, service, _)) = &rt.2.mobile.bluetooth
        {
            bluetooth = timeout(
                Duration::from_secs(2),
                rt.host_bluetooth(provider.as_ref(), *service),
            )
            .await
            .ok()
            .and_then(Result::ok);
        }
        if let Some(bt) = &bluetooth {
            if !bt.runtime.owner().matches(rt) {
                return Err(Error::UntrustedPeer);
            }
            bt.close_invitation();
        }
        let mut extra = Vec::new();
        for (interface, _) in &rt.2.mobile.interfaces {
            if let Ok(scoped) = rt.on_local_interface(interface.clone()) {
                let local = SocketAddr::new(interface.local_addr(), 0);
                let host = match scoped.host_pinned(local, peer, true).await {
                    Ok(host) => Ok(host),
                    Err(_) => scoped.host_pinned(local, peer, false).await,
                };
                if let Ok(host) = host {
                    host.activate();
                    extra.push(host);
                }
            }
        }
        Ok(Self::Listen {
            primary,
            extra,
            bluetooth,
        })
    }

    fn hello(&self, rt: &PeerRuntime, binding: &[u8]) -> Result<[u8; HELLO_SIZE], Error> {
        let mut hello = [0_u8; HELLO_SIZE];
        hello[..4].copy_from_slice(MAGIC);
        hello[4..36].copy_from_slice(digest::digest(&digest::SHA256, binding).as_ref());
        match self {
            Self::Listen {
                primary,
                extra,
                bluetooth,
            } => {
                hello[36] = 1;
                if let Some(host) = primary {
                    hello[37] = ip_flags(host);
                }
                if let Some(host) = bluetooth {
                    hello[37] |= RFCOMM;
                    hello[38..54].copy_from_slice(&host.listener.service());
                    if let Some(endpoint) = host.endpoint() {
                        hello[ADDR_START..].copy_from_slice(&endpoint.address.bytes());
                    }
                }
                hello[54] = u8::try_from(extra.len()).expect("bounded interface list");
                for (host, slot) in extra
                    .iter()
                    .zip(hello[55..ADDR_START].as_chunks_mut::<7>().0)
                {
                    let SocketAddr::V4(addr) = host.local_addr() else {
                        return Err(Error::Protocol("IPv4 listener required"));
                    };
                    slot[..4].copy_from_slice(&addr.ip().octets());
                    slot[4..6].copy_from_slice(&addr.port().to_be_bytes());
                    slot[6] = ip_flags(host);
                }
            }
            Self::Dial { .. } => {
                hello[37] = IP;
                if let Some((_, service, _)) = &rt.2.mobile.bluetooth {
                    hello[37] |= RFCOMM;
                    hello[38..54].copy_from_slice(service);
                }
            }
        }
        Ok(hello)
    }

    async fn negotiate(
        &mut self,
        rt: &PeerRuntime,
        pipe: &mut Pipe,
        key: &hmac::Key,
        binding: &[u8],
    ) -> Result<(), Error> {
        let hello = self.hello(rt, binding)?;
        pipe.write_all(&hello).await?;
        pipe.flush().await?;
        let mut other = [0; HELLO_SIZE];
        pipe.read_exact(&mut other).await?;
        if other[..36] != hello[..36]
            || other[36] != 1 - hello[36]
            || other[37] & !(TCP | QUIC | RFCOMM) != 0
            || usize::from(other[54]) > MAX_EXTRA
            || other[36] == 0 && other[54..].iter().any(|byte| *byte != 0)
            || other[55 + usize::from(other[54]) * 7..ADDR_START]
                .iter()
                .any(|byte| *byte != 0)
            || other[37] & RFCOMM == 0
                && (other[38..54] != [0; 16] || other[ADDR_START..] != [0; 6])
        {
            return Err(Error::Protocol(
                "logical session discovery binding or version mismatch",
            ));
        }
        confirm(pipe, key, &hello, &other).await?;
        let common = hello[37] & other[37];
        let bt = common & RFCOMM != 0 && hello[38..54] == other[38..54];
        match self {
            Self::Dial {
                primary,
                candidates,
            } => {
                if let Some(addr) = primary
                    && common & TCP != 0
                {
                    candidates.push(Dial::Ip(rt.clone(), *addr, policy(common)));
                }
                for slot in other[55..ADDR_START]
                    .as_chunks::<7>()
                    .0
                    .iter()
                    .take(usize::from(other[54]))
                {
                    let addr = Ipv4Addr::new(slot[0], slot[1], slot[2], slot[3]);
                    let port = u16::from_be_bytes([slot[4], slot[5]]);
                    if port == 0 || slot[6] & TCP == 0 || slot[6] & !(TCP | QUIC) != 0 {
                        return Err(Error::Protocol("invalid session path"));
                    }
                    for (interface, permitted) in &rt.2.mobile.interfaces {
                        if permitted.allows(addr)
                            && let Ok(scoped) = rt.on_local_interface(interface.clone())
                        {
                            candidates.push(Dial::Ip(
                                scoped,
                                SocketAddr::new(addr.into(), port),
                                policy(slot[6]),
                            ));
                        }
                    }
                }
                if bt && let Some(dial) = bluetooth_dial(rt, &other) {
                    candidates.push(dial);
                }
                candidates.sort_by_key(Dial::rank);
            }
            Self::Listen { bluetooth, .. } => {
                if !bt {
                    *bluetooth = None;
                }
            }
        }
        Ok(())
    }
}

fn bluetooth_dial(rt: &PeerRuntime, hello: &[u8; HELLO_SIZE]) -> Option<Dial> {
    let (provider, service, configured) = rt.2.mobile.bluetooth.as_ref()?;
    let advertised = BluetoothAddress::new(hello[ADDR_START..].try_into().ok()?).ok();
    let endpoint = match configured {
        Some(endpoint)
            if endpoint.service == *service
                && advertised.is_none_or(|addr| addr == endpoint.address) =>
        {
            *endpoint
        }
        Some(_) => return None,
        // Check current Classic bond state immediately before *each* automatic dial.
        None => RfcommEndpoint {
            address: advertised?,
            service: *service,
        },
    };
    Some(Dial::Bluetooth(rt.clone(), provider.clone(), endpoint))
}

async fn confirm(
    pipe: &mut Pipe,
    key: &hmac::Key,
    local: &[u8],
    remote: &[u8],
) -> Result<(), Error> {
    let tag = hmac::sign(key, &[local, remote].concat());
    pipe.write_all(tag.as_ref()).await?;
    pipe.flush().await?;
    let mut received = [0; 32];
    pipe.read_exact(&mut received).await?;
    hmac::verify(key, &[remote, local].concat(), &received).map_err(|_| Error::UntrustedPeer)
}

#[derive(Clone)]
struct Supervisor {
    id: PeerId,
    controller: Controller,
    key: hmac::Key,
    route: watch::Sender<(PathKind, LinkRoute)>,
}

impl Supervisor {
    async fn run(&self, work: Work, tasks: &mut JoinSet<()>) {
        match work {
            Work::Dial { mut candidates, .. } => self.redial(&mut candidates).await,
            Work::Listen {
                primary,
                extra,
                bluetooth,
            } => {
                let (tx, mut rx) = mpsc::channel(4);
                for mut host in primary.into_iter().chain(extra) {
                    let tx = tx.clone();
                    tasks.spawn(async move {
                        while let Some(peer) = host.accept().await {
                            if tx.send(peer).await.is_err() {
                                break;
                            }
                        }
                    });
                }
                if let Some(mut host) = bluetooth {
                    let tx = tx.clone();
                    tasks.spawn(async move {
                        loop {
                            match host.accept().await {
                                Ok(peer) => {
                                    if tx.send(peer).await.is_err() {
                                        break;
                                    }
                                }
                                Err(_) => sleep(RETRY).await,
                            }
                        }
                    });
                }
                // No remaining listener does not end the healthy original stream.
                drop(tx);
                let mut pending = JoinSet::new();
                loop {
                    tokio::select! {
                        Some(_) = pending.join_next(), if !pending.is_empty() => (),
                        peer = rx.recv(), if pending.len() < 4 => {
                            let Some(peer) = peer else { break };
                            if peer.peer_id() != self.id {
                                peer.request_close();
                                continue;
                            }
                            let supervisor = self.clone();
                            pending.spawn(async move {
                                let _ = timeout(HANDSHAKE, supervisor.replace(peer, None)).await;
                            });
                        }
                    }
                }
                while pending.join_next().await.is_some() {}
                self.controller.wait_closed().await;
            }
        }
    }

    async fn redial(&self, candidates: &mut Vec<Dial>) {
        let mut state = self.controller.subscribe();
        let mut generation = 0_u64;
        loop {
            let snapshot = *state.borrow_and_update();
            let ceiling = match snapshot {
                PathState::Closed => return,
                PathState::Active(_) => {
                    tokio::select! {
                        changed = state.changed() => {
                            if changed.is_err() { return; }
                            continue;
                        }
                        () = sleep(UPGRADE) => {}
                    }
                    priority(self.route.borrow().0)
                }
                PathState::Recovering(floor) => {
                    generation = generation.max(floor);
                    u8::MAX
                }
            };
            for (index, candidate) in candidates
                .iter()
                .take_while(|c| c.rank() < ceiling)
                .enumerate()
            {
                if state.has_changed().unwrap_or(true) {
                    break;
                }
                let Some(next) = generation.checked_add(1) else {
                    return;
                };
                generation = next;
                let attempt = async {
                    let peer = candidate.connect(self.id).await?;
                    self.replace(peer, Some(generation)).await
                };
                match timeout(HANDSHAKE, attempt).await {
                    Ok(Ok(())) => break,
                    Ok(Err(error)) if authentication_failed(&error) => {
                        if matches!(snapshot, PathState::Recovering(_)) {
                            return;
                        }
                        // A failed optional upgrade cannot evict a working path.
                        candidates.remove(index);
                        break;
                    }
                    _ => {}
                }
            }
            if matches!(snapshot, PathState::Recovering(_)) {
                sleep(RETRY).await;
            }
        }
    }

    async fn replace(&self, peer: ConnectedPeer, proposal: Option<u64>) -> Result<(), Error> {
        if peer.peer_id() != self.id {
            return Err(Error::UntrustedPeer);
        }
        let binding = *peer.binding.as_ref().ok_or(Error::UntrustedPeer)?.0;
        let role = if proposal.is_some() {
            Role::Client
        } else {
            Role::Server
        };
        let mut link = peer.control_route();
        let kind = peer.path_kind();
        let mut tunnel = Tunnel::open(peer, role).await?;
        let pipe = &mut tunnel.pipe;
        let generation = if let Some(generation) = proposal {
            pipe.write_all(JOIN).await?;
            pipe.write_u64(generation).await?;
            pipe.flush().await?;
            generation
        } else {
            let mut header = [0; 4];
            pipe.read_exact(&mut header).await?;
            if &header != JOIN {
                return Err(Error::Protocol("invalid path join"));
            }
            pipe.read_u64().await?
        };
        let message = |dir| [JOIN.as_slice(), &[dir], &generation.to_be_bytes(), &binding].concat();
        let client = u8::from(proposal.is_some());
        confirm(pipe, &self.key, &message(client), &message(1 - client)).await?;
        self.controller.attach(generation, tunnel).await?;
        link.identity.generation = generation;
        self.route.send_if_modified(|current| {
            if *self.controller.subscribe().borrow() != PathState::Active(generation) {
                return false;
            }
            *current = (kind, link);
            true
        });
        Ok(())
    }
}

fn authentication_failed(error: &Error) -> bool {
    match error.root_cause() {
        Error::UntrustedPeer | Error::Security(_) => true,
        #[cfg(feature = "quic")]
        Error::Quic(peer_quic::Error::Authentication) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_lan_upgrade_stays_on_the_authorized_subnet() {
        let local = Ipv4Addr::new(192, 168, 1, 25);
        let allowed = RemoteIp::PickerLan {
            local,
            mask: 0xffff_ff00,
        };
        assert!(allowed.allows(Ipv4Addr::new(192, 168, 1, 26)));
        assert!(!allowed.allows(local));
        assert!(!allowed.allows(Ipv4Addr::new(192, 168, 1, 0)));
        assert!(!allowed.allows(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(!allowed.allows(Ipv4Addr::new(192, 168, 2, 26)));
        let point_to_point = RemoteIp::PickerLan {
            local,
            mask: 0xffff_fffe,
        };
        assert!(point_to_point.allows(Ipv4Addr::new(192, 168, 1, 24)));
        assert!(!point_to_point.allows(Ipv4Addr::new(192, 168, 1, 26)));
    }
}
