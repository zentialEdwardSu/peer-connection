use std::{
    cell::Cell,
    io,
    net::{SocketAddr, SocketAddrV4},
    sync::Arc,
    time::{Duration, Instant},
};

use peer_platform::{
    BleDriver, BleGeneration, BleRole, LocalInterfaceLease, SelectedBle, WirelessDriver,
};
use peer_proto::bootstrap::{BootstrapRequest, Record, RecordKind};
use peer_security::bootstrap::SpakeExchange;

use crate::{Carrier, ConnectedPeer, Error, PathKind, PeerId, PeerRuntime};

use super::{
    super::{
        ble::RecordLink,
        handoff::{LanScope, TrustSnapshot, VerificationSession},
        pair,
    },
    AssociatedTransport, BleAttempt, BleExchange, BleSetup, FirstPair, HandshakeRole, Listener,
    Mtu, P2p, P2pClientMode, Promotion, REQUEST, SecureBootstrap, SpakeInvitation,
    associate_transport, auth, cancellable, check_lan_request, invalid, lan_exchange,
    noise_with_peer, p2p, pair_request,
};

const FIRST_RECORD_BUDGET: Duration = Duration::from_secs(5);
const INVITATION_BUDGET: Duration = Duration::from_secs(60);
const LAN_EXCHANGE_BUDGET: Duration = Duration::from_secs(15);
const ADVERTISES_PAIR: u8 = 1 << 2;
const ADVERTISES_RESUME: u8 = 1 << 3;

/// A callback that supplies one invitation after both SPAKE2 Hello records are exchanged.
/// The arguments give its deadline and a live cancellation check. The callback runs on the
/// calling thread and must return by the deadline or when cancelled.
pub type InvitationProvider<'a> =
    Box<dyn FnOnce(Instant, &dyn Fn() -> bool) -> io::Result<SpakeInvitation> + Send + 'a>;

/// How to supply a single-use SPAKE2 invitation for this handoff.
pub enum Invitation<'a> {
    /// An existing invitation obtained privately before starting BLE.
    Ready(SpakeInvitation),
    /// Obtain input or generate and display an invitation after the Hello exchange.
    Deferred(InvitationProvider<'a>),
}

impl Invitation<'_> {
    fn acquire(
        self,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<SpakeInvitation> {
        let check = || {
            if cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok::<_, io::Error>(())
        };
        check()?;
        let invitation = match self {
            Self::Ready(invitation) => invitation,
            Self::Deferred(provide) => provide(deadline, cancelled)
                .map_err(|error| io::Error::new(error.kind(), "pairing invitation unavailable"))?,
        };
        check()?;
        Ok(invitation)
    }
}

/// Authentication authorized for the selected link.
pub enum HandoffAuthentication<'a> {
    /// First pair using this private invitation.
    Pair(Invitation<'a>),
    /// Resume with one explicitly selected pin.
    Resume(PeerId),
    /// Accept an inbound handshake and authenticate its actual remote identity.
    Incoming {
        /// Enable first pairing only when an invitation is available. Resumption never invokes it.
        invitation: Option<Invitation<'a>>,
    },
}

/// Radio ownership for a live handoff attempt.
pub enum HandoffBle<'a> {
    /// Take over one candidate or incoming link from discovery.
    Selected(SelectedBle),
    /// Start one confirmed-stop legacy radio activity on a fresh generation.
    Direct {
        /// Selected platform radio driver.
        ble: &'a dyn BleDriver,
        /// Fresh generation on this driver.
        generation: BleGeneration,
        /// Maximum record framing MTU to use during the secure exchange.
        mtu: Mtu,
    },
}

struct BleSelection<'a> {
    ble: &'a dyn BleDriver,
    generation: BleGeneration,
    mtu: Mtu,
    capabilities: u8,
    selected: bool,
}

impl HandoffBle<'_> {
    fn for_route(
        &self,
        runtime: &PeerRuntime,
        role: BleRole,
        is_p2p: bool,
        authentication: &HandoffAuthentication<'_>,
    ) -> Result<BleSelection<'_>, Error> {
        match self {
            Self::Selected(ble) => {
                let hint = ble.hint();
                if ble.role() != role || hint.is_p2p() != is_p2p {
                    return Err(Error::Protocol("selected BLE role or route changed"));
                }
                if role == BleRole::Central
                    && let HandoffAuthentication::Resume(peer) = authentication
                    && runtime.discovery_matches(hint)?.as_slice() != [*peer]
                {
                    return Err(Error::UntrustedPeer);
                }
                Ok(BleSelection {
                    ble,
                    generation: ble.generation(),
                    mtu: Mtu::Negotiated,
                    capabilities: hint.bytes()[1],
                    selected: true,
                })
            }
            Self::Direct {
                ble,
                generation,
                mtu,
            } => Ok(BleSelection {
                ble: *ble,
                generation: *generation,
                mtu: *mtu,
                capabilities: ADVERTISES_PAIR | ADVERTISES_RESUME,
                selected: false,
            }),
        }
    }
}

/// One live LAN or Wi-Fi Direct establishment request.
pub struct HandoffRequest<'a> {
    /// The radio activity and cleanup ownership to use.
    pub ble: HandoffBle<'a>,
    /// Authentication permitted by the caller for this connection.
    pub authentication: HandoffAuthentication<'a>,
    /// Overall establishment deadline, including discovery and invitation entry.
    pub deadline: Instant,
    /// An inexpensive cancellation check used during establishment.
    pub cancelled: Arc<dyn Fn() -> bool + Send + Sync>,
}

/// The local network authorized for this connection.
#[derive(Clone)]
pub enum ConnectionRoute {
    /// Use an existing LAN interface and restrict handoff to its subnet.
    Lan {
        /// Caller-owned interface lease. Keep it open through session shutdown.
        interface: Arc<dyn LocalInterfaceLease>,
        /// Selected interface's IPv4 prefix length.
        prefix: u8,
    },
    /// Use a supervised Wi-Fi Direct group.
    WifiDirect(WifiDirectOptions),
}

/// Platform configuration for a Wi-Fi Direct connection.
#[derive(Clone)]
pub struct WifiDirectOptions {
    /// Driver for the selected adapter and authorized operation.
    pub driver: Arc<dyn WirelessDriver>,
    /// Join operation when selected as central. The default uses platform role selection.
    pub client_mode: Option<P2pClientMode>,
    /// Optional group owner frequency preference. The transmitted offer uses the actual frequency.
    pub preferred_frequency_mhz: Option<u32>,
}

impl WifiDirectOptions {
    /// Uses the driver's platform defaults for the selected role.
    #[must_use]
    pub const fn new(driver: Arc<dyn WirelessDriver>) -> Self {
        Self {
            driver,
            client_mode: None,
            preferred_frequency_mhz: None,
        }
    }
}

/// A stage observer used while establishing a connection.
pub type StageObserver<'a> = Box<dyn FnMut(HandoffStage) -> io::Result<()> + Send + 'a>;

/// Authorization and operating options for an explicitly selected BLE link.
pub struct ConnectOptions<'a> {
    /// Local network to use. It must match the selected hint's network.
    pub route: ConnectionRoute,
    /// Expected pinned identity for resumption. If provided, first pairing is disabled.
    pub peer: Option<PeerId>,
    /// Permission and private input for first pairing.
    ///
    /// As central, supply this only after discovery authorizes first pairing for the selected
    /// device. As peripheral, the invitation is used only if the remote attempts first pairing.
    pub invitation: Option<Invitation<'a>>,
    /// Listener port when selected as peripheral. Zero lets the OS select a port.
    pub listen_port: u16,
    /// Overall establishment deadline, including invitation entry.
    pub deadline: Instant,
    /// Inexpensive, thread-safe cancellation check.
    pub cancelled: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Optional observer invoked on the calling thread. Return an error to stop establishment.
    pub on_stage: Option<StageObserver<'a>>,
}

impl ConnectOptions<'_> {
    /// Creates options with first pairing disabled and an automatic listener port.
    #[must_use]
    pub fn new(route: ConnectionRoute, deadline: Instant) -> Self {
        Self {
            route,
            peer: None,
            invitation: None,
            listen_port: 0,
            deadline,
            cancelled: Arc::new(|| false),
            on_stage: None,
        }
    }
}

impl PeerRuntime {
    /// Opens an authenticated session using an explicitly selected discovery link.
    ///
    /// Drives the central or peripheral path according to the selected role. A supplied
    /// peer ID requires successful resumption with that pin. A peripheral may also accept
    /// resumption from the actual authenticated, pinned caller without an expected ID.
    /// First pairing requires an explicitly supplied invitation.
    ///
    /// Call on a dedicated thread outside the async executor. Keep the executor alive
    /// through session shutdown to wait for owned listener and wireless cleanup.
    ///
    /// # Errors
    /// Returns an error if the selection, authorization, route, or authenticated handoff
    /// fails. Takes ownership of the selected BLE activity and confirms its stop on failure.
    pub fn connect_selected(
        &self,
        executor: &tokio::runtime::Runtime,
        selected: SelectedBle,
        options: ConnectOptions<'_>,
    ) -> Result<HandoffSession, Error> {
        self.selected_on(super::Executor::OwnedByCaller(executor), selected, options)
    }

    pub(crate) fn selected_async_worker(
        &self,
        handle: &tokio::runtime::Handle,
        selected: SelectedBle,
        options: ConnectOptions<'_>,
    ) -> Result<HandoffSession, Error> {
        self.selected_on(super::Executor::Running(handle), selected, options)
    }

    fn selected_on(
        &self,
        executor: super::Executor<'_>,
        selected: SelectedBle,
        options: ConnectOptions<'_>,
    ) -> Result<HandoffSession, Error> {
        let ConnectOptions {
            route,
            peer,
            invitation,
            listen_port,
            deadline,
            cancelled,
            mut on_stage,
        } = options;
        let role = selected.role();
        let hint = selected.hint();
        let port = (role == BleRole::Peripheral).then_some(listen_port);
        let ble = HandoffBle::Selected(selected);
        let result = (|| {
            if cancelled() {
                return Err(Error::Disconnected);
            }
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            let trust_epoch = self.trust_epoch();
            let authentication = match (peer, role) {
                (Some(peer), _) => HandoffAuthentication::Resume(peer),
                (None, BleRole::Peripheral) => HandoffAuthentication::Incoming { invitation },
                (None, BleRole::Central) => {
                    if !self.discovery_matches(hint)?.is_empty() {
                        return Err(Error::UntrustedPeer);
                    }
                    HandoffAuthentication::Pair(invitation.ok_or(Error::InvitationUnavailable)?)
                }
            };
            let attempt = LiveAttempt {
                authentication,
                deadline,
                cancelled,
                trust_epoch,
            };
            let mut stage = |stage| on_stage.as_mut().map_or(Ok(()), |observe| observe(stage));
            match route {
                ConnectionRoute::Lan { interface, prefix } => {
                    let scope = LanScope::new(self.on_local_interface(interface)?, prefix)?;
                    establish(
                        executor,
                        &ble,
                        attempt,
                        Route::Lan(&scope, port),
                        &mut stage,
                    )
                }
                ConnectionRoute::WifiDirect(options) => {
                    let p2p = P2p {
                        driver: options.driver,
                        port,
                        client_mode: if port.is_none() {
                            options.client_mode
                        } else {
                            None
                        },
                        preferred_frequency_mhz: options.preferred_frequency_mhz,
                        udp_unavailable: false,
                        wrong_credentials: false,
                    };
                    establish(executor, &ble, attempt, Route::P2p(self, &p2p), &mut stage)
                }
            }
        })();
        if result.is_err()
            && let HandoffBle::Selected(selected) = &ble
        {
            selected
                .stop(selected.generation())
                .map_err(|error| io::Error::new(error.kind(), "BLE stop could not be confirmed"))?;
        }
        result
    }
}

/// A milestone during live handoff establishment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandoffStage {
    /// This attempt started peripheral advertising. Selected links are already past this stage.
    AdvertisingReady,
    /// The local driver confirmed release of the link and all participating BLE activities.
    BleStopped,
    /// The supervised Wi-Fi Direct route and its observed frequency were verified.
    WirelessReady,
    /// Transport association and reciprocal confirmation succeeded.
    SessionReady,
}

/// Public details of the established transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandoffInfo {
    /// Authenticated remote identity.
    pub peer_id: PeerId,
    /// Local BLE role that established this session.
    pub role: BleRole,
    /// Kind of the route carrying V5 control.
    pub path: PathKind,
    /// Transport carrying V5 control.
    pub carrier: Carrier,
    /// Observed Wi-Fi Direct operating frequency, when applicable.
    pub frequency_mhz: Option<u32>,
}

/// Owns an authenticated connection, its scoped runtime, and transport cleanup.
///
/// The caller's I/O executor must stay alive until shutdown completes. A LAN interface supplied
/// through `PeerRuntime::on_local_interface` retains its caller-owned lease semantics.
pub struct HandoffSession {
    session: VerificationSession,
    info: HandoffInfo,
    cleanup: tokio::task::JoinHandle<Result<(), Error>>,
}

impl HandoffSession {
    fn new(
        executor: super::Executor<'_>,
        runtime: PeerRuntime,
        role: BleRole,
        transport: AssociatedTransport,
    ) -> Self {
        let AssociatedTransport { handoff, host } = transport;
        let peer = &handoff.session.0;
        let info = HandoffInfo {
            peer_id: peer.peer_id(),
            role,
            path: peer.path_kind(),
            carrier: peer.control_route().carrier,
            frequency_mhz: handoff.frequency_mhz(),
        };
        let peer = peer.clone();
        let cleanup = executor.handle().spawn(async move {
            peer.wait_closed().await;
            let listener = if let Some(host) = host {
                host.shutdown().await
            } else {
                Ok(())
            };
            let lease = tokio::task::spawn_blocking(move || runtime.close_owned_wireless())
                .await
                .map_err(io::Error::other)?;
            listener.and(lease).map_err(Error::from)
        });
        Self {
            session: handoff.session,
            info,
            cleanup,
        }
    }

    fn publish(
        self,
        executor: super::Executor<'_>,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
        on_stage: &mut dyn FnMut(HandoffStage) -> io::Result<()>,
    ) -> Result<Self, Error> {
        let check = || {
            if cancelled() || !self.peer().is_live() {
                return Err(Error::Disconnected);
            }
            Ok(())
        };
        let ready = (|| {
            check()?;
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            on_stage(HandoffStage::SessionReady)?;
            check()
        })();
        if let Err(error) = ready {
            executor.block_on(self.shutdown())?;
            return Err(error);
        }
        Ok(self)
    }

    /// Borrows the data plane. Closing this session also closes every peer clone.
    #[must_use]
    pub const fn peer(&self) -> &ConnectedPeer {
        &self.session.0
    }

    /// Returns public details of the route selected during establishment.
    #[must_use]
    pub const fn info(&self) -> &HandoffInfo {
        &self.info
    }

    /// Closes the data plane and waits for listener and owned lease cleanup.
    ///
    /// # Errors
    /// Reports failure to confirm release of the owned wireless lease.
    pub async fn shutdown(self) -> Result<(), Error> {
        self.session.0.close();
        self.cleanup.await.map_err(io::Error::other)?
    }
}

/// Establishes a live session on the supplied IPv4 LAN. A port selects the BLE peripheral role.
/// Call on a dedicated thread outside the async executor.
///
/// # Errors
/// Returns an error if authentication, route selection, BLE cleanup, or V5 association fails.
pub fn establish_lan(
    executor: &tokio::runtime::Runtime,
    lan: &LanScope,
    request: HandoffRequest<'_>,
    port: Option<u16>,
    on_stage: &mut dyn FnMut(HandoffStage) -> io::Result<()>,
) -> Result<HandoffSession, Error> {
    establish_request(executor, request, Route::Lan(lan, port), on_stage)
}

/// Establishes a live session on a supervised Wi-Fi Direct lease. A port selects the group owner.
/// Call on a dedicated thread outside the async executor.
///
/// # Errors
/// Returns an error if authentication, confirmed BLE stop, Wi-Fi Direct setup or V5 association fails.
pub fn establish_p2p(
    executor: &tokio::runtime::Runtime,
    runtime: &PeerRuntime,
    request: HandoffRequest<'_>,
    p2p: &P2p,
    on_stage: &mut dyn FnMut(HandoffStage) -> io::Result<()>,
) -> Result<HandoffSession, Error> {
    if p2p.udp_unavailable || p2p.wrong_credentials {
        return Err(Error::Protocol(
            "fault injection is unavailable for a live handoff",
        ));
    }
    if p2p.port.is_some() && p2p.client_mode.is_some() {
        return Err(Error::Protocol("client options require BLE central"));
    }
    establish_request(executor, request, Route::P2p(runtime, p2p), on_stage)
}

#[derive(Clone, Copy)]
enum Route<'a> {
    Lan(&'a LanScope, Option<u16>),
    P2p(&'a PeerRuntime, &'a P2p),
}

struct LiveAttempt<'a> {
    authentication: HandoffAuthentication<'a>,
    deadline: Instant,
    cancelled: Arc<dyn Fn() -> bool + Send + Sync>,
    trust_epoch: u64,
}

fn establish_request(
    executor: &tokio::runtime::Runtime,
    request: HandoffRequest<'_>,
    route: Route<'_>,
    on_stage: &mut dyn FnMut(HandoffStage) -> io::Result<()>,
) -> Result<HandoffSession, Error> {
    let HandoffRequest {
        ble,
        authentication,
        deadline,
        cancelled,
    } = request;
    let runtime = match route {
        Route::Lan(lan, _) => lan.runtime(),
        Route::P2p(runtime, _) => runtime,
    };
    let attempt = LiveAttempt {
        authentication,
        deadline,
        cancelled,
        trust_epoch: runtime.trust_epoch(),
    };
    establish(
        super::Executor::OwnedByCaller(executor),
        &ble,
        attempt,
        route,
        on_stage,
    )
}

fn establish(
    executor: super::Executor<'_>,
    ble: &HandoffBle<'_>,
    attempt: LiveAttempt<'_>,
    route: Route<'_>,
    on_stage: &mut dyn FnMut(HandoffStage) -> io::Result<()>,
) -> Result<HandoffSession, Error> {
    let (runtime, port, is_p2p) = match route {
        Route::Lan(lan, port) => (lan.runtime(), port, false),
        Route::P2p(runtime, p2p) => (runtime, p2p.port, true),
    };
    let responder = port.is_some();
    let role = if responder {
        BleRole::Peripheral
    } else {
        BleRole::Central
    };
    let LiveAttempt {
        authentication,
        deadline,
        cancelled,
        trust_epoch,
    } = attempt;
    runtime.check_route()?;
    let BleSelection {
        ble,
        generation,
        mtu,
        capabilities,
        selected,
    } = ble.for_route(runtime, role, is_p2p, &authentication)?;
    let expected = match &authentication {
        HandoffAuthentication::Pair(_) if capabilities & ADVERTISES_PAIR == 0 => {
            return Err(Error::Protocol("selected BLE service has pairing disabled"));
        }
        HandoffAuthentication::Resume(_) if capabilities & ADVERTISES_RESUME == 0 => {
            return Err(Error::Protocol(
                "selected BLE service has resumption disabled",
            ));
        }
        HandoffAuthentication::Resume(peer) => Some((
            TrustSnapshot::capture_at(runtime, *peer, trust_epoch)?,
            *peer,
        )),
        HandoffAuthentication::Incoming { .. } if !responder => {
            return Err(Error::Protocol(
                "incoming authentication requires BLE peripheral",
            ));
        }
        _ => None,
    };
    let expected = Cell::new(expected);
    let cancelled_during_ble = || {
        cancelled()
            || runtime.trust_epoch() != trust_epoch
            || runtime.check_route().is_err()
            || expected
                .get()
                .is_some_and(|(trust, peer)| trust.check(runtime, peer).is_err())
    };
    let attempt = BleAttempt {
        ble,
        generation,
        mtu,
        deadline,
        cancelled: &cancelled_during_ble,
    };
    let handshake = Handshake {
        authentication,
        capabilities,
        expected: &expected,
        context: HandshakeContext {
            runtime,
            trust_epoch,
            responder,
            deadline,
            cancelled: &cancelled_during_ble,
            caller_cancelled: cancelled.clone(),
            is_p2p,
        },
    };
    let (runtime, transport) = match route {
        Route::Lan(lan, port) => (
            runtime.clone(),
            lan_handoff(executor, lan, port, &attempt, selected, handshake, on_stage)?,
        ),
        Route::P2p(runtime, p2p) => p2p::establish(
            executor, runtime, p2p, &attempt, selected, handshake, on_stage,
        )?,
    };
    HandoffSession::new(executor, runtime, role, transport).publish(
        executor,
        deadline,
        &*cancelled,
        on_stage,
    )
}

pub(super) struct Handshake<'a> {
    authentication: HandoffAuthentication<'a>,
    capabilities: u8,
    expected: &'a Cell<Option<(TrustSnapshot, PeerId)>>,
    context: HandshakeContext<'a>,
}

pub(super) struct Authenticated {
    pub(super) promotion: Promotion,
    pub(super) channel: SecureBootstrap,
    pub(super) request: BootstrapRequest,
    pub(super) deadline: Instant,
}

impl Handshake<'_> {
    pub(super) fn run(
        self,
        link: &mut RecordLink<'_, '_>,
        request: BootstrapRequest,
        deadline: Instant,
    ) -> io::Result<Authenticated> {
        let context = self.context;
        let first = if context.responder {
            Some(link.receive(deadline.min(Instant::now() + FIRST_RECORD_BUDGET))?)
        } else {
            None
        };
        let (invitation, expected) = match self.authentication {
            HandoffAuthentication::Pair(invitation) => (Some(invitation), None),
            HandoffAuthentication::Resume(peer) => (None, Some(peer)),
            HandoffAuthentication::Incoming { invitation } => {
                match first.as_ref().map(|record| record.kind) {
                    Some(RecordKind::PairHelloA) if self.capabilities & ADVERTISES_PAIR != 0 => (
                        Some(invitation.ok_or_else(|| auth("pairing is disabled"))?),
                        None,
                    ),
                    Some(RecordKind::ResumeInit) if self.capabilities & ADVERTISES_RESUME != 0 => {
                        (None, None)
                    }
                    _ => return Err(invalid("unexpected first secure BLE record")),
                }
            }
        };
        if let Some(invitation) = invitation {
            return context.pair(link, request, deadline, invitation, first);
        }
        let (channel, request, peer) = noise_with_peer(
            link,
            context.runtime,
            expected,
            request,
            context.responder,
            deadline,
            first,
        )?;
        let trust = if let Some((trust, expected)) = self.expected.get() {
            if peer != expected {
                return Err(auth("unexpected resume identity"));
            }
            trust.check(context.runtime, peer).map_err(auth)?;
            trust
        } else {
            TrustSnapshot::capture_at(context.runtime, peer, context.trust_epoch).map_err(auth)?
        };
        trust.check_channel(&channel).map_err(auth)?;
        self.expected.set(Some((trust, peer)));
        Ok(Authenticated {
            promotion: Promotion::Resume(trust, peer),
            channel,
            request,
            deadline,
        })
    }
}

struct HandshakeContext<'a> {
    runtime: &'a PeerRuntime,
    trust_epoch: u64,
    responder: bool,
    deadline: Instant,
    cancelled: &'a dyn Fn() -> bool,
    caller_cancelled: Arc<dyn Fn() -> bool + Send + Sync>,
    is_p2p: bool,
}

impl HandshakeContext<'_> {
    fn pair(
        self,
        link: &mut RecordLink<'_, '_>,
        request: BootstrapRequest,
        hello_deadline: Instant,
        invitation: Invitation<'_>,
        first: Option<Record>,
    ) -> io::Result<Authenticated> {
        let first_pair =
            FirstPair::begin(self.runtime, self.deadline, self.caller_cancelled).map_err(auth)?;
        if first_pair.epoch() != self.trust_epoch {
            return Err(auth("trust changed before pairing"));
        }
        let role = if self.responder {
            HandshakeRole::Responder
        } else {
            HandshakeRole::Initiator
        };
        let (local, remote) = pair::hello(
            link,
            hello_deadline,
            role,
            request.capabilities.bits(),
            first,
        )?;
        let input_deadline = self.deadline.min(Instant::now() + INVITATION_BUDGET);
        let invitation = invitation.acquire(input_deadline, self.cancelled)?;
        let point = if self.responder {
            // The first point signals that the central has finished taking user input.
            Some(link.receive_flight(RecordKind::SpakePointA, input_deadline)?)
        } else {
            None
        };
        let deadline = if self.is_p2p {
            self.deadline
        } else {
            self.deadline.min(Instant::now() + LAN_EXCHANGE_BUDGET)
        };
        let local_peer = self.runtime.peer_id();
        let spake = SpakeExchange::start(
            role,
            local,
            remote,
            invitation,
            local_peer,
            first_pair.epoch(),
        )
        .map_err(auth)?;
        let mut channel = pair::finish(link, deadline, role, spake, point)?;
        let request = pair_request(
            link,
            &mut channel,
            local_peer,
            request,
            self.responder,
            deadline,
        )?;
        if self.responder
            && request
                .peer_id
                .is_some_and(|peer| self.runtime.is_pinned(peer))
        {
            return Err(auth("first pairing cannot replace a pin"));
        }
        first_pair.check().map_err(auth)?;
        Ok(Authenticated {
            promotion: Promotion::Pair(first_pair),
            channel,
            request,
            deadline,
        })
    }
}

fn lan_handoff(
    executor: super::Executor<'_>,
    lan: &LanScope,
    port: Option<u16>,
    attempt: &BleAttempt<'_>,
    selected: bool,
    handshake: Handshake<'_>,
    on_stage: &mut dyn FnMut(HandoffStage) -> io::Result<()>,
) -> Result<AssociatedTransport, Error> {
    let runtime = lan.runtime();
    let mut listener = None;
    let exchange = attempt.exchange(
        BleSetup {
            responder: port.is_some(),
            mode: "live",
            network: "lan",
            selected,
        },
        &mut |_| on_stage(HandoffStage::AdvertisingReady),
        |link, deadline| {
            let start = Instant::now();
            let Authenticated {
                promotion,
                channel,
                request,
                deadline,
            } = handshake.run(link, REQUEST, deadline)?;
            let handshake = start.elapsed();
            let start = Instant::now();
            let sequence = promotion.sequence();
            check_lan_request(request, matches!(promotion, Promotion::Pair(_)))?;
            promotion.check_channel(runtime, &channel).map_err(auth)?;
            listener = port
                .map(|port| {
                    let bind = SocketAddrV4::new(lan.source(), port).into();
                    cancellable(executor, attempt.cancelled, async {
                        tokio::time::timeout_at(
                            deadline.into(),
                            Listener::open(&promotion, runtime, bind, true),
                        )
                        .await
                        .map_err(|_| Error::Timeout)?
                    })
                    .map_err(p2p::wireless_error)
                })
                .transpose()?;
            let endpoint = listener
                .as_ref()
                .map(|listener| match listener.local_addr()? {
                    SocketAddr::V4(endpoint)
                        if *endpoint.ip() == lan.source() && endpoint.port() != 0 =>
                    {
                        Ok(endpoint)
                    }
                    _ => Err(invalid("LAN listener is outside the selected interface")),
                })
                .transpose()?;
            promotion.check(runtime).map_err(auth)?;
            let (pending, endpoint, ()) =
                lan_exchange(link, channel, request, endpoint, lan, sequence, deadline)?;
            Ok(BleExchange {
                pending,
                endpoint,
                state: promotion,
                deadline,
                handshake,
                handoff: start.elapsed(),
            })
        },
    );
    let handoff = (|| {
        let (pending, evidence, promotion) = exchange?;
        on_stage(HandoffStage::BleStopped)?;
        cancellable(executor, attempt.cancelled, async {
            tokio::select! {
                biased;
                () = runtime.route_lost() => Err(Error::Disconnected),
                result = associate_transport(runtime, promotion, pending, evidence, &mut listener) => result,
            }
        })
    })();
    if handoff.is_err() {
        Listener::close(executor, listener.take())?;
    }
    Ok(AssociatedTransport::new(handoff?, listener))
}
