use std::{
    cell::Cell,
    io,
    net::{SocketAddr, SocketAddrV4},
    sync::Arc,
    time::{Duration, Instant},
};

use peer_platform::{BleDriver, BleRole, LocalInterfaceLease, SelectedBle, WirelessDriver};
use peer_proto::bootstrap::{BootstrapRequest, Record, RecordKind};
use peer_security::bootstrap::SpakeExchange;

use crate::{Carrier, ConnectedPeer, Error, PathKind, PeerId, PeerRuntime};

use super::{
    super::{
        ble::RecordLink,
        handoff::{LanScope, TrustSnapshot, VerificationSession},
        pair,
    },
    AssociatedTransport, BleAttempt, BleExchange, FirstPair, HandshakeRole, Listener, P2p,
    P2pClientMode, Promotion, REQUEST, SecureBootstrap, SpakeInvitation, associate_transport, auth,
    cancellable, check_lan_request, invalid, lan_exchange, noise_with_peer, p2p, pair_request,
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
    /// Numeric comparison, accepted exclusively in an isolated temporary scope.
    Temporary(Arc<crate::temporary::Confirm>),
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
            Self::Temporary(_) => return Err(invalid("missing temporary comparison")),
            Self::Ready(invitation) => invitation,
            Self::Deferred(provide) => provide(deadline, cancelled)
                .map_err(|error| io::Error::new(error.kind(), "pairing invitation unavailable"))?,
        };
        check()?;
        Ok(invitation)
    }
}

/// The local network authorized for this connection.
#[derive(Clone)]
pub enum ConnectionRoute {
    /// Authenticating over GATT and dialing the advertised Classic service.
    /// Use `PeerRuntime::bluetooth_only` to also exclude IP recovery paths.
    Bluetooth,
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
    /// Join operation when selected as a client. The default uses platform role selection.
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
    /// Listener port when selected as host. Zero lets the OS select a port.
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
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(Error::Protocol("use connect_selected_async inside Tokio"));
        }
        self.selected_on(super::Executor::OwnedByCaller(executor), selected, options)
    }

    /// Authenticate a selected link without blocking the async executor.
    /// Dropping the future signals cooperative cancellation to the worker.
    ///
    /// # Errors
    /// Returns an error if the worker or authenticated handoff fails.
    pub async fn connect_selected_async(
        &self,
        selected: SelectedBle,
        mut options: ConnectOptions<'static>,
    ) -> Result<HandoffSession, Error> {
        let handle = tokio::runtime::Handle::current();
        let runtime = self.clone();
        let (signal, mut cancelled) = tokio::sync::oneshot::channel::<()>();
        let prior = options.cancelled;
        options.cancelled = Arc::new(move || signal.is_closed() || prior());
        let worker = tokio::task::spawn_blocking(move || {
            runtime.selected_async_worker(&handle, selected, options)
        });
        let result = worker.await.map_err(io::Error::other)?;
        cancelled.close();
        result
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
        mut selected: SelectedBle,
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
        let port = ((selected.role() == BleRole::Peripheral) != selected.caller_group())
            .then_some(listen_port);
        let result = (|| {
            let lan;
            let p2p;
            let classic;
            let route = match route {
                ConnectionRoute::Bluetooth => {
                    if selected.role() == BleRole::Central {
                        selected.request_rfcomm()?;
                    }
                    classic = self.with_default_rfcomm(selected.rfcomm_provider());
                    Route::Bluetooth(&classic)
                }
                ConnectionRoute::Lan { interface, prefix } => {
                    lan = LanScope::new(self.on_local_interface(interface)?, prefix)?;
                    Route::Lan(&lan, port)
                }
                ConnectionRoute::WifiDirect(options) => {
                    p2p = P2p {
                        driver: options.driver,
                        port,
                        client_mode: options.client_mode.filter(|_| port.is_none()),
                        preferred_frequency_mhz: options.preferred_frequency_mhz,
                        #[cfg(test)]
                        udp_unavailable: false,
                        #[cfg(test)]
                        wrong_credentials: false,
                    };
                    Route::P2p(self, &p2p)
                }
            };
            establish(
                executor,
                &selected,
                LiveAttempt {
                    peer,
                    invitation,
                    deadline,
                    cancelled,
                },
                route,
                &mut |stage| on_stage.as_mut().map_or(Ok(()), |observe| observe(stage)),
            )
        })();
        if result.is_err() {
            selected
                .stop(selected.generation())
                .map_err(|error| io::Error::new(error.kind(), "BLE stop could not be confirmed"))?;
        }
        drop(selected);
        result
    }
}

/// A milestone during live handoff establishment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandoffStage {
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
    /// Unverified D3 peer station frequency for future channel planning only.
    /// The actual group frequency is always taken from the authenticated offer.
    pub peer_uplink_mhz: Option<u32>,
}

/// Owns an authenticated connection, its scoped runtime, and transport cleanup.
///
/// The caller's I/O executor must stay alive until shutdown completes. A LAN interface supplied
/// through `PeerRuntime::on_local_interface` retains its caller-owned lease semantics.
pub struct HandoffSession {
    session: VerificationSession,
    info: HandoffInfo,
    cleanup: tokio::task::JoinHandle<Result<(), Error>>,
    single_path: Option<tokio::sync::watch::Sender<bool>>,
}

impl std::ops::Deref for HandoffSession {
    type Target = ConnectedPeer;
    fn deref(&self) -> &Self::Target {
        self.peer()
    }
}

impl HandoffSession {
    pub(crate) fn managed(
        peer: ConnectedPeer,
        role: BleRole,
        cleanup: tokio::task::JoinHandle<Result<(), Error>>,
        single_path: Option<tokio::sync::watch::Sender<bool>>,
    ) -> Self {
        let info = HandoffInfo {
            peer_id: peer.peer_id(),
            role,
            path: peer.path_kind(),
            carrier: peer.control_route().carrier,
            frequency_mhz: None,
            peer_uplink_mhz: None,
        };
        Self {
            session: VerificationSession::new(peer),
            info,
            cleanup,
            single_path,
        }
    }

    /// Irreversibly stop automatic path replacement for this connection. Use
    /// when already-paired devices agree to a temporary session. A lost path
    /// closes the session even when its normal recovery budget has time left.
    pub fn end_on_disconnect(&self) {
        if let Some(single_path) = &self.single_path {
            single_path.send_replace(true);
        }
    }

    /// Close this connection and wait for listener and radio cleanup.
    ///
    /// # Errors
    /// Reports an unconfirmed release.
    pub async fn close(self) -> Result<(), Error> {
        self.shutdown().await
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
        self.session.peer()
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
        self.session.peer().close();
        self.cleanup.await.map_err(io::Error::other)?
    }
}

#[derive(Clone, Copy)]
pub(super) enum Route<'a> {
    Bluetooth(&'a PeerRuntime),
    Lan(&'a LanScope, Option<u16>),
    P2p(&'a PeerRuntime, &'a P2p),
}

pub(super) struct LiveAttempt<'a> {
    pub(super) peer: Option<PeerId>,
    pub(super) invitation: Option<Invitation<'a>>,
    pub(super) deadline: Instant,
    pub(super) cancelled: Arc<dyn Fn() -> bool + Send + Sync>,
}

fn validate_selected_peer(
    runtime: &PeerRuntime,
    ble: &SelectedBle,
    peer: Option<PeerId>,
    invitation: Option<&Invitation<'_>>,
) -> Result<(), Error> {
    let incoming = ble.role() == BleRole::Peripheral;
    let hint = ble.hint();
    if !incoming && runtime.discovery_matches(hint)?.as_slice() != peer.as_slice() {
        return Err(Error::UntrustedPeer);
    }
    if peer.is_some() && hint.bytes()[1] & ADVERTISES_RESUME == 0 {
        return Err(Error::Protocol(
            "selected BLE service has resumption disabled",
        ));
    }
    if peer.is_none() && (!incoming || ble.caller_group()) {
        if !hint.can_pair() {
            return Err(Error::Protocol("selected BLE service has pairing disabled"));
        }
        if invitation.is_none() {
            return Err(Error::InvitationUnavailable);
        }
    }
    Ok(())
}

fn validate_route<'a>(
    route: &Route<'a>,
    ble: &SelectedBle,
) -> Result<(&'a PeerRuntime, bool, bool), Error> {
    let (runtime, port, is_p2p) = match *route {
        Route::Bluetooth(runtime) => (
            runtime,
            (ble.role() == BleRole::Peripheral).then_some(0),
            false,
        ),
        Route::Lan(lan, port) => (lan.runtime(), port, false),
        Route::P2p(runtime, p2p) => (runtime, p2p.port, true),
    };
    let hint = ble.hint();
    let role = ble.role();
    let incoming = role == BleRole::Peripheral;
    // GATT and UI roles stay fixed. Only the authenticated offer, listener
    // and reconnection roles follow the selected group owner.
    let responder = incoming != ble.caller_group();
    let classic = matches!(route, Route::Bluetooth(_));
    if responder != port.is_some()
        || (classic && (!hint.offers_rfcomm() || runtime.is_temporary()))
        || (!classic && (hint.bluetooth_only() || hint.is_p2p() != is_p2p))
        || (ble.caller_group() && (!is_p2p || !hint.accepts_caller_group()))
    {
        return Err(Error::Protocol("selected BLE role or route changed"));
    }
    Ok((runtime, responder, is_p2p))
}

pub(super) fn establish(
    executor: super::Executor<'_>,
    ble: &SelectedBle,
    attempt: LiveAttempt<'_>,
    route: Route<'_>,
    on_stage: &mut dyn FnMut(HandoffStage) -> io::Result<()>,
) -> Result<HandoffSession, Error> {
    let LiveAttempt {
        peer,
        invitation,
        deadline,
        cancelled,
    } = attempt;
    if cancelled() {
        return Err(Error::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(Error::Timeout);
    }
    let (runtime, responder, is_p2p) = validate_route(&route, ble)?;
    let role = ble.role();
    let incoming = role == BleRole::Peripheral;
    runtime.check_route()?;
    let trust_epoch = runtime.trust_epoch();
    let capabilities = ble.hint().bytes()[1];
    validate_selected_peer(runtime, ble, peer, invitation.as_ref())?;
    let expected = peer
        .map(|id| TrustSnapshot::capture_at(runtime, id, trust_epoch).map(|trust| (trust, id)))
        .transpose()?;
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
        generation: ble.generation(),
        deadline,
        cancelled: &cancelled_during_ble,
    };
    let handshake = Handshake {
        invitation,
        capabilities,
        selected_round: ble.remote_round_id(),
        expected: &expected,
        context: HandshakeContext {
            runtime,
            trust_epoch,
            responder,
            incoming,
            deadline,
            cancelled: &cancelled_during_ble,
            caller_cancelled: cancelled.clone(),
            is_p2p,
        },
    };
    let (runtime, transport) = match route {
        Route::Bluetooth(runtime) => {
            let session =
                super::bluetooth::establish(executor, runtime, &attempt, handshake, on_stage)?;
            return session.publish(executor, deadline, &*cancelled, on_stage);
        }
        Route::Lan(lan, port) => (
            runtime.clone(),
            lan_handoff(executor, lan, port, &attempt, handshake, on_stage)?,
        ),
        Route::P2p(runtime, p2p) => {
            p2p::establish(executor, runtime, p2p, &attempt, handshake, on_stage)?
        }
    };
    let runtime = runtime.with_default_rfcomm(ble.rfcomm_provider());
    let transport_role = if responder {
        BleRole::Peripheral
    } else {
        BleRole::Central
    };
    let mut session = promote_handoff(
        executor,
        runtime,
        transport_role,
        transport,
        deadline,
        &*cancelled,
    )?;
    session.info.role = role;
    session.info.peer_uplink_mhz = ble
        .peer_uplink_mhz()
        .map(u32::from)
        .filter(|&mhz| peer_proto::bootstrap::WifiBand::from_frequency_mhz(mhz).is_some());
    session.publish(executor, deadline, &*cancelled, on_stage)
}

fn promote_handoff(
    executor: super::Executor<'_>,
    runtime: PeerRuntime,
    role: BleRole,
    transport: AssociatedTransport,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> Result<HandoffSession, Error> {
    let AssociatedTransport { handoff, host } = transport;
    let endpoint = SocketAddr::V4(handoff.endpoint());
    let binding = handoff.binding();
    let frequency = handoff.frequency_mhz();
    let peer = handoff.session.peer().clone();
    let upgrade = async {
        let mut host = host.map(|h| *h);
        if !runtime.is_temporary() && role == BleRole::Peripheral && host.is_none() {
            // A one-shot first-pair listener is gone. Try to reclaim the same
            // endpoint for pinned redials. Other routes remain independently usable.
            if let Ok(replacement) = runtime.host_pinned(endpoint, peer.peer_id(), true).await {
                replacement.activate();
                host = Some(replacement);
            }
        }
        runtime
            .promote_nearby(
                peer,
                host,
                role,
                &binding,
                (role == BleRole::Central).then_some(endpoint),
            )
            .await
    };
    let promoted = cancellable(executor, cancelled, async {
        tokio::time::timeout_at(deadline.into(), upgrade)
            .await
            .map_err(|_| Error::Timeout)?
    });
    let mut session = match promoted {
        Ok(session) => session,
        Err(error) => {
            let original = handoff.session.into_peer();
            original.close();
            executor.block_on(original.wait_closed());
            let _ = runtime.close_owned_wireless();
            return Err(error);
        }
    };
    session.info.frequency_mhz = frequency;
    // The peer may leave the group without the owner's adapter reporting
    // network loss. Release the owned group once the original transport ends,
    // even if the logical session continues over a separate route.
    let original = handoff.session.into_peer();
    let mut cleanup = session.cleanup;
    session.cleanup = executor.handle().spawn(async move {
        let completed = tokio::select! {
            result = &mut cleanup => Some(result),
            () = runtime.route_lost() => None,
            () = original.wait_closed(), if runtime.wireless_lease().is_some() => None,
        };
        original.wait_closed().await;
        drop(original);
        let release = tokio::task::spawn_blocking(move || runtime.close_owned_wireless()).await;
        let result = if let Some(result) = completed {
            result
        } else {
            cleanup.await
        };
        result.map_err(io::Error::other)??;
        release.map_err(io::Error::other)??;
        Ok(())
    });
    Ok(session)
}

pub(super) fn check_ble_selection(round: Option<[u8; 8]>, peer: PeerId) -> Result<(), Error> {
    if round.is_some_and(|id| !crate::transport::nearby_id_matches(peer, id)) {
        return Err(Error::UntrustedPeer);
    }
    Ok(())
}

pub(super) struct Handshake<'a> {
    invitation: Option<Invitation<'a>>,
    capabilities: u8,
    pub(super) selected_round: Option<[u8; 8]>,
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
    pub(super) fn incoming(&self) -> bool {
        self.context.incoming
    }

    pub(super) fn run(
        self,
        link: &mut RecordLink<'_, '_>,
        request: BootstrapRequest,
        deadline: Instant,
    ) -> io::Result<Authenticated> {
        let context = self.context;
        let first = if context.responder {
            // An outgoing caller hosting the group waits for the other
            // device's local network consent before it sends its first record.
            let until = if context.incoming {
                deadline.min(Instant::now() + FIRST_RECORD_BUDGET)
            } else {
                deadline
            };
            Some(link.receive(until)?)
        } else {
            None
        };
        let expected = self.expected.get().map(|(_, peer)| peer);
        if expected.is_none() {
            match first.as_ref().map(|record| record.kind) {
                Some(RecordKind::ResumeInit) if self.capabilities & ADVERTISES_RESUME != 0 => {}
                None | Some(RecordKind::PairHelloA) if self.capabilities & ADVERTISES_PAIR != 0 => {
                    let invitation = self.invitation.ok_or_else(|| auth("pairing is disabled"))?;
                    return context.pair(link, request, deadline, invitation, first);
                }
                _ => return Err(invalid("unexpected first secure BLE record")),
            }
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
    incoming: bool,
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
        let invitation = match invitation {
            Invitation::Temporary(confirm) if self.runtime.is_temporary() => {
                let (first, second) = if self.responder {
                    (&remote, &local)
                } else {
                    (&local, &remote)
                };
                let mut context = b"BLE".to_vec();
                context.extend_from_slice(&first.encode());
                context.extend_from_slice(&second.encode());
                let comparison =
                    link.temporary_compare(!self.responder, &context, input_deadline)?;
                let role = if self.incoming {
                    BleRole::Peripheral
                } else {
                    BleRole::Central
                };
                comparison.confirm(&*confirm, role, input_deadline, self.cancelled)?
            }
            Invitation::Temporary(_) => return Err(auth("temporary trust scope required")),
            _ if self.runtime.is_temporary() => return Err(auth("temporary comparison required")),
            invitation => invitation.acquire(input_deadline, self.cancelled)?,
        };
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
    handshake: Handshake<'_>,
    on_stage: &mut dyn FnMut(HandoffStage) -> io::Result<()>,
) -> Result<AssociatedTransport, Error> {
    let runtime = lan.runtime();
    let selected_round = handshake.selected_round;
    let mut listener = None;
    let exchange = attempt.exchange(
        attempt.activity(),
        port.is_some(),
        port.is_some(),
        REQUEST.mode,
        |link, deadline| {
            let Authenticated {
                promotion,
                channel,
                request,
                deadline,
            } = handshake.run(link, REQUEST, deadline)?;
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
            })
        },
    );
    let handoff = (|| {
        let (pending, evidence, promotion) = exchange?;
        check_ble_selection(selected_round, pending.peer_id())?;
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
        let _ = Listener::close(executor, listener.take());
    }
    Ok(AssociatedTransport::new(handoff?, listener))
}
