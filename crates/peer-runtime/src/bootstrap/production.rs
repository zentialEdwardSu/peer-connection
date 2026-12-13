//! Real-device SPAKE2 and Noise bootstrap for LAN and supervised Wi-Fi Direct.

use std::{
    io,
    net::SocketAddrV4,
    sync::Arc,
    time::{Duration, Instant},
};

use peer_platform::{BleDriver, BleGeneration, BleRole};
use peer_proto::bootstrap::{
    BootstrapAccept, BootstrapCapabilities, BootstrapMessage, BootstrapMode, BootstrapOffer,
    BootstrapRequest, BootstrapRole, RecordKind, WifiBand,
};
use peer_security::{
    bootstrap::{BootstrapRole as HandshakeRole, PendingBootstrap, SpakeExchange},
    noise::{NoiseInitiator, NoiseResponder},
};

use crate::{
    Error, Host, PeerId, PeerRuntime,
    transport::first_pair::{FirstPair, FirstPairListener},
};

use super::{
    PAIR_REQUEST_SEQUENCE, RESUME_REQUEST_SEQUENCE as SEQ, SecureBootstrap,
    ble::{Activity, RecordLink, invalid},
    handoff::{
        AcceptedHandoff, AssociatedHandoff, LanScope, Report, TrustSnapshot, VerificationEvidence,
        VerificationSession,
    },
    new_handoff_id,
};

pub use super::ble::Mtu;
pub use peer_security::bootstrap::SpakeInvitation;

#[cfg(test)]
mod tests;

// Old blocking callers may supply a current-thread runtime, which must drive
// its own reactor. Async callers already drive it and need only a Handle.
#[derive(Clone, Copy)]
enum Executor<'a> {
    OwnedByCaller(&'a tokio::runtime::Runtime),
    Running(&'a tokio::runtime::Handle),
}

impl Executor<'_> {
    fn block_on<F: Future>(self, future: F) -> F::Output {
        match self {
            Self::OwnedByCaller(rt) => rt.block_on(future),
            Self::Running(handle) => handle.block_on(future),
        }
    }

    fn handle(&self) -> &tokio::runtime::Handle {
        match self {
            Self::OwnedByCaller(rt) => rt.handle(),
            Self::Running(handle) => handle,
        }
    }
}

mod p2p;
pub use p2p::{P2p, P2pClientMode, prepare_group_owner, verify_p2p_pair, verify_p2p_resume};

pub(super) mod live;
pub use live::{
    HandoffAuthentication, HandoffBle, HandoffInfo, HandoffRequest, HandoffSession, HandoffStage,
    Invitation, InvitationProvider, establish_lan, establish_p2p,
};

/// Checks whether a requested frequency has an exact protocol representation.
#[must_use]
pub fn p2p_frequency_is_valid(mhz: u32) -> bool {
    WifiBand::from_frequency_mhz(mhz).is_some()
}

const REQUEST: BootstrapRequest = BootstrapRequest {
    capabilities: BootstrapCapabilities::LAN,
    mode: BootstrapMode::Lan,
    peer_id: None,
};

/// A single production BLE Resume attempt.
pub struct Resume<'a> {
    /// Selected radio driver.
    pub ble: &'a dyn BleDriver,
    /// Fresh generation for the driver.
    pub generation: BleGeneration,
    /// Physical or capped software MTU.
    pub mtu: Mtu,
    /// Peer already pinned in the runtime's store.
    pub peer: PeerId,
    /// Overall BLE discovery and exchange deadline.
    pub deadline: Instant,
    /// Cancellation flag. Must be inexpensive to check.
    pub cancelled: &'a dyn Fn() -> bool,
}

impl Resume<'_> {
    /// Connects as central, authenticates the LAN offer and stops BLE.
    ///
    /// # Errors
    /// Rejects protocol, trust, lease or cleanup failure.
    pub fn initiate(&self, lan: &LanScope) -> io::Result<AcceptedHandoff> {
        self.run(lan, None, &mut |_| Ok(()))
    }

    /// Advertises as peripheral, offers the already running listener and stops BLE.
    ///
    /// # Errors
    /// Rejects protocol, trust, lease or cleanup failure.
    pub fn respond(
        &self,
        lan: &LanScope,
        host: &Host,
        ready: &mut dyn FnMut(&str) -> io::Result<()>,
    ) -> io::Result<AcceptedHandoff> {
        if !host.matches_runtime(lan.runtime()) {
            return Err(invalid("V5 host is outside the selected LAN lease"));
        }
        let std::net::SocketAddr::V4(endpoint) = host.local_addr() else {
            return Err(invalid("LAN offer requires an IPv4 listener"));
        };
        if *endpoint.ip() != lan.source() || endpoint.port() == 0 {
            return Err(invalid("LAN listener is outside the selected interface"));
        }
        self.run(lan, Some(endpoint), ready)
    }

    fn run(
        &self,
        lan: &LanScope,
        listener: Option<SocketAddrV4>,
        ready: &mut dyn FnMut(&str) -> io::Result<()>,
    ) -> io::Result<AcceptedHandoff> {
        let runtime = lan.runtime();
        let trust = TrustSnapshot::capture(runtime, self.peer).map_err(auth)?;
        let cancelled = || (self.cancelled)() || trust.check(runtime, self.peer).is_err();
        let (pending, evidence, ()) = BleAttempt {
            ble: self.ble,
            generation: self.generation,
            mtu: self.mtu,
            deadline: self.deadline,
            cancelled: &cancelled,
        }
        .run(
            listener.is_some(),
            "resume",
            "lan",
            ready,
            |link, responder, deadline| {
                noise(link, runtime, self.peer, REQUEST, responder, deadline)
            },
            |link, channel, request, deadline| {
                lan_exchange(link, channel, request, listener, lan, SEQ, deadline)
            },
        )?;
        AcceptedHandoff::new(runtime, pending, trust, evidence).map_err(auth)
    }
}

/// A single first-production-pair attempt using a private, expiring invitation.
pub struct Pair<'a> {
    /// Selected radio driver.
    pub ble: &'a dyn BleDriver,
    /// Fresh generation for the driver.
    pub generation: BleGeneration,
    /// Physical or capped software MTU.
    pub mtu: Mtu,
    /// One-use SPAKE2 invitation supplied through a private channel.
    pub invitation: SpakeInvitation,
    /// Overall BLE discovery and TCP promotion deadline.
    pub deadline: Instant,
    /// Inexpensive caller cancellation test.
    pub cancelled: Arc<dyn Fn() -> bool + Send + Sync>,
}

struct BleAttempt<'a> {
    ble: &'a dyn BleDriver,
    generation: BleGeneration,
    mtu: Mtu,
    deadline: Instant,
    cancelled: &'a dyn Fn() -> bool,
}

#[derive(Clone, Copy)]
struct BleSetup<'a> {
    responder: bool,
    mode: &'a str,
    network: &'a str,
    selected: bool,
}

struct BleExchange<T> {
    pending: PendingBootstrap,
    endpoint: SocketAddrV4,
    state: T,
    deadline: Instant,
    handshake: Duration,
    handoff: Duration,
}

enum Promotion {
    Pair(FirstPair),
    Resume(TrustSnapshot, PeerId),
}

impl Promotion {
    fn sequence(&self) -> u16 {
        match self {
            Self::Pair(_) => PAIR_REQUEST_SEQUENCE,
            Self::Resume(..) => SEQ,
        }
    }

    fn check(&self, runtime: &PeerRuntime) -> Result<(), Error> {
        match self {
            Self::Pair(first) => first.check(),
            Self::Resume(trust, peer) => trust.check(runtime, *peer),
        }
    }

    fn check_channel(&self, runtime: &PeerRuntime, channel: &SecureBootstrap) -> Result<(), Error> {
        self.check(runtime)?;
        if let Self::Resume(trust, _) = self {
            trust.check_channel(channel)?;
        }
        Ok(())
    }
}

enum Listener {
    First(FirstPairListener),
    Pinned(Box<Host>),
}

impl Listener {
    async fn open(
        promotion: &Promotion,
        runtime: &PeerRuntime,
        bind: std::net::SocketAddr,
        quic: bool,
    ) -> Result<Self, Error> {
        Ok(match promotion {
            Promotion::Pair(first) => Self::First(first.on_route(runtime)?.listen(bind).await?),
            Promotion::Resume(trust, peer) => {
                trust.check(runtime, *peer)?;
                Self::Pinned(Box::new(runtime.host_pinned(bind, *peer, quic).await?))
            }
        })
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        match self {
            Self::First(listener) => listener.local_addr(),
            Self::Pinned(host) => Ok(host.local_addr()),
        }
    }

    fn close(executor: Executor<'_>, listener: Option<Self>) -> io::Result<()> {
        if let Some(Self::Pinned(host)) = listener {
            executor.block_on(host.shutdown())?;
        }
        Ok(())
    }
}

struct AssociatedTransport {
    handoff: AssociatedHandoff,
    host: Option<Box<Host>>,
}

impl AssociatedTransport {
    fn new(handoff: AssociatedHandoff, listener: Option<Listener>) -> Self {
        let host = match listener {
            Some(Listener::Pinned(host)) => Some(host),
            _ => None,
        };
        Self { handoff, host }
    }
}

async fn associate_transport(
    runtime: &PeerRuntime,
    promotion: Promotion,
    pending: PendingBootstrap,
    evidence: VerificationEvidence,
    listener: &mut Option<Listener>,
) -> Result<AssociatedHandoff, Error> {
    let initiator = listener.is_none();
    match promotion {
        Promotion::Pair(first) => {
            let first = first.on_route(runtime)?;
            let start = Instant::now();
            let peer = match listener.take() {
                Some(Listener::First(listener)) => first.accept(listener, pending).await?,
                None => first.dial(evidence.endpoint.into(), pending).await?,
                _ => return Err(Error::Protocol("unexpected first pairing listener")),
            };
            evidence
                .associate_first(peer, initiator, start.elapsed())
                .await
        }
        Promotion::Resume(trust, _) => {
            let accepted = AcceptedHandoff::new(runtime, pending, trust, evidence)?;
            match listener.as_mut() {
                Some(Listener::Pinned(host)) => {
                    host.activate();
                    accepted.associate_accept(host, None).await
                }
                None => accepted.associate_dial(None).await,
                _ => Err(Error::Protocol("unexpected pinned handoff listener")),
            }
        }
    }
}

impl BleAttempt<'_> {
    fn run<T>(
        &self,
        responder: bool,
        mode: &str,
        network: &str,
        ready: &mut dyn FnMut(&str) -> io::Result<()>,
        handshake: impl FnOnce(
            &mut RecordLink<'_, '_>,
            bool,
            Instant,
        ) -> io::Result<(SecureBootstrap, BootstrapRequest)>,
        handoff: impl FnOnce(
            &mut RecordLink<'_, '_>,
            SecureBootstrap,
            BootstrapRequest,
            Instant,
        ) -> io::Result<(PendingBootstrap, SocketAddrV4, T)>,
    ) -> io::Result<(PendingBootstrap, VerificationEvidence, T)> {
        self.exchange(
            BleSetup {
                responder,
                mode,
                network,
                selected: false,
            },
            ready,
            |link, deadline| {
                let start = Instant::now();
                let (channel, request) = handshake(link, responder, deadline)?;
                let handshake = start.elapsed();
                let start = Instant::now();
                let (pending, endpoint, state) = handoff(link, channel, request, deadline)?;
                Ok(BleExchange {
                    pending,
                    endpoint,
                    state,
                    deadline,
                    handshake,
                    handoff: start.elapsed(),
                })
            },
        )
    }

    fn exchange<T>(
        &self,
        setup: BleSetup<'_>,
        ready: &mut dyn FnMut(&str) -> io::Result<()>,
        exchange: impl FnOnce(&mut RecordLink<'_, '_>, Instant) -> io::Result<BleExchange<T>>,
    ) -> io::Result<(PendingBootstrap, VerificationEvidence, T)> {
        let BleSetup {
            responder,
            mode,
            network,
            selected,
        } = setup;
        require_ble_role(self.ble, responder)?;
        let started = Instant::now();
        let mut activity = Activity::new(self.ble, self.generation, self.cancelled);
        let exchange = (|| {
            if selected {
                activity.take_started();
            } else {
                let state = activity.start(responder, self.deadline)?;
                if responder {
                    ready(&format!(
                        "advertising={state:?} mode={mode} network={network}"
                    ))?;
                } else {
                    let candidate = activity.candidate(self.deadline)?;
                    activity.connect(candidate, self.deadline)?;
                }
            }
            let mut link = activity.link(!responder, self.mtu, self.deadline)?;
            let cold = started.elapsed();
            let deadline = if network == "lan" {
                self.deadline.min(Instant::now() + Duration::from_secs(15))
            } else {
                self.deadline
            };
            if !responder {
                link.settle(Duration::from_millis(125), deadline)?;
            }
            let BleExchange {
                pending,
                endpoint,
                state,
                deadline,
                handshake,
                handoff,
            } = exchange(&mut link, deadline)?;
            let evidence = VerificationEvidence::new(
                &pending,
                endpoint,
                started,
                self.deadline,
                cold,
                handshake,
                handoff,
            );
            let close = deadline
                .min(pending.deadline())
                .min(Instant::now() + Duration::from_secs(4));
            if responder {
                link.wait_closed(close)?;
            } else {
                link.close_after_accept(Duration::from_millis(350), close)?;
            }
            Ok::<_, io::Error>((pending, evidence, state))
        })();
        let stopped = activity.stop();
        let accepted = exchange?;
        stopped?;
        if (self.cancelled)() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(accepted)
    }
}

fn require_ble_role(ble: &dyn BleDriver, responder: bool) -> io::Result<()> {
    if !ble.supports_confirmed_stop() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "production BLE handoff requires confirmed stop",
        ));
    }
    let role = if responder {
        BleRole::Peripheral
    } else {
        BleRole::Central
    };
    if !ble.roles().contains(&role) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "selected BLE role is unsupported",
        ));
    }
    Ok(())
}

fn spake(
    link: &mut RecordLink<'_, '_>,
    local_peer: PeerId,
    epoch: u64,
    invitation: SpakeInvitation,
    request: BootstrapRequest,
    responder: bool,
    deadline: Instant,
) -> io::Result<(SecureBootstrap, BootstrapRequest)> {
    let role = if responder {
        HandshakeRole::Responder
    } else {
        HandshakeRole::Initiator
    };
    let mut channel = super::pair::exchange(
        link,
        deadline,
        role,
        request.capabilities.bits(),
        |local, remote| SpakeExchange::start(role, local, remote, invitation, local_peer, epoch),
    )?;
    let request = pair_request(link, &mut channel, local_peer, request, responder, deadline)?;
    Ok((channel, request))
}

fn pair_request(
    link: &mut RecordLink<'_, '_>,
    channel: &mut SecureBootstrap,
    local_peer: PeerId,
    request: BootstrapRequest,
    responder: bool,
    deadline: Instant,
) -> io::Result<BootstrapRequest> {
    let request = if responder {
        let record = link.receive(deadline)?;
        channel
            .open(&record, |message| match message {
                BootstrapMessage::Request(request) => Ok(request),
                _ => Err(invalid("expected first pairing request")),
            })
            .map_err(auth)??
    } else {
        let request = BootstrapRequest {
            peer_id: Some(local_peer),
            ..request
        };
        let record = channel
            .seal(PAIR_REQUEST_SEQUENCE, &BootstrapMessage::Request(request))
            .map_err(auth)?;
        link.send(&record, deadline)?;
        request
    };
    Ok(request)
}

fn noise(
    link: &mut RecordLink<'_, '_>,
    runtime: &PeerRuntime,
    peer: PeerId,
    request: BootstrapRequest,
    responder: bool,
    deadline: Instant,
) -> io::Result<(SecureBootstrap, BootstrapRequest)> {
    let (channel, request, _) = noise_with_peer(
        link,
        runtime,
        Some(peer),
        request,
        responder,
        deadline,
        None,
    )?;
    Ok((channel, request))
}

fn noise_with_peer(
    link: &mut RecordLink<'_, '_>,
    runtime: &PeerRuntime,
    peer: Option<PeerId>,
    request: BootstrapRequest,
    responder: bool,
    deadline: Instant,
    first: Option<peer_proto::bootstrap::Record>,
) -> io::Result<(SecureBootstrap, BootstrapRequest, PeerId)> {
    let (identity, pins) = runtime.bootstrap_identity();
    if responder {
        let init = if let Some(record) = first {
            super::decode_handshake(RecordKind::ResumeInit, &record).map_err(auth)?;
            record.payload
        } else {
            link.receive_flight(RecordKind::ResumeInit, deadline)?
        };
        let (noise, reply) = NoiseResponder::reply(identity, pins, peer, &init).map_err(auth)?;
        link.send_flight(RecordKind::ResumeReply, &reply, deadline)?;
        let request = link.receive(deadline)?;
        SecureBootstrap::confirm_resume_peer(noise, &request).map_err(auth)
    } else {
        let peer = peer.ok_or_else(|| invalid("outgoing resumption requires an expected pin"))?;
        let (noise, init) = NoiseInitiator::start(identity, pins, peer).map_err(auth)?;
        link.send_flight(RecordKind::ResumeInit, &init, deadline)?;
        let reply = link.receive_flight(RecordKind::ResumeReply, deadline)?;
        let mut channel = SecureBootstrap::new(noise.finish(&reply).map_err(auth)?);
        let record = channel
            .seal(SEQ, &BootstrapMessage::Request(request))
            .map_err(auth)?;
        link.send(&record, deadline)?;
        Ok((channel, request, peer))
    }
}

fn lan_exchange(
    link: &mut RecordLink<'_, '_>,
    mut channel: SecureBootstrap,
    request: BootstrapRequest,
    listener: Option<SocketAddrV4>,
    lan: &LanScope,
    sequence: u16,
    deadline: Instant,
) -> io::Result<(PendingBootstrap, SocketAddrV4, ())> {
    let pair = sequence == PAIR_REQUEST_SEQUENCE;
    check_lan_request(request, pair)?;
    let endpoint = if let Some(endpoint) = listener {
        lan.runtime().check_route()?;
        let handoff_id = new_handoff_id().map_err(auth)?;
        let offer = BootstrapOffer {
            handoff_id,
            ttl_seconds: 15,
            role: BootstrapRole::LanHost,
            mode: BootstrapMode::Lan,
            band: WifiBand::Unspecified,
            channel: 0,
            address: *endpoint.ip(),
            port: endpoint.port(),
            ssid: &[],
            passphrase: &[],
            peer_id: pair.then(|| lan.runtime().peer_id()),
        };
        let record = channel
            .seal(sequence, &BootstrapMessage::Offer(offer))
            .map_err(auth)?;
        link.send(&record, deadline)?;
        let record = link.receive(deadline)?;
        channel
            .open(&record, |message| {
                if message != BootstrapMessage::Accept(BootstrapAccept { handoff_id }) {
                    return Err(invalid("unexpected LAN handoff acceptance"));
                }
                Ok(())
            })
            .map_err(auth)??;
        endpoint
    } else {
        let record = link.receive(deadline)?;
        let (handoff_id, endpoint) = channel
            .open(&record, |message| {
                let BootstrapMessage::Offer(offer) = message else {
                    return Err(invalid("expected LAN handoff offer"));
                };
                offer.validate_against(&request).map_err(auth)?;
                let endpoint = SocketAddrV4::new(offer.address, offer.port);
                lan.check_destination(endpoint).map_err(auth)?;
                Ok((offer.handoff_id, endpoint))
            })
            .map_err(auth)??;
        let record = channel
            .seal(
                sequence + 1,
                &BootstrapMessage::Accept(BootstrapAccept { handoff_id }),
            )
            .map_err(auth)?;
        link.send(&record, deadline)?;
        endpoint
    };
    Ok((channel.into_pending().map_err(auth)?, endpoint, ()))
}

fn check_lan_request(request: BootstrapRequest, pair: bool) -> io::Result<()> {
    if request.capabilities != REQUEST.capabilities
        || request.mode != REQUEST.mode
        || request.peer_id.is_some() != pair
    {
        return Err(invalid("wireless request is outside the LAN-only policy"));
    }
    Ok(())
}

fn auth(_: impl std::fmt::Debug) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "BLE authentication or network policy rejected",
    )
}

/// Optional V5 setup for an end-to-end C3 validation run.
#[derive(Clone, Copy)]
pub enum Verification {
    /// Scan for the pinned peer. Optionally establish a live session before scanning.
    Central {
        /// Previously known address for the pre-warm scenario.
        warm: Option<SocketAddrV4>,
    },
    /// Start an IPv4 V5 listener and then advertise its authenticated LAN offer.
    Peripheral {
        /// Port to bind. Zero requests an ephemeral port.
        port: u16,
        /// Wait for the pre-warmed pinned session before advertising.
        warm: bool,
        /// Leave UDP absent at the host, while the client still tries QUIC with Auto.
        udp_unavailable: bool,
    },
}

/// Executes the opted-in verification on this thread using the supplied I/O executor.
/// Call outside an async executor thread. The associated listener stays alive through FIN.
///
/// # Errors
/// Returns a fixed-stage error on failed trust, BLE, routing or transfer verification.
pub fn verify(
    executor: &tokio::runtime::Runtime,
    lan: &LanScope,
    resume: &Resume<'_>,
    scenario: Verification,
    bytes: u64,
    report: &mut dyn FnMut(&str) -> io::Result<()>,
) -> Result<Report, crate::Error> {
    use crate::TransportPolicy;
    use tokio::time::timeout_at;

    require_ble_role(
        resume.ble,
        matches!(&scenario, Verification::Peripheral { .. }),
    )?;
    TrustSnapshot::capture(lan.runtime(), resume.peer)?;
    let deadline = resume.deadline.into();
    match scenario {
        Verification::Central { warm } => {
            let session = if let Some(endpoint) = warm {
                lan.check_destination(endpoint)?;
                Some(executor.block_on(async {
                    timeout_at(
                        deadline,
                        lan.runtime().client().connect_with_policy(
                            endpoint.into(),
                            resume.peer,
                            TransportPolicy::Auto,
                        ),
                    )
                    .await
                    .map_err(|_| Error::Timeout)?
                })?)
            } else {
                None
            };
            let _warm_cleanup = session.clone().map(VerificationSession);
            let accepted = resume.initiate(lan)?;
            report("stage=ble_stopped mode=resume route=lan")?;
            cancellable(
                Executor::OwnedByCaller(executor),
                resume.cancelled,
                accepted.dial(session, bytes),
            )
        }
        Verification::Peripheral {
            port,
            warm,
            udp_unavailable,
        } => {
            let bind = SocketAddrV4::new(lan.source(), port).into();
            let mut host = executor.block_on(async {
                #[cfg(feature = "quic")]
                if !udp_unavailable {
                    return lan.runtime().host_quic(bind).await;
                }
                let _ = udp_unavailable;
                lan.runtime().host(bind).await
            })?;
            report(&format!(
                "listening={} udp_available={} prewarm={warm}",
                host.local_addr(),
                cfg!(feature = "quic") && !udp_unavailable
            ))?;
            let session = if warm {
                Some(executor.block_on(async {
                    // The warm connection must be for this explicit pin and route.
                    timeout_at(deadline, async {
                        loop {
                            if (resume.cancelled)() {
                                return Err(Error::Disconnected);
                            }
                            match tokio::time::timeout(Duration::from_millis(100), host.accept())
                                .await
                            {
                                Ok(Some(peer))
                                    if lan.runtime().can_reuse(
                                        &peer,
                                        resume.peer,
                                        TransportPolicy::Auto,
                                    ) =>
                                {
                                    return Ok(peer);
                                }
                                Ok(Some(other)) => other.close(),
                                Ok(None) => return Err(Error::Disconnected),
                                Err(_) => {}
                            }
                        }
                    })
                    .await
                    .map_err(|_| Error::Timeout)?
                })?)
            } else {
                None
            };
            let _warm_cleanup = session.clone().map(VerificationSession);
            let accepted = resume.respond(lan, &host, report)?;
            report("stage=ble_stopped mode=resume route=lan")?;
            cancellable(
                Executor::OwnedByCaller(executor),
                resume.cancelled,
                accepted.accept(&mut host, session, bytes),
            )
        }
    }
}

fn cancellable<T>(
    executor: Executor<'_>,
    cancelled: &dyn Fn() -> bool,
    future: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    executor.block_on(async {
        tokio::select! {
            biased;
            () = async {
                while !cancelled() { tokio::time::sleep(Duration::from_millis(25)).await; }
            } => Err(Error::Disconnected),
            result = future => result,
        }
    })
}

/// Runs first pairing with a dedicated TCP-only listener. A port selects the peripheral role.
/// The listener is only polled after the local radio confirms its stop.
///
/// # Errors
/// Returns an error if authentication, local or remote persistence, or bidirectional verification fails.
/// After an interrupted promotion, durable trust can exist on either endpoint. Inspect each store
/// and explicitly revoke any partial pins before retrying with a fresh invitation.
pub fn verify_pair(
    executor: &tokio::runtime::Runtime,
    lan: &LanScope,
    pair: Pair<'_>,
    port: Option<u16>,
    bytes: u64,
    report: &mut dyn FnMut(&str) -> io::Result<()>,
) -> Result<Report, Error> {
    super::handoff::validate_bytes(bytes)?;
    require_ble_role(pair.ble, port.is_some())?;
    let first = FirstPair::begin(lan.runtime(), pair.deadline, pair.cancelled.clone())?;
    let listener = port
        .map(|port| executor.block_on(first.listen(SocketAddrV4::new(lan.source(), port).into())))
        .transpose()?;
    let endpoint = listener
        .as_ref()
        .map(|listener| match listener.local_addr()? {
            std::net::SocketAddr::V4(address) => Ok(address),
            std::net::SocketAddr::V6(_) => Err(invalid("first pairing listener requires IPv4")),
        })
        .transpose()?;
    if let Some(endpoint) = endpoint {
        report(&format!("listening={endpoint} mode=pair carrier=Tcp"))?;
    }
    let epoch = first.epoch();
    let cancelled = || (pair.cancelled)() || first.check().is_err();
    let (pending, evidence, ()) = BleAttempt {
        ble: pair.ble,
        generation: pair.generation,
        mtu: pair.mtu,
        deadline: pair.deadline,
        cancelled: &cancelled,
    }
    .run(
        endpoint.is_some(),
        "pair",
        "lan",
        report,
        |link, responder, deadline| {
            spake(
                link,
                lan.runtime().peer_id(),
                epoch,
                pair.invitation,
                REQUEST,
                responder,
                deadline,
            )
        },
        |link, channel, request, deadline| {
            lan_exchange(
                link,
                channel,
                request,
                endpoint,
                lan,
                PAIR_REQUEST_SEQUENCE,
                deadline,
            )
        },
    )?;
    report("stage=ble_stopped mode=pair route=lan")?;
    let mut listener = listener.map(Listener::First);
    let result = cancellable(Executor::OwnedByCaller(executor), &*pair.cancelled, async {
        associate_transport(
            lan.runtime(),
            Promotion::Pair(first),
            pending,
            evidence,
            &mut listener,
        )
        .await?
        .verify(bytes)
        .await
    });
    if result.is_err() {
        report("pair=incomplete inspect_both_stores=true")?;
    }
    result
}
