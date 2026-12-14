//! Real-device SPAKE2 and Noise bootstrap for LAN and supervised Wi-Fi Direct.

use std::{
    io,
    net::SocketAddrV4,
    time::{Duration, Instant},
};

use peer_platform::{BleDriver, BleGeneration, BleRole};
use peer_proto::bootstrap::{
    BootstrapAccept, BootstrapCapabilities, BootstrapMessage, BootstrapMode, BootstrapOffer,
    BootstrapRequest, BootstrapRole, RecordKind, WifiBand,
};
use peer_security::{
    bootstrap::{BootstrapRole as HandshakeRole, PendingBootstrap},
    noise::{NoiseInitiator, NoiseResponder},
};

use crate::{
    Error, Host, PeerId, PeerRuntime,
    transport::first_pair::{FirstPair, FirstPairListener},
};

use super::{
    PAIR_REQUEST_SEQUENCE, RESUME_REQUEST_SEQUENCE as SEQ, SecureBootstrap,
    ble::{Activity, RecordLink, invalid},
    handoff::{AcceptedHandoff, AssociatedHandoff, LanScope, TrustSnapshot, VerificationEvidence},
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
pub use p2p::{P2p, P2pClientMode, prepare_group_owner};
#[cfg(test)]
#[path = "production/tests/attempts.rs"]
mod attempts;
#[cfg(test)]
use attempts::{Pair, Resume, noise, spake};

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

struct BleAttempt<'a> {
    ble: &'a dyn BleDriver,
    generation: BleGeneration,
    mtu: Mtu,
    deadline: Instant,
    cancelled: &'a dyn Fn() -> bool,
}

#[derive(Clone, Copy)]
struct BleSetup {
    responder: bool,
    network: BootstrapMode,
    selected: bool,
}

struct BleExchange<T> {
    pending: PendingBootstrap,
    endpoint: SocketAddrV4,
    state: T,
    deadline: Instant,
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
            let peer = match listener.take() {
                Some(Listener::First(listener)) => first.accept(listener, pending).await?,
                None => first.dial(evidence.endpoint.into(), pending).await?,
                _ => return Err(Error::Protocol("unexpected first pairing listener")),
            };
            evidence.associate_first(peer, initiator).await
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
    fn exchange<T>(
        &self,
        setup: BleSetup,
        ready: impl FnOnce() -> io::Result<()>,
        exchange: impl FnOnce(&mut RecordLink<'_, '_>, Instant) -> io::Result<BleExchange<T>>,
    ) -> io::Result<(PendingBootstrap, VerificationEvidence, T)> {
        let BleSetup {
            responder,
            network,
            selected,
        } = setup;
        require_ble_role(self.ble, responder)?;
        let mut activity = Activity::new(self.ble, self.generation, self.cancelled);
        let exchange = (|| {
            if selected {
                activity.take_started();
            } else {
                activity.start(responder, self.deadline)?;
                if responder {
                    ready()?;
                } else {
                    let candidate = activity.candidate(self.deadline)?;
                    activity.connect(candidate, self.deadline)?;
                }
            }
            let mut link = activity.link(!responder, self.mtu, self.deadline)?;
            let deadline = if network == BootstrapMode::Lan {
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
            } = exchange(&mut link, deadline)?;
            let evidence = VerificationEvidence::new(&pending, endpoint, self.deadline);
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
