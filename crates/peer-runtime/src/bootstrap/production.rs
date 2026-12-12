//! Real-device Noise bootstrap over an already authorized LAN interface.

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
use peer_security::noise::{NoiseInitiator, NoiseResponder};

use crate::{Host, PeerId, PeerRuntime};

use super::{
    RESUME_REQUEST_SEQUENCE as SEQ, SecureBootstrap,
    ble::{Activity, RecordLink, invalid},
    handoff::{AcceptedHandoff, LanScope, Report, TrustSnapshot, VerificationSession},
    new_handoff_id,
};

pub use super::ble::Mtu;

#[cfg(test)]
mod tests;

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
    fn require_confirmed_stop(&self) -> io::Result<()> {
        if !self.ble.supports_confirmed_stop() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "production BLE handoff requires confirmed stop",
            ));
        }
        Ok(())
    }

    /// Connects as central, authenticates the LAN offer and stops BLE.
    ///
    /// # Errors
    /// Rejects protocol, trust, lease or cleanup failure.
    pub fn initiate(&self, lan: &LanScope) -> io::Result<AcceptedHandoff> {
        self.require_confirmed_stop()?;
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
        self.require_confirmed_stop()?;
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
        let started = Instant::now();
        let mut activity = Activity::new(self.ble, self.generation, &cancelled);
        let exchange: io::Result<_> = (|| {
            let responder = listener.is_some();
            let state = activity.start(responder, self.deadline)?;
            if responder {
                ready(&format!("advertising={state:?} mode=resume network=lan"))?;
            } else {
                let candidate = activity.candidate(self.deadline)?;
                activity.connect(candidate, self.deadline)?;
            }
            let mut link = activity.link(!responder, self.mtu, self.deadline)?;
            let cold = started.elapsed();
            let deadline = self.deadline.min(Instant::now() + Duration::from_secs(15));
            if !responder {
                link.settle(Duration::from_millis(125), deadline)?;
            }
            let handshake = Instant::now();
            let (channel, request) = noise(&mut link, runtime, self.peer, responder, deadline)?;
            let handshook = handshake.elapsed();
            let plan = Instant::now();
            let (pending, endpoint) =
                lan_exchange(&mut link, channel, request, listener, lan, deadline)?;
            let handoff = plan.elapsed();
            let close = deadline
                .min(pending.deadline())
                .min(Instant::now() + Duration::from_secs(4));
            if responder {
                link.wait_closed(close)?;
            } else {
                link.settle(Duration::from_millis(350), close)?;
                link.disconnect(close)?;
            }
            Ok((pending, endpoint, cold, handshook, handoff))
        })();
        let stopped = activity.stop();
        let (pending, endpoint, cold, handshake, handoff) = exchange?;
        stopped?;
        if cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        AcceptedHandoff::new(lan, pending, endpoint, trust, cold, handshake, handoff).map_err(auth)
    }
}

fn noise(
    link: &mut RecordLink<'_, '_>,
    runtime: &PeerRuntime,
    peer: PeerId,
    responder: bool,
    deadline: Instant,
) -> io::Result<(SecureBootstrap, BootstrapRequest)> {
    let (identity, pins) = runtime.bootstrap_identity();
    if responder {
        let init = link.receive_flight(RecordKind::ResumeInit, deadline)?;
        let (noise, reply) =
            NoiseResponder::reply(identity, pins, Some(peer), &init).map_err(auth)?;
        link.send_flight(RecordKind::ResumeReply, &reply, deadline)?;
        let request = link.receive(deadline)?;
        SecureBootstrap::confirm_resume(noise, &request).map_err(auth)
    } else {
        let (noise, init) = NoiseInitiator::start(identity, pins, peer).map_err(auth)?;
        link.send_flight(RecordKind::ResumeInit, &init, deadline)?;
        let reply = link.receive_flight(RecordKind::ResumeReply, deadline)?;
        let mut channel = SecureBootstrap::new(noise.finish(&reply).map_err(auth)?);
        let record = channel
            .seal(SEQ, &BootstrapMessage::Request(REQUEST))
            .map_err(auth)?;
        link.send(&record, deadline)?;
        Ok((channel, REQUEST))
    }
}

fn lan_exchange(
    link: &mut RecordLink<'_, '_>,
    mut channel: SecureBootstrap,
    request: BootstrapRequest,
    listener: Option<SocketAddrV4>,
    lan: &LanScope,
    deadline: Instant,
) -> io::Result<(peer_security::bootstrap::PendingBootstrap, SocketAddrV4)> {
    if request != REQUEST {
        return Err(invalid("wireless request is outside the LAN-only policy"));
    }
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
            peer_id: None,
        };
        let record = channel
            .seal(SEQ, &BootstrapMessage::Offer(offer))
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
                SEQ + 1,
                &BootstrapMessage::Accept(BootstrapAccept { handoff_id }),
            )
            .map_err(auth)?;
        link.send(&record, deadline)?;
        endpoint
    };
    Ok((channel.into_pending().map_err(auth)?, endpoint))
}

fn auth(_: impl std::fmt::Debug) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "BLE Resume authentication or LAN policy rejected",
    )
}

/// Optional V5 setup for an end-to-end C3 validation run.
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
    use crate::{Error, TransportPolicy};
    use tokio::time::{sleep, timeout_at};

    resume.require_confirmed_stop()?;
    let role = match scenario {
        Verification::Central { .. } => BleRole::Central,
        Verification::Peripheral { .. } => BleRole::Peripheral,
    };
    if !resume.ble.roles().contains(&role) {
        return Err(Error::Protocol("selected BLE role is unsupported"));
    }
    TrustSnapshot::capture(lan.runtime(), resume.peer)?;

    let guarded = |future: std::pin::Pin<&mut dyn Future<Output = Result<Report, Error>>>| {
        executor.block_on(async {
            tokio::select! {
                biased;
                () = async {
                    while !(resume.cancelled)() { sleep(Duration::from_millis(25)).await; }
                } => Err(Error::Disconnected),
                result = future => result,
            }
        })
    };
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
            guarded(std::pin::pin!(accepted.dial(session, bytes)).as_mut())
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
            guarded(std::pin::pin!(accepted.accept(&mut host, session, bytes)).as_mut())
        }
    }
}
