use super::*;
use crate::bootstrap::handoff::{Report, VerificationSession};
use peer_platform::BleRole;
use peer_security::bootstrap::SpakeExchange;
use std::sync::Arc;
pub(super) struct Resume<'a> {
    pub ble: &'a dyn BleDriver,
    pub generation: BleGeneration,
    pub peer: PeerId,
    pub deadline: Instant,
    pub cancelled: &'a dyn Fn() -> bool,
}

impl Resume<'_> {
    pub(super) fn initiate(&self, lan: &LanScope) -> io::Result<AcceptedHandoff> {
        self.run(lan, None, &mut |_| Ok(()))
    }

    pub(super) fn respond(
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
            deadline: self.deadline,
            cancelled: &cancelled,
        }
        .run(
            listener.is_some(),
            BootstrapMode::Lan,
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

pub(super) struct Pair<'a> {
    pub ble: &'a dyn BleDriver,
    pub generation: BleGeneration,
    pub invitation: SpakeInvitation,
    pub deadline: Instant,
    pub cancelled: Arc<dyn Fn() -> bool + Send + Sync>,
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

impl BleAttempt<'_> {
    pub(super) fn run<T>(
        &self,
        responder: bool,
        network: BootstrapMode,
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
        require_ble_role(self.ble, responder)?;
        let mut activity = self.activity();
        activity.start(responder, self.deadline)?;
        if responder {
            ready("advertising=ready")?;
        } else {
            let candidate = activity.candidate(self.deadline)?;
            activity.connect(candidate, self.deadline)?;
        }
        self.exchange(activity, responder, responder, network, |link, deadline| {
            let (channel, request) = handshake(link, responder, deadline)?;
            let (pending, endpoint, state) = handoff(link, channel, request, deadline)?;
            Ok(BleExchange {
                pending,
                endpoint,
                state,
                deadline,
            })
        })
    }
}
pub(super) fn spake(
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
    let mut channel = crate::bootstrap::pair::exchange(
        link,
        deadline,
        role,
        request.capabilities.bits(),
        |local, remote| SpakeExchange::start(role, local, remote, invitation, local_peer, epoch),
    )?;
    let request = pair_request(link, &mut channel, local_peer, request, responder, deadline)?;
    Ok((channel, request))
}

pub(super) fn noise(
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

#[derive(Clone, Copy)]
pub(super) enum Verification {
    Central {
        warm: Option<SocketAddrV4>,
    },
    Peripheral {
        port: u16,
        warm: bool,
        udp_unavailable: bool,
    },
}

pub(super) fn verify(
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
            let _warm_cleanup = session.clone().map(VerificationSession::new);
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
            let _warm_cleanup = session.clone().map(VerificationSession::new);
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

pub(super) fn verify_pair(
    executor: &tokio::runtime::Runtime,
    lan: &LanScope,
    pair: Pair<'_>,
    port: Option<u16>,
    bytes: u64,
    report: &mut dyn FnMut(&str) -> io::Result<()>,
) -> Result<Report, Error> {
    crate::bootstrap::handoff::validate_bytes(bytes)?;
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
        deadline: pair.deadline,
        cancelled: &cancelled,
    }
    .run(
        endpoint.is_some(),
        BootstrapMode::Lan,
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
