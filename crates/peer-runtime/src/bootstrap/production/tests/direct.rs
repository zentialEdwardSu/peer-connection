use super::*;
use {
    super::super::{Pair, Resume, noise, spake},
    crate::bootstrap::handoff::{Report, TrustSnapshot, validate_bytes},
    crate::transport::first_pair::FirstPair,
    peer_platform::LeaseLoss,
    std::sync::Mutex,
};

pub(in crate::bootstrap::production) fn verify_p2p_pair(
    executor: &tokio::runtime::Runtime,
    runtime: &PeerRuntime,
    pair: Pair<'_>,
    p2p: &P2p,
    bytes: u64,
    report: &mut dyn FnMut(&str) -> io::Result<()>,
) -> Result<Report, Error> {
    let first = FirstPair::begin(runtime, pair.deadline, pair.cancelled.clone())?;
    let epoch = first.epoch();
    let cancelled = || {
        (pair.cancelled)()
            || runtime.trust_epoch() != epoch
            || runtime.check_route().is_err()
            || Instant::now() >= pair.deadline
    };
    let attempt = BleAttempt {
        ble: pair.ble,
        generation: pair.generation,
        mtu: pair.mtu,
        deadline: pair.deadline,
        cancelled: &cancelled,
    };
    Handoff {
        executor: crate::bootstrap::production::Executor::OwnedByCaller(executor),
        runtime,
        attempt: &attempt,
        p2p,
        live: false,
    }
    .run(
        Promotion::Pair(first),
        bytes,
        report,
        |link, responder, deadline| {
            spake(
                link,
                runtime.peer_id(),
                epoch,
                pair.invitation,
                P2P_REQUEST,
                responder,
                deadline,
            )
        },
    )
}

pub(in crate::bootstrap::production) fn verify_p2p_resume(
    executor: &tokio::runtime::Runtime,
    runtime: &PeerRuntime,
    resume: &Resume<'_>,
    p2p: &P2p,
    bytes: u64,
    report: &mut dyn FnMut(&str) -> io::Result<()>,
) -> Result<Report, Error> {
    let trust = TrustSnapshot::capture(runtime, resume.peer)?;
    let cancelled = || (resume.cancelled)() || trust.check(runtime, resume.peer).is_err();
    let attempt = BleAttempt {
        ble: resume.ble,
        generation: resume.generation,
        mtu: resume.mtu,
        deadline: resume.deadline,
        cancelled: &cancelled,
    };
    Handoff {
        executor: crate::bootstrap::production::Executor::OwnedByCaller(executor),
        runtime,
        attempt: &attempt,
        p2p,
        live: false,
    }
    .run(
        Promotion::Resume(trust, resume.peer),
        bytes,
        report,
        |link, responder, deadline| {
            noise(link, runtime, resume.peer, P2P_REQUEST, responder, deadline)
        },
    )
}

impl Handoff<'_> {
    fn run(
        &self,
        promotion: Promotion,
        bytes: u64,
        report: &mut dyn FnMut(&str) -> io::Result<()>,
        handshake: impl FnOnce(
            &mut RecordLink<'_, '_>,
            bool,
            Instant,
        ) -> io::Result<(SecureBootstrap, BootstrapRequest)>,
    ) -> Result<Report, Error> {
        let Self { attempt, p2p, .. } = *self;
        validate_bytes(bytes)?;
        let responder = p2p.port.is_some();
        if responder && (p2p.wrong_credentials || p2p.client_mode.is_some()) {
            return Err(Error::Protocol("client options require BLE central"));
        }
        let mode = match promotion {
            Promotion::Pair(_) => "pair",
            Promotion::Resume(..) => "resume",
        };
        let sequence = promotion.sequence();
        let owner_loss = Mutex::new(None::<LeaseLoss>);
        let cancelled = || {
            (attempt.cancelled)()
                || owner_loss
                    .lock()
                    .expect("owner loss")
                    .as_ref()
                    .is_some_and(LeaseLoss::is_lost)
        };
        let ble = BleAttempt {
            cancelled: &cancelled,
            ..*attempt
        };
        let (pending, evidence, network) = ble.run(
            responder,
            BootstrapMode::P2p,
            report,
            handshake,
            |link, channel, request, deadline| {
                exchange(
                    link,
                    channel,
                    request,
                    sequence,
                    deadline,
                    || {
                        let port = p2p.port.ok_or_else(|| invalid("missing GO port"))?;
                        self.open_group_listener(&promotion, port, |runtime| {
                            let lease = runtime
                                .wireless_lease()
                                .ok_or(io::ErrorKind::NotConnected)?;
                            *owner_loss.lock().expect("owner loss") = Some(lease.loss().clone());
                            Ok(())
                        })
                    },
                    p2p,
                )
            },
        )?;
        report(&format!("stage=ble_stopped mode={mode} route=p2p"))?;
        self.finish(promotion, pending, evidence, network, bytes, report)
    }

    fn finish(
        &self,
        promotion: Promotion,
        pending: PendingBootstrap,
        evidence: VerificationEvidence,
        network: Network,
        bytes: u64,
        report: &mut dyn FnMut(&str) -> io::Result<()>,
    ) -> Result<Report, Error> {
        let legacy_sta = matches!(self.p2p.client_mode, Some(P2pClientMode::LegacySta { .. }));
        let pair = matches!(promotion, Promotion::Pair(_));
        let deadline = self.attempt.deadline.min(pending.deadline());
        let (runtime, listener, frequency) = self.prepare_network(network, deadline)?;
        let result = self.on_network(
            &runtime,
            NetworkPromotion {
                promotion,
                pending,
                evidence,
                listener,
                frequency,
            },
            || report("stage=wireless_ready"),
            async move |transport| transport.handoff.verify(bytes).await,
        );
        let cleanup = runtime.close_owned_wireless();
        if cleanup.is_err() && legacy_sta {
            report("stage=wireless_cleanup_failed route=p2p")?;
        }
        if result.is_err() && pair {
            report("pair=incomplete inspect_both_stores=true")?;
        }
        let verified = result?;
        cleanup?;
        if legacy_sta && (self.attempt.cancelled)() {
            return Err(Error::Disconnected);
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        Ok(verified)
    }
}
