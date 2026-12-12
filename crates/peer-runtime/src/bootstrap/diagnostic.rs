//! Secure BLE diagnostic with virtual peers and a synthetic network offer.

use std::{
    fmt::Write as _,
    io,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use peer_platform::{BleDriver, BleGeneration};
use peer_proto::bootstrap::{
    BootstrapAccept, BootstrapCapabilities, BootstrapMessage, BootstrapMode, BootstrapOffer,
    BootstrapRequest, BootstrapRole, HandoffId, Record, RecordKind, WifiBand,
};
use peer_security::bootstrap::{
    BootstrapHello, BootstrapRole as HandshakeRole, PendingBootstrap, SpakeConfirmation,
    SpakeInvitation,
    diagnostic::{Credential, REVOCATION_EPOCH, peer_id, start_pair},
};

pub use peer_security::bootstrap::diagnostic::{Mode, Secrets};

pub use super::ble::Mtu;
use super::{
    RESUME_REQUEST_SEQUENCE, SecureBootstrap,
    ble::{Activity, RecordLink, invalid},
    decode_handshake, encode_handshake, new_handoff_id,
};

#[cfg(test)]
mod tests;

const SCAN_TIMEOUT: Duration = Duration::from_secs(22);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(40);
const ADVERTISING_TIMEOUT: Duration = Duration::from_secs(15);
const LINK_TIMEOUT: Duration = Duration::from_secs(120);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(4);
// WinRT can deliver the remote subscription callback after the central sees the write response.
const SUBSCRIBE_GRACE: Duration = Duration::from_millis(125);
// Allow the peripheral to process the final write before the central closes the connection.
const ACCEPT_GRACE: Duration = Duration::from_millis(350);
const CAPABILITIES: BootstrapCapabilities = BootstrapCapabilities::WIFI_DIRECT;

/// Runs the original M1.1 random-challenge diagnostic as the GATT central.
///
/// Supply a fresh, strictly increasing generation on each call with the same driver.
///
/// # Errors
/// Returns a redacted round report on a transport, protocol, or cleanup failure.
pub fn echo_central_round(
    ble: &dyn BleDriver,
    generation: BleGeneration,
    round: u8,
    mtu: Mtu,
    cancelled: &dyn Fn() -> bool,
) -> io::Result<String> {
    const ECHO_TIMEOUT: Duration = Duration::from_secs(8);
    let began = Instant::now();
    let mut activity = Activity::new(ble, generation, cancelled);
    let mut counts = (0, 0, 0, 0);
    let mut challenge_fragments = 0;
    let mut echo_ms = 0;
    let mut ack_ms = 0;
    let result = (|| {
        let mut challenge = vec![0; 196];
        getrandom::fill(&mut challenge).map_err(|_| invalid("could not generate BLE challenge"))?;
        let scan_deadline = Instant::now() + SCAN_TIMEOUT;
        activity.start(false, scan_deadline)?;
        let candidate = activity.candidate(scan_deadline)?;
        let connect_deadline = Instant::now() + CONNECT_TIMEOUT;
        activity.connect(candidate, connect_deadline)?;
        let mut link = activity.echo_link(mtu, connect_deadline)?;
        let echo = (|| {
            let deadline = Instant::now() + ECHO_TIMEOUT;
            link.settle(SUBSCRIBE_GRACE, deadline)?;
            let echo_began = Instant::now();
            let challenge = Record {
                kind: RecordKind::Challenge,
                sequence: 1,
                payload: challenge,
            };
            let sent = link.send(&challenge, deadline);
            challenge_fragments = link.counts().2;
            sent?;
            let response = link.receive(deadline)?;
            if response
                != (Record {
                    kind: RecordKind::Echo,
                    ..challenge
                })
            {
                return Err(invalid("BLE echo mismatch"));
            }
            echo_ms = echo_began.elapsed().as_millis();
            let ack_began = Instant::now();
            let ack = Record {
                kind: RecordKind::Ack,
                sequence: 2,
                payload: Vec::new(),
            };
            link.send(&ack, deadline)?;
            ack_ms = ack_began.elapsed().as_millis();
            let close_deadline = Instant::now() + DISCONNECT_TIMEOUT;
            link.settle(ACCEPT_GRACE, close_deadline)?;
            link.disconnect(close_deadline)
        })();
        counts = link.counts();
        echo
    })();
    let result = result.and(activity.stop());
    let (negotiated_mtu, software_mtu, tx_fragments, echo_fragments) = counts;
    let ack_fragments = tx_fragments - challenge_fragments;
    let outcome = if result.is_ok() { "pass" } else { "fail" };
    let line = format!(
        "round={round} mode=echo result={outcome} negotiated_mtu={negotiated_mtu} software_mtu={software_mtu} challenge_fragments={challenge_fragments} echo_fragments={echo_fragments} ack_fragments={ack_fragments} echo_ms={echo_ms} ack_ms={ack_ms} total_ms={}",
        began.elapsed().as_millis(),
    );
    result
        .map(|()| line.clone())
        .map_err(|error| io::Error::new(error.kind(), format!("{line} reason={error}")))
}

/// Runs one diagnostic as the GATT central and returns a redacted result line.
///
/// Supply a fresh, strictly increasing generation on each call with the same driver.
/// The round is one-based. Its credential is consumed when the link is ready.
///
/// # Errors
/// Returns a redacted error if the input, BLE link, or authenticated exchange fails.
pub fn central_round(
    ble: &dyn BleDriver,
    generation: BleGeneration,
    secrets: &mut Secrets,
    round: u8,
    mtu: Mtu,
    cancelled: &dyn Fn() -> bool,
) -> io::Result<String> {
    let mut activity = Activity::new(ble, generation, cancelled);
    let mut report = RoundReport::new(round, secrets.mode(), Instant::now());
    let result = (|| {
        if !(1..=secrets.rounds()).contains(&round) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "secure BLE round is outside the configured run",
            ));
        }
        let scan_began = Instant::now();
        activity.start(false, scan_began + SCAN_TIMEOUT)?;
        let candidate = activity.candidate(scan_began + SCAN_TIMEOUT)?;
        let connect_deadline = Instant::now() + CONNECT_TIMEOUT;
        activity.connect(candidate, connect_deadline)?;
        let link = activity.link(true, mtu, connect_deadline)?;
        let credential = take(secrets, round)?;
        run_link(link, HandshakeRole::Initiator, credential, &mut report)
    })();
    if let Err(error) = result.and(activity.stop()) {
        report.passed = false;
        report.handoff = None;
        return Err(io::Error::new(
            error.kind(),
            format!("{} reason={error}", report.line()),
        ));
    }
    Ok(report.line())
}

/// Runs the requested diagnostic rounds under one advertising generation.
///
/// Supply a fresh, strictly increasing generation for a new run on the same driver.
/// The callback receives advertising status, each attempted round, and the cleanup summary.
///
/// # Errors
/// Returns a redacted error on the first failed round or if advertising or cleanup fails.
pub fn peripheral(
    ble: &dyn BleDriver,
    generation: BleGeneration,
    secrets: &mut Secrets,
    mtu: Mtu,
    cancelled: &dyn Fn() -> bool,
    log: &mut dyn FnMut(&str),
) -> io::Result<()> {
    let mut activity = Activity::new(ble, generation, cancelled);
    let requested = secrets.rounds();
    let mut completed = 0;
    let mut passed = 0;
    let result = (|| {
        let startup = Instant::now();
        let state = activity.start(true, startup + ADVERTISING_TIMEOUT)?;
        log(&format!(
            "advertising={state:?} mode={} rounds={requested} startup_ms={}",
            mode_name(secrets.mode()),
            startup.elapsed().as_millis(),
        ));
        for round in 1..=requested {
            let mut report = RoundReport::new(round, secrets.mode(), Instant::now());
            let outcome = (|| {
                let link = activity.link(false, mtu, report.began + LINK_TIMEOUT)?;
                completed += 1;
                let credential = take(secrets, round)?;
                run_link(link, HandshakeRole::Responder, credential, &mut report)
            })();
            passed += u8::from(outcome.is_ok());
            let line = report.line();
            if let Err(error) = &outcome {
                log(&format!("{line} reason={error}"));
            } else {
                log(&line);
            }
            outcome?;
        }
        Ok(())
    })();
    let stopped = activity.stop();
    log(&format!(
        "summary completed={completed} passed={passed} requested={requested}"
    ));
    result.and(stopped)
}

fn take(secrets: &mut Secrets, round: u8) -> io::Result<Credential> {
    secrets.take(round).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "secure BLE credential unavailable for this round",
        )
    })
}

fn run_link(
    mut link: RecordLink<'_, '_>,
    role: HandshakeRole,
    credential: Credential,
    report: &mut RoundReport,
) -> io::Result<()> {
    let deadline = Instant::now() + EXCHANGE_TIMEOUT;
    let mut exchange = Exchange {
        link: &mut link,
        deadline,
        handshake_began: Instant::now(),
        report,
    };
    let result = exchange.run(role, credential);
    if report.negotiated_mtu == 0 {
        report.observe(&link);
    }
    report.passed = result.is_ok();
    result
}

struct Exchange<'a, 'b, 'c> {
    link: &'a mut RecordLink<'b, 'c>,
    deadline: Instant,
    handshake_began: Instant,
    report: &'a mut RoundReport,
}

const PAIR_REQUEST_SEQUENCE: u16 = 4;

impl Exchange<'_, '_, '_> {
    fn run(&mut self, role: HandshakeRole, credential: Credential) -> io::Result<()> {
        let (pending, handoff_id, expected_peer) = match role {
            HandshakeRole::Initiator => {
                self.link.settle(SUBSCRIBE_GRACE, self.deadline)?;
                self.handshake_began = Instant::now();
                let (channel, sequence) = self.initiate(credential)?;
                let (pending, handoff_id) = self.request(channel, sequence)?;
                (pending, handoff_id, peer_id(HandshakeRole::Responder))
            }
            HandshakeRole::Responder => {
                let (channel, request, sequence) = self.respond(credential)?;
                let (pending, handoff_id) = self.offer(channel, request, sequence)?;
                (pending, handoff_id, peer_id(HandshakeRole::Initiator))
            }
        };
        let evidence = HandoffEvidence::validate(&pending, handoff_id, expected_peer)?;
        // The diagnostic uses virtual identities and never takes the handoff to TLS.
        drop(pending);

        self.report.observe(self.link);
        let close_deadline = self.deadline.min(Instant::now() + DISCONNECT_TIMEOUT);
        match role {
            HandshakeRole::Initiator => {
                self.link.settle(ACCEPT_GRACE, close_deadline)?;
                self.link.disconnect(close_deadline)?;
            }
            HandshakeRole::Responder => self.link.wait_closed(close_deadline)?,
        }
        self.report.handoff = Some(evidence);
        Ok(())
    }

    fn initiate(&mut self, credential: Credential) -> io::Result<(SecureBootstrap, u16)> {
        let (channel, sequence) = match credential {
            Credential::Pair(invitation) => {
                (self.pair_initiate(invitation)?, PAIR_REQUEST_SEQUENCE)
            }
            Credential::Resume(psk) => {
                let (initiator, init) = psk
                    .start()
                    .map_err(|_| invalid("could not start secure BLE resumption"))?;
                self.send_flight(RecordKind::ResumeInit, &init)?;
                let reply = self.receive_flight(RecordKind::ResumeReply)?;
                let channel = initiator
                    .finish(&reply)
                    .map_err(|_| authentication("secure BLE resume reply authentication failed"))?;
                (SecureBootstrap::new(channel), RESUME_REQUEST_SEQUENCE)
            }
        };
        self.report.handshake = self.handshake_began.elapsed();
        Ok((channel, sequence))
    }

    fn respond(
        &mut self,
        credential: Credential,
    ) -> io::Result<(SecureBootstrap, BootstrapRequest, u16)> {
        let (channel, request, sequence) = match credential {
            Credential::Pair(invitation) => {
                let mut channel = self.pair_respond(invitation)?;
                self.report.handshake = self.handshake_began.elapsed();
                let request = self.read_protected(&mut channel, |message| match message {
                    BootstrapMessage::Request(request) => Ok(request),
                    _ => Err(invalid("expected secure BLE Request")),
                })?;
                (channel, request, PAIR_REQUEST_SEQUENCE)
            }
            Credential::Resume(psk) => {
                let init = self.receive_flight(RecordKind::ResumeInit)?;
                let (responder, reply) = psk
                    .reply(&init)
                    .map_err(|_| authentication("secure BLE resume init authentication failed"))?;
                self.send_flight(RecordKind::ResumeReply, &reply)?;
                let record = self.link.receive(self.deadline)?;
                let (channel, request) = SecureBootstrap::confirm_resume(responder, &record)
                    .map_err(|_| {
                        authentication("secure BLE resume Request authentication failed")
                    })?;
                self.report.handshake = self.handshake_began.elapsed();
                (channel, request, RESUME_REQUEST_SEQUENCE)
            }
        };
        if request != diagnostic_request(self.report.mode) {
            return Err(invalid("unexpected secure BLE Request metadata"));
        }
        Ok((channel, request, sequence))
    }

    fn pair_initiate(&mut self, invitation: SpakeInvitation) -> io::Result<SecureBootstrap> {
        let local = hello()?;
        self.send_flight(RecordKind::PairHelloA, &local.encode())?;
        let remote = self.receive_hello(RecordKind::PairHelloB)?;
        let exchange = start_pair(HandshakeRole::Initiator, local, remote, invitation)
            .map_err(|_| invalid("could not start secure BLE pairing"))?;
        let point = exchange
            .point()
            .map_err(|_| invalid("secure BLE pairing invitation expired"))?;
        self.send_flight(RecordKind::SpakePointA, point)?;
        let remote_point = self.receive_flight(RecordKind::SpakePointB)?;
        let confirmation = exchange
            .receive(&remote_point)
            .map_err(|_| authentication("secure BLE pairing point rejected"))?;
        let SpakeConfirmation::Initiator(confirmation) = confirmation else {
            return Err(invalid("unexpected secure BLE confirmation role"));
        };
        let (tag, waiting) = confirmation
            .send()
            .map_err(|_| invalid("could not form secure BLE pairing confirmation"))?;
        self.send_flight(RecordKind::ConfirmA, &tag)?;
        let remote_tag = self.receive_flight(RecordKind::ConfirmB)?;
        let channel = waiting
            .receive(&remote_tag)
            .map_err(|_| authentication("secure BLE pairing confirmation failed"))?;
        Ok(SecureBootstrap::new(channel))
    }

    fn pair_respond(&mut self, invitation: SpakeInvitation) -> io::Result<SecureBootstrap> {
        let remote = self.receive_hello(RecordKind::PairHelloA)?;
        let local = hello()?;
        self.send_flight(RecordKind::PairHelloB, &local.encode())?;
        let exchange = start_pair(HandshakeRole::Responder, local, remote, invitation)
            .map_err(|_| invalid("could not start secure BLE pairing"))?;
        let remote_point = self.receive_flight(RecordKind::SpakePointA)?;
        let point = exchange
            .point()
            .map_err(|_| invalid("secure BLE pairing invitation expired"))?;
        self.send_flight(RecordKind::SpakePointB, point)?;
        let confirmation = exchange
            .receive(&remote_point)
            .map_err(|_| authentication("secure BLE pairing point rejected"))?;
        let SpakeConfirmation::Responder(confirmation) = confirmation else {
            return Err(invalid("unexpected secure BLE confirmation role"));
        };
        let remote_tag = self.receive_flight(RecordKind::ConfirmA)?;
        let (tag, channel) = confirmation
            .receive(&remote_tag)
            .map_err(|_| authentication("secure BLE pairing confirmation failed"))?;
        self.send_flight(RecordKind::ConfirmB, &tag)?;
        Ok(SecureBootstrap::new(channel))
    }

    fn request(
        &mut self,
        mut channel: SecureBootstrap,
        sequence: u16,
    ) -> io::Result<(PendingBootstrap, HandoffId)> {
        let offer_began = Instant::now();
        let mode = self.report.mode;
        let request = diagnostic_request(mode);
        self.send_protected(&mut channel, sequence, &BootstrapMessage::Request(request))?;
        let handoff_id = self.read_protected(&mut channel, |message| {
            let BootstrapMessage::Offer(offer) = message else {
                return Err(invalid("expected secure BLE Offer"));
            };
            offer
                .validate_against(&request)
                .map_err(|_| invalid("secure BLE Offer does not satisfy the Request"))?;
            if offer != diagnostic_offer(mode, offer.handoff_id) {
                return Err(invalid("unexpected secure BLE Offer metadata"));
            }
            Ok(offer.handoff_id)
        })?;
        self.report.offer = offer_began.elapsed();
        self.send_protected(
            &mut channel,
            sequence + 1,
            &BootstrapMessage::Accept(BootstrapAccept { handoff_id }),
        )?;
        Ok((pending(channel)?, handoff_id))
    }

    fn offer(
        &mut self,
        mut channel: SecureBootstrap,
        request: BootstrapRequest,
        sequence: u16,
    ) -> io::Result<(PendingBootstrap, HandoffId)> {
        let offer_began = Instant::now();
        let handoff_id =
            new_handoff_id().map_err(|_| invalid("could not generate secure BLE handoff ID"))?;
        let offer = diagnostic_offer(self.report.mode, handoff_id);
        offer
            .validate_against(&request)
            .map_err(|_| invalid("secure BLE Offer does not satisfy the Request"))?;
        self.send_protected(&mut channel, sequence, &BootstrapMessage::Offer(offer))?;
        self.report.offer = offer_began.elapsed();
        self.read_protected(&mut channel, |message| {
            if message == BootstrapMessage::Accept(BootstrapAccept { handoff_id }) {
                Ok(())
            } else {
                Err(invalid(
                    "expected secure BLE Accept for the offered handoff",
                ))
            }
        })?;
        Ok((pending(channel)?, handoff_id))
    }

    fn receive_hello(&mut self, kind: RecordKind) -> io::Result<BootstrapHello> {
        let received = self.receive_flight(kind)?;
        let hello = BootstrapHello::decode(&received)
            .map_err(|_| invalid("invalid secure BLE pairing Hello"))?;
        if hello.capabilities() != CAPABILITIES.bits() {
            return Err(invalid("unexpected secure BLE pairing capabilities"));
        }
        Ok(hello)
    }

    fn send_flight(&mut self, kind: RecordKind, payload: &[u8]) -> io::Result<()> {
        let record = encode_handshake(kind, payload)
            .map_err(|_| invalid("invalid outbound secure BLE handshake flight"))?;
        self.link.send(&record, self.deadline)
    }

    fn receive_flight(&mut self, kind: RecordKind) -> io::Result<Vec<u8>> {
        let record = self.link.receive(self.deadline)?;
        decode_handshake(kind, &record)
            .map_err(|_| invalid("unexpected secure BLE handshake flight"))?;
        Ok(record.payload)
    }

    fn send_protected(
        &mut self,
        channel: &mut SecureBootstrap,
        sequence: u16,
        message: &BootstrapMessage<'_>,
    ) -> io::Result<()> {
        let record = channel
            .seal(sequence, message)
            .map_err(|_| invalid("could not protect secure BLE record"))?;
        self.link.send(&record, self.deadline)
    }

    fn read_protected<T>(
        &mut self,
        channel: &mut SecureBootstrap,
        consume: impl for<'a> FnOnce(BootstrapMessage<'a>) -> io::Result<T>,
    ) -> io::Result<T> {
        let record = self.link.receive(self.deadline)?;
        channel
            .open(&record, consume)
            .map_err(|_| authentication("secure BLE record authentication failed"))?
    }
}

fn hello() -> io::Result<BootstrapHello> {
    BootstrapHello::generate(CAPABILITIES.bits())
        .map_err(|_| invalid("could not generate secure BLE pairing Hello"))
}

fn pending(channel: SecureBootstrap) -> io::Result<PendingBootstrap> {
    channel
        .into_pending()
        .map_err(|_| invalid("secure BLE handoff was not established"))
}

fn diagnostic_request(mode: Mode) -> BootstrapRequest {
    BootstrapRequest {
        capabilities: CAPABILITIES,
        mode: BootstrapMode::P2p,
        peer_id: (mode == Mode::Pair).then(|| peer_id(HandshakeRole::Initiator)),
    }
}

fn diagnostic_offer(mode: Mode, handoff_id: HandoffId) -> BootstrapOffer<'static> {
    BootstrapOffer {
        handoff_id,
        ttl_seconds: 120,
        role: BootstrapRole::GroupOwner,
        mode: BootstrapMode::P2p,
        band: WifiBand::Ghz5,
        channel: 149,
        address: Ipv4Addr::new(192, 0, 2, 1),
        port: 7405,
        ssid: b"peer-bootstrap-diagnostic",
        passphrase: b"diagnostic-passphrase",
        peer_id: (mode == Mode::Pair).then(|| peer_id(HandshakeRole::Responder)),
    }
}

fn authentication(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

struct HandoffEvidence {
    id_prefix: String,
    transcript_prefix: String,
}

impl HandoffEvidence {
    fn validate(
        pending: &PendingBootstrap,
        handoff_id: HandoffId,
        expected_peer: [u8; 32],
    ) -> io::Result<Self> {
        pending
            .validate(REVOCATION_EPOCH)
            .map_err(|_| invalid("secure BLE handoff expired or had an unexpected epoch"))?;
        let transcript = pending.transcript();
        if pending.handoff_id() != *handoff_id.as_bytes()
            || pending.peer_id() != expected_peer
            || transcript == [0; 32]
            || pending.plan_digest() == [0; 32]
        {
            return Err(invalid("secure BLE handoff metadata did not match"));
        }
        Ok(Self {
            id_prefix: prefix(handoff_id.as_bytes()),
            transcript_prefix: prefix(&transcript),
        })
    }
}

fn prefix(bytes: &[u8]) -> String {
    let mut rendered = String::with_capacity(8);
    for byte in bytes.iter().take(4) {
        let _ = write!(rendered, "{byte:02x}");
    }
    rendered
}

struct RoundReport {
    number: u8,
    mode: Mode,
    began: Instant,
    passed: bool,
    negotiated_mtu: u16,
    software_mtu: u16,
    handshake: Duration,
    offer: Duration,
    tx_fragments: usize,
    rx_fragments: usize,
    handoff: Option<HandoffEvidence>,
}

impl RoundReport {
    fn new(number: u8, mode: Mode, began: Instant) -> Self {
        Self {
            number,
            mode,
            began,
            passed: false,
            negotiated_mtu: 0,
            software_mtu: 0,
            handshake: Duration::ZERO,
            offer: Duration::ZERO,
            tx_fragments: 0,
            rx_fragments: 0,
            handoff: None,
        }
    }

    fn observe(&mut self, link: &RecordLink<'_, '_>) {
        (
            self.negotiated_mtu,
            self.software_mtu,
            self.tx_fragments,
            self.rx_fragments,
        ) = link.counts();
    }

    fn line(&self) -> String {
        let result = if self.passed { "pass" } else { "fail" };
        let mut line = format!(
            "round={} mode={} result={result} negotiated_mtu={} software_mtu={} handshake_ms={} offer_ms={} total_ms={} tx_fragments={} rx_fragments={}",
            self.number,
            mode_name(self.mode),
            self.negotiated_mtu,
            self.software_mtu,
            self.handshake.as_millis(),
            self.offer.as_millis(),
            self.began.elapsed().as_millis(),
            self.tx_fragments,
            self.rx_fragments,
        );
        if let Some(handoff) = &self.handoff {
            let _ = write!(
                line,
                " handoff_prefix={} handoff_id_prefix={} transcript_prefix={}",
                handoff.id_prefix, handoff.id_prefix, handoff.transcript_prefix
            );
        }
        line
    }
}

fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Pair => "pair",
        Mode::Resume => "resume",
    }
}
