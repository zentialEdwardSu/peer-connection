use std::{
    collections::VecDeque,
    fs,
    ops::Deref,
    sync::{
        Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use peer_platform::{
    BleCandidate, BleEvent, BleFailure, BleLinkId, BleRole, BleStartState, CandidateId,
};
use peer_proto::bootstrap::value_limit;

use super::*;

const CANDIDATE: CandidateId = CandidateId(67);
const PERIPHERAL: BleGeneration = BleGeneration(901);
const STALE: BleGeneration = BleGeneration(0);
const PAIR_CODES: &str = "123456\n819043\n";
const PSK: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const WRONG_PSK: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const NATIVE_ERROR: &str = "private native error and device identifier";

#[derive(Clone, Copy)]
pub(in crate::bootstrap) enum Fault {
    None,
    Tamper(RecordKind),
    PrematureClose,
    CloseBeforeAccept,
    CloseAfterAccept,
    CloseDuringDisconnect,
    ExtraAccept,
}

#[derive(Default)]
struct Radio {
    generations: [Option<BleGeneration>; 2],
    peripheral_scan: Option<BleGeneration>,
    advertised_hint: Option<[u8; 10]>,
    advertised_generation: Option<BleGeneration>,
    events: [VecDeque<BleEvent>; 2],
    starts: [usize; 2],
    stops: [usize; 2],
    disconnects: [usize; 2],
    sent: [Vec<u8>; 2],
    link: Option<BleLinkId>,
    last_link: u64,
}

impl Radio {
    fn event(&mut self, side: usize, event: impl FnOnce(BleGeneration) -> BleEvent) {
        if let Some(generation) = self.generations[side] {
            self.events[side].push_back(event(generation));
        }
    }

    fn publish_candidate(&mut self) {
        if self.generations[1].is_some() {
            let service_data = self.advertised_hint.map(|hint| hint.to_vec());
            self.event(0, |generation| BleEvent::CandidateFound {
                generation,
                candidate: BleCandidate {
                    id: CANDIDATE,
                    service_data,
                    manufacturer_data: None,
                    rssi: None,
                    connectable: Some(true),
                },
            });
        }
    }

    fn close(&mut self) {
        let link = self.link.take().unwrap();
        for side in 0..2 {
            // The native peripheral can reset the reported MTU while removing a client.
            self.event(side, |generation| BleEvent::MtuChanged {
                generation,
                link,
                mtu: 23,
            });
            self.event(side, |generation| BleEvent::LinkClosed { generation, link });
        }
    }
}

pub(in crate::bootstrap) struct Duplex {
    radio: Mutex<Radio>,
    events: Condvar,
    mtu: u16,
    fault: Fault,
    pub(in crate::bootstrap) confirmed_stop: bool,
    pub(in crate::bootstrap) before_stop:
        Option<Box<dyn Fn(usize) -> io::Result<()> + Send + Sync>>,
}

impl Duplex {
    pub(in crate::bootstrap) fn stopped(&self, side: usize) -> bool {
        self.radio.lock().unwrap().stops[side] != 0
    }

    pub(in crate::bootstrap) fn new(mtu: u16, fault: Fault) -> Self {
        Self {
            radio: Mutex::default(),
            events: Condvar::new(),
            mtu,
            fault,
            confirmed_stop: true,
            before_stop: None,
        }
    }
}

pub(in crate::bootstrap) struct Driver<D> {
    pub(in crate::bootstrap) duplex: D,
    pub(in crate::bootstrap) side: usize,
}

impl<D: Deref<Target = Duplex>> Driver<D> {
    fn start(&self, generation: BleGeneration) {
        let mut radio = self.duplex.radio.lock().unwrap();
        assert!(radio.generations[self.side].replace(generation).is_none());
        radio.starts[self.side] += 1;
        radio.events[self.side].push_back(BleEvent::Failed {
            generation: STALE,
            link: None,
            reason: BleFailure::Platform,
        });
        radio.event(self.side, |generation| BleEvent::Started {
            generation,
            state: BleStartState::Ready,
        });
        radio.publish_candidate();
        self.duplex.events.notify_all();
    }
}

impl<D: Deref<Target = Duplex> + Send + Sync> BleDriver for Driver<D> {
    fn supports_confirmed_stop(&self) -> bool {
        self.duplex.confirmed_stop
    }

    fn supports_dual_discovery(&self) -> bool {
        self.side == 1
    }

    fn start_discovery_scan(&self, generation: BleGeneration) -> io::Result<()> {
        if self.side == 0 {
            return self.start_scan(generation);
        }
        let mut radio = self.duplex.radio.lock().unwrap();
        assert!(radio.peripheral_scan.replace(generation).is_none());
        radio.events[1].push_back(BleEvent::Started {
            generation,
            state: BleStartState::Ready,
        });
        self.duplex.events.notify_all();
        Ok(())
    }

    fn start_discovery_advertising(
        &self,
        generation: BleGeneration,
        hint: [u8; 10],
    ) -> io::Result<()> {
        assert_eq!(self.side, 1);
        {
            let mut radio = self.duplex.radio.lock().unwrap();
            radio.advertised_hint = Some(hint);
            radio.advertised_generation = Some(generation);
        }
        self.start_advertising(generation, None)
    }

    fn connect_discovered(
        &self,
        generation: BleGeneration,
        candidate: CandidateId,
        hint: [u8; 10],
    ) -> io::Result<()> {
        assert_eq!(
            self.duplex.radio.lock().unwrap().advertised_hint,
            Some(hint)
        );
        self.connect(generation, candidate)
    }

    fn roles(&self) -> Vec<BleRole> {
        vec![if self.side == 0 {
            BleRole::Central
        } else {
            BleRole::Peripheral
        }]
    }

    fn start_scan(&self, generation: BleGeneration) -> io::Result<()> {
        assert_eq!(self.side, 0);
        self.start(generation);
        Ok(())
    }

    fn start_advertising(&self, generation: BleGeneration, hint: Option<&[u8]>) -> io::Result<()> {
        assert_eq!(self.side, 1);
        assert_eq!(hint, None);
        self.start(generation);
        Ok(())
    }

    fn connect(&self, generation: BleGeneration, candidate: CandidateId) -> io::Result<()> {
        assert_eq!(self.side, 0);
        assert_eq!(candidate, CANDIDATE);
        let mut radio = self.duplex.radio.lock().unwrap();
        assert_eq!(radio.generations[0], Some(generation));
        assert_eq!(
            radio.generations[1],
            Some(radio.advertised_generation.unwrap_or(PERIPHERAL))
        );
        assert!(radio.link.is_none());
        radio.last_link += 1;
        let link = BleLinkId(radio.last_link);
        let stale_link = BleLinkId(radio.last_link - 1);
        radio.link = Some(link);
        for side in 0..2 {
            if side == 1 && radio.last_link > 1 {
                radio.event(side, |generation| BleEvent::LinkReady {
                    generation,
                    link: stale_link,
                    mtu: 23,
                });
            }
            radio.event(side, |generation| BleEvent::LinkReady {
                generation,
                link,
                mtu: 23,
            });
            radio.event(side, |generation| BleEvent::Failed {
                generation,
                link: Some(stale_link),
                reason: BleFailure::Platform,
            });
            radio.event(side, |generation| BleEvent::RecordReceived {
                generation,
                link: stale_link,
                bytes: vec![0],
            });
            radio.event(side, |generation| BleEvent::MtuChanged {
                generation,
                link,
                mtu: self.duplex.mtu,
            });
        }
        self.duplex.events.notify_all();
        Ok(())
    }

    fn send(&self, generation: BleGeneration, link: BleLinkId, bytes: &[u8]) -> io::Result<()> {
        let mut radio = self.duplex.radio.lock().unwrap();
        assert_eq!(radio.generations[self.side], Some(generation));
        if radio.link != Some(link) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, NATIVE_ERROR));
        }
        assert!(bytes.len() <= value_limit(self.duplex.mtu).unwrap());
        let kind = bytes[1];
        if bytes[4] == 0 {
            radio.sent[self.side].push(kind);
        }
        let mut bytes = bytes.to_vec();
        let last = bytes[4] + 1 == bytes[5];
        match self.duplex.fault {
            Fault::PrematureClose => {
                radio.close();
                self.duplex.events.notify_all();
                return Ok(());
            }
            Fault::Tamper(record) if kind == record as u8 && last => {
                *bytes.last_mut().unwrap() ^= 0x80;
            }
            _ => {}
        }
        let destination = 1 - self.side;
        if matches!(self.duplex.fault, Fault::ExtraAccept)
            && kind == RecordKind::EncryptedAccept as u8
            && last
        {
            radio.event(destination, |generation| BleEvent::RecordReceived {
                generation,
                link,
                bytes: bytes.clone(),
            });
        }
        radio.event(destination, |generation| BleEvent::RecordReceived {
            generation,
            link,
            bytes,
        });
        if last
            && match self.duplex.fault {
                Fault::CloseBeforeAccept => kind == RecordKind::EncryptedOffer as u8,
                Fault::CloseAfterAccept => kind == RecordKind::EncryptedAccept as u8,
                _ => false,
            }
        {
            radio.close();
        }
        self.duplex.events.notify_all();
        Ok(())
    }

    fn disconnect(&self, generation: BleGeneration, link: BleLinkId) -> io::Result<()> {
        let mut radio = self.duplex.radio.lock().unwrap();
        assert_eq!(radio.generations[self.side], Some(generation));
        if radio.link != Some(link) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, NATIVE_ERROR));
        }
        radio.disconnects[self.side] += 1;
        radio.close();
        self.duplex.events.notify_all();
        if matches!(self.duplex.fault, Fault::CloseDuringDisconnect) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, NATIVE_ERROR));
        }
        Ok(())
    }

    fn stop(&self, generation: BleGeneration) -> io::Result<()> {
        if self.side == 1 {
            let mut radio = self.duplex.radio.lock().unwrap();
            if radio.peripheral_scan == Some(generation) {
                radio.peripheral_scan = None;
                return Ok(());
            }
            radio.advertised_hint = None;
        }
        let stopped = self
            .duplex
            .before_stop
            .as_ref()
            .map_or(Ok(()), |hook| hook(self.side));
        let mut radio = self.duplex.radio.lock().unwrap();
        assert_eq!(radio.generations[self.side].take(), Some(generation));
        radio.stops[self.side] += 1;
        if radio.link.is_some() {
            radio.close();
        }
        self.duplex.events.notify_all();
        stopped
    }

    fn next_event(&self, timeout: Duration) -> io::Result<Option<BleEvent>> {
        let radio = self.duplex.radio.lock().unwrap();
        let (mut radio, _) = self
            .duplex
            .events
            .wait_timeout_while(radio, timeout, |radio| radio.events[self.side].is_empty())
            .unwrap();
        Ok(radio.events[self.side].pop_front())
    }
}

fn secrets(mode: Mode, rounds: u8, data: &str) -> Secrets {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("credentials");
    fs::write(&path, data).unwrap();
    Secrets::read(&path, mode, rounds).unwrap()
}

struct Run {
    central: Vec<io::Result<String>>,
    peripheral: io::Result<()>,
    lines: Vec<String>,
    radio: Radio,
}

fn run(duplex: Duplex, mtu: Mtu, mode: Mode, rounds: u8, a_secret: &str, b_secret: &str) -> Run {
    let mut a = secrets(mode, rounds, a_secret);
    let mut b = secrets(mode, rounds, b_secret);
    let mut lines = Vec::new();
    let (central, peripheral) = thread::scope(|scope| {
        let responder = scope.spawn(|| {
            peripheral(
                &Driver {
                    duplex: &duplex,
                    side: 1,
                },
                PERIPHERAL,
                &mut b,
                mtu,
                &|| false,
                &mut |line| lines.push(line.to_owned()),
            )
        });
        let central = (1..=rounds)
            .map(|round| {
                central_round(
                    &Driver {
                        duplex: &duplex,
                        side: 0,
                    },
                    BleGeneration(u64::from(round)),
                    &mut a,
                    round,
                    mtu,
                    &|| false,
                )
            })
            .collect();
        (central, responder.join().unwrap())
    });
    Run {
        central,
        peripheral,
        lines,
        radio: duplex.radio.into_inner().unwrap(),
    }
}

fn field<'a>(line: &'a str, name: &str) -> &'a str {
    line.split_whitespace()
        .find_map(|field| {
            let (key, value) = field.split_once('=')?;
            (key == name).then_some(value)
        })
        .unwrap_or_else(|| panic!("expected field {name} in {line}"))
}

#[test]
fn pair_and_resume_over_duplex_with_redacted_matching_handoff_evidence() {
    const ROUNDS: u8 = 2;
    for (mode, secret, at_mtu23, at_larger_mtu) in [
        (Mode::Pair, PAIR_CODES, [19, 21], [5, 4]),
        (Mode::Resume, PSK, [9, 12], [3, 2]),
    ] {
        for (actual, policy) in [
            (23, Mtu::Negotiated),
            (247, Mtu::Negotiated),
            (517, Mtu::Force23),
            (517, Mtu::Cap247),
        ] {
            let outcome = run(
                Duplex::new(actual, Fault::None),
                policy,
                mode,
                ROUNDS,
                secret,
                secret,
            );
            outcome.peripheral.unwrap();
            assert_eq!(outcome.radio.starts, [usize::from(ROUNDS), 1]);
            assert_eq!(outcome.radio.stops, outcome.radio.starts);
            assert_eq!(outcome.radio.disconnects, [usize::from(ROUNDS), 0]);
            assert!(outcome.radio.link.is_none());
            assert!(outcome.lines[0].starts_with("advertising=Ready "));
            assert_eq!(
                outcome.lines.last().unwrap(),
                "summary completed=2 passed=2 requested=2"
            );
            let mut handoffs = Vec::new();
            let mut transcripts = Vec::new();
            for (central, peripheral) in outcome.central.into_iter().zip(&outcome.lines[1..]) {
                let central = central.unwrap();
                assert_eq!(field(&central, "result"), "pass");
                assert_eq!(field(peripheral, "result"), "pass");
                assert_eq!(field(&central, "mode"), mode_name(mode));
                assert_eq!(field(&central, "negotiated_mtu"), actual.to_string());
                assert_eq!(field(peripheral, "negotiated_mtu"), actual.to_string());
                let software = policy.effective(actual);
                assert_eq!(field(&central, "software_mtu"), software.to_string());
                assert_eq!(field(peripheral, "software_mtu"), software.to_string());
                let tx: usize = field(&central, "tx_fragments").parse().unwrap();
                let rx: usize = field(&central, "rx_fragments").parse().unwrap();
                assert_eq!(field(peripheral, "tx_fragments"), rx.to_string());
                assert_eq!(field(peripheral, "rx_fragments"), tx.to_string());
                let expected = if software == 23 {
                    at_mtu23
                } else {
                    at_larger_mtu
                };
                assert_eq!([tx, rx], expected);
                for name in ["handoff_prefix", "transcript_prefix"] {
                    let value = field(&central, name);
                    assert_eq!(value, field(peripheral, name));
                    assert!(value.len() == 8 && value.bytes().all(|byte| byte.is_ascii_hexdigit()));
                }
                handoffs.push(field(&central, "handoff_prefix").to_owned());
                transcripts.push(field(&central, "transcript_prefix").to_owned());
                for log in [&central, peripheral] {
                    for secret in [
                        "123456",
                        "819043",
                        PSK,
                        "peer-bootstrap-diagnostic",
                        "diagnostic-passphrase",
                        "192.0.2.1",
                    ] {
                        assert!(!log.contains(secret));
                    }
                }
            }
            assert_ne!(handoffs[0], handoffs[1]);
            assert_ne!(transcripts[0], transcripts[1]);
        }
    }
}

#[test]
fn incorrect_credentials_and_tampered_resume_request_release_no_offer() {
    for (mode, a, b, fault) in [
        (Mode::Pair, "123456", "654321", Fault::None),
        (Mode::Resume, PSK, WRONG_PSK, Fault::None),
        (
            Mode::Pair,
            "123456",
            "123456",
            Fault::Tamper(RecordKind::ConfirmA),
        ),
        (
            Mode::Resume,
            PSK,
            PSK,
            Fault::Tamper(RecordKind::EncryptedRequest),
        ),
    ] {
        let outcome = run(Duplex::new(247, fault), Mtu::Force23, mode, 1, a, b);
        let error = outcome.central[0].as_ref().unwrap_err().to_string();
        assert!(error.contains("result=fail"));
        assert!(!error.contains(NATIVE_ERROR));
        assert!(!error.contains(a));
        assert!(!error.contains(b));
        assert!(outcome.peripheral.is_err());
        assert!(!outcome.radio.sent[1].contains(&(RecordKind::EncryptedOffer as u8)));
        assert_eq!(outcome.radio.stops, [1, 1]);
        assert_eq!(
            outcome.lines.last().unwrap(),
            "summary completed=1 passed=0 requested=1"
        );
    }
}

#[test]
fn rejects_premature_close_tampered_offer_and_extra_data_after_accept() {
    for (fault, peripheral_reason) in [
        (Fault::PrematureClose, "closed during secure exchange"),
        (
            Fault::Tamper(RecordKind::EncryptedOffer),
            "closed during secure exchange",
        ),
        (
            Fault::ExtraAccept,
            "unexpected secure BLE data after Accept",
        ),
    ] {
        let outcome = run(
            Duplex::new(247, fault),
            Mtu::Negotiated,
            Mode::Resume,
            1,
            PSK,
            PSK,
        );
        assert!(outcome.central[0].is_err());
        assert!(
            outcome
                .peripheral
                .unwrap_err()
                .to_string()
                .contains(peripheral_reason)
        );
        assert_eq!(outcome.radio.stops, [1, 1]);
        assert!(outcome.radio.link.is_none());
        assert!(
            outcome
                .lines
                .iter()
                .all(|line| !line.contains("handoff_prefix"))
        );
    }
}

#[test]
fn cancellation_during_scan_stops_generation_promptly() {
    let duplex = Duplex::new(247, Fault::None);
    let cancel = AtomicBool::new(false);
    let mut a = secrets(Mode::Pair, 1, "123456");
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            central_round(
                &Driver {
                    duplex: &duplex,
                    side: 0,
                },
                BleGeneration(1),
                &mut a,
                1,
                Mtu::Force23,
                &|| cancel.load(Ordering::Acquire),
            )
        });
        let radio = duplex.radio.lock().unwrap();
        let (radio, timeout) = duplex
            .events
            .wait_timeout_while(radio, Duration::from_secs(2), |radio| radio.starts[0] == 0)
            .unwrap();
        assert!(!timeout.timed_out());
        drop(radio);
        let cancelled = Instant::now();
        cancel.store(true, Ordering::Release);
        let error = worker.join().unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(cancelled.elapsed() < Duration::from_secs(2));
    });
    assert_eq!(duplex.radio.into_inner().unwrap().stops, [1, 0]);
    assert!(matches!(a.take(1), Ok(Credential::Pair(_))));
}
