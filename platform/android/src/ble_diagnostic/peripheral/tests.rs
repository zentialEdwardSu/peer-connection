use super::*;

use peer_platform::{BleFailure, BleRole, CandidateId};
use std::{
    collections::VecDeque,
    sync::{Condvar, Mutex},
    thread,
};

const GENERATION: BleGeneration = BleGeneration(4);
const FIRST_LINK: BleLinkId = BleLinkId(10);
const EXTRA_LINK: BleLinkId = BleLinkId(11);
const NEXT_LINK: BleLinkId = BleLinkId(12);

#[derive(Default)]
struct State {
    events: VecDeque<BleEvent>,
    started: usize,
    stopped: usize,
    disconnected: Vec<BleLinkId>,
    sent: Vec<(BleLinkId, Vec<u8>)>,
    waiting: bool,
    closed: bool,
}

struct MockDriver {
    state: Mutex<State>,
    changed: Condvar,
}

impl MockDriver {
    fn new(events: impl IntoIterator<Item = BleEvent>) -> Self {
        Self {
            state: Mutex::new(State {
                events: events.into_iter().collect(),
                ..State::default()
            }),
            changed: Condvar::new(),
        }
    }

    fn close_while_waiting(&self, closed: &AtomicBool) {
        let (mut state, _) = self
            .changed
            .wait_timeout_while(
                self.state.lock().unwrap(),
                Duration::from_secs(2),
                |state| !state.waiting,
            )
            .unwrap();
        assert!(state.waiting);
        closed.store(true, Ordering::Release);
        state.closed = true;
        self.changed.notify_all();
    }
}

impl BleDriver for MockDriver {
    fn roles(&self) -> Vec<BleRole> {
        vec![BleRole::Peripheral]
    }

    fn start_scan(&self, _: BleGeneration) -> io::Result<()> {
        unreachable!()
    }

    fn start_advertising(&self, generation: BleGeneration, hint: Option<&[u8]>) -> io::Result<()> {
        assert_eq!(generation, GENERATION);
        assert_eq!(hint, None);
        self.state.lock().unwrap().started += 1;
        Ok(())
    }

    fn connect(&self, _: BleGeneration, _: CandidateId) -> io::Result<()> {
        unreachable!()
    }

    fn send(&self, generation: BleGeneration, link: BleLinkId, bytes: &[u8]) -> io::Result<()> {
        assert_eq!(generation, GENERATION);
        self.state.lock().unwrap().sent.push((link, bytes.to_vec()));
        Ok(())
    }

    fn disconnect(&self, generation: BleGeneration, link: BleLinkId) -> io::Result<()> {
        assert_eq!(generation, GENERATION);
        self.state.lock().unwrap().disconnected.push(link);
        Ok(())
    }

    fn stop(&self, generation: BleGeneration) -> io::Result<()> {
        assert_eq!(generation, GENERATION);
        self.state.lock().unwrap().stopped += 1;
        Ok(())
    }

    fn next_event(&self, timeout: Duration) -> io::Result<Option<BleEvent>> {
        let mut state = self.state.lock().unwrap();
        if state.closed || !state.events.is_empty() {
            return Ok(state.events.pop_front());
        }
        state.waiting = true;
        self.changed.notify_all();
        // Cap mock waits so a failing test can finish promptly.
        let (mut state, _) = self
            .changed
            .wait_timeout_while(state, timeout.min(Duration::from_secs(2)), |state| {
                !state.closed && state.events.is_empty()
            })
            .unwrap();
        state.waiting = false;
        Ok(state.events.pop_front())
    }
}

fn started() -> BleEvent {
    BleEvent::Started {
        generation: GENERATION,
        state: BleStartState::Ready,
    }
}

fn ready(link: BleLinkId, mtu: u16) -> BleEvent {
    BleEvent::LinkReady {
        generation: GENERATION,
        link,
        mtu,
    }
}

fn closed(link: BleLinkId) -> BleEvent {
    BleEvent::LinkClosed {
        generation: GENERATION,
        link,
    }
}

fn challenge() -> Record {
    Record {
        kind: RecordKind::Challenge,
        sequence: 1,
        payload: (0..196).collect(),
    }
}

fn record_events(
    link: BleLinkId,
    mtu: u16,
    record: &Record,
) -> impl Iterator<Item = BleEvent> + use<> {
    encode(record, mtu)
        .unwrap()
        .into_iter()
        .map(move |bytes| BleEvent::RecordReceived {
            generation: GENERATION,
            link,
            bytes,
        })
}

fn good_exchange(link: BleLinkId, mtu: u16) -> impl Iterator<Item = BleEvent> {
    let ack = Record {
        kind: RecordKind::Ack,
        sequence: 2,
        payload: Vec::new(),
    };
    record_events(link, mtu, &challenge())
        .chain(record_events(link, mtu, &ack))
        .chain([closed(link)])
}

fn expected_echo(link: BleLinkId, mtu: u16) -> impl Iterator<Item = (BleLinkId, Vec<u8>)> {
    let echo = Record {
        kind: RecordKind::Echo,
        ..challenge()
    };
    encode(&echo, mtu)
        .unwrap()
        .into_iter()
        .map(move |bytes| (link, bytes))
}

fn exercise(driver: &MockDriver, force_23: bool, rounds: u32) -> (io::Result<()>, Vec<String>) {
    let mut lines = Vec::new();
    let result = run(
        driver,
        GENERATION,
        force_23,
        rounds,
        &AtomicBool::new(false),
        |line| {
            lines.push(line);
            Ok(())
        },
    );
    (result, lines)
}

#[test]
fn forced_mtu_23_echoes_in_fifteen_fragments_and_reports_live() {
    let driver = MockDriver::new(
        [started(), ready(FIRST_LINK, 247)]
            .into_iter()
            .chain(good_exchange(FIRST_LINK, 23)),
    );
    let mut lines = Vec::new();
    run(
        &driver,
        GENERATION,
        true,
        1,
        &AtomicBool::new(false),
        |line| {
            let state = driver.state.lock().unwrap();
            assert_eq!(state.started, 1);
            match lines.len() {
                0 | 1 => {
                    assert!(state.sent.is_empty());
                    assert_eq!(state.stopped, 0);
                }
                2 => assert_eq!(state.sent.len(), 15),
                3 => assert_eq!(state.stopped, 1),
                _ => panic!("unexpected progress line"),
            }
            lines.push(line);
            Ok(())
        },
    )
    .unwrap();
    assert!(lines[0].starts_with("advertising=Ready mode=23 rounds=1 startup_ms="));
    assert!(lines[1].starts_with("round=1 start link_ready_ms="));
    assert!(lines[2].starts_with(
        "round=1 result=pass negotiated_mtu=247 software_mtu=23 challenge_fragments=15 echo_fragments=15 ack_fragments=1 echo_ms="
    ));
    assert_eq!(lines[3], "summary completed=1 passed=1 requested=1");
    assert_eq!(
        driver.state.lock().unwrap().sent,
        expected_echo(FIRST_LINK, 23).collect::<Vec<_>>()
    );
}

#[test]
fn negotiated_mtu_updates_and_concurrent_and_stale_links_do_not_start_rounds() {
    let driver = MockDriver::new(
        [
            BleEvent::Stopped {
                generation: BleGeneration(3),
            },
            started(),
            ready(FIRST_LINK, 23),
            ready(EXTRA_LINK, 247),
            BleEvent::MtuChanged {
                generation: BleGeneration(3),
                link: FIRST_LINK,
                mtu: 517,
            },
            BleEvent::Failed {
                generation: GENERATION,
                link: Some(EXTRA_LINK),
                reason: BleFailure::Platform,
            },
            BleEvent::RecordReceived {
                generation: GENERATION,
                link: EXTRA_LINK,
                bytes: vec![0],
            },
            closed(EXTRA_LINK),
            BleEvent::MtuChanged {
                generation: GENERATION,
                link: FIRST_LINK,
                mtu: 247,
            },
        ]
        .into_iter()
        .chain(good_exchange(FIRST_LINK, 247))
        .chain([
            ready(FIRST_LINK, 23),
            ready(EXTRA_LINK, 23),
            ready(NEXT_LINK, 247),
        ])
        .chain(good_exchange(NEXT_LINK, 247)),
    );
    let (result, lines) = exercise(&driver, false, 2);
    result.unwrap();
    assert_eq!(lines.len(), 6);
    assert!(lines[1].ends_with("negotiated_mtu=23 software_mtu=23"));
    for number in 1..=2 {
        assert!(lines[2 * number].starts_with(&format!(
            "round={number} result=pass negotiated_mtu=247 software_mtu=247 challenge_fragments=1 echo_fragments=1 ack_fragments=1 echo_ms="
        )));
    }
    assert_eq!(lines[5], "summary completed=2 passed=2 requested=2");
    let state = driver.state.lock().unwrap();
    assert_eq!((state.started, state.stopped), (1, 1));
    assert_eq!(state.disconnected, [EXTRA_LINK]);
    assert_eq!(
        state.sent,
        expected_echo(FIRST_LINK, 247)
            .chain(expected_echo(NEXT_LINK, 247))
            .collect::<Vec<_>>()
    );
}

#[test]
fn round_fails_if_link_closes_before_ack() {
    let driver = MockDriver::new(
        [started(), ready(FIRST_LINK, 247)]
            .into_iter()
            .chain(record_events(FIRST_LINK, 247, &challenge()))
            .chain([closed(FIRST_LINK)]),
    );
    let (result, lines) = exercise(&driver, false, 1);
    assert!(result.is_err());
    assert!(lines[2].starts_with("round=1 result=fail "));
    assert!(lines[2].contains("ack_fragments=0 "));
    assert!(lines[2].ends_with("reason=link closed before ACK"));
    assert_eq!(lines[3], "summary completed=1 passed=0 requested=1");
    assert_eq!(driver.state.lock().unwrap().stopped, 1);
}

#[test]
fn invalid_challenge_disconnects_and_drains_links_before_next_round() {
    let bad_challenge = Record {
        kind: RecordKind::Echo,
        ..challenge()
    };
    let driver = MockDriver::new(
        [started(), ready(FIRST_LINK, 247)]
            .into_iter()
            .chain(record_events(FIRST_LINK, 247, &bad_challenge))
            .chain([
                ready(EXTRA_LINK, 247),
                closed(FIRST_LINK),
                ready(NEXT_LINK, 247),
            ])
            .chain(good_exchange(NEXT_LINK, 247)),
    );
    let (result, lines) = exercise(&driver, false, 2);
    assert!(result.is_err());
    assert!(lines[2].starts_with("round=1 result=fail "));
    assert!(lines[2].ends_with("reason=unexpected BLE echo record"));
    assert!(lines[4].starts_with("round=2 result=pass "));
    assert_eq!(lines[5], "summary completed=2 passed=1 requested=2");
    let state = driver.state.lock().unwrap();
    assert_eq!(state.disconnected, [FIRST_LINK, EXTRA_LINK]);
    assert_eq!(
        state.sent,
        expected_echo(NEXT_LINK, 247).collect::<Vec<_>>()
    );
    assert_eq!(state.stopped, 1);
}

#[test]
fn rejects_nonempty_ack() {
    let bad_ack = Record {
        kind: RecordKind::Ack,
        sequence: 2,
        payload: vec![1],
    };
    let driver = MockDriver::new(
        [started(), ready(FIRST_LINK, 247)]
            .into_iter()
            .chain(record_events(FIRST_LINK, 247, &challenge()))
            .chain(record_events(FIRST_LINK, 247, &bad_ack))
            .chain([closed(FIRST_LINK)]),
    );
    let (result, lines) = exercise(&driver, false, 1);
    assert!(result.is_err());
    assert!(lines[2].starts_with("round=1 result=fail "));
    assert!(lines[2].ends_with("reason=unexpected BLE echo record"));
    assert_eq!(driver.state.lock().unwrap().disconnected, [FIRST_LINK]);
}

#[test]
fn closing_while_waiting_for_a_client_wakes_the_run_and_stops_advertising() {
    let driver = MockDriver::new([started()]);
    let closed = AtomicBool::new(false);
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let mut lines = Vec::new();
            let result = run(&driver, GENERATION, false, 1, &closed, |line| {
                lines.push(line);
                Ok(())
            });
            (result.unwrap_err(), lines)
        });
        driver.close_while_waiting(&closed);
        let (error, lines) = worker.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(lines[0].starts_with("advertising=Ready "));
        assert_eq!(lines[1], "summary completed=0 passed=0 requested=1");
        assert_eq!(driver.state.lock().unwrap().stopped, 1);
    });
}

#[test]
fn progress_failure_disconnects_active_link_and_stops_advertising() {
    let driver = MockDriver::new([started(), ready(FIRST_LINK, 247)]);
    let mut calls = 0;
    let error = run(
        &driver,
        GENERATION,
        false,
        1,
        &AtomicBool::new(false),
        |line| {
            calls += 1;
            if line.starts_with("round=1 start ") {
                return Err(io::Error::other("progress callback failed"));
            }
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "progress callback failed");
    assert_eq!(calls, 2);
    let state = driver.state.lock().unwrap();
    assert_eq!(state.disconnected, [FIRST_LINK]);
    assert_eq!(state.stopped, 1);
}
