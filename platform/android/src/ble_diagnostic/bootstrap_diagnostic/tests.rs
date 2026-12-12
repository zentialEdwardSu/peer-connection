use std::{
    fs,
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicU32, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread,
    time::Duration,
};

use peer_platform::{BleCandidate, BleEvent, BleLinkId, BleStartState, CandidateId};

use super::*;

const MTU: u16 = 517;
const CANDIDATE: CandidateId = CandidateId(1);
static DIRECTORY_ID: AtomicU32 = AtomicU32::new(0);

struct Files(PathBuf);

impl Files {
    fn new(credential: &str) -> Self {
        let id = DIRECTORY_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("peer-android-{}-{id}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::write(path.join("b4_secret.txt"), credential).unwrap();
        Self(path)
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("b4_secret.txt"));
        let _ = fs::remove_dir(&self.0);
    }
}

#[derive(Default)]
struct RadioState {
    generations: [Option<BleGeneration>; 2],
    stops: [u8; 2],
    links: u64,
    active_link: Option<BleLinkId>,
}

struct Radio {
    state: Mutex<RadioState>,
    outgoing: [Sender<BleEvent>; 2],
}

impl Radio {
    fn event(&self, side: usize, event: BleEvent) {
        self.outgoing[side].send(event).unwrap();
    }
}

struct Driver<'a> {
    radio: &'a Radio,
    incoming: Mutex<Receiver<BleEvent>>,
    side: usize,
}

impl Driver<'_> {
    fn start(&self, generation: BleGeneration) {
        let mut state = self.radio.state.lock().unwrap();
        assert!(state.generations[self.side].replace(generation).is_none());
        self.radio.event(
            self.side,
            BleEvent::Started {
                generation,
                state: BleStartState::Ready,
            },
        );
        if let [Some(generation), Some(_)] = state.generations {
            self.radio.event(
                0,
                BleEvent::CandidateFound {
                    generation,
                    candidate: BleCandidate {
                        id: CANDIDATE,
                        service_data: None,
                        manufacturer_data: None,
                        rssi: None,
                        connectable: Some(true),
                    },
                },
            );
        }
    }
}

impl BleDriver for Driver<'_> {
    fn roles(&self) -> Vec<BleRole> {
        vec![[BleRole::Central, BleRole::Peripheral][self.side]]
    }

    fn start_scan(&self, generation: BleGeneration) -> io::Result<()> {
        assert_eq!(self.side, 0);
        self.start(generation);
        Ok(())
    }

    fn start_advertising(&self, generation: BleGeneration, hint: Option<&[u8]>) -> io::Result<()> {
        assert_eq!(self.side, 1);
        assert!(hint.is_none());
        self.start(generation);
        Ok(())
    }

    fn connect(&self, generation: BleGeneration, candidate: CandidateId) -> io::Result<()> {
        assert_eq!(self.side, 0);
        assert_eq!(candidate, CANDIDATE);
        let mut state = self.radio.state.lock().unwrap();
        assert_eq!(state.generations[0], Some(generation));
        state.links += 1;
        let link = BleLinkId(state.links);
        assert!(state.active_link.replace(link).is_none());
        for (side, generation) in state.generations.iter().enumerate() {
            self.radio.event(
                side,
                BleEvent::LinkReady {
                    generation: generation.unwrap(),
                    link,
                    mtu: MTU,
                },
            );
        }
        Ok(())
    }

    fn send(&self, generation: BleGeneration, link: BleLinkId, bytes: &[u8]) -> io::Result<()> {
        let state = self.radio.state.lock().unwrap();
        assert_eq!(state.generations[self.side], Some(generation));
        assert_eq!(state.active_link, Some(link));
        let destination = 1 - self.side;
        self.radio.event(
            destination,
            BleEvent::RecordReceived {
                generation: state.generations[destination].unwrap(),
                link,
                bytes: bytes.to_vec(),
            },
        );
        Ok(())
    }

    fn disconnect(&self, generation: BleGeneration, link: BleLinkId) -> io::Result<()> {
        let mut state = self.radio.state.lock().unwrap();
        assert_eq!(state.generations[self.side], Some(generation));
        assert_eq!(state.active_link.take(), Some(link));
        for (side, generation) in state.generations.iter().enumerate() {
            self.radio.event(
                side,
                BleEvent::LinkClosed {
                    generation: generation.unwrap(),
                    link,
                },
            );
        }
        Ok(())
    }

    fn stop(&self, generation: BleGeneration) -> io::Result<()> {
        let mut state = self.radio.state.lock().unwrap();
        assert_eq!(state.generations[self.side].take(), Some(generation));
        state.stops[self.side] += 1;
        Ok(())
    }

    fn next_event(&self, timeout: Duration) -> io::Result<Option<BleEvent>> {
        match self.incoming.lock().unwrap().recv_timeout(timeout) {
            Ok(event) => Ok(Some(event)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(error) => Err(io::Error::other(error)),
        }
    }
}

fn session(role: BleRole, mode: Mode, mtu: Mtu) -> Session {
    Session {
        first_generation: BleGeneration(1),
        role,
        mode,
        mtu,
        rounds: 2,
    }
}

fn verify_exchange(mode: Mode, mtu: Mtu, expected_mtu: u16, credential: &str) {
    let files = Files::new(credential);
    let (to_central, central_inbox) = mpsc::channel();
    let (to_peripheral, peripheral_inbox) = mpsc::channel();
    let radio = Radio {
        state: Mutex::default(),
        outgoing: [to_central, to_peripheral],
    };
    let central = Driver {
        radio: &radio,
        incoming: Mutex::new(central_inbox),
        side: 0,
    };
    let peripheral = Driver {
        radio: &radio,
        incoming: Mutex::new(peripheral_inbox),
        side: 1,
    };
    let mut central_lines = Vec::new();
    let mut peripheral_lines = Vec::new();
    let (central_result, peripheral_result) = thread::scope(|scope| {
        let responder = scope.spawn(|| {
            session(BleRole::Peripheral, mode, mtu).run(&peripheral, &files.0, &|| false, |line| {
                peripheral_lines.push(line);
                Ok(())
            })
        });
        let outcome =
            session(BleRole::Central, mode, mtu).run(&central, &files.0, &|| false, |line| {
                central_lines.push(line);
                Ok(())
            });
        (outcome, responder.join().unwrap())
    });
    assert!(central_result.is_ok(), "{central_lines:?}");
    assert!(peripheral_result.is_ok(), "{peripheral_lines:?}");

    let mode = session(BleRole::Peripheral, mode, mtu).mode_name();
    assert_eq!(peripheral_lines.len(), 4);
    assert!(peripheral_lines[0].starts_with(&format!(
        "advertising=Ready mode={mode} rounds=2 startup_ms="
    )));
    for (index, line) in peripheral_lines[1..3].iter().enumerate() {
        let round = index + 1;
        assert!(line.starts_with(&format!(
            "round={round} mode={mode} result=pass negotiated_mtu={MTU} software_mtu={expected_mtu}"
        )));
        let evidence = line.split_once(" handoff_prefix=").unwrap().1;
        assert!(central_lines[index].ends_with(evidence));
    }
    assert_eq!(
        peripheral_lines[3],
        "summary completed=2 passed=2 requested=2"
    );
    assert!(peripheral_lines.iter().all(|line| {
        let fields = line.split(" handoff_prefix=").next().unwrap();
        credential.lines().all(|secret| !fields.contains(secret))
    }));
    let state = radio.state.into_inner().unwrap();
    assert_eq!(state.links, 2);
    assert!(state.active_link.is_none());
    assert_eq!(state.stops, [2, 1]);
}

#[test]
fn pairing_restarts_the_link_and_uses_a_new_code_for_each_round() {
    verify_exchange(Mode::Pair, Mtu::Force23, 23, "830517\n241608\n");
}

#[test]
fn resume_keeps_advertising_between_encrypted_rounds() {
    verify_exchange(
        Mode::Resume,
        Mtu::Cap247,
        247,
        "deafbeef".repeat(8).as_str(),
    );
}

#[test]
fn progress_callback_error_stops_advertising_and_suppresses_further_callbacks() {
    let files = Files::new("830517\n");
    let (to_central, _central_inbox) = mpsc::channel();
    let (to_peripheral, peripheral_inbox) = mpsc::channel();
    let radio = Radio {
        state: Mutex::default(),
        outgoing: [to_central, to_peripheral],
    };
    let driver = Driver {
        radio: &radio,
        incoming: Mutex::new(peripheral_inbox),
        side: 1,
    };
    let mut lines = Vec::new();
    let error = session(BleRole::Peripheral, Mode::Pair, Mtu::Negotiated)
        .run(&driver, &files.0, &|| false, |line| {
            lines.push(line);
            Err(io::Error::other("consumer failed"))
        })
        .unwrap_err();
    assert_eq!(error.to_string(), "consumer failed");
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with("advertising=Ready "));
    assert_eq!(radio.state.lock().unwrap().stops, [0, 1]);
}
