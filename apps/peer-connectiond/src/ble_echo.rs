use peer_platform::{BleDriver, BleEvent, BleGeneration, BleLinkId};
use peer_platform_windows::WindowsPlatform;
use peer_proto::bootstrap::{Reassembler, Record, RecordKind, encode};
use std::{
    ffi::OsString,
    io,
    path::PathBuf,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub(crate) const USAGE: &str =
    "peer-connectiond ble-echo --dll <absolute-path> [--mtu 23|negotiated] [--rounds 30]";
const WAIT_LINK: Duration = Duration::from_secs(120);
const ROUND_LIMIT: Duration = Duration::from_secs(15);
const FRAGMENT_LIMIT: Duration = Duration::from_secs(3);
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const CHALLENGE_LEN: usize = 196;
const ADVERTISING: BleGeneration = BleGeneration(1);

struct Options {
    dll: PathBuf,
    mtu23: bool,
    rounds: u32,
}

impl Options {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Self, &'static str> {
        let mut dll = None;
        let mut mtu23 = false;
        let mut rounds = 30;
        while let Some(flag) = args.next() {
            let value = args.next().ok_or(USAGE)?;
            match flag.to_str() {
                Some("--dll") => dll = Some(PathBuf::from(value)),
                Some("--mtu") => {
                    mtu23 = match value.to_str() {
                        Some("23") => true,
                        Some("negotiated") => false,
                        _ => return Err(USAGE),
                    };
                }
                Some("--rounds") => {
                    rounds = value
                        .to_str()
                        .and_then(|count| count.parse().ok())
                        .filter(|count| (1..=30).contains(count))
                        .ok_or(USAGE)?;
                }
                _ => return Err(USAGE),
            }
        }
        let dll = dll.filter(|path| path.is_absolute()).ok_or(USAGE)?;
        Ok(Self { dll, mtu23, rounds })
    }
}

pub(crate) fn command(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let first = args.next();
    if first
        .as_ref()
        .is_some_and(|flag| flag == "--help" || flag == "-h")
    {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let options = match Options::parse(first.into_iter().chain(args)) {
        Ok(options) => options,
        Err(usage) => {
            eprintln!("{usage}");
            return ExitCode::from(2);
        }
    };
    let result = (|| -> io::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let cancel = Arc::new(AtomicBool::new(false));
            let mut worker = tokio::task::spawn_blocking({
                let cancel = cancel.clone();
                move || run(&options, &cancel)
            });
            let result = tokio::select! {
                result = &mut worker => result,
                signal = tokio::signal::ctrl_c() => {
                    cancel.store(true, Ordering::Release);
                    let result = worker.await;
                    signal?;
                    result
                }
            };
            result.map_err(io::Error::other)?
        })
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("BLE echo failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(options: &Options, cancel: &AtomicBool) -> io::Result<()> {
    let platform = WindowsPlatform::load(&options.dll)?;
    let ble = platform.ble()?;
    let requested = if options.mtu23 { "23" } else { "negotiated" };
    let began = Instant::now();
    let mut succeeded = 0;
    let mut completed = 0;
    let result = (|| {
        ble.start_advertising(ADVERTISING, None)?;
        match event(&*ble, cancel, began + WAIT_LINK)? {
            BleEvent::Started {
                generation: ADVERTISING,
                state,
            } => println!(
                "advertising={state:?} mode={requested} rounds={} startup_ms={}",
                options.rounds,
                began.elapsed().as_millis(),
            ),
            _ => return Err(invalid("missing Windows BLE advertising status")),
        }
        for number in 1..=options.rounds {
            let waiting = Instant::now();
            let (link, mtu) = loop {
                if let BleEvent::LinkReady {
                    generation: ADVERTISING,
                    link,
                    mtu,
                } = event(&*ble, cancel, waiting + WAIT_LINK)?
                {
                    break (link, mtu);
                }
            };
            let mut round = Round::new(link, mtu, options.mtu23);
            println!(
                "round={number} link_ready_ms={} negotiated_mtu={mtu} software_mtu={}",
                waiting.elapsed().as_millis(),
                round.mtu(),
            );
            let outcome = round.exchange(&*ble, cancel);
            completed = number;
            let terminal = outcome.as_ref().is_err_and(|error| {
                matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::Interrupted
                )
            });
            if outcome.is_err() {
                let _ = ble.disconnect(ADVERTISING, link);
            } else {
                succeeded += 1;
            }
            println!(
                "round={number} result={} negotiated_mtu={} software_mtu={} challenge_fragments={} echo_fragments={} ack_fragments={} echo_ms={} ack_ms={} total_ms={}{}",
                if outcome.is_ok() { "pass" } else { "fail" },
                round.negotiated_mtu,
                round.mtu(),
                round.challenge_fragments,
                round.echo_fragments,
                round.ack_fragments,
                round.echo_ms,
                round.ack_ms,
                round.began.elapsed().as_millis(),
                outcome
                    .as_ref()
                    .err()
                    .map_or_else(String::new, |error| format!(" error={error}")),
            );
            if terminal {
                return outcome;
            }
        }
        if succeeded == options.rounds {
            Ok(())
        } else {
            Err(io::Error::other("one or more echo rounds failed"))
        }
    })();
    println!(
        "completed={completed} passed={succeeded} requested={}",
        options.rounds
    );
    result.and(ble.stop(ADVERTISING))
}

struct Round {
    link: BleLinkId,
    negotiated_mtu: u16,
    mtu23: bool,
    began: Instant,
    challenge_fragments: u32,
    echo_fragments: u32,
    ack_fragments: u32,
    echo_ms: u128,
    ack_ms: u128,
}

impl Round {
    fn new(link: BleLinkId, negotiated_mtu: u16, mtu23: bool) -> Self {
        Self {
            link,
            negotiated_mtu,
            mtu23,
            began: Instant::now(),
            challenge_fragments: 0,
            echo_fragments: 0,
            ack_fragments: 0,
            echo_ms: 0,
            ack_ms: 0,
        }
    }

    fn mtu(&self) -> u16 {
        if self.mtu23 { 23 } else { self.negotiated_mtu }
    }

    fn exchange(&mut self, ble: &dyn BleDriver, cancel: &AtomicBool) -> io::Result<()> {
        let deadline = self.began + ROUND_LIMIT;
        let mut receive = Reassembler::new(FRAGMENT_LIMIT);
        let mut echoed = false;
        let mut acknowledged = false;
        loop {
            match event(ble, cancel, deadline)? {
                BleEvent::MtuChanged {
                    generation: ADVERTISING,
                    link,
                    mtu,
                } if link == self.link => {
                    self.negotiated_mtu = mtu;
                }
                BleEvent::RecordReceived {
                    generation: ADVERTISING,
                    link,
                    bytes,
                } if link == self.link => {
                    if echoed {
                        self.ack_fragments += 1;
                    } else {
                        self.challenge_fragments += 1;
                    }
                    let Some(record) = receive
                        .push(Instant::now(), self.mtu(), &bytes)
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
                    else {
                        continue;
                    };
                    match (echoed, record.kind, record.sequence, record.payload.len()) {
                        (false, RecordKind::Challenge, 1, CHALLENGE_LEN) => {
                            let echo = Record {
                                kind: RecordKind::Echo,
                                ..record
                            };
                            let fragments = encode(&echo, self.mtu()).map_err(io::Error::other)?;
                            for fragment in fragments {
                                remaining(cancel, deadline)?;
                                ble.send(ADVERTISING, self.link, &fragment)?;
                                self.echo_fragments += 1;
                            }
                            self.echo_ms = self.began.elapsed().as_millis();
                            echoed = true;
                        }
                        (true, RecordKind::Ack, 2, 0) => {
                            acknowledged = true;
                            self.ack_ms = self.began.elapsed().as_millis();
                        }
                        _ => return Err(invalid("unexpected BLE echo record")),
                    }
                }
                BleEvent::LinkClosed {
                    generation: ADVERTISING,
                    link,
                } if link == self.link => {
                    return if acknowledged {
                        Ok(())
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "link closed before ACK",
                        ))
                    };
                }
                _ => {}
            }
        }
    }
}

fn remaining(cancel: &AtomicBool, deadline: Instant) -> io::Result<Duration> {
    if cancel.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "BLE echo cancelled",
        ));
    }
    deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "BLE echo event deadline elapsed"))
}

fn event(ble: &dyn BleDriver, cancel: &AtomicBool, deadline: Instant) -> io::Result<BleEvent> {
    loop {
        match ble.next_event(POLL_INTERVAL.min(remaining(cancel, deadline)?))? {
            Some(BleEvent::Failed {
                generation: ADVERTISING,
                reason,
                ..
            }) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("Windows BLE stopped with {reason:?}"),
                ));
            }
            Some(BleEvent::Stopped {
                generation: ADVERTISING,
            }) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Windows BLE stopped",
                ));
            }
            Some(event) => return Ok(event),
            None => {}
        }
    }
}

fn invalid(detail: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use peer_platform::{BleRole, CandidateId};
    use std::{collections::VecDeque, sync::Mutex};

    const LINK: BleLinkId = BleLinkId(77);

    struct EchoDriver {
        events: Mutex<VecDeque<BleEvent>>,
        sent: Mutex<Vec<Vec<u8>>>,
    }

    impl BleDriver for EchoDriver {
        fn roles(&self) -> Vec<BleRole> {
            vec![BleRole::Peripheral]
        }
        fn start_scan(&self, _: BleGeneration) -> io::Result<()> {
            unreachable!()
        }
        fn start_advertising(&self, _: BleGeneration, _: Option<&[u8]>) -> io::Result<()> {
            unreachable!()
        }
        fn connect(&self, _: BleGeneration, _: CandidateId) -> io::Result<()> {
            unreachable!()
        }
        fn send(&self, generation: BleGeneration, link: BleLinkId, bytes: &[u8]) -> io::Result<()> {
            assert_eq!((generation, link), (ADVERTISING, LINK));
            self.sent.lock().unwrap().push(bytes.to_vec());
            Ok(())
        }
        fn disconnect(&self, _: BleGeneration, _: BleLinkId) -> io::Result<()> {
            unreachable!()
        }
        fn stop(&self, _: BleGeneration) -> io::Result<()> {
            unreachable!()
        }
        fn next_event(&self, _: Duration) -> io::Result<Option<BleEvent>> {
            Ok(self.events.lock().unwrap().pop_front())
        }
    }

    fn run_exchange(mtu23: bool, ack: bool) {
        let challenge = Record {
            kind: RecordKind::Challenge,
            sequence: 1,
            payload: (0..u8::try_from(CHALLENGE_LEN).unwrap()).collect(),
        };
        let mut round = Round::new(LINK, 247, mtu23);
        let incoming = |bytes| BleEvent::RecordReceived {
            generation: ADVERTISING,
            link: LINK,
            bytes,
        };
        let mut events: VecDeque<_> = encode(&challenge, round.mtu())
            .unwrap()
            .into_iter()
            .map(incoming)
            .collect();
        // A stale link's data is ignored even when it precedes the first fragment.
        events.push_front(BleEvent::RecordReceived {
            generation: ADVERTISING,
            link: BleLinkId(1),
            bytes: vec![0],
        });
        if ack {
            let ack = Record {
                kind: RecordKind::Ack,
                sequence: 2,
                payload: Vec::new(),
            };
            events.extend(encode(&ack, round.mtu()).unwrap().into_iter().map(incoming));
        }
        events.push_back(BleEvent::LinkClosed {
            generation: ADVERTISING,
            link: LINK,
        });
        let driver = EchoDriver {
            events: Mutex::new(events),
            sent: Mutex::default(),
        };
        let result = round.exchange(&driver, &AtomicBool::new(false));
        if ack {
            result.unwrap();
        } else {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        }
        let echo = Record {
            kind: RecordKind::Echo,
            ..challenge
        };
        assert_eq!(
            *driver.sent.lock().unwrap(),
            encode(&echo, round.mtu()).unwrap()
        );
        assert_eq!(round.echo_fragments, if mtu23 { 15 } else { 1 });
    }

    #[test]
    fn echoes_at_mtu_23_and_negotiated_mtu() {
        run_exchange(true, true);
        run_exchange(false, true);
    }

    #[test]
    fn echo_without_ack_fails() {
        run_exchange(true, false);
    }
}
