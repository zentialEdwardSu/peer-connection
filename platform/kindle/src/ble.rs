mod wire;

use std::{
    collections::{HashMap, VecDeque},
    io,
    os::unix::process::CommandExt as _,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, Condvar, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use peer_platform::{
    BleCandidate, BleDriver, BleEvent, BleFailure, BleGeneration, BleLinkId, BleRole,
    BleStartState, CandidateId,
};

use wire::{Frame, MAX_VALUE, Read, Receiver, Socket, invalid};

const START: u8 = 1;
const CONNECT: u8 = 2;
const SEND: u8 = 3;
const DISCONNECT: u8 = 4;
const STOP: u8 = 5;
const START_D1: u8 = 6;
const ROUND_ENDED: u8 = 0x8a;
const STARTED: u8 = 0x81;
const CANDIDATE: u8 = 0x82;
const LINK_READY: u8 = 0x83;
const MTU_CHANGED: u8 = 0x84;
const RECORD: u8 = 0x85;
const LINK_CLOSED: u8 = 0x86;
const STOPPED: u8 = 0x87;
const FAILED: u8 = 0x88;
const SENT: u8 = 0x89;

const MAX_EVENTS: usize = 64;
const MAX_EVENT_BYTES: usize = 8 * 1024;
const MAX_CANDIDATES: usize = 64;
const CHECK_INTERVAL: Duration = Duration::from_millis(25);
const SEND_TIMEOUT: Duration = Duration::from_secs(6);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(8);

/// Link readiness measurements for one Kindle BLE diagnostic round.
#[derive(Clone, Copy)]
pub struct KindleBleTiming {
    /// Wall time from before helper launch through receipt of `LinkReady`.
    pub cold_start: Duration,
    /// Optional helper measurements for scan, connect, parameters, discovery, MTU, and subscribe.
    pub phases_ms: Option<[u32; 6]>,
}

/// A redacted terminal failure reported by the Kindle BLE helper.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KindleBleFailure {
    /// Platform-independent failure reason.
    pub reason: BleFailure,
    /// Additional details provided by helpers that implement failure telemetry.
    pub details: Option<KindleBleFailureDetails>,
}

/// Numeric ACE diagnostics safe to report without device information.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KindleBleFailureDetails {
    /// Stage at which the terminal failure occurred.
    pub stage: KindleBleFailureStage,
    /// Raw ACE status, when reported.
    pub status: Option<i32>,
    /// Raw ACE connection state, when reported.
    pub state: Option<u32>,
    /// Number of connect calls made before the failure.
    pub attempts: u8,
}

/// Stage at which the Kindle helper failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KindleBleFailureStage {
    /// The ACE connect call failed synchronously.
    PreLinkConnect,
    /// The ACE connection callback reported a failure.
    PreLinkCallback,
    /// The helper timed out before a connection was established.
    PreLinkTimeout,
    /// Setup failed after the connected callback.
    PostConnectSetup,
    /// The transport or ACE session failed.
    Session,
}

/// Central-only BLE driver using a separate, explicitly selected Kindle helper.
pub struct KindleBleDriver {
    helper: PathBuf,
    shared: Arc<Shared>,
    worker: Mutex<Option<JoinHandle<io::Result<()>>>>,
}

#[derive(Default)]
struct Shared {
    run: Mutex<Option<Run>>,
    changed: Condvar,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Starting,
    Scanning,
    Connecting(u32),
    Linked(BleLinkId, u16),
    Closing(BleLinkId, u32),
    Closed,
}

struct Run {
    generation: BleGeneration,
    began: Instant,
    timing: Option<KindleBleTiming>,
    socket: Option<Arc<Socket>>,
    phase: Phase,
    sequence: u32,
    pending_send: Option<PendingSend>,
    stop: Option<(u32, Instant)>,
    stop_ack: bool,
    write_error: Option<(io::ErrorKind, Instant)>,
    terminal: Option<io::ErrorKind>,
    failure: Option<KindleBleFailure>,
    dynamic: bool,
    round_ended: bool,
    candidates: HashMap<CandidateId, Option<[u8; 10]>>,
    events: VecDeque<BleEvent>,
}

struct PendingSend {
    request: u32,
    result: Option<io::Result<()>>,
}

impl KindleBleDriver {
    /// Configures a helper binary. The helper is started on the first scan.
    ///
    /// # Errors
    /// Returns an error if the helper path is relative.
    pub fn new(helper: PathBuf) -> io::Result<Self> {
        if !helper.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected an absolute BLE helper path",
            ));
        }
        Ok(Self {
            helper,
            shared: Arc::new(Shared::default()),
            worker: Mutex::new(None),
        })
    }

    /// Returns the `LinkReady` timing for the specified generation, when available.
    #[must_use]
    pub fn timing(&self, generation: BleGeneration) -> Option<KindleBleTiming> {
        self.shared
            .run
            .lock()
            .ok()?
            .as_ref()
            .filter(|run| run.generation == generation)
            .and_then(|run| run.timing)
    }

    /// Returns a helper-reported failure for the specified generation, including after stop.
    #[must_use]
    pub fn failure(&self, generation: BleGeneration) -> Option<KindleBleFailure> {
        self.shared
            .run
            .lock()
            .ok()?
            .as_ref()
            .filter(|run| run.generation == generation)
            .and_then(|run| run.failure)
    }

    fn start(
        &self,
        generation: BleGeneration,
        pair: impl FnOnce() -> io::Result<(Socket, std::os::fd::OwnedFd)>,
    ) -> io::Result<()> {
        self.start_mode(generation, pair, false)
    }

    fn start_mode(
        &self,
        generation: BleGeneration,
        pair: impl FnOnce() -> io::Result<(Socket, std::os::fd::OwnedFd)>,
        dynamic: bool,
    ) -> io::Result<()> {
        let mut worker = self.worker.lock().unwrap();
        let mut slot = self.shared.run.lock().unwrap();
        if generation.0 == 0
            || slot
                .as_ref()
                .is_some_and(|run| run.generation.0 >= generation.0)
        {
            return Err(stale());
        }
        if worker.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let began = Instant::now();
        let (socket, child_fd) = pair()?;
        let child = ChildGuard(
            Command::new(&self.helper)
                .env_clear()
                .process_group(0)
                .args(["--mode", "ipc", "--ipc-fd", "0"])
                .stdin(Stdio::from(child_fd))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|error| {
                    io::Error::new(error.kind(), "could not start Kindle BLE helper")
                })?,
        );
        let socket = Arc::new(socket);
        let mut run = Run {
            generation,
            began,
            timing: None,
            socket: Some(Arc::clone(&socket)),
            phase: Phase::Starting,
            sequence: 0,
            pending_send: None,
            stop: None,
            stop_ack: false,
            write_error: None,
            terminal: None,
            failure: None,
            dynamic,
            round_ended: false,
            candidates: HashMap::new(),
            events: VecDeque::new(),
        };
        let shared = Arc::clone(&self.shared);
        *worker = Some(
            thread::Builder::new()
                .name("kindle-ble-ipc".into())
                .spawn(move || read_events(&shared, &socket, child))?,
        );
        let result = run.command(if dynamic { START_D1 } else { START }, 0, &[]);
        *slot = Some(run);
        self.shared.changed.notify_all();
        if dynamic && result.is_err() {
            drop(slot);
            drop(worker);
            self.stop(generation)?;
        }
        result.map(|_| ())
    }

    fn with_active<T>(
        &self,
        generation: BleGeneration,
        apply: impl FnOnce(&mut Run) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut slot = self.shared.run.lock().unwrap();
        let run = live(slot.as_mut(), generation)?;
        let result = apply(run);
        self.shared.changed.notify_all();
        result
    }
}

impl KindleBleDriver {
    fn select(
        &self,
        generation: BleGeneration,
        candidate: CandidateId,
        hint: Option<[u8; 10]>,
    ) -> io::Result<()> {
        self.with_active(generation, |run| {
            if run.phase != Phase::Scanning || run.candidates.get(&candidate) != Some(&hint) {
                return Err(stale());
            }
            let bytes = hint.as_ref().map_or(&[][..], <[u8; 10]>::as_slice);
            let request = run.command(CONNECT, candidate.0, bytes)?;
            run.phase = Phase::Connecting(request);
            run.events
                .retain(|event| !matches!(event, BleEvent::CandidateFound { .. }));
            run.candidates.clear();
            Ok(())
        })
    }
}

impl BleDriver for KindleBleDriver {
    fn supports_confirmed_stop(&self) -> bool {
        true
    }

    fn roles(&self) -> Vec<BleRole> {
        vec![BleRole::Central]
    }

    fn start_scan(&self, generation: BleGeneration) -> io::Result<()> {
        self.start(generation, Socket::preferred_pair)
    }

    fn start_discovery_scan(&self, generation: BleGeneration) -> io::Result<()> {
        self.start_mode(generation, Socket::preferred_pair, true)
    }

    fn connect_discovered(
        &self,
        generation: BleGeneration,
        candidate: CandidateId,
        hint: [u8; 10],
    ) -> io::Result<()> {
        self.select(generation, candidate, Some(hint))
    }

    fn start_advertising(
        &self,
        _generation: BleGeneration,
        _hint: Option<&[u8]>,
    ) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn connect(&self, generation: BleGeneration, candidate: CandidateId) -> io::Result<()> {
        self.select(generation, candidate, None)
    }

    fn send(&self, generation: BleGeneration, link: BleLinkId, bytes: &[u8]) -> io::Result<()> {
        let mut slot = self.shared.run.lock().unwrap();
        let run = live(slot.as_mut(), generation)?;
        let Phase::Linked(active, mtu) = run.phase else {
            return Err(stale());
        };
        if link != active {
            return Err(stale());
        }
        if bytes.is_empty() || bytes.len() > value_limit(mtu) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if run.pending_send.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let request = run.command(SEND, link.0, bytes)?;
        run.pending_send = Some(PendingSend {
            request,
            result: None,
        });
        let began = Instant::now();
        loop {
            if let Some(run) = slot
                .as_mut()
                .filter(|run| run.generation == generation && run.stop.is_none())
                && let Some(result) = run
                    .pending_send
                    .as_mut()
                    .and_then(|pending| pending.result.take())
            {
                run.pending_send = None;
                return result;
            }
            let run = live(slot.as_mut(), generation)?;
            let remaining = SEND_TIMEOUT.saturating_sub(began.elapsed());
            if remaining.is_zero() {
                run.terminal = Some(io::ErrorKind::TimedOut);
                self.shared.changed.notify_all();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Kindle BLE write timed out",
                ));
            }
            slot = self.shared.changed.wait_timeout(slot, remaining).unwrap().0;
        }
    }

    fn disconnect(&self, generation: BleGeneration, link: BleLinkId) -> io::Result<()> {
        self.with_active(generation, |run| match run.phase {
            Phase::Linked(active, _) if active == link && run.pending_send.is_none() => {
                let request = run.command(DISCONNECT, link.0, &[])?;
                run.phase = Phase::Closing(link, request);
                Ok(())
            }
            Phase::Closing(active, _) if active == link => Ok(()),
            _ => Err(stale()),
        })
    }

    fn stop(&self, generation: BleGeneration) -> io::Result<()> {
        let mut worker = self.worker.lock().unwrap();
        let command = {
            let mut slot = self.shared.run.lock().unwrap();
            let Some(run) = slot.as_mut().filter(|run| run.generation == generation) else {
                return Ok(());
            };
            let Some(reader) = worker.take() else {
                return Ok(());
            };
            let request = run
                .socket
                .clone()
                .filter(|_| run.terminal.is_none() && run.write_error.is_none())
                .map(|socket| {
                    let result = run.command(STOP, 0, &[]);
                    run.stop = Some((
                        result.as_ref().copied().unwrap_or(0),
                        Instant::now() + CLEANUP_TIMEOUT,
                    ));
                    socket.finish_writes();
                    result.map(|_| ())
                });
            if request.is_some() {
                run.events.clear();
            }
            self.shared.changed.notify_all();
            (reader, request)
        };
        let (reader, request) = command;
        let cleaned = reader
            .join()
            .map_err(|_| io::Error::other("Kindle BLE helper monitor failed"))?;
        request.unwrap_or(Ok(())).and(cleaned)
    }

    fn next_event(&self, timeout: Duration) -> io::Result<Option<BleEvent>> {
        let began = Instant::now();
        let mut slot = self.shared.run.lock().unwrap();
        let Some(generation) = slot.as_ref().map(|run| run.generation) else {
            return Ok(None);
        };
        loop {
            let Some(run) = slot.as_mut().filter(|run| run.generation == generation) else {
                return Ok(None);
            };
            if let Some(event) = run.events.pop_front() {
                return Ok(Some(event));
            }
            if run.round_ended && run.stop.is_none() && run.terminal.is_none() {
                drop(slot);
                self.stop(generation)?;
                slot = self.shared.run.lock().unwrap();
                continue;
            }
            if let Some(kind) = run.terminal {
                return Err(run.terminal_error(kind));
            }
            let remaining = timeout.saturating_sub(began.elapsed());
            if remaining.is_zero() || run.socket.is_none() {
                return Ok(None);
            }
            slot = self.shared.changed.wait_timeout(slot, remaining).unwrap().0;
        }
    }
}

impl Drop for KindleBleDriver {
    fn drop(&mut self) {
        let generation = self
            .shared
            .run
            .lock()
            .unwrap()
            .as_ref()
            .map(|run| run.generation);
        if let Some(generation) = generation {
            let _ = self.stop(generation);
        }
    }
}

fn live(run: Option<&mut Run>, generation: BleGeneration) -> io::Result<&mut Run> {
    let run = run
        .filter(|run| run.generation == generation)
        .ok_or_else(stale)?;
    if run.stop.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Kindle BLE operation stopped",
        ));
    }
    if let Some(kind) = run.terminal {
        return Err(run.terminal_error(kind));
    }
    if let Some((kind, _)) = run.write_error {
        return Err(io::Error::new(kind, "Kindle BLE helper command failed"));
    }
    if run.socket.is_none() {
        return Err(stale());
    }
    Ok(run)
}

impl Run {
    fn command(&mut self, kind: u8, object: u64, body: &[u8]) -> io::Result<u32> {
        let socket = self.socket.as_ref().ok_or_else(stale)?;
        let request = self.sequence.checked_add(1).ok_or_else(invalid)?;
        self.sequence = request;
        let result = socket.write(Frame {
            kind,
            request,
            generation: self.generation.0,
            object,
            body,
        });
        result.map(|()| request).inspect_err(|error| {
            // A failed write can race a terminal frame already waiting to be read.
            self.write_error = Some((error.kind(), Instant::now() + CLEANUP_TIMEOUT));
            socket.finish_writes();
        })
    }

    fn terminal_error(&self, kind: io::ErrorKind) -> io::Error {
        self.failure.map_or_else(
            || io::Error::new(kind, "Kindle BLE helper stopped unexpectedly"),
            failure_error,
        )
    }

    fn push(&mut self, event: BleEvent) -> io::Result<()> {
        if self.events.len() >= MAX_EVENTS
            || self.events.iter().map(payload_len).sum::<usize>() + payload_len(&event)
                > MAX_EVENT_BYTES
        {
            return Err(self.overflow());
        }
        self.events.push_back(event);
        Ok(())
    }

    fn overflow(&mut self) -> io::Error {
        self.events.clear();
        self.events.push_back(BleEvent::Failed {
            generation: self.generation,
            link: None,
            reason: BleFailure::Overflow,
        });
        io::Error::other("Kindle BLE event queue overflow")
    }

    fn event(&mut self, frame: Frame<'_>) -> io::Result<()> {
        let generation = self.generation;
        if frame.generation < generation.0 {
            return Ok(());
        }
        if frame.generation != generation.0 {
            return Err(invalid());
        }
        let Frame {
            kind,
            request,
            object,
            body,
            ..
        } = frame;
        let link = BleLinkId(object);
        if kind == FAILED {
            return self.fail(request, object, body);
        }
        if let Some((stop, _)) = self.stop {
            match kind {
                STOPPED if request == stop && stop != 0 && object == 0 && body.is_empty() => {
                    self.stop_ack = true;
                }
                STOPPED => return Err(invalid()),
                _ => {}
            }
            return Ok(());
        }
        if matches!(kind, STARTED | ROUND_ENDED | CANDIDATE) {
            return self.discovery_event(kind, request, object, body);
        }
        let event = match (kind, self.phase) {
            (LINK_READY, Phase::Connecting(expected)) if request == expected && object != 0 => {
                let (mtu, phases_ms) = ready(body)?;
                self.phase = Phase::Linked(link, mtu);
                self.timing = Some(KindleBleTiming {
                    cold_start: self.began.elapsed(),
                    phases_ms,
                });
                BleEvent::LinkReady {
                    generation,
                    link,
                    mtu,
                }
            }
            (MTU_CHANGED, Phase::Linked(active, _)) if request == 0 && active == link => {
                let mtu = mtu(body)?;
                self.phase = Phase::Linked(link, mtu);
                BleEvent::MtuChanged {
                    generation,
                    link,
                    mtu,
                }
            }
            (MTU_CHANGED, Phase::Closing(active, _)) if request == 0 && active == link => {
                BleEvent::MtuChanged {
                    generation,
                    link,
                    mtu: mtu(body)?,
                }
            }
            (RECORD, Phase::Linked(active, mtu))
                if request == 0
                    && active == link
                    && !body.is_empty()
                    && body.len() <= value_limit(mtu) =>
            {
                BleEvent::RecordReceived {
                    generation,
                    link,
                    bytes: body.to_vec(),
                }
            }
            (LINK_CLOSED, phase) if body.is_empty() && closes(phase, link, request) => {
                self.phase = Phase::Closed;
                if let Some(pending) = self
                    .pending_send
                    .as_mut()
                    .filter(|send| send.result.is_none())
                {
                    pending.result = Some(Err(io::ErrorKind::ConnectionAborted.into()));
                }
                BleEvent::LinkClosed { generation, link }
            }
            (SENT, Phase::Linked(active, _)) if link == active && body.is_empty() => {
                let pending = self
                    .pending_send
                    .as_mut()
                    .filter(|send| send.request == request && send.result.is_none())
                    .ok_or_else(invalid)?;
                pending.result = Some(Ok(()));
                return Ok(());
            }
            _ => return Err(invalid()),
        };
        self.push(event)
    }

    fn discovery_event(
        &mut self,
        kind: u8,
        request: u32,
        object: u64,
        body: &[u8],
    ) -> io::Result<()> {
        let generation = self.generation;
        let event = match (kind, self.phase) {
            (STARTED, Phase::Starting) if request == 1 && object == 0 && body.is_empty() => {
                self.phase = Phase::Scanning;
                BleEvent::Started {
                    generation,
                    state: BleStartState::Ready,
                }
            }
            (ROUND_ENDED, Phase::Scanning)
                if self.dynamic && request == 1 && object == 0 && body.is_empty() =>
            {
                self.phase = Phase::Closed;
                self.round_ended = true;
                self.candidates.clear();
                self.events.clear();
                return Ok(());
            }
            (CANDIDATE, phase)
                if request == 1 && object != 0 && body.len() >= 2 && phase != Phase::Starting =>
            {
                let id = CandidateId(object);
                if phase != Phase::Scanning || (!self.dynamic && self.candidates.contains_key(&id))
                {
                    return Ok(());
                }
                if !self.candidates.contains_key(&id) && self.candidates.len() >= MAX_CANDIDATES {
                    return Err(self.overflow());
                }
                let hint = if self.dynamic {
                    let hint = peer_platform::D1Hint::decode(
                        body[2..].try_into().map_err(|_| invalid())?,
                    )?;
                    self.events.retain(
                        |e| !matches!(e,BleEvent::CandidateFound{candidate,..} if candidate.id==id),
                    );
                    Some(hint.bytes())
                } else {
                    None
                };
                self.candidates.insert(id, hint);
                BleEvent::CandidateFound {
                    generation,
                    candidate: BleCandidate {
                        id,
                        service_data: (body.len() > 2).then(|| body[2..].to_vec()),
                        manufacturer_data: None,
                        rssi: Some(i16::from_be_bytes([body[0], body[1]])),
                        connectable: None,
                    },
                }
            }
            _ => return Err(invalid()),
        };
        self.push(event)
    }

    fn fail(&mut self, request: u32, object: u64, body: &[u8]) -> io::Result<()> {
        let failure = failure(body)?;
        let (link, outstanding) = match self.phase {
            Phase::Starting | Phase::Scanning => (None, Some(1)),
            Phase::Connecting(connect) => (None, Some(connect)),
            Phase::Linked(link, _) => (Some(link), None),
            Phase::Closing(link, close) => (Some(link), Some(close)),
            Phase::Closed => (None, None),
        };
        if object != 0 && link != Some(BleLinkId(object)) {
            return Err(invalid());
        }
        let stopping = object == 0 && self.stop.is_some_and(|(stop, _)| stop == request);
        let sent = self
            .pending_send
            .as_mut()
            .filter(|send| send.result.is_none());
        if request != 0
            && !stopping
            && Some(request) != outstanding
            && sent.as_ref().is_none_or(|send| send.request != request)
        {
            return Err(invalid());
        }
        if let Some(send) = sent {
            send.result = Some(Err(failure_error(failure)));
        }
        let error = failure_error(failure);
        self.failure = Some(failure);
        self.terminal = Some(error.kind());
        self.phase = Phase::Closed;
        self.candidates.clear();
        // A terminal frame invalidates earlier candidates, links, and records.
        self.events.clear();
        self.events.push_back(BleEvent::Failed {
            generation: self.generation,
            link: (object != 0).then_some(BleLinkId(object)),
            reason: failure.reason,
        });
        Err(error)
    }
}

fn failure(body: &[u8]) -> io::Result<KindleBleFailure> {
    let [reason, extra @ ..] = body else {
        return Err(invalid());
    };
    let reason = match reason {
        1 => BleFailure::Unsupported,
        2 => BleFailure::PermissionDenied,
        3 => BleFailure::Unavailable,
        4 => BleFailure::Overflow,
        5 => BleFailure::Platform,
        _ => return Err(invalid()),
    };
    let details = match extra {
        [] => None,
        [stage, s0, s1, s2, s3, t0, t1, t2, t3, attempts @ 0..=3] => {
            let stage = match stage {
                1 => KindleBleFailureStage::PreLinkConnect,
                2 => KindleBleFailureStage::PreLinkCallback,
                3 => KindleBleFailureStage::PreLinkTimeout,
                4 => KindleBleFailureStage::PostConnectSetup,
                5 => KindleBleFailureStage::Session,
                _ => return Err(invalid()),
            };
            let status = i32::from_be_bytes([*s0, *s1, *s2, *s3]);
            let link_state = u32::from_be_bytes([*t0, *t1, *t2, *t3]);
            Some(KindleBleFailureDetails {
                stage,
                status: (status != i32::MIN).then_some(status),
                state: (link_state != u32::MAX).then_some(link_state),
                attempts: *attempts,
            })
        }
        _ => return Err(invalid()),
    };
    Ok(KindleBleFailure { reason, details })
}

fn failure_error(failure: KindleBleFailure) -> io::Error {
    let (kind, message) = match failure.reason {
        BleFailure::Unsupported => (
            io::ErrorKind::Unsupported,
            "Kindle BLE operation unsupported",
        ),
        BleFailure::PermissionDenied => (
            io::ErrorKind::PermissionDenied,
            "Kindle BLE permission denied",
        ),
        BleFailure::Unavailable => (
            io::ErrorKind::NotConnected,
            "Kindle BLE adapter or service unavailable",
        ),
        BleFailure::Overflow => (io::ErrorKind::Other, "Kindle BLE event queue overflow"),
        BleFailure::Platform => (io::ErrorKind::Other, "Kindle BLE platform operation failed"),
    };
    io::Error::new(kind, message)
}

fn closes(phase: Phase, link: BleLinkId, request: u32) -> bool {
    match phase {
        Phase::Linked(active, _) => link == active && request == 0,
        Phase::Closing(active, expected) => link == active && (request == 0 || request == expected),
        _ => false,
    }
}

fn payload_len(event: &BleEvent) -> usize {
    match event {
        BleEvent::RecordReceived { bytes, .. } => bytes.len(),
        BleEvent::CandidateFound { candidate, .. } => {
            candidate.service_data.as_ref().map_or(0, Vec::len)
        }
        _ => 0,
    }
}

fn mtu(body: &[u8]) -> io::Result<u16> {
    let mtu = u16::from_be_bytes(body.try_into().map_err(|_| invalid())?);
    (23..=517).contains(&mtu).then_some(mtu).ok_or_else(invalid)
}

fn ready(body: &[u8]) -> io::Result<(u16, Option<[u32; 6]>)> {
    let timings = match body.len() {
        2 => None,
        26 => Some(std::array::from_fn(|index| {
            let offset = 2 + 4 * index;
            u32::from_be_bytes(body[offset..offset + 4].try_into().unwrap())
        })),
        _ => return Err(invalid()),
    };
    Ok((mtu(&body[..2])?, timings))
}

fn value_limit(mtu: u16) -> usize {
    usize::from(mtu - 3).min(MAX_VALUE)
}

fn stale() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "stale Kindle BLE generation, candidate, or link",
    )
}

fn read_events(shared: &Shared, socket: &Socket, mut child: ChildGuard) -> io::Result<()> {
    let mut receiver = Receiver::new();
    let result: io::Result<()> = (|| {
        loop {
            {
                let mut slot = shared.run.lock().unwrap();
                let run = slot.as_mut().unwrap();
                if let Some(kind) = run.terminal {
                    return Err(kind.into());
                }
                if run.stop_ack {
                    return Ok(());
                }
                if run
                    .stop
                    .is_some_and(|(_, deadline)| Instant::now() >= deadline)
                {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                if let Some((kind, deadline)) = run.write_error
                    && Instant::now() >= deadline
                {
                    return Err(kind.into());
                }
                match receiver.read(socket)? {
                    Read::Frame(frame) => {
                        run.event(frame)?;
                        shared.changed.notify_all();
                        continue;
                    }
                    Read::Eof => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Read::Idle => {}
                }
            }
            socket.readable(CHECK_INTERVAL)?;
        }
    })();
    socket.finish_writes();
    let deadline = {
        let mut slot = shared.run.lock().unwrap();
        let run = slot.as_mut().unwrap();
        if let Err(error) = &result {
            run.terminal = Some(error.kind());
            shared.changed.notify_all();
        }
        run.stop
            .map(|(_, deadline)| deadline)
            .or_else(|| run.write_error.map(|(_, deadline)| deadline))
            .unwrap_or_else(|| Instant::now() + CLEANUP_TIMEOUT)
    };
    let result = result.and(child.finish(deadline));
    let mut slot = shared.run.lock().unwrap();
    let run = slot.as_mut().unwrap();
    run.socket = None;
    if result.is_ok() {
        run.events.push_back(BleEvent::Stopped {
            generation: run.generation,
        });
    } else if let Err(error) = &result {
        run.terminal = Some(error.kind());
    }
    shared.changed.notify_all();
    result
}

struct ChildGuard(Child);

impl ChildGuard {
    fn finish(&mut self, deadline: Instant) -> io::Result<()> {
        loop {
            if let Some(status) = self.0.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("Kindle BLE helper exited unsuccessfully"))
                };
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Kindle BLE helper cleanup timed out",
                ));
            }
            thread::sleep(CHECK_INTERVAL.min(remaining));
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(test)]
mod tests;
