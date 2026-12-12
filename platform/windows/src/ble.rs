use crate::Error;
use peer_platform::{
    BleDriver, BleEvent, BleFailure, BleGeneration, BleLinkId, BleRole, BleStartState, CandidateId,
};
use std::{
    collections::VecDeque,
    io,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

pub(crate) const MAX_VALUE: usize = 512;
const MAX_HINT: usize = 31;
const MAX_EVENTS: usize = 64;
const MAX_QUEUED_BYTES: usize = 2560;

pub(crate) struct BlePoll {
    pub kind: i32,
    pub link: BleLinkId,
    pub len: usize,
}

pub(crate) trait RadioApi: Send + Sync + 'static {
    fn supports_confirmed_stop(&self) -> bool;
    fn start(&self, hint: &[u8]) -> Result<BleStartState, Error>;
    fn stop(&self) -> Result<(), Error>;
    fn notify(&self, link: BleLinkId, bytes: &[u8]) -> Result<(), Error>;
    fn disconnect(&self, link: BleLinkId) -> Result<(), Error>;
    fn poll(
        &self,
        payload: &mut [u8; MAX_VALUE],
        timeout_ms: i32,
    ) -> Result<Option<BlePoll>, Error>;
}

/// Windows GATT peripheral with one dedicated native event reader.
pub struct WindowsBle {
    api: Arc<dyn RadioApi>,
    supported: bool,
    worker: Mutex<Option<Reader>>,
    events: Arc<Events>,
    _permit: Arc<()>,
}

#[derive(Default)]
struct Events {
    inbox: Mutex<Inbox>,
    changed: Condvar,
}

#[derive(Default)]
struct Inbox {
    queued: VecDeque<BleEvent>,
    bytes: usize,
    active: Option<BleGeneration>,
    closing: bool,
    link: Option<BleLinkId>,
    last_generation: u64,
}

impl Inbox {
    fn push(&mut self, event: BleEvent) -> bool {
        let bytes = event_bytes(&event);
        if self.queued.len() == MAX_EVENTS || self.bytes + bytes > MAX_QUEUED_BYTES {
            return false;
        }
        self.queued.push_back(event);
        self.bytes += bytes;
        true
    }

    fn pop(&mut self) -> Option<BleEvent> {
        let event = self.queued.pop_front()?;
        self.bytes -= event_bytes(&event);
        Some(event)
    }
}

fn event_bytes(event: &BleEvent) -> usize {
    match event {
        BleEvent::RecordReceived { bytes, .. } => bytes.len(),
        _ => 0,
    }
}

struct Reader {
    generation: BleGeneration,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<io::Result<()>>,
}

impl WindowsBle {
    pub(crate) fn new(api: Arc<dyn RadioApi>, supported: bool, permit: Arc<()>) -> Self {
        Self {
            api,
            supported,
            worker: Mutex::default(),
            events: Arc::default(),
            _permit: permit,
        }
    }

    fn with_generation<T>(
        &self,
        generation: BleGeneration,
        link: BleLinkId,
        action: impl FnOnce() -> Result<T, Error>,
    ) -> io::Result<T> {
        let worker = self.worker.lock().unwrap();
        if !worker
            .as_ref()
            .is_some_and(|reader| reader.generation == generation && !reader.thread.is_finished())
        {
            return Err(stale());
        }
        {
            let inbox = self.events.inbox.lock().unwrap();
            if inbox.active != Some(generation) || inbox.link != Some(link) {
                return Err(stale());
            }
        }
        action().map_err(Into::into)
    }
}

impl BleDriver for WindowsBle {
    fn supports_confirmed_stop(&self) -> bool {
        self.api.supports_confirmed_stop()
    }

    fn roles(&self) -> Vec<BleRole> {
        if self.supported {
            vec![BleRole::Peripheral]
        } else {
            Vec::new()
        }
    }

    fn start_scan(&self, _: BleGeneration) -> io::Result<()> {
        Err(unsupported())
    }

    fn start_advertising(&self, generation: BleGeneration, hint: Option<&[u8]>) -> io::Result<()> {
        if !self.supported {
            return Err(unsupported());
        }
        let hint = hint.unwrap_or_default();
        if hint.len() > MAX_HINT {
            return Err(invalid("invalid Windows BLE service data length"));
        }
        let mut worker = self.worker.lock().unwrap();
        if let Some(reader) = worker.as_ref() {
            if !reader.thread.is_finished() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Windows BLE advertising is already active",
                ));
            }
            let reader = worker.take().unwrap();
            let _ = reader.thread.join();
        }
        let mut inbox = self.events.inbox.lock().unwrap();
        if generation.0 <= inbox.last_generation {
            return Err(invalid("Windows BLE generations must increase"));
        }
        *inbox = Inbox {
            last_generation: generation.0,
            ..Inbox::default()
        };
        let state = match self.api.start(hint) {
            Ok(state) => state,
            Err(error) => {
                let _ = self.api.stop();
                inbox.push(BleEvent::Failed {
                    generation,
                    link: None,
                    reason: BleFailure::Platform,
                });
                self.events.changed.notify_all();
                return Err(error.into());
            }
        };
        let stop = Arc::new(AtomicBool::new(false));
        let thread = thread::Builder::new()
            .name("peer-windows-ble".into())
            .spawn({
                let api = self.api.clone();
                let events = self.events.clone();
                let stop = stop.clone();
                move || pump(&*api, &events, &stop, generation)
            });
        let thread = match thread {
            Ok(thread) => thread,
            Err(error) => {
                let _ = self.api.stop();
                inbox.push(BleEvent::Failed {
                    generation,
                    link: None,
                    reason: BleFailure::Platform,
                });
                self.events.changed.notify_all();
                return Err(error);
            }
        };
        inbox.active = Some(generation);
        inbox.push(BleEvent::Started { generation, state });
        self.events.changed.notify_all();
        *worker = Some(Reader {
            generation,
            stop,
            thread,
        });
        Ok(())
    }

    fn connect(&self, _: BleGeneration, _: CandidateId) -> io::Result<()> {
        Err(unsupported())
    }

    fn send(&self, generation: BleGeneration, link: BleLinkId, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > MAX_VALUE {
            return Err(invalid("invalid Windows GATT value length"));
        }
        self.with_generation(generation, link, || self.api.notify(link, bytes))
    }

    fn disconnect(&self, generation: BleGeneration, link: BleLinkId) -> io::Result<()> {
        self.with_generation(generation, link, || self.api.disconnect(link))
    }

    fn stop(&self, generation: BleGeneration) -> io::Result<()> {
        let mut worker = self.worker.lock().unwrap();
        if !worker
            .as_ref()
            .is_some_and(|reader| reader.generation == generation)
        {
            return Ok(());
        }
        let reader = worker.take().unwrap();
        reader.stop.store(true, Ordering::Release);
        {
            let mut inbox = self.events.inbox.lock().unwrap();
            inbox.closing = true;
            if inbox.active == Some(generation) {
                inbox.active = None;
                inbox.link = None;
                inbox.queued.clear();
                inbox.bytes = 0;
                self.events.changed.notify_all();
            }
        }
        let stopped = self.api.stop().map_err(io::Error::from);
        let joined = reader
            .thread
            .join()
            .map_err(|_| io::Error::other("Windows BLE reader panicked"))
            .and_then(|result| result);
        let result = stopped.and(joined);
        let mut inbox = self.events.inbox.lock().unwrap();
        inbox.closing = false;
        if result.is_ok()
            && !inbox
                .queued
                .iter()
                .any(|event| matches!(event, BleEvent::Stopped { .. }))
        {
            inbox.push(BleEvent::Stopped { generation });
        }
        self.events.changed.notify_all();
        result
    }

    fn next_event(&self, timeout: Duration) -> io::Result<Option<BleEvent>> {
        let inbox = self.events.inbox.lock().unwrap();
        let generation = inbox.last_generation;
        let (mut inbox, _) = self
            .events
            .changed
            .wait_timeout_while(inbox, timeout, |inbox| {
                inbox.last_generation == generation
                    && (inbox.active.is_some() || inbox.closing)
                    && inbox.queued.is_empty()
            })
            .unwrap();
        if inbox.last_generation == generation {
            Ok(inbox.pop())
        } else {
            Ok(None)
        }
    }
}

impl Drop for WindowsBle {
    fn drop(&mut self) {
        let generation = self
            .worker
            .get_mut()
            .unwrap()
            .as_ref()
            .map(|reader| reader.generation);
        if let Some(generation) = generation {
            let _ = self.stop(generation);
        }
    }
}

fn pump(
    api: &dyn RadioApi,
    events: &Events,
    stop: &AtomicBool,
    generation: BleGeneration,
) -> io::Result<()> {
    let mut payload = [0; MAX_VALUE];
    while !stop.load(Ordering::Acquire) {
        let mut event = match api.poll(&mut payload, 100) {
            Ok(None) => continue,
            Ok(Some(frame)) => decode_event(generation, &frame, &payload),
            Err(_) => failed(generation, None, BleFailure::Platform),
        };
        let link = link_of(&event);
        let mut inbox = events.inbox.lock().unwrap();
        if inbox.active != Some(generation) {
            return Ok(());
        }
        match event {
            BleEvent::LinkReady { link, .. } if inbox.link.is_none() => inbox.link = Some(link),
            BleEvent::LinkReady { link, .. } => {
                event = failed(generation, Some(link), BleFailure::Platform);
            }
            BleEvent::LinkClosed { link, .. } if inbox.link == Some(link) => inbox.link = None,
            BleEvent::LinkClosed { .. }
            | BleEvent::RecordReceived { .. }
            | BleEvent::MtuChanged { .. }
                if inbox.link != link =>
            {
                continue;
            }
            _ => {}
        }
        if matches!(event, BleEvent::Failed { .. }) {
            inbox.queued.clear();
            inbox.bytes = 0;
            inbox.push(event);
        } else if inbox.push(event) {
            events.changed.notify_all();
            continue;
        } else {
            inbox.queued.clear();
            inbox.bytes = 0;
            inbox.push(failed(generation, link, BleFailure::Overflow));
        }
        inbox.active = None;
        inbox.closing = true;
        let closed = inbox.link.take().or(link);
        events.changed.notify_all();
        drop(inbox);
        let stopped = api.stop().map_err(io::Error::from);
        let mut inbox = events.inbox.lock().unwrap();
        if let Some(link) = closed {
            inbox.push(BleEvent::LinkClosed { generation, link });
        }
        if stopped.is_ok() {
            inbox.push(BleEvent::Stopped { generation });
        }
        inbox.closing = false;
        events.changed.notify_all();
        return stopped;
    }
    Ok(())
}

fn link_of(event: &BleEvent) -> Option<BleLinkId> {
    match event {
        BleEvent::LinkReady { link, .. }
        | BleEvent::LinkClosed { link, .. }
        | BleEvent::MtuChanged { link, .. }
        | BleEvent::RecordReceived { link, .. } => Some(*link),
        _ => None,
    }
}

fn decode_event(generation: BleGeneration, frame: &BlePoll, payload: &[u8; MAX_VALUE]) -> BleEvent {
    let link = frame.link;
    let link_option = (link.0 != 0).then_some(link);
    match (frame.kind, link_option, payload.get(..frame.len)) {
        (1, Some(link), Some(bytes)) if !bytes.is_empty() => BleEvent::RecordReceived {
            generation,
            link,
            bytes: bytes.to_vec(),
        },
        (2 | 4, Some(link), Some([lo, hi])) => {
            let mtu = u16::from_le_bytes([*lo, *hi]);
            match frame.kind {
                _ if !(23..=517).contains(&mtu) => {
                    failed(generation, Some(link), BleFailure::Platform)
                }
                2 => BleEvent::LinkReady {
                    generation,
                    link,
                    mtu,
                },
                _ => BleEvent::MtuChanged {
                    generation,
                    link,
                    mtu,
                },
            }
        }
        (3, Some(link), Some([])) => BleEvent::LinkClosed { generation, link },
        (5, _, Some([])) => failed(generation, link_option, BleFailure::Overflow),
        _ => failed(generation, link_option, BleFailure::Platform),
    }
}

fn failed(generation: BleGeneration, link: Option<BleLinkId>, reason: BleFailure) -> BleEvent {
    BleEvent::Failed {
        generation,
        link,
        reason,
    }
}

fn invalid(detail: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, detail)
}

fn stale() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "Windows BLE link is inactive")
}

fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "Windows BLE role unavailable")
}

#[cfg(test)]
mod tests;
