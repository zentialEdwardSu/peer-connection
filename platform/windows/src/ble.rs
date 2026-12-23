use crate::Error;
use peer_platform::{
    BleCandidate, BleDriver, BleEvent, BleFailure, BleGeneration, BleLinkId, BleRole,
    BleStartState, CandidateId,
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
    fn central_supported(&self) -> bool;
    fn scan(&self) -> Result<BleStartState, Error>;
    fn connect(&self, candidate: CandidateId) -> Result<(), Error>;
    fn write(&self, link: BleLinkId, bytes: &[u8]) -> Result<(), Error>;
    fn stop_central(&self) -> Result<(), Error>;
    fn start(&self, hint: &[u8]) -> Result<BleStartState, Error>;
    fn stop(&self) -> Result<(), Error>;
    fn notify(&self, link: BleLinkId, bytes: &[u8]) -> Result<(), Error>;
    fn disconnect(&self, link: BleLinkId) -> Result<(), Error>;
    fn poll(
        &self,
        payload: &mut [u8; MAX_VALUE],
        timeout_ms: i32,
    ) -> Result<Option<BlePoll>, Error>;

    fn discovery_supported(&self) -> bool;
    fn discovery_available(&self) -> bool {
        self.discovery_supported()
    }
    fn discovery_scan(&self, generation: BleGeneration) -> Result<(), Error>;
    fn discovery_advertise(&self, generation: BleGeneration, hint: [u8; 10]) -> Result<(), Error>;
    fn discovery_advertise_named(
        &self,
        generation: BleGeneration,
        hint: [u8; 10],
        _name: Option<&str>,
    ) -> Result<(), Error> {
        self.discovery_advertise(generation, hint)
    }
    fn discovery_connect(
        &self,
        generation: BleGeneration,
        candidate: CandidateId,
        hint: [u8; 10],
    ) -> Result<(), Error>;
    fn discovery_send(
        &self,
        generation: BleGeneration,
        link: BleLinkId,
        bytes: &[u8],
    ) -> Result<(), Error>;
    fn discovery_disconnect(&self, generation: BleGeneration, link: BleLinkId)
    -> Result<(), Error>;
    fn discovery_stop(&self, generation: BleGeneration) -> Result<(), Error>;
    fn discovery_poll(
        &self,
        payload: &mut [u8; MAX_VALUE],
        timeout_ms: i32,
    ) -> Result<Option<(BleGeneration, BlePoll)>, Error>;
}

/// Windows BLE bridge with one dedicated native event reader.
pub struct WindowsBle {
    api: Arc<dyn RadioApi>,
    supported: bool,
    central_supported: bool,
    discovery_supported: bool,
    discovery: discovery::Discovery,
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
    queue: EventQueue,
    active: Option<BleGeneration>,
    closing: bool,
    last_generation: u64,
    unconfirmed: Option<(BleGeneration, BleRole)>,
}

#[derive(Default)]
struct EventQueue {
    events: VecDeque<BleEvent>,
    bytes: usize,
    link: Option<BleLinkId>,
}

impl EventQueue {
    fn push(&mut self, event: BleEvent) -> bool {
        let bytes = event_bytes(&event);
        if self.events.len() == MAX_EVENTS || self.bytes + bytes > MAX_QUEUED_BYTES {
            return false;
        }
        self.events.push_back(event);
        self.bytes += bytes;
        true
    }

    fn pop(&mut self) -> Option<BleEvent> {
        let event = self.events.pop_front()?;
        self.bytes -= event_bytes(&event);
        Some(event)
    }

    fn clear(&mut self) {
        self.events.clear();
        self.bytes = 0;
    }

    // On terminal failure, leave the failure queued and return the closed link for the owner
    // to publish at the appropriate point in its native teardown.
    fn receive(&mut self, mut event: BleEvent) -> Result<(), Option<BleLinkId>> {
        let generation = event.generation();
        let link = link_of(&event);
        match event {
            BleEvent::LinkReady { link, .. } if self.link.is_none() => self.link = Some(link),
            BleEvent::LinkReady { link, .. } => {
                event = failed(generation, Some(link), BleFailure::Platform);
            }
            BleEvent::LinkClosed { .. } if self.link == link => self.link = None,
            BleEvent::LinkClosed { .. }
            | BleEvent::RecordReceived { .. }
            | BleEvent::MtuChanged { .. }
                if self.link != link =>
            {
                return Ok(());
            }
            _ => {}
        }
        if !matches!(event, BleEvent::Failed { .. }) {
            if self.push(event) {
                return Ok(());
            }
            event = failed(generation, link, BleFailure::Overflow);
        }
        self.clear();
        self.push(event);
        Err(self.link.take())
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
    role: BleRole,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<io::Result<()>>,
}

impl WindowsBle {
    pub(crate) fn new(api: Arc<dyn RadioApi>, supported: bool, permit: Arc<()>) -> Self {
        let central_supported = api.central_supported();
        Self {
            central_supported,
            discovery_supported: supported && central_supported && api.discovery_supported(),
            discovery: discovery::Discovery::default(),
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
        action: impl FnOnce(BleRole) -> Result<T, Error>,
        discovery_action: impl FnOnce() -> Result<T, Error>,
    ) -> io::Result<T> {
        let worker = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(result) = self.discovery.with_link(generation, link, discovery_action) {
            return result;
        }
        let reader = worker
            .as_ref()
            .filter(|reader| reader.generation == generation && !reader.thread.is_finished())
            .ok_or_else(stale)?;
        {
            let inbox = self
                .events
                .inbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inbox.active != Some(generation) || inbox.queue.link != Some(link) {
                return Err(stale());
            }
        }
        action(reader.role).map_err(Into::into)
    }
    fn start_role(&self, generation: BleGeneration, role: BleRole, hint: &[u8]) -> io::Result<()> {
        let mut worker = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if worker.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Windows BLE activity has not been stopped",
            ));
        }
        let mut inbox = self
            .events
            .inbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inbox.unconfirmed.is_some() {
            return Err(io::Error::other(
                "Previous Windows BLE stop was not confirmed",
            ));
        }
        if generation.0 <= inbox.last_generation {
            return Err(invalid("Windows BLE generations must increase"));
        }
        self.discovery.leave()?;
        *inbox = Inbox {
            last_generation: generation.0,
            ..Inbox::default()
        };
        let started = match role {
            BleRole::Central => self.api.scan(),
            BleRole::Peripheral => self.api.start(hint),
        };
        let startup = started.map_err(io::Error::from).and_then(|state| {
            let api = self.api.clone();
            let events = self.events.clone();
            let stop = Arc::new(AtomicBool::new(false));
            let halt = stop.clone();
            let thread = thread::Builder::new()
                .name("peer-windows-ble".into())
                .spawn(move || pump(&*api, &events, &halt, generation, role))?;
            Ok((
                state,
                Reader {
                    generation,
                    role,
                    stop,
                    thread,
                },
            ))
        });
        let (state, reader) = match startup {
            Ok(started) => started,
            Err(error) => {
                if stop_role(&*self.api, role).is_err() {
                    inbox.unconfirmed = Some((generation, role));
                }
                inbox
                    .queue
                    .push(failed(generation, None, BleFailure::Platform));
                self.events.changed.notify_all();
                return Err(error);
            }
        };
        inbox.active = Some(generation);
        inbox.queue.push(BleEvent::Started { generation, state });
        self.events.changed.notify_all();
        *worker = Some(reader);
        Ok(())
    }

    fn start_discovery_role(
        &self,
        generation: BleGeneration,
        hint: Option<[u8; 10]>,
        name: Option<&str>,
    ) -> io::Result<()> {
        let role_supported = if hint.is_some() {
            self.supported
        } else {
            self.central_supported
        };
        if !role_supported || !self.api.discovery_available() {
            return Err(unsupported());
        }
        if let Some(hint) = hint {
            peer_platform::D1Hint::decode(hint)?;
        }
        let worker = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut inbox = self
            .events
            .inbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if worker.is_some() || inbox.unconfirmed.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Previous Windows BLE activity has not been confirmed stopped",
            ));
        }
        if generation.0 <= inbox.last_generation {
            return Err(invalid("Windows BLE generations must increase"));
        }
        inbox.last_generation = generation.0;
        self.discovery.start(&self.api, generation, hint, name)
    }
}

impl BleDriver for WindowsBle {
    #[cfg(windows)]
    fn rfcomm_provider(&self) -> Option<Arc<dyn peer_platform::bluetooth::RfcommProvider>> {
        Some(Arc::new(crate::WindowsRfcomm::default()))
    }

    fn supports_confirmed_stop(&self) -> bool {
        self.api.supports_confirmed_stop()
    }

    fn supports_dual_discovery(&self) -> bool {
        self.discovery_supported
    }

    fn start_discovery_scan(&self, generation: BleGeneration) -> io::Result<()> {
        self.start_discovery_role(generation, None, None)
    }

    fn start_discovery_advertising(
        &self,
        generation: BleGeneration,
        hint: [u8; 10],
    ) -> io::Result<()> {
        self.start_discovery_role(generation, Some(hint), None)
    }

    fn start_named_discovery_advertising(
        &self,
        generation: BleGeneration,
        hint: [u8; 10],
        name: Option<&str>,
    ) -> io::Result<()> {
        self.start_discovery_role(generation, Some(hint), name)
    }

    fn connect_discovered(
        &self,
        generation: BleGeneration,
        candidate: CandidateId,
        hint: [u8; 10],
    ) -> io::Result<()> {
        peer_platform::D1Hint::decode(hint)?;
        let _worker = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.discovery
            .connect(&*self.api, generation, candidate, hint)
    }

    fn roles(&self) -> Vec<BleRole> {
        let mut roles = Vec::new();
        if self.supported {
            roles.push(BleRole::Peripheral);
        }
        if self.central_supported {
            roles.push(BleRole::Central);
        }
        roles
    }

    fn start_scan(&self, generation: BleGeneration) -> io::Result<()> {
        if !self.central_supported {
            return Err(unsupported());
        }
        self.start_role(generation, BleRole::Central, &[])
    }

    fn start_advertising(&self, generation: BleGeneration, hint: Option<&[u8]>) -> io::Result<()> {
        if !self.supported {
            return Err(unsupported());
        }
        let hint = hint.unwrap_or_default();
        if hint.len() > MAX_HINT {
            return Err(invalid("invalid Windows BLE service data length"));
        }
        self.start_role(generation, BleRole::Peripheral, hint)
    }

    fn connect(&self, generation: BleGeneration, candidate: CandidateId) -> io::Result<()> {
        let worker = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !worker.as_ref().is_some_and(|reader| {
            reader.generation == generation
                && reader.role == BleRole::Central
                && !reader.thread.is_finished()
        }) {
            return Err(stale());
        }
        self.api.connect(candidate).map_err(Into::into)
    }

    fn send(&self, generation: BleGeneration, link: BleLinkId, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > MAX_VALUE {
            return Err(invalid("invalid Windows GATT value length"));
        }
        self.with_generation(
            generation,
            link,
            |role| match role {
                BleRole::Central => self.api.write(link, bytes),
                BleRole::Peripheral => self.api.notify(link, bytes),
            },
            || self.api.discovery_send(generation, link, bytes),
        )
    }

    fn disconnect(&self, generation: BleGeneration, link: BleLinkId) -> io::Result<()> {
        self.with_generation(
            generation,
            link,
            |_| self.api.disconnect(link),
            || self.api.discovery_disconnect(generation, link),
        )
    }

    fn stop(&self, generation: BleGeneration) -> io::Result<()> {
        let mut worker = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.discovery.stop(&*self.api, generation)? {
            return Ok(());
        }
        if !worker
            .as_ref()
            .is_some_and(|reader| reader.generation == generation)
        {
            let mut inbox = self
                .events
                .inbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((owner, role)) = inbox.unconfirmed
                && owner == generation
            {
                stop_role(&*self.api, role).map_err(io::Error::from)?;
                inbox.unconfirmed = None;
                inbox.queue.push(BleEvent::Stopped { generation });
                self.events.changed.notify_all();
            }
            return Ok(());
        }
        let reader = worker.take().unwrap();
        reader.stop.store(true, Ordering::Release);
        {
            let mut inbox = self
                .events
                .inbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            inbox.closing = true;
            if inbox.active == Some(generation) {
                inbox.active = None;
                inbox.queue.link = None;
                inbox.queue.clear();
                self.events.changed.notify_all();
            }
        }
        let stopped = stop_role(&*self.api, reader.role).map_err(io::Error::from);
        let unconfirmed = stopped.is_err();
        let joined = reader
            .thread
            .join()
            .map_err(|_| io::Error::other("Windows BLE reader panicked"))
            .and_then(|result| result);
        let result = stopped.and(joined);
        let mut inbox = self
            .events
            .inbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if unconfirmed {
            inbox.unconfirmed = Some((generation, reader.role));
        }
        inbox.closing = false;
        if result.is_ok()
            && !inbox
                .queue
                .events
                .iter()
                .any(|event| matches!(event, BleEvent::Stopped { .. }))
        {
            inbox.queue.push(BleEvent::Stopped { generation });
        }
        self.events.changed.notify_all();
        result
    }

    fn next_event(&self, timeout: Duration) -> io::Result<Option<BleEvent>> {
        if self.discovery.engaged() {
            return Ok(self.discovery.next_event(timeout));
        }
        let inbox = self
            .events
            .inbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let generation = inbox.last_generation;
        let (mut inbox, _) = self
            .events
            .changed
            .wait_timeout_while(inbox, timeout, |inbox| {
                inbox.last_generation == generation
                    && (inbox.active.is_some() || inbox.closing)
                    && inbox.queue.events.is_empty()
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inbox.last_generation == generation {
            Ok(inbox.queue.pop())
        } else {
            Ok(None)
        }
    }
}

impl Drop for WindowsBle {
    fn drop(&mut self) {
        self.discovery.shutdown(&*self.api);
        let generation = self
            .worker
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|reader| reader.generation)
            .or_else(|| {
                self.events
                    .inbox
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .unconfirmed
                    .map(|(generation, _)| generation)
            });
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
    role: BleRole,
) -> io::Result<()> {
    read_events(
        stop,
        |payload, timeout| api.poll(payload, timeout),
        |frame, payload| {
            let event = match frame {
                Ok(frame) => decode_event(generation, role, &frame, payload),
                Err(_) => failed(generation, None, BleFailure::Platform),
            };
            let fallback = link_of(&event);
            let mut inbox = events
                .inbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inbox.active != Some(generation) {
                return Ok(false);
            }
            let Err(closed) = inbox.queue.receive(event) else {
                events.changed.notify_all();
                return Ok(true);
            };
            inbox.active = None;
            inbox.closing = true;
            events.changed.notify_all();
            drop(inbox);
            let stopped = stop_role(api, role).map_err(io::Error::from);
            let mut inbox = events
                .inbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(link) = closed.or(fallback) {
                inbox.queue.push(BleEvent::LinkClosed { generation, link });
            }
            if stopped.is_ok() {
                inbox.queue.push(BleEvent::Stopped { generation });
            }
            inbox.closing = false;
            events.changed.notify_all();
            stopped.map(|()| false)
        },
    )
}

fn read_events<T>(
    stop: &AtomicBool,
    mut poll: impl FnMut(&mut [u8; MAX_VALUE], i32) -> Result<Option<T>, Error>,
    mut handle: impl FnMut(Result<T, Error>, &[u8; MAX_VALUE]) -> io::Result<bool>,
) -> io::Result<()> {
    let mut payload = [0; MAX_VALUE];
    while !stop.load(Ordering::Acquire) {
        let Some(result) = poll(&mut payload, 100).transpose() else {
            continue;
        };
        if !handle(result, &payload)? {
            break;
        }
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

fn stop_role(api: &dyn RadioApi, role: BleRole) -> Result<(), Error> {
    match role {
        BleRole::Central => api.stop_central(),
        BleRole::Peripheral => api.stop(),
    }
}

fn decode_event(
    generation: BleGeneration,
    role: BleRole,
    frame: &BlePoll,
    payload: &[u8; MAX_VALUE],
) -> BleEvent {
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
        (7, Some(link), Some([])) if role == BleRole::Central => BleEvent::CandidateFound {
            generation,
            candidate: BleCandidate {
                id: CandidateId(link.0),
                service_data: None,
                manufacturer_data: None,
                rssi: None,
                connectable: None,
            },
        },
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

mod discovery;
#[cfg(test)]
mod tests;
