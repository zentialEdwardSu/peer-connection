use crate::Error;
use peer_platform::{BleDriver, BleEvent, BleRole};
use std::{
    ffi::CString,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

pub(crate) enum BlePoll {
    Timeout,
    Grow(usize),
    Event { kind: i32, peer: String, len: usize },
}

pub(crate) trait RadioApi: Send + Sync + 'static {
    fn configure(&self, service: &CString, control: &CString, company: u16) -> Result<(), Error>;
    fn start(&self, advertisement: &[u8]) -> Result<(), Error>;
    fn update(&self, advertisement: &[u8]) -> Result<(), Error>;
    fn stop(&self);
    fn notify(&self, peer: &CString, bytes: &[u8]) -> Result<(), Error>;
    fn poll(
        &self,
        client: &mut [u8],
        payload: &mut [u8],
        timeout_ms: i32,
    ) -> Result<BlePoll, Error>;
}

/// Windows GATT peripheral configuration supplied before advertising.
#[derive(Clone, Debug)]
pub struct BleConfig {
    /// Service UUID in canonical hyphenated form.
    pub service_uuid: String,
    /// Control characteristic UUID in canonical hyphenated form.
    pub control_uuid: String,
    /// Bluetooth SIG company identifier for the manufacturer data.
    pub manufacturer_id: u16,
    /// Initial manufacturer data to advertise.
    pub advertisement: Vec<u8>,
}

/// Windows GATT peripheral with one dedicated native event reader.
pub struct WindowsBle {
    api: Arc<dyn RadioApi>,
    supported: bool,
    service: CString,
    control: CString,
    company: u16,
    lifecycle: Mutex<Lifecycle>,
    _permit: Arc<()>,
}

struct Lifecycle {
    advertisement: Vec<u8>,
    reader: Option<Reader>,
}

type EventResult = Result<BleEvent, Error>;

struct Reader {
    stop: Arc<AtomicBool>,
    events: Arc<Mutex<Receiver<EventResult>>>,
    notifications: SyncSender<Notification>,
    thread: JoinHandle<()>,
}

struct Notification {
    peer: CString,
    bytes: Vec<u8>,
    complete: Sender<Result<(), Error>>,
}

impl WindowsBle {
    pub(crate) fn new(
        api: Arc<dyn RadioApi>,
        supported: bool,
        config: BleConfig,
        permit: Arc<()>,
    ) -> io::Result<Self> {
        let invalid = |e| io::Error::new(io::ErrorKind::InvalidInput, e);
        if config.advertisement.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty BLE advertisement",
            ));
        }
        Ok(Self {
            api,
            supported,
            service: CString::new(config.service_uuid).map_err(invalid)?,
            control: CString::new(config.control_uuid).map_err(invalid)?,
            company: config.manufacturer_id,
            lifecycle: Mutex::new(Lifecycle {
                advertisement: config.advertisement,
                reader: None,
            }),
            _permit: permit,
        })
    }

    /// Changes the manufacturer data used by this peripheral.
    ///
    /// # Errors
    /// Returns an error for an empty advertisement or if Windows rejects the update.
    pub fn update_advertisement(&self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty BLE advertisement",
            ));
        }
        let mut lifecycle = self
            .lifecycle
            .lock()
            .map_err(|_| io::Error::other("Windows BLE driver unavailable"))?;
        if lifecycle.reader.is_some() {
            self.api.update(bytes)?;
        }
        lifecycle.advertisement = bytes.to_vec();
        Ok(())
    }
}

impl BleDriver for WindowsBle {
    fn roles(&self) -> Vec<BleRole> {
        if self.supported {
            vec![BleRole::Peripheral]
        } else {
            Vec::new()
        }
    }

    fn start(&self, role: BleRole) -> io::Result<()> {
        if role != BleRole::Peripheral || !self.supported {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Windows GATT peripheral unavailable",
            ));
        }
        let mut lifecycle = self.lifecycle.lock().unwrap();
        if let Some(reader) = &lifecycle.reader {
            if !reader.thread.is_finished() {
                return Ok(());
            }
            let reader = lifecycle.reader.take().expect("reader present");
            let _ = reader.thread.join();
            self.api.stop();
        }
        self.api
            .configure(&self.service, &self.control, self.company)?;
        if let Err(error) = self.api.start(&lifecycle.advertisement) {
            self.api.stop();
            return Err(error.into());
        }
        let stop = Arc::new(AtomicBool::new(false));
        let (sender, events) = mpsc::sync_channel(64);
        let (notifications, commands) = mpsc::sync_channel(16);
        let thread = thread::Builder::new()
            .name("peer-windows-ble".into())
            .spawn({
                let api = self.api.clone();
                let stop = stop.clone();
                move || pump(&*api, &stop, &sender, &commands)
            });
        let thread = match thread {
            Ok(thread) => thread,
            Err(error) => {
                self.api.stop();
                return Err(error);
            }
        };
        lifecycle.reader = Some(Reader {
            stop,
            events: Arc::new(Mutex::new(events)),
            notifications,
            thread,
        });
        Ok(())
    }

    fn stop(&self) -> io::Result<()> {
        let mut lifecycle = self.lifecycle.lock().unwrap();
        if let Some(reader) = lifecycle.reader.take() {
            reader.stop.store(true, Ordering::Release);
            reader.thread.thread().unpark();
            let joined = reader.thread.join();
            self.api.stop();
            joined.map_err(|_| io::Error::other("Windows BLE reader panicked"))?;
        }
        Ok(())
    }

    fn write(&self, peer: &str, bytes: &[u8]) -> io::Result<()> {
        let peer = CString::new(peer)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let (complete, reply) = mpsc::channel();
        {
            let lifecycle = self.lifecycle.lock().unwrap();
            let worker = lifecycle.reader.as_ref().ok_or_else(stopped)?;
            worker
                .notifications
                .try_send(Notification {
                    peer,
                    bytes: bytes.to_vec(),
                    complete,
                })
                .map_err(|error| match error {
                    TrySendError::Full(_) => io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "Windows BLE notification queue is full",
                    ),
                    TrySendError::Disconnected(_) => stopped(),
                })?;
            worker.thread.thread().unpark();
        }
        reply.recv().map_err(|_| stopped())??;
        Ok(())
    }

    fn next_event(&self, timeout: Duration) -> io::Result<Option<BleEvent>> {
        let events = self
            .lifecycle
            .lock()
            .unwrap()
            .reader
            .as_ref()
            .ok_or_else(stopped)?
            .events
            .clone();
        let result = events.lock().unwrap().recv_timeout(timeout);
        match result {
            Ok(event) => event.map(Some).map_err(Into::into),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(stopped()),
        }
    }
}

impl Drop for WindowsBle {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "Windows BLE reader is stopped")
}

fn pump(
    api: &dyn RadioApi,
    stop: &AtomicBool,
    events: &SyncSender<EventResult>,
    notifications: &Receiver<Notification>,
) {
    let mut poller = Poller {
        client: vec![0; 512],
        payload: vec![0; 4096],
        timeout: 100,
    };
    let mut pending: Option<EventResult> = None;
    while !stop.load(Ordering::Acquire) {
        // Process one write per iteration so a busy sender never starves BLE reads.
        if let Ok(notification) = notifications.try_recv() {
            let result = api.notify(&notification.peer, &notification.bytes);
            let _ = notification.complete.send(result);
        }
        if let Some(event) = pending.take().or_else(|| poller.next(api)) {
            let failed = event.is_err();
            match events.try_send(event) {
                Ok(()) if failed => return,
                Ok(()) => {}
                Err(TrySendError::Disconnected(_)) => return,
                Err(TrySendError::Full(event)) => {
                    // Keep the record intact, service writes and allow shutdown even
                    // when the caller has stopped draining the event queue.
                    pending = Some(event);
                    thread::park_timeout(Duration::from_millis(5));
                }
            }
        }
    }
}

struct Poller {
    client: Vec<u8>,
    payload: Vec<u8>,
    timeout: i32,
}

impl Poller {
    fn next(&mut self, api: &dyn RadioApi) -> Option<EventResult> {
        let result = match api.poll(&mut self.client, &mut self.payload, self.timeout) {
            Ok(BlePoll::Grow(needed)) => {
                // The ABI reports only payload size even when the client buffer is too
                // small. The record remains at the head of the native queue.
                if needed > 1024 * 1024 {
                    return Some(Err(invalid_event("GATT payload exceeds 1 MiB")));
                }
                if needed > self.payload.len() {
                    self.payload.resize(needed, 0);
                } else if self.client.len() < 1024 * 1024 {
                    self.client.resize(self.client.len() * 2, 0);
                } else {
                    return Some(Err(invalid_event("GATT client identifier exceeds 1 MiB")));
                }
                self.timeout = 0;
                return None;
            }
            Ok(BlePoll::Timeout) => None,
            Ok(BlePoll::Event { kind, peer, len }) => Some(
                self.payload
                    .get(..len)
                    .ok_or_else(|| invalid_event("invalid event payload length"))
                    .and_then(|bytes| decode_event(kind, peer, bytes)),
            ),
            Err(error) => Some(Err(error)),
        };
        self.timeout = 100;
        result
    }
}

fn decode_event(kind: i32, peer: String, payload: &[u8]) -> EventResult {
    if peer.is_empty() {
        return Err(invalid_event("empty client identifier"));
    }
    match (kind, payload) {
        (1, bytes) => Ok(BleEvent::Data {
            peer,
            bytes: bytes.to_vec(),
        }),
        (2, []) => Ok(BleEvent::Connected(peer)),
        (3, []) => Ok(BleEvent::Disconnected(peer)),
        (4, [lo, hi]) => Ok(BleEvent::Mtu {
            peer,
            mtu: u16::from_le_bytes([*lo, *hi]),
        }),
        _ => Err(invalid_event("invalid event kind or payload length")),
    }
}

fn invalid_event(detail: &str) -> Error {
    Error::Native {
        operation: "poll Windows BLE",
        detail: detail.into(),
    }
}
