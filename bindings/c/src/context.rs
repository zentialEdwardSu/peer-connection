#![forbid(unsafe_code)]

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    sync::{Arc, Condvar, Mutex, MutexGuard},
    time::Duration,
};

use peer_runtime::{
    CloseReason, ConnectedPeer, Error, Event, Host, IncomingCall, IncomingPipe, PeerRuntime, Pipe,
    PipeReader, PipeWriter,
};
use tokio::sync::{Mutex as AsyncMutex, watch};

pub const OK: i32 = 0;
pub const INVALID: i32 = 1;
pub const LIMIT: i32 = 2;
pub const TIMEOUT: i32 = 3;
pub const CANCELED: i32 = 4;
pub const CLOSED: i32 = 5;
pub const REJECTED: i32 = 6;
pub const UNTRUSTED: i32 = 7;
pub const FAILED: i32 = 8;
pub const PANIC: i32 = 9;
pub const BUSY: i32 = 10;
pub const INVITATION_UNAVAILABLE: i32 = 11;
const REQUEST_LIMIT: usize = 64;
const HANDLE_LIMIT: usize = 128;
const PIPE_READ_BATCH: usize = 128 * 1024;

#[repr(u32)]
pub enum Kind {
    Done = 0,
    Listening = 1,
    Invitation = 2,
    Connected = 3,
    Notification = 4,
    Call = 5,
    PipeOffer = 6,
    Reply = 7,
    Pipe = 8,
    PipeData = 9,
    Eof = 10,
    PeerClosed = 11,
    DiscoveryListening = 12,
    Discovered = 13,
}

pub enum Resource {
    Host(AsyncMutex<Host>, peer_runtime::InvitationIssuer),
    Peer(ConnectedPeer),
    Call(Mutex<Option<IncomingCall>>),
    Offer(Mutex<Option<IncomingPipe>>),
    Pipe(AsyncMutex<PipeRead>, AsyncMutex<PipeWriter>),
}

pub struct PipeRead {
    reader: PipeReader,
    scratch: Option<Box<[u8]>>,
}

impl PipeRead {
    pub async fn read(&mut self) -> Outcome {
        let scratch = self
            .scratch
            .get_or_insert_with(|| vec![0; PIPE_READ_BATCH].into_boxed_slice());
        match self.reader.read_into(scratch).await {
            Ok(count) if count > 0 => Outcome::bytes(Kind::PipeData, scratch[..count].to_vec()),
            result => {
                self.scratch = None;
                result.map_or_else(Outcome::error, |_| Outcome::bytes(Kind::Eof, Vec::new()))
            }
        }
    }
}

impl Drop for Resource {
    fn drop(&mut self) {
        if let Self::Peer(peer) = self {
            peer.close();
        }
    }
}

pub struct Entry {
    pub resource: Resource,
    stop: watch::Sender<bool>,
}

#[derive(Default)]
pub struct Completion {
    pub status: i32,
    pub kind: u32,
    pub data: Vec<u8>,
    pub detail: u16,
    pub handle: u64,
}

pub struct Outcome {
    completion: Completion,
    resource: Option<Resource>,
}

pub type Operation = Result<Outcome, i32>;

impl Outcome {
    pub fn bytes(kind: Kind, data: Vec<u8>) -> Self {
        Self {
            completion: Completion {
                kind: kind as u32,
                data,
                ..Completion::default()
            },
            resource: None,
        }
    }

    pub fn resource(kind: Kind, resource: Resource, data: Vec<u8>) -> Self {
        Self {
            resource: Some(resource),
            ..Self::bytes(kind, data)
        }
    }

    pub fn peer(peer: ConnectedPeer) -> Self {
        let identity = peer.peer_id().to_vec();
        Self::resource(Kind::Connected, Resource::Peer(peer), identity)
    }

    pub fn peer_closed(reason: &CloseReason) -> Self {
        let (detail, data) = match reason {
            CloseReason::Local => (1, Vec::new()),
            CloseReason::Revoked => (2, Vec::new()),
            CloseReason::EndOfStream => (3, Vec::new()),
            CloseReason::Failed(error) => (4, error.to_string().into_bytes()),
        };
        let mut outcome = Self::bytes(Kind::PeerClosed, data);
        outcome.completion.detail = detail;
        outcome
    }

    pub fn pipe(pipe: Pipe) -> Self {
        let (reader, writer) = pipe.split();
        Self::resource(
            Kind::Pipe,
            Resource::Pipe(
                AsyncMutex::new(PipeRead {
                    reader,
                    scratch: None,
                }),
                AsyncMutex::new(writer),
            ),
            Vec::new(),
        )
    }

    pub fn event(event: Event) -> Self {
        match event {
            Event::Notification(bytes) => Self::bytes(Kind::Notification, bytes),
            Event::Call(call) => {
                let bytes = call.payload().to_vec();
                Self::resource(Kind::Call, Resource::Call(Mutex::new(Some(call))), bytes)
            }
            Event::Pipe(offer) => {
                let name = offer.name().as_bytes().to_vec();
                Self::resource(
                    Kind::PipeOffer,
                    Resource::Offer(Mutex::new(Some(offer))),
                    name,
                )
            }
        }
    }

    pub fn done((): ()) -> Self {
        Self::bytes(Kind::Done, Vec::new())
    }

    // Used directly as the consuming Result::map_or_else callback across the C ABI.
    #[expect(clippy::needless_pass_by_value)]
    pub fn error(error: Error) -> Self {
        let (status, detail, data) = match error.root_cause() {
            Error::Timeout => (TIMEOUT, 0, vec![]),
            Error::Disconnected | Error::Cancelled => (CLOSED, 0, vec![]),
            Error::UntrustedPeer => (UNTRUSTED, 0, vec![]),
            Error::Rejected { code, message } => (REJECTED, *code, message.as_bytes().to_vec()),
            Error::InvitationUnavailable => {
                (INVITATION_UNAVAILABLE, 0, error.to_string().into_bytes())
            }
            _ => (FAILED, 0, error.to_string().into_bytes()),
        };
        Self {
            completion: Completion {
                status,
                data,
                detail,
                ..Completion::default()
            },
            resource: None,
        }
    }
}

pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct Request {
    cancel: watch::Sender<bool>,
    completed: bool,
}

#[derive(Default)]
struct State {
    shutdown: bool,
    resources: HashMap<u64, Arc<Entry>>,
    next_handle: u64,
    requests: HashMap<u64, Request>,
    ready: VecDeque<(u64, Completion)>,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    ready: Condvar,
}

pub struct Runtime {
    engine: tokio::runtime::Runtime,
    pub peer: PeerRuntime,
    shared: Arc<Shared>,
}

impl Runtime {
    pub fn new(path: &str) -> Result<Self, i32> {
        let peer = PeerRuntime::open(path).map_err(|_| FAILED)?;
        let engine = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| FAILED)?;
        Ok(Self {
            engine,
            peer,
            shared: Arc::default(),
        })
    }

    pub fn submit<F>(&self, id: u64, operation: F) -> Result<(), i32>
    where
        F: Future<Output = Operation> + Send + 'static,
    {
        let canceled = lock(&self.shared.state).reserve(id)?;
        self.spawn(id, canceled, None, operation);
        Ok(())
    }

    fn spawn<F>(
        &self,
        id: u64,
        mut canceled: watch::Receiver<bool>,
        mut stop: Option<watch::Receiver<bool>>,
        operation: F,
    ) where
        F: Future<Output = Operation> + Send + 'static,
    {
        let shared = self.shared.clone();
        self.engine.spawn(async move {
            let mut pending = PendingCompletion {
                shared,
                id: Some(id),
            };
            let outcome = tokio::select! {
                biased;
                () = stopped(&mut canceled) => Err(CANCELED),
                () = entry_stopped(&mut stop) => Err(CLOSED),
                result = operation => result,
            };
            pending.id = None;
            pending.shared.complete(id, outcome);
        });
    }

    pub fn with_resource<F, Fut>(
        &self,
        id: u64,
        handle: u64,
        matches: impl FnOnce(&Resource) -> bool,
        operation: F,
    ) -> Result<(), i32>
    where
        F: FnOnce(Arc<Entry>) -> Fut + Send + 'static,
        Fut: Future<Output = Operation> + Send + 'static,
    {
        let mut state = lock(&self.shared.state);
        let entry = state.resources.get(&handle).cloned().ok_or(INVALID)?;
        if !matches(&entry.resource) {
            return Err(INVALID);
        }
        let canceled = state.reserve(id)?;
        let stop = entry.stop.subscribe();
        drop(state);
        self.spawn(
            id,
            canceled,
            Some(stop),
            async move { operation(entry).await },
        );
        Ok(())
    }

    pub fn release(&self, handle: u64, pipe_only: bool) -> Result<(), i32> {
        let mut state = lock(&self.shared.state);
        if pipe_only
            && !matches!(
                state.resources.get(&handle).map(|entry| &entry.resource),
                Some(Resource::Pipe(..))
            )
        {
            return Err(INVALID);
        }
        let entry = state.resources.remove(&handle).ok_or(INVALID)?;
        entry.stop.send_replace(true);
        Ok(())
    }

    pub fn close_peer(&self, handle: u64) -> Result<(), i32> {
        let state = lock(&self.shared.state);
        let entry = state.resources.get(&handle).ok_or(INVALID)?;
        let Resource::Peer(peer) = &entry.resource else {
            return Err(INVALID);
        };
        peer.close();
        Ok(())
    }

    pub fn cancel(&self, id: u64) -> Result<(), i32> {
        let state = lock(&self.shared.state);
        let request = state.requests.get(&id).ok_or(INVALID)?;
        if request.completed {
            return Err(INVALID);
        }
        request.cancel.send_replace(true);
        Ok(())
    }

    pub fn shutdown(&self) {
        let mut state = lock(&self.shared.state);
        state.shutdown = true;
        state.ready.clear();
        for request in state.requests.values() {
            request.cancel.send_replace(true);
        }
        drop(state);
        self.shared.ready.notify_all();
    }

    pub fn poll(&self, timeout_ms: u32) -> Result<(u64, Completion), i32> {
        let state = lock(&self.shared.state);
        let (mut state, _) = self
            .shared
            .ready
            .wait_timeout_while(state, Duration::from_millis(timeout_ms.into()), |state| {
                !state.shutdown && state.ready.is_empty()
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.shutdown {
            return Err(CLOSED);
        }
        let (id, completion) = state.ready.pop_front().ok_or(TIMEOUT)?;
        state.requests.remove(&id);
        Ok((id, completion))
    }
}

struct PendingCompletion {
    shared: Arc<Shared>,
    id: Option<u64>,
}

impl Drop for PendingCompletion {
    fn drop(&mut self) {
        // Tokio contains the unwind. Report it from the same task before it exits.
        if std::thread::panicking()
            && let Some(id) = self.id
        {
            self.shared.complete(id, Err(PANIC));
        }
    }
}

impl Shared {
    fn complete(&self, id: u64, outcome: Operation) {
        let mut state = lock(&self.state);
        let Some(request) = state
            .requests
            .get_mut(&id)
            .filter(|request| !request.completed)
        else {
            return;
        };
        let outcome = if *request.cancel.borrow() {
            Err(CANCELED)
        } else {
            outcome
        };
        request.completed = true;
        let completion = match outcome {
            Ok(Outcome {
                completion,
                resource: None,
            }) => completion,
            Ok(Outcome {
                mut completion,
                resource: Some(resource),
            }) => {
                if let Some(handle) = state.allocate(resource) {
                    completion.handle = handle;
                    completion
                } else {
                    Completion {
                        status: LIMIT,
                        ..Completion::default()
                    }
                }
            }
            Err(status) => Completion {
                status,
                ..Completion::default()
            },
        };
        if state.shutdown {
            return;
        }
        state.ready.push_back((id, completion));
        self.ready.notify_one();
    }
}

impl State {
    fn reserve(&mut self, id: u64) -> Result<watch::Receiver<bool>, i32> {
        if self.shutdown {
            return Err(CLOSED);
        }
        if id == 0 || self.requests.contains_key(&id) {
            return Err(INVALID);
        }
        if self.requests.len() == REQUEST_LIMIT {
            return Err(LIMIT);
        }
        let (cancel, canceled) = watch::channel(false);
        self.requests.insert(
            id,
            Request {
                cancel,
                completed: false,
            },
        );
        Ok(canceled)
    }

    fn allocate(&mut self, resource: Resource) -> Option<u64> {
        if self.resources.len() == HANDLE_LIMIT {
            return None;
        }
        let handle = self.next_handle.checked_add(1)?;
        self.next_handle = handle;
        self.resources.insert(
            handle,
            Arc::new(Entry {
                resource,
                stop: watch::channel(false).0,
            }),
        );
        Some(handle)
    }
}

async fn stopped(signal: &mut watch::Receiver<bool>) {
    let _ = signal.wait_for(|stop| *stop).await;
}

async fn entry_stopped(signal: &mut Option<watch::Receiver<bool>>) {
    match signal {
        Some(signal) => stopped(signal).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use super::*;

    #[test]
    fn shutdown_discards_unpolled_and_late_completions() {
        let directory = tempfile::tempdir().unwrap();
        let runtime = Runtime::new(directory.path().join("state").to_str().unwrap()).unwrap();
        runtime.submit(1, pending()).unwrap();
        runtime.submit(2, pending()).unwrap();
        runtime.shared.complete(1, Err(CANCELED));
        assert_eq!(lock(&runtime.shared.state).ready.len(), 1);
        runtime.shutdown();
        runtime.shared.complete(2, Err(CANCELED));
        assert!(lock(&runtime.shared.state).ready.is_empty());
    }

    #[test]
    fn shutdown_wakes_pollers_and_prevents_resubmission() {
        let directory = tempfile::tempdir().unwrap();
        let runtime = Runtime::new(directory.path().join("state").to_str().unwrap()).unwrap();
        runtime.submit(1, pending()).unwrap();
        std::thread::scope(|scope| {
            let waiters: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| runtime.poll(5000).err()))
                .collect();
            runtime.shutdown();
            runtime.shutdown();
            for waiter in waiters {
                assert_eq!(waiter.join().unwrap(), Some(CLOSED));
            }
        });
        assert_eq!(runtime.submit(2, pending()), Err(CLOSED));
    }

    #[test]
    fn bounds_pending_and_ready_requests_and_reuses_polled_ids() {
        let directory = tempfile::tempdir().unwrap();
        let runtime = Runtime::new(directory.path().join("state").to_str().unwrap()).unwrap();
        let limit = REQUEST_LIMIT as u64;
        for id in 1..=limit {
            assert_eq!(runtime.submit(id, pending()), Ok(()));
        }
        assert_eq!(runtime.submit(1, pending()), Err(INVALID));
        assert_eq!(runtime.submit(limit + 1, pending()), Err(LIMIT));
        assert_eq!(runtime.cancel(limit), Ok(()));
        {
            let state = lock(&runtime.shared.state);
            let (state, _) = runtime
                .shared
                .ready
                .wait_timeout_while(state, Duration::from_secs(3), |state| {
                    state.ready.is_empty()
                })
                .unwrap();
            assert_eq!(state.ready.len(), 1);
        }
        assert_eq!(runtime.submit(limit + 1, pending()), Err(LIMIT));
        assert_eq!(runtime.cancel(limit), Err(INVALID));
        let (id, completion) = runtime.poll(0).unwrap();
        assert_eq!(id, limit);
        assert_eq!(completion.status, CANCELED);
        assert_eq!(runtime.submit(limit, pending()), Ok(()));
        assert!(matches!(runtime.poll(0), Err(TIMEOUT)));
        // Dropping a runtime drains all pending futures and their owned resources.
        drop(runtime);
    }

    #[test]
    fn bounds_handles_without_reusing_stale_tokens() {
        let mut state = State::default();
        let mut last = 0;
        for _ in 0..HANDLE_LIMIT {
            last = state.allocate(Resource::Call(Mutex::new(None))).unwrap();
        }
        assert!(state.allocate(Resource::Call(Mutex::new(None))).is_none());
        assert!(state.resources.remove(&1).is_some());
        let replacement = state.allocate(Resource::Call(Mutex::new(None))).unwrap();
        assert!(replacement > last);
        assert!(!state.resources.contains_key(&1));
    }

    #[test]
    fn worker_panics_become_correlated_events_and_workers_continue() {
        let directory = tempfile::tempdir().unwrap();
        let runtime = Runtime::new(directory.path().join("state").to_str().unwrap()).unwrap();
        assert_eq!(
            runtime.submit(5, async {
                panic!("worker panic test");
            }),
            Ok(())
        );
        let (id, event) = runtime.poll(3000).unwrap();
        assert_eq!(id, 5);
        assert_eq!(event.status, PANIC);
        assert!(matches!(runtime.poll(0), Err(TIMEOUT)));
        assert_eq!(runtime.submit(5, async { Ok(Outcome::done(())) }), Ok(()));
        let (id, event) = runtime.poll(3000).unwrap();
        assert_eq!(id, 5);
        assert_eq!(event.status, OK);
        assert!(matches!(runtime.poll(0), Err(TIMEOUT)));
    }
}
