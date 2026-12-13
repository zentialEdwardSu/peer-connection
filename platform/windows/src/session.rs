use crate::{
    Error,
    legacy_sta::StaStatus,
    wire::{self, Fields, Frame, Kind, Tag},
};
use peer_platform::LeaseLoss;
use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const TICK: Duration = Duration::from_millis(25);

pub(crate) trait WfdApi: Send + Sync + 'static {
    fn open(&self, guid: &[u8; 16]) -> Result<u64, Error>;
    fn submit(&self, context: u64, bytes: &[u8]) -> Result<(), Error>;
    fn poll(&self, context: u64, timeout_ms: u32) -> Result<Option<Vec<u8>>, Error>;
    fn close(&self, context: u64) -> Result<(), Error>;
}

pub(crate) struct Session {
    shared: Arc<Shared>,
    worker: Mutex<Option<JoinHandle<Result<(), Error>>>>,
}

struct Shared {
    api: Arc<dyn WfdApi>,
    context: u64,
    state: Mutex<State>,
    retire: Arc<RetirementQueue>,
    stop: AtomicBool,
    sta_status: Arc<StaStatus>,
}

#[derive(Default)]
struct State {
    next: u64,
    pending: BTreeMap<u64, Pending>,
    leases: BTreeMap<u64, Weak<LeaseToken>>,
    retiring: BTreeMap<u64, Retirement>,
    deferred: BTreeMap<u64, Retirement>,
    failure: Option<Error>,
}

struct Pending {
    generation: u64,
    kind: Kind,
    sta_join: bool,
    route: Route,
}

enum Route {
    Waiter(Sender<Reply>),
    Abandoned { cancel_sent: bool },
    Cancel,
    Release(u64),
}

pub(crate) struct Reply {
    pub(crate) event: Frame,
    pub(crate) lease: Option<Arc<LeaseToken>>,
}

pub(crate) struct LeaseToken {
    pub(crate) loss: LeaseLoss,
    id: u64,
    request: u64,
    generation: u64,
    retire: Arc<RetirementQueue>,
    closed: AtomicBool,
    sta_join: bool,
}

struct RetirementQueue {
    sender: Sender<Retirement>,
    queued: AtomicUsize,
}

impl RetirementQueue {
    fn send(&self, item: Retirement) -> Result<(), Error> {
        self.queued.fetch_add(1, Ordering::AcqRel);
        self.sender.send(item).map_err(|_| {
            self.queued.fetch_sub(1, Ordering::AcqRel);
            closed()
        })
    }
}

struct Retirement {
    id: u64,
    generation: u64,
    sta_join: bool,
    completion: Option<Sender<Result<(), Error>>>,
}

impl LeaseToken {
    pub(crate) const fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn close(&self) -> io::Result<()> {
        self.loss.mark_lost();
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let (send, receive) = mpsc::channel();
        self.retire.send(self.retirement(Some(send)))?;
        receive
            .recv_timeout(Duration::from_secs(60))
            .map_err(|err| match err {
                RecvTimeoutError::Timeout => {
                    io::Error::new(io::ErrorKind::TimedOut, "Windows WLAN release timed out")
                }
                RecvTimeoutError::Disconnected => closed().into(),
            })??;
        Ok(())
    }

    fn retirement(&self, completion: Option<Sender<Result<(), Error>>>) -> Retirement {
        Retirement {
            id: self.id,
            generation: self.generation,
            sta_join: self.sta_join,
            completion,
        }
    }
}

impl Drop for LeaseToken {
    fn drop(&mut self) {
        self.loss.mark_lost();
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.retire.send(self.retirement(None));
        }
    }
}

impl Session {
    #[cfg(test)]
    pub(crate) fn open(api: Arc<dyn WfdApi>, guid: &[u8; 16]) -> Result<Self, Error> {
        Self::open_tracked(api, guid, Arc::default())
    }

    pub(crate) fn open_tracked(
        api: Arc<dyn WfdApi>,
        guid: &[u8; 16],
        sta_status: Arc<StaStatus>,
    ) -> Result<Self, Error> {
        let context = api.open(guid)?;
        let (retire, retirements) = mpsc::channel();
        let shared = Arc::new(Shared {
            api,
            context,
            state: Mutex::new(State::default()),
            retire: Arc::new(RetirementQueue {
                sender: retire,
                queued: AtomicUsize::new(0),
            }),
            stop: AtomicBool::new(false),
            sta_status,
        });
        let worker = thread::Builder::new()
            .name("peer-windows-wfd".into())
            .spawn({
                let shared = shared.clone();
                move || shared.run(&retirements)
            });
        match worker {
            Ok(thread) => Ok(Self {
                shared,
                worker: Mutex::new(Some(thread)),
            }),
            Err(error) => {
                let _ = shared.api.close(context);
                Err(error.into())
            }
        }
    }

    pub(crate) fn request(
        &self,
        kind: Kind,
        generation: u64,
        fields: Fields,
        check: &dyn Fn() -> io::Result<()>,
        mut on_event: impl FnMut(&Frame, u64) -> Result<(), Error>,
    ) -> Result<Reply, Error> {
        check()?;
        let (send, receiver) = mpsc::channel();
        let id = self
            .shared
            .submit(kind, generation, 0, fields, Route::Waiter(send))?;
        let request = Request {
            owner: &self.shared,
            id,
        };
        loop {
            check()?;
            match receiver.recv_timeout(TICK) {
                Ok(reply) => {
                    check()?;
                    match reply.event.kind {
                        Kind::Failed => {
                            return Err(event_error("Windows WLAN request", &reply.event));
                        }
                        Kind::Found | Kind::Ceremony | Kind::Progress => {
                            on_event(&reply.event, id)?;
                        }
                        _ => return Ok(reply),
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(request.owner.failure()),
            }
        }
    }

    pub(crate) fn control(
        &self,
        kind: Kind,
        generation: u64,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<Reply, Error> {
        self.request(kind, generation, Fields::new(), check, |_, _| {
            Err(protocol("unexpected WFD progress event"))
        })
    }

    pub(crate) fn has_live_lease(&self) -> bool {
        self.shared
            .state
            .lock()
            .unwrap()
            .leases
            .values()
            .filter_map(Weak::upgrade)
            .any(|lease| !lease.loss.is_lost())
    }

    pub(crate) fn recover(
        &self,
        generation: u64,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<(), Error> {
        self.quiesce(check)?;
        // The native worker restores the durable WLAN journal here, including a
        // release that failed after dropping the lease. Recover refuses a live lease.
        self.control(Kind::Recover, generation, check)?;
        Ok(())
    }
    pub(crate) fn quiesce(&self, check: &dyn Fn() -> io::Result<()>) -> Result<(), Error> {
        loop {
            check()?;
            let state = self.shared.state.lock().unwrap();
            if self.shared.stop.load(Ordering::Acquire) {
                drop(state);
                return Err(self.shared.failure());
            }
            if self.shared.retire.queued.load(Ordering::Acquire) == 0
                && state.deferred.is_empty()
                && !state
                    .pending
                    .values()
                    .any(|p| matches!(p.route, Route::Abandoned { .. } | Route::Release(_)))
            {
                break;
            }
            drop(state);
            thread::sleep(TICK);
        }
        Ok(())
    }
}

impl Session {
    pub(crate) fn shutdown(&self) -> Result<(), Error> {
        self.shared.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.lock().unwrap().take() {
            worker
                .join()
                .map_err(|_| protocol("Windows WFD reader panicked"))?
        } else {
            Ok(())
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

struct Request<'a> {
    owner: &'a Shared,
    id: u64,
}

impl Drop for Request<'_> {
    fn drop(&mut self) {
        let mut state = self.owner.state.lock().unwrap();
        if let Some(pending) = state.pending.get_mut(&self.id) {
            // Await the original terminal even for non-cancellable operations, which
            // prevents the next recovery from racing a native request already in flight.
            pending.route = Route::Abandoned {
                cancel_sent: !pending.kind.cancellable(),
            };
        }
    }
}

impl Shared {
    fn submit(
        &self,
        kind: Kind,
        generation: u64,
        lease: u64,
        fields: Fields,
        route: Route,
    ) -> Result<u64, Error> {
        let mut state = self.state.lock().unwrap();
        if self.stop.load(Ordering::Acquire) {
            return Err(state.failure.clone().unwrap_or_else(closed));
        }
        self.submit_locked(&mut state, kind, generation, lease, fields, route)
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_locked(
        &self,
        state: &mut State,
        kind: Kind,
        generation: u64,
        lease: u64,
        fields: Fields,
        route: Route,
    ) -> Result<u64, Error> {
        if state.next >= wire::MAX_ID {
            return Err(Error::status("allocate WFD request ID", 21));
        }
        state.next += 1;
        let id = state.next;
        let sta_join = kind == Kind::JoinSta && fields.contains_key(&Tag::Remote);
        let mut bytes = Frame::request(kind, id, generation, lease, fields).encode()?;
        let result = self.api.submit(self.context, &bytes);
        crate::wipe(&mut bytes);
        result?;
        if kind == Kind::StaCheck {
            self.sta_status.begin_check();
        } else if kind == Kind::RecoverSta || sta_join {
            self.sta_status.begin_mutation();
        }
        state.pending.insert(
            id,
            Pending {
                generation,
                kind,
                sta_join,
                route,
            },
        );
        Ok(id)
    }

    fn run(&self, retirements: &Receiver<Retirement>) -> Result<(), Error> {
        while !self.stop.load(Ordering::Acquire) {
            self.maintain(retirements);
            match self.api.poll(self.context, 25) {
                Ok(Some(mut bytes)) => {
                    let frame = Frame::decode(&bytes);
                    crate::wipe(&mut bytes);
                    if let Err(error) = frame.and_then(|event| self.route(event)) {
                        self.fail(error);
                    }
                }
                Ok(None) => {}
                Err(error) => self.fail(error),
            }
        }

        let result = self.api.close(self.context);
        let mut state = self.state.lock().unwrap();
        if state
            .pending
            .values()
            .any(|pending| pending.sta_join || pending.kind == Kind::RecoverSta)
            || state
                .retiring
                .values()
                .chain(state.deferred.values())
                .any(|item| item.sta_join)
            || state
                .leases
                .values()
                .filter_map(Weak::upgrade)
                .any(|lease| lease.sta_join)
        {
            self.sta_status.uncertain();
        }
        if let Err(error) = &result {
            state.failure.get_or_insert_with(|| error.clone());
        }
        for lease in state.leases.values().filter_map(Weak::upgrade) {
            lease.loss.mark_lost();
        }
        state.leases.clear();
        state.pending.clear();
        state.retiring.clear();
        state.deferred.clear();
        result
    }

    fn maintain(&self, retirements: &Receiver<Retirement>) {
        let mut state = self.state.lock().unwrap();
        for retire in std::mem::take(&mut state.deferred).into_values() {
            self.start_release(&mut state, retire);
        }
        while let Ok(retire) = retirements.try_recv() {
            self.retire.queued.fetch_sub(1, Ordering::AcqRel);
            self.start_release(&mut state, retire);
        }
        let to_cancel: Vec<_> = state
            .pending
            .iter()
            .filter_map(|(id, p)| {
                matches!(p.route, Route::Abandoned { cancel_sent: false })
                    .then_some((*id, p.generation))
            })
            .collect();
        for (target, generation) in to_cancel {
            let fields = Fields::from([(Tag::Target, target.to_le_bytes().to_vec())]);
            if self
                .submit_locked(
                    &mut state,
                    Kind::Cancel,
                    generation,
                    0,
                    fields,
                    Route::Cancel,
                )
                .is_ok()
                && let Some(pending) = state.pending.get_mut(&target)
            {
                pending.route = Route::Abandoned { cancel_sent: true };
            }
        }
    }

    fn start_release(&self, state: &mut State, retire: Retirement) {
        let id = retire.id;
        if state.retiring.contains_key(&id) || state.deferred.contains_key(&id) {
            complete(retire, Ok(()));
            return;
        }
        // Native backpressure can reject a release submit. Keep it queued and
        // retry on the next poll so a late UP never leaves an untracked group.
        match self.submit_locked(
            state,
            Kind::Release,
            retire.generation,
            id,
            Fields::new(),
            Route::Release(id),
        ) {
            Ok(_) => {
                state.retiring.insert(id, retire);
            }
            Err(Error::Status { code: 12 | 21, .. }) if state.next < wire::MAX_ID => {
                state.deferred.insert(id, retire);
            }
            Err(error) => {
                if retire.sta_join {
                    self.sta_status.uncertain();
                }
                complete(retire, Err(error));
            }
        }
    }

    fn route(&self, event: Frame) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap();
        if event.kind == Kind::Lost {
            if let Some(lease) = state.leases.get(&event.lease).and_then(Weak::upgrade)
                && lease.request == event.id
                && lease.generation == event.generation
            {
                if lease.sta_join {
                    self.sta_status.observe(&event);
                    self.sta_status.uncertain();
                }
                lease.loss.mark_lost();
            }
            return Ok(());
        }
        let pending = state
            .pending
            .get(&event.id)
            .filter(|p| p.generation == event.generation);
        let Some(pending) = pending else {
            if event.kind == Kind::Up && !state.leases.contains_key(&event.lease) {
                self.start_release(
                    &mut state,
                    Retirement {
                        id: event.lease,
                        generation: event.generation,
                        sta_join: event.fields.contains_key(&Tag::StaUplinkChanged),
                        completion: None,
                    },
                );
            }
            return Ok(());
        };
        if !pending.kind.accepts(event.kind) {
            return Err(protocol("WFD event does not match its request"));
        }
        if matches!(event.kind, Kind::Found | Kind::Ceremony | Kind::Progress) {
            if let Route::Waiter(sender) = &pending.route {
                let _ = sender.send(Reply { event, lease: None });
            }
            return Ok(());
        }
        let pending = state.pending.remove(&event.id).expect("correlated request");
        if pending.sta_join || matches!(pending.kind, Kind::StaCheck | Kind::RecoverSta) {
            self.sta_status.observe(&event);
            // An accepted temporary association owns a durable recovery record.
            // Keep it pending until the DLL confirms cleanup, even if the release
            // waiter times out or a late UP reaches an abandoned request.
            if pending.sta_join && event.kind == Kind::Up {
                self.sta_status.uncertain();
            }
        }
        match pending.route {
            Route::Waiter(sender) => {
                let lease = if event.kind == Kind::Up {
                    let token = Arc::new(LeaseToken {
                        loss: LeaseLoss::default(),
                        id: event.lease,
                        request: event.id,
                        generation: event.generation,
                        retire: self.retire.clone(),
                        closed: AtomicBool::new(false),
                        sta_join: pending.sta_join,
                    });
                    state.leases.insert(event.lease, Arc::downgrade(&token));
                    Some(token)
                } else {
                    None
                };
                let _ = sender.send(Reply { event, lease });
            }
            Route::Abandoned { .. } if event.kind == Kind::Up => {
                self.start_release(
                    &mut state,
                    Retirement {
                        id: event.lease,
                        generation: event.generation,
                        sta_join: pending.sta_join,
                        completion: None,
                    },
                );
            }
            Route::Release(id) => {
                if event.lease != id {
                    return Err(protocol("WFD release lease mismatch"));
                }
                state.leases.remove(&id);
                if let Some(retire) = state.retiring.remove(&id) {
                    if retire.sta_join {
                        self.sta_status.observe(&event);
                        self.sta_status.uncertain();
                    }
                    let result = if event.kind == Kind::Failed {
                        Err(event_error("release WLAN lease", &event))
                    } else {
                        Ok(())
                    };
                    complete(retire, result);
                }
            }
            Route::Abandoned { .. } | Route::Cancel => {}
        }
        Ok(())
    }

    fn fail(&self, error: Error) {
        self.state.lock().unwrap().failure = Some(error);
        self.stop.store(true, Ordering::Release);
    }

    fn failure(&self) -> Error {
        self.state
            .lock()
            .unwrap()
            .failure
            .clone()
            .unwrap_or_else(closed)
    }
}

fn complete(retire: Retirement, result: Result<(), Error>) {
    if let Some(completion) = retire.completion {
        let _ = completion.send(result);
    }
}

fn event_error(operation: &'static str, event: &Frame) -> Error {
    let native = event
        .number(Tag::ErrorDomain)
        .ok()
        .zip(event.number(Tag::ErrorValue).ok());
    Error::Status {
        operation,
        code: event.status,
        native,
    }
}

fn protocol(detail: &str) -> Error {
    Error::Native {
        operation: "Windows WLAN event stream",
        detail: detail.into(),
    }
}

fn closed() -> Error {
    Error::status("Windows WLAN session closed", 11)
}
