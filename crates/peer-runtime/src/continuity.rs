//! One reliable byte stream over a succession of authenticated paths.

mod wire;

use std::{
    collections::VecDeque,
    future::{Future, pending},
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, mpsc, oneshot, watch},
    time::{Instant, sleep_until, timeout},
};

use self::wire::{Ack, WirePath};

// Each direction has a replay buffer and an independently advertised receive credit.
const WINDOW: usize = 512 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const CLOSE_GRACE: Duration = Duration::from_millis(150);

pub(crate) trait PhysicalPath: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> PhysicalPath for T {}

type BoxPath = Box<dyn PhysicalPath>;
type PathFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PathState {
    Active(u64),
    Recovering(u64),
    Closed,
}

#[derive(Clone)]
pub(crate) struct Controller {
    join: mpsc::Sender<Join>,
    stop: watch::Sender<bool>,
    state: watch::Receiver<PathState>,
    pub(crate) clock: watch::Receiver<BudgetClock>,
}

impl Controller {
    #[cfg(test)]
    pub(crate) async fn attach(
        &self,
        generation: u64,
        stream: impl PhysicalPath,
    ) -> io::Result<()> {
        self.attach_with(generation, stream, || {}).await
    }

    pub(crate) async fn attach_with(
        &self,
        generation: u64,
        stream: impl PhysicalPath,
        committed: impl FnOnce() + Send + 'static,
    ) -> io::Result<()> {
        let (reply, result) = oneshot::channel();
        self.join
            .send(Join {
                generation,
                path: Box::new(stream),
                committed: Box::new(committed),
                reply,
            })
            .await
            .map_err(|_| End::Local.error())?;
        result.await.unwrap_or_else(|_| Err(End::Local.error()))
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<PathState> {
        self.state.clone()
    }

    pub(crate) fn shutdown(&self) {
        self.stop.send_replace(true);
    }

    pub(crate) async fn wait_closed(&self) {
        let _ = self
            .subscribe()
            .wait_for(|state| *state == PathState::Closed)
            .await;
    }
}

/// Coalesced watch updates must retain every interval spent in recovery.
#[derive(Clone, Copy, Default)]
pub(crate) struct BudgetClock {
    paused: Duration,
    since: Option<Instant>,
}

impl BudgetClock {
    fn update(&mut self, recovering: bool) {
        if recovering {
            self.since.get_or_insert_with(Instant::now);
        } else if let Some(start) = self.since.take() {
            self.paused += start.elapsed();
        }
    }

    pub(crate) async fn run<F: Future>(
        mut clock: watch::Receiver<Self>,
        budget: Duration,
        op: F,
    ) -> Result<F::Output, tokio::time::error::Elapsed> {
        let start = Instant::now();
        let initial = *clock.borrow();
        let baseline = initial.paused
            + initial
                .since
                .map_or(Duration::ZERO, |t| start.saturating_duration_since(t));
        tokio::pin!(op);
        loop {
            let snapshot = *clock.borrow_and_update();
            let now = Instant::now();
            let paused = snapshot.paused
                + snapshot
                    .since
                    .map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
            let active = (now - start).saturating_sub(paused.saturating_sub(baseline));
            let remaining = budget.saturating_sub(active);
            tokio::select! {
                biased;
                result = &mut op => return Ok(result),
                changed = clock.changed() => if changed.is_err() {
                    return timeout(remaining, op).await;
                },
                result = timeout(remaining, pending::<F::Output>()), if snapshot.since.is_none() || remaining.is_zero() => return result,
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Timing {
    pub(crate) heartbeat: Duration,
    pub(crate) stall: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            heartbeat: Duration::from_secs(2),
            stall: Duration::from_secs(15),
        }
    }
}

#[cfg(test)]
pub(crate) fn start(
    initial: impl PhysicalPath,
    generation: u64,
    recovery_timeout: Duration,
) -> (ContinuityStream, Controller) {
    start_with(initial, generation, recovery_timeout, Timing::default())
}

pub(crate) fn start_with(
    initial: impl PhysicalPath,
    generation: u64,
    recovery_timeout: Duration,
    timing: Timing,
) -> (ContinuityStream, Controller) {
    let (budget, clock) = watch::channel(BudgetClock::default());
    let shared = Arc::new(Shared {
        timing,
        ..Shared::default()
    });
    let (stop, stopping) = watch::channel(false);
    let (state_tx, state) = watch::channel(PathState::Active(generation));
    let (join, arrivals) = mpsc::channel(1);
    let initial = Attempt::synchronize(
        generation,
        Box::new(initial),
        shared.lock().ack(),
        None,
        None,
    );
    tokio::spawn(drive(
        shared.clone(),
        state_tx,
        budget,
        stopping,
        arrivals,
        initial,
        recovery_timeout,
    ));
    (
        ContinuityStream {
            shared,
            stop: stop.clone(),
        },
        Controller {
            join,
            stop,
            state,
            clock,
        },
    )
}

pub(crate) struct ContinuityStream {
    shared: Arc<Shared>,
    stop: watch::Sender<bool>,
}

impl AsyncRead for ContinuityStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.shared.lock();
        if let Some(end) = state.end {
            return Poll::Ready(Err(end.error()));
        }
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let len = dst.remaining().min(state.incoming.len());
        if len != 0 {
            let (front, back) = state.incoming.as_slices();
            let first_len = len.min(front.len());
            dst.put_slice(&front[..first_len]);
            dst.put_slice(&back[..len - first_len]);
            state.incoming.drain(..len);
            state.consumed += len as u64;
            drop(state);
            self.shared.changed.notify_one();
            return Poll::Ready(Ok(()));
        }
        if state.remote_fin {
            return Poll::Ready(Ok(()));
        }
        state.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for ContinuityStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.shared.lock();
        if let Some(end) = state.end {
            return Poll::Ready(Err(end.error()));
        }
        if state.local_fin {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let len = (WINDOW - state.outgoing.len()).min(bytes.len());
        if len == 0 {
            state.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if state.written().checked_add(len as u64).is_none() {
            return Poll::Ready(Err(protocol_error("continuity send offset exhausted")));
        }
        state.outgoing.extend(&bytes[..len]);
        drop(state);
        self.shared.changed.notify_one();
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.shared.lock();
        if let Some(end) = state.end {
            return Poll::Ready(Err(end.error()));
        }
        // SYNC may acknowledge bytes from a path lost during its final flush.
        if state.written() <= state.flushed.max(state.peer_ack.received) {
            return Poll::Ready(Ok(()));
        }
        state.writer = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.shared.lock();
        if let Some(end) = state.end {
            return Poll::Ready(Err(end.error()));
        }
        if state.peer_ack.fin {
            return Poll::Ready(Ok(()));
        }
        let notify = !state.local_fin;
        state.local_fin = true;
        state.writer = Some(cx.waker().clone());
        drop(state);
        if notify {
            self.shared.changed.notify_one();
        }
        Poll::Pending
    }
}

impl Drop for ContinuityStream {
    fn drop(&mut self) {
        self.stop.send_replace(true);
    }
}

#[derive(Clone, Copy)]
enum End {
    Local,
    Remote,
    Timeout,
    Protocol,
}

impl End {
    fn error(self) -> io::Error {
        match self {
            Self::Local => {
                io::Error::new(io::ErrorKind::BrokenPipe, "logical session closed locally")
            }
            Self::Remote => io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "peer closed logical session",
            ),
            Self::Timeout => io::Error::new(
                io::ErrorKind::TimedOut,
                "logical session recovery timed out",
            ),
            Self::Protocol => {
                protocol_error("peer rejected logical session continuity or lost its state")
            }
        }
    }
}

#[derive(Default)]
struct Shared {
    timing: Timing,
    state: Mutex<Buffers>,
    changed: Notify,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Buffers> {
        crate::lock(&self.state)
    }

    fn finish(&self, end: End) {
        let (reader, writer) = {
            let mut state = self.lock();
            state.end = Some(end);
            state.incoming = VecDeque::new();
            state.outgoing = VecDeque::new();
            (state.reader.take(), state.writer.take())
        };
        self.changed.notify_one();
        wake(reader);
        wake(writer);
    }

    fn accept_ack(&self, ack: Ack) -> io::Result<()> {
        let writer = {
            let mut state = self.lock();
            if state.end.is_some() || ack == state.peer_ack {
                return Ok(());
            }
            if ack.received < state.peer_ack.received
                || ack.received > state.exposed
                || ack.consumed < state.peer_ack.consumed
                || ack.consumed > ack.received
                || ack.received - ack.consumed > WINDOW as u64
                || state.peer_ack.fin && !ack.fin
                || ack.fin && (!state.exposed_fin || ack.received != state.written())
            {
                return Err(protocol_error("invalid continuity acknowledgement"));
            }
            let acknowledged = usize::try_from(ack.received - state.peer_ack.received)
                .map_err(|_| protocol_error("continuity acknowledgement is too large"))?;
            state.outgoing.drain(..acknowledged);
            state.peer_ack = ack;
            state.writer.take()
        };
        wake(writer);
        self.changed.notify_one();
        Ok(())
    }

    fn accept_data(&self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| protocol_error("continuity receive offset exhausted"))?;
        let reader = {
            let mut state = self.lock();
            if state.end.is_some() || end <= state.received {
                return Ok(());
            }
            if offset > state.received || state.remote_fin || end - state.consumed > WINDOW as u64 {
                return Err(protocol_error(
                    "continuity data is outside the receive window",
                ));
            }
            let duplicate = usize::try_from(state.received - offset)
                .expect("overlap is shorter than the data record");
            state.incoming.extend(&bytes[duplicate..]);
            state.received = end;
            state.reader.take()
        };
        wake(reader);
        self.changed.notify_one();
        Ok(())
    }

    fn accept_fin(&self, offset: u64) -> io::Result<()> {
        let reader = {
            let mut state = self.lock();
            if state.end.is_some() {
                return Ok(());
            }
            if offset != state.received {
                return Err(protocol_error(
                    "continuity FIN does not follow received data",
                ));
            }
            state.remote_fin = true;
            state.reader.take()
        };
        wake(reader);
        self.changed.notify_one();
        Ok(())
    }
}

#[derive(Default)]
struct Buffers {
    incoming: VecDeque<u8>,
    outgoing: VecDeque<u8>,
    received: u64,
    consumed: u64,
    peer_ack: Ack,
    exposed: u64,
    flushed: u64,
    local_fin: bool,
    exposed_fin: bool,
    remote_fin: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
    end: Option<End>,
}

impl Buffers {
    fn ack(&self) -> Ack {
        Ack {
            received: self.received,
            consumed: self.consumed,
            fin: self.remote_fin,
        }
    }

    fn written(&self) -> u64 {
        self.peer_ack.received + self.outgoing.len() as u64
    }
}

fn wake(waker: Option<Waker>) {
    if let Some(waker) = waker {
        waker.wake();
    }
}

fn protocol_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

type Commit = Box<dyn FnOnce() + Send>;

struct Join {
    committed: Commit,
    generation: u64,
    path: BoxPath,
    reply: oneshot::Sender<io::Result<()>>,
}

impl Join {
    fn reject(self, kind: io::ErrorKind, message: &'static str) {
        reply(Some(self.reply), Err(io::Error::new(kind, message)));
    }
}

struct Attempt {
    committed: Option<Commit>,
    generation: u64,
    reply: Option<oneshot::Sender<io::Result<()>>>,
    phase: Phase,
}

enum Phase {
    Probe(PathFuture<io::Result<BoxPath>>),
    Synchronize(PathFuture<io::Result<WirePath>>),
}

enum Progress {
    Probed(io::Result<BoxPath>),
    Synchronized(io::Result<WirePath>),
}

impl Attempt {
    fn probe(join: Join) -> Self {
        let Join {
            committed,
            generation,
            path,
            reply,
        } = join;
        Self {
            generation,
            committed: Some(committed),
            reply: Some(reply),
            phase: Phase::Probe(Box::pin(async move {
                timeout(PROBE_TIMEOUT, wire::probe(path, generation)).await?
            })),
        }
    }

    fn synchronize(
        generation: u64,
        path: BoxPath,
        ack: Ack,
        committed: Option<Commit>,
        reply: Option<oneshot::Sender<io::Result<()>>>,
    ) -> Self {
        Self {
            generation,
            reply,
            committed,
            phase: Phase::Synchronize(Box::pin(async move {
                timeout(PROBE_TIMEOUT, wire::synchronize(path, ack)).await?
            })),
        }
    }

    async fn progress(&mut self) -> Progress {
        match &mut self.phase {
            Phase::Probe(probe) => {
                let reply = self.reply.as_mut().expect("probe has an attaching caller");
                tokio::select! {
                    biased;
                    () = reply.closed() => Progress::Probed(Err(io::ErrorKind::Interrupted.into())),
                    result = probe => Progress::Probed(result),
                }
            }
            // Once both peers have probed the same candidate they must
            // complete SYNC even if the initiating future has been dropped.
            Phase::Synchronize(sync) => Progress::Synchronized(sync.await),
        }
    }
}

type Active = PathFuture<io::Result<()>>;

async fn drive(
    shared: Arc<Shared>,
    states: watch::Sender<PathState>,
    budget: watch::Sender<BudgetClock>,
    mut stopping: watch::Receiver<bool>,
    mut joins: mpsc::Receiver<Join>,
    initial: Attempt,
    recovery_timeout: Duration,
) {
    let mut generation = initial.generation;
    let mut attempt = Some(initial);
    let mut active: Option<Active> = None;
    // Stop polling the old path at the offset snapshot. Keep its resources until the
    // replacement synchronizes or the commit attempt fails.
    let mut previous = None;
    let mut deadline = Some(Instant::now() + recovery_timeout);
    let mut joins_open = true;
    let publish = |state| {
        budget.send_modify(|clock| clock.update(matches!(state, PathState::Recovering(_))));
        states.send_replace(state);
    };
    let end = loop {
        tokio::select! {
            biased;
            _ = stopping.wait_for(|stop| *stop) => break End::Local,
            () = expires(deadline) => break End::Timeout,
            progress = advance(&mut attempt) => {
                let finished = attempt.take().expect("an attempted transition completed");
                match progress {
                    Progress::Probed(Ok(path)) => {
                        previous = active.take();
                        attempt = Some(Attempt::synchronize(
                            finished.generation, path, shared.lock().ack(), finished.committed, finished.reply,
                        ));
                    }
                    Progress::Probed(Err(error)) => reply(finished.reply, Err(error)),
                    Progress::Synchronized(result) => {
                        match result.and_then(|path| {
                            shared.accept_ack(path.remote_ack())?;
                            Ok(path)
                        }) {
                            Ok(path) => {
                                drop(previous.take());
                                generation = finished.generation;
                                active = Some(Box::pin(path.run(shared.clone())));
                                deadline = None;
                                if let Some(commit) = finished.committed { commit(); }
                                publish(PathState::Active(generation));
                                reply(finished.reply, Ok(()));
                            }
                            Err(error) => {
                                let protocol = error.kind() == io::ErrorKind::InvalidData;
                                reply(finished.reply, Err(error));
                                if protocol {
                                    break End::Protocol;
                                }
                                if previous.is_some() {
                                    active = previous.take();
                                    deadline = None;
                                    publish(PathState::Active(generation));
                                } else {
                                    publish(PathState::Recovering(generation));
                                }
                            }
                        }
                    }
                }
            }
            result = run_active(&mut active) => {
                active = None;
                match result {
                    Ok(()) => break End::Remote,
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => break End::Protocol,
                    Err(_) => {
                        deadline.get_or_insert_with(|| Instant::now() + recovery_timeout);
                        publish(PathState::Recovering(generation));
                    }
                }
            }
            join = joins.recv(), if joins_open => {
                if let Some(join) = join {
                    if join.generation <= generation {
                        join.reject(io::ErrorKind::InvalidInput,"stale continuity generation");
                    } else if attempt.is_some() {
                        join.reject(io::ErrorKind::WouldBlock,"a continuity path is already joining");
                    } else {
                        attempt = Some(Attempt::probe(join));
                    }
                } else {
                    joins_open = false;
                }
            }
        }
    };
    joins.close();
    drop(joins);
    if let Some(attempt) = attempt {
        reply(attempt.reply, Err(end.error()));
    }
    drop(previous);
    shared.finish(end);
    if matches!(end, End::Local) && active.is_some() {
        let _ = timeout(CLOSE_GRACE, run_active(&mut active)).await;
    }
    drop(active);
    publish(PathState::Closed);
}

async fn expires(deadline: Option<Instant>) {
    if let Some(deadline) = deadline {
        sleep_until(deadline).await;
    } else {
        pending::<()>().await;
    }
}

async fn advance(attempt: &mut Option<Attempt>) -> Progress {
    match attempt {
        Some(attempt) => attempt.progress().await,
        None => pending().await,
    }
}

async fn run_active(active: &mut Option<Active>) -> io::Result<()> {
    match active {
        Some(active) => active.await,
        None => pending().await,
    }
}

fn reply(reply: Option<oneshot::Sender<io::Result<()>>>, result: io::Result<()>) {
    if let Some(reply) = reply {
        let _ = reply.send(result);
    }
}

#[cfg(test)]
mod tests;
