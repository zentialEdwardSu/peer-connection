//! A single connection task drives pending stream reads, deadlines and decisions.

use std::{
    future::poll_fn,
    pin::Pin,
    sync::{Arc, Mutex},
    task::Poll,
};

use tokio::sync::{Notify, Semaphore, mpsc, oneshot};

use super::{
    Config, Connection, Error, Instant, MessageType, OPEN_LEN, PeerId, PendingPipe, QuicStream,
    REJECT_BASE, SIMULTANEOUS, Stream, Unadmitted, read_frame, read_preface, timeout_at,
    write_frame,
};

type Completion<T> = oneshot::Sender<Result<T, Error>>;

enum Status<D, T> {
    Waiting,
    Submitted(D, Completion<T>),
    Failed(Error),
    Taken,
}

/// One decision mailbox per offer. Its Arc identity cannot address a later offer on
/// the same connection. The stream and its quota stay with the manager throughout.
pub(super) struct SharedOffer<D, T> {
    status: Mutex<Status<D, T>>,
    changed: Notify,
}

impl<D, T> SharedOffer<D, T> {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            status: Mutex::new(Status::Waiting),
            changed: Notify::new(),
        })
    }

    pub(super) async fn submit(&self, decision: D) -> Result<T, Error> {
        let (complete, result) = oneshot::channel();
        {
            let mut status = self
                .status
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match std::mem::replace(&mut *status, Status::Taken) {
                Status::Waiting => *status = Status::Submitted(decision, complete),
                Status::Failed(error) => return Err(error),
                Status::Taken | Status::Submitted(_, _) => return Err(Error::Closed),
            }
        }
        self.changed.notify_one();
        result.await.map_err(|_| Error::Closed)?
    }

    pub(super) fn abandon(&self) {
        self.fail(Error::Closed);
    }

    fn fail(&self, error: Error) {
        let mut status = self
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = std::mem::replace(&mut *status, Status::Taken);
        match previous {
            Status::Waiting => {
                *status = Status::Failed(error);
                self.changed.notify_one();
            }
            Status::Submitted(_, complete) => {
                let _ = complete.send(Err(error));
            }
            Status::Failed(_) | Status::Taken => *status = previous,
        }
    }

    async fn decision(&self) -> Result<(D, Completion<T>), Error> {
        loop {
            {
                let mut status = self
                    .status
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match std::mem::replace(&mut *status, Status::Taken) {
                    Status::Waiting => *status = Status::Waiting,
                    Status::Submitted(decision, complete) => return Ok((decision, complete)),
                    Status::Failed(error) => {
                        *status = Status::Failed(error);
                        return Err(Error::Closed);
                    }
                    Status::Taken => return Err(Error::Closed),
                }
            }
            self.changed.notified().await;
        }
    }

    async fn monitor(
        &self,
        stream: &mut Stream,
        deadline: Instant,
    ) -> Result<(D, Completion<T>), Error> {
        let result = timeout_at(deadline, async {
            let mut data = [0_u8; 1];
            tokio::select! {
                biased;
                incoming = stream.read_into(&mut data) => match incoming {
                    Ok(_) => Err(Error::EarlyData),
                    Err(error) => Err(error.into()),
                },
                decision = self.decision() => decision,
            }
        })
        .await
        .unwrap_or(Err(Error::Timeout));
        if let Err(error) = result {
            self.fail(error);
            return Err(Error::Closed);
        }
        result
    }
}

pub(super) enum ControlDecision {
    Accept,
}

impl SharedOffer<ControlDecision, Connection> {
    pub(super) fn reject_simultaneous(&self) {
        self.fail(Error::SimultaneousDial);
    }

    fn rejected_simultaneous(&self) -> bool {
        matches!(
            *self
                .status
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            Status::Failed(Error::SimultaneousDial)
        )
    }
}

pub(super) async fn run_inbound(
    mut inner: Unadmitted,
    peer: PeerId,
    mut stream: Stream,
    config: Config,
    deadline: Instant,
    offer: Arc<SharedOffer<ControlDecision, Connection>>,
) {
    let Ok((ControlDecision::Accept, mut complete)) = offer.monitor(&mut stream, deadline).await
    else {
        if offer.rejected_simultaneous() {
            inner.0.close(SIMULTANEOUS, b"simultaneous dial");
            inner.1 = true;
        }
        return;
    };
    if let Err(error) =
        admission_reply(&mut stream, MessageType::Pong, 0, deadline, &mut complete).await
    {
        let _ = complete.send(Err(error));
        return;
    }
    let (connection, manager) = Connection::new(inner, peer, stream, config, true);
    if complete.send(Ok(connection)).is_ok() {
        manager.run().await;
    }
}

async fn admission_reply<T>(
    stream: &mut Stream,
    kind: MessageType,
    id: u64,
    deadline: Instant,
    complete: &mut Completion<T>,
) -> Result<(), Error> {
    if Instant::now() >= deadline {
        return Err(Error::Timeout);
    }
    timeout_at(deadline, async {
        tokio::select! {
            biased;
            () = complete.closed() => Err(Error::Closed),
            result = write_frame(stream, kind, id, Vec::new()) => result,
        }
    })
    .await
    .map_err(|_| Error::Timeout)?
}

pub(super) enum PipeDecision {
    Accept,
    Reject(u16),
}

#[derive(Clone)]
struct OfferQueue {
    ready: mpsc::Sender<PendingPipe>,
    errors: mpsc::Sender<Error>,
}

pub(super) struct PipeOffers {
    ready: mpsc::Receiver<PendingPipe>,
    errors: mpsc::Receiver<Error>,
}

impl PipeOffers {
    #[cfg(test)]
    pub(super) fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }

    pub(super) async fn recv(&mut self) -> Option<Result<PendingPipe, Error>> {
        // Coalesce failures separately so they cannot displace a live stream.
        tokio::select! {
            biased;
            offer = self.ready.recv() => offer.map(Ok),
            error = self.errors.recv() => error.map(Err),
        }
    }
}

type Admission = Pin<Box<dyn Future<Output = ()> + Send>>;

pub(super) struct PipeManager {
    connection: quinn::Connection,
    pipes: Arc<Semaphore>,
    config: Config,
    offers: OfferQueue,
}

impl PipeManager {
    pub(super) fn new(
        connection: quinn::Connection,
        pipes: Arc<Semaphore>,
        config: Config,
    ) -> (Self, PipeOffers) {
        let (ready, receive) = mpsc::channel(config.max_pipes as usize);
        let (errors, failures) = mpsc::channel(1);
        let offers = OfferQueue { ready, errors };
        (
            Self {
                connection,
                pipes,
                config,
                offers,
            },
            PipeOffers {
                ready: receive,
                errors: failures,
            },
        )
    }

    pub(super) async fn run(self) {
        // The shared pipe semaphore also covers every entry in this list, including
        // entries parsing a partial preface and admitted streams held by the application.
        let mut pending: Vec<Admission> = Vec::new();
        loop {
            tokio::select! {
                () = self.offers.ready.closed() => return,
                raw = self.connection.accept_bi() => {
                    let Ok(raw) = raw else { return };
                    let Ok(permit) = self.pipes.clone().try_acquire_owned() else {
                        // Reject before parsing when no admission permit is available.
                        Stream::new(raw, None).abort(quinn::VarInt::from_u32(REJECT_BASE + 2));
                        let _ = self.offers.errors.try_send(Error::AtCapacity);
                        continue;
                    };
                    pending.push(Box::pin(admit_pipe(
                        Stream::new(raw, Some(permit)),
                        self.offers.clone(),
                        Instant::now() + self.config.admission_timeout,
                    )));
                }
                () = poll_fn(|cx| {
                    for (index, admission) in pending.iter_mut().enumerate() {
                        if admission.as_mut().poll(cx).is_ready() {
                            drop(pending.swap_remove(index));
                            return Poll::Ready(());
                        }
                    }
                    Poll::Pending
                }) => {}
            }
        }
    }
}

async fn admit_pipe(mut stream: Stream, offers: OfferQueue, deadline: Instant) {
    let (id, name) = match timeout_at(deadline, pipe_open(&mut stream))
        .await
        .unwrap_or(Err(Error::Timeout))
    {
        Ok(open) => open,
        Err(error) => {
            stream.abort(quinn::VarInt::from_u32(REJECT_BASE + 1));
            let _ = offers.errors.try_send(error);
            return;
        }
    };
    let state = PipeOfferGuard(SharedOffer::new());
    if let Err(error) = offers.ready.try_send(PendingPipe {
        name,
        offer: state.0.clone(),
    }) {
        let code = match error {
            mpsc::error::TrySendError::Full(_) => 2,
            mpsc::error::TrySendError::Closed(_) => 1,
        };
        stream.abort(quinn::VarInt::from_u32(REJECT_BASE + code));
        return;
    }
    let Ok((decision, mut complete)) = state.0.monitor(&mut stream, deadline).await else {
        return;
    };
    let result = match decision {
        PipeDecision::Accept => admission_reply(
            &mut stream,
            MessageType::PipeAccept,
            id,
            deadline,
            &mut complete,
        )
        .await
        .map(|()| Some(stream)),
        PipeDecision::Reject(code) if Instant::now() < deadline => {
            stream.abort(quinn::VarInt::from_u32(REJECT_BASE + u32::from(code)));
            Ok(None)
        }
        PipeDecision::Reject(_) => Err(Error::Timeout),
    };
    let _ = complete.send(result);
}

impl SharedOffer<PipeDecision, Option<Stream>> {
    pub(super) fn reject_unclaimed(&self) {
        let mut status = self
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*status, Status::Waiting) {
            let (tx, _) = oneshot::channel();
            *status = Status::Submitted(PipeDecision::Reject(1), tx);
            self.changed.notify_one();
        }
    }
}

async fn pipe_open(stream: &mut Stream) -> Result<(u64, String), Error> {
    if read_preface(stream).await? != QuicStream::Pipe {
        return Err(Error::Protocol);
    }
    let frame = read_frame(stream, OPEN_LEN).await?;
    if frame.message_type() != MessageType::PipeOpen {
        return Err(Error::Protocol);
    }
    let id = frame.request_id();
    if id != stream.pipe_id() {
        return Err(Error::Protocol);
    }
    let name = String::from_utf8(frame.into_payload()).map_err(|_| Error::Protocol)?;
    Ok((id, name))
}

// The manager can exit while application code still holds an offer.
struct PipeOfferGuard(Arc<SharedOffer<PipeDecision, Option<Stream>>>);

impl Drop for PipeOfferGuard {
    fn drop(&mut self) {
        self.0.abandon();
    }
}
