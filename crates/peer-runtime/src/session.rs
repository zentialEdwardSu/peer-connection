mod frames;
mod links;
mod pipe_io;
pub(crate) use links::{LinkCommand, LinkControl};

use frames::run_io;

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex as SyncMutex, OnceLock},
};

use peer_core::{
    Action, Carrier, Command, Core, INITIAL_PIPE_CREDIT, LinkRoute, MAX_PIPES, Role, SessionError,
    SessionEvent,
};
use peer_proto::{Frame, MAX_PAYLOAD_LEN};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
};

#[cfg(feature = "quic")]
use crate::transport::multipath::{PathSetup, Paths};
use crate::{Error, PeerId};

const APPLICATION_QUEUE: usize = 64;
const INBOUND_QUEUE: usize = 8;
const OUTBOUND_QUEUE: usize = 4;
const WRITE_REQUEST_BYTES: usize = 4 * MAX_PAYLOAD_LEN;
const ABANDONED: u16 = 1;
const PIPE_WINDOW: usize = INITIAL_PIPE_CREDIT as usize;
const CREDIT_BATCH: usize = 32 * 1024;

type Answer<T> = oneshot::Sender<Result<T, Error>>;
type Requests = mpsc::Sender<Request>;
type RouteUpdates = Arc<OnceLock<watch::Receiver<(crate::PathKind, LinkRoute)>>>;

/// First observed terminal condition for an established session.
#[derive(Clone, Debug)]
pub enum CloseReason {
    /// This endpoint requested shutdown.
    Local,
    /// The session's authorization or route was withdrawn.
    Revoked,
    /// The transport ended between complete frames.
    EndOfStream,
    /// The session, wire decoder or transport reported an error.
    Failed(Arc<Error>),
}

struct EventQueue {
    mobility: OnceLock<Box<links::Mobility>>,
    receiver: Mutex<mpsc::Receiver<Event>>,
    publication: SyncMutex<Option<std::sync::Weak<()>>>,
    created_pin: OnceLock<u64>,
}

/// An authenticated peer on a V5 connection.
#[derive(Clone)]
pub struct ConnectedPeer {
    pub(crate) binding: Option<(Arc<[u8; 32]>, crate::transport::RuntimeId)>,
    current: RouteUpdates,
    pub(crate) route: crate::wireless::RouteIdentity,
    link: LinkRoute,
    path_kind: crate::PathKind,
    peer: PeerId,
    #[cfg(feature = "quic")]
    paths: Paths,
    requests: Requests,
    call_slots: Arc<Semaphore>,
    actor_ready: Arc<Notify>,
    events: Arc<EventQueue>,
    // Only published handles own a ticket. Dial caches must not prevent promotion.
    ticket: Option<Arc<()>>,
    closed: watch::Receiver<bool>,
    reason: Arc<OnceLock<CloseReason>>,
    revoked: watch::Receiver<bool>,
    stop: watch::Sender<bool>,
}

impl ConnectedPeer {
    pub(crate) fn bound(mut self, binding: [u8; 32], owner: crate::transport::RuntimeId) -> Self {
        self.binding = Some((Arc::new(binding), owner));
        self
    }

    pub(crate) fn bluetooth(mut self) -> Self {
        self.path_kind = crate::PathKind::Bluetooth;
        self.link.carrier = Carrier::Rfcomm;
        self.link.medium = peer_core::Medium::Bluetooth;
        self.track_route(watch::channel((self.path_kind, self.link)).1);
        self
    }

    pub(crate) fn track_route(&self, route: watch::Receiver<(crate::PathKind, LinkRoute)>) {
        self.current
            .set(route)
            .expect("a session has only one path manager");
    }
    /// Returns whether the authenticated session can still be used.
    #[must_use]
    pub fn is_live(&self) -> bool {
        !*self.closed.borrow()
            && !*self.revoked.borrow()
            && !*self.stop.borrow()
            && self.route.is_live()
    }

    /// Checks whether two handles refer to the same authenticated session.
    #[must_use]
    pub fn same_session(&self, other: &Self) -> bool {
        self.requests.same_channel(&other.requests)
    }

    /// Route of the session control stream, including its local topology when known.
    #[must_use]
    pub fn control_route(&self) -> LinkRoute {
        self.current.get().map_or(self.link, |v| v.borrow().1)
    }

    /// Kind of local interface carrying session control.
    #[must_use]
    pub fn path_kind(&self) -> crate::PathKind {
        self.current.get().map_or(self.path_kind, |v| v.borrow().0)
    }

    /// Returns whether new pipes can open independent native QUIC streams.
    /// Migratable pipes use the session byte stream even on a QUIC path.
    #[must_use]
    pub fn has_quic_path(&self) -> bool {
        #[cfg(feature = "quic")]
        {
            self.is_live() && self.paths.preferred().is_some()
        }
        #[cfg(not(feature = "quic"))]
        false
    }

    /// Returns transport statistics for the live QUIC connection.
    #[cfg(feature = "quic")]
    #[must_use]
    pub fn quic_stats(&self) -> Option<peer_quic::ConnectionStats> {
        self.paths.preferred().map(|connection| connection.stats())
    }

    /// Returns the authenticated public identity of the remote device.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.peer
    }

    /// Sends a request and waits for its reply. Admission fails immediately
    /// when all slots are in use. Dropping the future cannot undo a remote
    /// operation. Sent calls retain their slot until a reply or disconnect.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer rejects the request, the session closes,
    /// or the state machine cannot admit the request.
    pub async fn call(&self, payload: Vec<u8>) -> Result<Vec<u8>, Error> {
        check_payload(payload.len())?;
        let slot = self
            .call_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| SessionError::QuotaExceeded)?;
        self.call_in_slot(payload, slot).await
    }

    /// Waits for an available call slot and the reply under one time budget.
    /// The timeout does not cancel work already sent to the remote application.
    ///
    /// # Errors
    /// Returns [`Error::Timeout`] when the budget expires, or the same errors as [`Self::call`].
    pub async fn call_with_timeout(
        &self,
        payload: Vec<u8>,
        budget: std::time::Duration,
    ) -> Result<Vec<u8>, Error> {
        check_payload(payload.len())?;
        if budget.is_zero() {
            return Err(Error::Timeout);
        }
        tokio::time::timeout(budget, async {
            let slot = self
                .call_slots
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| Error::Disconnected)?;
            self.call_in_slot(payload, slot).await
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    async fn call_in_slot(
        &self,
        payload: Vec<u8>,
        slot: OwnedSemaphorePermit,
    ) -> Result<Vec<u8>, Error> {
        let (answer, pending) = oneshot::channel();
        self.requests
            .send(Request::Call(payload, answer, slot))
            .await
            .map_err(|_| Error::Disconnected)?;
        await_actor(pending, &self.actor_ready).await
    }

    /// Queues a one-way notification for transmission. Success means local
    /// admission only. A slow consumer backpressures the ordered control stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the notification exceeds session limits or the
    /// session closes.
    pub async fn notify(&self, payload: Vec<u8>) -> Result<(), Error> {
        check_payload(payload.len())?;
        submit(&self.requests, Command::Notify(payload)).await
    }

    /// Opens a named duplex pipe on this connection.
    ///
    /// # Errors
    ///
    /// Returns an error if admission fails or the peer rejects the pipe.
    pub async fn open_pipe(&self, name: &str) -> Result<Pipe, Error> {
        check_payload(name.len())?;
        if !self.is_live() {
            return Err(Error::Disconnected);
        }
        #[cfg(feature = "quic")]
        if let Some(connection) = self.paths.preferred() {
            // Once native open has been attempted, creation may have reached the peer.
            // Return that outcome instead of replaying the open over TCP.
            let mut signals = self.paths.signals().ok_or(Error::Disconnected)?;
            let stream = signals.run(connection.open_pipe(name)).await?;
            return Ok(Pipe::native(stream, signals));
        }
        #[cfg(feature = "quic")]
        if self.paths.direct() {
            return Err(Error::Disconnected);
        }
        let (answer, pending) = oneshot::channel();
        self.requests
            .send(Request::Open(name.to_owned(), answer))
            .await
            .map_err(|_| Error::Disconnected)?;
        await_actor(pending, &self.actor_ready).await
    }

    /// Waits for an incoming notification, call, or pipe request.
    ///
    /// Concurrent readers receive events from the same ordered queue. Keep
    /// draining it while waiting for replies: unread notifications can block
    /// subsequent control frames on either carrier.
    pub async fn next_event(&self) -> Option<Event> {
        let mut revoked = self.revoked.clone();
        let mut shutdown = self.stop.subscribe();
        tokio::select! {
            biased;
            () = cancellation(&mut revoked) => None,
            () = cancellation(&mut shutdown) => None,
            event = async { self.events.receiver.lock().await.recv().await } => {
                if *revoked.borrow() || *shutdown.borrow() { None } else { event }
            }
        }
    }

    pub(super) fn with_created_pin(self, epoch: Option<u64>) -> Self {
        if let Some(epoch) = epoch {
            let _ = self.events.created_pin.set(epoch);
        }
        self
    }

    pub(super) fn created_pin(&self) -> Option<u64> {
        self.events.created_pin.get().copied()
    }

    pub(super) fn into_dial_cache(mut self) -> Self {
        self.ticket = None;
        self
    }

    pub(super) fn publish(mut self) -> Result<Self, Error> {
        let mut publication = crate::lock(&self.events.publication);
        let current = publication.as_mut().ok_or(Error::Disconnected)?;
        let ticket = current.upgrade().unwrap_or_else(|| {
            let ticket = Arc::new(());
            *current = Arc::downgrade(&ticket);
            ticket
        });
        self.ticket = Some(ticket);
        drop(publication);
        Ok(self)
    }

    pub(crate) fn claim_for_promotion(&self) -> bool {
        // Serialize a late coalesced dial delivery with the single takeover.
        let mut publication = crate::lock(&self.events.publication);
        if publication.is_none()
            || self
                .ticket
                .as_ref()
                .is_none_or(|t| Arc::strong_count(t) != 1)
        {
            return false;
        }
        *publication = None;
        true
    }

    /// Requests shutdown without waiting for transport cleanup.
    pub fn request_close(&self) {
        self.stop.send_replace(true);
    }

    /// Compatibility alias for `request_close`. For handoff sessions await shutdown.
    pub fn close(&self) {
        self.request_close();
    }

    /// Waits until the connection has closed.
    pub async fn wait_closed(&self) {
        let mut closed = self.closed.clone();
        let _ = closed.wait_for(|value| *value).await;
    }

    /// Returns the terminal condition shared by all handles after [`Self::wait_closed`].
    #[must_use]
    pub fn close_reason(&self) -> Option<&CloseReason> {
        self.reason.get()
    }
}

/// An incoming application event on a live connection.
pub enum Event {
    /// A one-way notification.
    Notification(Vec<u8>),
    /// A request awaiting a reply.
    Call(IncomingCall),
    /// A named duplex pipe awaiting acceptance.
    Pipe(IncomingPipe),
}

/// A request delivered by the remote peer.
pub struct IncomingCall {
    payload: Vec<u8>,
    requests: Requests,
    guard: Guard,
}

impl IncomingCall {
    /// Returns the request bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Completes the request with a successful reply.
    ///
    /// # Errors
    ///
    /// Returns an error if the reply cannot be queued or the session closed.
    pub async fn reply(self, payload: Vec<u8>) -> Result<(), Error> {
        check_payload(payload.len())?;
        submit(
            &self.requests,
            Command::Reply {
                id: self.guard.id,
                payload,
            },
        )
        .await?;
        self.guard
            .active
            .store(false, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// Completes the request with an application error.
    ///
    /// # Errors
    ///
    /// Returns an error if the failure cannot be queued or the session closed.
    pub async fn fail(self, code: u16, message: String) -> Result<(), Error> {
        check_payload(message.len())?;
        submit(
            &self.requests,
            Command::Fail {
                id: self.guard.id,
                code,
                message,
            },
        )
        .await?;
        self.guard
            .active
            .store(false, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

/// A named duplex pipe offered by the remote peer.
pub struct IncomingPipe {
    name: String,
    offer: Offer,
}

enum Offer {
    Tcp {
        requests: Requests,
        guard: Guard,
    },
    #[cfg(feature = "quic")]
    Quic(peer_quic::PendingPipe, SessionSignals),
}

impl IncomingPipe {
    #[cfg(feature = "quic")]
    pub(crate) fn native(pending: peer_quic::PendingPipe, signals: SessionSignals) -> Self {
        Self {
            name: pending.name().to_owned(),
            offer: Offer::Quic(pending, signals),
        }
    }

    /// Returns the requested pipe name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Accepts the offered pipe.
    ///
    /// # Errors
    ///
    /// Returns an error if the pipe or connection has closed, or the
    /// acceptance cannot be queued.
    pub async fn accept(self) -> Result<Pipe, Error> {
        match self.offer {
            Offer::Tcp { requests, guard } => {
                let pipe = request(&requests, |answer| Request::Accept(guard.id, answer)).await?;
                guard
                    .active
                    .store(false, std::sync::atomic::Ordering::Relaxed);
                Ok(pipe)
            }
            #[cfg(feature = "quic")]
            Offer::Quic(pending, mut signals) => {
                let stream = signals.run(pending.accept()).await?;
                Ok(Pipe::native(stream, signals))
            }
        }
    }

    /// Rejects the offered pipe.
    ///
    /// # Errors
    ///
    /// Returns an error if the rejection cannot be queued or the session closed.
    pub async fn reject(self, code: u16, message: String) -> Result<(), Error> {
        check_payload(message.len())?;
        match self.offer {
            Offer::Tcp { requests, guard } => {
                submit(
                    &requests,
                    Command::Reject {
                        id: guard.id,
                        code,
                        message,
                    },
                )
                .await?;
                guard
                    .active
                    .store(false, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            }
            #[cfg(feature = "quic")]
            Offer::Quic(pending, mut signals) => signals.run(pending.reject(code, &message)).await,
        }
    }
}

/// A named, flow-controlled, duplex byte stream.
pub struct Pipe {
    current: RouteUpdates,
    path_kind: crate::PathKind,
    reader: PipeReader,
    writer: PipeWriter,
}

impl Pipe {
    #[cfg(feature = "quic")]
    fn native(stream: peer_quic::Stream, signals: SessionSignals) -> Self {
        let (recv, send) = stream.into_parts();
        Self {
            current: Arc::default(),
            path_kind: signals.lifetime.path_kind,
            reader: PipeReader(Reader::Quic(recv, signals.clone())),
            writer: PipeWriter(Writer::Quic(send, signals)),
        }
    }

    /// Follow this pipe's current route even after splitting the stream.
    #[must_use]
    pub fn route_observer(&self) -> Option<watch::Receiver<(crate::PathKind, LinkRoute)>> {
        self.current.get().cloned()
    }

    /// Kind of local interface carrying this pipe.
    #[must_use]
    pub fn path_kind(&self) -> crate::PathKind {
        self.current.get().map_or(self.path_kind, |v| v.borrow().0)
    }

    /// Returns the current carrier, including after a logical session migrates.
    #[must_use]
    pub fn carrier(&self) -> Carrier {
        if let Some(route) = self.current.get() {
            return route.borrow().1.carrier;
        }
        match self.reader.0 {
            Reader::Tcp(_) => Carrier::Tcp,
            #[cfg(feature = "quic")]
            Reader::Quic(..) => Carrier::Quic,
        }
    }

    /// Flushes buffered writes into the transport. Use finish for a clean EOF.
    ///
    /// # Errors
    /// Returns an I/O error on reset or disconnection.
    pub async fn flush(&mut self) -> std::io::Result<()> {
        AsyncWriteExt::flush(self).await
    }

    /// Abandons both directions immediately. No delivery confirmation is implied.
    pub fn abort(self) {
        drop(self);
    }

    /// Splits the pipe for concurrent reading and writing.
    #[must_use]
    pub fn split(self) -> (PipeReader, PipeWriter) {
        (self.reader, self.writer)
    }

    /// Reads the next non-empty chunk, or `None` after a clean remote FIN.
    ///
    /// # Errors
    ///
    /// Returns an error on reset, flow-control failure, or disconnection.
    pub async fn read_chunk(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.reader.read_chunk().await
    }

    /// Reads into the caller's buffer, returning zero at EOF or for an empty buffer.
    ///
    /// # Errors
    ///
    /// Returns an error on reset, flow-control failure, or disconnection.
    pub async fn read_into(&mut self, bytes: &mut [u8]) -> Result<usize, Error> {
        self.reader.read_into(bytes).await
    }

    /// Sends all bytes, waiting for flow-control credit as necessary.
    ///
    /// # Errors
    ///
    /// Returns an error on reset, a closed write half, or disconnection.
    pub async fn write_all(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.writer.write_all(bytes).await
    }

    /// Sends FIN after queued data and keeps the read half open.
    ///
    /// # Errors
    ///
    /// Returns an error if FIN cannot be queued or the session closed.
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.writer.finish().await
    }
}

/// The receiving half of a pipe.
pub struct PipeReader(Reader);

enum Reader {
    Tcp(TcpReader),
    #[cfg(feature = "quic")]
    Quic(peer_quic::RecvStream, SessionSignals),
}

struct TcpReader {
    _guard: Arc<Guard>,
    _requests: Requests,
    buffer: Arc<PipeBuffer>,
    credit_ready: Arc<Notify>,
    revoked: watch::Receiver<bool>,
    shutdown: watch::Receiver<bool>,
}

impl PipeReader {
    /// Reads the next non-empty chunk, or `None` after a clean remote FIN.
    ///
    /// # Errors
    ///
    /// Returns an error on reset, flow-control failure, or disconnection.
    pub async fn read_chunk(&mut self) -> Result<Option<Vec<u8>>, Error> {
        match &mut self.0 {
            Reader::Tcp(reader) => {
                reader
                    .read(|bytes| {
                        let count = bytes.len().min(MAX_PAYLOAD_LEN);
                        (count, bytes.drain(..count).collect())
                    })
                    .await
            }
            #[cfg(feature = "quic")]
            Reader::Quic(stream, signals) => Ok(signals
                .run(stream.read_chunk(MAX_PAYLOAD_LEN))
                .await
                .map_err(quic_pipe_error)?
                .map(|bytes| bytes.to_vec())),
        }
    }

    /// Reads into the caller's buffer, returning zero at EOF or for an empty buffer.
    ///
    /// # Errors
    ///
    /// Returns an error on reset, flow-control failure, or disconnection.
    pub async fn read_into(&mut self, output: &mut [u8]) -> Result<usize, Error> {
        if output.is_empty() {
            return Ok(0);
        }
        match &mut self.0 {
            Reader::Tcp(reader) => Ok(reader
                .read(|bytes| {
                    let count = bytes.len().min(output.len());
                    let (front, back) = bytes.as_slices();
                    let first = front.len().min(count);
                    output[..first].copy_from_slice(&front[..first]);
                    output[first..count].copy_from_slice(&back[..count - first]);
                    bytes.drain(..count);
                    (count, count)
                })
                .await?
                .unwrap_or(0)),
            #[cfg(feature = "quic")]
            Reader::Quic(stream, signals) => signals
                .run(stream.read_into(output))
                .await
                .map_err(quic_pipe_error),
        }
    }
}

#[cfg(feature = "quic")]
fn quic_pipe_error(error: Error) -> Error {
    if let Error::Io(io) = &error
        // After acceptance a writer reset means the peer abandoned this pipe.
        // Older V5 writers used raw code 1 for the same operation.
        && peer_quic::stream_reset_code(io).is_some_and(|code| {
            code == u64::from(peer_quic::STREAM_ABORT) || code == u64::from(ABANDONED)
        })
    {
        Error::Rejected {
            code: ABANDONED,
            message: String::new(),
        }
    } else {
        error
    }
}

impl Drop for TcpReader {
    fn drop(&mut self) {
        let mut state = crate::lock(&self.buffer.inner);
        state.reader = None;
        state.discarded = Some(state.bytes.len());
        state.bytes = VecDeque::new();
        self.credit_ready.notify_one();
    }
}

impl TcpReader {
    async fn read<T>(
        &mut self,
        mut consume: impl FnMut(&mut VecDeque<u8>) -> (usize, T),
    ) -> Result<Option<T>, Error> {
        std::future::poll_fn(|cx| self.poll_consume(cx, &mut consume)).await
    }

    fn poll_consume<T>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        consume: impl FnOnce(&mut VecDeque<u8>) -> (usize, T),
    ) -> std::task::Poll<Result<Option<T>, Error>> {
        use std::task::Poll::{Pending, Ready};
        if *self.revoked.borrow() || *self.shutdown.borrow() {
            return Ready(Err(Error::Disconnected));
        }
        let mut state = crate::lock(&self.buffer.inner);
        match &state.end {
            ReceiveEnd::Reset(code, message) => {
                return Ready(Err(Error::Rejected {
                    code: *code,
                    message: message.clone(),
                }));
            }
            ReceiveEnd::Disconnected => return Ready(Err(Error::Disconnected)),
            ReceiveEnd::Fin if state.bytes.is_empty() => return Ready(Ok(None)),
            _ => {}
        }
        if state.bytes.is_empty() {
            state.reader = Some(cx.waker().clone());
            return Pending;
        }
        let (count, value) = consume(&mut state.bytes);
        state.consumed += count;
        if state.credit_ready() {
            self.credit_ready.notify_one();
        }
        Ready(Ok(Some(value)))
    }
}

/// The sending half of a pipe.
pub struct PipeWriter(Writer);

enum Writer {
    Tcp(TcpWriter),
    #[cfg(feature = "quic")]
    Quic(peer_quic::SendStream, SessionSignals),
}

struct TcpWriter {
    guard: Arc<Guard>,
    pending: Option<pipe_io::Pending>,
    finishing: bool,
    finished: bool,
    requests: Requests,
    actor_ready: Arc<Notify>,
}

impl PipeWriter {
    /// Sends all bytes, waiting for flow-control credit as necessary.
    ///
    /// If cancelled or interrupted, a prefix may already have been queued.
    ///
    /// # Errors
    ///
    /// Returns an error on reset, a closed write half, or disconnection.
    pub async fn write_all(&mut self, bytes: &[u8]) -> Result<(), Error> {
        match &mut self.0 {
            Writer::Tcp(writer) => writer.write_all(bytes).await,
            #[cfg(feature = "quic")]
            Writer::Quic(stream, signals) => signals
                .run(stream.write_all(bytes))
                .await
                .map_err(quic_pipe_error),
        }
    }

    /// Sends FIN after queued data and keeps the read half open.
    ///
    /// # Errors
    ///
    /// Returns an error if FIN cannot be queued or the session closed.
    pub async fn finish(&mut self) -> Result<(), Error> {
        match &mut self.0 {
            Writer::Tcp(writer) => writer.finish().await,
            #[cfg(feature = "quic")]
            Writer::Quic(stream, signals) => signals
                .run(stream.shutdown())
                .await
                .map_err(quic_pipe_error),
        }
    }
}

impl TcpWriter {
    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), Error> {
        std::future::poll_fn(|cx| self.drain(cx)).await?;
        if self.finished {
            return Err(Error::Disconnected);
        }
        let id = self.guard.id;
        for chunk in bytes.chunks(WRITE_REQUEST_BYTES) {
            let permit = self
                .requests
                .reserve()
                .await
                .map_err(|_| Error::Disconnected)?;
            let blocks = chunk.chunks(MAX_PAYLOAD_LEN).map(<[u8]>::to_vec).collect();
            let (answer, pending) = oneshot::channel();
            permit.send(Request::Write(id, blocks, answer));
            await_actor(pending, &self.actor_ready).await?;
        }
        Ok(())
    }

    async fn finish(&mut self) -> Result<(), Error> {
        std::future::poll_fn(|cx| self.poll_finish(cx)).await
    }
}

enum ReceiveEnd {
    Open,
    Fin,
    Reset(u16, String),
    Disconnected,
}

struct PipeBuffer {
    inner: SyncMutex<ReceiveBuffer>,
}

struct ReceiveBuffer {
    bytes: VecDeque<u8>,
    end: ReceiveEnd,
    consumed: usize,
    discarded: Option<usize>,
    reader: Option<std::task::Waker>,
}

impl ReceiveBuffer {
    fn wake_reader(&mut self) {
        if let Some(reader) = self.reader.take() {
            reader.wake();
        }
    }

    fn credit_ready(&self) -> bool {
        self.consumed != 0
            && (self.consumed >= CREDIT_BATCH
                || self.bytes.is_empty()
                || matches!(self.end, ReceiveEnd::Fin))
    }
}

enum Request {
    Submit(Command, Answer<()>),
    Call(Vec<u8>, Answer<Vec<u8>>, OwnedSemaphorePermit),
    Open(String, Answer<Pipe>),
    Accept(u64, Answer<Pipe>),
    Write(u64, VecDeque<Vec<u8>>, Answer<()>),
}

async fn request<T>(
    requests: &Requests,
    command: impl FnOnce(Answer<T>) -> Request,
) -> Result<T, Error> {
    let (answer, pending) = oneshot::channel();
    requests
        .send(command(answer))
        .await
        .map_err(|_| Error::Disconnected)?;
    pending.await.map_err(|_| Error::Disconnected)?
}

async fn submit(requests: &Requests, command: Command) -> Result<(), Error> {
    request(requests, |answer| Request::Submit(command, answer)).await
}

async fn await_actor<T>(
    pending: oneshot::Receiver<Result<T, Error>>,
    ready: &Notify,
) -> Result<T, Error> {
    let mut request = PendingRequest {
        pending,
        wake: Some(ready),
    };
    let result = (&mut request.pending).await;
    request.wake = None;
    result.map_err(|_| Error::Disconnected)?
}

struct PendingRequest<'a, T> {
    pending: oneshot::Receiver<Result<T, Error>>,
    wake: Option<&'a Notify>,
}

impl<T> Drop for PendingRequest<'_, T> {
    fn drop(&mut self) {
        if let Some(wake) = self.wake {
            // Make the cancellation visible to the actor before waking it.
            self.pending.close();
            wake.notify_one();
        }
    }
}

#[derive(Clone, Copy)]
enum DropKind {
    Call,
    Offer,
    Pipe,
}

struct Guard {
    id: u64,
    kind: DropKind,
    abandonment: mpsc::Sender<(u64, DropKind)>,
    stop: watch::Sender<bool>,
    active: std::sync::atomic::AtomicBool,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.abandon();
    }
}

impl Guard {
    fn abandon(&self) {
        if self
            .active
            .swap(false, std::sync::atomic::Ordering::Relaxed)
            && let Err(mpsc::error::TrySendError::Full(_)) =
                self.abandonment.try_send((self.id, self.kind))
        {
            self.stop.send_replace(true);
        }
    }
}

struct PendingWrite {
    blocks: VecDeque<Vec<u8>>,
    offset: usize,
    answer: Answer<()>,
}

impl PendingWrite {
    fn take_data(&mut self, capacity: usize) -> Option<Vec<u8>> {
        let block = self.blocks.front()?;
        let count = capacity.min(block.len() - self.offset);
        if count == 0 {
            return None;
        }
        if self.offset == 0 && count == block.len() {
            return self.blocks.pop_front();
        }
        let end = self.offset + count;
        let bytes = block[self.offset..end].to_vec();
        if end == block.len() {
            self.blocks.pop_front();
            self.offset = 0;
        } else {
            self.offset = end;
        }
        Some(bytes)
    }
}

struct PipeState {
    buffer: Arc<PipeBuffer>,
    write: Option<PendingWrite>,
    write_ended: bool,
}

impl Drop for PipeState {
    fn drop(&mut self) {
        let mut state = crate::lock(&self.buffer.inner);
        if matches!(state.end, ReceiveEnd::Open) {
            state.end = ReceiveEnd::Disconnected;
            state.bytes = VecDeque::new();
        }
        state.wake_reader();
    }
}

struct Actor {
    current: RouteUpdates,
    pending_event: Option<Event>,
    path_kind: crate::PathKind,
    core: Core,
    calls: HashMap<u64, (Answer<Vec<u8>>, OwnedSemaphorePermit)>,
    opens: HashMap<u64, Answer<Pipe>>,
    pipes: HashMap<u64, PipeState>,
    events: mpsc::Sender<Event>,
    requests: mpsc::WeakSender<Request>,
    abandonment: mpsc::Sender<(u64, DropKind)>,
    stop: watch::Sender<bool>,
    revoked: watch::Receiver<bool>,
    drops: VecDeque<(u64, DropKind)>,
    direct: VecDeque<Frame>,
    ready: Arc<Notify>,
    #[cfg(feature = "quic")]
    paths: Paths,
}

impl Drop for Actor {
    fn drop(&mut self) {
        if *self.revoked.borrow() || *self.stop.borrow() {
            for pipe in self.pipes.values() {
                let mut state = crate::lock(&pipe.buffer.inner);
                state.end = ReceiveEnd::Disconnected;
                state.bytes = VecDeque::new();
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn spawn<T>(
    peer: PeerId,
    role: Role,
    stream: T,
    revoked: watch::Receiver<bool>,
) -> ConnectedPeer
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    spawn_with(
        peer,
        role,
        stream,
        revoked,
        &crate::wireless::SocketRoute::default(),
        false,
        #[cfg(feature = "quic")]
        PathSetup::TcpOnly,
    )
}

pub(crate) fn spawn_with<T>(
    peer: PeerId,
    role: Role,
    stream: T,
    revoked: watch::Receiver<bool>,
    route: &crate::wireless::SocketRoute,
    compact: bool,
    #[cfg(feature = "quic")] setup: PathSetup,
) -> ConnectedPeer
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (requests, request_queue) = mpsc::channel(APPLICATION_QUEUE);
    let (events, event_queue) = mpsc::channel(APPLICATION_QUEUE);
    let (abandonment, abandon_queue) = mpsc::channel(APPLICATION_QUEUE);
    let (closed, closure) = watch::channel(false);
    let reason = Arc::new(OnceLock::new());
    let terminal = reason.clone();
    let (stop, shutdown) = watch::channel(false);
    let revocation = revoked.clone();
    let path_kind = route.path_kind();
    #[cfg(feature = "quic")]
    let paths = Paths::new(
        setup,
        &events,
        SessionLifetime {
            path_kind,
            requests: requests.downgrade(),
            closed: closure.clone(),
            revoked: revoked.clone(),
            shutdown: shutdown.clone(),
        },
    );
    let carrier = Carrier::Tcp;
    #[cfg(feature = "quic")]
    let carrier = if paths.direct() {
        Carrier::Quic
    } else {
        carrier
    };
    let link = route.link(carrier);
    let actor_ready = Arc::new(Notify::new());
    let current = RouteUpdates::default();
    let actor = Actor {
        current: current.clone(),
        pending_event: None,
        path_kind,
        core: Core::with_pipe_limit(link, role, if compact { 4 } else { MAX_PIPES }),
        calls: HashMap::new(),
        opens: HashMap::new(),
        pipes: HashMap::new(),
        events,
        requests: requests.downgrade(),
        abandonment,
        stop: stop.clone(),
        revoked: revoked.clone(),
        drops: VecDeque::new(),
        direct: VecDeque::new(),
        ready: actor_ready.clone(),
        #[cfg(feature = "quic")]
        paths: paths.clone(),
    };
    #[cfg(feature = "quic")]
    let actor_paths = paths.clone();
    tokio::spawn(async move {
        let outcome = {
            let (read, write) = tokio::io::split(stream);
            let (decoded, incoming) = mpsc::channel(INBOUND_QUEUE);
            let (outgoing, to_write) = mpsc::channel(OUTBOUND_QUEUE);
            tokio::select! {
                biased;
                () = stopped(revoked.clone(), shutdown) => {
                    if *revoked.borrow() { CloseReason::Revoked } else { CloseReason::Local }
                }
                result = run_io(read, write, decoded, to_write, actor.run(request_queue, abandon_queue, incoming, outgoing)) => match result {
                    Ok(()) => CloseReason::EndOfStream,
                    Err(error) => CloseReason::Failed(Arc::new(error)),
                },
            }
        };
        let _ = terminal.set(outcome);
        #[cfg(feature = "quic")]
        actor_paths.close();
        closed.send_replace(true);
    });
    let ticket = Arc::new(());
    ConnectedPeer {
        binding: None,
        current,
        route: route.identity(),
        link,
        path_kind,
        peer,
        #[cfg(feature = "quic")]
        paths,
        requests,
        actor_ready,
        events: Arc::new(EventQueue {
            mobility: OnceLock::new(),
            receiver: Mutex::new(event_queue),
            publication: SyncMutex::new(Some(Arc::downgrade(&ticket))),
            created_pin: OnceLock::new(),
        }),
        ticket: Some(ticket),
        call_slots: Arc::new(Semaphore::new(peer_core::MAX_PENDING_CALLS)),
        closed: closure,
        reason,
        revoked: revocation,
        stop,
    }
}

pub(crate) async fn stopped(
    mut revoked: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
) {
    tokio::select! {
        () = cancellation(&mut revoked) => (),
        () = cancellation(&mut shutdown) => (),
    }
}

#[cfg(feature = "quic")]
#[derive(Clone)]
pub(crate) struct SessionLifetime {
    path_kind: crate::PathKind,
    requests: mpsc::WeakSender<Request>,
    pub(crate) revoked: watch::Receiver<bool>,
    pub(crate) shutdown: watch::Receiver<bool>,
    pub(crate) closed: watch::Receiver<bool>,
}

#[cfg(feature = "quic")]
impl SessionLifetime {
    pub(crate) fn live(&self) -> bool {
        !*self.revoked.borrow() && !*self.shutdown.borrow() && !*self.closed.borrow()
    }

    pub(crate) fn retain(&self) -> Option<SessionSignals> {
        Some(SessionSignals {
            lifetime: self.clone(),
            _requests: self.requests.upgrade()?,
        })
    }
}

#[cfg(feature = "quic")]
#[derive(Clone)]
pub(crate) struct SessionSignals {
    lifetime: SessionLifetime,
    _requests: Requests,
}

#[cfg(feature = "quic")]
impl SessionSignals {
    async fn run<T, E: Into<Error>>(
        &mut self,
        operation: impl Future<Output = Result<T, E>>,
    ) -> Result<T, Error> {
        tokio::select! {
            biased;
            () = cancellation(&mut self.lifetime.revoked) => Err(Error::Disconnected),
            () = cancellation(&mut self.lifetime.shutdown) => Err(Error::Disconnected),
            () = cancellation(&mut self.lifetime.closed) => Err(Error::Disconnected),
            result = operation => {
                if self.lifetime.live() {
                    result.map_err(Into::into)
                } else {
                    Err(Error::Disconnected)
                }
            }
        }
    }
}

pub(crate) async fn cancellation(receiver: &mut watch::Receiver<bool>) {
    if receiver.wait_for(|flag| *flag).await.is_err() {
        // A pipe can outlive the original connection handle.
        std::future::pending::<()>().await;
    }
}

impl Actor {
    async fn run(
        mut self,
        mut requests: mpsc::Receiver<Request>,
        mut abandon: mpsc::Receiver<(u64, DropKind)>,
        mut incoming: mpsc::Receiver<Result<Frame, Error>>,
        outgoing: mpsc::Sender<Frame>,
    ) -> Result<(), Error> {
        let mut next = None;
        let mut draining = false;
        let mut prioritise_direct = false;
        let actor_ready = self.ready.clone();
        let events = self.events.clone();
        loop {
            self.flush_deferred();
            self.wake_writers();
            if next.is_none() {
                next = if prioritise_direct {
                    self.direct
                        .pop_front()
                        .or_else(|| self.core.poll_outbound())
                } else {
                    self.core
                        .poll_outbound()
                        .or_else(|| self.direct.pop_front())
                };
                prioritise_direct = !prioritise_direct;
            }
            if draining {
                // EOF can race an automatic response still in direct/core or next.
                let Some(frame) = next.take() else {
                    return Ok(());
                };
                outgoing
                    .send(frame)
                    .await
                    .map_err(|_| Error::Disconnected)?;
                continue;
            }
            tokio::select! {
                permit = outgoing.reserve(), if next.is_some() => {
                    permit.map_err(|_| Error::Disconnected)?.send(next.take().expect("pending outbound frame"));
                }
                // Bound overflow to one decoded event. While it waits,
                // still drive writes, local requests, cancellations and shutdown.
                permit = events.reserve(), if self.pending_event.is_some() => {
                    permit.map_err(|_| Error::Disconnected)?
                        .send(self.pending_event.take().expect("pending event"));
                }
                frame = incoming.recv(), if self.pending_event.is_none() && self.direct.len() < INBOUND_QUEUE => {
                    let Some(frame) = frame else { draining = true; continue };
                    self.deliver_frame(frame?)?;
                }
                () = actor_ready.notified() => {}
                req = requests.recv() => {
                    if let Some(req) = req { self.handle(req); } else { draining = true; }
                }
                item = abandon.recv(), if self.drops.len() < APPLICATION_QUEUE => {
                    if let Some(item) = item {
                        self.drops.push_back(item);
                    }
                }
            }
        }
    }

    fn deliver_frame(&mut self, frame: Frame) -> Result<(), Error> {
        #[cfg(feature = "quic")]
        {
            use peer_proto::MessageType::{Call, Error as ErrorFrame, Notify, Ping, Pong, Reply};
            if self.paths.direct()
                && !matches!(
                    frame.message_type(),
                    Ping | Pong | Call | Reply | Notify | ErrorFrame
                )
            {
                return Err(crate::Error::Protocol("unexpected frame on QUIC control"));
            }
        }
        if let Some(action) = self
            .core
            .handle_one(peer_core::Event::FrameReceived(frame))?
        {
            match action {
                Action::Deliver(event) => self.deliver(event)?,
                Action::SendFrame(frame) => self.direct.push_back(frame),
            }
        }
        Ok(())
    }

    fn command(&mut self, command: Command) -> Result<Option<u64>, Error> {
        Ok(self.core.submit(command)?)
    }

    fn handle(&mut self, request: Request) {
        match request {
            Request::Submit(command, answer) => {
                let fin = match command {
                    Command::Fin(id) => Some(id),
                    _ => None,
                };
                let result = self.command(command).map(|_| ());
                if result.is_ok()
                    && let Some(id) = fin
                {
                    self.finish_pipe(id);
                }
                let _ = answer.send(result);
            }
            Request::Call(payload, answer, slot) if !answer.is_closed() => {
                match self.command(Command::Call(payload)) {
                    Ok(Some(id)) => {
                        self.calls.insert(id, (answer, slot));
                    }
                    result => {
                        let _ = answer.send(Err(command_error(result)));
                    }
                }
            }
            Request::Open(name, answer) if !answer.is_closed() => {
                match self.command(Command::Open(name)) {
                    Ok(Some(id)) => {
                        self.opens.insert(id, answer);
                    }
                    result => {
                        let _ = answer.send(Err(command_error(result)));
                    }
                }
            }
            Request::Call(..) | Request::Open(..) => (),
            Request::Accept(id, answer) => {
                let result = if self.pipes.len() >= MAX_PIPES {
                    Err(SessionError::QuotaExceeded.into())
                } else {
                    self.command(Command::Accept(id))
                        .and_then(|_| self.create_pipe(id))
                };
                let _ = answer.send(result);
            }
            Request::Write(id, blocks, answer) => match self.pipes.get_mut(&id) {
                Some(pipe)
                    if !answer.is_closed()
                        && !pipe.write_ended
                        && pipe
                            .write
                            .as_ref()
                            .is_none_or(|write| write.answer.is_closed()) =>
                {
                    pipe.write = Some(PendingWrite {
                        blocks,
                        offset: 0,
                        answer,
                    });
                }
                _ => {
                    let _ = answer.send(Err(Error::Disconnected));
                }
            },
        }
    }

    fn wake_writers(&mut self) {
        for (&id, pipe) in &mut self.pipes {
            let Some(mut write) = pipe.write.take() else {
                continue;
            };
            if write.answer.is_closed() {
                continue;
            }
            let mut result = Ok(());
            while let Some(bytes) = write.take_data(self.core.pipe_write_capacity(id)) {
                if let Err(error) = self.core.submit(Command::Data { id, bytes }) {
                    result = Err(error.into());
                    break;
                }
            }
            if write.blocks.is_empty() || result.is_err() {
                let _ = write.answer.send(result);
            } else {
                pipe.write = Some(write);
            }
        }
    }

    fn guard(&self, id: u64, kind: DropKind) -> Guard {
        Guard {
            id,
            kind,
            abandonment: self.abandonment.clone(),
            stop: self.stop.clone(),
            active: true.into(),
        }
    }

    fn create_pipe(&mut self, id: u64) -> Result<Pipe, Error> {
        let requests = self.requests.upgrade().ok_or(Error::Disconnected)?;
        if self.pipes.len() >= MAX_PIPES {
            return Err(SessionError::QuotaExceeded.into());
        }
        let buffer = Arc::new(PipeBuffer {
            inner: SyncMutex::new(ReceiveBuffer {
                bytes: VecDeque::new(),
                end: ReceiveEnd::Open,
                consumed: 0,
                discarded: None,
                reader: None,
            }),
        });
        let guard = Arc::new(self.guard(id, DropKind::Pipe));
        self.pipes.insert(
            id,
            PipeState {
                buffer: buffer.clone(),
                write: None,
                write_ended: false,
            },
        );
        Ok(Pipe {
            current: self.current.clone(),
            path_kind: self.path_kind,
            reader: PipeReader(Reader::Tcp(TcpReader {
                _guard: guard.clone(),
                _requests: requests.clone(),
                buffer,
                credit_ready: self.ready.clone(),
                revoked: self.revoked.clone(),
                shutdown: self.stop.subscribe(),
            })),
            writer: PipeWriter(Writer::Tcp(TcpWriter {
                pending: None,
                finishing: false,
                finished: false,
                guard,
                requests,
                actor_ready: self.ready.clone(),
            })),
        })
    }

    fn finish_pipe(&mut self, id: u64) {
        if let Some(pipe) = self.pipes.get_mut(&id) {
            pipe.write_ended = true;
            pipe.write = None;
        }
    }

    fn flush_deferred(&mut self) {
        self.calls
            .retain(|&id, (answer, _)| !answer.is_closed() || !self.core.cancel_queued_call(id));
        self.pipes.retain(|&id, pipe| {
            let mut state = crate::lock(&pipe.buffer.inner);
            let read_ended = matches!(state.end, ReceiveEnd::Fin);
            // An abandoned reader discards bytes without reopening the peer's credit
            // window. Once FIN arrives, account for the discarded bytes to retire the pipe.
            if read_ended && let Some(discarded) = &mut state.discarded {
                state.consumed += std::mem::take(discarded);
            }
            if state.credit_ready() {
                let command = Command::Consume {
                    id,
                    bytes: u32::try_from(state.consumed).expect("bounded consumed bytes"),
                };
                match self.core.submit(command) {
                    Ok(_) => state.consumed = 0,
                    Err(SessionError::QuotaExceeded) => return true,
                    Err(_) => return false,
                }
            }
            !(read_ended && pipe.write_ended && state.bytes.is_empty())
        });

        while let Some(&(id, kind)) = self.drops.front() {
            if !self.abandon(id, kind) {
                break;
            }
            self.drops.pop_front();
        }

        self.opens.retain(|&id, answer| {
            if !answer.is_closed() {
                return true;
            }
            let command = Command::Reset {
                id,
                code: ABANDONED,
                message: "pipe opening abandoned".into(),
            };
            matches!(self.core.submit(command), Err(SessionError::QuotaExceeded))
        });
    }

    fn abandon(&mut self, id: u64, kind: DropKind) -> bool {
        let command = match kind {
            DropKind::Call => Command::Fail {
                id,
                code: ABANDONED,
                message: "call abandoned".into(),
            },
            DropKind::Offer => Command::Reject {
                id,
                code: ABANDONED,
                message: "pipe offer abandoned".into(),
            },
            DropKind::Pipe if self.pipes.contains_key(&id) => Command::Reset {
                id,
                code: ABANDONED,
                message: "pipe abandoned".into(),
            },
            DropKind::Pipe => return true,
        };
        // An already resolved request or stream can race a receiver dropping it.
        if matches!(
            self.command(command),
            Err(Error::Session(SessionError::QuotaExceeded))
        ) {
            return false;
        }
        if matches!(kind, DropKind::Pipe) {
            self.pipes.remove(&id);
        }
        true
    }

    fn queue_event(&mut self, event: Event) -> Result<(), Error> {
        match self.events.try_send(event) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(event)) => {
                self.pending_event = Some(event);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => return Err(Error::Disconnected),
        }
        Ok(())
    }

    fn deliver(&mut self, event: SessionEvent) -> Result<(), Error> {
        match event {
            SessionEvent::Notify(payload) => self.queue_event(Event::Notification(payload))?,
            SessionEvent::Call { id, payload } => {
                let requests = self.requests.upgrade().ok_or(Error::Disconnected)?;
                let call = IncomingCall {
                    payload,
                    requests,
                    guard: self.guard(id, DropKind::Call),
                };
                self.queue_event(Event::Call(call))?;
            }
            SessionEvent::Reply { id, payload } => {
                if let Some((answer, slot)) = self.calls.remove(&id) {
                    drop(slot);
                    let _ = answer.send(Ok(payload));
                }
            }
            SessionEvent::CallFailed { id, code, message } => {
                if let Some((answer, slot)) = self.calls.remove(&id) {
                    drop(slot);
                    let _ = answer.send(Err(Error::Rejected { code, message }));
                }
            }
            SessionEvent::PipeOpen { id, name } => {
                let requests = self.requests.upgrade().ok_or(Error::Disconnected)?;
                let pipe = IncomingPipe {
                    name,
                    offer: Offer::Tcp {
                        requests,
                        guard: self.guard(id, DropKind::Offer),
                    },
                };
                self.queue_event(Event::Pipe(pipe))?;
            }
            SessionEvent::PipeAccepted(id) => {
                // Keep canceled opens in the map until their reset is queued.
                if self
                    .opens
                    .get(&id)
                    .is_some_and(|answer| !answer.is_closed())
                    && let Some(answer) = self.opens.remove(&id)
                {
                    let result = self.create_pipe(id);
                    let _ = answer.send(result);
                }
            }
            SessionEvent::PipeRejected { id, code, message } => {
                if let Some(answer) = self.opens.remove(&id) {
                    let _ = answer.send(Err(Error::Rejected { code, message }));
                }
            }
            SessionEvent::PipeData { id, bytes } => {
                if let Some(pipe) = self.pipes.get_mut(&id) {
                    let mut state = crate::lock(&pipe.buffer.inner);
                    if let Some(discarded) = &mut state.discarded {
                        *discarded += bytes.len();
                        return Ok(());
                    }
                    if bytes.len() > PIPE_WINDOW - state.bytes.len() {
                        return Err(Error::Protocol("pipe receive buffer exceeds its window"));
                    }
                    if state.bytes.is_empty() {
                        // Transfer ownership of the decoded allocation when the ring is empty.
                        state.bytes = bytes.into();
                    } else {
                        state.bytes.extend(bytes);
                    }
                    state.wake_reader();
                }
            }
            SessionEvent::PipeFin(id) => {
                if let Some(pipe) = self.pipes.get_mut(&id) {
                    let mut state = crate::lock(&pipe.buffer.inner);
                    state.end = ReceiveEnd::Fin;
                    state.wake_reader();
                }
            }
            SessionEvent::PipeReset { id, code, message } => {
                if let Some(mut pipe) = self.pipes.remove(&id) {
                    if let Some(write) = pipe.write.take() {
                        let _ = write.answer.send(Err(Error::Rejected {
                            code,
                            message: message.clone(),
                        }));
                    }
                    let mut state = crate::lock(&pipe.buffer.inner);
                    state.end = ReceiveEnd::Reset(code, message);
                    state.bytes = VecDeque::new();
                    state.consumed = 0;
                    state.discarded = None;
                    state.wake_reader();
                } else if let Some(answer) = self.opens.remove(&id) {
                    let _ = answer.send(Err(Error::Rejected { code, message }));
                }
            }
            SessionEvent::Disconnected => return Err(Error::Disconnected),
        }
        Ok(())
    }
}

fn command_error(result: Result<Option<u64>, Error>) -> Error {
    result
        .err()
        .unwrap_or(Error::Protocol("session command did not allocate an ID"))
}

fn check_payload(len: usize) -> Result<(), Error> {
    if len > MAX_PAYLOAD_LEN {
        return Err(peer_proto::FrameError::PayloadTooLarge(len).into());
    }
    Ok(())
}
#[cfg(test)]
mod tests;
