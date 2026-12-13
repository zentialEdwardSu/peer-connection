mod pipe_io;

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex as SyncMutex, OnceLock},
};

use peer_core::{
    Action, Carrier, Command, Core, INITIAL_PIPE_CREDIT, LinkRoute, MAX_PIPES, Role, SessionError,
    SessionEvent,
};
use peer_proto::{Decoder, Frame, MAX_FRAME_LEN, MAX_PAYLOAD_LEN, MessageType};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
};

#[cfg(feature = "quic")]
use crate::transport::multipath::{PathSetup, Paths};
use crate::{Error, PeerId};

const APPLICATION_QUEUE: usize = 64;
const INBOUND_QUEUE: usize = 8;
const OUTBOUND_QUEUE: usize = 4;
const WRITE_BATCH_BYTES: usize = 128 * 1024;
const WRITE_REQUEST_BYTES: usize = 4 * MAX_PAYLOAD_LEN;
const ABANDONED: u16 = 1;
const PIPE_WINDOW: usize = INITIAL_PIPE_CREDIT as usize;
const CREDIT_BATCH: usize = 32 * 1024;

type Answer<T> = oneshot::Sender<Result<T, Error>>;
type Requests = mpsc::Sender<Request>;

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

/// An authenticated peer on a V5 connection.
#[derive(Clone)]
pub struct ConnectedPeer {
    pub(crate) route: crate::wireless::RouteIdentity,
    link: LinkRoute,
    path_kind: crate::PathKind,
    peer: PeerId,
    #[cfg(feature = "quic")]
    paths: Paths,
    requests: Requests,
    call_slots: Arc<Semaphore>,
    actor_ready: Arc<Notify>,
    events: Arc<Mutex<mpsc::Receiver<Event>>>,
    closed: watch::Receiver<bool>,
    reason: Arc<OnceLock<CloseReason>>,
    revoked: watch::Receiver<bool>,
    stop: watch::Sender<bool>,
}

impl ConnectedPeer {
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
        self.link
    }

    /// Kind of local interface carrying session control.
    #[must_use]
    pub fn path_kind(&self) -> crate::PathKind {
        self.path_kind
    }

    /// Returns whether new pipes currently have a live QUIC path.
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

    /// Returns socket buffer and backend diagnostics for the live QUIC connection.
    #[cfg(feature = "quic")]
    #[must_use]
    pub fn quic_udp_report(&self) -> Option<peer_quic::UdpReport> {
        self.paths
            .preferred()
            .map(|connection| connection.udp_report())
    }

    /// Returns endpoint-wide UDP receive counters for the live QUIC connection.
    #[cfg(feature = "quic")]
    #[must_use]
    pub fn quic_udp_receive_stats(&self) -> Option<peer_quic::UdpReceiveStats> {
        self.paths
            .preferred()
            .map(|connection| connection.udp_receive_stats())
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
            event = async { self.events.lock().await.recv().await } => {
                if *revoked.borrow() || *shutdown.borrow() { None } else { event }
            }
        }
    }

    /// Closes this connection and all its in-progress operations.
    pub fn close(&self) {
        self.stop.send_replace(true);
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
    path_kind: crate::PathKind,
    reader: PipeReader,
    writer: PipeWriter,
}

impl Pipe {
    #[cfg(feature = "quic")]
    fn native(stream: peer_quic::Stream, signals: SessionSignals) -> Self {
        let (recv, send) = stream.into_parts();
        Self {
            path_kind: signals.lifetime.path_kind,
            reader: PipeReader(Reader::Quic(recv, signals.clone())),
            writer: PipeWriter(Writer::Quic(send, signals)),
        }
    }

    /// Kind of local interface carrying this pipe.
    #[must_use]
    pub fn path_kind(&self) -> crate::PathKind {
        self.path_kind
    }

    /// Returns the carrier on which this pipe was opened.
    #[must_use]
    pub fn carrier(&self) -> Carrier {
        match self.reader.0 {
            Reader::Tcp(_) => Carrier::Tcp,
            #[cfg(feature = "quic")]
            Reader::Quic(..) => Carrier::Quic,
        }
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
        && peer_quic::stream_reset_code(io) == Some(u64::from(ABANDONED))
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
        let mut state = self.buffer.inner.lock().expect("pipe buffer lock");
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
        let mut state = self.buffer.inner.lock().expect("pipe buffer lock");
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
        let mut state = self.buffer.inner.lock().expect("pipe buffer lock");
        if matches!(state.end, ReceiveEnd::Open) {
            state.end = ReceiveEnd::Disconnected;
            state.bytes = VecDeque::new();
        }
        state.wake_reader();
    }
}

struct Actor {
    pending_notification: Option<Event>,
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
                let mut state = pipe.buffer.inner.lock().expect("pipe buffer lock");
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
    let actor = Actor {
        pending_notification: None,
        path_kind,
        core: Core::new_with_link(link, role),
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
    ConnectedPeer {
        route: route.identity(),
        link,
        path_kind,
        peer,
        #[cfg(feature = "quic")]
        paths,
        requests,
        actor_ready,
        events: Arc::new(Mutex::new(event_queue)),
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

async fn run_io(
    read: impl AsyncRead + Unpin,
    write: impl AsyncWrite + Unpin,
    decoded: mpsc::Sender<Result<Frame, Error>>,
    to_write: mpsc::Receiver<Frame>,
    actor: impl Future<Output = Result<(), Error>>,
) -> Result<(), Error> {
    tokio::select! {
        result = actor => result,
        result = write_frames(write, to_write) => result,
        () = read_frames(read, decoded) => unreachable!(),
    }
}

async fn read_frames(stream: impl AsyncRead + Unpin, incoming: mpsc::Sender<Result<Frame, Error>>) {
    if let Err(error) = decode_frames(stream, &incoming).await {
        let _ = incoming.send(Err(error)).await;
    }
    // Dropping the sender lets the actor drain the final decoded frames.
    drop(incoming);
    std::future::pending::<()>().await;
}

async fn decode_frames(
    mut stream: impl AsyncRead + Unpin,
    incoming: &mpsc::Sender<Result<Frame, Error>>,
) -> Result<(), Error> {
    let mut decoder = Decoder::new();
    let mut buffer = vec![0_u8; 32 * 1024];
    loop {
        let n = stream.read(&mut buffer).await?;
        if n == 0 {
            decoder.finish()?;
            return Ok(());
        }
        let mut remaining = &buffer[..n];
        while !remaining.is_empty() {
            if let Some(frame) = decoder.decode(&mut remaining)? {
                incoming
                    .send(Ok(frame))
                    .await
                    .map_err(|_| Error::Disconnected)?;
            }
        }
    }
}

async fn write_frames(
    mut stream: impl AsyncWrite + Unpin,
    mut outgoing: mpsc::Receiver<Frame>,
) -> Result<(), Error> {
    let mut bytes = Vec::with_capacity(WRITE_BATCH_BYTES);
    let mut next = None;
    loop {
        let frame = if let Some(frame) = next.take() {
            frame
        } else if let Some(frame) = outgoing.recv().await {
            frame
        } else {
            return Ok(());
        };
        let mut bulk = frame.message_type() == MessageType::PipeData;
        frame.encode_into(&mut bytes);
        while bulk && bytes.len() < WRITE_BATCH_BYTES {
            let Ok(frame) = outgoing.try_recv() else {
                break;
            };
            let frame_len = MAX_FRAME_LEN - MAX_PAYLOAD_LEN + frame.payload().len();
            if bytes.len() + frame_len > WRITE_BATCH_BYTES {
                next = Some(frame);
                break;
            }
            bulk = frame.message_type() == MessageType::PipeData;
            frame.encode_into(&mut bytes);
        }
        stream.write_all(&bytes).await?;
        stream.flush().await?;
        bytes.clear();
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
            tokio::select! {
                permit = outgoing.reserve(), if next.is_some() => {
                    permit.map_err(|_| Error::Disconnected)?.send(next.take().expect("pending outbound frame"));
                }
                // Bound overflow to one decoded notification. While it waits,
                // still drive writes, local requests, cancellations and shutdown.
                permit = events.reserve(), if self.pending_notification.is_some() => {
                    permit.map_err(|_| Error::Disconnected)?
                        .send(self.pending_notification.take().expect("pending notification"));
                }
                frame = incoming.recv(), if self.pending_notification.is_none() && self.direct.len() < INBOUND_QUEUE => {
                    let Some(frame) = frame else { return Ok(()) };
                    self.deliver_frame(frame?)?;
                }
                () = actor_ready.notified() => {}
                req = requests.recv() => {
                    self.handle(req.ok_or(Error::Disconnected)?);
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
            let mut state = pipe.buffer.inner.lock().expect("pipe buffer lock");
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

    fn deliver_notification(&mut self, payload: Vec<u8>) -> Result<(), Error> {
        match self.events.try_send(Event::Notification(payload)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(event)) => {
                self.pending_notification = Some(event);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => return Err(Error::Disconnected),
        }
        Ok(())
    }

    fn deliver(&mut self, event: SessionEvent) -> Result<(), Error> {
        match event {
            SessionEvent::Notify(payload) => self.deliver_notification(payload)?,
            SessionEvent::Call { id, payload } => {
                let requests = self.requests.upgrade().ok_or(Error::Disconnected)?;
                let call = IncomingCall {
                    payload,
                    requests,
                    guard: self.guard(id, DropKind::Call),
                };
                let _ = self.events.try_send(Event::Call(call));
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
                let _ = self.events.try_send(Event::Pipe(pipe));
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
                    let mut state = pipe.buffer.inner.lock().expect("pipe buffer lock");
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
                        if state.bytes.capacity() - state.bytes.len() < bytes.len() {
                            let additional = PIPE_WINDOW - state.bytes.len();
                            state.bytes.reserve_exact(additional);
                        }
                        state.bytes.extend(bytes);
                    }
                    state.wake_reader();
                }
            }
            SessionEvent::PipeFin(id) => {
                if let Some(pipe) = self.pipes.get_mut(&id) {
                    let mut state = pipe.buffer.inner.lock().expect("pipe buffer lock");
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
                    let mut state = pipe.buffer.inner.lock().expect("pipe buffer lock");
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
mod tests {
    use std::{
        pin::Pin,
        task::{Context, Poll},
        time::Duration,
    };

    use peer_proto::MessageType;
    use tokio::{
        io::{DuplexStream, duplex},
        time::timeout,
    };

    use super::*;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    fn tcp_reader(pipe: &PipeReader) -> &TcpReader {
        match &pipe.0 {
            Reader::Tcp(reader) => reader,
            #[cfg(feature = "quic")]
            Reader::Quic(..) => panic!("expected loopback TCP pipe"),
        }
    }

    fn buffered_state(pipe: &Pipe) -> (usize, bool) {
        let state = tcp_reader(&pipe.reader).buffer.inner.lock().unwrap();
        (state.bytes.len(), matches!(state.end, ReceiveEnd::Fin))
    }

    fn loopback() -> (ConnectedPeer, ConnectedPeer) {
        let (first, second) = duplex(4096);
        let (_, first_revoked) = watch::channel(false);
        let (_, second_revoked) = watch::channel(false);
        (
            spawn([1; 32], Role::Client, first, first_revoked),
            spawn([2; 32], Role::Server, second, second_revoked),
        )
    }

    async fn read_frame(remote: &mut DuplexStream) -> Frame {
        let length = remote.read_u32().await.unwrap();
        let mut encoded = length.to_be_bytes().to_vec();
        encoded.resize(4 + usize::try_from(length).unwrap(), 0);
        remote.read_exact(&mut encoded[4..]).await.unwrap();
        Decoder::new()
            .decode(&mut encoded.as_slice())
            .unwrap()
            .unwrap()
    }

    async fn accept_tcp_pipe(remote: &mut DuplexStream, local: &ConnectedPeer) -> Pipe {
        let open = Frame::new(MessageType::PipeOpen, 1, b"test".to_vec()).unwrap();
        remote.write_all(&open.encode()).await.unwrap();
        let Some(Event::Pipe(offer)) = local.next_event().await else {
            panic!("expected TCP offer");
        };
        let pipe = offer.accept().await.unwrap();
        assert_eq!(
            read_frame(remote).await.message_type(),
            MessageType::PipeAccept
        );
        pipe
    }

    #[tokio::test]
    async fn tcp_credit_returns_at_32_kib_or_on_drain() {
        timeout(TEST_TIMEOUT, async {
            let (stream, mut remote) = duplex(4096);
            let (_, revoked) = watch::channel(false);
            let local = spawn([1; 32], Role::Server, stream, revoked);
            let mut pipe = accept_tcp_pipe(&mut remote, &local).await;
            let data = Frame::new(MessageType::PipeData, 1, vec![7; 32 * 1024 + 3]).unwrap();
            remote.write_all(&data.encode()).await.unwrap();

            let mut output = vec![0; 32 * 1024 - 1];
            assert_eq!(pipe.read_into(&mut output).await.unwrap(), output.len());
            let ping = Frame::new(MessageType::Ping, 2, Vec::new()).unwrap();
            remote.write_all(&ping.encode()).await.unwrap();
            assert_eq!(
                read_frame(&mut remote).await.message_type(),
                MessageType::Pong
            );

            assert_eq!(pipe.read_into(&mut output[..1]).await.unwrap(), 1);
            assert_eq!(read_frame(&mut remote).await.pipe_credit(), Some(32 * 1024));
            assert_eq!(pipe.read_into(&mut output).await.unwrap(), 3);
            assert_eq!(read_frame(&mut remote).await.pipe_credit(), Some(3));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn drained_tcp_credit_retries_after_the_control_queue_fills() {
        timeout(TEST_TIMEOUT, async {
            let (stream, mut remote) = duplex(4096);
            let (_, revoked) = watch::channel(false);
            let local = spawn([1; 32], Role::Server, stream, revoked);
            let mut pipe = accept_tcp_pipe(&mut remote, &local).await;

            let mut queued = 0;
            loop {
                match local.notify(vec![0; 8192]).await {
                    Ok(()) => queued += 1,
                    Err(Error::Session(SessionError::QuotaExceeded)) => break,
                    Err(error) => panic!("unexpected notification error: {error}"),
                }
            }
            assert!(queued >= peer_core::MAX_QUEUED_CONTROLS);
            let data = Frame::new(MessageType::PipeData, 1, vec![7]).unwrap();
            remote.write_all(&data.encode()).await.unwrap();
            assert_eq!(pipe.read_chunk().await.unwrap().unwrap(), [7]);
            for _ in 0..queued {
                assert_eq!(
                    read_frame(&mut remote).await.message_type(),
                    MessageType::Notify
                );
            }
            assert_eq!(read_frame(&mut remote).await.pipe_credit(), Some(1));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn partial_tcp_credit_preserves_bytes_through_tiny_grants_and_fin() {
        timeout(TEST_TIMEOUT, async {
            let (stream, mut remote) = duplex(4096);
            let (_, revoked) = watch::channel(false);
            let local = spawn([1; 32], Role::Server, stream, revoked);
            let mut pipe = accept_tcp_pipe(&mut remote, &local).await;
            let payload = (0..251_u8)
                .cycle()
                .take(512 * 1024 + 19)
                .collect::<Vec<_>>();
            let ((), ()) = tokio::join!(
                async {
                    pipe.write_all(&payload).await.unwrap();
                    pipe.finish().await.unwrap();
                },
                async {
                    let mut offset = 0;
                    while offset < 512 * 1024 {
                        let frame = read_frame(&mut remote).await;
                        assert_eq!(frame.message_type(), MessageType::PipeData);
                        let end = offset + frame.payload().len();
                        assert_eq!(frame.payload(), &payload[offset..end]);
                        offset = end;
                    }
                    assert_eq!(offset, 512 * 1024);
                    for count in [1_u32, 2, 1, 3, 12] {
                        let credit =
                            Frame::new(MessageType::PipeCredit, 1, count.to_be_bytes().to_vec())
                                .unwrap();
                        remote.write_all(&credit.encode()).await.unwrap();
                        let frame = read_frame(&mut remote).await;
                        assert_eq!(frame.message_type(), MessageType::PipeData);
                        let end = offset + count as usize;
                        assert_eq!(frame.payload(), &payload[offset..end]);
                        offset = end;
                    }
                    assert_eq!(offset, payload.len());
                    assert_eq!(
                        read_frame(&mut remote).await.message_type(),
                        MessageType::PipeFin
                    );
                },
            );
        })
        .await
        .unwrap();
    }

    #[derive(Default)]
    struct FlushRecorder {
        pending: Vec<u8>,
        flushed: Vec<Vec<u8>>,
    }

    impl AsyncWrite for FlushRecorder {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.pending.extend_from_slice(bytes);
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            let bytes = std::mem::take(&mut self.pending);
            self.flushed.push(bytes);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn tcp_writer_flushes_at_batch_limit_and_after_each_non_data_frame() {
        let data = Frame::new(MessageType::PipeData, 1, vec![5; MAX_PAYLOAD_LEN]).unwrap();
        let small = Frame::new(MessageType::PipeData, 1, vec![6]).unwrap();
        let credit = Frame::new(MessageType::PipeCredit, 1, 1_u32.to_be_bytes().to_vec()).unwrap();
        let fin = Frame::new(MessageType::PipeFin, 1, Vec::new()).unwrap();
        let ping = Frame::new(MessageType::Ping, 2, Vec::new()).unwrap();
        let other_data = Frame::new(MessageType::PipeData, 3, vec![7]).unwrap();
        let groups = [
            vec![&small, &data],
            vec![&data, &data],
            vec![&small, &credit],
            vec![&small, &fin],
            vec![&ping],
            vec![&other_data],
        ];
        let (outgoing, queued) = mpsc::channel(16);
        for frame in groups.iter().flatten() {
            outgoing.try_send((*frame).clone()).unwrap();
        }
        drop(outgoing);
        let mut stream = FlushRecorder::default();
        write_frames(&mut stream, queued).await.unwrap();
        let expected = groups.map(|frames| {
            frames
                .into_iter()
                .flat_map(Frame::encode)
                .collect::<Vec<_>>()
        });
        assert_eq!(stream.flushed, expected);
        assert_eq!(stream.flushed[1].len(), 128 * 1024);
        assert_eq!(stream.pending, []);
    }

    #[tokio::test]
    async fn canceled_tcp_open_resets_a_silent_peer_and_reclaims_the_slot() {
        timeout(TEST_TIMEOUT, async {
            let (stream, mut remote) = duplex(4096);
            let (_, revoked) = watch::channel(false);
            let local = spawn([1; 32], Role::Client, stream, revoked);
            for _ in 0..MAX_PIPES * 2 {
                let mut opening = Box::pin(local.open_pipe("abandoned"));
                let open = tokio::select! {
                    _ = &mut opening => panic!("silent peer cannot resolve PipeOpen"),
                    frame = read_frame(&mut remote) => frame,
                };
                assert_eq!(open.message_type(), MessageType::PipeOpen);
                drop(opening);

                // Only the cancellation wakes the actor. The peer hasn't sent a frame.
                let reset = read_frame(&mut remote).await;
                assert_eq!(reset.message_type(), MessageType::PipeReset);
                assert_eq!(reset.request_id(), open.request_id());
                assert_eq!(reset.status().unwrap().0, ABANDONED);

                // An acceptance already in flight can arrive after the matching reset.
                let late = Frame::new(MessageType::PipeAccept, open.request_id(), vec![]).unwrap();
                remote.write_all(&late.encode()).await.unwrap();
            }
            let mut opening = Box::pin(local.open_pipe("live"));
            let open = tokio::select! {
                _ = &mut opening => panic!("unexpected completion before PipeAccept"),
                frame = read_frame(&mut remote) => frame,
            };
            assert_eq!(open.message_type(), MessageType::PipeOpen);
            let accept = Frame::new(MessageType::PipeAccept, open.request_id(), vec![]).unwrap();
            remote.write_all(&accept.encode()).await.unwrap();
            assert_eq!(opening.await.unwrap().carrier(), Carrier::Tcp);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn canceled_tcp_open_retries_reset_after_the_control_queue_drains() {
        timeout(TEST_TIMEOUT, async {
            let (stream, mut remote) = duplex(4096);
            let (_, revoked) = watch::channel(false);
            let local = spawn([1; 32], Role::Client, stream, revoked);
            let mut opening = Box::pin(local.open_pipe("blocked"));
            let open = tokio::select! {
                _ = &mut opening => panic!("silent peer cannot resolve PipeOpen"),
                frame = read_frame(&mut remote) => frame,
            };
            assert_eq!(open.message_type(), MessageType::PipeOpen);

            // Stop reading until the writer, outbound channel and Core control queue fill.
            let mut queued = 0;
            loop {
                match local.notify(vec![42; 8192]).await {
                    Ok(()) => queued += 1,
                    Err(Error::Session(SessionError::QuotaExceeded)) => break,
                    Err(error) => panic!("unexpected notification error: {error}"),
                }
            }
            assert!(queued >= peer_core::MAX_QUEUED_CONTROLS);
            drop(opening);

            // The late acceptance must not lose the reset while the control queue is full.
            let mut frames = Frame::new(MessageType::PipeAccept, open.request_id(), vec![])
                .unwrap()
                .encode();
            Frame::new(MessageType::Notify, 0, vec![1])
                .unwrap()
                .encode_into(&mut frames);
            remote.write_all(&frames).await.unwrap();
            assert!(
                matches!(local.next_event().await, Some(Event::Notification(bytes)) if bytes == [1])
            );

            for _ in 0..queued {
                assert_eq!(
                    read_frame(&mut remote).await.message_type(),
                    MessageType::Notify
                );
            }
            let reset = read_frame(&mut remote).await;
            assert_eq!(reset.message_type(), MessageType::PipeReset);
            assert_eq!(reset.request_id(), open.request_id());
            assert_eq!(reset.status().unwrap().0, ABANDONED);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn close_reasons_survive_all_peer_clones() {
        timeout(TEST_TIMEOUT, async {
            for truncated in [false, true] {
                let (stream, mut remote) = duplex(4096);
                let (_, revoked) = watch::channel(false);
                let local = spawn([1; 32], Role::Server, stream, revoked);
                if truncated {
                    remote.write_all(&[0, 0]).await.unwrap();
                }
                remote.shutdown().await.unwrap();
                local.wait_closed().await;
                match local.clone().close_reason().unwrap() {
                    CloseReason::Failed(error) if truncated => {
                        assert!(matches!(**error, Error::Frame(_)));
                    }
                    CloseReason::EndOfStream if !truncated => (),
                    other => panic!("unexpected close reason: {other:?}"),
                }
            }
            let (local, _remote) = loopback();
            local.close();
            local.wait_closed().await;
            assert!(matches!(local.close_reason(), Some(CloseReason::Local)));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn sends_pong_and_drains_a_final_frame_on_eof() {
        timeout(TEST_TIMEOUT, async {
            let (stream, mut remote) = duplex(4096);
            let (_, revoked) = watch::channel(false);
            let local = spawn([1; 32], Role::Server, stream, revoked);
            let ping = Frame::new(MessageType::Ping, 42, vec![2, 3])
                .unwrap()
                .encode();
            remote.write_all(&ping).await.unwrap();
            let expected = Frame::new(MessageType::Pong, 42, vec![2, 3])
                .unwrap()
                .encode();
            let mut output = vec![0; expected.len()];
            remote.read_exact(&mut output).await.unwrap();
            assert_eq!(output, expected);

            let last = Frame::new(MessageType::Notify, 0, vec![4])
                .unwrap()
                .encode();
            remote.write_all(&last).await.unwrap();
            remote.shutdown().await.unwrap();
            let Some(Event::Notification(event)) = local.next_event().await else {
                panic!("the session dropped its final message");
            };
            assert_eq!(event, vec![4]);
            assert!(local.next_event().await.is_none());
            local.wait_closed().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reclaims_pipe_slots_after_fin_has_arrived_before_read() {
        timeout(TEST_TIMEOUT, async {
            let (client, server) = loopback();
            for _ in 0..(peer_core::MAX_PIPES * 2) {
                let (client, server) = tokio::join!(client.open_pipe("sequential"), async {
                    let Some(Event::Pipe(offer)) = server.next_event().await else {
                        panic!("expected a pipe offer");
                    };
                    offer.accept().await
                });
                let mut client = client.unwrap();
                let mut server = server.unwrap();
                client.write_all(b"request").await.unwrap();
                client.finish().await.unwrap();
                server.write_all(b"response").await.unwrap();
                server.finish().await.unwrap();
                while !buffered_state(&client).1 || !buffered_state(&server).1 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(client.read_chunk().await.unwrap().unwrap(), b"response");
                assert!(client.read_chunk().await.unwrap().is_none());
                assert_eq!(server.read_chunk().await.unwrap().unwrap(), b"request");
                assert!(server.read_chunk().await.unwrap().is_none());
            }
        })
        .await
        .unwrap();
    }

    async fn open_pair(client: &ConnectedPeer, server: &ConnectedPeer) -> (Pipe, Pipe) {
        let (open, accepted) = tokio::join!(client.open_pipe("test"), async {
            let Some(Event::Pipe(offer)) = server.next_event().await else {
                panic!("expected a pipe offer");
            };
            offer.accept().await
        });
        (open.unwrap(), accepted.unwrap())
    }

    #[tokio::test]
    async fn reset_reclaims_backlog_while_stale_readers_live() {
        timeout(TEST_TIMEOUT, async {
            let (client, server) = loopback();
            let mut retired = Vec::new();
            for _ in 0..MAX_PIPES * 2 {
                let (mut sender, receiver) = open_pair(&client, &server).await;
                sender.write_all(&vec![42; PIPE_WINDOW]).await.unwrap();
                while buffered_state(&receiver).0 < PIPE_WINDOW {
                    tokio::task::yield_now().await;
                }
                drop(sender);
                let reader = tcp_reader(&receiver.reader);
                loop {
                    {
                        let state = reader.buffer.inner.lock().unwrap();
                        if matches!(state.end, ReceiveEnd::Reset(..)) {
                            assert_eq!(state.bytes.capacity(), 0);
                            break;
                        }
                    }
                    tokio::task::yield_now().await;
                }
                retired.push(receiver);
            }
            for reader in &mut retired {
                assert!(matches!(
                    reader.read_chunk().await,
                    Err(Error::Rejected {
                        code: ABANDONED,
                        ..
                    })
                ));
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn unread_fin_counts_towards_quota_and_partial_reads_return_credit() {
        timeout(TEST_TIMEOUT, async {
            let (client, server) = loopback();
            let mut undrained = Vec::new();
            for _ in 0..MAX_PIPES {
                let (mut sender, mut receiver) = open_pair(&client, &server).await;
                sender.write_all(b"tail").await.unwrap();
                sender.finish().await.unwrap();
                receiver.finish().await.unwrap();
                while !buffered_state(&receiver).1 || !buffered_state(&sender).1 {
                    tokio::task::yield_now().await;
                }
                undrained.push((sender, receiver));
            }
            assert!(matches!(
                server.open_pipe("extra").await,
                Err(Error::Session(SessionError::QuotaExceeded))
            ));
            for (_, receiver) in &mut undrained {
                let mut bytes = [0; 4];
                assert_eq!(receiver.read_into(&mut bytes[..2]).await.unwrap(), 2);
                assert_eq!(receiver.read_into(&mut bytes[2..]).await.unwrap(), 2);
                assert_eq!(&bytes, b"tail");
                assert_eq!(receiver.read_into(&mut bytes).await.unwrap(), 0);
            }
            let (mut sender, mut receiver) = open_pair(&client, &server).await;
            let payload = vec![0x5a; PIPE_WINDOW * 4 + 3];
            let ((), ()) = tokio::join!(
                async {
                    sender.write_all(&payload).await.unwrap();
                    sender.finish().await.unwrap();
                },
                async {
                    let mut bytes = [0; 511];
                    let mut total = 0;
                    loop {
                        let count = receiver.read_into(&mut bytes).await.unwrap();
                        if count == 0 {
                            break;
                        }
                        assert_eq!(&bytes[..count], &payload[total..total + count]);
                        total += count;
                    }
                    assert_eq!(total, payload.len());
                }
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn abandoned_reader_discards_without_holding_the_finished_pipe_slot() {
        timeout(TEST_TIMEOUT, async {
            let (client, server) = loopback();
            let mut writers = Vec::new();
            for _ in 0..MAX_PIPES * 2 {
                let (mut sender, receiver) = open_pair(&client, &server).await;
                sender.write_all(&vec![42; PIPE_WINDOW]).await.unwrap();
                while buffered_state(&receiver).0 != PIPE_WINDOW {
                    tokio::task::yield_now().await;
                }
                let (reader, mut writer) = receiver.split();
                let buffer = tcp_reader(&reader).buffer.clone();
                drop(reader);
                assert_eq!(buffer.inner.lock().unwrap().bytes.capacity(), 0);
                sender.finish().await.unwrap();
                writer.finish().await.unwrap();
                assert!(sender.read_chunk().await.unwrap().is_none());
                writers.push(writer);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn blocked_write_does_not_starve_rpc_and_cancel_leaves_only_its_admitted_prefix() {
        timeout(TEST_TIMEOUT, async {
            let (client, server) = loopback();
            let (mut sender, mut receiver) = open_pair(&client, &server).await;
            let payload = vec![42; PIPE_WINDOW * 2];
            {
                let writing = sender.write_all(&payload);
                tokio::pin!(writing);
                tokio::select! {
                    result = &mut writing => panic!("write completed without credit: {result:?}"),
                    () = async {
                        while buffered_state(&receiver).0 < PIPE_WINDOW {
                            tokio::task::yield_now().await;
                        }
                        let (reply, ()) = tokio::join!(client.call(b"rpc".to_vec()), async {
                            let Some(Event::Call(call)) = server.next_event().await else {
                                panic!("expected the call while the pipe is blocked");
                            };
                            assert_eq!(call.payload(), b"rpc");
                            call.reply(b"reply".to_vec()).await.unwrap();
                        });
                        assert_eq!(reply.unwrap(), b"reply");
                    } => {}
                }
            }
            let ((), ()) = tokio::join!(
                async {
                    sender.write_all(b"replacement").await.unwrap();
                    sender.finish().await.unwrap();
                },
                async {
                    let mut actual = Vec::new();
                    while let Some(bytes) = receiver.read_chunk().await.unwrap() {
                        actual.extend_from_slice(&bytes);
                    }
                    assert_eq!(&actual[..PIPE_WINDOW], &payload[..PIPE_WINDOW]);
                    assert_eq!(&actual[PIPE_WINDOW..], b"replacement");
                }
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn fin_can_drain_after_connection_eof_and_reset_can_discard_it() {
        timeout(TEST_TIMEOUT, async {
            for reset in [false, true] {
                let (stream, mut remote) = duplex(4096);
                let (_, revoked) = watch::channel(false);
                let local = spawn([1; 32], Role::Server, stream, revoked);
                let open = Frame::new(MessageType::PipeOpen, 1, b"test".to_vec()).unwrap();
                remote.write_all(&open.encode()).await.unwrap();
                let Some(Event::Pipe(offer)) = local.next_event().await else {
                    panic!("expected TCP offer");
                };
                let mut pipe = offer.accept().await.unwrap();
                let mut accept = [0; 16];
                remote.read_exact(&mut accept).await.unwrap();
                let data = Frame::new(MessageType::PipeData, 1, b"tail".to_vec()).unwrap();
                let fin = Frame::new(MessageType::PipeFin, 1, Vec::new()).unwrap();
                let mut encoded = data.encode();
                fin.encode_into(&mut encoded);
                if reset {
                    Frame::new(MessageType::PipeReset, 1, ABANDONED.to_be_bytes().to_vec())
                        .unwrap()
                        .encode_into(&mut encoded);
                }
                remote.write_all(&encoded).await.unwrap();
                remote.shutdown().await.unwrap();
                local.wait_closed().await;
                if reset {
                    assert!(matches!(
                        pipe.read_chunk().await,
                        Err(Error::Rejected {
                            code: ABANDONED,
                            ..
                        })
                    ));
                    assert_eq!(buffered_state(&pipe).0, 0);
                } else {
                    assert_eq!(pipe.read_chunk().await.unwrap().unwrap(), b"tail");
                    assert!(pipe.read_chunk().await.unwrap().is_none());
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn local_revocation_suppresses_already_buffered_events() {
        timeout(TEST_TIMEOUT, async {
            let (stream, mut remote) = duplex(4096);
            let (cancel, revoked) = watch::channel(false);
            let local = spawn([1; 32], Role::Server, stream, revoked);
            let message = Frame::new(MessageType::Notify, 0, vec![4])
                .unwrap()
                .encode();
            remote.write_all(&message).await.unwrap();
            let ping = Frame::new(MessageType::Ping, 7, vec![]).unwrap().encode();
            remote.write_all(&ping).await.unwrap();
            let mut response = [0; 16];
            remote.read_exact(&mut response).await.unwrap();
            cancel.send_replace(true);
            assert!(local.next_event().await.is_none());
            local.wait_closed().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn local_revocation_suppresses_already_buffered_pipe_data() {
        timeout(TEST_TIMEOUT, async {
            let (local_stream, remote_stream) = duplex(4096);
            let (cancel, revoked) = watch::channel(false);
            let (_, remote_revoked) = watch::channel(false);
            let local = spawn([1; 32], Role::Server, local_stream, revoked);
            let remote = spawn([2; 32], Role::Client, remote_stream, remote_revoked);
            let (remote, local) = tokio::join!(remote.open_pipe("revocation"), async {
                let Some(Event::Pipe(offer)) = local.next_event().await else {
                    panic!("expected a pipe offer");
                };
                offer.accept().await
            });
            let mut local = local.unwrap();
            let mut remote = remote.unwrap();
            remote.write_all(b"queued bytes").await.unwrap();
            while buffered_state(&local).0 == 0 {
                tokio::task::yield_now().await;
            }
            cancel.send_replace(true);
            assert!(matches!(local.read_chunk().await, Err(Error::Disconnected)));
        })
        .await
        .unwrap();
    }
}
