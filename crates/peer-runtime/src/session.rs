use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::Instant,
};

use peer_core::{Action, Carrier, Command, Core, LinkRoute, Role, SessionError, SessionEvent};
use peer_proto::{Decoder, Frame, MAX_PAYLOAD_LEN};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
};

#[cfg(feature = "quic")]
use crate::transport::multipath::{PathSetup, Paths};
use crate::{Error, PeerId};

const APPLICATION_QUEUE: usize = 64;
const INBOUND_QUEUE: usize = 8;
const OUTBOUND_QUEUE: usize = 2;
const ABANDONED: u16 = 1;
const BUFFERED_PIPE_BYTES: usize = 8 * 1024 * 1024;

type Answer<T> = oneshot::Sender<Result<T, Error>>;
type Requests = mpsc::Sender<Request>;

/// An authenticated peer on a V5 connection.
#[derive(Clone)]
pub struct ConnectedPeer {
    link: LinkRoute,
    peer: PeerId,
    #[cfg(feature = "quic")]
    paths: Arc<Paths>,
    requests: Requests,
    events: Arc<Mutex<mpsc::Receiver<Event>>>,
    closed: watch::Receiver<bool>,
    revoked: watch::Receiver<bool>,
    stop: watch::Sender<bool>,
}

impl ConnectedPeer {
    pub(crate) fn is_live(&self) -> bool {
        !*self.closed.borrow() && !*self.revoked.borrow()
    }

    /// Route of the session control stream, including its local topology when known.
    #[must_use]
    pub fn control_route(&self) -> LinkRoute {
        self.link
    }

    /// Returns whether new pipes currently have a live QUIC path, including
    /// QUIC attached to a TCP control session.
    #[must_use]
    pub fn has_quic_path(&self) -> bool {
        #[cfg(feature = "quic")]
        {
            self.is_live() && !*self.stop.borrow() && self.paths.preferred().is_some()
        }
        #[cfg(not(feature = "quic"))]
        false
    }

    /// Returns the authenticated public identity of the remote device.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.peer
    }

    /// Sends a request and waits for its reply.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer rejects the request, the session closes,
    /// or the state machine cannot admit the request.
    pub async fn call(&self, payload: Vec<u8>) -> Result<Vec<u8>, Error> {
        check_payload(payload.len())?;
        request(&self.requests, |answer| Request::Call(payload, answer)).await
    }

    /// Queues a one-way notification for transmission.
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
        if !self.is_live() || *self.stop.borrow() {
            return Err(Error::Disconnected);
        }
        #[cfg(feature = "quic")]
        if let Some(connection) = self.paths.preferred() {
            // Once native open has been attempted, creation may have reached the peer.
            // Return that outcome instead of replaying the open over TCP.
            let signals = self.paths.signals().ok_or(Error::Disconnected)?;
            let stream = signals.run(connection.open_pipe(name)).await?;
            return Ok(Pipe::native(stream, signals));
        }
        #[cfg(feature = "quic")]
        if self.paths.direct() {
            return Err(Error::Disconnected);
        }
        request(&self.requests, |answer| {
            Request::Open(name.to_owned(), answer)
        })
        .await
    }

    /// Attaches a QUIC path to this client-side, authenticated TCP session.
    ///
    /// Existing pipes stay on TCP. New pipes use QUIC while that path is live.
    ///
    /// # Errors
    ///
    /// Returns an error if the remote host does not offer QUIC, authentication
    /// or attachment fails, the deadline elapses, or the session has closed.
    #[cfg(feature = "quic")]
    pub async fn attach_quic(&self) -> Result<(), Error> {
        let endpoint = self.paths.upgrade_endpoint()?;
        let mut revoked = self.revoked.clone();
        let mut shutdown = self.stop.subscribe();
        let mut closed = self.closed.clone();
        tokio::select! {
            biased;
            () = cancellation(&mut revoked) => Err(Error::Disconnected),
            () = cancellation(&mut shutdown) => Err(Error::Disconnected),
            () = cancellation(&mut closed) => Err(Error::Disconnected),
            result = async {
                let _attempt = self.paths.attempt.lock().await;
                if self.paths.preferred().is_some() {
                    return Ok(());
                }
                let grant = tokio::time::timeout(
                    crate::attach::ATTACH_TTL,
                    request(&self.requests, Request::Upgrade),
                ).await.map_err(|_| Error::Timeout)??;
                self.paths.connect_attachment(endpoint, grant).await
            } => result,
        }
    }

    /// Waits for an incoming notification, call, or pipe request.
    ///
    /// Concurrent readers receive events from the same ordered queue.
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
    pub async fn reply(mut self, payload: Vec<u8>) -> Result<(), Error> {
        check_payload(payload.len())?;
        submit(
            &self.requests,
            Command::Reply {
                id: self.guard.id,
                payload,
            },
        )
        .await?;
        self.guard.active = false;
        Ok(())
    }

    /// Completes the request with an application error.
    ///
    /// # Errors
    ///
    /// Returns an error if the failure cannot be queued or the session closed.
    pub async fn fail(mut self, code: u16, message: String) -> Result<(), Error> {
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
        self.guard.active = false;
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
            Offer::Tcp {
                requests,
                mut guard,
            } => {
                let pipe = request(&requests, |answer| Request::Accept(guard.id, answer)).await?;
                guard.active = false;
                Ok(pipe)
            }
            #[cfg(feature = "quic")]
            Offer::Quic(pending, signals) => {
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
            Offer::Tcp {
                requests,
                mut guard,
            } => {
                submit(
                    &requests,
                    Command::Reject {
                        id: guard.id,
                        code,
                        message,
                    },
                )
                .await?;
                guard.active = false;
                Ok(())
            }
            #[cfg(feature = "quic")]
            Offer::Quic(pending, signals) => signals.run(pending.reject(code, &message)).await,
        }
    }
}

/// A named, flow-controlled, duplex byte stream.
pub struct Pipe {
    reader: PipeReader,
    writer: PipeWriter,
}

impl Pipe {
    #[cfg(feature = "quic")]
    fn native(stream: peer_quic::Stream, signals: SessionSignals) -> Self {
        let (recv, send) = stream.into_parts();
        Self {
            reader: PipeReader(Reader::Quic(recv, signals.clone())),
            writer: PipeWriter(Writer::Quic(send, signals)),
        }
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
    guard: Arc<Guard>,
    requests: Requests,
    chunks: mpsc::UnboundedReceiver<PipeMessage>,
    pending: Option<BufferedData>,
    ended: bool,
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
            Reader::Tcp(reader) => reader.read_chunk().await,
            #[cfg(feature = "quic")]
            Reader::Quic(stream, signals) => {
                let mut bytes = vec![0; MAX_PAYLOAD_LEN];
                let count = signals.run(stream.read(&mut bytes)).await?;
                bytes.truncate(count);
                Ok((count != 0).then_some(bytes))
            }
        }
    }
}

impl TcpReader {
    async fn read_chunk(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let mut revoked = self.revoked.clone();
        let mut shutdown = self.shutdown.clone();
        tokio::select! {
            biased;
            () = cancellation(&mut revoked) => Err(Error::Disconnected),
            () = cancellation(&mut shutdown) => Err(Error::Disconnected),
            result = self.read_available() => {
                if *revoked.borrow() || *shutdown.borrow() {
                    Err(Error::Disconnected)
                } else {
                    result
                }
            }
        }
    }

    async fn read_available(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if self.ended {
            return Ok(None);
        }
        if self.pending.is_none() {
            match self.chunks.recv().await {
                Some(PipeMessage::Data(data)) => self.pending = Some(data),
                Some(PipeMessage::Fin) => {
                    self.ended = true;
                    return Ok(None);
                }
                Some(PipeMessage::Reset(code, message)) => {
                    return Err(Error::Rejected { code, message });
                }
                None => return Err(Error::Disconnected),
            }
        }
        let Some(buffered) = &self.pending else {
            return Err(Error::Protocol("pipe chunk unavailable"));
        };
        let bytes = u32::try_from(buffered.bytes.len())
            .map_err(|_| Error::Protocol("pipe chunk length exceeds flow-control range"))?;
        let id = self.guard.id;
        self.requests
            .send(Request::Consume(id, bytes))
            .await
            .map_err(|_| Error::Disconnected)?;
        Ok(self.pending.take().map(|data| data.bytes))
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
    requests: Requests,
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
            Writer::Quic(stream, signals) => signals.run(stream.write_all(bytes)).await,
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
            Writer::Quic(stream, signals) => signals.run(stream.shutdown()).await,
        }
    }
}

impl TcpWriter {
    async fn write_all(&mut self, mut bytes: &[u8]) -> Result<(), Error> {
        let id = self.guard.id;
        while !bytes.is_empty() {
            let chunk = bytes[..bytes.len().min(MAX_PAYLOAD_LEN)].to_vec();
            let written =
                request(&self.requests, |answer| Request::Write(id, chunk, answer)).await?;
            bytes = &bytes[written..];
        }
        Ok(())
    }

    async fn finish(&mut self) -> Result<(), Error> {
        submit(&self.requests, Command::Fin(self.guard.id)).await
    }
}

enum PipeMessage {
    Data(BufferedData),
    Fin,
    Reset(u16, String),
}

struct BufferedData {
    bytes: Vec<u8>,
    _budget: OwnedSemaphorePermit,
}

enum Request {
    Submit(Command, Answer<()>),
    Call(Vec<u8>, Answer<Vec<u8>>),
    Open(String, Answer<Pipe>),
    Accept(u64, Answer<Pipe>),
    Write(u64, Vec<u8>, Answer<usize>),
    Consume(u64, u32),
    #[cfg(feature = "quic")]
    Upgrade(Answer<peer_proto::Upgrade>),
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
    active: bool,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if self.active
            && let Err(mpsc::error::TrySendError::Full(_)) =
                self.abandonment.try_send((self.id, self.kind))
        {
            self.stop.send_replace(true);
        }
    }
}

struct PendingWrite {
    bytes: Vec<u8>,
    answer: Answer<usize>,
}

struct PipeState {
    chunks: Option<mpsc::UnboundedSender<PipeMessage>>,
    write: Option<PendingWrite>,
    read_ended: bool,
    write_ended: bool,
    unread: u32,
    consumed: u32,
}

struct Actor {
    core: Core,
    clock: Instant,
    calls: HashMap<u64, Answer<Vec<u8>>>,
    opens: HashMap<u64, Answer<Pipe>>,
    pipes: HashMap<u64, PipeState>,
    events: mpsc::Sender<Event>,
    requests: mpsc::WeakSender<Request>,
    abandonment: mpsc::Sender<(u64, DropKind)>,
    stop: watch::Sender<bool>,
    revoked: watch::Receiver<bool>,
    drops: VecDeque<(u64, DropKind)>,
    direct: VecDeque<Frame>,
    pipe_budget: Arc<Semaphore>,
    #[cfg(feature = "quic")]
    paths: Arc<Paths>,
    #[cfg(feature = "quic")]
    upgrade: Option<(u64, Answer<peer_proto::Upgrade>)>,
    #[cfg(feature = "quic")]
    upgrade_id: u64,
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
    let (stop, shutdown) = watch::channel(false);
    let revocation = revoked.clone();
    #[cfg(feature = "quic")]
    let paths = Paths::new(
        setup,
        peer,
        &events,
        SessionLifetime {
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
    let actor = Actor {
        core: Core::new_with_link(link, role),
        clock: Instant::now(),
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
        pipe_budget: Arc::new(Semaphore::new(BUFFERED_PIPE_BYTES)),
        #[cfg(feature = "quic")]
        paths: paths.clone(),
        #[cfg(feature = "quic")]
        upgrade: None,
        #[cfg(feature = "quic")]
        upgrade_id: 0,
    };
    #[cfg(feature = "quic")]
    let actor_paths = paths.clone();
    tokio::spawn(async move {
        {
            let (read, write) = tokio::io::split(stream);
            let (decoded, incoming) = mpsc::channel(INBOUND_QUEUE);
            let (outgoing, to_write) = mpsc::channel(OUTBOUND_QUEUE);
            tokio::select! {
                biased;
                () = stopped(revoked, shutdown) => (),
                () = run_io(read, write, decoded, to_write, actor.run(request_queue, abandon_queue, incoming, outgoing)) => (),
            }
        }
        closed.send_replace(true);
        #[cfg(feature = "quic")]
        actor_paths.close();
    });
    ConnectedPeer {
        link,
        peer,
        #[cfg(feature = "quic")]
        paths,
        requests,
        events: Arc::new(Mutex::new(event_queue)),
        closed: closure,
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
        &self,
        operation: impl Future<Output = Result<T, E>>,
    ) -> Result<T, Error> {
        let mut closed = self.lifetime.closed.clone();
        tokio::select! {
            biased;
            () = stopped(self.lifetime.revoked.clone(), self.lifetime.shutdown.clone()) => Err(Error::Disconnected),
            () = cancellation(&mut closed) => Err(Error::Disconnected),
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
    decoded: mpsc::Sender<Frame>,
    to_write: mpsc::Receiver<Frame>,
    actor: impl Future<Output = Result<(), Error>>,
) {
    tokio::select! {
        () = read_frames(read, decoded) => (),
        _ = write_frames(write, to_write) => (),
        _ = actor => (),
    }
}

async fn read_frames(stream: impl AsyncRead + Unpin, incoming: mpsc::Sender<Frame>) {
    let _ = decode_frames(stream, &incoming).await;
    // Dropping the sender lets the actor drain the final decoded frames.
    drop(incoming);
    std::future::pending::<()>().await;
}

async fn decode_frames(
    mut stream: impl AsyncRead + Unpin,
    incoming: &mpsc::Sender<Frame>,
) -> Result<(), Error> {
    let mut decoder = Decoder::new();
    let mut buffer = [0_u8; 4096];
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
                    .send(frame)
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
    while let Some(frame) = outgoing.recv().await {
        stream.write_all(&frame.encode()).await?;
        stream.flush().await?;
    }
    Ok(())
}

impl Actor {
    async fn run(
        mut self,
        mut requests: mpsc::Receiver<Request>,
        mut abandon: mpsc::Receiver<(u64, DropKind)>,
        mut incoming: mpsc::Receiver<Frame>,
        outgoing: mpsc::Sender<Frame>,
    ) -> Result<(), Error> {
        let mut next = None;
        let mut prioritise_direct = false;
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
                frame = incoming.recv(), if self.direct.len() < INBOUND_QUEUE => {
                    let frame = frame.ok_or(Error::Disconnected)?;
                    self.deliver_frame(frame)?;
                }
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
            use peer_proto::MessageType::{
                self, Call, Error as ErrorFrame, Notify, Ping, Pong, Reply,
            };
            if self.paths.direct()
                && !matches!(
                    frame.message_type(),
                    Ping | Pong | Call | Reply | Notify | ErrorFrame
                )
            {
                return Err(crate::Error::Protocol("unexpected frame on QUIC control"));
            }
            if frame.message_type() == MessageType::Upgrade {
                self.deliver_upgrade(&frame)?;
                return Ok(());
            }
        }
        let actions = self
            .core
            .handle(peer_core::Event::FrameReceived(frame), self.clock.elapsed())?;
        for action in actions {
            match action {
                Action::Deliver(event) => self.deliver(event)?,
                Action::SendFrame(frame) => self.direct.push_back(frame),
            }
        }
        Ok(())
    }

    #[cfg(feature = "quic")]
    fn deliver_upgrade(&mut self, frame: &Frame) -> Result<(), Error> {
        use peer_proto::Upgrade;
        match Upgrade::decode(frame.payload())? {
            Upgrade::Request => {
                let response = self.paths.issue_grant().unwrap_or(Upgrade::Unavailable);
                self.direct
                    .push_back(response.into_frame(frame.request_id())?);
            }
            response => {
                if self
                    .upgrade
                    .as_ref()
                    .is_some_and(|(id, _)| *id == frame.request_id())
                    && let Some((_, answer)) = self.upgrade.take()
                {
                    let _ = answer.send(Ok(response));
                }
            }
        }
        Ok(())
    }

    fn command(&mut self, command: Command) -> Result<Option<u64>, Error> {
        Ok(self.core.submit(command, self.clock.elapsed())?)
    }

    fn handle(&mut self, request: Request) {
        match request {
            #[cfg(feature = "quic")]
            Request::Upgrade(answer) => {
                if answer.is_closed() {
                    return;
                }
                self.upgrade_id = self.upgrade_id.wrapping_add(1).max(1);
                match peer_proto::Upgrade::Request.into_frame(self.upgrade_id) {
                    Ok(frame) if self.direct.len() < INBOUND_QUEUE => {
                        self.upgrade = Some((self.upgrade_id, answer));
                        self.direct.push_back(frame);
                    }
                    Ok(_) => {
                        let _ = answer.send(Err(Error::Protocol("upgrade queue is full")));
                    }
                    Err(err) => {
                        let _ = answer.send(Err(err.into()));
                    }
                }
            }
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
            Request::Call(payload, answer) if !answer.is_closed() => {
                match self.command(Command::Call(payload)) {
                    Ok(Some(id)) => {
                        self.calls.insert(id, answer);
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
                let result = self
                    .command(Command::Accept(id))
                    .and_then(|_| self.create_pipe(id));
                let _ = answer.send(result);
            }
            Request::Write(id, bytes, answer) => match self.pipes.get_mut(&id) {
                Some(pipe)
                    if !pipe.write_ended
                        && pipe
                            .write
                            .as_ref()
                            .is_none_or(|write| write.answer.is_closed()) =>
                {
                    pipe.write = Some(PendingWrite { bytes, answer });
                }
                _ => {
                    let _ = answer.send(Err(Error::Disconnected));
                }
            },
            Request::Consume(id, bytes) => {
                if let Some(pipe) = self.pipes.get_mut(&id) {
                    pipe.consumed += bytes;
                }
            }
        }
    }

    fn wake_writers(&mut self) {
        for (&id, pipe) in &mut self.pipes {
            let capacity = self.core.pipe_write_capacity(id);
            if capacity == 0 {
                continue;
            }
            let Some(mut write) = pipe.write.take() else {
                continue;
            };
            if !write.answer.is_closed() {
                write.bytes.truncate(capacity);
                let n = write.bytes.len();
                let outcome = self
                    .core
                    .submit(
                        Command::Data {
                            id,
                            bytes: write.bytes,
                        },
                        self.clock.elapsed(),
                    )
                    .map(|_| n)
                    .map_err(Error::from);
                let _ = write.answer.send(outcome);
            }
        }
    }

    fn guard(&self, id: u64, kind: DropKind) -> Guard {
        Guard {
            id,
            kind,
            abandonment: self.abandonment.clone(),
            stop: self.stop.clone(),
            active: true,
        }
    }

    fn create_pipe(&mut self, id: u64) -> Result<Pipe, Error> {
        let requests = self.requests.upgrade().ok_or(Error::Disconnected)?;
        let (chunks, read) = mpsc::unbounded_channel();
        let guard = Arc::new(self.guard(id, DropKind::Pipe));
        self.pipes.insert(
            id,
            PipeState {
                chunks: Some(chunks),
                write: None,
                read_ended: false,
                write_ended: false,
                unread: 0,
                consumed: 0,
            },
        );
        Ok(Pipe {
            reader: PipeReader(Reader::Tcp(TcpReader {
                guard: guard.clone(),
                requests: requests.clone(),
                chunks: read,
                pending: None,
                ended: false,
                revoked: self.revoked.clone(),
                shutdown: self.stop.subscribe(),
            })),
            writer: PipeWriter(Writer::Tcp(TcpWriter { guard, requests })),
        })
    }

    fn finish_pipe(&mut self, id: u64) {
        if let Some(pipe) = self.pipes.get_mut(&id) {
            pipe.write_ended = true;
            if pipe.read_ended && pipe.unread == 0 {
                self.pipes.remove(&id);
            }
        }
    }

    fn flush_deferred(&mut self) {
        self.pipes.retain(|&id, pipe| {
            if pipe.consumed > 0 {
                let command = Command::Consume {
                    id,
                    bytes: pipe.consumed,
                };
                match self.core.submit(command, self.clock.elapsed()) {
                    Ok(_) => {
                        pipe.unread -= pipe.consumed;
                        pipe.consumed = 0;
                    }
                    Err(SessionError::QuotaExceeded) => return true,
                    Err(_) => return false,
                }
            }
            !(pipe.read_ended && pipe.write_ended && pipe.unread == 0)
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
            matches!(
                self.core.submit(command, self.clock.elapsed()),
                Err(SessionError::QuotaExceeded)
            )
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

    fn deliver(&mut self, event: SessionEvent) -> Result<(), Error> {
        match event {
            SessionEvent::Notify(payload) => self.application(Event::Notification(payload))?,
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
                if let Some(answer) = self.calls.remove(&id) {
                    let _ = answer.send(Ok(payload));
                }
            }
            SessionEvent::CallFailed { id, code, message } => {
                if let Some(answer) = self.calls.remove(&id) {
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
                if let Some(answer) = self.opens.remove(&id) {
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
                if let Some(pipe) = self.pipes.get_mut(&id)
                    && let Some(chunks) = &pipe.chunks
                {
                    let n = u32::try_from(bytes.len()).expect("a frame fits in u32");
                    // Count per-frame overhead as well as bytes, including unread buffers
                    // held by the application after the peer resets a pipe.
                    let overhead = u32::try_from(std::mem::size_of::<PipeMessage>() + 64)
                        .expect("pipe message overhead fits in u32");
                    let budget = self
                        .pipe_budget
                        .clone()
                        .try_acquire_many_owned(n + overhead)
                        .map_err(|_| SessionError::QuotaExceeded)?;
                    pipe.unread += n;
                    let _ = chunks.send(PipeMessage::Data(BufferedData {
                        bytes,
                        _budget: budget,
                    }));
                }
            }
            SessionEvent::PipeFin(id) => {
                if let Some(pipe) = self.pipes.get_mut(&id) {
                    pipe.read_ended = true;
                    if let Some(chunks) = pipe.chunks.take() {
                        let _ = chunks.send(PipeMessage::Fin);
                    }
                    if pipe.write_ended && pipe.unread == 0 {
                        self.pipes.remove(&id);
                    }
                }
            }
            SessionEvent::PipeReset { id, code, message } => {
                if let Some(pipe) = self.pipes.remove(&id) {
                    if let Some(write) = pipe.write {
                        let _ = write.answer.send(Err(Error::Rejected {
                            code,
                            message: message.clone(),
                        }));
                    }
                    if let Some(chunks) = pipe.chunks {
                        let _ = chunks.send(PipeMessage::Reset(code, message));
                    }
                } else if let Some(answer) = self.opens.remove(&id) {
                    let _ = answer.send(Err(Error::Rejected { code, message }));
                }
            }
            SessionEvent::Disconnected => return Err(Error::Disconnected),
        }
        Ok(())
    }

    fn application(&self, event: Event) -> Result<(), Error> {
        self.events
            .try_send(event)
            .map_err(|_| Error::Protocol("incoming application queue unavailable"))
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
    use std::time::Duration;

    use peer_proto::MessageType;
    use tokio::{io::duplex, time::timeout};

    use super::*;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    fn buffered_messages(pipe: &Pipe) -> usize {
        match &pipe.reader.0 {
            Reader::Tcp(reader) => reader.chunks.len(),
            #[cfg(feature = "quic")]
            Reader::Quic(..) => panic!("expected loopback TCP pipe"),
        }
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
                while buffered_messages(&client) < 2 || buffered_messages(&server) < 2 {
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
            while buffered_messages(&local) == 0 {
                tokio::task::yield_now().await;
            }
            cancel.send_replace(true);
            assert!(matches!(local.read_chunk().await, Err(Error::Disconnected)));
        })
        .await
        .unwrap();
    }
}
