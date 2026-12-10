use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    ops::Bound::{Excluded, Unbounded},
    time::Duration,
};

use peer_proto::{Frame, FrameError, MAX_PAYLOAD_LEN, MessageType, Upgrade};

/// Network on which a carrier runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Medium {
    /// Bluetooth Low Energy.
    Ble,
    /// Local area network.
    Lan,
    /// Wi-Fi Direct.
    WifiDirect,
    /// USB link.
    Usb,
}

/// Framing or transport supplied by the owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Carrier {
    /// GATT records.
    Gatt,
    /// TCP records.
    Tcp,
    /// QUIC streams.
    Quic,
}

/// Local endpoint role on the authenticated carrier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// The connecting endpoint, which allocates odd identifiers.
    Client,
    /// The accepting endpoint, which allocates even identifiers.
    Server,
}

impl Role {
    const fn first_id(self) -> u64 {
        match self {
            Self::Client => 1,
            Self::Server => 2,
        }
    }
}

/// Independent network, transport, and local role of the session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    /// The underlying network.
    pub medium: Medium,
    /// The framing or transport in use.
    pub carrier: Carrier,
    /// The role on this carrier.
    pub role: Role,
}

/// A Wi-Fi participant's topology role, independent of transport connection role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkRole {
    /// No Wi-Fi topology role is known or applicable.
    Unspecified,
    /// Native Wi-Fi Direct group owner.
    P2pGo,
    /// Native Wi-Fi Direct client.
    P2pClient,
    /// Station connected through the infrastructure interface.
    LegacySta,
    /// Software access point.
    SoftAp,
}

/// Identity of the carrier instance and its optional interface lease.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinkIdentity {
    /// The driver's ID for the held interface lease, if any.
    pub lease_id: Option<u64>,
    /// The owner's generation for this carrier instance.
    pub generation: u64,
}

/// Route metadata optionally supplied by a platform carrier owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkRoute {
    /// Underlying network.
    pub medium: Medium,
    /// The framing or transport in use.
    pub carrier: Carrier,
    /// Local network topology role.
    pub local_role: NetworkRole,
    /// Remote network topology role.
    pub remote_role: NetworkRole,
    /// Generation and lease used to reject stale carrier events.
    pub identity: LinkIdentity,
}

/// Maximum outstanding calls in each direction.
pub const MAX_PENDING_CALLS: usize = 32;
/// Maximum simultaneous pipes, including pending opens.
pub const MAX_PIPES: usize = 16;
/// Maximum queued control frames, including notifications.
pub const MAX_QUEUED_CONTROLS: usize = 64;
/// Initial independent send and receive windows of an accepted pipe.
pub const INITIAL_PIPE_CREDIT: u32 = 64 * 1024;

const PIPE_WINDOW: usize = INITIAL_PIPE_CREDIT as usize;
const MAX_NAME_BYTES: usize = 128;
const MAX_DIAGNOSTIC_BYTES: usize = 256;
const MAX_CONTROL_BURST: usize = 8;
const MAX_PIPE_FRAMES: usize = 16;
const QUOTA_CODE: u16 = 1;

/// Input delivered by the session owner.
#[derive(Debug, Eq, PartialEq)]
pub enum Event {
    /// A decoded frame from the authenticated peer.
    FrameReceived(Frame),
    /// The underlying connection has ended.
    Disconnected,
}

/// Work performed by the session owner.
#[derive(Debug, Eq, PartialEq)]
pub enum Action {
    /// Send the immediate protocol response to a ping.
    SendFrame(Frame),
    /// Deliver a session event to the application.
    Deliver(SessionEvent),
}

/// Application request fed into an established session.
#[derive(Debug, Eq, PartialEq)]
pub enum Command {
    /// Start a call with an opaque request.
    Call(Vec<u8>),
    /// Complete an incoming call.
    Reply {
        /// The incoming call ID.
        id: u64,
        /// Opaque reply bytes.
        payload: Vec<u8>,
    },
    /// Send a one-way message.
    Notify(Vec<u8>),
    /// Open a named bidirectional pipe.
    Open(String),
    /// Accept the incoming pipe.
    Accept(u64),
    /// Decline an incoming pipe.
    Reject {
        /// The incoming pipe ID.
        id: u64,
        /// A nonzero status code.
        code: u16,
        /// An optional diagnostic.
        message: String,
    },
    /// Queue one nonempty pipe data frame.
    Data {
        /// An accepted pipe ID.
        id: u64,
        /// The bytes to send.
        bytes: Vec<u8>,
    },
    /// Return receive credit after the application consumes pipe data.
    Consume {
        /// The pipe ID.
        id: u64,
        /// A positive count up to the unconsumed receive bytes.
        bytes: u32,
    },
    /// Close the local send half after queued data is sent.
    Fin(u64),
    /// Abort a pipe immediately.
    Reset {
        /// The pipe ID.
        id: u64,
        /// A nonzero status code.
        code: u16,
        /// An optional diagnostic.
        message: String,
    },
    /// Complete an incoming call with an error.
    Fail {
        /// The incoming call ID.
        id: u64,
        /// A nonzero status code.
        code: u16,
        /// An optional diagnostic.
        message: String,
    },
}

/// An application-visible change to the session.
#[derive(Debug, Eq, PartialEq)]
pub enum SessionEvent {
    /// The peer called a local service.
    Call {
        /// The incoming call ID.
        id: u64,
        /// Opaque request bytes.
        payload: Vec<u8>,
    },
    /// The peer completed an outgoing call.
    Reply {
        /// The outgoing call ID.
        id: u64,
        /// Opaque reply bytes.
        payload: Vec<u8>,
    },
    /// The peer sent a one-way notification.
    Notify(Vec<u8>),
    /// The peer requested a new pipe.
    PipeOpen {
        /// The incoming pipe ID.
        id: u64,
        /// The pipe service name.
        name: String,
    },
    /// The peer accepted a locally opened pipe.
    PipeAccepted(u64),
    /// The peer declined a locally opened pipe.
    PipeRejected {
        /// The outgoing pipe ID.
        id: u64,
        /// The peer's status code.
        code: u16,
        /// The peer's optional diagnostic.
        message: String,
    },
    /// The peer sent bytes on a pipe.
    PipeData {
        /// The pipe ID.
        id: u64,
        /// Received bytes. Return credit after consuming them.
        bytes: Vec<u8>,
    },
    /// The peer closed its send half of a pipe.
    PipeFin(u64),
    /// The peer aborted a pipe.
    PipeReset {
        /// The pipe ID.
        id: u64,
        /// The peer's status code.
        code: u16,
        /// The peer's optional diagnostic.
        message: String,
    },
    /// The peer failed an outgoing call.
    CallFailed {
        /// The outgoing call ID.
        id: u64,
        /// The peer's status code.
        code: u16,
        /// The peer's optional diagnostic.
        message: String,
    },
    /// The connection ended and all outstanding operations expired.
    Disconnected,
}

/// The supplied timestamp precedes the last accepted timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockRegression {
    /// The last accepted timestamp.
    pub previous: Duration,
    /// The timestamp supplied with the rejected input.
    pub current: Duration,
}

impl fmt::Display for ClockRegression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "session clock moved backwards from {:?} to {:?}",
            self.previous, self.current
        )
    }
}

impl std::error::Error for ClockRegression {}

/// A rejected session input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SessionError {
    /// Elapsed time regressed.
    Clock(ClockRegression),
    /// The event refers to a different link generation or interface lease.
    StaleLink,
    /// The connection has ended.
    Disconnected,
    /// The requested operation would exceed a bounded resource.
    QuotaExceeded,
    /// The local identifier space was exhausted.
    IdExhausted,
    /// Local input is invalid.
    InvalidCommand(&'static str),
    /// The incoming frame violates the established session protocol.
    Protocol(&'static str),
    /// The peer reported a connection-wide failure.
    RemoteConnection {
        /// The peer's status code.
        code: u16,
        /// The peer's optional diagnostic.
        message: String,
    },
    /// Framing rejected the requested payload.
    Frame(FrameError),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Clock(error) => error.fmt(f),
            Self::Disconnected => f.write_str("session disconnected"),
            Self::StaleLink => f.write_str("stale link event"),
            Self::QuotaExceeded => f.write_str("session quota exceeded"),
            Self::IdExhausted => f.write_str("session identifier space exhausted"),
            Self::InvalidCommand(reason) => write!(f, "invalid command: {reason}"),
            Self::Protocol(reason) => write!(f, "session protocol violation: {reason}"),
            Self::RemoteConnection { code, message } => {
                write!(f, "peer reported connection error {code}: {message}")
            }
            Self::Frame(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for SessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Clock(error) => Some(error),
            Self::Frame(error) => Some(error),
            _ => None,
        }
    }
}

impl From<FrameError> for SessionError {
    fn from(error: FrameError) -> Self {
        Self::Frame(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PipeState {
    Incoming,
    Outgoing,
    Open,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SendHalf {
    Open,
    FinQueued,
    FinSent,
}

#[derive(Debug)]
struct Pipe {
    state: PipeState,
    accept_pending: bool,
    send_credit: usize,
    receive_credit: usize,
    unconsumed: usize,
    outgoing_bytes: usize,
    outgoing_data: VecDeque<Vec<u8>>,
    send_half: SendHalf,
    receive_closed: bool,
}

impl Pipe {
    fn new(state: PipeState) -> Self {
        Self {
            state,
            accept_pending: false,
            send_credit: 0,
            receive_credit: 0,
            unconsumed: 0,
            outgoing_bytes: 0,
            outgoing_data: VecDeque::new(),
            send_half: SendHalf::Open,
            receive_closed: false,
        }
    }

    fn accept(&mut self) {
        self.state = PipeState::Open;
        self.send_credit = PIPE_WINDOW;
        self.receive_credit = PIPE_WINDOW;
    }

    fn writable(&self) -> usize {
        if self.state != PipeState::Open
            || self.send_half != SendHalf::Open
            || self.outgoing_data.len() == MAX_PIPE_FRAMES
        {
            return 0;
        }
        MAX_PAYLOAD_LEN.min(self.send_credit - self.outgoing_bytes)
    }

    fn has_output(&self) -> bool {
        !self.accept_pending
            && (!self.outgoing_data.is_empty() || self.send_half == SendHalf::FinQueued)
    }

    fn finished(&self) -> bool {
        self.receive_closed && self.send_half == SendHalf::FinSent && self.unconsumed == 0
    }

    fn take_output(&mut self) -> (MessageType, Vec<u8>) {
        if let Some(bytes) = self.outgoing_data.pop_front() {
            self.outgoing_bytes -= bytes.len();
            self.send_credit -= bytes.len();
            return (MessageType::PipeData, bytes);
        }
        self.send_half = SendHalf::FinSent;
        (MessageType::PipeFin, Vec::new())
    }
}

/// An authenticated, synchronous V5 session driven by one owner.
#[derive(Debug)]
pub struct Core {
    link: LinkRoute,
    role: Role,
    last_tick: Duration,
    connected: bool,
    next_id: Option<u64>,
    remote_highwater: u64,
    outgoing_calls: BTreeSet<u64>,
    incoming_calls: BTreeSet<u64>,
    pipes: BTreeMap<u64, Pipe>,
    controls: VecDeque<Frame>,
    control_burst: usize,
    last_pipe: u64,
}

impl Default for Core {
    fn default() -> Self {
        Self::new(Route {
            medium: Medium::Lan,
            carrier: Carrier::Tcp,
            role: Role::Client,
        })
    }
}

impl Core {
    /// Creates an established session on an authenticated route.
    #[must_use]
    pub fn new(route: Route) -> Self {
        Self::new_with_link(
            LinkRoute {
                medium: route.medium,
                carrier: route.carrier,
                local_role: NetworkRole::Unspecified,
                remote_role: NetworkRole::Unspecified,
                identity: LinkIdentity::default(),
            },
            route.role,
        )
    }

    /// Creates an established session with platform route metadata and a carrier role.
    #[must_use]
    pub fn new_with_link(link: LinkRoute, role: Role) -> Self {
        Self {
            link,
            role,
            last_tick: Duration::ZERO,
            connected: true,
            next_id: Some(role.first_id()),
            remote_highwater: 0,
            outgoing_calls: BTreeSet::new(),
            incoming_calls: BTreeSet::new(),
            pipes: BTreeMap::new(),
            controls: VecDeque::new(),
            control_burst: 0,
            last_pipe: 0,
        }
    }

    /// Returns the route selected by the owner.
    #[must_use]
    pub const fn route(&self) -> Route {
        Route {
            medium: self.link.medium,
            carrier: self.link.carrier,
            role: self.role,
        }
    }

    /// Returns the current link's full route metadata.
    #[must_use]
    pub const fn link_route(&self) -> LinkRoute {
        self.link
    }

    /// Handles a callback only if it was produced by this carrier and lease.
    ///
    /// # Errors
    ///
    /// Returns a stale link error without changing session state for a callback
    /// from a different generation or lease. Other errors match the session event handler.
    pub fn handle_link(
        &mut self,
        link: LinkIdentity,
        event: Event,
        now: Duration,
    ) -> Result<Vec<Action>, SessionError> {
        if link != self.link.identity {
            return Err(SessionError::StaleLink);
        }
        self.handle(event, now)
    }

    /// Submits a command. Calls and opens return their new wire ID.
    ///
    /// # Errors
    ///
    /// A rejected command leaves the clock and session unchanged.
    pub fn submit(&mut self, command: Command, now: Duration) -> Result<Option<u64>, SessionError> {
        self.check_clock(now)?;
        if !self.connected {
            return Err(SessionError::Disconnected);
        }
        let id = self.submit_command(command)?;
        self.last_tick = now;
        Ok(id)
    }

    /// Handles a transport event on the owner's elapsed monotonic clock.
    ///
    /// # Errors
    ///
    /// Returns an error for a regressing clock, an invalid incoming frame,
    /// or a received frame after disconnection. The owner must end the
    /// connection on protocol violations, connection-wide peer errors, or if
    /// an automatic reply cannot fit.
    pub fn handle(&mut self, event: Event, now: Duration) -> Result<Vec<Action>, SessionError> {
        self.check_clock(now)?;
        let action = match event {
            Event::FrameReceived(frame) if self.connected => self.receive(frame)?,
            Event::FrameReceived(_) => return Err(SessionError::Disconnected),
            Event::Disconnected if self.connected => {
                self.connected = false;
                self.outgoing_calls.clear();
                self.incoming_calls.clear();
                self.pipes.clear();
                self.controls.clear();
                Some(Action::Deliver(SessionEvent::Disconnected))
            }
            Event::Disconnected => None,
        };
        self.last_tick = now;
        Ok(action.into_iter().collect())
    }

    /// Maximum number of bytes currently accepted by a pipe data command.
    #[must_use]
    pub fn pipe_write_capacity(&self, id: u64) -> usize {
        self.pipes.get(&id).map_or(0, Pipe::writable)
    }

    /// Takes one frame for the owner to send in order.
    ///
    /// Controls take precedence, with a bounded burst when pipe data is ready.
    /// Ready pipes take turns in increasing ID order with wraparound.
    #[allow(
        clippy::missing_panics_doc,
        reason = "only internal queue invariant checks can fail"
    )]
    pub fn poll_outbound(&mut self) -> Option<Frame> {
        let next_pipe = self
            .pipes
            .range((Excluded(self.last_pipe), Unbounded))
            .chain(self.pipes.range(..=self.last_pipe))
            .find(|(_, pipe)| pipe.has_output())
            .map(|(&id, _)| id);
        if (next_pipe.is_none() || self.control_burst < MAX_CONTROL_BURST)
            && let Some(frame) = self.controls.pop_front()
        {
            self.control_burst = if next_pipe.is_some() {
                self.control_burst + 1
            } else {
                0
            };
            if let Some(pipe) = self.pipes.get_mut(&frame.request_id()) {
                match frame.message_type() {
                    MessageType::PipeAccept => pipe.accept_pending = false,
                    MessageType::PipeCredit => {
                        pipe.receive_credit +=
                            decode_credit(frame.payload()).expect("valid queued credit") as usize;
                    }
                    _ => {}
                }
            }
            return Some(frame);
        }
        let id = next_pipe?;
        let pipe = self.pipes.get_mut(&id).expect("selected pipe exists");
        let (kind, payload) = pipe.take_output();
        self.last_pipe = id;
        self.control_burst = 0;
        self.retire_finished_pipe(id);
        Some(Frame::new(kind, id, payload).expect("queued pipe frame fits"))
    }

    fn check_clock(&self, now: Duration) -> Result<(), SessionError> {
        if now < self.last_tick {
            return Err(SessionError::Clock(ClockRegression {
                previous: self.last_tick,
                current: now,
            }));
        }
        Ok(())
    }

    fn submit_command(&mut self, command: Command) -> Result<Option<u64>, SessionError> {
        let invalid = SessionError::InvalidCommand;
        match command {
            Command::Call(payload) => {
                if self.outgoing_calls.len() == MAX_PENDING_CALLS {
                    return Err(SessionError::QuotaExceeded);
                }
                let id = self.start(MessageType::Call, payload)?;
                self.outgoing_calls.insert(id);
                return Ok(Some(id));
            }
            Command::Open(name) => {
                if !valid_name(&name) {
                    return Err(invalid("pipe name must contain 1 to 128 UTF-8 bytes"));
                }
                if self.pipes.len() == MAX_PIPES {
                    return Err(SessionError::QuotaExceeded);
                }
                let id = self.start(MessageType::PipeOpen, name.into_bytes())?;
                self.pipes.insert(id, Pipe::new(PipeState::Outgoing));
                return Ok(Some(id));
            }
            Command::Reply { id, payload } => {
                self.finish_call(MessageType::Reply, id, payload)?;
            }
            Command::Notify(payload) => self.enqueue(MessageType::Notify, 0, payload)?,
            Command::Accept(id) => {
                self.require_pipe(id, PipeState::Incoming)?;
                self.enqueue(MessageType::PipeAccept, id, Vec::new())?;
                let pipe = self.pipes.get_mut(&id).expect("checked pipe");
                pipe.accept();
                pipe.accept_pending = true;
            }
            Command::Reject { id, code, message } => {
                self.require_pipe(id, PipeState::Incoming)?;
                self.enqueue(MessageType::PipeReject, id, encode_status(code, &message)?)?;
                self.pipes.remove(&id);
            }
            Command::Data { id, bytes } => {
                self.require_pipe(id, PipeState::Open)?;
                let pipe = self.pipes.get_mut(&id).expect("checked pipe");
                if bytes.is_empty() || bytes.len() > MAX_PAYLOAD_LEN {
                    return Err(invalid("invalid pipe data length"));
                }
                if pipe.send_half != SendHalf::Open {
                    return Err(invalid("pipe send half is closed"));
                }
                if bytes.len() > pipe.writable() {
                    return Err(SessionError::QuotaExceeded);
                }
                pipe.outgoing_bytes += bytes.len();
                pipe.outgoing_data.push_back(bytes);
            }
            Command::Consume { id, bytes } => self.consume(id, bytes)?,
            Command::Fin(id) => {
                self.require_pipe(id, PipeState::Open)?;
                let pipe = self.pipes.get_mut(&id).expect("checked pipe");
                if pipe.send_half != SendHalf::Open {
                    return Err(invalid("pipe send half is closed"));
                }
                pipe.send_half = SendHalf::FinQueued;
            }
            Command::Reset { id, code, message } => {
                let payload = encode_status(code, &message)?;
                if !self.pipes.contains_key(&id) {
                    return Err(invalid("unknown pipe"));
                }
                if self.remove_unsent_open(id) {
                    self.pipes.remove(&id);
                    return Ok(None);
                }
                // A reset can take over this pipe's queued acceptance or credits.
                if self.controls.len() == MAX_QUEUED_CONTROLS
                    && !self.controls.iter().any(|frame| is_pipe_control(frame, id))
                {
                    return Err(SessionError::QuotaExceeded);
                }
                self.controls.retain(|frame| !is_pipe_control(frame, id));
                self.enqueue(MessageType::PipeReset, id, payload)?;
                self.pipes.remove(&id);
            }
            Command::Fail { id, code, message } => {
                self.finish_call(MessageType::Error, id, encode_status(code, &message)?)?;
            }
        }
        Ok(None)
    }

    fn consume(&mut self, id: u64, bytes: u32) -> Result<(), SessionError> {
        self.require_pipe(id, PipeState::Open)?;
        let pipe = &self.pipes[&id];
        if bytes == 0 || bytes as usize > pipe.unconsumed {
            return Err(SessionError::InvalidCommand("invalid consumed byte count"));
        }
        if !pipe.receive_closed {
            // Coalesce repeated consumption while the owner is waiting to write.
            if let Some(frame) = self.controls.iter_mut().find(|frame| {
                frame.request_id() == id && frame.message_type() == MessageType::PipeCredit
            }) {
                let previous = decode_credit(frame.payload()).expect("valid queued credit");
                *frame = Frame::new(
                    MessageType::PipeCredit,
                    id,
                    (previous + bytes).to_be_bytes().to_vec(),
                )?;
            } else {
                self.enqueue(MessageType::PipeCredit, id, bytes.to_be_bytes().to_vec())?;
            }
        }
        self.pipes.get_mut(&id).expect("checked pipe").unconsumed -= bytes as usize;
        self.retire_finished_pipe(id);
        Ok(())
    }

    fn start(&mut self, kind: MessageType, payload: Vec<u8>) -> Result<u64, SessionError> {
        let id = self.next_id.ok_or(SessionError::IdExhausted)?;
        self.enqueue(kind, id, payload)?;
        self.next_id = id.checked_add(2);
        Ok(id)
    }

    fn enqueue(
        &mut self,
        kind: MessageType,
        id: u64,
        payload: Vec<u8>,
    ) -> Result<(), SessionError> {
        if self.controls.len() == MAX_QUEUED_CONTROLS {
            return Err(SessionError::QuotaExceeded);
        }
        self.controls.push_back(Frame::new(kind, id, payload)?);
        Ok(())
    }

    fn finish_call(
        &mut self,
        kind: MessageType,
        id: u64,
        payload: Vec<u8>,
    ) -> Result<(), SessionError> {
        if !self.incoming_calls.contains(&id) {
            return Err(SessionError::InvalidCommand("unknown incoming call"));
        }
        self.enqueue(kind, id, payload)?;
        self.incoming_calls.remove(&id);
        Ok(())
    }

    fn require_pipe(&self, id: u64, state: PipeState) -> Result<(), SessionError> {
        if self.pipes.get(&id).is_some_and(|pipe| pipe.state == state) {
            Ok(())
        } else {
            Err(SessionError::InvalidCommand(
                "pipe is absent or in the wrong state",
            ))
        }
    }

    fn retire_finished_pipe(&mut self, id: u64) {
        if self.pipes.get(&id).is_some_and(Pipe::finished) {
            self.pipes.remove(&id);
            self.controls.retain(|frame| !is_pipe_control(frame, id));
        }
    }

    fn remove_unsent_open(&mut self, id: u64) -> bool {
        let before = self.controls.len();
        self.controls.retain(|frame| {
            frame.request_id() != id || frame.message_type() != MessageType::PipeOpen
        });
        self.controls.len() != before
    }

    fn finish_outgoing_call(&mut self, id: u64) -> bool {
        !self
            .controls
            .iter()
            .any(|frame| frame.request_id() == id && frame.message_type() == MessageType::Call)
            && self.outgoing_calls.remove(&id)
    }

    fn local_id(&self, id: u64) -> bool {
        id % 2 == self.role.first_id() % 2
    }

    fn check_remote_new_id(&self, id: u64) -> Result<(), SessionError> {
        if self.local_id(id) || id <= self.remote_highwater {
            return Err(SessionError::Protocol("remote call or pipe ID is not new"));
        }
        Ok(())
    }

    fn receive(&mut self, frame: Frame) -> Result<Option<Action>, SessionError> {
        let id = frame.request_id();
        let payload = frame.payload();
        let protocol = SessionError::Protocol;
        let event = match frame.message_type() {
            MessageType::Ping => {
                let frame = Frame::new(MessageType::Pong, id, frame.into_payload())?;
                return Ok(Some(Action::SendFrame(frame)));
            }
            MessageType::Pong => return Ok(None),
            MessageType::Call => {
                self.check_remote_new_id(id)?;
                if self.incoming_calls.len() == MAX_PENDING_CALLS {
                    self.enqueue(MessageType::Error, id, QUOTA_CODE.to_be_bytes().to_vec())?;
                    self.remote_highwater = id;
                    return Ok(None);
                }
                self.remote_highwater = id;
                self.incoming_calls.insert(id);
                SessionEvent::Call {
                    id,
                    payload: frame.into_payload(),
                }
            }
            MessageType::Reply => {
                if !self.finish_outgoing_call(id) {
                    return Err(protocol("reply has no outgoing call"));
                }
                SessionEvent::Reply {
                    id,
                    payload: frame.into_payload(),
                }
            }
            MessageType::Notify if id == 0 => SessionEvent::Notify(frame.into_payload()),
            MessageType::Notify => return Err(protocol("notification ID must be zero")),
            MessageType::Error => {
                let (code, message) = decode_status(payload)?;
                if id == 0 {
                    return Err(SessionError::RemoteConnection { code, message });
                }
                if !self.finish_outgoing_call(id) {
                    return Err(protocol("error has no outgoing call"));
                }
                SessionEvent::CallFailed { id, code, message }
            }
            MessageType::PipeOpen => {
                self.check_remote_new_id(id)?;
                let name = std::str::from_utf8(payload)
                    .ok()
                    .filter(|name| valid_name(name))
                    .ok_or_else(|| protocol("invalid pipe name"))?;
                if self.pipes.len() == MAX_PIPES {
                    self.enqueue(
                        MessageType::PipeReject,
                        id,
                        QUOTA_CODE.to_be_bytes().to_vec(),
                    )?;
                    self.remote_highwater = id;
                    return Ok(None);
                }
                self.remote_highwater = id;
                self.pipes.insert(id, Pipe::new(PipeState::Incoming));
                SessionEvent::PipeOpen {
                    id,
                    name: name.into(),
                }
            }
            MessageType::Pair => return Err(protocol("pairing frame on a business session")),
            MessageType::Upgrade => return self.receive_upgrade(id, payload),
            kind => {
                return self
                    .receive_pipe(kind, id, payload)
                    .map(|event| event.map(Action::Deliver));
            }
        };
        Ok(Some(Action::Deliver(event)))
    }

    fn receive_upgrade(&mut self, id: u64, payload: &[u8]) -> Result<Option<Action>, SessionError> {
        if self.link_route().carrier != Carrier::Tcp {
            return Err(SessionError::Protocol("upgrade frame outside TCP control"));
        }
        match Upgrade::decode(payload)? {
            Upgrade::Request => {
                self.enqueue(MessageType::Upgrade, id, vec![1])?;
                Ok(None)
            }
            // A runtime that originates an upgrade handles its response before core dispatch.
            Upgrade::Unavailable | Upgrade::Grant { .. } => {
                Err(SessionError::Protocol("unsolicited upgrade response"))
            }
        }
    }

    fn receive_pipe(
        &mut self,
        kind: MessageType,
        id: u64,
        payload: &[u8],
    ) -> Result<Option<SessionEvent>, SessionError> {
        let protocol = SessionError::Protocol;
        if id == 0 {
            return Err(protocol("pipe ID must be nonzero"));
        }
        let status = match kind {
            MessageType::PipeAccept | MessageType::PipeFin if !payload.is_empty() => {
                return Err(protocol("accept and fin must have empty bodies"));
            }
            MessageType::PipeData if payload.is_empty() => return Err(protocol("empty pipe data")),
            MessageType::PipeCredit => {
                decode_credit(payload)?;
                None
            }
            MessageType::PipeReject | MessageType::PipeReset => Some(decode_status(payload)?),
            _ => None,
        };

        if self
            .controls
            .iter()
            .any(|frame| frame.request_id() == id && frame.message_type() == MessageType::PipeOpen)
        {
            return Err(protocol("frame precedes local pipe open"));
        }
        let Some(pipe) = self.pipes.get_mut(&id) else {
            // A local reset or finished pipe can cross frames already on the wire.
            // Monotonic IDs let us reject future frames without retaining tombstones.
            let stale = if self.local_id(id) {
                self.next_id.is_none_or(|next_id| id < next_id)
                    && !self.outgoing_calls.contains(&id)
            } else {
                id <= self.remote_highwater && !self.incoming_calls.contains(&id)
            };
            return if stale {
                Ok(None)
            } else {
                Err(protocol("frame refers to an unknown pipe"))
            };
        };
        let event = match kind {
            MessageType::PipeAccept if pipe.state == PipeState::Outgoing => {
                pipe.accept();
                SessionEvent::PipeAccepted(id)
            }
            MessageType::PipeReject if pipe.state == PipeState::Outgoing => {
                let (code, message) = status.expect("decoded rejection");
                self.pipes.remove(&id);
                SessionEvent::PipeRejected { id, code, message }
            }
            MessageType::PipeReset => {
                let (code, message) = status.expect("decoded reset");
                self.pipes.remove(&id);
                self.controls.retain(|frame| !is_pipe_control(frame, id));
                SessionEvent::PipeReset { id, code, message }
            }
            MessageType::PipeData if pipe.state == PipeState::Open && !pipe.receive_closed => {
                if pipe.accept_pending || payload.len() > pipe.receive_credit {
                    return Err(protocol("pipe data exceeds receive credit"));
                }
                pipe.receive_credit -= payload.len();
                pipe.unconsumed += payload.len();
                SessionEvent::PipeData {
                    id,
                    bytes: payload.to_vec(),
                }
            }
            MessageType::PipeCredit if pipe.state == PipeState::Open && !pipe.accept_pending => {
                let credit = decode_credit(payload)? as usize;
                if credit > PIPE_WINDOW - pipe.send_credit {
                    return Err(protocol("pipe credit exceeds window"));
                }
                pipe.send_credit += credit;
                return Ok(None);
            }
            MessageType::PipeFin
                if pipe.state == PipeState::Open
                    && !pipe.accept_pending
                    && !pipe.receive_closed =>
            {
                pipe.receive_closed = true;
                self.controls.retain(|frame| {
                    frame.request_id() != id || frame.message_type() != MessageType::PipeCredit
                });
                self.retire_finished_pipe(id);
                SessionEvent::PipeFin(id)
            }
            _ => return Err(protocol("unexpected frame for pipe state")),
        };
        Ok(Some(event))
    }
}

fn is_pipe_control(frame: &Frame, id: u64) -> bool {
    frame.request_id() == id
        && matches!(
            frame.message_type(),
            MessageType::PipeOpen | MessageType::PipeAccept | MessageType::PipeCredit
        )
}

fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_BYTES).contains(&name.len())
}

fn encode_status(code: u16, message: &str) -> Result<Vec<u8>, SessionError> {
    if code == 0 || message.len() > MAX_DIAGNOSTIC_BYTES {
        return Err(SessionError::InvalidCommand(
            "invalid status code or diagnostic",
        ));
    }
    let mut payload = Vec::with_capacity(2 + message.len());
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(message.as_bytes());
    Ok(payload)
}

fn decode_status(payload: &[u8]) -> Result<(u16, String), SessionError> {
    let invalid = || SessionError::Protocol("invalid status code or diagnostic");
    let (code, diagnostic) = payload.split_first_chunk::<2>().ok_or_else(invalid)?;
    let code = u16::from_be_bytes(*code);
    if code == 0 || diagnostic.len() > MAX_DIAGNOSTIC_BYTES {
        return Err(invalid());
    }
    let diagnostic = std::str::from_utf8(diagnostic).map_err(|_| invalid())?;
    Ok((code, diagnostic.into()))
}

fn decode_credit(payload: &[u8]) -> Result<u32, SessionError> {
    let invalid = || SessionError::Protocol("credit must be one positive u32");
    let bytes = payload.try_into().map_err(|_| invalid())?;
    let credit = u32::from_be_bytes(bytes);
    if credit == 0 {
        return Err(invalid());
    }
    Ok(credit)
}
