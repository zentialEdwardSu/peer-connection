//! Deterministic handling of a V5 session. The owner supplies the clock and performs all I/O.

#![forbid(unsafe_code)]

mod session;
mod transfer;

pub use session::{
    Action, Carrier, ClockRegression, Command, Core, Event, INITIAL_PIPE_CREDIT, LinkIdentity,
    LinkRoute, MAX_PENDING_CALLS, MAX_PIPES, MAX_QUEUED_CONTROLS, Medium, NetworkRole, Role, Route,
    SessionError, SessionEvent,
};
pub use transfer::{ResumeError, StreamCheckpoint, TransferId, TransferVerifier};
