//! Tokio SDK for authenticated V5 sessions and LAN discovery.

pub mod bootstrap;
mod continuity;
mod discovery;
mod nearby;
mod session;
mod temporary;
mod transfer;
mod transport;
mod wireless;

use std::{
    io,
    sync::{Arc, Mutex},
};

pub use discovery::Candidate;
pub use nearby::{
    BluetoothStatus, Connection, Device, DeviceId, DirectRole, Discovery, DiscoveryEvent,
    DiscoveryOptions, DiscoverySources, PeerSdk,
};
pub use peer_core::{Carrier, LinkRoute, StreamCheckpoint, TransferId};
pub use peer_platform::bluetooth::BluetoothPairingMode;
pub use peer_platform::{LocalInterfaceLease, PathKind};

/// Caller-selected business transport. A missing carrier permits negotiation
/// only within the selected medium. Discovery and GATT are never data links.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkSelection {
    /// Physical route, including the distinction between a LAN and a hotspot.
    pub path: PathKind,
    /// Required carrier, or `None` to negotiate within this route.
    pub carrier: Option<Carrier>,
}

impl LinkSelection {
    /// Choose a medium and negotiate a supported carrier on that medium.
    #[must_use]
    pub const fn new(path: PathKind) -> Self {
        Self {
            path,
            carrier: None,
        }
    }

    /// Require both a particular medium and a particular carrier.
    #[must_use]
    pub const fn exact(path: PathKind, carrier: Carrier) -> Self {
        Self {
            path,
            carrier: Some(carrier),
        }
    }

    /// Whether this selection can describe a business path in the current build.
    /// Runtime availability still depends on the adapter, peer and permissions.
    #[must_use]
    pub const fn is_supported(self) -> bool {
        match (self.path, self.carrier) {
            (_, None) | (PathKind::Bluetooth, Some(Carrier::Rfcomm)) => true,
            (PathKind::Bluetooth, _) => false,
            (_, Some(Carrier::Tcp)) => true,
            (_, Some(Carrier::Quic)) => cfg!(feature = "quic"),
            _ => false,
        }
    }
}
#[cfg(feature = "quic")]
pub use peer_quic::{Config as QuicConfig, ConnectionStats, UdpBackend, UdpBufferConfig};
pub use peer_security::{PeerId, SuiteOrder, TlsPolicy};
pub use session::{
    CloseReason, ConnectedPeer, Event, IncomingCall, IncomingPipe, Pipe, PipeReader, PipeWriter,
};
pub use transfer::ResumableFile;
pub use transport::{
    BleProvisioner, BluetoothHost, Client, Host, Invitation, InvitationIssuer, PeerRuntime,
    SessionPaths, TransportPolicy,
};

// Expose handle types to diagnostics without logging pins, keys or endpoint details.
macro_rules! debug_handle {
    ($($handle:ty),+ $(,)?) => {$(
        impl std::fmt::Debug for $handle {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($handle)).finish_non_exhaustive()
            }
        }
    )+};
}
debug_handle!(
    PeerSdk,
    Discovery,
    PeerRuntime,
    ConnectedPeer,
    Connection,
    Pipe,
    Host,
    Client
);

/// An SDK operation failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The socket or filesystem reported an I/O error.
    Io(io::Error),
    /// A QUIC transport operation failed.
    #[cfg(feature = "quic")]
    Quic(peer_quic::Error),
    /// The frame codec rejected a frame.
    Frame(peer_proto::FrameError),
    /// Pairing, identity persistence, or authentication failed.
    Security(peer_security::Error),
    /// The state machine rejected a local command or a peer message.
    Session(peer_core::SessionError),
    /// The caller explicitly cancelled the operation.
    Cancelled,
    /// The operation exceeded its deadline.
    Timeout,
    /// A simultaneous caller received the shared transport failure.
    SharedDial(Arc<Self>),
    /// A pairing invitation is unavailable, expired, or already used.
    InvitationUnavailable,
    /// The named peer is absent from the pin store.
    UntrustedPeer,
    /// A session closed before the operation completed.
    Disconnected,
    /// The peer rejected a call or a pipe.
    Rejected {
        /// The peer-supplied reason code.
        code: u16,
        /// The peer-supplied message.
        message: String,
    },
    /// An invalid transport or pairing message was received.
    Protocol(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O: {e}"),
            #[cfg(feature = "quic")]
            Self::Quic(e) => write!(f, "QUIC: {e}"),
            Self::Frame(e) => write!(f, "frame: {e}"),
            Self::Security(e) => write!(f, "security: {e}"),
            Self::Session(e) => write!(f, "session: {e}"),
            Self::Cancelled => f.write_str("operation cancelled"),
            Self::Timeout => f.write_str("operation timed out"),
            Self::SharedDial(error) => error.fmt(f),
            Self::InvitationUnavailable => f.write_str("pairing invitation unavailable"),
            Self::UntrustedPeer => f.write_str("peer is not pinned"),
            Self::Disconnected => f.write_str("session disconnected"),
            Self::Rejected { code, message } => {
                write!(f, "peer rejected the operation ({code}): {message}")
            }
            Self::Protocol(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::SharedDial(error) => Some(error.as_ref()),
            #[cfg(feature = "quic")]
            Self::Quic(e) => Some(e),
            Self::Frame(e) => Some(e),
            Self::Security(e) => Some(e),
            Self::Session(e) => Some(e),
            _ => None,
        }
    }
}

impl Error {
    /// Whether opening the persistent trust store failed due to a concurrent writer.
    #[must_use]
    pub fn is_store_in_use(&self) -> bool {
        matches!(
            self.root_cause(),
            Self::Security(peer_security::Error::StoreInUse)
        )
    }

    /// Returns the underlying failure even for a coalesced dial.
    #[must_use]
    pub fn root_cause(&self) -> &Self {
        let mut cause = self;
        while let Self::SharedDial(inner) = cause {
            cause = inner;
        }
        cause
    }

    fn from_dial(error: Arc<Self>) -> Self {
        match Arc::try_unwrap(error) {
            Ok(error) => error,
            Err(shared) => match shared.as_ref() {
                Self::Cancelled => Self::Cancelled,
                Self::Timeout => Self::Timeout,
                Self::InvitationUnavailable => Self::InvitationUnavailable,
                Self::Rejected { code, message } => Self::Rejected {
                    code: *code,
                    message: message.clone(),
                },
                Self::Disconnected => Self::Disconnected,
                Self::UntrustedPeer => Self::UntrustedPeer,
                Self::Protocol(message) => Self::Protocol(message),
                _ => Self::SharedDial(shared),
            },
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<peer_proto::FrameError> for Error {
    fn from(e: peer_proto::FrameError) -> Self {
        Self::Frame(e)
    }
}

impl From<peer_security::Error> for Error {
    fn from(e: peer_security::Error) -> Self {
        Self::Security(e)
    }
}

impl From<peer_core::SessionError> for Error {
    fn from(e: peer_core::SessionError) -> Self {
        Self::Session(e)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn random(bytes: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(bytes)
        .map_err(|_| io::Error::other("operating-system randomness unavailable").into())
}

#[cfg(feature = "quic")]
impl From<peer_quic::Error> for Error {
    fn from(error: peer_quic::Error) -> Self {
        match error {
            peer_quic::Error::Rejected { code, message } => Self::Rejected { code, message },
            peer_quic::Error::Timeout => Self::Timeout,
            peer_quic::Error::Closed => Self::Disconnected,
            error => Self::Quic(error),
        }
    }
}
