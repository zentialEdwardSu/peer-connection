#![forbid(unsafe_code)]

//! V5 peer pairing, identity storage, and pinned mutual TLS.

pub mod bootstrap;
pub mod noise;
mod pairing;
mod storage;
mod tls;

pub use pairing::{AuthenticatedPin, Confirm, Exchange, Pairing, PendingPin, Role};
pub use storage::{FirstPinSnapshot, Identity, PinStore};
pub use tls::{
    ALPN, SuiteOrder, TlsPolicy, client_config, client_config_with_policy, peer_id_from_spki,
    pending_client_config, pending_server_config, server_config, server_config_with_policy,
};

/// SHA-256 digest of the peer's DER-encoded Ed25519 `SubjectPublicKeyInfo`.
pub type PeerId = [u8; 32];

/// Pairing, identity, TLS configuration, or pin storage failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The code is not six ASCII decimal digits.
    #[error("invalid pairing code")]
    InvalidCode,
    /// The peer advertised the local identity or repeated the local nonce.
    #[error("invalid pairing hello")]
    InvalidHello,
    /// SPAKE2 rejected the key share or confirmation.
    #[error("pairing exchange failed")]
    Pairing,
    /// The system random generator failed.
    #[error("system random generator failed")]
    Random,
    /// The stored identity is invalid.
    #[error("invalid Ed25519 identity")]
    InvalidIdentity,
    /// The public key encoding is invalid.
    #[error("invalid Ed25519 DER SubjectPublicKeyInfo")]
    InvalidSpki,
    /// The TLS stream failed to prove the pending identity with V5 ALPN.
    #[error("pending TLS authentication failed")]
    Authentication,
    /// The requested peer is not in the pin store.
    #[error("unknown peer pin")]
    UnknownPeer,
    /// An existing pin or a concurrent update prevents the first commit.
    #[error("first pin commit conflicts with current trust")]
    FirstPinConflict,
    /// The pin database is malformed.
    #[error("invalid pin store")]
    InvalidStore,
    /// Another process or handle owns the pin database.
    #[error("pin store already open")]
    StoreInUse,
    /// TLS configuration failed.
    #[error(transparent)]
    Tls(#[from] rustls::Error),
    /// Identity or pin database I/O failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The new pin state is visible, but directory synchronization failed.
    #[error("pin change applied but directory sync failed: {0}")]
    CommittedNotSynced(std::io::Error),
}
