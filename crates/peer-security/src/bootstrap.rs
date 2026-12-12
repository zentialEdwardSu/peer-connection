//! Authenticated BLE bootstrap for initial pairing and pinned reconnect.

mod channel;
pub mod diagnostic;
mod spake;

pub use channel::{BootstrapChannel, BootstrapKind, BootstrapProof, PendingBootstrap};
pub use spake::{
    InitiatorConfirmation, ResponderConfirmation, SpakeConfirmation, SpakeExchange,
    SpakeInvitation, WaitingForResponder,
};

const VERSION: u16 = 1;
const VERSION_FLAGS: u8 = 0x10;
const CAPABILITY_MASK: u16 = 0x0007;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Purpose {
    Production,
    Diagnostic,
}

/// An ordered role in the BLE bootstrap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BootstrapRole {
    /// Starts the exchange and requests a data path.
    Initiator = 1,
    /// Responds to the exchange and offers a data path.
    Responder = 2,
}

impl BootstrapRole {
    pub(crate) fn peer(self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }

    fn ordered<T>(self, local: T, remote: T) -> (T, T) {
        match self {
            Self::Initiator => (local, remote),
            Self::Responder => (remote, local),
        }
    }
}

/// The 36-byte initial BLE hello, containing only randomness, version, and capabilities.
#[derive(Clone, Copy)]
pub struct BootstrapHello([u8; 36]);

impl BootstrapHello {
    /// Generate a fresh hello with the supported capability bits.
    ///
    /// # Errors
    ///
    /// Returns an error for reserved capability bits or entropy failure.
    pub fn generate(capabilities: u16) -> Result<Self, BootstrapError> {
        use ring::rand::SecureRandom;

        let mut bytes = [0; 36];
        ring::rand::SystemRandom::new()
            .fill(&mut bytes[..32])
            .map_err(|_| BootstrapError::Random)?;
        bytes[32..34].copy_from_slice(&VERSION.to_be_bytes());
        bytes[34..].copy_from_slice(&capabilities.to_be_bytes());
        Self::decode(&bytes)
    }

    /// Decode a canonical BLE hello.
    ///
    /// # Errors
    ///
    /// Returns an error for an incorrect length, version, or capability bits.
    pub fn decode(bytes: &[u8]) -> Result<Self, BootstrapError> {
        let bytes: [u8; 36] = bytes.try_into().map_err(|_| BootstrapError::Malformed)?;
        let hello = Self(bytes);
        if hello.0[32..34] != VERSION.to_be_bytes() || hello.capabilities() & !CAPABILITY_MASK != 0
        {
            return Err(BootstrapError::Malformed);
        }
        Ok(hello)
    }

    /// Encode the canonical BLE hello.
    #[must_use]
    pub fn encode(&self) -> [u8; 36] {
        self.0
    }

    /// Capabilities advertised by this hello.
    #[must_use]
    pub fn capabilities(&self) -> u16 {
        u16::from_be_bytes([self.0[34], self.0[35]])
    }
}

/// A terminal BLE bootstrap failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BootstrapError {
    /// The invitation did not contain six ASCII decimal digits.
    #[error("invalid BLE pairing code")]
    InvalidCode,
    /// The invitation or accepted handoff expired.
    #[error("BLE bootstrap expired")]
    Expired,
    /// The system random generator failed.
    #[error("system random generator failed")]
    Random,
    /// The record was malformed or contradicted authenticated metadata.
    #[error("malformed BLE bootstrap record")]
    Malformed,
    /// The record was out of sequence, had the wrong role, or followed closure.
    #[error("invalid BLE bootstrap state")]
    State,
    /// The remote party or ciphertext could not be authenticated.
    #[error("BLE bootstrap authentication failed")]
    Authentication,
    /// The captured trust epoch is no longer current.
    #[error("BLE bootstrap trust was revoked")]
    Revoked,
}
