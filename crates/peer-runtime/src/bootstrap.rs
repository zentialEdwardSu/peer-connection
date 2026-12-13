//! Typed records on a secure BLE bootstrap channel.
//!
//! After resumption the responder confirms the initiator by authenticating and
//! decoding its Request. The responder may start Wi-Fi admission after that Request.
//! C0/C1 should measure the Kindle BLE cold start against the two-second target.

use std::fmt;

use peer_proto::bootstrap::{
    self, BootstrapMessage, BootstrapRequest, HandoffId, Record, RecordKind,
};
use peer_security::{
    PeerId,
    bootstrap::{BootstrapChannel, BootstrapError, BootstrapKind, PendingBootstrap},
    noise::{NoiseError, NoiseResponder},
};

mod ble;
pub mod diagnostic;
pub mod handoff;
mod pair;
pub mod production;

pub use production::{
    HandoffInfo, HandoffSession, HandoffStage, Invitation as PairingInvitation, P2pClientMode,
    SpakeInvitation,
    live::{ConnectOptions, ConnectionRoute, StageObserver, WifiDirectOptions},
};

const RESUME_REQUEST_SEQUENCE: u16 = 2;
const PAIR_REQUEST_SEQUENCE: u16 = 4;

/// An authenticated bootstrap record failed validation or protection.
#[derive(Debug)]
pub enum Error {
    /// The typed record codec rejected the record.
    Wire(bootstrap::Error),
    /// Bootstrap authentication, record sequencing, or handoff failed.
    Security(BootstrapError),
    /// Noise did not authenticate the responder's first application record.
    Noise(NoiseError),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(error) => error.fmt(formatter),
            Self::Security(error) => error.fmt(formatter),
            Self::Noise(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Wire(error) => Some(error),
            Self::Security(error) => Some(error),
            Self::Noise(error) => Some(error),
        }
    }
}

impl From<bootstrap::Error> for Error {
    fn from(error: bootstrap::Error) -> Self {
        Self::Wire(error)
    }
}

impl From<BootstrapError> for Error {
    fn from(error: BootstrapError) -> Self {
        Self::Security(error)
    }
}

impl From<NoiseError> for Error {
    fn from(error: NoiseError) -> Self {
        Self::Noise(error)
    }
}

/// A secure BLE channel that sends and receives typed bootstrap records.
pub struct SecureBootstrap(BootstrapChannel);

impl SecureBootstrap {
    /// Starts typed record exchange using a channel established by SPAKE2 or Noise.
    #[must_use]
    pub const fn new(channel: BootstrapChannel) -> Self {
        Self(channel)
    }

    /// Authenticates the first Request on the provisional Noise responder channel.
    ///
    /// A successful call releases the channel and typed Request for Wi-Fi admission.
    ///
    /// # Errors
    /// Returns an error for a malformed, unexpected, or unauthenticated Request.
    pub fn confirm_resume(
        responder: NoiseResponder,
        record: &Record,
    ) -> Result<(Self, BootstrapRequest), Error> {
        Self::check_resume_record(record)?;
        let (channel, plaintext) = responder.confirm(record.sequence, &record.payload)?;
        Ok((
            Self(channel),
            Self::decode_resume_request(record.kind, &plaintext)?,
        ))
    }

    /// Authenticates the first Request of a pinned Noise exchange and returns its verified peer.
    ///
    /// # Errors
    /// Rejects a malformed or unauthenticated Request and exchanges without a pinned identity.
    pub fn confirm_resume_peer(
        responder: NoiseResponder,
        record: &Record,
    ) -> Result<(Self, BootstrapRequest, PeerId), Error> {
        Self::check_resume_record(record)?;
        let (channel, plaintext, peer) =
            responder.confirm_with_peer(record.sequence, &record.payload)?;
        Ok((
            Self(channel),
            Self::decode_resume_request(record.kind, &plaintext)?,
            peer,
        ))
    }

    fn check_resume_record(record: &Record) -> Result<(), Error> {
        if record.kind != RecordKind::EncryptedRequest || record.sequence != RESUME_REQUEST_SEQUENCE
        {
            return Err(BootstrapError::State.into());
        }
        record.kind.validate_length(record.payload.len())?;
        Ok(())
    }

    fn decode_resume_request(
        kind: RecordKind,
        plaintext: &[u8],
    ) -> Result<BootstrapRequest, Error> {
        let BootstrapMessage::Request(request) = BootstrapMessage::decode(kind, plaintext)? else {
            return Err(BootstrapError::State.into());
        };
        Ok(request)
    }

    /// Encodes and protects the next outbound record using zeroizing plaintext storage.
    ///
    /// # Errors
    /// A malformed message or a channel failure closes the channel.
    pub fn seal(&mut self, sequence: u16, message: &BootstrapMessage<'_>) -> Result<Record, Error> {
        let length = message.encoded_len().inspect_err(|_| self.0.cancel())?;
        let kind = message.record_kind();
        let protected_kind = protected_kind(kind).inspect_err(|_| self.0.cancel())?;
        let payload = self
            .0
            .seal_with(protected_kind, sequence, length, |output| {
                message.encode_into(output).is_ok()
            })?;
        Ok(Record {
            kind,
            sequence,
            payload,
        })
    }

    /// Authenticates the next inbound record and exposes its decoded fields to `consume`.
    ///
    /// Borrowed credentials are valid only during the callback. The decrypted
    /// buffer is zeroized when the callback returns.
    ///
    /// # Errors
    /// A malformed or out-of-order record closes the channel.
    pub fn open<T>(
        &mut self,
        record: &Record,
        consume: impl for<'a> FnOnce(BootstrapMessage<'a>) -> T,
    ) -> Result<T, Error> {
        let kind = protected_kind(record.kind).inspect_err(|_| self.0.cancel())?;
        let plaintext = self.0.open(kind, record.sequence, &record.payload)?;
        let message =
            BootstrapMessage::decode(record.kind, &plaintext).inspect_err(|_| self.0.cancel())?;
        Ok(consume(message))
    }

    /// Consumes the accepted exchange and returns its one-time TLS handoff.
    ///
    /// # Errors
    /// Returns an error if the exchange did not complete or has expired.
    pub fn into_pending(self) -> Result<PendingBootstrap, Error> {
        Ok(self.0.into_pending()?)
    }
}

/// Generates a nonzero handoff identifier with operating-system randomness.
///
/// # Errors
/// Returns an error if entropy is unavailable.
pub fn new_handoff_id() -> Result<HandoffId, Error> {
    loop {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|_| BootstrapError::Random)?;
        if let Ok(id) = HandoffId::new(bytes) {
            return Ok(id);
        }
    }
}

/// Wraps the payload of a specific SPAKE2 or resumption flight for transmission.
///
/// # Errors
/// Returns an error if the kind is outside the handshake or the payload length is incorrect.
pub fn encode_handshake(kind: RecordKind, payload: &[u8]) -> Result<Record, Error> {
    let sequence = kind
        .handshake_sequence()
        .ok_or(bootstrap::Error::WrongMode)?;
    kind.validate_length(payload.len())?;
    Ok(Record {
        kind,
        sequence,
        payload: payload.to_vec(),
    })
}

/// Borrows the exact payload of the expected SPAKE2 or resumption flight.
///
/// # Errors
/// Returns an error if the kind, sequence, or payload length differs from the expected flight.
pub fn decode_handshake(expected: RecordKind, record: &Record) -> Result<&[u8], Error> {
    let sequence = expected
        .handshake_sequence()
        .ok_or(bootstrap::Error::WrongMode)?;
    if record.kind != expected || record.sequence != sequence {
        return Err(BootstrapError::State.into());
    }
    expected.validate_length(record.payload.len())?;
    Ok(&record.payload)
}

fn protected_kind(kind: RecordKind) -> Result<BootstrapKind, Error> {
    match kind {
        RecordKind::EncryptedRequest => Ok(BootstrapKind::Request),
        RecordKind::EncryptedOffer => Ok(BootstrapKind::Offer),
        RecordKind::EncryptedAccept => Ok(BootstrapKind::Accept),
        RecordKind::EncryptedAbort => Ok(BootstrapKind::Abort),
        _ => Err(bootstrap::Error::WrongMode.into()),
    }
}

#[cfg(test)]
mod tests;
