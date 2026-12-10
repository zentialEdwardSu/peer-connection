use std::fmt;

use sha2::{Digest, Sha256};

/// Stable identifier assigned by the application to a resumable transfer.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TransferId(pub [u8; 16]);

/// A persisted checkpoint for a contiguous, durable transfer prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamCheckpoint {
    transfer_id: TransferId,
    offset: u64,
    digest: [u8; 32],
}

impl StreamCheckpoint {
    /// Size of the versioned on-disk checkpoint representation.
    pub const ENCODED_LEN: usize = 60;

    /// Identifies the application transfer to resume.
    #[must_use]
    pub const fn transfer_id(self) -> TransferId {
        self.transfer_id
    }

    /// Offset of the next byte to append.
    #[must_use]
    pub const fn offset(self) -> u64 {
        self.offset
    }

    /// SHA-256 of bytes strictly before the checkpoint offset.
    #[must_use]
    pub const fn digest(self) -> [u8; 32] {
        self.digest
    }

    /// Encodes a checkpoint for the owner's durable storage.
    #[must_use]
    pub fn encode(self) -> [u8; Self::ENCODED_LEN] {
        let mut bytes = [0; Self::ENCODED_LEN];
        bytes[..4].copy_from_slice(b"PSC1");
        bytes[4..20].copy_from_slice(&self.transfer_id.0);
        bytes[20..28].copy_from_slice(&self.offset.to_be_bytes());
        bytes[28..].copy_from_slice(&self.digest);
        bytes
    }

    /// Decodes a stored checkpoint. Use a verifier to check its durable prefix.
    ///
    /// # Errors
    ///
    /// Returns an error if the length or format version is invalid.
    pub fn decode(bytes: &[u8]) -> Result<Self, ResumeError> {
        if bytes.len() != Self::ENCODED_LEN || &bytes[..4] != b"PSC1" {
            return Err(ResumeError::InvalidCheckpoint);
        }
        Ok(Self {
            transfer_id: TransferId(
                bytes[4..20]
                    .try_into()
                    .map_err(|_| ResumeError::InvalidCheckpoint)?,
            ),
            offset: u64::from_be_bytes(
                bytes[20..28]
                    .try_into()
                    .map_err(|_| ResumeError::InvalidCheckpoint)?,
            ),
            digest: bytes[28..]
                .try_into()
                .map_err(|_| ResumeError::InvalidCheckpoint)?,
        })
    }
}

/// A failed checkpoint restoration, chunk append, or final verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResumeError {
    /// The stored checkpoint encoding is invalid.
    InvalidCheckpoint,
    /// The checkpoint was issued for another transfer.
    TransferMismatch,
    /// The received bytes start at the wrong offset or end at the wrong length.
    OffsetMismatch {
        /// The expected byte offset.
        expected: u64,
        /// The actual byte offset.
        actual: u64,
    },
    /// The next offset cannot be represented.
    OffsetOverflow,
    /// The content differs from the expected SHA-256 digest.
    DigestMismatch,
}

impl fmt::Display for ResumeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCheckpoint => f.write_str("invalid transfer checkpoint"),
            Self::TransferMismatch => f.write_str("checkpoint belongs to another transfer"),
            Self::OffsetMismatch { expected, actual } => {
                write!(f, "expected offset {expected}, got {actual}")
            }
            Self::OffsetOverflow => f.write_str("transfer offset overflow"),
            Self::DigestMismatch => f.write_str("transfer SHA-256 digest mismatch"),
        }
    }
}

impl std::error::Error for ResumeError {}

/// Tracks a transfer's contiguous bytes and verifies a persisted prefix before resuming.
///
/// The owner writes and durably commits the bytes before advancing its
/// checkpoint. A new business session must explicitly negotiate transfer
/// resumption using its service's transfer identifier and verified offset.
#[derive(Debug)]
pub struct TransferVerifier {
    transfer_id: TransferId,
    offset: u64,
    hash: Sha256,
}

impl TransferVerifier {
    /// Starts verification at offset zero.
    #[must_use]
    pub fn new(transfer_id: TransferId) -> Self {
        Self {
            transfer_id,
            offset: 0,
            hash: Sha256::new(),
        }
    }

    /// Returns the next expected byte offset.
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// Records one contiguous chunk through the supplied absolute offset.
    ///
    /// # Errors
    ///
    /// Returns an error if the chunk starts at the wrong offset or would
    /// overflow the offset counter. The verifier is unchanged on error.
    pub fn append(&mut self, offset: u64, bytes: &[u8]) -> Result<(), ResumeError> {
        if offset != self.offset {
            return Err(ResumeError::OffsetMismatch {
                expected: self.offset,
                actual: offset,
            });
        }
        let length = u64::try_from(bytes.len()).map_err(|_| ResumeError::OffsetOverflow)?;
        let next = self
            .offset
            .checked_add(length)
            .ok_or(ResumeError::OffsetOverflow)?;
        self.hash.update(bytes);
        self.offset = next;
        Ok(())
    }

    /// Snapshots the size and digest of the supplied prefix.
    #[must_use]
    pub fn checkpoint(&self) -> StreamCheckpoint {
        StreamCheckpoint {
            transfer_id: self.transfer_id,
            offset: self.offset,
            digest: self.hash.clone().finalize().into(),
        }
    }

    /// Checks the reconstructed durable prefix before the owner resumes.
    ///
    /// Create a fresh verifier and append the persisted prefix in order before
    /// calling this method. The same verifier continues from the checked offset
    /// on success.
    ///
    /// # Errors
    ///
    /// Returns an error for a different transfer, length, or digest.
    pub fn verify_checkpoint(&self, persisted: StreamCheckpoint) -> Result<(), ResumeError> {
        if persisted.transfer_id != self.transfer_id {
            return Err(ResumeError::TransferMismatch);
        }
        self.verify_complete(persisted.offset, persisted.digest)
    }

    /// Validates the receiver's completed length and SHA-256 digest against a
    /// manifest or expected transfer content.
    ///
    /// # Errors
    ///
    /// Returns an error if the content length or digest differs.
    pub fn verify_complete(&self, length: u64, digest: [u8; 32]) -> Result<(), ResumeError> {
        if self.offset != length {
            return Err(ResumeError::OffsetMismatch {
                expected: length,
                actual: self.offset,
            });
        }
        if self.checkpoint().digest != digest {
            return Err(ResumeError::DigestMismatch);
        }
        Ok(())
    }
}
