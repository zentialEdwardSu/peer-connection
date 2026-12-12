use std::fmt;

const CONTROL: u8 = 1;
// Stream kind 2 is reserved.
const PIPE: u8 = 3;

/// Preface at the start of a V5 QUIC bidirectional stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuicStream {
    /// Start a directly connected control stream.
    Control,
    /// Start a native pipe stream.
    Pipe,
}

impl QuicStream {
    /// Encodes the preface.
    #[must_use]
    pub const fn encode(self) -> [u8; 1] {
        [match self {
            Self::Control => CONTROL,
            Self::Pipe => PIPE,
        }]
    }

    /// Returns the exact preface length, including the leading kind byte.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown kind.
    pub const fn encoded_len(kind: u8) -> Result<usize, QuicStreamError> {
        match kind {
            CONTROL | PIPE => Ok(1),
            _ => Err(QuicStreamError::UnknownKind(kind)),
        }
    }

    /// Decodes an exact preface, excluding any subsequent frame bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown kind or incorrect length.
    pub fn decode(wire: &[u8]) -> Result<Self, QuicStreamError> {
        let [kind] = wire else {
            return Err(QuicStreamError::InvalidLength);
        };
        match *kind {
            CONTROL => Ok(Self::Control),
            PIPE => Ok(Self::Pipe),
            kind => Err(QuicStreamError::UnknownKind(kind)),
        }
    }
}

/// An invalid QUIC stream preface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuicStreamError {
    /// The first byte does not identify a V5 stream.
    UnknownKind(u8),
    /// The slice does not contain exactly one preface.
    InvalidLength,
}

impl fmt::Display for QuicStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKind(kind) => write!(f, "unknown QUIC stream kind {kind:#04x}"),
            Self::InvalidLength => f.write_str("incorrect QUIC stream preface length"),
        }
    }
}

impl std::error::Error for QuicStreamError {}
