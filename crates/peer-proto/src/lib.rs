//! Synchronous framing for the V5 wire protocol.

#![forbid(unsafe_code)]

use std::fmt;

mod discovery;
mod quic;
pub use discovery::{Discovery, DiscoveryError};
pub use quic::{MAX_UPGRADE_TTL_MS, QuicAttachment, QuicStream, QuicStreamError, Upgrade};

const PREFIX_LEN: usize = 4;
const HEADER_LEN: usize = 16;
const VERSION: u8 = 5;

/// Maximum wire size of a frame, including the length prefix.
pub const MAX_FRAME_LEN: usize = 16 * 1024;
/// Maximum number of payload bytes in a frame.
pub const MAX_PAYLOAD_LEN: usize = MAX_FRAME_LEN - HEADER_LEN;

/// Mandatory V5 frame discriminants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum MessageType {
    /// Request a matching `Pong`.
    Ping = 0x01,
    /// Reply to a `Ping`.
    Pong = 0x02,
    /// Start an application request.
    Call = 0x03,
    /// Complete a call.
    Reply = 0x04,
    /// Deliver an unsolicited application message.
    Notify = 0x05,
    /// Request a named duplex pipe.
    PipeOpen = 0x10,
    /// Grant initial flow credit in both directions.
    PipeAccept = 0x11,
    /// Decline a pending pipe.
    PipeReject = 0x12,
    /// Transfer bytes on an admitted pipe.
    PipeData = 0x13,
    /// Return consumed receive credit.
    PipeCredit = 0x14,
    /// Close the sender’s half of a pipe.
    PipeFin = 0x15,
    /// Abort a pipe in both directions.
    PipeReset = 0x16,
    /// One flight on a dedicated pairing connection.
    Pair = 0x20,
    /// Report a request or connection error.
    Error = 0x21,
    /// Negotiate attaching a QUIC connection to a TCP session.
    Upgrade = 0x22,
}

impl TryFrom<u8> for MessageType {
    type Error = FrameError;

    fn try_from(value: u8) -> Result<Self, FrameError> {
        match value {
            0x01 => Ok(Self::Ping),
            0x02 => Ok(Self::Pong),
            0x03 => Ok(Self::Call),
            0x04 => Ok(Self::Reply),
            0x05 => Ok(Self::Notify),
            0x10 => Ok(Self::PipeOpen),
            0x11 => Ok(Self::PipeAccept),
            0x12 => Ok(Self::PipeReject),
            0x13 => Ok(Self::PipeData),
            0x14 => Ok(Self::PipeCredit),
            0x15 => Ok(Self::PipeFin),
            0x16 => Ok(Self::PipeReset),
            0x20 => Ok(Self::Pair),
            0x21 => Ok(Self::Error),
            0x22 => Ok(Self::Upgrade),
            kind => Err(FrameError::UnknownMessageType(kind)),
        }
    }
}

impl MessageType {
    fn validate_header(self, id: u64, size: usize) -> Result<(), FrameError> {
        let valid_id = match self {
            Self::Pair | Self::Notify => id == 0,
            Self::Ping | Self::Pong | Self::Error => true,
            _ => id != 0,
        };
        let valid_size = match self {
            Self::PipeAccept | Self::PipeFin => size == 0,
            Self::PipeCredit => size == 4,
            Self::PipeOpen => (1..=128).contains(&size),
            Self::PipeData => size > 0,
            Self::PipeReject | Self::PipeReset | Self::Error => (2..=258).contains(&size),
            Self::Pair => matches!(size, 1 | 33 | 65 | 66),
            Self::Upgrade => Upgrade::valid_payload_len(size),
            _ => true,
        };
        if valid_id && valid_size {
            Ok(())
        } else {
            Err(FrameError::InvalidFields(self))
        }
    }

    fn validate_body(self, body: &[u8]) -> Result<(), FrameError> {
        let valid = match self {
            Self::PipeOpen => std::str::from_utf8(body).is_ok(),
            Self::PipeCredit => body != [0; 4],
            Self::PipeReject | Self::PipeReset | Self::Error => {
                body[..2] != [0, 0] && std::str::from_utf8(&body[2..]).is_ok()
            }
            Self::Pair => matches!(
                (body[0], body.len()),
                (1 | 2, 65) | (3 | 4, 66) | (5 | 6, 33) | (7 | 8, 1)
            ),
            Self::Upgrade => Upgrade::decode(body).is_ok(),
            _ => true,
        };
        if valid {
            Ok(())
        } else {
            Err(FrameError::InvalidFields(self))
        }
    }
}

/// A decoded V5 frame with a bounded payload.
#[derive(Clone, Eq, PartialEq)]
pub struct Frame {
    message_type: MessageType,
    request_id: u64,
    payload: Vec<u8>,
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut frame = f.debug_struct("Frame");
        frame
            .field("message_type", &self.message_type)
            .field("request_id", &self.request_id);
        if self.message_type == MessageType::Upgrade {
            frame.finish_non_exhaustive()
        } else {
            frame.field("payload", &self.payload).finish()
        }
    }
}

impl Frame {
    /// Creates a frame from a message type, request ID, and owned payload.
    ///
    /// # Errors
    ///
    /// Returns an error if the payload exceeds [`MAX_PAYLOAD_LEN`] or its
    /// encoding or identifier is invalid for the given message type.
    pub fn new(
        message_type: MessageType,
        request_id: u64,
        payload: Vec<u8>,
    ) -> Result<Self, FrameError> {
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(FrameError::PayloadTooLarge(payload.len()));
        }
        message_type.validate_header(request_id, payload.len())?;
        message_type.validate_body(&payload)?;
        Ok(Self {
            message_type,
            request_id,
            payload,
        })
    }

    /// Returns the validated message type.
    #[must_use]
    pub const fn message_type(&self) -> MessageType {
        self.message_type
    }

    /// Returns the request or pipe identifier from the header.
    #[must_use]
    pub const fn request_id(&self) -> u64 {
        self.request_id
    }

    /// Borrows the payload bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Takes ownership of the payload bytes.
    #[must_use]
    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }

    /// Encodes this frame with a big-endian length prefix.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let frame_len = HEADER_LEN + self.payload.len();
        #[allow(
            clippy::cast_possible_truncation,
            reason = "frame length is at most 16 KiB"
        )]
        let length = (frame_len - PREFIX_LEN) as u32;
        let mut bytes = Vec::with_capacity(frame_len);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&[VERSION, 0, 0, self.message_type as u8]);
        bytes.extend_from_slice(&self.request_id.to_be_bytes());
        bytes.extend_from_slice(&self.payload);
        bytes
    }
}

/// An invalid outgoing frame or a terminal stream decoding error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameError {
    /// An outgoing payload exceeds the payload limit.
    PayloadTooLarge(usize),
    /// The length prefix cannot contain the fixed header.
    FrameTooShort(u32),
    /// The length prefix exceeds the frame limit.
    FrameTooLong(u32),
    /// The frame version is not V5.
    UnsupportedVersion(u8),
    /// At least one reserved bit is set.
    NonzeroReserved(u16),
    /// The mandatory message type is unrecognized.
    UnknownMessageType(u8),
    /// A known message has an invalid ID, payload length or payload encoding.
    InvalidFields(MessageType),
    /// EOF arrived partway through a frame.
    TruncatedFrame,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge(len) => {
                write!(f, "payload length {len} exceeds {MAX_PAYLOAD_LEN}")
            }
            Self::FrameTooShort(len) => write!(f, "frame length prefix {len} is too short"),
            Self::FrameTooLong(len) => write!(f, "frame length prefix {len} is too large"),
            Self::UnsupportedVersion(version) => write!(f, "unsupported frame version {version}"),
            Self::NonzeroReserved(bits) => write!(f, "nonzero reserved bits {bits:#06x}"),
            Self::UnknownMessageType(kind) => write!(f, "unknown message type {kind:#04x}"),
            Self::TruncatedFrame => f.write_str("EOF within a frame"),
            Self::InvalidFields(kind) => write!(f, "invalid fields for {kind:?}"),
        }
    }
}

impl std::error::Error for FrameError {}

enum DecodeState {
    Prefix,
    Header {
        frame_len: usize,
    },
    Payload {
        frame_len: usize,
        message_type: MessageType,
        request_id: u64,
    },
    Failed(FrameError),
}

/// Incrementally decodes frames from one byte stream.
///
/// The decoder stages at most one frame inline and allocates an owned payload
/// only after a complete valid frame arrives.
pub struct Decoder {
    bytes: [u8; MAX_FRAME_LEN],
    buffered: usize,
    state: DecodeState,
}

impl Decoder {
    /// Creates a decoder positioned at a frame boundary.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0; MAX_FRAME_LEN],
            buffered: 0,
            state: DecodeState::Prefix,
        }
    }

    /// Consumes bytes from `input` until one frame is decoded or the slice is exhausted.
    ///
    /// `Ok(None)` means more bytes are needed. `Ok(Some(frame))` leaves any
    /// following bytes in `input` for the next call.
    ///
    /// # Errors
    ///
    /// Returns a terminal error as soon as the length or header is invalid.
    /// Subsequent calls return the same error without consuming any bytes.
    pub fn decode(&mut self, input: &mut &[u8]) -> Result<Option<Frame>, FrameError> {
        let result = self.decode_next(input);
        if let Err(error) = result {
            self.state = DecodeState::Failed(error);
        }
        result
    }

    /// Checks EOF and consumes the decoder.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::TruncatedFrame`] for a partial frame, or the earlier
    /// terminal error if decoding failed.
    pub fn finish(self) -> Result<(), FrameError> {
        match self.state {
            DecodeState::Failed(error) => Err(error),
            DecodeState::Prefix if self.buffered == 0 => Ok(()),
            _ => Err(FrameError::TruncatedFrame),
        }
    }

    fn decode_next(&mut self, input: &mut &[u8]) -> Result<Option<Frame>, FrameError> {
        loop {
            match self.state {
                DecodeState::Prefix => {
                    if !self.fill_to(PREFIX_LEN, input) {
                        return Ok(None);
                    }
                    let length = u32::from_be_bytes(
                        self.bytes[..PREFIX_LEN]
                            .try_into()
                            .expect("four-byte prefix"),
                    );
                    let length_usize =
                        usize::try_from(length).map_err(|_| FrameError::FrameTooLong(length))?;
                    if length_usize < HEADER_LEN - PREFIX_LEN {
                        return Err(FrameError::FrameTooShort(length));
                    }
                    if length_usize > MAX_FRAME_LEN - PREFIX_LEN {
                        return Err(FrameError::FrameTooLong(length));
                    }
                    self.state = DecodeState::Header {
                        frame_len: PREFIX_LEN + length_usize,
                    };
                }
                DecodeState::Header { frame_len } => {
                    if !self.fill_to(HEADER_LEN, input) {
                        return Ok(None);
                    }
                    let version = self.bytes[4];
                    if version != VERSION {
                        return Err(FrameError::UnsupportedVersion(version));
                    }
                    let reserved = u16::from_be_bytes([self.bytes[5], self.bytes[6]]);
                    if reserved != 0 {
                        return Err(FrameError::NonzeroReserved(reserved));
                    }
                    let message_type = MessageType::try_from(self.bytes[7])?;
                    let request_id = u64::from_be_bytes(
                        self.bytes[8..HEADER_LEN]
                            .try_into()
                            .expect("eight-byte request ID"),
                    );
                    message_type.validate_header(request_id, frame_len - HEADER_LEN)?;
                    self.state = DecodeState::Payload {
                        frame_len,
                        message_type,
                        request_id,
                    };
                }
                DecodeState::Payload {
                    frame_len,
                    message_type,
                    request_id,
                } => {
                    if !self.fill_to(frame_len, input) {
                        return Ok(None);
                    }
                    message_type.validate_body(&self.bytes[HEADER_LEN..frame_len])?;
                    let frame = Frame {
                        message_type,
                        request_id,
                        payload: self.bytes[HEADER_LEN..frame_len].to_vec(),
                    };
                    self.buffered = 0;
                    self.state = DecodeState::Prefix;
                    return Ok(Some(frame));
                }
                DecodeState::Failed(error) => return Err(error),
            }
        }
    }

    fn fill_to(&mut self, end: usize, input: &mut &[u8]) -> bool {
        let count = (end - self.buffered).min(input.len());
        let (bytes, rest) = input.split_at(count);
        let next = self.buffered + count;
        self.bytes[self.buffered..next].copy_from_slice(bytes);
        self.buffered = next;
        *input = rest;
        next == end
    }
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
