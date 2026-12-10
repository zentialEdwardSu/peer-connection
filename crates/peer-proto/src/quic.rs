use std::fmt;

use crate::{Frame, FrameError, MessageType};

const CONTROL: u8 = 1;
const ATTACH: u8 = 2;
const PIPE: u8 = 3;
const ATTACHMENT_LEN: usize = 16 + 8 + 32;
const QUIC_CARRIER: u8 = 1;
const GRANT_LEN: usize = 8 + ATTACHMENT_LEN;

/// Maximum lifetime advertised in a TCP upgrade grant, in milliseconds.
pub const MAX_UPGRADE_TTL_MS: u32 = 10_000;

/// Proof issued over TCP and presented on the attached QUIC control stream.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct QuicAttachment {
    /// Random identifier for the TCP session.
    pub session_id: [u8; 16],
    /// Nonzero generation for this upgrade attempt.
    pub generation: u64,
    /// Secret, single-use token issued by the TCP server.
    pub attach_token: [u8; 32],
}

impl QuicAttachment {
    fn decode(body: &[u8; ATTACHMENT_LEN]) -> Option<Self> {
        let generation = u64::from_be_bytes(body[16..24].try_into().expect("generation bytes"));
        if generation == 0 {
            return None;
        }
        Some(Self {
            session_id: body[..16].try_into().expect("session ID bytes"),
            generation,
            attach_token: body[24..].try_into().expect("token bytes"),
        })
    }

    fn append_to(self, wire: &mut Vec<u8>) {
        wire.extend_from_slice(&self.session_id);
        wire.extend_from_slice(&self.generation.to_be_bytes());
        wire.extend_from_slice(&self.attach_token);
    }
}

impl fmt::Debug for QuicAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicAttachment")
            .field("session_id", &self.session_id)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// Preface at the start of a V5 QUIC bidirectional stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuicStream {
    /// Start a directly connected control stream.
    Control,
    /// Start a control stream by attaching to an authenticated TCP session.
    Attach(QuicAttachment),
    /// Start a native pipe stream.
    Pipe,
}

impl QuicStream {
    /// Encodes the preface.
    ///
    /// # Errors
    ///
    /// Returns an error if the attachment generation is zero.
    pub fn encode(self) -> Result<Vec<u8>, QuicStreamError> {
        Ok(match self {
            Self::Control => vec![CONTROL],
            Self::Attach(attachment) => {
                if attachment.generation == 0 {
                    return Err(QuicStreamError::InvalidAttachment);
                }
                let mut wire = Vec::with_capacity(1 + ATTACHMENT_LEN);
                wire.push(ATTACH);
                attachment.append_to(&mut wire);
                wire
            }
            Self::Pipe => vec![PIPE],
        })
    }

    /// Returns the exact preface length, including the leading kind byte.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown kind.
    pub const fn encoded_len(kind: u8) -> Result<usize, QuicStreamError> {
        match kind {
            CONTROL | PIPE => Ok(1),
            ATTACH => Ok(1 + ATTACHMENT_LEN),
            _ => Err(QuicStreamError::UnknownKind(kind)),
        }
    }

    /// Decodes an exact preface, excluding any subsequent frame bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown kind, incorrect length, or zero generation.
    pub fn decode(wire: &[u8]) -> Result<Self, QuicStreamError> {
        let (&kind, body) = wire.split_first().ok_or(QuicStreamError::InvalidLength)?;
        if wire.len() != Self::encoded_len(kind)? {
            return Err(QuicStreamError::InvalidLength);
        }
        match kind {
            CONTROL => Ok(Self::Control),
            PIPE => Ok(Self::Pipe),
            _ => {
                let bytes = body
                    .try_into()
                    .map_err(|_| QuicStreamError::InvalidLength)?;
                QuicAttachment::decode(bytes)
                    .map(Self::Attach)
                    .ok_or(QuicStreamError::InvalidAttachment)
            }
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
    /// The attachment generation was zero.
    InvalidAttachment,
}

impl fmt::Display for QuicStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKind(kind) => write!(f, "unknown QUIC stream kind {kind:#04x}"),
            Self::InvalidLength => f.write_str("incorrect QUIC stream preface length"),
            Self::InvalidAttachment => f.write_str("invalid QUIC attachment"),
        }
    }
}

impl std::error::Error for QuicStreamError {}

/// Upgrade messages exchanged on the authenticated TCP control connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Upgrade {
    /// Request an upgrade to QUIC.
    Request,
    /// QUIC is unavailable for this request.
    Unavailable,
    /// Authorize one attempt to attach a QUIC connection.
    Grant {
        /// Nonzero server UDP port at the authenticated TCP peer's address.
        udp_port: u16,
        /// Lifetime from issuance in milliseconds.
        ttl_ms: u32,
        /// Credentials bound to the TCP session and this upgrade attempt.
        attachment: QuicAttachment,
    },
}

impl Upgrade {
    pub(crate) const fn valid_payload_len(len: usize) -> bool {
        matches!(len, 1 | GRANT_LEN)
    }

    /// Decodes a V5 Upgrade frame payload.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown opcode, incorrect length, unsupported
    /// target carrier or invalid grant fields.
    pub fn decode(payload: &[u8]) -> Result<Self, FrameError> {
        let invalid = FrameError::InvalidFields(MessageType::Upgrade);
        match payload {
            [0] => Ok(Self::Request),
            [1] => Ok(Self::Unavailable),
            [2, QUIC_CARRIER, port_hi, port_lo, a, b, c, d, body @ ..] => {
                let udp_port = u16::from_be_bytes([*port_hi, *port_lo]);
                let ttl_ms = u32::from_be_bytes([*a, *b, *c, *d]);
                if udp_port == 0 || !(1..=MAX_UPGRADE_TTL_MS).contains(&ttl_ms) {
                    return Err(invalid);
                }
                let attachment =
                    QuicAttachment::decode(body.try_into().map_err(|_| invalid)?).ok_or(invalid)?;
                Ok(Self::Grant {
                    udp_port,
                    ttl_ms,
                    attachment,
                })
            }
            _ => Err(invalid),
        }
    }

    /// Encodes this message as a validated V5 Upgrade frame.
    ///
    /// # Errors
    ///
    /// Returns an error if the request ID is zero or the grant fields are invalid.
    pub fn into_frame(self, request_id: u64) -> Result<Frame, FrameError> {
        let payload = match self {
            Self::Request => vec![0],
            Self::Unavailable => vec![1],
            Self::Grant {
                udp_port,
                ttl_ms,
                attachment,
            } => {
                let mut payload = Vec::with_capacity(GRANT_LEN);
                payload.extend_from_slice(&[2, QUIC_CARRIER]);
                payload.extend_from_slice(&udp_port.to_be_bytes());
                payload.extend_from_slice(&ttl_ms.to_be_bytes());
                attachment.append_to(&mut payload);
                payload
            }
        };
        Frame::new(MessageType::Upgrade, request_id, payload)
    }
}
