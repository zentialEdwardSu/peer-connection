use std::{fmt, num::NonZeroU16};

/// An unauthenticated link-local candidate discovery datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Discovery {
    /// Query with a fresh unpredictable challenge.
    Probe {
        /// Correlates a response with the current query.
        nonce: [u8; 16],
    },
    /// Response naming a TCP port on the source IP of the datagram.
    Announce {
        /// Challenge copied from the query.
        nonce: [u8; 16],
        /// TCP listening port.
        port: NonZeroU16,
    },
}

/// The datagram is malformed or unsupported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryError;

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid V5 discovery datagram")
    }
}

impl std::error::Error for DiscoveryError {}

impl Discovery {
    /// Size of both a query and its response.
    pub const LEN: usize = 24;

    /// Encodes a fixed-size discovery datagram.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let (kind, nonce, port) = match self {
            Self::Probe { nonce } => (1, nonce, 0),
            Self::Announce { nonce, port } => (2, nonce, port.get()),
        };
        let mut out = b"PCD5".to_vec();
        out.extend_from_slice(&[kind, 0]);
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(&nonce);
        out
    }

    /// Decodes exactly one datagram. A socket reader must detect oversize datagrams.
    ///
    /// # Errors
    ///
    /// Rejects trailing bytes, unknown magic, reserved fields or invalid ports.
    pub fn decode(bytes: &[u8]) -> Result<Self, DiscoveryError> {
        if bytes.len() != Self::LEN || &bytes[..4] != b"PCD5" || bytes[5] != 0 {
            return Err(DiscoveryError);
        }
        let nonce = bytes[8..].try_into().map_err(|_| DiscoveryError)?;
        let port = NonZeroU16::new(u16::from_be_bytes([bytes[6], bytes[7]]));
        match (bytes[4], port) {
            (1, None) => Ok(Self::Probe { nonce }),
            (2, Some(port)) => Ok(Self::Announce { nonce, port }),
            _ => Err(DiscoveryError),
        }
    }
}
