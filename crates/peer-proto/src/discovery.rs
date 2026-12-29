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

/// A bounded, untrusted UTF-8 display name advertised by a nearby device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiscoveryName {
    bytes: [u8; Self::MAX_BYTES],
    len: u8,
}

impl DiscoveryName {
    /// Maximum UTF-8 byte length of a display name.
    pub const MAX_BYTES: usize = 48;

    /// Validate a nonempty name without control characters.
    ///
    /// # Errors
    /// Returns an error for invalid UTF-8, empty, oversized or control-containing names.
    pub fn new(bytes: &[u8]) -> Result<Self, DiscoveryError> {
        let text = std::str::from_utf8(bytes).map_err(|_| DiscoveryError)?;
        if text.trim().is_empty()
            || bytes.len() > Self::MAX_BYTES
            || text.chars().any(|c| {
                c.is_control()
                    || matches!(c,
                '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' |
                '\u{2066}'..='\u{2069}' | '\u{feff}')
            })
        {
            return Err(DiscoveryError);
        }
        let mut value = Self {
            bytes: [0; Self::MAX_BYTES],
            len: u8::try_from(bytes.len()).map_err(|_| DiscoveryError)?,
        };
        value.bytes[..bytes.len()].copy_from_slice(bytes);
        Ok(value)
    }

    /// The original UTF-8 text.
    ///
    /// # Panics
    /// Panics only if the private buffer no longer contains the UTF-8 validated by `new`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..usize::from(self.len)]).expect("validated discovery name")
    }
}

/// The discovery datagram used by the unified nearby picker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NearbyDiscovery {
    /// Query with a fresh unpredictable challenge.
    Probe([u8; 16]),
    /// An unverified connection offer and temporary round identifier.
    Announce {
        /// The probe challenge echoed verbatim.
        nonce: [u8; 16],
        /// Transport listener port on the sender's IP.
        port: NonZeroU16,
        /// Random advertiser identifier, independent of the query challenge.
        id: [u8; 8],
        /// Rotating identity hint for matching an existing local pin.
        peer_hint: [u8; 16],
        /// Whether the local device offers first pairing.
        pairing: bool,
    },
    /// A named offer. Advertisers also send the original offer for older clients.
    AnnounceNamed {
        /// The probe challenge echoed verbatim.
        nonce: [u8; 16],
        /// Transport listener port on the sender's IP.
        port: NonZeroU16,
        /// Temporary advertiser identifier.
        id: [u8; 8],
        /// Rotating identity hint for matching an existing local pin.
        peer_hint: [u8; 16],
        /// Whether the local device offers first pairing.
        pairing: bool,
        /// Unverified display name.
        name: Option<DiscoveryName>,
    },
    /// Request user selection on the receiver before authentication.
    Connect {
        /// The initiating round.
        client: [u8; 8],
        /// The selected advertising round.
        server: [u8; 8],
        /// Rotating hint for the initiating device's identity.
        peer_hint: [u8; 16],
    },
    /// A one-connection invitation carrying the initiator's key commitment.
    TemporaryInvite {
        /// Initiating round.
        client: [u8; 8],
        /// Selected advertising round.
        server: [u8; 8],
        /// Initiator's rotating identity hint.
        peer_hint: [u8; 16],
        /// Commitment to the initiating ephemeral public key.
        commitment: [u8; 32],
    },
    /// Temporary comparison response from the selected receiver.
    TemporaryResponse {
        /// Initiating round.
        client: [u8; 8],
        /// Selected advertising round.
        server: [u8; 8],
        /// Listener dedicated to this invitation.
        port: NonZeroU16,
        /// Fresh public key for this one comparison.
        public: [u8; 32],
    },
    /// Reveal the initiator's committed comparison key.
    TemporaryReveal {
        /// Initiating round.
        client: [u8; 8],
        /// Selected advertising round.
        server: [u8; 8],
        /// Initiator's ephemeral public key.
        public: [u8; 32],
    },
    /// A selected receiver is ready for the sender to start authentication.
    Ready {
        /// The initiating round.
        client: [u8; 8],
        /// The selected advertising round.
        server: [u8; 8],
    },
    /// The receiver received the request and is waiting for local selection.
    /// This is only a reachability indication and grants no authentication or consent.
    Pending {
        /// The initiating round.
        client: [u8; 8],
        /// The selected advertising round.
        server: [u8; 8],
    },
}

impl NearbyDiscovery {
    /// Encodes a strictly versioned datagram.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let mut out = b"PCD6".to_vec();
        match self {
            Self::Probe(nonce) => {
                out.push(1);
                out.extend_from_slice(&nonce);
            }
            Self::Announce {
                nonce,
                port,
                id,
                peer_hint,
                pairing,
            } => {
                out.push(2);
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&port.get().to_be_bytes());
                out.extend_from_slice(&id);
                out.extend_from_slice(&peer_hint);
                out.push(u8::from(pairing));
            }
            Self::AnnounceNamed {
                nonce,
                port,
                id,
                peer_hint,
                pairing,
                name,
            } => {
                out.push(5);
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&port.get().to_be_bytes());
                out.extend_from_slice(&id);
                out.extend_from_slice(&peer_hint);
                out.push(u8::from(pairing));
                if let Some(name) = name {
                    out.extend_from_slice(name.as_str().as_bytes());
                }
            }
            Self::Connect {
                client,
                server,
                peer_hint,
            } => {
                out.push(3);
                out.extend_from_slice(&client);
                out.extend_from_slice(&server);
                out.extend_from_slice(&peer_hint);
            }
            Self::Ready { client, server } => {
                out.push(4);
                out.extend_from_slice(&client);
                out.extend_from_slice(&server);
            }
            Self::Pending { client, server } => {
                out.push(6);
                out.extend_from_slice(&client);
                out.extend_from_slice(&server);
            }
            Self::TemporaryInvite {
                client,
                server,
                peer_hint,
                commitment,
            } => {
                out.push(7);
                out.extend_from_slice(&client);
                out.extend_from_slice(&server);
                out.extend_from_slice(&peer_hint);
                out.extend_from_slice(&commitment);
            }
            Self::TemporaryResponse {
                client,
                server,
                port,
                public,
            } => {
                out.push(8);
                out.extend_from_slice(&client);
                out.extend_from_slice(&server);
                out.extend_from_slice(&port.get().to_be_bytes());
                out.extend_from_slice(&public);
            }
            Self::TemporaryReveal {
                client,
                server,
                public,
            } => {
                out.push(9);
                out.extend_from_slice(&client);
                out.extend_from_slice(&server);
                out.extend_from_slice(&public);
            }
        }
        out
    }

    /// Decodes exactly one nearby datagram.
    ///
    /// # Errors
    /// Rejects a different version, trailing bytes, invalid flags or zero identifiers.
    pub fn decode(bytes: &[u8]) -> Result<Self, DiscoveryError> {
        fn field<const N: usize>(bytes: &[u8]) -> Result<[u8; N], DiscoveryError> {
            bytes.try_into().map_err(|_| DiscoveryError)
        }
        fn id(bytes: &[u8]) -> Result<[u8; 8], DiscoveryError> {
            let id = field(bytes)?;
            (id[..4] != [0; 4]).then_some(id).ok_or(DiscoveryError)
        }
        let (header, payload) = bytes.split_at_checked(5).ok_or(DiscoveryError)?;
        if &header[..4] != b"PCD6" {
            return Err(DiscoveryError);
        }
        match (header[4], payload.len()) {
            (1, 16) => Ok(Self::Probe(field(payload)?)),
            (2, 43) if payload[42] <= 1 => Ok(Self::Announce {
                nonce: field(&payload[..16])?,
                port: NonZeroU16::new(u16::from_be_bytes(field(&payload[16..18])?))
                    .ok_or(DiscoveryError)?,
                id: id(&payload[18..26])?,
                peer_hint: field(&payload[26..42])?,
                pairing: payload[42] != 0,
            }),
            (5, len) if (43..=43 + DiscoveryName::MAX_BYTES).contains(&len) && payload[42] <= 1 => {
                Ok(Self::AnnounceNamed {
                    nonce: field(&payload[..16])?,
                    port: NonZeroU16::new(u16::from_be_bytes(field(&payload[16..18])?))
                        .ok_or(DiscoveryError)?,
                    id: id(&payload[18..26])?,
                    peer_hint: field(&payload[26..42])?,
                    pairing: payload[42] != 0,
                    name: (len > 43)
                        .then(|| DiscoveryName::new(&payload[43..]))
                        .transpose()?,
                })
            }
            (3, 32) => Ok(Self::Connect {
                client: id(&payload[..8])?,
                server: id(&payload[8..16])?,
                peer_hint: field(&payload[16..])?,
            }),
            (4, 16) => Ok(Self::Ready {
                client: id(&payload[..8])?,
                server: id(&payload[8..])?,
            }),
            (6, 16) => Ok(Self::Pending {
                client: id(&payload[..8])?,
                server: id(&payload[8..])?,
            }),
            (7, 64) => Ok(Self::TemporaryInvite {
                client: id(&payload[..8])?,
                server: id(&payload[8..16])?,
                peer_hint: field(&payload[16..32])?,
                commitment: field(&payload[32..])?,
            }),
            (8, 50) => Ok(Self::TemporaryResponse {
                client: id(&payload[..8])?,
                server: id(&payload[8..16])?,
                port: NonZeroU16::new(u16::from_be_bytes(field(&payload[16..18])?))
                    .ok_or(DiscoveryError)?,
                public: field(&payload[18..])?,
            }),
            (9, 48) => Ok(Self::TemporaryReveal {
                client: id(&payload[..8])?,
                server: id(&payload[8..16])?,
                public: field(&payload[16..])?,
            }),
            _ => Err(DiscoveryError),
        }
    }
}

#[cfg(test)]
mod nearby_tests {
    use super::*;

    #[test]
    fn nearby_vectors_are_exact_and_separate_from_pcd5() {
        let probe = NearbyDiscovery::Probe([0x12; 16]);
        assert_eq!(
            probe.encode(),
            [b"PCD6\x01".as_slice(), &[0x12; 16]].concat()
        );
        let offer = NearbyDiscovery::Announce {
            nonce: [0x12; 16],
            port: NonZeroU16::new(0x1234).unwrap(),
            id: [0x34; 8],
            peer_hint: [0x78; 16],
            pairing: true,
        };
        let request = NearbyDiscovery::Connect {
            client: [1; 8],
            server: [2; 8],
            peer_hint: [3; 16],
        };
        let ready = NearbyDiscovery::Ready {
            client: [1; 8],
            server: [2; 8],
        };
        let pending = NearbyDiscovery::Pending {
            client: [1; 8],
            server: [2; 8],
        };
        assert_eq!(
            offer.encode(),
            [
                b"PCD6\x02".as_slice(),
                &[0x12; 16],
                &[0x12, 0x34],
                &[0x34; 8],
                &[0x78; 16],
                &[1]
            ]
            .concat(),
        );
        let invite = NearbyDiscovery::TemporaryInvite {
            client: [1; 8],
            server: [2; 8],
            peer_hint: [3; 16],
            commitment: [4; 32],
        };
        let response = NearbyDiscovery::TemporaryResponse {
            client: [1; 8],
            server: [2; 8],
            port: NonZeroU16::new(48199).unwrap(),
            public: [5; 32],
        };
        let reveal = NearbyDiscovery::TemporaryReveal {
            client: [1; 8],
            server: [2; 8],
            public: [6; 32],
        };
        for packet in [
            probe, offer, request, ready, pending, invite, response, reveal,
        ] {
            let mut wire = packet.encode();
            assert_eq!(NearbyDiscovery::decode(&wire), Ok(packet));
            for len in 0..wire.len() {
                assert!(NearbyDiscovery::decode(&wire[..len]).is_err());
            }
            assert!(Discovery::decode(&wire).is_err());
            wire.push(0);
            assert!(NearbyDiscovery::decode(&wire).is_err());
        }
    }

    #[test]
    fn optional_named_announcements_are_bounded_and_validate_utf8() {
        let packet = |name| NearbyDiscovery::AnnounceNamed {
            nonce: [1; 16],
            port: NonZeroU16::new(44195).unwrap(),
            id: [2; 8],
            peer_hint: [3; 16],
            pairing: true,
            name,
        };
        let name = DiscoveryName::new("我的阅读器".as_bytes()).unwrap();
        for value in [packet(Some(name)), packet(None)] {
            assert_eq!(NearbyDiscovery::decode(&value.encode()), Ok(value));
        }
        let max = DiscoveryName::new(&[b'a'; DiscoveryName::MAX_BYTES]).unwrap();
        let mut wire = packet(Some(max)).encode();
        wire.push(b'b');
        assert!(NearbyDiscovery::decode(&wire).is_err());
        for name in [b"".as_slice(), b"  ", b"bad\nname", &[0xff]] {
            assert!(DiscoveryName::new(name).is_err());
        }
        for c in [
            '\u{061c}', '\u{200b}', '\u{200d}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202e}',
            '\u{2066}', '\u{2069}', '\u{feff}',
        ] {
            assert!(DiscoveryName::new(format!("a{c}b").as_bytes()).is_err());
        }
        let mut malformed = packet(Some(name)).encode();
        *malformed.last_mut().unwrap() = 0xff;
        assert!(NearbyDiscovery::decode(&malformed).is_err());
    }
}
