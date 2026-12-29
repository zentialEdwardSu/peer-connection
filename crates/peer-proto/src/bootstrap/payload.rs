use std::{fmt, net::Ipv4Addr};

use super::{Error, RecordKind};

const REQUEST_PREFIX: usize = 4;
const OFFER_PREFIX: usize = 32;
const RFCOMM_PREFIX: usize = 43;
const PEER_ID_LENGTH: usize = 32;
const MAX_SSID: usize = 32;
const MAX_PASSPHRASE: usize = 63;
const MIN_PASSPHRASE: usize = 8;
const MAX_OFFER: usize = OFFER_PREFIX + MAX_SSID + MAX_PASSPHRASE + PEER_ID_LENGTH;
pub(super) const ACCEPT_LENGTH: usize = 17;
pub(super) const ABORT_LENGTH: usize = 1;

/// Maximum lifetime advertised for a handoff.
pub const MAX_HANDOFF_TTL_SECONDS: u16 = 120;

pub(super) fn valid_request_length(length: usize) -> bool {
    length == REQUEST_PREFIX || length == REQUEST_PREFIX + PEER_ID_LENGTH
}

pub(super) fn valid_offer_length(length: usize) -> bool {
    length == OFFER_PREFIX || (OFFER_PREFIX + 1 + MIN_PASSPHRASE..=MAX_OFFER).contains(&length)
}

/// Supported network arrangements advertised by a requester.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootstrapCapabilities(u16);

impl BootstrapCapabilities {
    /// Can reach a listener on the existing LAN.
    pub const LAN: Self = Self(0x0001);
    /// Can join a Wi-Fi Direct group as a client.
    pub const WIFI_DIRECT: Self = Self(0x0002);
    /// Can join a peer's software access point.
    pub const SOFT_AP: Self = Self(0x0004);
    /// Can dial a secured BR/EDR socket using a Classic address and SDP UUID.
    pub const RFCOMM: Self = Self(0x0008);
    const P2P_BITS: u16 = Self::WIFI_DIRECT.0 | Self::SOFT_AP.0;
    const KNOWN_BITS: u16 = Self::LAN.0 | Self::P2P_BITS | Self::RFCOMM.0;

    /// Creates a capability set from the two-byte wire mask.
    ///
    /// # Errors
    /// Returns an error if any reserved bit is set.
    pub const fn from_bits(bits: u16) -> Result<Self, Error> {
        if bits & !Self::KNOWN_BITS == 0 {
            Ok(Self(bits))
        } else {
            Err(Error::Malformed)
        }
    }

    /// Returns the wire mask.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Returns the capabilities from either input set.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    fn supports_mode(self, mode: BootstrapMode) -> bool {
        self.0
            & match mode {
                BootstrapMode::Lan => Self::LAN.0,
                BootstrapMode::P2p => Self::P2P_BITS,
                BootstrapMode::Rfcomm => Self::RFCOMM.0,
            }
            != 0
    }
}

/// Network path requested or offered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BootstrapMode {
    /// Reuse the existing LAN.
    Lan = 1,
    /// Join a new peer-owned Wi-Fi network.
    P2p = 2,
    /// Connect directly to a Bluetooth Classic service, with no IP address.
    Rfcomm = 3,
}

impl BootstrapMode {
    fn decode(value: u8) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::Lan),
            2 => Ok(Self::P2p),
            3 => Ok(Self::Rfcomm),
            _ => Err(Error::Malformed),
        }
    }
}

/// Role assumed by the peer sending an offer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BootstrapRole {
    /// Hosts the V5 listener on the existing LAN.
    LanHost = 1,
    /// Owns the offered Wi-Fi Direct group.
    GroupOwner = 2,
    /// Hosts the offered software access point.
    SoftAp = 3,
}

impl BootstrapRole {
    fn decode(value: u8) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::LanHost),
            2 => Ok(Self::GroupOwner),
            3 => Ok(Self::SoftAp),
            _ => Err(Error::Malformed),
        }
    }

    fn capability(self) -> BootstrapCapabilities {
        match self {
            Self::LanHost => BootstrapCapabilities::LAN,
            Self::GroupOwner => BootstrapCapabilities::WIFI_DIRECT,
            Self::SoftAp => BootstrapCapabilities::SOFT_AP,
        }
    }
}

/// Operating band of an offered peer-owned network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum WifiBand {
    /// Unspecified for an existing LAN.
    Unspecified = 0,
    /// The 2.4 GHz band.
    Ghz2_4 = 1,
    /// The 5 GHz band.
    Ghz5 = 2,
    /// The 6 GHz band.
    Ghz6 = 3,
}

impl WifiBand {
    /// Converts a Wi-Fi center frequency into the protocol band and channel.
    #[must_use]
    pub fn from_frequency_mhz(mhz: u32) -> Option<(Self, u16)> {
        let (band, channel) = match mhz {
            2484 => (Self::Ghz2_4, 14),
            5935 => (Self::Ghz6, 2),
            2412..=2472 => (Self::Ghz2_4, (mhz - 2407) / 5),
            5160..=5885 => (Self::Ghz5, (mhz - 5000) / 5),
            5955..=7115 => (Self::Ghz6, (mhz - 5950) / 5),
            _ => return None,
        };
        let channel = u16::try_from(channel).ok()?;
        (band.frequency_mhz(channel) == Some(mhz)).then_some((band, channel))
    }

    /// Converts a protocol band and channel into the exact center frequency.
    #[must_use]
    pub fn frequency_mhz(self, channel: u16) -> Option<u32> {
        let channel = u32::from(channel);
        match (self, channel) {
            (Self::Ghz2_4, 1..=13) => Some(2407 + 5 * channel),
            (Self::Ghz2_4, 14) => Some(2484),
            (Self::Ghz5, 36..=64 | 100..=144) if channel.is_multiple_of(4) => {
                Some(5000 + 5 * channel)
            }
            (Self::Ghz5, 149..=177) if channel % 4 == 1 => Some(5000 + 5 * channel),
            (Self::Ghz6, 2) => Some(5935),
            (Self::Ghz6, 1..=233) if channel % 4 == 1 => Some(5950 + 5 * channel),
            _ => None,
        }
    }

    fn decode(value: u8) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::Unspecified),
            1 => Ok(Self::Ghz2_4),
            2 => Ok(Self::Ghz5),
            3 => Ok(Self::Ghz6),
            _ => Err(Error::Malformed),
        }
    }

    fn contains(self, channel: u16) -> bool {
        (self == Self::Unspecified && channel == 0) || self.frequency_mhz(channel).is_some()
    }

    /// Check a wire band and primary channel for a wireless handoff.
    #[must_use]
    pub fn valid_channel(band: u8, channel: u16) -> bool {
        Self::decode(band).is_ok_and(|band| band.frequency_mhz(channel).is_some())
    }
}

/// A nonzero 16-byte identifier for one handoff.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandoffId([u8; 16]);

impl HandoffId {
    /// Wraps a randomly generated identifier or an identifier received from the peer.
    ///
    /// # Errors
    /// Returns an error if the identifier is all zero.
    pub fn new(bytes: [u8; 16]) -> Result<Self, Error> {
        if bytes == [0; 16] {
            Err(Error::Malformed)
        } else {
            Ok(Self(bytes))
        }
    }

    /// Borrows the encoded identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Plaintext carried by an authenticated bootstrap request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootstrapRequest {
    /// Network arrangements supported by the requesting peer.
    pub capabilities: BootstrapCapabilities,
    /// Network path selected by the requesting peer.
    pub mode: BootstrapMode,
    /// Requester's 32-byte peer identity for first pairing.
    pub peer_id: Option<[u8; PEER_ID_LENGTH]>,
}

impl BootstrapRequest {
    fn validate(self) -> Result<(), Error> {
        if self.capabilities.supports_mode(self.mode) {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    fn decode(input: &[u8]) -> Result<Self, Error> {
        let ([hi, lo, mode, identity], rest) = input.split_first_chunk().ok_or(Error::Malformed)?;
        let request = Self {
            capabilities: BootstrapCapabilities::from_bits(u16::from_be_bytes([*hi, *lo]))?,
            mode: BootstrapMode::decode(*mode)?,
            peer_id: decode_peer_id(*identity, rest)?,
        };
        request.validate()?;
        Ok(request)
    }
}

/// Plaintext carried by an authenticated bootstrap offer.
///
/// Network credentials borrow the caller's buffer so decoding creates no copies.
#[derive(Eq, PartialEq)]
pub struct BootstrapOffer<'a> {
    /// Fresh identifier for the handoff.
    pub handoff_id: HandoffId,
    /// Seconds the receiver may attempt the handoff after receiving the offer.
    pub ttl_seconds: u16,
    /// Offering peer's role on the network.
    pub role: BootstrapRole,
    /// Network path selected for the handoff.
    pub mode: BootstrapMode,
    /// Band of the peer-owned Wi-Fi network.
    pub band: WifiBand,
    /// Channel within the band, or zero for an existing LAN.
    pub channel: u16,
    /// IPv4 address of the offering peer's V5 listener.
    pub address: Ipv4Addr,
    /// Port of the offering peer's V5 listener.
    pub port: u16,
    /// SSID octets of a peer-owned network, or an empty slice for a LAN.
    pub ssid: &'a [u8],
    /// Passphrase octets of a peer-owned network, or an empty slice for a LAN.
    pub passphrase: &'a [u8],
    /// Offering peer's 32-byte identity for first pairing.
    pub peer_id: Option<[u8; PEER_ID_LENGTH]>,
}

impl fmt::Debug for BootstrapOffer<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BootstrapOffer")
            .finish_non_exhaustive()
    }
}

impl<'a> BootstrapOffer<'a> {
    fn validate(&self) -> Result<(), Error> {
        let valid_network = match (self.mode, self.role) {
            (BootstrapMode::Lan, BootstrapRole::LanHost) => {
                self.band == WifiBand::Unspecified
                    && self.ssid.is_empty()
                    && self.passphrase.is_empty()
            }
            (BootstrapMode::P2p, BootstrapRole::GroupOwner | BootstrapRole::SoftAp) => {
                self.band != WifiBand::Unspecified
                    && (1..=MAX_SSID).contains(&self.ssid.len())
                    && (MIN_PASSPHRASE..=MAX_PASSPHRASE).contains(&self.passphrase.len())
            }
            _ => false,
        };
        if valid_network
            && self.band.contains(self.channel)
            && (1..=MAX_HANDOFF_TTL_SECONDS).contains(&self.ttl_seconds)
            && !self.address.is_unspecified()
            && !self.address.is_multicast()
            && !self.address.is_broadcast()
            && !self.address.is_loopback()
            && self.port != 0
        {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    /// Checks that the offer satisfies the selected mode and requester capabilities.
    ///
    /// # Errors
    /// Returns an error if either record has invalid fields or the offer conflicts with the request.
    pub fn validate_against(&self, request: &BootstrapRequest) -> Result<(), Error> {
        request.validate()?;
        self.validate()?;
        if self.mode == request.mode && request.capabilities.0 & self.role.capability().0 != 0 {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    fn decode(input: &'a [u8]) -> Result<Self, Error> {
        let (prefix, credentials) = input
            .split_first_chunk::<OFFER_PREFIX>()
            .ok_or(Error::Malformed)?;
        let (handoff, fields) = prefix.split_first_chunk::<16>().ok_or(Error::Malformed)?;
        let &[
            ttl_hi,
            ttl_lo,
            role,
            mode,
            band,
            channel_hi,
            channel_lo,
            a,
            b,
            c,
            d,
            port_hi,
            port_lo,
            ssid_len,
            passphrase_len,
            identity,
        ] = fields
        else {
            return Err(Error::Malformed);
        };
        let (ssid, rest) = credentials
            .split_at_checked(usize::from(ssid_len))
            .ok_or(Error::Malformed)?;
        let (passphrase, rest) = rest
            .split_at_checked(usize::from(passphrase_len))
            .ok_or(Error::Malformed)?;
        let offer = Self {
            handoff_id: HandoffId::new(*handoff)?,
            ttl_seconds: u16::from_be_bytes([ttl_hi, ttl_lo]),
            role: BootstrapRole::decode(role)?,
            mode: BootstrapMode::decode(mode)?,
            band: WifiBand::decode(band)?,
            channel: u16::from_be_bytes([channel_hi, channel_lo]),
            address: Ipv4Addr::new(a, b, c, d),
            port: u16::from_be_bytes([port_hi, port_lo]),
            ssid,
            passphrase,
            peer_id: decode_peer_id(identity, rest)?,
        };
        offer.validate()?;
        Ok(offer)
    }
}

/// Authenticated BR/EDR offer. The 43-byte prefix shares the handoff ID,
/// lifetime and role/mode offsets with an IP offer. No IP or WLAN fields follow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RfcommOffer {
    /// Unique ID for this attempt.
    pub handoff_id: HandoffId,
    /// Lifetime of the service offer in seconds.
    pub ttl_seconds: u16,
    /// Bluetooth Classic address in display order, never a BLE scan address.
    pub address: [u8; 6],
    /// SDP service UUID in network order.
    pub service: [u8; 16],
    /// Authenticated listener identity, only during first pairing.
    pub peer_id: Option<[u8; PEER_ID_LENGTH]>,
}

impl RfcommOffer {
    const ROLE: u8 = 4;

    fn validate(self) -> Result<(), Error> {
        if !(1..=MAX_HANDOFF_TTL_SECONDS).contains(&self.ttl_seconds)
            || matches!(
                self.address,
                [0 | 2, 0, 0, 0, 0, 0] | [255, 255, 255, 255, 255, 255]
            )
            || self.service == [0; 16]
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (prefix, rest) = bytes
            .split_first_chunk::<RFCOMM_PREFIX>()
            .ok_or(Error::Malformed)?;
        if prefix[18] != Self::ROLE || prefix[19] != BootstrapMode::Rfcomm as u8 {
            return Err(Error::Malformed);
        }
        let offer = Self {
            handoff_id: HandoffId::new(*prefix.first_chunk::<16>().ok_or(Error::Malformed)?)?,
            ttl_seconds: u16::from_be_bytes([prefix[16], prefix[17]]),
            address: prefix[20..26].try_into().map_err(|_| Error::Malformed)?,
            service: prefix[26..42].try_into().map_err(|_| Error::Malformed)?,
            peer_id: decode_peer_id(prefix[42], rest)?,
        };
        offer.validate()?;
        Ok(offer)
    }
}

/// Affirmatively accepts the identified handoff.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootstrapAccept {
    /// Identifier copied from the accepted offer.
    pub handoff_id: HandoffId,
}

/// Explicit reason for ending the bootstrap exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BootstrapAbort {
    /// The requested mode or capability is unsupported.
    Unsupported = 1,
    /// Local policy declined the handoff.
    Declined = 2,
    /// The handoff expired.
    Expired = 3,
    /// The offered listener or network is unavailable.
    Unavailable = 4,
}

/// Typed plaintext for an encrypted bootstrap record.
#[derive(Debug, Eq, PartialEq)]
pub enum BootstrapMessage<'a> {
    /// Request a network path.
    Request(BootstrapRequest),
    /// Offer a listener and the network information required to reach it.
    Offer(BootstrapOffer<'a>),
    /// Offer a BR/EDR service without IP configuration.
    RfcommOffer(RfcommOffer),
    /// Affirmatively accept the offered handoff.
    Accept(BootstrapAccept),
    /// End the bootstrap exchange.
    Abort(BootstrapAbort),
}

impl<'a> BootstrapMessage<'a> {
    /// Returns the outer wire kind for this plaintext.
    #[must_use]
    pub const fn record_kind(&self) -> RecordKind {
        match self {
            Self::Request(_) => RecordKind::EncryptedRequest,
            Self::Offer(_) | Self::RfcommOffer(_) => RecordKind::EncryptedOffer,
            Self::Accept(_) => RecordKind::EncryptedAccept,
            Self::Abort(_) => RecordKind::EncryptedAbort,
        }
    }

    /// Returns the exact size of the validated plaintext.
    ///
    /// # Errors
    /// Returns an error for an invalid request or offer.
    pub fn encoded_len(&self) -> Result<usize, Error> {
        Ok(match self {
            Self::Request(request) => {
                request.validate()?;
                REQUEST_PREFIX + peer_id_length(request.peer_id.as_ref())
            }
            Self::Offer(offer) => {
                offer.validate()?;
                OFFER_PREFIX
                    + offer.ssid.len()
                    + offer.passphrase.len()
                    + peer_id_length(offer.peer_id.as_ref())
            }
            Self::RfcommOffer(offer) => {
                offer.validate()?;
                RFCOMM_PREFIX + peer_id_length(offer.peer_id.as_ref())
            }
            Self::Accept(_) => ACCEPT_LENGTH,
            Self::Abort(_) => ABORT_LENGTH,
        })
    }

    /// Writes the plaintext directly into an exactly sized caller-owned buffer.
    ///
    /// # Errors
    /// An invalid message or output length leaves the output untouched.
    pub fn encode_into(&self, output: &mut [u8]) -> Result<(), Error> {
        if output.len() != self.encoded_len()? {
            return Err(Error::OutputLength);
        }
        match self {
            Self::Request(request) => {
                let [cap_hi, cap_lo] = request.capabilities.bits().to_be_bytes();
                output[..REQUEST_PREFIX].copy_from_slice(&[
                    cap_hi,
                    cap_lo,
                    request.mode as u8,
                    u8::from(request.peer_id.is_some()),
                ]);
                if let Some(peer_id) = &request.peer_id {
                    output[REQUEST_PREFIX..].copy_from_slice(peer_id);
                }
            }
            Self::Offer(offer) => {
                let ssid_length = u8::try_from(offer.ssid.len()).map_err(|_| Error::Malformed)?;
                let passphrase_length =
                    u8::try_from(offer.passphrase.len()).map_err(|_| Error::Malformed)?;
                let [ttl_hi, ttl_lo] = offer.ttl_seconds.to_be_bytes();
                let [channel_hi, channel_lo] = offer.channel.to_be_bytes();
                let [a, b, c, d] = offer.address.octets();
                let [port_hi, port_lo] = offer.port.to_be_bytes();
                output[..16].copy_from_slice(offer.handoff_id.as_bytes());
                output[16..OFFER_PREFIX].copy_from_slice(&[
                    ttl_hi,
                    ttl_lo,
                    offer.role as u8,
                    offer.mode as u8,
                    offer.band as u8,
                    channel_hi,
                    channel_lo,
                    a,
                    b,
                    c,
                    d,
                    port_hi,
                    port_lo,
                    ssid_length,
                    passphrase_length,
                    u8::from(offer.peer_id.is_some()),
                ]);
                let credentials = &mut output[OFFER_PREFIX..];
                let (ssid, rest) = credentials.split_at_mut(offer.ssid.len());
                ssid.copy_from_slice(offer.ssid);
                let (passphrase, rest) = rest.split_at_mut(offer.passphrase.len());
                passphrase.copy_from_slice(offer.passphrase);
                if let Some(peer_id) = &offer.peer_id {
                    rest.copy_from_slice(peer_id);
                }
            }
            Self::RfcommOffer(offer) => {
                output[..16].copy_from_slice(offer.handoff_id.as_bytes());
                output[16..18].copy_from_slice(&offer.ttl_seconds.to_be_bytes());
                output[18] = RfcommOffer::ROLE;
                output[19] = BootstrapMode::Rfcomm as u8;
                output[20..26].copy_from_slice(&offer.address);
                output[26..42].copy_from_slice(&offer.service);
                output[42] = u8::from(offer.peer_id.is_some());
                if let Some(id) = offer.peer_id {
                    output[RFCOMM_PREFIX..].copy_from_slice(&id);
                }
            }
            Self::Accept(accept) => {
                output[..16].copy_from_slice(accept.handoff_id.as_bytes());
                output[16] = 1;
            }
            Self::Abort(reason) => output[0] = *reason as u8,
        }
        Ok(())
    }

    /// Decodes an exact authenticated plaintext for the supplied encrypted record kind.
    ///
    /// # Errors
    /// Returns an error for another record kind, invalid fields, or trailing bytes.
    pub fn decode(kind: RecordKind, input: &'a [u8]) -> Result<Self, Error> {
        match kind {
            RecordKind::EncryptedRequest => BootstrapRequest::decode(input).map(Self::Request),
            RecordKind::EncryptedOffer if input.get(19) == Some(&(BootstrapMode::Rfcomm as u8)) => {
                RfcommOffer::decode(input).map(Self::RfcommOffer)
            }
            RecordKind::EncryptedOffer => BootstrapOffer::decode(input).map(Self::Offer),
            RecordKind::EncryptedAccept => {
                let (id, &[1]) = input.split_first_chunk().ok_or(Error::Malformed)? else {
                    return Err(Error::Malformed);
                };
                Ok(Self::Accept(BootstrapAccept {
                    handoff_id: HandoffId::new(*id)?,
                }))
            }
            RecordKind::EncryptedAbort => {
                let reason = match input {
                    [1] => BootstrapAbort::Unsupported,
                    [2] => BootstrapAbort::Declined,
                    [3] => BootstrapAbort::Expired,
                    [4] => BootstrapAbort::Unavailable,
                    _ => return Err(Error::Malformed),
                };
                Ok(Self::Abort(reason))
            }
            _ => Err(Error::WrongMode),
        }
    }
}

fn peer_id_length(peer_id: Option<&[u8; PEER_ID_LENGTH]>) -> usize {
    peer_id.map_or(0, |id| id.len())
}

fn decode_peer_id(present: u8, input: &[u8]) -> Result<Option<[u8; PEER_ID_LENGTH]>, Error> {
    match (present, input) {
        (0, []) => Ok(None),
        (1, bytes) => bytes.try_into().map(Some).map_err(|_| Error::Malformed),
        _ => Err(Error::Malformed),
    }
}

#[cfg(test)]
mod tests;
