//! Bounded logical records over BLE GATT values.
//!
//! Each value has a six-byte header: version/flags, kind, big-endian sequence,
//! zero-based index, and count. The fragmented stream starts with a two-byte
//! big-endian payload length. A sender uses one stride for all non-final fragments.

use std::{
    fmt,
    time::{Duration, Instant},
};

mod payload;
pub use payload::{
    BootstrapAbort, BootstrapAccept, BootstrapCapabilities, BootstrapMessage, BootstrapMode,
    BootstrapOffer, BootstrapRequest, BootstrapRole, HandoffId, MAX_HANDOFF_TTL_SECONDS, WifiBand,
};

const VERSION_FLAGS: u8 = 0x10;
const HEADER: usize = 6;
const LENGTH: usize = 2;
const MAX_ENVELOPE: usize = LENGTH + MAX_PAYLOAD;
const MIN_STRIDE: usize = 23 - 3 - HEADER;
const MAX_FRAGMENTS: usize = MAX_ENVELOPE.div_ceil(MIN_STRIDE);
const ENCRYPTED_OVERHEAD: usize = 4 + 16;

/// Maximum logical record payload in bytes.
pub const MAX_PAYLOAD: usize = 1024;
/// Upper bound on per-link storage for the reassembly state.
pub const MAX_BUFFERED: usize = 8192;

/// Logical records in the diagnostic or secure BLE bootstrap exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RecordKind {
    /// Initiator's challenge.
    Challenge = 0x01,
    /// Responder's copy of the challenge.
    Echo = 0x02,
    /// Initiator's acknowledgement.
    Ack = 0x03,
    /// Bootstrap initiator's pairing hello.
    PairHelloA = 0x10,
    /// Bootstrap responder's pairing hello.
    PairHelloB = 0x11,
    /// Initiator's uncompressed SPAKE2 share.
    SpakePointA = 0x12,
    /// Responder's uncompressed SPAKE2 share.
    SpakePointB = 0x13,
    /// Initiator's SPAKE2 confirmation.
    ConfirmA = 0x14,
    /// Responder's SPAKE2 confirmation.
    ConfirmB = 0x15,
    /// Initiator's pinned-peer resumption flight.
    ResumeInit = 0x20,
    /// Responder's pinned-peer resumption flight.
    ResumeReply = 0x21,
    /// Authenticated bootstrap request.
    EncryptedRequest = 0x30,
    /// Authenticated bootstrap offer.
    EncryptedOffer = 0x31,
    /// Authenticated bootstrap acceptance.
    EncryptedAccept = 0x32,
    /// Authenticated bootstrap failure.
    EncryptedAbort = 0x33,
}

impl TryFrom<u8> for RecordKind {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self, Error> {
        match value {
            0x01 => Ok(Self::Challenge),
            0x02 => Ok(Self::Echo),
            0x03 => Ok(Self::Ack),
            0x10 => Ok(Self::PairHelloA),
            0x11 => Ok(Self::PairHelloB),
            0x12 => Ok(Self::SpakePointA),
            0x13 => Ok(Self::SpakePointB),
            0x14 => Ok(Self::ConfirmA),
            0x15 => Ok(Self::ConfirmB),
            0x20 => Ok(Self::ResumeInit),
            0x21 => Ok(Self::ResumeReply),
            0x30 => Ok(Self::EncryptedRequest),
            0x31 => Ok(Self::EncryptedOffer),
            0x32 => Ok(Self::EncryptedAccept),
            0x33 => Ok(Self::EncryptedAbort),
            _ => Err(Error::Malformed),
        }
    }
}

impl RecordKind {
    fn mode(self) -> Mode {
        match self {
            Self::Challenge | Self::Echo | Self::Ack => Mode::Diagnostic,
            _ => Mode::Secure,
        }
    }

    /// Returns a handshake flight's fixed sequence within its sending direction.
    #[must_use]
    pub const fn handshake_sequence(self) -> Option<u16> {
        match self {
            Self::PairHelloA | Self::PairHelloB | Self::ResumeInit | Self::ResumeReply => Some(1),
            Self::SpakePointA | Self::SpakePointB => Some(2),
            Self::ConfirmA | Self::ConfirmB => Some(3),
            _ => None,
        }
    }

    /// Checks whether this record kind can carry a payload of the given length.
    ///
    /// # Errors
    /// Returns an error for lengths outside the kind's allowed size or the framing limit.
    pub fn validate_length(self, length: usize) -> Result<(), Error> {
        if length > MAX_PAYLOAD {
            return Err(Error::TooLarge);
        }
        let valid = match self {
            Self::Challenge | Self::Echo | Self::Ack => true,
            Self::PairHelloA | Self::PairHelloB => length == 36,
            Self::SpakePointA | Self::SpakePointB => length == 65,
            Self::ConfirmA | Self::ConfirmB => length == 32,
            Self::ResumeInit | Self::ResumeReply => length == 48,
            Self::EncryptedRequest => length
                .checked_sub(ENCRYPTED_OVERHEAD)
                .is_some_and(payload::valid_request_length),
            Self::EncryptedOffer => length
                .checked_sub(ENCRYPTED_OVERHEAD)
                .is_some_and(payload::valid_offer_length),
            Self::EncryptedAccept => length == ENCRYPTED_OVERHEAD + payload::ACCEPT_LENGTH,
            Self::EncryptedAbort => length == ENCRYPTED_OVERHEAD + payload::ABORT_LENGTH,
        };
        if valid { Ok(()) } else { Err(Error::Malformed) }
    }
}

/// One complete application record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    /// Record discriminant.
    pub kind: RecordKind,
    /// Sequence within this direction of the link, starting at 1.
    pub sequence: u16,
    /// Application data.
    pub payload: Vec<u8>,
}

/// Framing or reassembly failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// ATT MTU is below the protocol minimum.
    Mtu,
    /// Record payload exceeds the limit.
    TooLarge,
    /// Header, fragment shape, or advertised logical length was invalid.
    Malformed,
    /// A different record is already in progress.
    InProgress,
    /// A repeated fragment carried different bytes.
    ConflictingDuplicate,
    /// A record kind belongs to the other link mode.
    WrongMode,
    /// An already received secure fragment or record was replayed.
    Replay,
    /// An incomplete secure record reached its reassembly deadline.
    Expired,
    /// The caller's output buffer has a different size from the encoded payload.
    OutputLength,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Mtu => "ATT MTU below 23",
            Self::TooLarge => "BLE record payload exceeds 1024 bytes",
            Self::Malformed => "malformed BLE fragment or record",
            Self::InProgress => "another BLE record is already in progress",
            Self::ConflictingDuplicate => "BLE fragment does not match its earlier copy",
            Self::WrongMode => "BLE record is not allowed in the current link mode",
            Self::Replay => "BLE secure fragment or record was replayed",
            Self::Expired => "BLE secure record reassembly expired",
            Self::OutputLength => "invalid bootstrap output buffer length",
        })
    }
}

impl std::error::Error for Error {}

/// Returns the maximum GATT value size for this ATT MTU.
///
/// # Errors
/// Returns an error if the MTU is below 23.
pub fn value_limit(mtu: u16) -> Result<usize, Error> {
    if mtu < 23 {
        return Err(Error::Mtu);
    }
    Ok(usize::from(mtu - 3).min(512))
}

/// Encodes the record into GATT values in transmission order.
///
/// # Errors
/// Returns an error for a zero sequence, invalid payload length, or invalid MTU.
pub fn encode(record: &Record, mtu: u16) -> Result<Vec<Vec<u8>>, Error> {
    let stride = value_limit(mtu)? - HEADER;
    if record.sequence == 0 {
        return Err(Error::Malformed);
    }
    record.kind.validate_length(record.payload.len())?;
    let length = u16::try_from(record.payload.len()).map_err(|_| Error::TooLarge)?;
    let mut envelope = Vec::with_capacity(LENGTH + record.payload.len());
    envelope.extend_from_slice(&length.to_be_bytes());
    envelope.extend_from_slice(&record.payload);
    let count = u8::try_from(envelope.len().div_ceil(stride)).map_err(|_| Error::TooLarge)?;
    let sequence = record.sequence.to_be_bytes();
    Ok(envelope
        .chunks(stride)
        .zip(0..count)
        .map(|(chunk, index)| {
            let mut fragment = Vec::with_capacity(HEADER + chunk.len());
            fragment.extend_from_slice(&[
                VERSION_FLAGS,
                record.kind as u8,
                sequence[0],
                sequence[1],
                index,
                count,
            ]);
            fragment.extend_from_slice(chunk);
            fragment
        })
        .collect())
}

struct Fragment<'a> {
    kind: RecordKind,
    sequence: u16,
    index: usize,
    count: usize,
    bytes: &'a [u8],
}

impl<'a> Fragment<'a> {
    fn parse(mtu: u16, wire: &'a [u8]) -> Result<Self, Error> {
        if wire.len() <= HEADER || wire.len() > value_limit(mtu)? {
            return Err(Error::Malformed);
        }
        let kind = RecordKind::try_from(wire[1])?;
        let sequence = u16::from_be_bytes([wire[2], wire[3]]);
        let index = usize::from(wire[4]);
        let count = usize::from(wire[5]);
        if wire[0] != VERSION_FLAGS || sequence == 0 || index >= count || count > MAX_FRAGMENTS {
            return Err(Error::Malformed);
        }
        let bytes = &wire[HEADER..];
        if index + 1 < count && bytes.len() < MIN_STRIDE {
            return Err(Error::Malformed);
        }
        Ok(Self {
            kind,
            sequence,
            index,
            count,
            bytes,
        })
    }
}

struct Pending {
    started: Instant,
    kind: RecordKind,
    sequence: u16,
    count: usize,
    stride: Option<usize>,
    body: [u8; MAX_ENVELOPE],
    next: usize,
    expected: usize,
}

impl Pending {
    fn new(now: Instant, fragment: &Fragment<'_>) -> Self {
        Self {
            started: now,
            kind: fragment.kind,
            sequence: fragment.sequence,
            count: fragment.count,
            stride: None,
            body: [0; MAX_ENVELOPE],
            next: 0,
            expected: 0,
        }
    }

    fn add(&mut self, fragment: &Fragment<'_>, mode: Mode) -> Result<Option<Record>, Error> {
        let Fragment {
            kind,
            index,
            count,
            bytes,
            ..
        } = *fragment;
        if kind != self.kind || count != self.count {
            return Err(Error::Malformed);
        }
        if index > self.next {
            return Err(Error::Malformed);
        }
        if self.next == 0 {
            let [hi, lo, ..] = bytes else {
                return Err(Error::Malformed);
            };
            let length = usize::from(u16::from_be_bytes([*hi, *lo]));
            kind.validate_length(length)?;
            self.expected = length + LENGTH;
            if self.expected.div_ceil(bytes.len()) != count {
                return Err(Error::Malformed);
            }
            self.stride = Some(bytes.len());
        }
        let stride = self.stride.ok_or(Error::Malformed)?;
        let start = index * stride;
        let end = (start + stride).min(self.expected);
        let destination = &mut self.body[start..end];
        if index < self.next {
            if mode == Mode::Secure {
                return Err(Error::Replay);
            }
            return if destination == bytes {
                Ok(None)
            } else {
                Err(Error::ConflictingDuplicate)
            };
        }
        if destination.len() != bytes.len() {
            return Err(Error::Malformed);
        }
        destination.copy_from_slice(bytes);
        self.next += 1;
        if self.next < count {
            return Ok(None);
        }
        Ok(Some(Record {
            kind,
            sequence: self.sequence,
            payload: self.body[LENGTH..self.expected].to_vec(),
        }))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Diagnostic,
    Secure,
}

/// Receiver state for one direction of one GATT link.
///
/// Only one logical record is buffered at a time. Senders advance sequences strictly
/// within a link. Recreate the receiver on disconnect or before exhausting sequences.
pub struct Reassembler {
    mode: Mode,
    expired: bool,
    timeout: Duration,
    pending: Option<Pending>,
    completed: u16,
}

const _: () = assert!(size_of::<Reassembler>() + MAX_PAYLOAD <= MAX_BUFFERED);

impl Reassembler {
    /// Creates a diagnostic receiver with a timeout measured from the first fragment.
    #[must_use]
    pub const fn new(timeout: Duration) -> Self {
        Self {
            mode: Mode::Diagnostic,
            expired: false,
            timeout,
            pending: None,
            completed: 0,
        }
    }

    /// Creates a secure receiver that rejects diagnostic kinds and fragment replays.
    ///
    /// An expired partial record requires a fresh link and receiver.
    #[must_use]
    pub const fn new_secure(timeout: Duration) -> Self {
        Self {
            mode: Mode::Secure,
            ..Self::new(timeout)
        }
    }

    /// Discards an expired partial record. Returns whether one was discarded.
    pub fn expire(&mut self, now: Instant) -> bool {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| now.saturating_duration_since(pending.started) >= self.timeout)
        {
            self.pending = None;
            self.expired = self.mode == Mode::Secure;
            true
        } else {
            false
        }
    }

    /// Accepts one GATT value, yielding a record only on first complete reception.
    ///
    /// # Errors
    /// Returns an error for malformed data, an interleaved record, or a record
    /// from the wrong mode. Secure receivers also return an error for replay.
    pub fn push(&mut self, now: Instant, mtu: u16, wire: &[u8]) -> Result<Option<Record>, Error> {
        self.expire(now);
        if self.expired {
            return Err(Error::Expired);
        }
        let fragment = Fragment::parse(mtu, wire)?;
        if fragment.kind.mode() != self.mode {
            return Err(Error::WrongMode);
        }
        if fragment.sequence <= self.completed {
            return if self.mode == Mode::Diagnostic {
                Ok(None)
            } else {
                Err(Error::Replay)
            };
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.sequence != fragment.sequence)
        {
            return Err(Error::InProgress);
        }
        if fragment.sequence != self.completed + 1 {
            return Err(Error::Malformed);
        }
        let pending = self
            .pending
            .get_or_insert_with(|| Pending::new(now, &fragment));
        let result = pending.add(&fragment, self.mode);
        if let Ok(Some(record)) = &result {
            self.completed = record.sequence;
        }
        if !matches!(result, Ok(None)) {
            self.pending = None;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(sequence: u16, size: usize) -> Record {
        Record {
            kind: RecordKind::Challenge,
            sequence,
            payload: vec![0xf2; size],
        }
    }

    #[test]
    fn every_supported_payload_length_round_trips_at_each_mtu() {
        let now = Instant::now();
        for (mtu, limit) in [(23, 20), (185, 182), (517, 512)] {
            assert_eq!(value_limit(mtu), Ok(limit));
            let mut receiver = Reassembler::new(Duration::from_secs(1));
            for (len, sequence) in (0..=MAX_PAYLOAD).zip(1..=u16::MAX) {
                let record = record(sequence, len);
                let fragments = encode(&record, mtu).unwrap();
                assert!(fragments.iter().all(|value| value.len() <= limit));
                let mut delivered = None;
                for fragment in &fragments {
                    let result = receiver.push(now, mtu, fragment).unwrap();
                    if let Some(result) = result {
                        assert!(delivered.replace(result).is_none());
                    }
                    assert_eq!(receiver.push(now, mtu, fragment), Ok(None));
                }
                assert_eq!(delivered.as_ref(), Some(&record));
            }
        }
    }

    #[test]
    fn learns_the_senders_smaller_stride() {
        let now = Instant::now();
        let expected = record(1, MAX_PAYLOAD);
        let mut receiver = Reassembler::new(Duration::from_secs(1));
        let fragments = encode(&expected, 23).unwrap();
        let delivered = fragments
            .iter()
            .filter_map(|value| receiver.push(now, 517, value).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(delivered, [expected]);
        assert_eq!(
            receiver.push(now, 23, &encode(&record(2, 100), 185).unwrap()[0]),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn rejects_truncation_padding_and_inconsistent_headers() {
        let now = Instant::now();
        let fragments = encode(&record(1, 21), 23).unwrap();
        let mut variants = vec![
            fragments[1][..fragments[1].len() - 1].to_vec(),
            [fragments[1].as_slice(), &[0]].concat(),
        ];
        for (field, value) in [(0, 0x11), (1, 0xfe), (4, 2), (5, 0), (5, 3)] {
            let mut modified = fragments[1].clone();
            modified[field] = value;
            variants.push(modified);
        }
        for invalid in variants {
            let mut receiver = Reassembler::new(Duration::from_secs(1));
            assert_eq!(receiver.push(now, 23, &fragments[0]), Ok(None));
            assert_eq!(receiver.push(now, 23, &invalid), Err(Error::Malformed));
        }
        let mut invalid = fragments[0].clone();
        invalid[HEADER..HEADER + LENGTH].copy_from_slice(&1025_u16.to_be_bytes());
        let mut receiver = Reassembler::new(Duration::from_secs(1));
        assert_eq!(receiver.push(now, 23, &invalid), Err(Error::TooLarge));
        assert_eq!(
            encode(&record(1, MAX_PAYLOAD + 1), 23),
            Err(Error::TooLarge)
        );
        assert_eq!(encode(&record(1, 1), 22), Err(Error::Mtu));
        assert_eq!(encode(&record(0, 1), 23), Err(Error::Malformed));
    }

    #[test]
    fn rejects_reordering_gaps_and_conflicting_duplicates() {
        let now = Instant::now();
        let mut receiver = Reassembler::new(Duration::from_secs(1));
        let fragments = encode(&record(1, 40), 23).unwrap();
        let future = encode(&record(2, 1), 23).unwrap();
        assert_eq!(receiver.push(now, 23, &future[0]), Err(Error::Malformed));
        assert_eq!(receiver.push(now, 23, &fragments[1]), Err(Error::Malformed));
        assert_eq!(receiver.push(now, 23, &fragments[0]), Ok(None));
        assert_eq!(receiver.push(now, 23, &future[0]), Err(Error::InProgress));
        assert_eq!(receiver.push(now, 23, &fragments[2]), Err(Error::Malformed));
        assert_eq!(receiver.push(now, 23, &fragments[0]), Ok(None));
        assert_eq!(receiver.push(now, 23, &fragments[0]), Ok(None));
        let mut conflicting = fragments[0].clone();
        conflicting[HEADER + LENGTH] ^= 1;
        assert_eq!(
            receiver.push(now, 23, &conflicting),
            Err(Error::ConflictingDuplicate)
        );
    }

    #[test]
    fn timeout_starts_at_first_fragment_and_allows_retry() {
        let now = Instant::now();
        let timeout = Duration::from_millis(10);
        let expected = record(1, 26);
        let fragments = encode(&expected, 23).unwrap();
        let mut receiver = Reassembler::new(timeout);
        assert_eq!(receiver.push(now, 23, &fragments[0]), Ok(None));
        assert_eq!(
            receiver.push(now + timeout / 2, 23, &fragments[0]),
            Ok(None)
        );
        assert_eq!(
            receiver.push(now + timeout, 23, &fragments[1]),
            Err(Error::Malformed)
        );
        assert_eq!(receiver.push(now + timeout, 23, &fragments[0]), Ok(None));
        assert_eq!(
            receiver.push(now + timeout, 23, &fragments[1]),
            Ok(Some(expected))
        );
        assert!(!receiver.expire(now + 2 * timeout));
    }

    #[test]
    fn secure_golden_fragments_preserve_the_existing_envelope() {
        let hello = Record {
            kind: RecordKind::PairHelloA,
            sequence: 1,
            payload: (0..36).collect(),
        };
        let small = vec![
            vec![
                0x10, 0x10, 0, 1, 0, 3, 0, 36, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
            ],
            vec![
                0x10, 0x10, 0, 1, 1, 3, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
            ],
            vec![
                0x10, 0x10, 0, 1, 2, 3, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35,
            ],
        ];
        let large = vec![vec![
            0x10, 0x10, 0, 1, 0, 1, 0, 36, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35,
        ]];
        let now = Instant::now();
        for (mtu, expected) in [(23, &small), (247, &large), (517, &large)] {
            assert_eq!(&encode(&hello, mtu).unwrap(), expected);
            let mut receiver = Reassembler::new_secure(Duration::from_secs(1));
            let delivered = expected
                .iter()
                .filter_map(|value| receiver.push(now, mtu, value).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(delivered, std::slice::from_ref(&hello));
        }
    }

    #[test]
    fn diagnostic_golden_fragments_preserve_all_kinds_at_each_mtu() {
        let challenge = record(1, 500);
        let expected_ack = vec![vec![0x10, 3, 0, 2, 0, 1, 0, 0]];
        for (mtu, stride, count) in [(23, 14, 36), (247, 238, 3), (517, 506, 1)] {
            let expected_challenge: Vec<_> = (0..count)
                .map(|index| {
                    let mut fragment = vec![0x10, 1, 0, 1, index, count];
                    let remaining = 502 - usize::from(index) * stride;
                    let body = remaining.min(stride);
                    if index == 0 {
                        fragment.extend_from_slice(&[0x01, 0xf4]);
                    }
                    fragment.resize(HEADER + body, 0xf2);
                    fragment
                })
                .collect();
            assert_eq!(encode(&challenge, mtu).unwrap(), expected_challenge);
            let mut echo = challenge.clone();
            echo.kind = RecordKind::Echo;
            let expected_echo: Vec<_> = expected_challenge
                .into_iter()
                .map(|mut value| {
                    value[1] = 2;
                    value
                })
                .collect();
            assert_eq!(encode(&echo, mtu).unwrap(), expected_echo);
            let ack = Record {
                kind: RecordKind::Ack,
                ..record(2, 0)
            };
            assert_eq!(encode(&ack, mtu).unwrap(), expected_ack);
        }
    }

    #[test]
    fn rejects_cross_mode_records_and_secure_replay_or_sequence_gaps() {
        let now = Instant::now();
        let timeout = Duration::from_secs(1);
        let mut secure = Reassembler::new_secure(timeout);
        let mut diagnostic = Reassembler::new(timeout);
        let hello = Record {
            kind: RecordKind::PairHelloA,
            ..record(1, 36)
        };
        let hello_values = encode(&hello, 23).unwrap();
        assert_eq!(
            diagnostic.push(now, 23, &hello_values[0]),
            Err(Error::WrongMode)
        );
        assert_eq!(
            secure.push(now, 23, &encode(&record(1, 36), 23).unwrap()[0]),
            Err(Error::WrongMode)
        );
        assert_eq!(
            secure.push(now, 23, &hello_values[1]),
            Err(Error::Malformed)
        );
        let future = Record {
            sequence: 2,
            ..hello.clone()
        };
        assert_eq!(
            secure.push(now, 23, &encode(&future, 23).unwrap()[0]),
            Err(Error::Malformed)
        );
        assert_eq!(secure.push(now, 23, &hello_values[0]), Ok(None));
        assert_eq!(secure.push(now, 23, &hello_values[0]), Err(Error::Replay));

        let mut secure = Reassembler::new_secure(timeout);
        assert_eq!(secure.push(now, 23, &hello_values[0]), Ok(None));
        assert_eq!(secure.push(now, 23, &hello_values[1]), Ok(None));
        assert_eq!(secure.push(now, 23, &hello_values[2]), Ok(Some(hello)));
        assert_eq!(secure.push(now, 23, &hello_values[0]), Err(Error::Replay));
        assert_eq!(
            secure.push(now, 23, &encode(&record(1, 36), 23).unwrap()[0]),
            Err(Error::WrongMode)
        );
    }

    #[test]
    fn secure_expiry_requires_a_fresh_receiver() {
        let now = Instant::now();
        let timeout = Duration::from_millis(10);
        let hello = Record {
            kind: RecordKind::PairHelloA,
            ..record(1, 36)
        };
        let values = encode(&hello, 23).unwrap();
        let mut receiver = Reassembler::new_secure(timeout);
        assert_eq!(receiver.push(now, 23, &values[0]), Ok(None));
        assert!(receiver.expire(now + timeout));
        assert_eq!(
            receiver.push(now + timeout, 23, &values[0]),
            Err(Error::Expired)
        );
        assert_eq!(
            receiver.push(now + timeout, 23, &values[1]),
            Err(Error::Expired)
        );
    }

    #[test]
    fn secure_payload_lengths_are_checked_on_encode_and_reassembly() {
        let now = Instant::now();
        for (kind, lengths) in [
            (RecordKind::PairHelloA, &[36][..]),
            (RecordKind::PairHelloB, &[36][..]),
            (RecordKind::SpakePointA, &[65][..]),
            (RecordKind::SpakePointB, &[65][..]),
            (RecordKind::ConfirmA, &[32][..]),
            (RecordKind::ConfirmB, &[32][..]),
            (RecordKind::ResumeInit, &[48][..]),
            (RecordKind::ResumeReply, &[48][..]),
            (RecordKind::EncryptedRequest, &[24, 56][..]),
            (RecordKind::EncryptedOffer, &[52, 61, 84, 179][..]),
            (RecordKind::EncryptedAccept, &[37][..]),
            (RecordKind::EncryptedAbort, &[21][..]),
        ] {
            for &size in lengths {
                let expected = Record {
                    kind,
                    ..record(1, size)
                };
                assert_eq!(RecordKind::try_from(kind as u8), Ok(kind));
                let mut receiver = Reassembler::new_secure(Duration::from_secs(1));
                for fragment in encode(&expected, 23).unwrap() {
                    if fragment[4] + 1 == fragment[5] {
                        assert_eq!(
                            receiver.push(now, 23, &fragment),
                            Ok(Some(expected.clone()))
                        );
                    } else {
                        assert_eq!(receiver.push(now, 23, &fragment), Ok(None));
                    }
                }
            }

            for size in [0, 1, 19, 20, MAX_PAYLOAD + 1] {
                let invalid = Record {
                    kind,
                    ..record(1, size)
                };
                let error = if size > MAX_PAYLOAD {
                    Error::TooLarge
                } else {
                    Error::Malformed
                };
                assert_eq!(encode(&invalid, 23), Err(error));
                let [hi, lo] = u16::try_from(size).unwrap().to_be_bytes();
                let first = [0x10, kind as u8, 0, 1, 0, 1, hi, lo];
                let mut receiver = Reassembler::new_secure(Duration::from_secs(1));
                assert_eq!(receiver.push(now, 23, &first), Err(error));
            }
        }
    }
}
