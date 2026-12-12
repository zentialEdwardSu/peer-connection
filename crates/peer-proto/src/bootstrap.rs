//! Bounded logical records over BLE GATT values.
//!
//! Each value has a six-byte header: version/flags, kind, big-endian sequence,
//! zero-based index, and count. The fragmented stream starts with a two-byte
//! big-endian payload length. A sender uses one stride for all non-final fragments.

use std::{
    fmt,
    time::{Duration, Instant},
};

const VERSION_FLAGS: u8 = 0x10;
const HEADER: usize = 6;
const LENGTH: usize = 2;
const MAX_ENVELOPE: usize = LENGTH + MAX_PAYLOAD;
const MIN_STRIDE: usize = 23 - 3 - HEADER;
const MAX_FRAGMENTS: usize = MAX_ENVELOPE.div_ceil(MIN_STRIDE);

/// Maximum logical record payload in bytes.
pub const MAX_PAYLOAD: usize = 1024;
/// Upper bound on per-link storage for the reassembly state.
pub const MAX_BUFFERED: usize = 8192;

/// Logical records in the BLE echo exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RecordKind {
    /// Initiator's challenge.
    Challenge = 1,
    /// Responder's copy of the challenge.
    Echo = 2,
    /// Initiator's acknowledgement.
    Ack = 3,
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
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Mtu => "ATT MTU below 23",
            Self::TooLarge => "BLE record payload exceeds 1024 bytes",
            Self::Malformed => "malformed BLE fragment or record",
            Self::InProgress => "another BLE record is already in progress",
            Self::ConflictingDuplicate => "BLE fragment does not match its earlier copy",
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
/// Returns an error for a zero sequence, oversized payload, or invalid MTU.
pub fn encode(record: &Record, mtu: u16) -> Result<Vec<Vec<u8>>, Error> {
    let stride = value_limit(mtu)? - HEADER;
    if record.sequence == 0 {
        return Err(Error::Malformed);
    }
    if record.payload.len() > MAX_PAYLOAD {
        return Err(Error::TooLarge);
    }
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
        let kind = match wire[1] {
            1 => RecordKind::Challenge,
            2 => RecordKind::Echo,
            3 => RecordKind::Ack,
            _ => return Err(Error::Malformed),
        };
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

    fn add(&mut self, fragment: &Fragment<'_>) -> Result<Option<Record>, Error> {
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
            self.expected = usize::from(u16::from_be_bytes([*hi, *lo])) + LENGTH;
            if self.expected > MAX_ENVELOPE {
                return Err(Error::TooLarge);
            }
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

/// Receiver state for one direction of one GATT link.
///
/// Only one logical record is buffered at a time. Senders advance sequences strictly
/// within a link. Recreate the receiver on disconnect or before exhausting sequences.
pub struct Reassembler {
    timeout: Duration,
    pending: Option<Pending>,
    completed: u16,
}

const _: () = assert!(size_of::<Reassembler>() + MAX_PAYLOAD <= MAX_BUFFERED);

impl Reassembler {
    /// Creates an empty receiver with a timeout measured from the first fragment.
    #[must_use]
    pub const fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            pending: None,
            completed: 0,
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
            true
        } else {
            false
        }
    }

    /// Accepts one GATT value, yielding a record only on first complete reception.
    ///
    /// # Errors
    /// Returns an error for malformed data or an interleaved record.
    pub fn push(&mut self, now: Instant, mtu: u16, wire: &[u8]) -> Result<Option<Record>, Error> {
        self.expire(now);
        let fragment = Fragment::parse(mtu, wire)?;
        if fragment.sequence <= self.completed {
            return Ok(None);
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
        let result = pending.add(&fragment);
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
}
