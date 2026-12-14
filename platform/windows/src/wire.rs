use crate::Error;

pub(crate) const ABI: u32 = 0x0001_0002;
const HEADER_ABI: [u8; 4] = ABI.rotate_left(16).to_le_bytes();
pub(crate) const HEADER: usize = 40;
pub(crate) const LIMIT: usize = 4096;
pub(crate) const MAX_ID: u64 = i64::MAX as u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub(crate) enum Kind {
    Query = 1,
    JoinSta,
    StartAp,
    FindGc,
    JoinGc,
    Answer,
    Cancel,
    Release,
    Recover,
    StaCheck,
    RecoverSta,
    Caps = 0x8001,
    Up,
    Found,
    ScanEnd,
    Ceremony,
    Done,
    Failed,
    Lost,
    Progress,
}

impl Kind {
    pub(crate) fn cancellable(self) -> bool {
        matches!(
            self,
            Self::JoinSta | Self::StartAp | Self::FindGc | Self::JoinGc
        )
    }

    pub(crate) fn accepts(self, event: Self) -> bool {
        matches!(
            (self, event),
            (_, Self::Failed)
                | (Self::Query, Self::Caps)
                | (Self::JoinSta | Self::StartAp | Self::JoinGc, Self::Up)
                | (Self::FindGc, Self::Found | Self::ScanEnd)
                | (Self::JoinGc, Self::Ceremony | Self::Progress)
                | (
                    Self::Answer
                        | Self::Cancel
                        | Self::Release
                        | Self::Recover
                        | Self::StaCheck
                        | Self::RecoverSta,
                    Self::Done
                )
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub(crate) enum Tag {
    Ssid = 1,
    Pass,
    Aep,
    PairKind,
    Pin,
    Consent,
    Guid,
    Luid,
    IfIndex,
    Local,
    Remote,
    ErrorDomain,
    ErrorValue,
    Modes,
    Remaining,
    Target,
    Name,
    SystemPairing,
    FrequencyMhz,
    PhaseCode,
    StaAllowDisruption,
    StaRecoveryOutcome,
    StaUplinkChanged,
    StaAssociation,
}

impl Tag {
    fn valid(self, b: &[u8]) -> bool {
        let n = || number(b);
        match self {
            Self::Ssid => (1..=32).contains(&b.len()),
            Self::Pass => (8..=63).contains(&b.len()) && b.iter().all(|i| (32..=126).contains(i)),
            Self::Aep | Self::Name => {
                (1..=1024).contains(&b.len()) && !b.contains(&0) && str::from_utf8(b).is_ok()
            }
            Self::PairKind | Self::PhaseCode => matches!(b, [1..=3]),
            Self::Pin => (4..=8).contains(&b.len()) && b.iter().all(u8::is_ascii_digit),
            Self::Consent | Self::StaUplinkChanged => matches!(b, [0 | 1]),
            Self::SystemPairing | Self::StaAllowDisruption => matches!(b, [1]),
            Self::StaRecoveryOutcome => matches!(b, [1..=5]),
            Self::StaAssociation => matches!(b, [1 | 2]),
            Self::Guid => b.len() == 16,
            Self::Luid => b.len() == 8 && n() > 0,
            Self::IfIndex => b.len() == 4 && n() > 0,
            Self::Local | Self::Remote => matches!(b.len(), 4 | 16),
            Self::ErrorDomain => matches!(b, [1..=7]),
            Self::FrequencyMhz => b.len() == 4 && valid_group_frequency(n()),
            Self::ErrorValue => b.len() == 4,
            Self::Modes => b.len() == 4 && n() <= 15,
            Self::Remaining => b.len() == 4 && (1..=60_000).contains(&n()),
            Self::Target => b.len() == 8 && (1..=MAX_ID).contains(&n()),
        }
    }
}

pub(crate) fn valid_group_frequency(mhz: u64) -> bool {
    (2412..=2472).contains(&mhz) && (mhz - 2407) % 5 == 0
        || mhz == 2484
        || (5160..=5885).contains(&mhz) && mhz % 5 == 0
}

const KINDS: [Kind; 20] = [
    Kind::Query,
    Kind::JoinSta,
    Kind::StartAp,
    Kind::FindGc,
    Kind::JoinGc,
    Kind::Answer,
    Kind::Cancel,
    Kind::Release,
    Kind::Recover,
    Kind::StaCheck,
    Kind::RecoverSta,
    Kind::Caps,
    Kind::Up,
    Kind::Found,
    Kind::ScanEnd,
    Kind::Ceremony,
    Kind::Done,
    Kind::Failed,
    Kind::Lost,
    Kind::Progress,
];
const TAGS: [Tag; 24] = [
    Tag::Ssid,
    Tag::Pass,
    Tag::Aep,
    Tag::PairKind,
    Tag::Pin,
    Tag::Consent,
    Tag::Guid,
    Tag::Luid,
    Tag::IfIndex,
    Tag::Local,
    Tag::Remote,
    Tag::ErrorDomain,
    Tag::ErrorValue,
    Tag::Modes,
    Tag::Remaining,
    Tag::Target,
    Tag::Name,
    Tag::SystemPairing,
    Tag::FrequencyMhz,
    Tag::PhaseCode,
    Tag::StaAllowDisruption,
    Tag::StaRecoveryOutcome,
    Tag::StaUplinkChanged,
    Tag::StaAssociation,
];

#[derive(Default)]
pub(crate) struct Fields(std::collections::BTreeMap<Tag, Vec<u8>>);

impl Fields {
    pub(crate) fn new() -> Self {
        Self::default()
    }
}

impl std::ops::Deref for Fields {
    type Target = std::collections::BTreeMap<Tag, Vec<u8>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Fields {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<const N: usize> From<[(Tag, Vec<u8>); N]> for Fields {
    fn from(fields: [(Tag, Vec<u8>); N]) -> Self {
        Self(fields.into())
    }
}

impl Drop for Fields {
    fn drop(&mut self) {
        for tag in [Tag::Pass, Tag::Pin] {
            if let Some(bytes) = self.0.get_mut(&tag) {
                crate::wipe(bytes);
            }
        }
    }
}

pub(crate) struct Frame {
    pub(crate) kind: Kind,
    pub(crate) id: u64,
    pub(crate) generation: u64,
    pub(crate) lease: u64,
    pub(crate) status: u32,
    pub(crate) fields: Fields,
}

impl Frame {
    pub(crate) fn request(
        kind: Kind,
        id: u64,
        generation: u64,
        lease: u64,
        fields: Fields,
    ) -> Self {
        Self {
            kind,
            id,
            generation,
            lease,
            status: 0,
            fields,
        }
    }

    pub(crate) fn get(&self, tag: Tag) -> Result<&[u8], Error> {
        self.fields
            .get(&tag)
            .map(Vec::as_slice)
            .ok_or_else(|| malformed("missing field"))
    }

    pub(crate) fn number(&self, tag: Tag) -> Result<u64, Error> {
        self.get(tag).map(number)
    }

    pub(crate) fn valid(&self) -> bool {
        use Kind::{
            Answer, Cancel, Caps, Ceremony, Done, Failed, FindGc, Found, JoinGc, JoinSta, Lost,
            Progress, Query, Recover, RecoverSta, Release, ScanEnd, StaCheck, StartAp, Up,
        };
        use Tag::{
            Aep, Consent, ErrorDomain, ErrorValue, FrequencyMhz, Modes, Name, PairKind, Pass,
            PhaseCode, Pin, Remaining, Remote, Ssid, StaAllowDisruption, StaAssociation,
            StaRecoveryOutcome, StaUplinkChanged, SystemPairing, Target,
        };
        if !(1..=MAX_ID).contains(&self.id)
            || !(1..=MAX_ID).contains(&self.generation)
            || self.lease > MAX_ID
            || !self.fields.iter().all(|(tag, bytes)| tag.valid(bytes))
        {
            return false;
        }
        let request = |tags: &[Tag]| self.lease == 0 && self.has_exact_fields(tags);
        let matches_outcome = |allowed: &[Tag]| {
            self.fields.keys().all(|tag| {
                allowed.contains(tag) || matches!(tag, StaRecoveryOutcome | StaUplinkChanged)
            })
        };
        if self.status != 0 && !matches!(self.kind, Failed | Lost) {
            return false;
        }
        match self.kind {
            Query | Recover | RecoverSta | ScanEnd => request(&[]),
            StaCheck => request(&[]) || request(&[StaAllowDisruption]),
            Release => self.lease > 0 && self.fields.is_empty(),
            JoinSta => {
                request(&[Ssid, Pass, Consent, Remaining])
                    || (self.valid_offer()
                        && self.number(Consent) == Ok(1)
                        && (request(&[Ssid, Pass, Consent, Remaining, Remote, FrequencyMhz])
                            || request(&[
                                Ssid,
                                Pass,
                                Consent,
                                Remaining,
                                Remote,
                                FrequencyMhz,
                                StaAllowDisruption,
                            ])))
            }
            StartAp => request(&[Consent, Remaining]),
            FindGc => {
                request(&[Remaining])
                    || (self.valid_offer()
                        && (request(&[Remaining, Ssid, Remote, FrequencyMhz])
                            || request(&[Remaining, Ssid, Remote, FrequencyMhz, Aep])))
            }
            JoinGc => {
                request(&[Aep, Consent, Remaining])
                    || request(&[Aep, Consent, Remaining, SystemPairing])
                    || (self.valid_offer()
                        && (request(&[
                            Consent,
                            Remaining,
                            SystemPairing,
                            Ssid,
                            Remote,
                            FrequencyMhz,
                        ]) || request(&[
                            Consent,
                            Remaining,
                            SystemPairing,
                            Ssid,
                            Remote,
                            FrequencyMhz,
                            Aep,
                        ])))
            }
            Answer => {
                request(&[Consent, Target])
                    || (request(&[Consent, Target, Pin]) && self.number(Consent) == Ok(1))
            }
            Cancel => request(&[Target]),
            Caps => request(&[Modes]),
            Up => self.valid_up(),
            Found => request(&[Aep]) || request(&[Aep, Name]),
            Progress => request(&[PhaseCode]),
            Ceremony if self.number(PairKind) == Ok(2) => request(&[Aep, PairKind, Pin]),
            Ceremony => request(&[Aep, PairKind]),
            Done => matches_outcome(&[]) || request(&[StaAssociation]),
            Failed | Lost => {
                (self.kind != Lost || self.lease > 0)
                    && matches!(self.status, 1..=3 | 5..=9 | 11..=15 | 18 | 20 | 21 | 24 | 26)
                    && self.fields.contains_key(&ErrorDomain)
                        == self.fields.contains_key(&ErrorValue)
                    && matches_outcome(&[ErrorDomain, ErrorValue])
            }
        }
    }

    fn has_exact_fields(&self, tags: &[Tag]) -> bool {
        self.fields.len() == tags.len() && tags.iter().all(|tag| self.fields.contains_key(tag))
    }

    fn valid_up(&self) -> bool {
        use Tag::{FrequencyMhz, Guid, IfIndex, Local, Luid, Pass, Remote, Ssid, StaUplinkChanged};
        let matches = |tags: &[Tag]| self.has_exact_fields(tags);
        self.lease > 0
            && (matches(&[Guid, Luid, IfIndex, Local])
                || matches(&[Guid, Luid, IfIndex, Local, Remote])
                || ((matches(&[Guid, Luid, IfIndex, Local, Remote, FrequencyMhz])
                    || matches(&[
                        Guid,
                        Luid,
                        IfIndex,
                        Local,
                        Remote,
                        FrequencyMhz,
                        StaUplinkChanged,
                    ]))
                    && self.get(Local).is_ok_and(|ip| ip.len() == 4)
                    && self.get(Remote).is_ok_and(|ip| ip.len() == 4))
                || matches(&[Guid, Luid, IfIndex, Local, Ssid, Pass])
                || matches(&[Guid, Luid, IfIndex, Local, Ssid, Pass, FrequencyMhz]))
    }

    fn valid_offer(&self) -> bool {
        self.get(Tag::Ssid)
            .is_ok_and(|ssid| ssid.len() >= 9 && ssid.starts_with(b"DIRECT-"))
            && self.get(Tag::Remote).is_ok_and(|ip| {
                matches!(ip, [1..=223, _, _, _]) && ip[0] != 127 && !ip.starts_with(&[169, 254])
            })
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, Error> {
        if !self.valid() {
            return Err(malformed("invalid frame shape"));
        }
        let len = HEADER + self.fields.values().map(|v| 3 + v.len()).sum::<usize>();
        if len > LIMIT {
            return Err(Error::status("encode WFD frame", 18));
        }
        let mut bytes = Vec::with_capacity(len);
        bytes.extend_from_slice(&u32::try_from(len).expect("frame limit").to_le_bytes());
        bytes.extend_from_slice(&HEADER_ABI);
        bytes.extend_from_slice(&(self.kind as u16).to_le_bytes());
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&self.status.to_le_bytes());
        bytes.extend_from_slice(&self.id.to_le_bytes());
        bytes.extend_from_slice(&self.generation.to_le_bytes());
        bytes.extend_from_slice(&self.lease.to_le_bytes());
        for (tag, value) in self.fields.iter() {
            bytes.push(*tag as u8);
            bytes.extend_from_slice(
                &u16::try_from(value.len())
                    .expect("frame limit")
                    .to_le_bytes(),
            );
            bytes.extend_from_slice(value);
        }
        Ok(bytes)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > LIMIT {
            return Err(Error::status("decode WFD frame", 18));
        }
        if bytes.len() < HEADER
            || number(&bytes[..4]) != bytes.len() as u64
            || bytes[10..12] != [0, 0]
        {
            return Err(malformed("invalid header"));
        }
        if bytes[4..8] != HEADER_ABI {
            return Err(Error::status("decode WFD frame", 1));
        }
        let kind = KINDS
            .into_iter()
            .find(|k| u64::from(*k as u16) == number(&bytes[8..10]))
            .ok_or_else(|| malformed("unknown frame kind"))?;
        let mut frame = Self {
            kind,
            status: u32::from_le_bytes(bytes[12..16].try_into().expect("validated header")),
            id: number(&bytes[16..24]),
            generation: number(&bytes[24..32]),
            lease: number(&bytes[32..40]),
            fields: Fields::new(),
        };
        let mut body = &bytes[HEADER..];
        let mut previous = 0;
        while !body.is_empty() {
            if body.len() < 3 || body[0] <= previous {
                return Err(malformed("unordered or truncated TLV"));
            }
            let tag = TAGS
                .into_iter()
                .find(|tag| *tag as u8 == body[0])
                .ok_or_else(|| malformed("unknown tag"))?;
            previous = body[0];
            let len = usize::from(u16::from_le_bytes([body[1], body[2]]));
            let value = body
                .get(3..3 + len)
                .ok_or_else(|| malformed("truncated TLV value"))?;
            frame.fields.insert(tag, value.to_vec());
            body = &body[3 + len..];
        }
        if frame.valid() {
            Ok(frame)
        } else {
            Err(malformed("invalid frame shape"))
        }
    }
}

fn number(bytes: &[u8]) -> u64 {
    bytes.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b))
}

fn malformed(detail: &str) -> Error {
    Error::Native {
        operation: "WFD protocol",
        detail: detail.into(),
    }
}
