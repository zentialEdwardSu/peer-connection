use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use peer_platform::{
    BleCandidate, BleDiscovery, BleDriver, BleEvent, BleGeneration, CandidateId, D1Hint,
};
use peer_runtime::{PeerId, PeerRuntime};

use crate::{ipc::Network, uplink::Address};

const STALE: Duration = Duration::from_secs(8);
const EXPIRE: Duration = Duration::from_secs(15);
const MAX_ROWS: usize = 32;

pub(super) struct Scan {
    pub radio: BleDiscovery,
    pub generation: BleGeneration,
    pub network: Network,
    pub address: Address,
    pub rows: Vec<Row>,
    began: Instant,
}

#[derive(Clone, Copy)]
pub(super) struct Row {
    pub id: CandidateId,
    pub hint: D1Hint,
    pub rssi: Option<i16>,
    pub auth: Option<Auth>,
    seen: Instant,
    dimmed: bool,
}

#[derive(Clone, Copy)]
pub(super) enum Auth {
    Pair,
    Resume(PeerId),
}

impl Scan {
    pub fn start(
        driver: Arc<dyn BleDriver>,
        generation: u64,
        network: Network,
    ) -> io::Result<Self> {
        let generation = BleGeneration(generation);
        Ok(Self {
            generation,
            network,
            address: Address::current()?,
            rows: Vec::new(),
            radio: BleDiscovery::start(driver, generation, None)?,
            began: Instant::now(),
        })
    }

    pub fn poll(&mut self) -> io::Result<Option<BleEvent>> {
        self.radio.next_event(Duration::ZERO)
    }

    pub fn round_expired(&self) -> bool {
        self.began.elapsed() >= Duration::from_secs(29)
    }

    pub fn found(
        &mut self,
        runtime: &PeerRuntime,
        candidate: BleCandidate,
    ) -> io::Result<Option<Row>> {
        let Some(hint) = candidate
            .service_data
            .as_deref()
            .and_then(|bytes| bytes.try_into().ok())
            .and_then(|bytes| D1Hint::decode(bytes).ok())
        else {
            self.rows.retain(|row| row.id != candidate.id);
            return Ok(None);
        };
        let flags = hint.bytes()[1];
        if hint.is_p2p() != (self.network == Network::P2p)
            || flags & 0x10 == 0
            || flags & 0x20 != 0
            || candidate.connectable == Some(false)
        {
            self.rows.retain(|row| row.id != candidate.id);
            return Ok(None);
        }
        let matches = runtime.discovery_matches(hint)?;
        let auth = match matches.as_slice() {
            [peer] => Some(Auth::Resume(*peer)),
            [] if flags & 0x04 != 0 && flags & 0x40 == 0 => Some(Auth::Pair),
            _ => None,
        };
        let row = Row {
            id: candidate.id,
            hint,
            rssi: candidate.rssi,
            auth,
            seen: Instant::now(),
            dimmed: false,
        };
        if let Some(previous) = self.rows.iter_mut().find(|previous| previous.id == row.id) {
            *previous = row;
        } else if self.rows.len() < MAX_ROWS {
            self.rows.push(row);
        } else {
            return Ok(None);
        }
        Ok(Some(row))
    }

    pub fn expire(&mut self) -> (Vec<Row>, Vec<CandidateId>) {
        let mut dimmed = Vec::new();
        let mut removed = Vec::new();
        self.rows.retain_mut(|row| {
            if row.seen.elapsed() >= EXPIRE {
                removed.push(row.id);
                return false;
            }
            if row.seen.elapsed() >= STALE && !row.dimmed {
                row.dimmed = true;
                dimmed.push(*row);
            }
            true
        });
        (dimmed, removed)
    }

    pub fn select(&self, id: u64) -> io::Result<(Row, Auth)> {
        let row = self
            .rows
            .iter()
            .find(|row| row.id.0 == id && row.enabled())
            .ok_or(io::ErrorKind::NotFound)?;
        Ok((*row, row.auth.expect("enabled row is authorized")))
    }

    pub fn close(mut self) -> io::Result<()> {
        self.radio.shutdown()
    }
}

impl Row {
    pub fn platform(self) -> &'static str {
        if self.hint.bytes()[1] & 1 != 0 {
            "android"
        } else {
            "windows"
        }
    }

    pub fn nonce(self) -> [u8; 4] {
        self.hint.bytes()[2..6].try_into().expect("D1 nonce size")
    }

    pub fn short_mark(self) -> [u8; 2] {
        self.hint.bytes()[4..6]
            .try_into()
            .expect("D1 short nonce size")
    }

    pub fn enabled(self) -> bool {
        self.auth.is_some() && self.seen.elapsed() < STALE
    }
}
