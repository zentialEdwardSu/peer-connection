use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use peer_platform::{
    BleCandidate, BleDiscovery, BleDriver, BleEvent, BleGeneration, CandidateId, D1Authentication,
    D1CandidateMatches, D1Hint,
};
use peer_platform_kindle::KindleWlanAddress;
use peer_runtime::{PeerId, PeerRuntime};

use crate::ipc::Network;

const STALE: Duration = Duration::from_secs(8);
const EXPIRE: Duration = Duration::from_secs(15);
const MAX_ROWS: usize = 32;

pub(super) struct Scan {
    pub radio: BleDiscovery,
    pub generation: BleGeneration,
    pub network: Network,
    pub address: KindleWlanAddress,
    pub rows: Vec<Row>,
    previous_scan: Vec<Row>,
    began: Instant,
}

#[derive(Clone, Copy)]
pub(super) struct Row {
    pub id: CandidateId,
    pub hint: D1Hint,
    pub rssi: Option<i16>,
    pub auth: Option<Auth>,
    matches: D1CandidateMatches,
    seen: Instant,
    dimmed: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Auth {
    Pair,
    Resume(PeerId),
}

impl Scan {
    pub fn start(
        driver: Arc<dyn BleDriver>,
        generation: u64,
        network: Network,
        previous_scan: Vec<Row>,
    ) -> io::Result<Self> {
        let generation = BleGeneration(generation);
        Ok(Self {
            generation,
            network,
            address: KindleWlanAddress::current()?,
            rows: Vec::new(),
            previous_scan,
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

    // A hardware scan lasts less than one maximum D1 page rotation. Carry recent
    // match evidence across an automatic restart, without carrying selectable handles.
    pub fn take_match_history(&mut self) -> Vec<Row> {
        self.rows.retain(|row| row.seen.elapsed() < EXPIRE);
        std::mem::take(&mut self.rows)
    }

    pub fn found(
        &mut self,
        runtime: &PeerRuntime,
        candidate: BleCandidate,
    ) -> io::Result<Option<Row>> {
        let Some(hint) = self.radio.candidate_hint(self.generation, candidate.id) else {
            self.rows.retain(|row| row.id != candidate.id);
            return Ok(None);
        };
        if hint.is_p2p() != (self.network == Network::P2p)
            || !hint.can_accept()
            || hint.directed_target().is_some()
        {
            self.rows.retain(|row| row.id != candidate.id);
            return Ok(None);
        }
        let now = Instant::now();
        let previous = self
            .rows
            .iter()
            .find(|row| row.id == candidate.id && row.matches.same_round(hint));
        let previous = previous.or_else(|| {
            self.previous_scan
                .iter()
                .find(|row| row.seen.elapsed() < EXPIRE && row.matches.same_round(hint))
        });
        let current = runtime.discovery_matches(hint)?;
        let matches =
            D1CandidateMatches::observe(previous.map(|row| row.matches), hint, &current, now);
        let row = Row {
            id: candidate.id,
            hint,
            rssi: candidate.rssi,
            auth: auth(matches, now),
            matches,
            seen: now,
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
        let now = Instant::now();
        let mut changed = Vec::new();
        let mut removed = Vec::new();
        self.rows.retain_mut(|row| {
            let age = now.saturating_duration_since(row.seen);
            if age >= EXPIRE {
                removed.push(row.id);
                return false;
            }
            let dimmed = age >= STALE;
            let auth = auth(row.matches, now);
            if dimmed != row.dimmed || auth != row.auth {
                row.dimmed = dimmed;
                row.auth = auth;
                changed.push(*row);
            }
            true
        });
        (changed, removed)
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

    pub fn clear_match_history(&mut self) {
        self.previous_scan.clear();
    }
}

fn auth(matches: D1CandidateMatches, now: Instant) -> Option<Auth> {
    match matches.authentication(now) {
        D1Authentication::Pair => Some(Auth::Pair),
        D1Authentication::Resume(peer) => Some(Auth::Resume(peer)),
        D1Authentication::Wait | D1Authentication::Unavailable => None,
    }
}

impl Row {
    pub fn platform(self) -> &'static str {
        if self.hint.is_android() {
            "android"
        } else {
            "windows"
        }
    }

    pub fn nonce(self) -> [u8; 4] {
        self.hint.nonce()
    }

    pub fn short_mark(self) -> [u8; 2] {
        self.hint.short_nonce().to_be_bytes()
    }

    pub fn enabled(self) -> bool {
        self.auth.is_some() && self.seen.elapsed() < STALE
    }
}
