//! A single event consumer owns scan and advertising until one role wins.
use std::{
    collections::{HashMap, VecDeque},
    io,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use crate::{BleDriver, BleEvent, BleGeneration, BleLinkId, BleRole, BleStartState, CandidateId};

const PREFIX: [u8; 6] = [0xd3, 0x6f, 0x7a, 0x91, 0x94, 0x52];
const TTL: Duration = Duration::from_secs(15);
const MAX_RESUME_PAGES: u64 = 16;

/// Unauthenticated discovery metadata in canonical (network) byte order.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct D1Hint([u8; 10]);

impl D1Hint {
    /// Time an advertiser keeps one resume page visible.
    pub const PAGE_INTERVAL: Duration = Duration::from_secs(3);

    /// A full rotation at the maximum of 32 resume pins, with two pins on each page.
    pub const RESUME_SWEEP: Duration =
        Duration::from_secs(Self::PAGE_INTERVAL.as_secs() * MAX_RESUME_PAGES);

    /// Number of advertising pages for the current set of resumable pins.
    #[must_use]
    pub const fn resume_page_count(pins: usize) -> usize {
        if pins == 0 { 1 } else { pins.div_ceil(2) }
    }

    /// Validate version, capability bits, reserved bit and nonzero nonce.
    ///
    /// # Errors
    /// Rejects unsupported or unusable hints.
    pub fn decode(bytes: [u8; 10]) -> io::Result<Self> {
        let valid_flags = match bytes[0] {
            0xd1 => bytes[1] & 0x80 == 0,
            // An advertiser may offer to join the caller's group only on direct GATT.
            0xd2 => bytes[1] & 0xc0 == 0 && (bytes[1] & 0x20 == 0 || bytes[1] & 0x12 == 0x12),
            // D3 is exclusively a connectable Wi-Fi Direct owner advertisement.
            0xd3 => bytes[1] & 0x92 == 0x92,
            // D4 adds a Classic service to the D2 picker. Bit 6 marks
            // Bluetooth-only operation. Transport addresses never go on air.
            0xd4 => {
                bytes[1] & 0x90 == 0x10
                    && (bytes[1] & 0x40 == 0 || bytes[1] & 0x22 == 0)
                    && (bytes[1] & 0x20 == 0 || bytes[1] & 0x02 != 0)
            }
            _ => false,
        };
        if !valid_flags || bytes[1] & 0x0c == 0 || bytes[2..6] == [0; 4] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid discovery hint",
            ));
        }
        Ok(Self(bytes))
    }

    /// D2 identifier shared by BLE handles and UDP endpoints for this discovery round.
    /// Never use this unverified hint as proof of identity.
    #[must_use]
    pub const fn round_id(self) -> Option<[u8; 8]> {
        match self.0 {
            [0xd2..=0xd4, _, round @ ..] => Some(round),
            _ => None,
        }
    }

    /// The advertiser accepts a request for the caller to host a direct group.
    /// This is only a routing hint, never permission to change networks.
    #[must_use]
    pub const fn accepts_caller_group(self) -> bool {
        matches!(self.0[0], 0xd2 | 0xd4) && self.0[1] & 0x20 != 0
    }

    /// Whether GATT can provide a verified BR/EDR service endpoint.
    #[must_use]
    pub const fn offers_rfcomm(self) -> bool {
        self.0[0] == 0xd4
    }

    /// Whether the advertising side excludes all IP handoffs.
    #[must_use]
    pub const fn bluetooth_only(self) -> bool {
        self.offers_rfcomm() && self.0[1] & 0x40 != 0
    }

    /// Add RFCOMM bootstrap to a connectable D2 advertisement.
    ///
    /// # Errors
    /// Rejects other versions and incompatible network flags.
    pub fn with_rfcomm(self, only: bool) -> io::Result<Self> {
        let mut bytes = self.0;
        if bytes[0] != 0xd2 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        bytes[0] = 0xd4;
        bytes[1] |= u8::from(only) << 6;
        Self::decode(bytes)
    }

    /// Upgrade a direct nearby advertisement to the opt-in channel planning format.
    ///
    /// # Errors
    /// Rejects non-D2 or non-connectable Wi-Fi Direct advertisements.
    pub fn with_group_owner(self, selectable: bool, can_join: bool) -> io::Result<Self> {
        let mut bytes = self.0;
        if bytes[0] != 0xd2 || self.accepts_caller_group() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        bytes[0] = 0xd3;
        bytes[1] |= 0x80 | (u8::from(selectable) << 5) | (u8::from(can_join) << 6);
        Self::decode(bytes)
    }

    /// D3 owner capabilities (can request a channel, can also join as a client).
    /// These are unverified discovery hints, never authorization.
    #[must_use]
    pub const fn group_owner(&self) -> Option<(bool, bool)> {
        match self.0 {
            [0xd3, flags, ..] => Some((flags & 0x20 != 0, flags & 0x40 != 0)),
            _ => None,
        }
    }

    /// Decode a canonical UUID. Reverse BLE wire-order UUIDs before calling this.
    ///
    /// # Errors
    /// Rejects a different service prefix or malformed hint.
    pub fn from_uuid(uuid: [u8; 16]) -> io::Result<Self> {
        if uuid[..6] != PREFIX {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = [0; 10];
        bytes.copy_from_slice(&uuid[6..]);
        Self::decode(bytes)
    }

    /// Canonical UUID, most significant octet first.
    #[must_use]
    pub fn uuid(self) -> [u8; 16] {
        let mut uuid = [0; 16];
        uuid[..6].copy_from_slice(&PREFIX);
        uuid[6..].copy_from_slice(&self.0);
        uuid
    }
    /// Exact ten bytes used on air.
    #[must_use]
    pub const fn bytes(self) -> [u8; 10] {
        self.0
    }
    /// True for a direct wireless handoff.
    #[must_use]
    pub const fn is_p2p(self) -> bool {
        self.0[1] & 2 != 0
    }

    /// True when the advertiser declares itself as Android.
    #[must_use]
    pub const fn is_android(self) -> bool {
        self.0[1] & 1 != 0
    }

    /// True when the advertiser offers first pairing.
    #[must_use]
    pub const fn can_pair(self) -> bool {
        self.0[1] & 0x04 != 0
    }

    /// True when the advertiser can accept an outgoing GATT connection.
    #[must_use]
    pub const fn can_accept(self) -> bool {
        self.0[1] & 0x10 != 0
    }

    /// True when the advertiser rotates through multiple resume pages.
    #[must_use]
    pub const fn is_paged(self) -> bool {
        self.0[0] == 0xd1 && self.0[1] & 0x40 != 0
    }

    /// Public nonce shared by advertisements in one discovery round.
    #[must_use]
    pub const fn nonce(self) -> [u8; 4] {
        [self.0[2], self.0[3], self.0[4], self.0[5]]
    }

    /// Public two-byte suffix used as an invitation marker.
    #[must_use]
    pub const fn short_nonce(self) -> u16 {
        u16::from_be_bytes([self.0[4], self.0[5]])
    }

    /// The intended short nonce of a directed invitation, when present.
    #[must_use]
    pub const fn directed_target(self) -> Option<u16> {
        if self.0[0] != 0xd1 || self.0[1] & 0x20 == 0 {
            None
        } else {
            Some(u16::from_be_bytes([self.0[6], self.0[7]]))
        }
    }

    /// Capability flags for an advertiser that offers pairing, resume, and incoming GATT.
    #[must_use]
    pub const fn connectable_flags(android: bool, p2p: bool) -> u8 {
        0x1c | (android as u8) | ((p2p as u8) << 1)
    }
}

/// Authentication choices inferred from discovery hints, pending real authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum D1Authentication {
    /// Attempt first pairing.
    Pair,
    /// Attempt resumption with this possible pinned peer.
    Resume([u8; 32]),
    /// Wait for a suitable current page or the end of the observation period.
    Wait,
    /// No safe choice is available.
    Unavailable,
}

/// Matches from the pages observed for one candidate.
///
/// Keep this state across page changes in the same discovery round. It is scoped to
/// the advertised nonce and must never be used as proof of the remote identity.
#[derive(Clone, Copy, Debug)]
pub struct D1CandidateMatches {
    hint: D1Hint,
    first_seen: Instant,
    paged: bool,
    possible: Option<[u8; 32]>,
    ambiguous: bool,
    matched_current_page: bool,
}

impl D1CandidateMatches {
    /// Returns the unambiguous possible pin while waiting for its page.
    #[must_use]
    pub const fn possible_peer(self) -> Option<[u8; 32]> {
        if self.ambiguous { None } else { self.possible }
    }

    /// Whether this hint belongs to the same advertised discovery round and route.
    #[must_use]
    pub fn same_round(self, hint: D1Hint) -> bool {
        self.hint.round_id() == hint.round_id()
            && self.hint.nonce() == hint.nonce()
            && self.hint.is_android() == hint.is_android()
            && self.hint.is_p2p() == hint.is_p2p()
    }

    /// Update one candidate with the possible pins from its current advertisement.
    /// A new nonce or advertiser kind starts a new observation.
    #[must_use]
    pub fn observe(
        previous: Option<Self>,
        hint: D1Hint,
        matches: &[[u8; 32]],
        now: Instant,
    ) -> Self {
        let mut candidate = previous.filter(|old| old.same_round(hint)).unwrap_or(Self {
            hint,
            first_seen: now,
            paged: false,
            possible: None,
            ambiguous: false,
            matched_current_page: false,
        });
        candidate.hint = hint;
        candidate.paged |= hint.is_paged();
        candidate.matched_current_page = !matches.is_empty();
        for &peer in matches {
            candidate.ambiguous |= *candidate.possible.get_or_insert(peer) != peer;
        }
        candidate
    }

    /// Choose an authentication attempt for the current page. A known possible pin
    /// never falls back to pairing under the same nonce. The wire carries no page
    /// count, so an unmatched paged advertiser is observed for a full maximum sweep.
    #[must_use]
    pub fn authentication(self, now: Instant) -> D1Authentication {
        if self.ambiguous {
            return D1Authentication::Unavailable;
        }
        if let Some(peer) = self.possible {
            return if self.matched_current_page {
                D1Authentication::Resume(peer)
            } else {
                D1Authentication::Wait
            };
        }
        if self.paged && now.saturating_duration_since(self.first_seen) < D1Hint::RESUME_SWEEP {
            D1Authentication::Wait
        } else if self.hint.can_pair() {
            D1Authentication::Pair
        } else {
            D1Authentication::Unavailable
        }
    }
}

fn stale() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "stale BLE selection")
}

type StopResult = Result<(), io::ErrorKind>;

/// Blocking, single-owner D1 discovery. Use fresh increasing generations for every start.
/// A central-only platform passes no advertising leg. A ready incoming link pauses this pump
/// so the first secure record remains in the driver until selection.
pub struct BleDiscovery {
    driver: Arc<dyn BleDriver>,
    scan: Option<BleGeneration>,
    adv: Option<(BleGeneration, D1Hint)>,
    highest: BleGeneration,
    advertise_only: bool,
    candidates: HashMap<CandidateId, (D1Hint, Instant)>,
    incoming: Option<(BleLinkId, u16)>,
    incoming_round: Option<[u8; 8]>,
    incoming_uplink: Option<u16>,
    caller_group: bool,
    reply_requested: bool,
    pending_links: HashMap<BleLinkId, u16>,
    failed: Option<io::ErrorKind>,
}

impl BleDiscovery {
    /// Return the validated hint for a fresh candidate in the current scan.
    #[must_use]
    pub fn candidate_hint(
        &self,
        generation: BleGeneration,
        candidate: CandidateId,
    ) -> Option<D1Hint> {
        if self.scan != Some(generation) {
            return None;
        }
        self.candidates
            .get(&candidate)
            .filter(|(_, seen)| seen.elapsed() < TTL)
            .map(|(hint, _)| *hint)
    }

    /// Start the scan, optionally paired with an independent advertising generation.
    ///
    /// # Errors
    /// Rejects unsupported concurrency, invalid generation order and driver failures.
    pub fn start(
        driver: Arc<dyn BleDriver>,
        scan: BleGeneration,
        advertise: Option<(BleGeneration, D1Hint)>,
    ) -> io::Result<Self> {
        Self::start_named(driver, scan, advertise, None)
    }

    /// Start a scan and optional named advertisement.
    ///
    /// # Errors
    /// Rejects unsupported concurrency, invalid generation order and driver failures.
    pub fn start_named(
        driver: Arc<dyn BleDriver>,
        scan: BleGeneration,
        advertise: Option<(BleGeneration, D1Hint)>,
        name: Option<&str>,
    ) -> io::Result<Self> {
        if !driver.supports_confirmed_stop()
            || (advertise.is_some() && !driver.supports_dual_discovery())
        {
            return Err(io::ErrorKind::Unsupported.into());
        }
        if scan.0 == 0 || advertise.is_some_and(|(g, _)| g.0 <= scan.0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // Do not acquire cleanup ownership on a rejected duplicate start. That
        // generation may still belong to a different consumer of the driver.
        driver.start_discovery_scan(scan)?;
        let mut this = Self {
            driver,
            scan: Some(scan),
            adv: None,
            highest: scan,
            advertise_only: false,
            candidates: HashMap::new(),
            incoming: None,
            incoming_round: None,
            incoming_uplink: None,
            caller_group: false,
            reply_requested: false,
            pending_links: HashMap::new(),
            failed: None,
        };
        if let Some((generation, hint)) = advertise {
            this.update_named_advertising(generation, hint, name)?;
        }
        Ok(this)
    }

    /// Start an advertising-only round on a peripheral that cannot scan.
    ///
    /// # Errors
    /// Returns an unsupported capability or driver startup error.
    pub fn start_advertiser(
        driver: Arc<dyn BleDriver>,
        generation: BleGeneration,
        hint: D1Hint,
    ) -> io::Result<Self> {
        Self::start_named_advertiser(driver, generation, hint, None)
    }

    /// Start a named advertisement on a peripheral that cannot scan.
    ///
    /// # Errors
    /// Returns an unsupported capability or driver startup error.
    pub fn start_named_advertiser(
        driver: Arc<dyn BleDriver>,
        generation: BleGeneration,
        hint: D1Hint,
        name: Option<&str>,
    ) -> io::Result<Self> {
        if !driver.supports_confirmed_stop() || !driver.roles().contains(&BleRole::Peripheral) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        if generation.0 == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        driver.start_named_discovery_advertising(generation, hint.bytes(), name)?;
        Ok(Self {
            driver,
            scan: None,
            adv: Some((generation, hint)),
            highest: generation,
            advertise_only: true,
            candidates: HashMap::new(),
            incoming: None,
            incoming_round: None,
            incoming_uplink: None,
            caller_group: false,
            reply_requested: false,
            pending_links: HashMap::new(),
            failed: None,
        })
    }

    /// Replace just the advertisement after confirming its predecessor stopped.
    ///
    /// # Errors
    /// Rejects a stale generation, pending inbound link or uncertain stop.
    pub fn update_advertising(
        &mut self,
        generation: BleGeneration,
        hint: D1Hint,
    ) -> io::Result<()> {
        self.update_named_advertising(generation, hint, None)
    }

    fn update_named_advertising(
        &mut self,
        generation: BleGeneration,
        hint: D1Hint,
        name: Option<&str>,
    ) -> io::Result<()> {
        if !self.advertise_only && !self.driver.supports_dual_discovery() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        if self.failed.is_some()
            || (!self.advertise_only && self.scan.is_none())
            || self.incoming.is_some()
            || generation.0 <= self.highest.0
        {
            return Err(stale());
        }
        self.stop_advertising()?;
        self.highest = generation;
        if let Err(error) =
            self.driver
                .start_named_discovery_advertising(generation, hint.bytes(), name)
        {
            self.failed = Some(error.kind());
            return Err(error);
        }
        self.adv = Some((generation, hint));
        Ok(())
    }

    /// Return the next current-generation event. A repeated candidate replaces its metadata.
    ///
    /// # Errors
    /// Fails after closure, on driver error, or if an inbound link awaits takeover.
    pub fn next_event(&mut self, timeout: Duration) -> io::Result<Option<BleEvent>> {
        if self.failed.is_some() || (self.scan.is_none() && self.adv.is_none()) {
            return Err(stale());
        }
        if self.incoming.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let start = Instant::now();
        loop {
            let event = match self
                .driver
                .next_event(timeout.saturating_sub(start.elapsed()))
            {
                Ok(Some(event)) => event,
                Ok(None) => return Ok(None),
                Err(err) => {
                    self.failed = Some(err.kind());
                    return Err(err);
                }
            };
            if self.accept(&event) {
                return Ok(Some(event));
            }
            if start.elapsed() >= timeout {
                return Ok(None);
            }
        }
    }

    fn accept(&mut self, event: &BleEvent) -> bool {
        let g = event.generation();
        let scan = self.scan == Some(g);
        let adv = self.adv.is_some_and(|(a, _)| g == a);
        if !scan && !adv {
            return false;
        }
        match event {
            BleEvent::CandidateFound { candidate, .. } if scan => {
                self.candidates.remove(&candidate.id);
                let Some(hint) = candidate
                    .service_data
                    .as_deref()
                    .and_then(|b| b.try_into().ok())
                    .and_then(|b| D1Hint::decode(b).ok())
                else {
                    return false;
                };
                self.candidates.retain(|_, (_, seen)| seen.elapsed() < TTL);
                if self.candidates.len() >= 32 || candidate.connectable == Some(false) {
                    return false;
                }
                self.candidates.insert(candidate.id, (hint, Instant::now()));
            }
            BleEvent::LinkReady { link, mtu, .. } if adv => {
                self.incoming = Some((*link, *mtu));
                self.pending_links.insert(*link, *mtu);
            }
            BleEvent::Stopped { .. } if scan => {
                self.scan = None;
                self.candidates.clear();
            }
            BleEvent::Failed { .. }
            | BleEvent::Stopped { .. }
            | BleEvent::Started {
                state: BleStartState::ReadyWithoutHint,
                ..
            } => {
                self.failed = Some(io::ErrorKind::ConnectionAborted);
            }
            BleEvent::Started { .. } => {}
            _ => return false,
        }
        true
    }

    /// Consume discovery and connect using the exact observed dynamic service.
    ///
    /// # Errors
    /// Rejects stale metadata, wrong network, a competing incoming link, or failure to stop or connect.
    pub fn select_outgoing(
        mut self,
        generation: BleGeneration,
        candidate: CandidateId,
        expected: D1Hint,
    ) -> io::Result<SelectedBle> {
        if self.scan != Some(generation)
            || self.failed.is_some()
            || self.incoming.is_some()
            || self.candidate_hint(generation, candidate) != Some(expected)
            || self
                .adv
                .is_some_and(|(_, h)| h.is_p2p() != expected.is_p2p())
            || !expected.can_accept()
        {
            return Err(stale());
        }
        self.stop_advertising()?;
        self.driver
            .connect_discovered(generation, candidate, expected.bytes())?;
        self.scan = None;
        Ok(SelectedBle::new(&self.driver, generation, expected, None))
    }

    /// Pump both D2 roles while the picker evaluates incoming links.
    /// Link events are delivered to the picker, which owns expiry and buffering.
    ///
    /// # Errors
    /// Returns the driver error if scanning or advertising failed.
    pub fn next_nearby_event(&mut self, timeout: Duration) -> io::Result<Option<BleEvent>> {
        let Some(event) = self.driver.next_event(timeout)? else {
            return Ok(None);
        };
        if self.adv.is_some_and(|(g, _)| g == event.generation()) {
            return Ok(Some(event));
        }
        Ok(self.accept(&event).then_some(event))
    }

    /// Validate a D2 preface addressed to this advertising round.
    ///
    /// # Errors
    /// Rejects unrelated, malformed or reflected prefaces.
    pub fn nearby_preface(&self, bytes: &[u8]) -> io::Result<[u8; 8]> {
        self.nearby_request_hint(bytes).map(|(id, _)| id)
    }

    /// Check the exact advertising version and destination, returning the initiator
    /// round and its optional, unverified WLAN frequency in MHz.
    ///
    /// # Errors
    /// Rejects stale, reflected or mismatched prefaces.
    pub fn nearby_request_hint(&self, bytes: &[u8]) -> io::Result<([u8; 8], Option<u16>)> {
        let (_, hint) = self.adv.ok_or_else(stale)?;
        parse_preface(bytes, hint)
    }

    /// Release one unselected D2 link without stopping either role.
    pub fn dismiss_nearby(&self, link: BleLinkId) {
        if let Some((generation, _)) = self.adv {
            let _ = self.driver.disconnect(generation, link);
        }
    }

    /// Transfer a D2 link and its bounded queue of records to secure handoff.
    ///
    /// # Errors
    /// Returns an error if scan shutdown or generation validation fails.
    pub fn select_nearby(
        mut self,
        generation: BleGeneration,
        link: BleLinkId,
        mtu: u16,
        initiator: [u8; 8],
        records: Vec<BleEvent>,
    ) -> io::Result<SelectedBle> {
        self.incoming = Some((link, mtu));
        self.incoming_round = Some(initiator);
        let mut selected = self.select_incoming(generation, link)?;
        selected
            .first
            .get_mut()
            .map_err(|_| stale())?
            .extend(records);
        Ok(selected)
    }

    /// Retain the optional frequency request of the selected incoming D3
    /// link when a multi-link picker drives the BLE event pump itself.
    ///
    /// # Errors
    /// Rejects a preface from another round or initiator.
    pub fn bind_nearby_request(&mut self, initiator: [u8; 8], preface: &[u8]) -> io::Result<()> {
        let (remote, uplink) = self.nearby_request_hint(preface)?;
        if remote != initiator {
            return Err(stale());
        }
        self.incoming_uplink = uplink;
        self.caller_group = preface.starts_with(b"PCO2") || preface.starts_with(b"TCO2");
        self.reply_requested =
            (preface.starts_with(b"P3") || preface.starts_with(b"T3")) && preface[2] & 0x80 != 0;
        Ok(())
    }

    /// Unverified uplink hint from the D3 link selected by `nearby_request`.
    #[must_use]
    pub const fn incoming_uplink_mhz(&self) -> Option<u16> {
        self.incoming_uplink
    }

    /// Poll for the D2 or D3 initiator's round identifier on a subscribed GATT link.
    /// Consume only the preface. The handoff still gets `LinkReady` and all secure records.
    ///
    /// # Errors
    /// Rejects a stale round or stopped driver. Invalid links are disconnected individually.
    pub fn nearby_request(
        &mut self,
        timeout: Duration,
    ) -> io::Result<Option<(BleLinkId, [u8; 8])>> {
        let (generation, hint) = self.adv.ok_or_else(stale)?;
        let (active, _) = self.incoming.ok_or_else(stale)?;
        if let Some(id) = self.incoming_round {
            return Ok(Some((active, id)));
        }
        let start = Instant::now();
        loop {
            let Some(event) = self
                .driver
                .next_event(timeout.saturating_sub(start.elapsed()))?
            else {
                return Ok(None);
            };
            if event.generation() == generation {
                match event {
                    BleEvent::RecordReceived { link, bytes, .. }
                        if self.pending_links.contains_key(&link) =>
                    {
                        let mtu = self.pending_links.remove(&link).ok_or_else(stale)?;
                        let Ok((remote, uplink)) = parse_preface(&bytes, hint) else {
                            let _ = self.driver.disconnect(generation, link);
                            if start.elapsed() >= timeout {
                                return Ok(None);
                            }
                            continue;
                        };
                        for (unused, _) in self.pending_links.drain() {
                            let _ = self.driver.disconnect(generation, unused);
                        }
                        self.incoming = Some((link, mtu));
                        self.incoming_round = Some(remote);
                        self.caller_group =
                            bytes.starts_with(b"PCO2") || bytes.starts_with(b"TCO2");
                        self.incoming_uplink = uplink;
                        self.reply_requested = hint.group_owner().is_some() && bytes[2] & 0x80 != 0;
                        return Ok(Some((link, remote)));
                    }
                    BleEvent::MtuChanged { link, mtu, .. } => {
                        if let Some(current) = self.pending_links.get_mut(&link) {
                            *current = mtu;
                        }
                    }
                    BleEvent::LinkClosed { link, .. }
                    | BleEvent::Failed {
                        link: Some(link), ..
                    } => {
                        self.pending_links.remove(&link);
                    }
                    BleEvent::Failed { link: None, .. } | BleEvent::Stopped { .. } => {
                        return Err(stale());
                    }
                    BleEvent::LinkReady { link, mtu, .. } => {
                        if self.pending_links.len() >= 4 && !self.pending_links.contains_key(&link)
                        {
                            self.driver.disconnect(generation, link)?;
                        } else {
                            self.pending_links.insert(link, mtu);
                        }
                    }
                    _ => {}
                }
            }
            if start.elapsed() >= timeout {
                return Ok(None);
            }
        }
    }

    /// Consume discovery and retain the already subscribed peripheral link.
    ///
    /// # Errors
    /// Rejects stale links and unconfirmed watcher stops.
    pub fn select_incoming(
        mut self,
        generation: BleGeneration,
        link: BleLinkId,
    ) -> io::Result<SelectedBle> {
        let (active, hint) = self.adv.ok_or_else(stale)?;
        let (id, mtu) = self.incoming.ok_or_else(stale)?;
        if active != generation || id != link || self.failed.is_some() || !hint.can_accept() {
            return Err(stale());
        }
        if hint.group_owner().is_some() && self.incoming_round.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing D3 initiator",
            ));
        }
        self.stop_scan()?;
        for (unused, _) in self.pending_links.drain() {
            if unused != link {
                let _ = self.driver.disconnect(generation, unused);
            }
        }
        self.adv = None;
        let mut selected = SelectedBle::new(
            &self.driver,
            generation,
            hint,
            Some(BleEvent::LinkReady {
                generation,
                link,
                mtu,
            }),
        );
        selected.initiator = self.incoming_round;
        if self.caller_group {
            selected.request = RequestedRoute::CallerGroup;
        }
        selected.reply_requested = self.reply_requested;
        selected.peer_uplink = self.incoming_uplink;
        Ok(selected)
    }

    fn stop_leg(&mut self, g: BleGeneration) -> io::Result<()> {
        self.driver.stop(g).inspect_err(|e| {
            self.failed = Some(e.kind());
        })
    }

    /// Stop the advertising generation and invalidate its pending link.
    ///
    /// # Errors
    /// Reports a missing stop confirmation.
    pub fn stop_advertising(&mut self) -> io::Result<()> {
        if let Some((g, _)) = self.adv.take() {
            self.incoming = None;
            self.incoming_round = None;
            self.caller_group = false;
            self.incoming_uplink = None;
            self.reply_requested = false;
            self.pending_links.clear();
            self.stop_leg(g)?;
        }
        Ok(())
    }

    /// Stop the scan generation and invalidate all candidate handles.
    ///
    /// # Errors
    /// Reports a missing stop confirmation.
    pub fn stop_scan(&mut self) -> io::Result<()> {
        self.candidates.clear();
        if let Some(g) = self.scan.take() {
            self.stop_leg(g)?;
        }
        Ok(())
    }

    /// Start a new scan round after the old generation has confirmed stop.
    /// Only restart while discovery is still requested in the foreground.
    ///
    /// # Errors
    /// Rejects reusing generations, pending takeover, and failed or concurrent scans.
    pub fn restart_scan(&mut self, generation: BleGeneration) -> io::Result<()> {
        if self.scan.is_some()
            || self.advertise_only
            || self.failed.is_some()
            || self.incoming.is_some()
            || generation.0 <= self.highest.0
        {
            return Err(stale());
        }
        self.highest = generation;
        self.driver
            .start_discovery_scan(generation)
            .inspect_err(|e| self.failed = Some(e.kind()))?;
        self.scan = Some(generation);
        Ok(())
    }

    /// Attempt both stops even when the first fails.
    ///
    /// # Errors
    /// Reports a driver or stop failure.
    pub fn shutdown(&mut self) -> io::Result<()> {
        let scan = self.stop_scan();
        let adv = self.stop_advertising();
        scan.and(adv)?;
        self.failed.map_or(Ok(()), |k| Err(k.into()))
    }
}

impl Drop for BleDiscovery {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

// One ATT value at the minimum MTU. Correlation only, verified against the
// authenticated peer on both sides before the runtime accepts a new pin.
fn uplink(mhz: u16) -> io::Result<Option<u16>> {
    if mhz > 7115 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((mhz != 0).then_some(mhz))
}

fn parse_preface(bytes: &[u8], hint: D1Hint) -> io::Result<([u8; 8], Option<u16>)> {
    let local = hint.round_id().ok_or_else(stale)?;
    let frequency = match (hint.group_owner(), bytes) {
        (None, [b'P', b'C', b'B', b'4', ..]) if hint.offers_rfcomm() => None,
        (None, [b'P' | b'T', b'C', b'R', b'2', ..]) if !hint.bluetooth_only() => None,
        (None, [b'P' | b'T', b'C', b'O', b'2', ..]) if hint.accepts_caller_group() => None,
        (Some(_), [b'P' | b'T', b'3', hi, lo, ..]) => {
            let mhz = u16::from_be_bytes([*hi & 0x7f, *lo]);
            uplink(mhz)?
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    Ok((request_id(bytes, local)?, frequency))
}

fn request_id(bytes: &[u8], local: [u8; 8]) -> io::Result<[u8; 8]> {
    if bytes.len() != 20 || bytes[12..] != local || bytes[4..8] == [0; 4] || bytes[4..12] == local {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut remote = [0; 8];
    remote.copy_from_slice(&bytes[4..12]);
    Ok(remote)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum RequestedRoute {
    Default,
    CallerGroup,
    Rfcomm,
}

/// One-shot handoff of a single active generation. Does not permit restarting the driver.
pub struct SelectedBle {
    temporary: bool,
    request: RequestedRoute,
    driver: Arc<dyn BleDriver>,
    generation: BleGeneration,
    hint: D1Hint,
    role: BleRole,
    first: Mutex<VecDeque<BleEvent>>,
    initiator: Option<[u8; 8]>,
    uplink_mhz: u16,
    reply_requested: bool,
    peer_uplink: Option<u16>,
    reply: OnceLock<Option<u16>>,
    request_link: OnceLock<BleLinkId>,
    sent: OnceLock<()>,
    stopped: OnceLock<StopResult>,
}
impl SelectedBle {
    /// Request a Classic SDP endpoint on an outgoing D4 link.
    ///
    /// # Errors
    /// Rejects stale, temporary or incompatible selections.
    pub fn request_rfcomm(&mut self) -> io::Result<()> {
        if self.role != BleRole::Central
            || !self.hint.offers_rfcomm()
            || self.initiator.is_none()
            || self.temporary
            || self.sent.get().is_some()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.request = RequestedRoute::Rfcomm;
        Ok(())
    }

    /// Mark a nearby outgoing preface as an invitation to a temporary session.
    /// The marker only selects a UI prompt. It conveys no trust or consent.
    pub fn request_temporary(&mut self) {
        self.temporary = true;
    }

    /// Request a group hosted by this outgoing caller. Send before the first GATT event.
    ///
    /// # Errors
    /// Requires an opted-in direct advertiser and an outgoing nearby selection.
    pub fn request_caller_group(&mut self) -> io::Result<()> {
        if self.role != BleRole::Central
            || self.initiator.is_none()
            || !self.hint.accepts_caller_group()
            || self.request == RequestedRoute::Rfcomm
            || self.sent.get().is_some()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.request = RequestedRoute::CallerGroup;
        Ok(())
    }

    /// Whether the GATT caller hosts the Wi-Fi Direct group for this selection.
    #[must_use]
    pub const fn caller_group(&self) -> bool {
        matches!(self.request, RequestedRoute::CallerGroup)
    }

    /// Ask the D3 owner to return its original station frequency. Older
    /// responders can omit the reply. Never use it as the group frequency.
    pub fn request_owner_uplink(&mut self) {
        self.reply_requested = self.role == BleRole::Central && self.hint.group_owner().is_some();
    }

    /// Unverified frequency hint bound to this selection and both round IDs.
    #[must_use]
    pub fn peer_uplink_mhz(&self) -> Option<u16> {
        self.reply.get().copied().flatten().or(self.peer_uplink)
    }

    /// Supply a non-secret WLAN frequency for a selected D3 owner only.
    pub fn set_uplink_hint(&mut self, mhz: u16) {
        self.uplink_mhz = if mhz <= 7115 { mhz } else { 0 };
    }
    /// Mark this outgoing D2 selection as a nearby picker request.
    ///
    /// # Errors
    /// Rejects non-D2, non-central, repeated and self-directed requests.
    pub fn set_nearby_initiator(&mut self, id: [u8; 8]) -> io::Result<()> {
        if self.role != BleRole::Central
            || self.initiator.is_some()
            || id[..4] == [0; 4]
            || self.hint.round_id().is_none_or(|local| local == id)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.initiator = Some(id);
        Ok(())
    }

    /// Unverified identity hint for the remote side of a D2 handoff.
    #[must_use]
    pub const fn remote_round_id(&self) -> Option<[u8; 8]> {
        match self.role {
            BleRole::Central => self.hint.round_id(),
            BleRole::Peripheral => self.initiator,
        }
    }

    /// Platform transport associated with the selected radio, if available.
    #[must_use]
    pub fn rfcomm_provider(&self) -> Option<Arc<dyn crate::bluetooth::RfcommProvider>> {
        self.driver.rfcomm_provider()
    }

    fn new(
        driver: &Arc<dyn BleDriver>,
        generation: BleGeneration,
        hint: D1Hint,
        first: Option<BleEvent>,
    ) -> Self {
        Self {
            temporary: false,
            request: RequestedRoute::Default,
            driver: driver.clone(),
            generation,
            hint,
            role: if first.is_some() {
                BleRole::Peripheral
            } else {
                BleRole::Central
            },
            first: Mutex::new(first.into_iter().collect()),
            initiator: None,
            uplink_mhz: 0,
            reply_requested: false,
            peer_uplink: None,
            reply: OnceLock::new(),
            request_link: OnceLock::new(),
            sent: OnceLock::new(),
            stopped: OnceLock::new(),
        }
    }
    /// Driver generation retained for the authenticated exchange.
    #[must_use]
    pub const fn generation(&self) -> BleGeneration {
        self.generation
    }
    /// Local GATT role.
    #[must_use]
    pub const fn role(&self) -> BleRole {
        self.role
    }
    /// Selected peripheral's exact discovery metadata.
    #[must_use]
    pub const fn hint(&self) -> D1Hint {
        self.hint
    }
    fn check(&self, g: BleGeneration) -> io::Result<()> {
        if g != self.generation || self.stopped.get().is_some() {
            return Err(stale());
        }
        Ok(())
    }
}
impl BleDriver for SelectedBle {
    fn roles(&self) -> Vec<BleRole> {
        vec![self.role]
    }
    fn supports_confirmed_stop(&self) -> bool {
        true
    }
    fn start_scan(&self, _: BleGeneration) -> io::Result<()> {
        Err(stale())
    }
    fn start_advertising(&self, _: BleGeneration, _: Option<&[u8]>) -> io::Result<()> {
        Err(stale())
    }
    fn connect(&self, _: BleGeneration, _: CandidateId) -> io::Result<()> {
        Err(stale())
    }
    fn send(&self, g: BleGeneration, l: BleLinkId, b: &[u8]) -> io::Result<()> {
        self.check(g)?;
        self.driver.send(g, l, b)
    }
    fn disconnect(&self, g: BleGeneration, l: BleLinkId) -> io::Result<()> {
        self.check(g)?;
        self.driver.disconnect(g, l)
    }
    fn next_event(&self, timeout: Duration) -> io::Result<Option<BleEvent>> {
        self.check(self.generation)?;
        let first = self.first.lock().map_err(|_| stale())?.pop_front();
        if let Some(first) = first {
            if self.reply_requested
                && let BleEvent::LinkReady {
                    generation, link, ..
                } = &first
            {
                let mut response = [0; 20];
                response[..2].copy_from_slice(b"R3");
                response[2..4].copy_from_slice(&self.uplink_mhz.to_be_bytes());
                response[4..12].copy_from_slice(&self.hint.round_id().ok_or_else(stale)?);
                response[12..].copy_from_slice(&self.initiator.ok_or_else(stale)?);
                self.driver.send(*generation, *link, &response)?;
            }
            return Ok(Some(first));
        }
        let start = Instant::now();
        let event = loop {
            let event = self
                .driver
                .next_event(timeout.saturating_sub(start.elapsed()))?;
            if self.reply_requested
                && self.role == BleRole::Central
                && let Some(BleEvent::RecordReceived {
                    generation,
                    link,
                    bytes,
                }) = &event
                && *generation == self.generation
                && self.request_link.get() == Some(link)
                && bytes.len() == 20
                && bytes.starts_with(b"R3")
            {
                if bytes[4..12] != self.hint.round_id().ok_or_else(stale)?
                    || bytes[12..] != self.initiator.ok_or_else(stale)?
                {
                    return Err(stale());
                }
                let mhz = u16::from_be_bytes([bytes[2], bytes[3]]);
                // Retransmissions cannot override the first valid reply.
                let _ = self.reply.set(uplink(mhz)?);
                if start.elapsed() >= timeout {
                    return Ok(None);
                }
                continue;
            }
            break event;
        };
        if let Some(BleEvent::LinkReady {
            generation,
            link,
            mtu,
        }) = &event
            && *generation == self.generation
            && self.role == BleRole::Central
            && let Some(initiator) = self.initiator
            && self.sent.set(()).is_ok()
        {
            if *mtu < 23 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut request = [0; 20];
            if self.request == RequestedRoute::Rfcomm {
                request[..4].copy_from_slice(b"PCB4");
            } else if self.hint.group_owner().is_some() {
                request[..2].copy_from_slice(b"P3");
                request[2..4].copy_from_slice(&self.uplink_mhz.to_be_bytes());
                if self.reply_requested {
                    request[2] |= 0x80;
                    self.request_link.set(*link).map_err(|_| stale())?;
                }
            } else {
                request[..4].copy_from_slice(if self.caller_group() {
                    b"PCO2"
                } else {
                    b"PCR2"
                });
            }
            if self.temporary {
                request[0] = b'T';
            }
            request[4..12].copy_from_slice(&initiator);
            request[12..].copy_from_slice(&self.hint.round_id().ok_or_else(stale)?);
            self.driver.send(*generation, *link, &request)?;
        }
        Ok(event)
    }
    fn stop(&self, g: BleGeneration) -> io::Result<()> {
        if g != self.generation {
            return Err(stale());
        }
        self.stopped
            .get_or_init(|| self.driver.stop(g).map_err(|e| e.kind()))
            .map_err(Into::into)
    }
}
impl Drop for SelectedBle {
    fn drop(&mut self) {
        let _ = self.stop(self.generation);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d4_classic_requests_are_scoped_and_cannot_redirect_a_pure_advertiser() {
        let d2 = D1Hint::decode([0xd2, 0x1c, 1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let pure = d2.with_rfcomm(true).unwrap();
        let mixed = d2.with_rfcomm(false).unwrap();
        assert_eq!(D1Hint::from_uuid(pure.uuid()).unwrap(), pure);
        assert!(pure.bluetooth_only() && mixed.offers_rfcomm() && !mixed.bluetooth_only());
        let peer = [7; 8];
        let mut bytes = [b"PCB4".as_slice(), &peer, &d2.round_id().unwrap()].concat();
        assert_eq!(bytes.len(), 20);
        assert_eq!(parse_preface(&bytes, pure).unwrap(), (peer, None));
        assert_eq!(parse_preface(&bytes, mixed).unwrap(), (peer, None));
        assert!(parse_preface(&bytes, d2).is_err());
        bytes[19] ^= 1;
        assert!(parse_preface(&bytes, pure).is_err());
        bytes[19] ^= 1;
        bytes[..4].copy_from_slice(b"PCR2");
        assert!(parse_preface(&bytes, pure).is_err());
        assert_eq!(parse_preface(&bytes, mixed).unwrap(), (peer, None));
        for flags in [0x0c, 0x10, 0x3c, 0x5e, 0x7e, 0x9e] {
            let mut wire = pure.bytes();
            wire[1] = flags;
            assert!(D1Hint::decode(wire).is_err());
        }
    }

    #[test]
    fn d3_preface_binds_rounds_and_version_without_consuming_the_nonce() {
        let d2 = D1Hint::decode([0xd2, 0x1e, 1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let owner = d2.with_group_owner(true, true).unwrap();
        assert_eq!(D1Hint::from_uuid(owner.uuid()).unwrap(), owner);
        assert_eq!(owner.group_owner(), Some((true, true)));
        assert_eq!(owner.directed_target(), None);
        assert!(!owner.is_paged());
        let local = d2.round_id().unwrap();
        let peer = [7; 8];
        let mut bytes = [b"P3".as_slice(), &5220u16.to_be_bytes(), &peer, &local].concat();
        assert_eq!(bytes.len(), 20);
        assert_eq!(parse_preface(&bytes, owner).unwrap(), (peer, Some(5220)));
        assert!(parse_preface(&bytes, d2).is_err());
        bytes[2..4].fill(0);
        assert_eq!(parse_preface(&bytes, owner).unwrap(), (peer, None));
        bytes[..4].copy_from_slice(b"PCR2");
        assert!(parse_preface(&bytes, owner).is_err());
        assert_eq!(parse_preface(&bytes, d2).unwrap(), (peer, None));
    }

    #[test]
    fn caller_group_request_requires_opt_in_and_both_current_rounds() {
        let mut wire = [0xd2, 0x3e, 1, 2, 3, 4, 5, 6, 7, 8];
        let host = D1Hint::decode(wire).unwrap();
        let caller = [8, 7, 6, 5, 4, 3, 2, 1];
        let mut bytes = [b"PCO2".as_slice(), &caller, &wire[2..]].concat();
        assert_eq!(parse_preface(&bytes, host).unwrap(), (caller, None));
        assert!(host.with_group_owner(true, true).is_err());
        wire[1] = 0x1e;
        let legacy = D1Hint::decode(wire).unwrap();
        assert!(parse_preface(&bytes, legacy).is_err());
        assert!(parse_preface(&bytes, legacy.with_group_owner(true, true).unwrap()).is_err());
        bytes[19] ^= 1;
        assert!(parse_preface(&bytes, host).is_err());
        bytes[19] ^= 1;
        bytes[..4].copy_from_slice(b"PCR2");
        assert_eq!(parse_preface(&bytes, host).unwrap(), (caller, None));
        for flags in [0x3c, 0x2e, 0x5e, 0x9e] {
            wire[1] = flags;
            assert!(D1Hint::decode(wire).is_err());
        }
    }

    #[test]
    fn d2_request_identifies_both_rounds_and_fits_the_minimum_att_payload() {
        let local = [3; 8];
        let peer = [7; 8];
        let mut request = [b"PCR2".as_slice(), &peer, &local].concat();
        assert_eq!(request.len(), 20);
        assert_eq!(request_id(&request, local).unwrap(), peer);
        assert!(request_id(&request, [1; 8]).is_err());
        assert!(request_id(&request[..19], local).is_err());
        request[4..12].copy_from_slice(&local);
        assert!(request_id(&request, local).is_err());
        request[4..8].fill(0);
        assert!(request_id(&request, local).is_err());
    }

    fn hint(flags: u8, nonce: u32, slots: [u8; 4]) -> D1Hint {
        let mut bytes = [0xd1, flags, 0, 0, 0, 0, 0, 0, 0, 0];
        bytes[2..6].copy_from_slice(&nonce.to_be_bytes());
        bytes[6..].copy_from_slice(&slots);
        D1Hint::decode(bytes).unwrap()
    }

    #[test]
    fn typed_fields_preserve_wire_values() {
        let directed = hint(0x3f, 0xabcd_1234, [0x12, 0x35, 0x42, 0x01]);
        assert_eq!(D1Hint::from_uuid(directed.uuid()).unwrap(), directed);
        assert!(directed.is_android());
        assert!(directed.is_p2p());
        assert!(directed.can_pair());
        assert!(directed.can_accept());
        assert!(!directed.is_paged());
        assert_eq!(directed.nonce(), [0xab, 0xcd, 0x12, 0x34]);
        assert_eq!(directed.short_nonce(), 0x1234);
        assert_eq!(directed.directed_target(), Some(0x1235));
        assert_eq!(D1Hint::connectable_flags(false, false), 0x1c);
        assert_eq!(D1Hint::connectable_flags(true, true), 0x1f);
        assert_eq!(D1Hint::resume_page_count(0), 1);
        assert_eq!(D1Hint::resume_page_count(3), 2);
        assert_eq!(D1Hint::resume_page_count(32), 16);
    }

    #[test]
    fn unmatched_paged_candidate_waits_for_a_sweep_after_the_first_observation() {
        let began = Instant::now();
        let first = hint(0x5c, 1, [0; 4]);
        let first = D1CandidateMatches::observe(None, first, &[], began);
        // A scanner can transfer this evidence across a local generation change.
        let second = hint(0x5c, 1, [1; 4]);
        let second =
            D1CandidateMatches::observe(Some(first), second, &[], began + Duration::from_secs(30));
        let sweep = began + D1Hint::RESUME_SWEEP;
        assert_eq!(
            second.authentication(sweep.checked_sub(Duration::from_millis(1)).unwrap()),
            D1Authentication::Wait,
        );
        assert_eq!(second.authentication(sweep), D1Authentication::Pair);

        // A new remote nonce starts a new sweep even if the OS handle was reused.
        let renewed = hint(0x5c, 2, [1; 4]);
        let renewed = D1CandidateMatches::observe(Some(second), renewed, &[], sweep);
        assert_eq!(renewed.authentication(sweep), D1Authentication::Wait);
    }

    #[test]
    fn current_page_is_required_and_a_collision_stays_unavailable() {
        let began = Instant::now();
        let page = hint(0x5c, 1, [0; 4]);
        let first = [1; 32];
        let second = [2; 32];
        let observed = D1CandidateMatches::observe(None, page, &[first], began);
        assert_eq!(
            observed.authentication(began),
            D1Authentication::Resume(first)
        );
        let page = hint(0x5c, 1, [1; 4]);
        let after_sweep = began + D1Hint::RESUME_SWEEP;
        let missing = D1CandidateMatches::observe(Some(observed), page, &[], after_sweep);
        assert_eq!(missing.authentication(after_sweep), D1Authentication::Wait);
        let resumed = D1CandidateMatches::observe(Some(missing), page, &[first], after_sweep);
        assert_eq!(
            resumed.authentication(after_sweep),
            D1Authentication::Resume(first)
        );
        let collision = D1CandidateMatches::observe(Some(resumed), page, &[second], after_sweep);
        let clear_page = D1CandidateMatches::observe(Some(collision), page, &[], after_sweep);
        assert_eq!(
            collision.authentication(after_sweep),
            D1Authentication::Unavailable
        );
        assert_eq!(
            clear_page.authentication(after_sweep),
            D1Authentication::Unavailable
        );
    }
}
