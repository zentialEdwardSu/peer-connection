//! A single event consumer owns both D1 generations until one role wins.
use std::{
    collections::HashMap,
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
        if bytes[0] != 0xd1 || bytes[1] & 0x80 != 0 || bytes[1] & 0x0c == 0 || bytes[2..6] == [0; 4]
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid D1 hint",
            ));
        }
        Ok(Self(bytes))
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
        self.0[1] & 0x40 != 0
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
        if self.0[1] & 0x20 == 0 {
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
    /// Whether this hint belongs to the same advertised discovery round and route.
    #[must_use]
    pub fn same_round(self, hint: D1Hint) -> bool {
        self.hint.nonce() == hint.nonce()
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
    candidates: HashMap<CandidateId, (D1Hint, Instant)>,
    incoming: Option<(BleLinkId, u16)>,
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
            candidates: HashMap::new(),
            incoming: None,
            failed: None,
        };
        if let Some((generation, hint)) = advertise {
            this.update_advertising(generation, hint)?;
        }
        Ok(this)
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
        if !self.driver.supports_dual_discovery() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        if self.failed.is_some()
            || self.scan.is_none()
            || self.incoming.is_some()
            || generation.0 <= self.highest.0
        {
            return Err(stale());
        }
        self.stop_advertising()?;
        self.highest = generation;
        if let Err(error) = self
            .driver
            .start_discovery_advertising(generation, hint.bytes())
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
        self.stop_scan()?;
        self.adv = None;
        Ok(SelectedBle::new(
            &self.driver,
            generation,
            hint,
            Some(BleEvent::LinkReady {
                generation,
                link,
                mtu,
            }),
        ))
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

/// One-shot handoff of a single active generation. Does not permit restarting the driver.
pub struct SelectedBle {
    driver: Arc<dyn BleDriver>,
    generation: BleGeneration,
    hint: D1Hint,
    role: BleRole,
    first: Mutex<Option<BleEvent>>,
    stopped: OnceLock<StopResult>,
}
impl SelectedBle {
    fn new(
        driver: &Arc<dyn BleDriver>,
        generation: BleGeneration,
        hint: D1Hint,
        first: Option<BleEvent>,
    ) -> Self {
        Self {
            driver: driver.clone(),
            generation,
            hint,
            role: if first.is_some() {
                BleRole::Peripheral
            } else {
                BleRole::Central
            },
            first: Mutex::new(first),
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
        if let Some(first) = self.first.lock().map_err(|_| stale())?.take() {
            return Ok(Some(first));
        }
        self.driver.next_event(timeout)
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
