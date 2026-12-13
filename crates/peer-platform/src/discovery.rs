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

/// Unauthenticated discovery metadata in canonical (network) byte order.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct D1Hint([u8; 10]);

impl D1Hint {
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
            || !self
                .candidates
                .get(&candidate)
                .is_some_and(|(h, t)| *h == expected && t.elapsed() < TTL)
            || self
                .adv
                .is_some_and(|(_, h)| h.is_p2p() != expected.is_p2p())
            || expected.bytes()[1] & 0x10 == 0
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
        if active != generation
            || id != link
            || self.failed.is_some()
            || hint.bytes()[1] & 0x10 == 0
        {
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
