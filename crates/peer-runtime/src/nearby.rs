//! A single-owner nearby device picker. The blocking radio never runs on the async executor.
use std::{
    collections::HashMap,
    io,
    ops::Deref,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use crate::{
    ConnectedPeer, Error, PeerId, PeerRuntime,
    bootstrap::{
        ConnectOptions, ConnectionRoute, HandoffInfo, HandoffSession, PairingInvitation,
        SpakeInvitation, WifiDirectOptions,
    },
};
use peer_platform::{
    BleDiscovery, BleDriver, BleEvent, BleGeneration, BleLinkId, BleRole, BleStartState,
    CandidateId, D1Authentication, D1CandidateMatches, D1Hint,
};

type Prompt =
    dyn Fn(BleRole, Instant, &dyn Fn() -> bool) -> io::Result<SpakeInvitation> + Send + Sync;
static GENERATION: AtomicU64 = AtomicU64::new(1);
fn generation() -> BleGeneration {
    BleGeneration(GENERATION.fetch_add(1, Ordering::Relaxed))
}

/// An observed candidate. Neither the signal nor the matching hint proves identity.
#[derive(Clone, Copy, Debug)]
pub struct Device {
    scan: BleGeneration,
    target: Target,
    rssi: Option<i16>,
    direct: bool,
}

#[derive(Clone, Copy, Debug)]
enum Target {
    Outgoing(CandidateId, D1Hint, Option<PeerId>),
    Incoming(BleGeneration, BleLinkId),
}

impl Device {
    /// Whether this is an incoming connection request awaiting acceptance.
    #[must_use]
    pub const fn incoming(&self) -> bool {
        matches!(self.target, Target::Incoming(..))
    }

    /// The offered network, for requesting authorization before connecting.
    #[must_use]
    pub const fn is_wifi_direct(&self) -> bool {
        self.direct
    }

    /// Last received signal strength in dBm when supplied by the radio.
    #[must_use]
    pub const fn signal(&self) -> Option<i16> {
        self.rssi
    }

    /// A potential pinned identity for display only. Authentication is mandatory.
    #[must_use]
    pub const fn possible_peer(&self) -> Option<PeerId> {
        match self.target {
            Target::Outgoing(_, _, peer) => peer,
            Target::Incoming(..) => None,
        }
    }

    /// Identifier for replacing rows within a single discovery round.
    #[must_use]
    pub const fn id(&self) -> (u64, u64) {
        match self.target {
            Target::Outgoing(id, _, _) => (self.scan.0, id.0),
            Target::Incoming(g, id) => (g.0, id.0),
        }
    }
}

/// An authenticated session. Keep it alive until transfers finish and await
/// [`Self::close`] to confirm the listener and owned wireless lease were released.
pub struct Connection(HandoffSession);
impl Deref for Connection {
    type Target = ConnectedPeer;
    fn deref(&self) -> &Self::Target {
        self.0.peer()
    }
}
impl Connection {
    /// Authenticated identity and negotiated route.
    #[must_use]
    pub const fn info(&self) -> &HandoffInfo {
        self.0.info()
    }
    /// End this session, including cloned peers.
    ///
    /// # Errors
    /// Reports an unconfirmed listener or wireless release.
    pub async fn close(self) -> Result<(), Error> {
        self.0.shutdown().await
    }
}

/// Nearby connections on explicitly authorized platform routes.
/// On dual-role radios discovery also advertises. No network switch is
/// authorized implicitly. Keep the supplied LAN lease alive for the session.
///
/// A caller can use the same API for a file, an in-memory slice, or another
/// asynchronous source. This example assumes the receiver accepts the named
/// stream and responds to the application's receipt request after saving.
///
/// ```no_run
/// use peer_runtime::{Device, PeerSdk};
/// use std::time::Duration;
/// use tokio::io::{AsyncRead, copy};
///
/// async fn send(
///     sdk: &mut PeerSdk,
///     selected: Device,
///     mut source: impl AsyncRead + Unpin,
/// ) -> Result<Vec<u8>, peer_runtime::Error> {
///     let connection = sdk.connect(selected).await?;
///     let result = async {
///         let mut pipe = connection.open_pipe("book").await?;
///         copy(&mut source, &mut pipe).await?;
///         pipe.finish().await?;
///         connection.call_with_timeout(b"receipt".to_vec(), Duration::from_secs(30)).await
///     }.await;
///     connection.close().await?;
///     result
/// }
/// ```
pub struct PeerSdk {
    runtime: PeerRuntime,
    driver: Arc<dyn BleDriver>,
    route: ConnectionRoute,
    direct: Option<WifiDirectOptions>,
    prompt: Option<Arc<Prompt>>,
    round: Option<Round>,
    polling: Option<PollTask>,
    timeout: Duration,
}

type PollTask = tokio::task::JoinHandle<Result<(Round, Option<Device>), Error>>;

struct Round {
    radio: BleDiscovery,
    scan: BleGeneration,
    matches: HashMap<CandidateId, D1CandidateMatches>,
    advertising: Option<(D1Hint, usize, Instant)>,
    incoming: Option<Device>,
}

impl PeerSdk {
    /// Use the application's identity and the selected platform adapters.
    /// First pairing is disabled until [`Self::with_pairing`] is configured.
    #[must_use]
    pub fn new(runtime: PeerRuntime, driver: Arc<dyn BleDriver>, route: ConnectionRoute) -> Self {
        Self {
            runtime,
            driver,
            route,
            direct: None,
            prompt: None,
            round: None,
            polling: None,
            timeout: Duration::from_secs(120),
        }
    }

    /// Prefer advertising the supplied LAN and also accept nearby devices
    /// offering Wi-Fi Direct. If the LAN lease has been lost before discovery,
    /// advertise Wi-Fi Direct instead. Only one network fits in a D1 offer.
    /// No automatic retry across trust failures or permission prompts occurs.
    #[must_use]
    pub fn automatic(
        runtime: PeerRuntime,
        driver: Arc<dyn BleDriver>,
        interface: Arc<dyn peer_platform::LocalInterfaceLease>,
        prefix: u8,
        direct: WifiDirectOptions,
    ) -> Self {
        let mut sdk = Self::new(runtime, driver, ConnectionRoute::Lan { interface, prefix });
        sdk.direct = Some(direct);
        sdk
    }

    /// Supply one private invitation per new pair. The prompt runs on a blocking
    /// worker and must respect both the deadline and the cancellation check.
    #[must_use]
    pub fn with_pairing(
        mut self,
        prompt: impl Fn(BleRole, Instant, &dyn Fn() -> bool) -> io::Result<SpakeInvitation>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.prompt = Some(Arc::new(prompt));
        self
    }

    /// Set the establishment budget, excluding time spent choosing a device.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Start or continue a round. Poll the picker while the selection UI is open.
    ///
    /// # Errors
    /// Reports unsupported radio capabilities, start failures and unavailable keys.
    pub async fn discover(&mut self) -> Result<Discovery<'_>, Error> {
        if self.round.is_none() && self.polling.is_none() {
            let driver = self.driver.clone();
            let runtime = self.runtime.clone();
            let route = self.route.clone();
            let automatic = self.direct.is_some();
            let pair = self.prompt.is_some();
            self.round = Some(
                worker(move || {
                    let direct = match route {
                        ConnectionRoute::WifiDirect(_) => true,
                        ConnectionRoute::Lan { interface, .. } => {
                            interface.refresh_loss();
                            if !automatic && interface.is_lost() {
                                return Err(Error::Disconnected);
                            }
                            interface.is_lost()
                        }
                    };
                    let scan = generation();
                    let adv = if driver.supports_dual_discovery() {
                        let flags = D1Hint::connectable_flags(false, direct)
                            & if pair { u8::MAX } else { !4 };
                        Some((
                            generation(),
                            runtime.discovery_hint(flags, [0; 4], 0, None)?,
                        ))
                    } else {
                        None
                    };
                    let radio = BleDiscovery::start(driver, scan, adv)?;
                    Ok(Round {
                        radio,
                        scan,
                        matches: HashMap::new(),
                        advertising: adv.map(|(_, hint)| (hint, 0, Instant::now())),
                        incoming: None,
                    })
                })
                .await?,
            );
        }
        Ok(Discovery(self))
    }

    /// Connect to the chosen candidate or accept the indicated incoming request.
    /// Never retries a failed authentication as a new pair.
    ///
    /// # Errors
    /// Reports expired selections, authorization failure, timeout or handoff failure.
    pub async fn connect(&mut self, device: Device) -> Result<Connection, Error> {
        self.finish_poll().await?;
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(Error::Timeout)?;
        if self.round.as_ref().is_none_or(|r| r.scan != device.scan) {
            return Err(Error::Protocol("device belongs to another discovery round"));
        }
        let mut round = self.round.take().ok_or(Error::Disconnected)?;
        let handle = tokio::runtime::Handle::current();
        let runtime = self.runtime.clone();
        let route = match (&self.direct, device.direct) {
            (Some(direct), true) => ConnectionRoute::WifiDirect(direct.clone()),
            _ => self.route.clone(),
        };
        let mut options = ConnectOptions::new(route, deadline);
        let cancel = Cancel(Arc::new(AtomicBool::new(false)));
        let flag = cancel.0.clone();
        options.cancelled = Arc::new(move || flag.load(Ordering::Acquire));
        let prompt = self.prompt.clone();
        worker(move || {
            let selected = match device.target {
                Target::Incoming(g, link) => round.radio.select_incoming(g, link)?,
                Target::Outgoing(id, hint, peer) => {
                    let auth = round
                        .matches
                        .get(&id)
                        .ok_or(Error::Disconnected)?
                        .authentication(Instant::now());
                    if auth != peer.map_or(D1Authentication::Pair, D1Authentication::Resume) {
                        return Err(Error::UntrustedPeer);
                    }
                    options.peer = peer;
                    // D1 advertises a single route. A dual-route picker can
                    // still join a peer offering the other authorized route.
                    if round
                        .advertising
                        .is_some_and(|(local, _, _)| local.is_p2p() != hint.is_p2p())
                    {
                        round.radio.stop_advertising()?;
                    }
                    round.radio.select_outgoing(device.scan, id, hint)?
                }
            };
            if options.peer.is_none()
                && let Some(prompt) = prompt
            {
                let role = selected.role();
                options.invitation =
                    Some(PairingInvitation::Deferred(Box::new(move |until, stop| {
                        prompt(role, until, stop)
                    })));
            }
            runtime
                .selected_async_worker(&handle, selected, options)
                .map(Connection)
        })
        .await
    }

    /// Wait for an inbound request on a dual-role driver and authenticate it.
    ///
    /// # Errors
    /// Reports discovery and connection errors, including unsupported advertising.
    pub async fn accept(&mut self) -> Result<Connection, Error> {
        if !self.driver.supports_dual_discovery() {
            return Err(io::Error::from(io::ErrorKind::Unsupported).into());
        }
        let mut picker = self.discover().await?;
        loop {
            let device = picker.next().await?;
            if device.incoming() {
                return self.connect(device).await;
            }
        }
    }

    /// Release both discovery roles. Established connections own their own lifetimes.
    ///
    /// # Errors
    /// Reports unconfirmed radio shutdown.
    pub async fn stop_discovery(&mut self) -> Result<(), Error> {
        self.finish_poll().await?;
        if let Some(mut round) = self.round.take() {
            worker(move || Ok(round.radio.shutdown()?)).await?;
        }
        Ok(())
    }

    // Keep the in-flight read on the SDK when a UI select! cancels next().
    // This preserves the round and prevents two readers racing on the radio.
    async fn finish_poll(&mut self) -> Result<Option<Device>, Error> {
        let Some(task) = &mut self.polling else {
            return Ok(None);
        };
        let result = task.await;
        self.polling = None;
        let (round, device) = result.map_err(io::Error::other)??;
        self.round = Some(round);
        Ok(device)
    }
}

struct Cancel(Arc<AtomicBool>);
impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

async fn worker<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(io::Error::other)?
}

/// A live stream of pickable candidates. A pending incoming request holds the
/// radio until connected or explicitly stopped.
pub struct Discovery<'a>(&'a mut PeerSdk);
impl Discovery<'_> {
    /// Wait for the next usable candidate or incoming connection.
    ///
    /// # Errors
    /// Returns a radio error if discovery stops or becomes unavailable.
    pub async fn next(&mut self) -> Result<Device, Error> {
        let sdk = &mut *self.0;
        loop {
            if sdk.polling.is_none() {
                let mut round = sdk.round.take().ok_or(Error::Disconnected)?;
                let runtime = sdk.runtime.clone();
                let pair = sdk.prompt.is_some();
                let direct = sdk
                    .direct
                    .is_none()
                    .then_some(matches!(sdk.route, ConnectionRoute::WifiDirect(_)));
                sdk.polling = Some(tokio::task::spawn_blocking(move || {
                    let device = round.poll(&runtime, pair, direct)?;
                    Ok((round, device))
                }));
            }
            if let Some(device) = sdk.finish_poll().await? {
                return Ok(device);
            }
        }
    }
}

impl Round {
    fn poll(
        &mut self,
        runtime: &PeerRuntime,
        pair: bool,
        direct: Option<bool>,
    ) -> Result<Option<Device>, Error> {
        if self.incoming.is_some() {
            return Ok(self.incoming);
        }
        if let Some((hint, page, last)) = &mut self.advertising
            && last.elapsed() >= D1Hint::PAGE_INTERVAL
            && hint.is_paged()
        {
            let count = runtime
                .paired_peers()
                .iter()
                .filter(|(_, resumable)| *resumable)
                .count();
            *page = (*page + 1) % D1Hint::resume_page_count(count);
            *hint = runtime.discovery_hint(hint.bytes()[1], hint.nonce(), *page, None)?;
            self.radio.update_advertising(generation(), *hint)?;
            *last = Instant::now();
        }
        match self.radio.next_event(Duration::from_millis(150))? {
            Some(BleEvent::CandidateFound {
                generation: g,
                candidate,
            }) => {
                let id = candidate.id;
                let Some(hint) = self.radio.candidate_hint(g, id) else {
                    return Ok(None);
                };
                if !hint.can_accept()
                    || hint.directed_target().is_some()
                    || direct.is_some_and(|only| hint.is_p2p() != only)
                {
                    return Ok(None);
                }
                self.matches
                    .retain(|&k, _| self.radio.candidate_hint(g, k).is_some());
                let now = Instant::now();
                let evidence = D1CandidateMatches::observe(
                    self.matches.get(&id).copied(),
                    hint,
                    &runtime.discovery_matches(hint)?,
                    now,
                );
                self.matches.insert(id, evidence);
                let peer = match evidence.authentication(now) {
                    D1Authentication::Resume(peer) => Some(peer),
                    D1Authentication::Pair if pair => None,
                    _ => return Ok(None),
                };
                Ok(Some(Device {
                    scan: self.scan,
                    target: Target::Outgoing(id, hint, peer),
                    direct: hint.is_p2p(),
                    rssi: candidate.rssi,
                }))
            }
            Some(BleEvent::LinkReady {
                generation, link, ..
            }) => {
                self.incoming = Some(Device {
                    scan: self.scan,
                    target: Target::Incoming(generation, link),
                    direct: self.advertising.is_some_and(|(hint, _, _)| hint.is_p2p()),
                    rssi: None,
                });
                Ok(self.incoming)
            }
            Some(
                BleEvent::Failed { .. }
                | BleEvent::Stopped { .. }
                | BleEvent::Started {
                    state: BleStartState::ReadyWithoutHint,
                    ..
                },
            ) => Err(Error::Disconnected),
            _ => Ok(None),
        }
    }
}
