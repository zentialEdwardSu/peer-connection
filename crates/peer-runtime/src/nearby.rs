//! The nearby picker runs LAN and BLE discovery independently.
use std::{
    collections::HashSet,
    io,
    net::SocketAddrV4,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use crate::{
    Error, PeerId, PeerRuntime,
    bootstrap::{
        ConnectOptions, ConnectionRoute, PairingInvitation, SpakeInvitation, WifiDirectOptions,
    },
};
use peer_platform::{BleDriver, BleGeneration, BleRole, LocalInterfaceLease};
use peer_proto::DiscoveryName;
use tokio::sync::mpsc;

mod ble;
mod channel;
mod lan;
mod rows;
use rows::{Path, Rows};

type Approval = std::pin::Pin<Box<dyn Future<Output = Result<WifiDirectOptions, Error>> + Send>>;
/// Local operation selected by the SDK. It conveys no application traffic direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectRole {
    /// Start a group and publish the authenticated listener.
    GroupOwner,
    /// Join the peer's group using an explicitly authorized client driver.
    Client,
}

type Authorizer = dyn Fn(DeviceId, DirectRole, Instant) -> Approval + Send + Sync;
type Prompt =
    dyn Fn(BleRole, Instant, &dyn Fn() -> bool) -> io::Result<SpakeInvitation> + Send + Sync;
type DriverFactory = dyn Fn() -> io::Result<Arc<dyn BleDriver>> + Send + Sync;
type DiscoveryStatus = dyn Fn(&'static str, bool, String) + Send + Sync;
type RfcommProviderSlot = Arc<OnceLock<Arc<dyn peer_platform::bluetooth::RfcommProvider>>>;
static GENERATION: AtomicU64 = AtomicU64::new(1);
pub(crate) const PICKER_PATH_TTL: Duration = Duration::from_secs(15);
fn generation() -> BleGeneration {
    BleGeneration(GENERATION.fetch_add(1, Ordering::Relaxed))
}

// Only loss of reachability can move a selection to the other medium.
// Authentication, protocol, consent and local policy failures are terminal.
fn retryable_lan_failure(error: &Error) -> bool {
    use io::ErrorKind;
    match error {
        Error::Timeout | Error::Disconnected => true,
        Error::Io(cause) => matches!(
            cause.kind(),
            ErrorKind::TimedOut
                | ErrorKind::ConnectionRefused
                | ErrorKind::ConnectionAborted
                | ErrorKind::ConnectionReset
                | ErrorKind::NotConnected
                | ErrorKind::AddrNotAvailable
                | ErrorKind::NetworkUnreachable
                | ErrorKind::HostUnreachable
                | ErrorKind::NetworkDown
        ),
        Error::SharedDial(cause) => retryable_lan_failure(cause),
        _ => false,
    }
}

#[test]
fn only_reachability_loss_allows_another_medium() {
    for cause in [
        Error::UntrustedPeer,
        Error::Protocol("identity mismatch"),
        Error::Cancelled,
        Error::InvitationUnavailable,
        Error::Io(io::ErrorKind::PermissionDenied.into()),
        Error::SharedDial(Arc::new(Error::UntrustedPeer)),
    ] {
        assert!(!retryable_lan_failure(&cause));
    }
    assert!(retryable_lan_failure(&Error::Timeout));
    assert!(retryable_lan_failure(&Error::Io(
        io::ErrorKind::ConnectionRefused.into()
    )));
}

/// The discovery sources to start for one picker round.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiscoveryOptions {
    /// Scan or advertise over BLE when the platform supports it.
    pub ble: bool,
    /// Listen and probe for nearby devices on the selected LAN.
    pub udp: bool,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            ble: true,
            udp: true,
        }
    }
}

/// Opaque selection key valid only in its original discovery round.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DeviceId(u64, u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Incoming {
    Ordinary,
    Temporary,
}

/// An observed device row. Discovery hints never prove identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Device {
    round: u64,
    row: u64,
    incoming: Option<Incoming>,
    ready: bool,
    short_code: Option<u16>,
    direct: bool,
    rssi: Option<i16>,
    peer: Option<PeerId>,
    sources: [bool; 2],
    display_name: Option<DiscoveryName>,
    remote_round: Option<[u8; 8]>,
    remote_tag: Option<[u8; 16]>,
}

impl Device {
    /// Unauthenticated, application-supplied display name when available.
    #[must_use]
    pub fn display_name(&self) -> Option<&str> {
        self.display_name.as_ref().map(DiscoveryName::as_str)
    }
    /// A typed selection key. Do not persist across discovery rounds.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        DeviceId(self.round, self.row)
    }

    /// Check whether this discovery row advertises the given live peer.
    /// For display deduplication only. These public hints never authorize
    /// a connection or a transfer, and may be absent on BLE-only rows.
    #[must_use]
    pub fn advertises_peer(&self, peer: PeerId) -> bool {
        self.remote_round
            .zip(self.remote_tag)
            .is_some_and(|(round, tag)| crate::discovery::nearby_peer_hint(peer, round) == tag)
    }

    /// First two bytes of the advertised random round identifier for display as four hex digits.
    /// This is public, can collide, and must never authorize pairing.
    #[must_use]
    pub const fn short_code(&self) -> Option<u16> {
        self.short_code
    }

    /// Current candidate authentication choice. Hints do not prove identity.
    #[must_use]
    pub const fn authentication(&self) -> peer_platform::D1Authentication {
        use peer_platform::D1Authentication;
        match (self.ready, self.peer) {
            (false, _) => D1Authentication::Unavailable,
            (true, Some(peer)) => D1Authentication::Resume(peer),
            (true, None) => D1Authentication::Pair,
        }
    }

    /// Whether this is an incoming connection request awaiting acceptance.
    #[must_use]
    pub const fn incoming(&self) -> bool {
        self.incoming.is_some()
    }

    /// A nearby peer requested a one-connection invitation. This flag is
    /// unauthenticated and must never be used to skip user confirmation.
    #[must_use]
    pub const fn temporary_invitation(&self) -> bool {
        matches!(self.incoming, Some(Incoming::Temporary))
    }

    /// Whether this row includes an offer for Wi-Fi Direct.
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
        self.peer
    }

    /// Stable identifier for replacing or selecting a row within one round.
    #[must_use]
    pub const fn id(&self) -> (u64, u64) {
        (self.round, self.row)
    }

    /// Whether this row has an observed LAN endpoint.
    #[must_use]
    pub const fn has_lan(&self) -> bool {
        self.sources[Source::Udp as usize]
    }

    /// Whether this row has an observed BLE handle.
    #[must_use]
    pub const fn has_ble(&self) -> bool {
        self.sources[Source::Ble as usize]
    }
}

/// A change to the nearby list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoveryEvent {
    /// Add or replace a row using its stable identifier.
    Upsert(Device),
    /// All observed paths for this row have expired.
    Removed((u64, u64)),
    /// Two rows were correlated. The old identifier still selects the surviving row.
    Merged {
        /// Identifier to remove from the picker.
        from: (u64, u64),
        /// Surviving identifier.
        into: (u64, u64),
    },
}

pub use crate::bootstrap::HandoffSession as Connection;

/// Nearby connections on explicitly authorized platform routes.
pub struct PeerSdk {
    discovery_status: Option<Arc<DiscoveryStatus>>,
    temporary: Option<Arc<crate::temporary::Confirm>>,
    runtime: PeerRuntime,
    driver: Option<Arc<DriverFactory>>,
    route: ConnectionRoute,
    direct: Option<WifiDirectOptions>,
    channels: Option<channel::Channels>,
    authorize: Option<Arc<Authorizer>>,
    accept_caller_group: bool,
    prefer_owner: bool,
    prompt: Option<Arc<Prompt>>,
    round: Option<Arc<RoundSlot>>,
    options: DiscoveryOptions,
    target: Option<SocketAddrV4>,
    timeout: Duration,
    device_name: Option<DiscoveryName>,
    foreground: bool,
}

impl PeerSdk {
    /// Use the application's identity and platform adapters.
    /// First pairing is disabled until [`Self::with_pairing`] is configured.
    #[must_use]
    pub fn new(runtime: PeerRuntime, driver: Arc<dyn BleDriver>, route: ConnectionRoute) -> Self {
        let runtime = if let Some(provider) = driver.rfcomm_provider() {
            runtime.with_default_rfcomm(Some(provider))
        } else {
            runtime
        };
        Self::with_optional_ble(runtime, route).with_ble_factory(move || Ok(driver.clone()))
    }

    /// Create an SDK for the selected route without initializing a BLE driver.
    #[must_use]
    pub fn with_optional_ble(runtime: PeerRuntime, route: ConnectionRoute) -> Self {
        Self {
            discovery_status: None,
            temporary: None,
            runtime,
            driver: None,
            route,
            direct: None,
            channels: None,
            authorize: None,
            accept_caller_group: false,
            prefer_owner: false,
            prompt: None,
            round: None,
            options: DiscoveryOptions::default(),
            target: None,
            timeout: Duration::from_secs(120),
            device_name: None,
            foreground: true,
        }
    }

    /// Maximum UTF-8 byte length of a nearby display name.
    pub const MAX_DEVICE_NAME_BYTES: usize = DiscoveryName::MAX_BYTES;

    /// Set the optional display name for subsequently started discovery rounds.
    ///
    /// # Errors
    /// Returns an error when the name is malformed or exceeds the byte limit.
    pub fn with_device_name(mut self, name: &str) -> Result<Self, Error> {
        self.device_name = Some(Self::validate_device_name(name)?);
        Ok(self)
    }

    /// Change the name and end the current round so it is advertised on restart.
    ///
    /// # Errors
    /// Reports malformed names or discovery cleanup errors.
    pub async fn set_device_name(&mut self, name: Option<&str>) -> Result<(), Error> {
        let name = name.map(Self::validate_device_name).transpose()?;
        if self.device_name != name {
            self.stop_discovery().await?;
            self.device_name = name;
        }
        Ok(())
    }

    fn validate_device_name(name: &str) -> Result<DiscoveryName, Error> {
        DiscoveryName::new(name.as_bytes())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error).into())
    }

    /// Set whether this picker is in the foreground. Background rounds never offer first pairing.
    #[must_use]
    pub const fn with_foreground(mut self, foreground: bool) -> Self {
        self.foreground = foreground;
        self
    }

    /// Change visibility and end the current round before advertising the new policy.
    ///
    /// # Errors
    /// Reports discovery cleanup errors.
    pub async fn set_foreground(&mut self, foreground: bool) -> Result<(), Error> {
        if self.foreground != foreground {
            self.stop_discovery().await?;
            self.foreground = foreground;
        }
        Ok(())
    }

    /// Configure an existing LAN interface on a device without a BLE driver.
    #[must_use]
    pub fn lan(runtime: PeerRuntime, interface: Arc<dyn LocalInterfaceLease>, prefix: u8) -> Self {
        Self::with_optional_ble(runtime, ConnectionRoute::Lan { interface, prefix })
    }

    /// Initialize a BLE adapter lazily when a round enables BLE.
    #[must_use]
    pub fn with_ble_factory(
        mut self,
        factory: impl Fn() -> io::Result<Arc<dyn BleDriver>> + Send + Sync + 'static,
    ) -> Self {
        self.driver = Some(Arc::new(factory));
        self
    }

    /// Prefer the supplied LAN and also accept devices offering Wi-Fi Direct.
    #[must_use]
    pub fn automatic(
        runtime: PeerRuntime,
        driver: Arc<dyn BleDriver>,
        interface: Arc<dyn LocalInterfaceLease>,
        prefix: u8,
        direct: WifiDirectOptions,
    ) -> Self {
        Self::new(runtime, driver, ConnectionRoute::Lan { interface, prefix })
            .with_wifi_direct(direct)
    }

    /// Add a Wi-Fi Direct route to a LAN picker, including one using a lazy BLE factory.
    #[must_use]
    pub fn with_wifi_direct(mut self, direct: WifiDirectOptions) -> Self {
        self.direct = Some(direct);
        self
    }

    /// Ask the application to authorize and prepare Wi-Fi Direct after selecting
    /// a BLE device and before taking ownership of the radio. Supersedes static
    /// direct options. Cancellation or denial never falls back to another route.
    /// The future must release any provisional resources if dropped at the deadline.
    #[must_use]
    pub fn with_wifi_direct_authorizer<F, Fut>(mut self, authorize: F) -> Self
    where
        F: Fn(DeviceId, BleRole, Instant) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<WifiDirectOptions, Error>> + Send + 'static,
    {
        // The original API assumes that a peripheral hosts. Never opt it into reversal.
        self.accept_caller_group = false;
        self.authorize = Some(Arc::new(move |id, role, deadline| {
            let role = match role {
                DirectRole::GroupOwner => BleRole::Peripheral,
                DirectRole::Client => BleRole::Central,
            };
            Box::pin(authorize(id, role, deadline))
        }));
        self
    }

    /// Prefer hosting even on outgoing direct links to a willing advertiser.
    /// Only a static, uplink-preserving GO driver may propose this. An ordinary
    /// advertiser, a LAN selection or a D3 planner retains its normal behavior.
    #[must_use]
    pub const fn prefer_wifi_direct_owner(mut self) -> Self {
        self.prefer_owner = true;
        self
    }

    /// Authorize the local Wi-Fi operation independently of who selected the peer.
    /// Advertises support for joining a caller-hosted group. Called before the
    /// authenticated handoff, so only obtain consent and prepare a driver here.
    /// A refusal is final. No network change occurs until authentication succeeds.
    #[must_use]
    pub fn with_wifi_direct_role_authorizer<F, Fut>(mut self, authorize: F) -> Self
    where
        F: Fn(DeviceId, DirectRole, Instant) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<WifiDirectOptions, Error>> + Send + 'static,
    {
        self.accept_caller_group = true;
        self.authorize = Some(Arc::new(move |id, role, deadline| {
            Box::pin(authorize(id, role, deadline))
        }));
        self
    }

    /// Local identity of this SDK.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.runtime.peer_id()
    }

    /// Remove a pin after explicit user approval, for example after interrupted pairing.
    /// Ends the current discovery round to discard cached pin hints.
    ///
    /// # Errors
    /// Reports discovery cleanup and trust store failures.
    pub async fn revoke(&mut self, peer: PeerId) -> Result<bool, Error> {
        self.stop_discovery().await?;
        self.runtime.revoke(peer).await
    }

    /// Override the subnet broadcast target and UDP discovery port.
    /// The target must be on the authorized IPv4 subnet.
    #[must_use]
    pub const fn with_udp_discovery_target(mut self, target: SocketAddrV4) -> Self {
        self.target = Some(target);
        self
    }

    /// Observe initial availability, failures and recovery for each enabled
    /// source ("lan" or "ble") even while the other source remains healthy.
    /// The reason is empty for available sources. Called synchronously when
    /// starting a round or polling the picker, so the observer must not block.
    #[must_use]
    pub fn with_discovery_status(
        mut self,
        observer: impl Fn(&'static str, bool, String) + Send + Sync + 'static,
    ) -> Self {
        self.discovery_status = Some(Arc::new(observer));
        self
    }

    /// Supply a private invitation when establishing a new pair.
    /// The prompt runs on a blocking worker and must respect deadline and cancellation.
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

    /// Enable single-connection invitations. Return true only after local
    /// approval. The central sends the invitation and the peripheral accepts.
    /// Comparing the digits on both devices authenticates this first contact.
    /// Without comparison the remote device identity remains unverified.
    /// The callback must honor the deadline and cancellation.
    #[must_use]
    pub fn with_temporary_confirmation(
        mut self,
        confirm: impl Fn(BleRole, String, Instant, &dyn Fn() -> bool) -> io::Result<bool>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.temporary = Some(Arc::new(confirm));
        self
    }

    /// Set the establishment budget, excluding time spent choosing a device.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Start or continue a discovery round with both sources enabled.
    ///
    /// # Errors
    /// Returns an error when the discovery round cannot be created.
    pub async fn discover(&mut self) -> Result<Discovery, Error> {
        self.discover_with_options(DiscoveryOptions::default())
            .await
    }

    /// Start or continue a discovery round with the selected sources.
    ///
    /// # Errors
    /// Rejects disabling every source. Read the returned stream for source availability.
    pub async fn discover_with_options(
        &mut self,
        options: DiscoveryOptions,
    ) -> Result<Discovery, Error> {
        if !options.ble && !options.udp {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "enable BLE, UDP, or both").into(),
            );
        }
        if let Some(active) = &self.round {
            let mut slot = active.control().await;
            if slot.as_ref().is_some_and(|round| {
                round.options != options
                    || round.device_name != self.device_name
                    || round.foreground != self.foreground
                    || Instant::now() >= round.expires
            }) && let Some(mut old) = slot.take()
            {
                old.stop().await?;
            }
            if slot.is_none() {
                drop(slot);
                self.round = None;
            }
        }
        if self.round.is_none() {
            self.round = Some(Arc::new(RoundSlot::new(Round::start(self, options)?)));
        }
        self.options = options;
        Ok(Discovery(Self {
            discovery_status: self.discovery_status.clone(),
            temporary: self.temporary.clone(),
            runtime: self.runtime.clone(),
            driver: self.driver.clone(),
            route: self.route.clone(),
            direct: self.direct.clone(),
            channels: self.channels.clone(),
            authorize: self.authorize.clone(),
            accept_caller_group: self.accept_caller_group,
            prefer_owner: self.prefer_owner,
            prompt: self.prompt.clone(),
            round: self.round.clone(),
            options,
            target: self.target,
            timeout: self.timeout,
            device_name: self.device_name,
            foreground: self.foreground,
        }))
    }

    /// Select a device using its opaque round-scoped identifier.
    ///
    /// # Errors
    /// Reports expired selections, authorization failure, timeout, or handoff failure.
    pub async fn connect_id(&mut self, id: DeviceId) -> Result<Connection, Error> {
        self.connect_by_id((id.0, id.1)).await
    }

    /// Connect to the current candidate row or accept its incoming request.
    ///
    /// # Errors
    /// Reports expired selections, authorization failure, timeout, or handoff failure.
    pub async fn connect(&mut self, device: Device) -> Result<Connection, Error> {
        if device.temporary_invitation() {
            return Err(Error::UntrustedPeer);
        }
        self.connect_by_id(device.id()).await
    }

    /// Connect to a currently live row using its round and row identifiers.
    ///
    /// # Errors
    /// Reports expired selections, authorization failure, timeout, or handoff failure.
    pub async fn connect_by_id(&mut self, id: (u64, u64)) -> Result<Connection, Error> {
        self.connect_selected(id, None).await
    }

    /// Invite an unpaired device or accept its explicit temporary invitation.
    /// Neither endpoint writes a pin or establishes a resumption listener.
    ///
    /// # Errors
    /// Rejects pinned devices, background prompts, mode changes, or failed proofs.
    pub async fn connect_temporary(&mut self, device: Device) -> Result<Connection, Error> {
        if !self.foreground
            || device.possible_peer().is_some()
            || (device.incoming() && !device.temporary_invitation())
        {
            return Err(Error::UntrustedPeer);
        }
        let confirm = self.temporary.clone().ok_or(Error::InvitationUnavailable)?;
        self.connect_selected(device.id(), Some((confirm, device.incoming())))
            .await
    }

    async fn connect_selected(
        &mut self,
        (round_id, row_id): (u64, u64),
        invitation: Option<(Arc<crate::temporary::Confirm>, bool)>,
    ) -> Result<Connection, Error> {
        let active = self.round.clone().ok_or(Error::Disconnected)?;
        let mut slot = active.control().await;
        let round = slot.as_mut().ok_or(Error::Disconnected)?;
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(Error::Timeout)?;
        let (mut lan_path, mut ble_path) = round.lan_first(round_id, row_id, deadline).await?;
        let accepting = matches!(&invitation, Some((_, true)));
        let temporary = invitation.map(|(confirm, _)| confirm);
        let isolated = temporary.is_some();
        if accepting
            && ![lan_path, ble_path]
                .into_iter()
                .flatten()
                .any(Path::temporary)
        {
            // An expired invitation cannot silently turn into an outgoing call.
            return Err(Error::Disconnected);
        }
        for path in [lan_path, ble_path].into_iter().flatten() {
            if (path.incoming() && path.temporary() != temporary.is_some())
                || (temporary.is_some() && path.paired())
            {
                return Err(Error::UntrustedPeer);
            }
        }
        if isolated {
            if ble_path.is_some_and(Path::temporary) {
                lan_path = None;
            } else if lan_path.is_some_and(Path::temporary) {
                ble_path = None;
            }
        }
        let mut round = slot.take().ok_or(Error::Disconnected)?;
        let mut handshake = None;
        let operation = Box::pin(async {
            if let Some(path) = lan_path
                && let Some(connection) = self
                    .try_lan(
                        &mut round,
                        row_id,
                        path,
                        &mut ble_path,
                        temporary.as_ref(),
                        deadline,
                    )
                    .await?
            {
                return Ok(connection);
            }
            let path = ble_path.ok_or(Error::Disconnected)?;
            if let Some(lan) = round.lan.take() {
                lan.stop().await;
            }
            let route = self
                .ble_route(DeviceId(round_id, row_id), path, deadline)
                .await?;
            let selected = round
                .ble
                .as_ref()
                .ok_or(Error::Disconnected)?
                .select(path)
                .await?;
            handshake = Some(self.connect_ble(selected, path, route, deadline, temporary)?);
            let (_, result) = handshake.as_mut().ok_or(Error::Disconnected)?;
            result.await.map_err(|_| Error::Disconnected)?
        });
        let result = tokio::time::timeout_at(deadline.into(), operation).await;
        let mut cleanup = Ok(());
        if result.is_err()
            && let Some((cancel, completion)) = handshake
        {
            drop(cancel);
            if let Ok(Ok(session)) = completion.await {
                cleanup = session.shutdown().await;
            }
        }
        let stopped = round.stop().await;
        if let Err(error) = cleanup.and(stopped) {
            if let Ok(Ok(connection)) = result {
                connection.shutdown().await?;
            }
            return Err(error);
        }
        let connection = result.map_err(|_| Error::Timeout)??;
        // A concurrent durable pairing may have completed since selection.
        // Never present that identity as an unpaired temporary connection.
        if isolated && self.runtime.is_pinned(connection.info().peer_id) {
            connection.shutdown().await?;
            return Err(Error::UntrustedPeer);
        }
        Ok(connection)
    }

    // None allows a BLE attempt. Rejecting or failing an established invitation
    // must never start another consent flow or trigger a network change.
    async fn try_lan(
        &self,
        round: &mut Round,
        row_id: u64,
        path: Path,
        ble_path: &mut Option<Path>,
        temporary: Option<&Arc<crate::temporary::Confirm>>,
        deadline: Instant,
    ) -> Result<Option<Connection>, Error> {
        let use_incoming_ble = |ble: Option<Path>| {
            !path.incoming() && matches!(ble, Some(Path::IncomingBle { direct: false, .. }))
        };
        if use_incoming_ble(*ble_path) {
            return Ok(None);
        }
        let source = round.lan.as_ref().ok_or(Error::Disconnected)?;
        let lan = match source.select(path).await {
            Ok(lan) => lan,
            Err(error) if ble_path.is_some() && retryable_lan_failure(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        round.drain();
        if !path.incoming()
            && let Some(incoming) = round.rows.paths(row_id).into_iter().find(|candidate| {
                matches!(candidate, Path::IncomingBle { .. })
                    && candidate.temporary() == temporary.is_some()
            })
        {
            *ble_path = Some(incoming);
            if use_incoming_ble(*ble_path) {
                return Ok(None);
            }
        }
        let fallback = ble_path.is_some() && matches!(path, Path::Lan(_));
        let committed = AtomicBool::new(false);
        let prompted = Arc::new(AtomicBool::new(false));
        let result = if let Some(confirm) = temporary {
            lan.connect_temporary(path, fallback, &committed, confirm.clone(), deadline)
                .await
        } else {
            let prompt = self.prompt.clone().map(|prompt| {
                let flag = prompted.clone();
                Arc::new(move |role, until, stop: &dyn Fn() -> bool| {
                    flag.store(true, Ordering::Release);
                    prompt(role, until, stop)
                }) as Arc<Prompt>
            });
            lan.connect(path, fallback, &committed, prompt, deadline)
                .await
        };
        if fallback
            && !committed.load(Ordering::Acquire)
            && !prompted.load(Ordering::Acquire)
            && result.as_ref().is_err_and(retryable_lan_failure)
        {
            Ok(None)
        } else {
            result.map(Some)
        }
    }

    async fn ble_route(
        &self,
        id: DeviceId,
        path: Path,
        deadline: Instant,
    ) -> Result<ConnectionRoute, Error> {
        let role = match path {
            Path::Ble { hint, .. } if hint.is_p2p() => DirectRole::Client,
            Path::IncomingBle {
                direct: true,
                caller_group: true,
                ..
            } if self.accept_caller_group => DirectRole::Client,
            Path::IncomingBle {
                direct: true,
                caller_group: true,
                ..
            } => return Err(Error::Protocol("unexpected caller group")),
            Path::IncomingBle { direct: true, .. } => DirectRole::GroupOwner,
            _ => return Ok(self.route.clone()),
        };
        if let Some(authorize) = &self.authorize {
            return authorize(id, role, deadline)
                .await
                .map(ConnectionRoute::WifiDirect);
        }
        let mut route = self
            .direct
            .clone()
            .map_or_else(|| self.route.clone(), ConnectionRoute::WifiDirect);
        if let (
            Some(channels),
            Path::IncomingBle { uplink_mhz, .. },
            ConnectionRoute::WifiDirect(options),
        ) = (&self.channels, path, &mut route)
        {
            channels.apply(options, uplink_mhz);
        }
        Ok(route)
    }

    fn connect_ble(
        &self,
        mut selected: peer_platform::SelectedBle,
        path: Path,
        route: ConnectionRoute,
        deadline: Instant,
        temporary: Option<Arc<crate::temporary::Confirm>>,
    ) -> Result<Handshake, Error> {
        let handle = tokio::runtime::Handle::current();
        let direct = selected.hint().is_p2p();
        let mut runtime = match (&self.route, direct) {
            (ConnectionRoute::Lan { interface, prefix }, true) => {
                self.runtime.with_picker_lan(interface.clone(), *prefix)
            }
            _ => self.runtime.clone(),
        };
        let mut options = ConnectOptions::new(route, deadline);
        let cancel = Cancel::default();
        let flag = cancel.0.clone();
        options.cancelled = Arc::new(move || flag.load(Ordering::Acquire));
        if let Path::Ble { peer, .. } | Path::IncomingBle { peer, .. } = path {
            options.peer = peer;
        }
        if let Some(confirm) = temporary {
            if options.peer.is_some() {
                return Err(Error::UntrustedPeer);
            }
            if selected.role() == BleRole::Central {
                selected.request_temporary();
            }
            runtime = runtime.temporary_scope()?;
            options.invitation = Some(PairingInvitation::Temporary(confirm));
        } else if options.peer.is_none()
            && let Some(prompt) = self.prompt.clone()
        {
            let role = selected.role();
            options.invitation = Some(PairingInvitation::Deferred(Box::new(move |until, stop| {
                prompt(role, until, stop)
            })));
        }
        let (send, receive) = tokio::sync::oneshot::channel();
        // A synchronous platform prompt can outlive the compact blocking pool budget.
        std::thread::Builder::new()
            .name("peer-handoff".into())
            .spawn(move || {
                let _ = send.send(runtime.selected_async_worker(&handle, selected, options));
            })?;
        Ok((cancel, receive))
    }

    /// Wait for an incoming request and authenticate it.
    ///
    /// # Errors
    /// Reports discovery and connection failures.
    pub async fn accept(&mut self) -> Result<Connection, Error> {
        let mut picker = self.discover_with_options(self.options).await?;
        let device = loop {
            if let DiscoveryEvent::Upsert(device) = picker.read_event(true).await?.0
                && device.incoming()
            {
                break device;
            }
        };
        self.connect(device).await
    }

    /// Release discovery resources. Established connections keep their own lifetimes.
    ///
    /// # Errors
    /// Reports a worker failure during radio shutdown.
    pub async fn stop_discovery(&mut self) -> Result<(), Error> {
        if let Some(active) = &self.round
            && let Some(mut round) = active.control().await.take()
        {
            round.stop().await?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Source {
    Ble,
    Udp,
}

enum Notice {
    Ready(Source),
    Path(Path),
    Lost(Path),
    Hidden(Path),
    Failed(Source, String),
}

#[derive(Clone)]
struct SourceEvents {
    cancel: Arc<AtomicBool>,
    notice: mpsc::Sender<Notice>,
    expires: Instant,
}

impl SourceEvents {
    fn cancelled(&self) -> bool {
        Instant::now() >= self.expires
            || self.cancel.load(Ordering::Acquire)
            || self.notice.is_closed()
    }

    fn notify(&self, notice: Notice) {
        // Keep room for source transitions even under a burst of sightings.
        if matches!(notice, Notice::Path(path) if !path.incoming()) && self.notice.capacity() <= 4 {
            return;
        }
        if !self.cancelled() {
            let _ = self.notice.try_send(notice);
        }
    }
}

// Readers yield to control operations even if there are no radio events.
// Each generation gets its own slot so an old picker can never stop a newer scan.
struct RoundSlot {
    data: tokio::sync::Mutex<Option<Round>>,
    interrupt: tokio::sync::Notify,
}

impl RoundSlot {
    fn new(round: Round) -> Self {
        Self {
            data: tokio::sync::Mutex::new(Some(round)),
            interrupt: tokio::sync::Notify::new(),
        }
    }

    async fn control(&self) -> tokio::sync::MutexGuard<'_, Option<Round>> {
        // Queue the lock before waking readers. Tokio's FIFO mutex then gives
        // this request priority over every interrupted reader's retry.
        let lock = self.data.lock();
        tokio::pin!(lock);
        tokio::select! {
            biased;
            guard = &mut lock => return guard,
            () = std::future::ready(()) => self.interrupt.notify_waiters(),
        }
        lock.await
    }
}

struct Round {
    id: u64,
    options: DiscoveryOptions,
    device_name: Option<DiscoveryName>,
    foreground: bool,
    _token: crate::transport::PickerToken,
    expires: Instant,
    ble: Option<ble::Radio>,
    ble_cancel: Arc<AtomicBool>,
    lan: Option<lan::SourceTask>,
    notices: mpsc::Receiver<Notice>,
    discovery_status: Option<Arc<DiscoveryStatus>>,
    ble_failure: Option<String>,
    lan_failure: Option<String>,
    reported_failure: bool,
    delivered: HashSet<u64>,
    rows: Rows,
}

impl Round {
    // An instant BLE observation may beat the peer's first UDP response. Allow
    // one probe interval before committing to a group or requesting consent.
    async fn lan_first(
        &mut self,
        round: u64,
        row: u64,
        deadline: Instant,
    ) -> Result<(Option<Path>, Option<Path>), Error> {
        let grace =
            Duration::from_millis(1600).min(deadline.saturating_duration_since(Instant::now()) / 3);
        let until = (Instant::now() + grace).min(self.expires);
        loop {
            let paths = self.selection(round, row)?;
            if paths.0.is_some()
                || self.lan.is_none()
                || self.lan_failure.is_some()
                || !matches!(paths.1, Some(Path::Ble { hint, .. }) if hint.is_p2p())
                || Instant::now() >= until
            {
                return Ok(paths);
            }
            match tokio::time::timeout_at(until.into(), self.notices.recv()).await {
                Ok(Some(notice)) => self.handle(notice),
                Ok(None) => return Err(Error::Disconnected),
                Err(_) => return self.selection(round, row),
            }
        }
    }

    fn selection(
        &mut self,
        round_id: u64,
        row_id: u64,
    ) -> Result<(Option<Path>, Option<Path>), Error> {
        if Instant::now() >= self.expires {
            return Err(Error::Timeout);
        }
        if self.id != round_id {
            return Err(Error::Protocol("device belongs to another discovery round"));
        }
        self.drain();
        let paths = self.rows.paths(row_id);
        let lan_path = paths
            .iter()
            .find(|path| path.source() == Source::Udp)
            .copied();
        let ble_path = paths
            .iter()
            .find(|path| path.source() == Source::Ble)
            .copied();
        if lan_path.is_none() && ble_path.is_none() {
            return Err(Error::Disconnected);
        }
        Ok((lan_path, ble_path))
    }

    fn start(sdk: &PeerSdk, options: DiscoveryOptions) -> Result<Self, Error> {
        if sdk.channels.is_some()
            && (sdk.authorize.is_some()
                || (sdk.direct.is_some() && matches!(sdk.route, ConnectionRoute::WifiDirect(_))))
        {
            return Err(Error::Protocol(
                "channel planning requires a static Wi-Fi Direct route",
            ));
        }
        let (notice, notices) = mpsc::channel(512);
        let picker_token = sdk.runtime.nearby_picker_id()?;
        let expires = picker_token.expires;
        let token = picker_token.id;
        let id = generation().0;
        let rfcomm = RfcommProviderSlot::default();
        let ble_cancel = Arc::new(AtomicBool::new(false));
        let mut round = Self {
            id,
            options,
            device_name: sdk.device_name,
            foreground: sdk.foreground,
            _token: picker_token,
            expires,
            ble: None,
            ble_cancel: ble_cancel.clone(),
            lan: None,
            notices,
            ble_failure: None,
            discovery_status: sdk.discovery_status.clone(),
            lan_failure: None,
            reported_failure: false,
            delivered: HashSet::new(),
            rows: Rows::new(id),
        };
        if options.ble {
            if let Some(factory) = &sdk.driver {
                round.ble = Some(ble::Radio::start(
                    factory.clone(),
                    SourceEvents {
                        expires,
                        cancel: ble_cancel,
                        notice: notice.clone(),
                    },
                    ble::Config {
                        runtime: sdk.runtime.clone(),
                        route: sdk.route.clone(),
                        fallback: sdk.direct.clone().filter(|_| sdk.authorize.is_none()),
                        channels: sdk.channels.clone(),
                        policy: ble::RoutePolicy {
                            accept_caller_group: sdk.accept_caller_group,
                            prefer_owner: sdk.prefer_owner
                                && sdk.authorize.is_none()
                                && sdk.channels.is_none(),
                            automatic: sdk.direct.is_some() || sdk.authorize.is_some(),
                        },
                        udp: options.udp,
                        pair: sdk.foreground && (sdk.prompt.is_some() || sdk.temporary.is_some()),
                        temporary: sdk.foreground && sdk.temporary.is_some(),
                        name: sdk.device_name,
                        id: token,
                        rfcomm: rfcomm.clone(),
                    },
                ));
            } else {
                round.handle(Notice::Failed(
                    Source::Ble,
                    "BLE adapter unavailable".into(),
                ));
            }
        }
        if options.udp {
            if let ConnectionRoute::Lan { interface, prefix } = &sdk.route {
                round.lan = Some(lan::SourceTask::start(
                    lan::Config {
                        runtime: sdk.runtime.clone(),
                        interface: interface.clone(),
                        prefix: *prefix,
                        target: sdk.target,
                        id: token,
                        pair: sdk.foreground && (sdk.prompt.is_some() || sdk.temporary.is_some()),
                        temporary: sdk.foreground && sdk.temporary.is_some(),
                        name: sdk.device_name,
                        rfcomm,
                    },
                    SourceEvents {
                        expires,
                        cancel: Arc::new(AtomicBool::new(false)),
                        notice,
                    },
                ));
            } else {
                round.handle(Notice::Failed(
                    Source::Udp,
                    "authorized LAN interface unavailable".into(),
                ));
            }
        }
        Ok(round)
    }

    async fn stop(&mut self) -> Result<(), Error> {
        self.stop_ble();
        if let Some(lan) = self.lan.take() {
            lan.stop().await;
        }
        if let Some(ble) = self.ble.take() {
            ble.stop().await?;
        }
        Ok(())
    }

    fn stop_ble(&self) {
        self.ble_cancel.store(true, Ordering::Release);
    }

    fn handle(&mut self, notice: Notice) {
        match notice {
            Notice::Lost(path) => self.rows.remove_path(path),
            Notice::Hidden(path) => self.rows.hide_source(path),
            Notice::Path(path) => self.rows.observe(path, Instant::now()),
            Notice::Ready(source) => {
                self.source_status(source, None);
                self.reported_failure = false;
            }
            Notice::Failed(source, reason) => {
                self.rows.remove_source(source);
                self.source_status(source, Some(reason));
            }
        }
    }

    fn source_status(&mut self, source: Source, reason: Option<String>) {
        let (name, previous) = match source {
            Source::Ble => ("ble", &mut self.ble_failure),
            Source::Udp => ("lan", &mut self.lan_failure),
        };
        // A failed driver retries every second. Report the same cause once.
        if reason.is_some() && *previous == reason {
            return;
        }
        if let Some(observer) = &self.discovery_status {
            observer(name, reason.is_none(), reason.clone().unwrap_or_default());
        }
        *previous = reason;
    }

    fn drain(&mut self) {
        while let Ok(notice) = self.notices.try_recv() {
            self.handle(notice);
        }
        self.rows.expire(Instant::now());
    }

    async fn next(&mut self) -> Result<DiscoveryEvent, Error> {
        loop {
            if Instant::now() >= self.expires {
                return Err(Error::Timeout);
            }
            if let Some(event) = self.rows.events.pop_front() {
                return Ok(event);
            }
            self.drain();
            if Instant::now() >= self.expires {
                return Err(Error::Timeout);
            }
            if let Some(event) = self.rows.events.pop_front() {
                return Ok(event);
            }
            if !self.reported_failure
                && (!self.options.ble || self.ble_failure.is_some())
                && (!self.options.udp || self.lan_failure.is_some())
            {
                self.reported_failure = true;
                let reason = [self.ble_failure.as_deref(), self.lan_failure.as_deref()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(
                    io::Error::other(format!("no discovery sources available ({reason})")).into(),
                );
            }
            tokio::select! {
                notice = self.notices.recv() => self.handle(notice.ok_or(Error::Disconnected)?),
                () = tokio::time::sleep_until(self.rows.next_expiry().min(self.expires).into()) => {}
            }
        }
    }
}

impl Drop for Round {
    fn drop(&mut self) {
        self.stop_ble();
        if let Some(lan) = &self.lan {
            lan.abort();
        }
    }
}

type Handshake = (
    Cancel,
    tokio::sync::oneshot::Receiver<Result<Connection, Error>>,
);

#[derive(Default)]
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

/// A live stream of changes in the picker.
pub struct Discovery(PeerSdk);
impl Discovery {
    /// Return each visible row once, even when another medium finds it later.
    /// Use `next_event` for changes, including incoming requests on existing rows.
    /// Selection always resolves to the latest available paths.
    ///
    /// # Errors
    /// Reports when discovery stops or all enabled sources become unavailable.
    pub async fn next(&mut self) -> Result<Device, Error> {
        loop {
            if let (DiscoveryEvent::Upsert(device), true) = self.read_event(false).await? {
                return Ok(device);
            }
        }
    }

    /// Connect the selected row and consume this picker.
    ///
    /// # Errors
    /// Reports stale rows, authorization and connection failures.
    pub async fn connect(mut self, device: Device) -> Result<Connection, Error> {
        self.0.connect(device).await
    }

    /// Consume this picker to invite or accept a single temporary connection.
    ///
    /// # Errors
    /// Reports stale selections, declined confirmation or failed authentication.
    pub async fn connect_temporary(mut self, device: Device) -> Result<Connection, Error> {
        self.0.connect_temporary(device).await
    }

    /// Stop this picker and wait for its workers.
    ///
    /// # Errors
    /// Reports errors during radio shutdown.
    pub async fn stop(mut self) -> Result<(), Error> {
        self.0.stop_discovery().await
    }

    /// Wait for the next row update, removal, or merge.
    ///
    /// # Errors
    /// Reports when discovery stops or all enabled sources become unavailable.
    pub async fn next_event(&mut self) -> Result<DiscoveryEvent, Error> {
        self.read_event(false).await.map(|(event, _)| event)
    }

    async fn read_event(&mut self, incoming: bool) -> Result<(DiscoveryEvent, bool), Error> {
        let active = self.0.round.as_ref().ok_or(Error::Disconnected)?;
        loop {
            let interrupt = active.interrupt.notified();
            let mut slot = active.data.lock().await;
            let round = slot.as_mut().ok_or(Error::Disconnected)?;
            if incoming {
                round.drain();
                if let Some(device) = round.rows.incoming() {
                    return Ok((DiscoveryEvent::Upsert(device), false));
                }
            }
            let event = tokio::select! {
                biased;
                () = interrupt => continue,
                event = round.next() => event?,
            };
            let first = match event {
                DiscoveryEvent::Upsert(device) => round.delivered.insert(device.row),
                DiscoveryEvent::Removed((_, row)) => {
                    round.delivered.remove(&row);
                    false
                }
                DiscoveryEvent::Merged { from, into } => {
                    if round.delivered.remove(&from.1) {
                        round.delivered.insert(into.1);
                    }
                    false
                }
            };
            return Ok((event, first));
        }
    }
}
