//! One picker, with independently controlled LAN, BLE and Classic discovery.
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
    Carrier, Error, LinkSelection, PathKind, PeerId, PeerRuntime, TransportPolicy,
    bootstrap::{
        ConnectOptions, ConnectionRoute, PairingInvitation, SpakeInvitation, WifiDirectOptions,
    },
};
use peer_platform::bluetooth::{RfcommEndpoint, RfcommProvider};
use peer_platform::{BleDriver, BleGeneration, BleRole, LocalInterfaceLease};
use peer_proto::DiscoveryName;
use tokio::sync::mpsc;

mod ble;
mod channel;
mod classic;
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

/// Independently requested discovery sources. These are not business transports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiscoverySources {
    /// Legacy BLE advertising and scanning, with GATT for control messages.
    pub ble: bool,
    /// IPv4 LAN broadcast and responses.
    pub udp: bool,
    /// Classic inquiry filtered by the configured RFCOMM service UUID.
    pub classic: bool,
}

impl From<DiscoveryOptions> for DiscoverySources {
    fn from(value: DiscoveryOptions) -> Self {
        Self {
            ble: value.ble,
            udp: value.udp,
            classic: false,
        }
    }
}

impl Default for DiscoverySources {
    fn default() -> Self {
        DiscoveryOptions::default().into()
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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Media {
    local: Option<PathKind>,
    direct: bool,
    bluetooth: bool,
}

impl Media {
    fn for_sdk(sdk: &PeerSdk) -> Self {
        let local = match &sdk.route {
            ConnectionRoute::Lan { interface, .. } => Some(interface.path_kind()),
            _ => None,
        };
        Self {
            local,
            direct: !matches!(sdk.route, ConnectionRoute::Bluetooth)
                && (sdk.authorize.is_some()
                    || sdk.direct.is_some()
                    || matches!(sdk.route, ConnectionRoute::WifiDirect(_))),
            bluetooth: sdk.runtime.rfcomm_settings().is_some(),
        }
    }

    fn include(&mut self, other: Self) {
        self.local = self.local.or(other.local);
        self.direct |= other.direct;
        self.bluetooth |= other.bluetooth;
    }

    fn paths(self) -> impl Iterator<Item = PathKind> {
        [
            self.local,
            self.direct.then_some(PathKind::DirectWifi),
            self.bluetooth.then_some(PathKind::Bluetooth),
        ]
        .into_iter()
        .flatten()
    }

    fn links(self, pinned: bool) -> impl Iterator<Item = LinkSelection> {
        self.paths().flat_map(move |path| {
            let bt = path == PathKind::Bluetooth;
            [
                Some(if bt { Carrier::Rfcomm } else { Carrier::Tcp }),
                (cfg!(feature = "quic") && pinned && !bt).then_some(Carrier::Quic),
            ]
            .into_iter()
            .flatten()
            .map(move |carrier| LinkSelection::exact(path, carrier))
        })
    }
}

/// Discovery evidence for a Bluetooth business route, before authentication.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BluetoothStatus {
    /// None of the live sources offers a Classic data service.
    #[default]
    NotOffered,
    /// A D4 advertiser is visible but this client has no enabled RFCOMM adapter.
    NoLocalProvider,
    /// The peer advertises a service. GATT must still authenticate its endpoint.
    NeedsBootstrap,
    /// A Classic inquiry found the service. Its identity remains unverified.
    ServiceDiscovered,
}

/// An observed device row. Discovery hints never prove identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Device {
    round: u64,
    row: u64,
    incoming: Option<Incoming>,
    incoming_media: Media,
    ready: bool,
    short_code: Option<u16>,
    direct: bool,
    rssi: Option<i16>,
    peer: Option<PeerId>,
    sources: [bool; 3],
    service: Option<RfcommEndpoint>,
    bluetooth: BluetoothStatus,
    media: Media,
    display_name: Option<DiscoveryName>,
    remote_round: Option<[u8; 8]>,
    remote_tag: Option<[u8; 16]>,
}

impl LinkSelection {
    fn initial_policy(self) -> TransportPolicy {
        match self.carrier {
            Some(Carrier::Tcp) => TransportPolicy::TcpOnly,
            Some(Carrier::Quic) => TransportPolicy::QuicOnly,
            _ => TransportPolicy::Auto,
        }
    }
}

impl Device {
    // Keep a single-medium selection tied to the row the caller actually saw.
    // A merged or expired observation must never substitute another medium.
    fn only_medium(&self) -> Result<LinkSelection, Error> {
        let media = if self.incoming() {
            self.incoming_media
        } else {
            self.media
        };
        let mut choices = media.paths();
        let only = choices.next().ok_or(Error::Disconnected)?;
        if choices.next().is_some() {
            return Err(Error::Protocol("select a business link with connect_via"));
        }
        Ok(LinkSelection::new(only))
    }

    /// Whether Classic inquiry and SDP observed a service on this device.
    #[must_use]
    pub const fn has_classic(&self) -> bool {
        self.sources[Source::Classic as usize]
    }

    /// Distinguish an observed service from a verified, usable connection.
    /// Use [`Self::links`] for selectable transports and check the result of connecting.
    #[must_use]
    pub const fn bluetooth_status(&self) -> BluetoothStatus {
        self.bluetooth
    }

    /// Unverified address and service from SDP, if this row has one.
    #[must_use]
    pub const fn classic_endpoint(&self) -> Option<RfcommEndpoint> {
        self.service
    }

    /// Offered business links, subject to endpoint verification and consent.
    /// First pairing over IP requires TCP. QUIC is available for a pinned peer.
    #[must_use]
    pub fn links(&self) -> Vec<LinkSelection> {
        if !self.ready {
            return Vec::new();
        }
        self.media.links(self.peer.is_some()).collect()
    }

    /// The subset of links requested by a live incoming connection.
    /// A separate outgoing offer on this row does not authorize accepting it.
    #[must_use]
    pub fn incoming_links(&self) -> Vec<LinkSelection> {
        self.incoming_media.links(self.peer.is_some()).collect()
    }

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

#[derive(Clone, Copy, Default)]
enum ClassicOffer {
    #[default]
    Disabled,
    Mixed,
    Only,
}

/// Nearby connections on explicitly authorized platform routes.
pub struct PeerSdk {
    discovery_status: Option<Arc<DiscoveryStatus>>,
    temporary: Option<Arc<crate::temporary::Confirm>>,
    runtime: PeerRuntime,
    driver: Option<Arc<DriverFactory>>,
    offer_bluetooth: ClassicOffer,
    route: ConnectionRoute,
    direct: Option<WifiDirectOptions>,
    channels: Option<channel::Channels>,
    authorize: Option<Arc<Authorizer>>,
    accept_caller_group: bool,
    prefer_owner: bool,
    prompt: Option<Arc<Prompt>>,
    round: Option<Arc<RoundSlot>>,
    options: DiscoverySources,
    target: Option<SocketAddrV4>,
    timeout: Duration,
    device_name: Option<DiscoveryName>,
    foreground: bool,
}

impl PeerSdk {
    /// Use only Classic data paths, including during recovery. To discover
    /// through GATT add a BLE factory, or explicitly enable Classic inquiry.
    #[must_use]
    pub fn bluetooth(runtime: PeerRuntime, provider: Arc<dyn RfcommProvider>) -> Self {
        Self::with_optional_ble(runtime, ConnectionRoute::Bluetooth).with_rfcomm(provider)
    }

    /// Start discovery and the initial connection over Bluetooth with no IP
    /// interface. Retain the runtime's authorization for later route updates,
    /// e.g. when both applications join a LAN after connecting. Use
    /// [`Self::bluetooth`] to restrict the whole session to Bluetooth.
    #[must_use]
    pub fn bluetooth_first(runtime: PeerRuntime, provider: Arc<dyn RfcommProvider>) -> Self {
        Self::picker(runtime, ConnectionRoute::Bluetooth).with_rfcomm(provider)
    }

    /// Offer Classic as an additional, manually selectable business route.
    /// Explicit session settings retain their service and endpoint restrictions.
    /// Conflicting explicit pairing modes make Bluetooth unavailable. A provider
    /// inferred from a BLE driver may be replaced by an explicit choice.
    #[must_use]
    pub fn with_rfcomm(mut self, provider: Arc<dyn RfcommProvider>) -> Self {
        self.runtime = self.runtime.with_explicit_rfcomm(provider);
        if !matches!(self.route, ConnectionRoute::Bluetooth) {
            self.offer_bluetooth = ClassicOffer::Mixed;
        }
        self
    }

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
        let runtime = if matches!(route, ConnectionRoute::Bluetooth) {
            runtime.bluetooth_only()
        } else {
            runtime
        };
        Self::picker(runtime, route)
    }

    fn picker(runtime: PeerRuntime, route: ConnectionRoute) -> Self {
        let bluetooth_only = matches!(route, ConnectionRoute::Bluetooth);
        let runtime = if bluetooth_only {
            runtime.scoped(crate::wireless::SocketRoute::default())
        } else {
            runtime
        };
        Self {
            discovery_status: None,
            temporary: None,
            runtime,
            driver: None,
            offer_bluetooth: if bluetooth_only {
                ClassicOffer::Only
            } else {
                ClassicOffer::Disabled
            },
            route,
            direct: None,
            channels: None,
            authorize: None,
            accept_caller_group: false,
            prefer_owner: false,
            prompt: None,
            round: None,
            options: DiscoverySources {
                ble: true,
                udp: !bluetooth_only,
                classic: false,
            },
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

    /// Discover LAN and Wi-Fi Direct routes together for explicit selection.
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

    /// Start a picker using the configured sources. Defaults to BLE and LAN for IP routes.
    ///
    /// # Errors
    /// Returns an error when the discovery round cannot be created.
    pub async fn discover(&mut self) -> Result<Discovery, Error> {
        self.discover_inner(None).await
    }

    /// Start or continue a discovery round with the selected sources.
    ///
    /// # Errors
    /// Rejects disabling every source. Read the returned stream for source availability.
    pub async fn discover_with_options(
        &mut self,
        options: DiscoveryOptions,
    ) -> Result<Discovery, Error> {
        self.discover_with_sources(options.into()).await
    }

    /// Start or modify the requested discovery sources without restarting others.
    ///
    /// # Errors
    /// Rejects empty configurations or UDP in a pure Bluetooth picker.
    pub async fn discover_with_sources(
        &mut self,
        options: DiscoverySources,
    ) -> Result<Discovery, Error> {
        self.discover_inner(Some(options)).await
    }

    async fn discover_inner(
        &mut self,
        requested: Option<DiscoverySources>,
    ) -> Result<Discovery, Error> {
        let mut options = requested.unwrap_or(self.options);
        if matches!(self.route, ConnectionRoute::Bluetooth) && options.udp {
            return Err(Error::Protocol(
                "UDP discovery disabled in Bluetooth-only mode",
            ));
        }
        if requested.is_some() && !options.ble && !options.udp && !options.classic {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "enable at least one discovery source",
            )
            .into());
        }
        if let Some(active) = &self.round {
            let mut slot = active.control().await;
            if slot.as_ref().is_some_and(|round| {
                round.device_name != self.device_name
                    || round.foreground != self.foreground
                    || Instant::now() >= round.expires
            }) && let Some(mut old) = slot.take()
            {
                old.stop().await?;
            }
            if let Some(round) = slot.as_mut() {
                if requested.is_some() {
                    round.configure(self, options).await?;
                } else {
                    options = round.options;
                }
            } else {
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
            offer_bluetooth: self.offer_bluetooth,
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

    /// Change active discovery sources in this live picker. An empty set
    /// pauses discovery without invalidating the round.
    ///
    /// # Errors
    /// Reports expiry, a failed radio stop or a forbidden source.
    pub async fn set_discovery_sources(&mut self, sources: DiscoverySources) -> Result<(), Error> {
        if matches!(self.route, ConnectionRoute::Bluetooth) && sources.udp {
            return Err(Error::Protocol(
                "UDP discovery disabled in Bluetooth-only mode",
            ));
        }
        let slot = self.round.clone().ok_or(Error::Disconnected)?;
        let mut guard = slot.control().await;
        let round = guard.as_mut().ok_or(Error::Disconnected)?;
        if Instant::now() >= round.expires {
            return Err(Error::Timeout);
        }
        round.configure(self, sources).await?;
        self.options = sources;
        Ok(())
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
        self.connect_by_id_via(device.id(), device.only_medium()?)
            .await
    }

    /// Connect to a currently live row using its round and row identifiers.
    ///
    /// # Errors
    /// Reports expired selections, authorization failure, timeout, or handoff failure.
    pub async fn connect_by_id(&mut self, id: (u64, u64)) -> Result<Connection, Error> {
        self.connect_selected(id, None, None, None).await
    }

    /// Choose the first medium, optionally requiring a specific carrier.
    /// An unsuccessful attempt is returned to the caller without fallback.
    ///
    /// # Errors
    /// Rejects expired or incompatible links and unauthorized invitations.
    pub async fn connect_via(
        &mut self,
        device: Device,
        link: LinkSelection,
    ) -> Result<Connection, Error> {
        if device.temporary_invitation() {
            return Err(Error::UntrustedPeer);
        }
        self.connect_by_id_via(device.id(), link).await
    }

    /// Select from the live row using its round-scoped key.
    ///
    /// # Errors
    /// Reports selection and establishment failures without changing paths.
    pub async fn connect_by_id_via(
        &mut self,
        id: (u64, u64),
        link: LinkSelection,
    ) -> Result<Connection, Error> {
        self.connect_selected(id, None, Some(link), None).await
    }

    /// Invite an unpaired device or accept its explicit temporary invitation.
    /// Neither endpoint writes a pin or establishes a resumption listener.
    ///
    /// # Errors
    /// Rejects pinned devices, background prompts, mode changes, or failed proofs.
    pub async fn connect_temporary(&mut self, device: Device) -> Result<Connection, Error> {
        self.connect_temporary_selected(device, Some(device.only_medium()?))
            .await
    }

    /// Invite or accept a one-shot IP connection on a chosen medium.
    ///
    /// # Errors
    /// Rejects unsupported links, pinned peers and declined invitations.
    pub async fn connect_temporary_via(
        &mut self,
        device: Device,
        link: LinkSelection,
    ) -> Result<Connection, Error> {
        self.connect_temporary_selected(device, Some(link)).await
    }

    async fn connect_temporary_selected(
        &mut self,
        device: Device,
        link: Option<LinkSelection>,
    ) -> Result<Connection, Error> {
        if !self.foreground
            || device.possible_peer().is_some()
            || (device.incoming() && !device.temporary_invitation())
        {
            return Err(Error::UntrustedPeer);
        }
        let confirm = self.temporary.clone().ok_or(Error::InvitationUnavailable)?;
        self.connect_selected(device.id(), Some((confirm, device.incoming())), link, None)
            .await
    }

    async fn connect_selected(
        &mut self,
        (round_id, row_id): (u64, u64),
        invitation: Option<(Arc<crate::temporary::Confirm>, bool)>,
        requested: Option<LinkSelection>,
        pinned: Option<PeerId>,
    ) -> Result<Connection, Error> {
        let active = self.round.clone().ok_or(Error::Disconnected)?;
        let mut slot = active.control().await;
        let round = slot.as_mut().ok_or(Error::Disconnected)?;
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(Error::Timeout)?;
        let (path, link) = round.selection((round_id, row_id), requested, invitation.is_some())?;
        let accepting = matches!(&invitation, Some((_, true)));
        let temporary = invitation.map(|(confirm, _)| confirm);
        let isolated = temporary.is_some();
        if accepting && !path.temporary() {
            return Err(Error::Disconnected);
        }
        if (path.incoming() && path.temporary() != isolated)
            || (isolated && (path.paired() || link.path == PathKind::Bluetooth))
            || (pinned.is_some() && !matches!(path, Path::Classic { .. }))
        {
            return Err(Error::UntrustedPeer);
        }
        let policy = link.initial_policy();
        let mut round = slot.take().ok_or(Error::Disconnected)?;
        let mut handshake = None;
        let operation = Box::pin(async {
            round.stop_classic().await;
            if let Path::Classic { endpoint, .. } = path {
                round.stop().await?;
                return self.dial_classic(endpoint, pinned, deadline).await;
            }
            if path.source() == Source::Udp {
                round.stop_ble();
                let lan = round
                    .lan
                    .as_ref()
                    .ok_or(Error::Disconnected)?
                    .select(path)
                    .await?;
                return if let Some(confirm) = temporary {
                    lan.connect_temporary(path, confirm, deadline).await
                } else {
                    lan.connect(path, policy, self.prompt.clone(), deadline)
                        .await
                };
            }
            if let Some(lan) = round.lan.take() {
                lan.stop().await;
            }
            let route = if link.path == PathKind::Bluetooth {
                ConnectionRoute::Bluetooth
            } else {
                self.ble_route(DeviceId(round_id, row_id), path, deadline)
                    .await?
            };
            let selected = round
                .ble
                .as_ref()
                .ok_or(Error::Disconnected)?
                .select(path)
                .await?;
            handshake = Some(self.connect_ble(selected, path, route, deadline, temporary, policy)?);
            let (_, result) = handshake.as_mut().ok_or(Error::Disconnected)?;
            result.await.map_err(|_| Error::Disconnected)?
        });
        let result = tokio::time::timeout_at(deadline.into(), operation).await;
        let mut cleanup = Ok(());
        if result.is_err()
            && let Some((cancel, completion)) = handshake
        {
            cleanup = cancel_handoff((cancel, completion)).await;
        }
        let stopped = round.stop().await;
        if let Err(error) = cleanup.and(stopped) {
            if let Ok(Ok(connection)) = result {
                connection.shutdown().await?;
            }
            return Err(error);
        }
        let connection = result.map_err(|_| Error::Timeout)??;
        if link
            .carrier
            .is_some_and(|required| connection.control_route().carrier != required)
            || connection.path_kind() != link.path
        {
            connection.shutdown().await?;
            return Err(Error::Protocol(
                "connected transport did not match the selected link",
            ));
        }
        // A concurrent durable pairing may have completed since selection.
        // Never present that identity as an unpaired temporary connection.
        if isolated && self.runtime.is_pinned(connection.info().peer_id) {
            connection.shutdown().await?;
            return Err(Error::UntrustedPeer);
        }
        Ok(connection)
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
        policy: TransportPolicy,
    ) -> Result<Handshake, Error> {
        let handle = tokio::runtime::Handle::current();
        let direct = matches!(
            route,
            ConnectionRoute::WifiDirect(_) | ConnectionRoute::Bluetooth
        );
        let mut runtime = if direct {
            self.runtime_with_picker_lan()
        } else {
            self.runtime.clone()
        };
        runtime = runtime.with_initial_policy(policy);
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
        // A platform callback can ignore cancellation. Charge its thread until
        // the callback actually returns, even after the caller has timed out.
        let slot = self.runtime.reserve_handoff()?;
        std::thread::Builder::new()
            .name("peer-handoff".into())
            .spawn(move || {
                let _slot = slot;
                if let Err(Ok(session)) =
                    send.send(runtime.selected_async_worker(&handle, selected, options))
                {
                    handle.spawn(async move {
                        let _ = session.shutdown().await;
                    });
                }
            })?;
        Ok((cancel, receive))
    }

    /// Wait for an incoming request and authenticate it.
    ///
    /// # Errors
    /// Reports discovery and connection failures.
    pub async fn accept(&mut self) -> Result<Connection, Error> {
        let mut picker = self.discover().await?;
        let device = loop {
            if let DiscoveryEvent::Upsert(device) = picker.read_event(true).await?.0
                && device.incoming()
                && !device.temporary_invitation()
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
    Classic,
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
    options: DiscoverySources,
    notice: mpsc::Sender<Notice>,
    rfcomm: RfcommProviderSlot,
    classic: Option<tokio::task::JoinHandle<()>>,
    classic_failure: Option<String>,
    device_name: Option<DiscoveryName>,
    foreground: bool,
    token: crate::transport::PickerToken,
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
    fn selection(
        &mut self,
        (round, row): (u64, u64),
        requested: Option<LinkSelection>,
        temporary: bool,
    ) -> Result<(Path, LinkSelection), Error> {
        if Instant::now() >= self.expires {
            return Err(Error::Timeout);
        }
        if self.id != round {
            return Err(Error::Protocol("device belongs to another discovery round"));
        }
        self.drain();
        let mut paths = self.rows.paths(row);
        let has_incoming = paths.iter().any(|p| p.incoming());
        paths.retain(|p| !p.incoming() || p.temporary() == temporary);
        if has_incoming && !paths.iter().any(|p| p.incoming()) {
            return Err(Error::UntrustedPeer);
        }
        let access = self.rows.access;
        let mut choices = Media::default();
        if !access.bluetooth
            && requested.is_some_and(|link| link.path == PathKind::Bluetooth)
            && paths
                .iter()
                .any(|p| matches!(p, Path::Ble { hint, .. } if hint.offers_rfcomm()))
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no local RFCOMM provider for this device",
            )
            .into());
        }
        let incoming = paths.iter().any(|p| p.incoming());
        for path in &paths {
            if !incoming || path.incoming() {
                choices.include(path.media(access));
            }
        }
        let target = if let Some(link) = requested {
            if !link.is_supported() {
                return Err(Error::Protocol(
                    "unsupported business carrier on this medium",
                ));
            }
            link
        } else {
            // Selection of a single-medium row is unambiguous. A mixed row
            // never implies consent to a different medium or to a retry.
            let mut kinds = choices.paths();
            let only = kinds.next().ok_or(Error::Disconnected)?;
            if kinds.next().is_some() {
                return Err(Error::Protocol("select a business link with connect_via"));
            }
            LinkSelection::new(only)
        };
        let selected = paths
            .iter()
            .copied()
            .filter(|p| p.media(access).paths().any(|kind| kind == target.path))
            .filter(|p| target.carrier != Some(Carrier::Quic) || p.paired())
            .min_by_key(|p| (!p.incoming(), p.source() == Source::Ble))
            .ok_or(Error::Protocol("selected business link is unavailable"))?;
        Ok((selected, target))
    }

    fn start(sdk: &PeerSdk, options: DiscoverySources) -> Result<Self, Error> {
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
        let id = generation().0;
        let ble_cancel = Arc::new(AtomicBool::new(false));
        let mut round = Self {
            id,
            options,
            device_name: sdk.device_name,
            foreground: sdk.foreground,
            token: picker_token,
            notice,
            rfcomm: RfcommProviderSlot::default(),
            classic: None,
            classic_failure: None,
            expires,
            ble: None,
            ble_cancel,
            lan: None,
            notices,
            ble_failure: None,
            discovery_status: sdk.discovery_status.clone(),
            lan_failure: None,
            reported_failure: false,
            delivered: HashSet::new(),
            rows: Rows::new(id),
        };
        round.rows.access = Media::for_sdk(sdk);
        round.start_sources(sdk);
        Ok(round)
    }

    async fn stop_classic(&mut self) {
        if let Some(task) = self.classic.take() {
            task.abort();
            let _ = task.await;
        }
    }

    async fn configure(&mut self, sdk: &PeerSdk, options: DiscoverySources) -> Result<(), Error> {
        if self.options == options {
            return Ok(());
        }
        if !options.classic {
            self.stop_classic().await;
        }
        if !options.udp
            && let Some(lan) = self.lan.take()
        {
            lan.stop().await;
        }
        if !options.ble
            && let Some(ble) = self.ble.take()
        {
            self.stop_ble();
            ble.stop().await?;
        }
        // Workers have terminated. Discard their buffered sightings before
        // withdrawing the source, even when the same source is enabled again.
        self.drain();
        for (source, enabled) in [
            (Source::Ble, options.ble),
            (Source::Udp, options.udp),
            (Source::Classic, options.classic),
        ] {
            if !enabled {
                self.rows.events.retain(|event| !matches!(event, DiscoveryEvent::Upsert(d) if d.sources[source as usize]));
                self.rows.remove_source(source);
                match source {
                    Source::Ble => self.ble_failure = None,
                    Source::Udp => self.lan_failure = None,
                    Source::Classic => self.classic_failure = None,
                }
            }
        }
        self.options = options;
        self.reported_failure = false;
        self.start_sources(sdk);
        Ok(())
    }

    fn start_sources(&mut self, sdk: &PeerSdk) {
        let options = self.options;
        let expires = self.expires;
        let token = self.token.id;
        let rfcomm = self.rfcomm.clone();
        let notice = self.notice.clone();
        if options.classic && self.classic.is_none() {
            self.classic = Some(classic::inquire(
                sdk.runtime.clone(),
                SourceEvents {
                    expires,
                    cancel: Arc::new(AtomicBool::new(false)),
                    notice: notice.clone(),
                },
            ));
        }
        if options.ble && self.ble.is_none() {
            self.ble_cancel = Arc::new(AtomicBool::new(false));
            let ble_cancel = self.ble_cancel.clone();
            if let Some(factory) = &sdk.driver {
                self.ble = Some(ble::Radio::start(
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
                            offer_bluetooth: if sdk
                                .runtime
                                .rfcomm_settings()
                                .is_some_and(|(provider, _)| provider.can_offer_endpoint())
                            {
                                sdk.offer_bluetooth
                            } else {
                                ClassicOffer::Disabled
                            },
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
                self.handle(Notice::Failed(
                    Source::Ble,
                    "BLE adapter unavailable".into(),
                ));
            }
        }
        if options.udp && self.lan.is_none() {
            if let ConnectionRoute::Lan { interface, prefix } = &sdk.route {
                self.lan = Some(lan::SourceTask::start(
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
                self.handle(Notice::Failed(
                    Source::Udp,
                    "authorized LAN interface unavailable".into(),
                ));
            }
        }
    }

    async fn stop(&mut self) -> Result<(), Error> {
        self.stop_ble();
        self.stop_classic().await;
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
            Source::Classic => ("classic", &mut self.classic_failure),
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
                && (self.options.classic || self.options.ble || self.options.udp)
                && (!self.options.classic || self.classic_failure.is_some())
                && (!self.options.ble || self.ble_failure.is_some())
                && (!self.options.udp || self.lan_failure.is_some())
            {
                self.reported_failure = true;
                let reason = [
                    self.ble_failure.as_deref(),
                    self.lan_failure.as_deref(),
                    self.classic_failure.as_deref(),
                ]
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
        if let Some(task) = &self.classic {
            task.abort();
        }
        if let Some(lan) = &self.lan {
            lan.abort();
        }
    }
}

type Handshake = (
    Cancel,
    tokio::sync::oneshot::Receiver<Result<Connection, Error>>,
);

async fn cancel_handoff((cancel, completion): Handshake) -> Result<(), Error> {
    drop(cancel);
    tokio::time::timeout(Duration::from_millis(250), async {
        if let Ok(Ok(session)) = completion.await {
            session.shutdown().await?;
        }
        Ok(())
    })
    .await
    .unwrap_or(Ok(()))
}

#[cfg(test)]
#[tokio::test]
async fn cancellation_has_a_deadline_even_when_the_worker_ignores_it() {
    let (send, receive) = tokio::sync::oneshot::channel();
    let cancel = Cancel::default();
    let flag = cancel.0.clone();
    tokio::time::timeout(Duration::from_secs(2), cancel_handoff((cancel, receive)))
        .await
        .unwrap()
        .unwrap();
    assert!(flag.load(Ordering::Acquire));
    assert!(send.is_closed());
}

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
    /// Display the same rotating, public four-hex-digit marker as remote
    /// pickers. It is not a pairing code or a proof of identity.
    ///
    /// # Errors
    /// Reports a stopped or expired discovery round.
    pub async fn local_short_code(&self) -> Result<u16, Error> {
        let slot = self.0.round.as_ref().ok_or(Error::Disconnected)?;
        let guard = slot.control().await;
        let round = guard.as_ref().ok_or(Error::Disconnected)?;
        if Instant::now() >= round.expires {
            return Err(Error::Timeout);
        }
        let token = round.token.id;
        Ok(u16::from_be_bytes([token[0], token[1]]))
    }

    /// Change active discovery sources in this live picker. An empty set
    /// pauses discovery without invalidating the round.
    ///
    /// # Errors
    /// Reports expiry, a failed radio stop or a forbidden source.
    pub async fn set_sources(&mut self, sources: DiscoverySources) -> Result<(), Error> {
        self.0.set_discovery_sources(sources).await
    }

    /// Connect through exactly the selected medium and optional protocol.
    ///
    /// # Errors
    /// Reports the selected connection's failure without a second attempt.
    pub async fn connect_via(
        mut self,
        device: Device,
        link: LinkSelection,
    ) -> Result<Connection, Error> {
        self.0.connect_via(device, link).await
    }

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

    /// Choose the medium and optional protocol for a one-shot IP connection.
    ///
    /// # Errors
    /// Rejects unsupported links, pinned peers and declined invitations.
    pub async fn connect_temporary_via(
        mut self,
        device: Device,
        link: LinkSelection,
    ) -> Result<Connection, Error> {
        self.0.connect_temporary_via(device, link).await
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
