//! OS contracts for V5 wireless preparation, socket routing and key custody.
#![forbid(unsafe_code)]

use std::{
    io,
    net::{IpAddr, TcpListener, UdpSocket},
    sync::{Arc, Mutex},
    time::Instant,
};

pub use socket2::Socket;
use tokio::sync::watch;

mod ble;
pub mod bluetooth;
mod discovery;
pub use ble::{
    BleCandidate, BleDriver, BleEvent, BleFailure, BleGeneration, BleLinkId, BleStartState,
    CandidateId,
};
pub use discovery::{BleDiscovery, D1Authentication, D1CandidateMatches, D1Hint, SelectedBle};

/// Local network path used by a peer connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PathKind {
    /// Ordinary local network.
    #[default]
    Lan,
    /// Access-point and infrastructure-client link.
    Hotspot,
    /// IP networking over USB.
    Usb,
    /// Native Wi-Fi Direct link.
    DirectWifi,
    /// Classic Bluetooth RFCOMM byte stream.
    Bluetooth,
}

impl PathKind {
    /// Stable name for status and discovery.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::Hotspot => "hotspot",
            Self::Usb => "usb",
            Self::DirectWifi => "direct_wifi",
            Self::Bluetooth => "bluetooth",
        }
    }
}

/// One local IP interface. Socket factories bind to its OS network and address.
pub trait LocalInterfaceLease: Send + Sync {
    /// Kind of local link backed by this lease.
    fn path_kind(&self) -> PathKind;
    /// Local source address.
    fn local_addr(&self) -> IpAddr;
    /// Interface index for scoped addresses.
    fn interface_index(&self) -> u32;
    /// Native lease identifier, if exposed by the OS adapter.
    fn lease_id(&self) -> Option<u64> {
        None
    }
    /// Returns whether the lease has ever been lost or explicitly closed.
    fn is_lost(&self) -> bool {
        self.loss().is_lost()
    }
    /// Persistent loss state and notifications.
    fn loss(&self) -> &LeaseLoss;
    /// Rechecks an existing interface with the OS when it needs polling for loss.
    /// Implementations with active notifications can leave this as a no-op.
    fn refresh_loss(&self) {}
    /// Returns an unconnected, source-bound stream socket.
    ///
    /// # Errors
    /// Returns an error for a lost lease or OS error.
    fn tcp_socket(&self) -> io::Result<Socket>;
    /// Returns a listening socket on the lease interface.
    ///
    /// # Errors
    /// Returns an error for a lost lease or OS error.
    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener>;
    /// Returns a datagram socket on the lease interface.
    ///
    /// # Errors
    /// Returns an error for a lost lease or OS error.
    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket>;
    /// A UDP listener for broadcast probes on the selected IPv4 network.
    /// Platforms may bind a wildcard address only when reception is
    /// restricted to this interface. Ordinary data sockets stay source-bound.
    ///
    /// # Errors
    /// Returns an error for a lost lease or unsupported socket configuration.
    fn discovery_socket(&self, port: u16) -> io::Result<UdpSocket> {
        self.udp_socket(port)
    }
    /// Idempotently releases the lease, restores OS state and signals loss.
    ///
    /// # Errors
    /// Returns an error for OS cleanup failure.
    fn close(&self) -> io::Result<()>;
}

/// Local Wi-Fi topology role, independent of TLS initiation and TCP/QUIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WifiRole {
    /// Wi-Fi Direct group owner.
    P2pGo,
    /// Native group client.
    P2pClient,
    /// Infrastructure station.
    LegacySta,
    /// Software access point.
    SoftAp,
}

/// Radio band verified by a platform adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WifiBand {
    /// 2.4 GHz.
    Ghz2_4,
    /// 5 GHz.
    Ghz5,
    /// 6 GHz.
    Ghz6,
}

/// Wi-Fi combinations enabled by the host on this device.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct WifiCapabilities {
    /// Validated topology roles.
    pub roles: Vec<WifiRole>,
    /// Available bands; empty means unknown.
    pub bands: Vec<WifiBand>,
    /// Supports operation alongside the uplink in at least one configuration.
    pub can_keep_uplink: bool,
    /// Supports native P2P discovery.
    pub can_discover_p2p: bool,
}

/// Bluetooth LE role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BleRole {
    /// Scans and dials GATT peripherals.
    Central,
    /// Advertises and accepts GATT clients.
    Peripheral,
}

/// Capabilities surfaced by one platform.
#[derive(Clone, Debug, Default)]
pub struct PlatformCapabilities {
    /// Verified Wi-Fi capabilities.
    pub wifi: WifiCapabilities,
    /// Supported BLE roles.
    pub ble: Vec<BleRole>,
}

/// One proposed OS operation. Secret credentials are excluded from Debug output.
#[derive(Clone)]
pub struct WirelessPlan {
    /// Requested local topology.
    pub role: WifiRole,
    /// Required band, if specified.
    pub band: Option<WifiBand>,
    /// Requested operating frequency in MHz, when the driver supports selection.
    pub frequency_mhz: Option<u32>,
    /// Platform-specific target identifier.
    pub target: Option<String>,
    /// Authenticated peer address, if already known.
    pub remote: Option<IpAddr>,
    /// Octets of the advertised SSID, when joining.
    pub ssid: Option<Vec<u8>>,
    /// Network credential, when joining.
    pub passphrase: Option<Vec<u8>>,
}

impl std::fmt::Debug for WirelessPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WirelessPlan")
            .field("role", &self.role)
            .field("band", &self.band)
            .field("frequency_mhz", &self.frequency_mhz)
            .finish_non_exhaustive()
    }
}

impl WirelessPlan {
    /// Constructs a role-only proposal.
    #[must_use]
    pub const fn new(role: WifiRole) -> Self {
        Self {
            role,
            band: None,
            frequency_mhz: None,
            target: None,
            remote: None,
            ssid: None,
            passphrase: None,
        }
    }
}

impl Drop for WirelessPlan {
    fn drop(&mut self) {
        if let Some(secret) = self.passphrase.as_mut() {
            zeroize::Zeroize::zeroize(secret);
        }
    }
}

/// Driver assessment taken before changing a network.
#[derive(Clone, Copy, Debug)]
pub struct WirelessImpact {
    /// A current uplink may be interrupted.
    pub may_interrupt_uplink: bool,
    /// Required credentials are available before disrupting that uplink.
    pub credentials_ready: bool,
    /// Device permissions and host authorization allow this plan to proceed.
    pub authorized: bool,
}

/// Application policy applied to ordered driver proposals before preparation.
#[derive(Clone, Debug, Default)]
pub struct ConnectionPolicy {
    /// Allow an operation that can disconnect the existing uplink.
    pub allow_uplink_change: bool,
    /// Restrict proposals to these roles when nonempty.
    pub allowed_roles: Vec<WifiRole>,
}

impl ConnectionPolicy {
    /// Returns whether the selected role, band and impact satisfy this policy.
    #[must_use]
    pub fn permits(
        &self,
        caps: &WifiCapabilities,
        plan: &WirelessPlan,
        impact: WirelessImpact,
    ) -> bool {
        caps.roles.contains(&plan.role)
            && (self.allowed_roles.is_empty() || self.allowed_roles.contains(&plan.role))
            && plan.band.is_none_or(|band| caps.bands.contains(&band))
            && impact.authorized
            && (!impact.may_interrupt_uplink
                || (self.allow_uplink_change && impact.credentials_ready))
    }
}

#[derive(Default)]
struct Admission {
    cancelled: bool,
    authorized: bool,
}

/// Correlation and one-shot permission for an individual OS operation.
#[derive(Clone)]
pub struct WirelessAttempt {
    request_id: u64,
    generation: u64,
    deadline: Instant,
    state: Arc<Mutex<Admission>>,
}

impl WirelessAttempt {
    /// Constructs an independently cancellable attempt.
    #[must_use]
    pub fn new(request_id: u64, generation: u64, deadline: Instant) -> Self {
        Self {
            request_id,
            generation,
            deadline,
            state: Arc::default(),
        }
    }
    /// Request ID carried by platform callbacks.
    #[must_use]
    pub const fn request_id(&self) -> u64 {
        self.request_id
    }
    /// Generation carried by platform callbacks.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
    /// Absolute monotonic expiry for preparation.
    #[must_use]
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }
    fn current(&self, state: &Admission) -> io::Result<()> {
        if state.cancelled {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "wireless attempt cancelled",
            ))
        } else if Instant::now() >= self.deadline {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "wireless attempt expired",
            ))
        } else {
            Ok(())
        }
    }
    /// Checks liveness after awaiting a callback or platform work.
    ///
    /// # Errors
    /// Returns an error on expiry or cancellation.
    pub fn check(&self) -> io::Result<()> {
        self.current(
            &self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
    /// Authorizes the OS transition once, immediately before issuing it.
    ///
    /// # Errors
    /// Fails on cancellation, expiry, or repeated authorization.
    pub fn authorize_side_effect(&self) -> io::Result<()> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.current(&state)?;
        if state.authorized {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "wireless attempt already authorized",
            ));
        }
        state.authorized = true;
        Ok(())
    }
    /// Returns whether the driver crossed the OS side-effect boundary.
    #[must_use]
    pub fn was_authorized(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .authorized
    }
    /// Invalidates all outstanding copies of this attempt.
    pub fn cancel(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cancelled = true;
    }

    /// Reports cancellation independently of the preparation deadline.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cancelled
    }
}

/// Serializes generations for one application's wireless preparation slot.
#[derive(Default)]
pub struct AttemptScope(Mutex<Option<WirelessAttempt>>);

impl AttemptScope {
    /// Replaces any earlier attempt and returns the new generation.
    ///
    /// # Errors
    /// Fails if the generation counter is exhausted.
    pub fn begin(&self, request_id: u64, deadline: Instant) -> io::Result<WirelessAttempt> {
        let mut slot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let generation = if let Some(previous) = slot.as_ref() {
            let next = previous
                .generation
                .checked_add(1)
                .ok_or_else(|| io::Error::other("wireless generation exhausted"))?;
            previous.cancel();
            next
        } else {
            1
        };
        let next = WirelessAttempt::new(request_id, generation, deadline);
        *slot = Some(next.clone());
        Ok(next)
    }
}

/// Sticky notification shared by driver callbacks, socket factories and runtime.
#[derive(Clone)]
pub struct LeaseLoss(watch::Sender<bool>);
impl Default for LeaseLoss {
    fn default() -> Self {
        Self(watch::channel(false).0)
    }
}
impl LeaseLoss {
    /// Returns the sticky state without waiting.
    #[must_use]
    pub fn is_lost(&self) -> bool {
        *self.0.borrow()
    }
    /// Records loss even when there are currently no subscribers.
    pub fn mark_lost(&self) {
        self.0.send_if_modified(|lost| {
            let first = !*lost;
            *lost = true;
            first
        });
    }
    /// Subscribes with an immediately readable snapshot. Await `wait_for(|lost| *lost)`.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.0.subscribe()
    }
}

/// One owned platform network. Factories must bind to its OS network and local address.
pub trait WirelessLease: Send + Sync {
    /// Physical path. A credential-joined station may use a dedicated group interface.
    fn path_kind(&self) -> PathKind {
        match self.role() {
            WifiRole::P2pGo | WifiRole::P2pClient => PathKind::DirectWifi,
            WifiRole::SoftAp => PathKind::Hotspot,
            WifiRole::LegacySta => PathKind::Lan,
        }
    }
    /// Actual operating frequency in MHz, when observed by the platform.
    fn operating_frequency_mhz(&self) -> Option<u32> {
        None
    }
    /// Peer address reported by the OS for an established point-to-point group.
    fn remote_addr(&self) -> Option<IpAddr> {
        None
    }
    /// Returns generated group credentials if the lease publishes a network.
    fn credentials(&self) -> Option<WifiCredentials> {
        None
    }
    /// Topology in use.
    fn role(&self) -> WifiRole;
    /// Local source address.
    fn local_addr(&self) -> IpAddr;
    /// Interface index for scoped addresses.
    fn interface_index(&self) -> u32;
    /// Native lease identifier, if exposed by the OS adapter.
    fn lease_id(&self) -> Option<u64> {
        None
    }
    /// Returns whether the lease has ever been lost or explicitly closed.
    fn is_lost(&self) -> bool {
        self.loss().is_lost()
    }
    /// Persistent loss state and notifications.
    fn loss(&self) -> &LeaseLoss;
    /// Returns an unconnected, source-bound stream socket.
    ///
    /// # Errors
    /// Returns an error for lost lease or OS error.
    fn tcp_socket(&self) -> io::Result<Socket>;
    /// Returns a listening socket on the lease interface.
    ///
    /// # Errors
    /// Returns an error for lost lease or OS error.
    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener>;
    /// Returns a datagram socket on the lease interface.
    ///
    /// # Errors
    /// Returns an error for lost lease or OS error.
    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket>;
    /// Idempotently releases the lease, restores OS state and signals loss.
    ///
    /// # Errors
    /// Returns an error for OS cleanup failure.
    fn close(&self) -> io::Result<()>;
}

/// Credentials for an authenticated peer to join an OS-created wireless group.
pub struct WifiCredentials {
    /// Group SSID, including arbitrary non-UTF8 network names.
    pub ssid: Vec<u8>,
    /// Group secret. Erased when this owned copy is dropped.
    pub passphrase: Vec<u8>,
}

impl Drop for WifiCredentials {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.passphrase);
    }
}

/// Blocking platform operations, called by the runtime on a worker thread.
pub trait WirelessDriver: Send + Sync {
    /// Verified modes available on this installation.
    fn capabilities(&self) -> WifiCapabilities;
    /// Side-effect-free feasibility check.
    ///
    /// # Errors
    /// Returns an error for invalid plan or platform failure.
    fn preflight(&self, plan: &WirelessPlan) -> io::Result<WirelessImpact>;
    /// Check feasibility within a cancellable preparation. Drivers with blocking
    /// probes should override this method and poll the attempt while waiting.
    ///
    /// # Errors
    /// Returns an error for cancellation, expiry or a failed probe.
    fn preflight_attempt(
        &self,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
    ) -> io::Result<WirelessImpact> {
        attempt.check()?;
        let impact = self.preflight(plan)?;
        attempt.check()?;
        Ok(impact)
    }

    /// Recheck consent, authorize once and acquire a lease; clean up partial state on failure.
    /// # Errors
    /// Returns an error on cancellation, denial, deadline or OS failure.
    fn prepare(
        &self,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
    ) -> io::Result<Arc<dyn WirelessLease>>;
}

/// Device-local secret wrapping, independent of V5 peer identity pinning.
pub trait KeyProtection: Send + Sync {
    /// Wraps a secret for this OS identity.
    ///
    /// # Errors
    /// Returns an error for OS key protection failure.
    fn protect(&self, input: &[u8]) -> io::Result<Vec<u8>>;
    /// Recovers a previously wrapped secret.
    ///
    /// # Errors
    /// Returns an error for invalid blob or OS key protection failure.
    fn unprotect(&self, input: &[u8]) -> io::Result<Vec<u8>>;
}
