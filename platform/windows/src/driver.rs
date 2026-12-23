use crate::{
    Error,
    legacy_sta::{LegacyStaAssociation, LegacyStaStatus, StaStatus},
    network::{Interface, Lease, Network, address, usable},
    wfd::{Adapter, Buffer, Fields, WfdApi},
};
use peer_platform::{
    LeaseLoss, WifiCapabilities, WifiCredentials, WifiRole, WirelessAttempt, WirelessDriver,
    WirelessImpact, WirelessLease, WirelessPlan,
};
use std::{
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const STRICT_STA_CAPS: u32 = 0x9;
const STA_PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(3);

/// The native Wi-Fi Direct pairing ceremony requested for the authorized peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairingKind {
    /// The two devices ask the user to confirm the connection.
    Confirm,
    /// The local device displays a PIN for entry on the remote device.
    DisplayPin,
    /// The local device needs the PIN displayed by the remote device.
    ProvidePin,
}

/// Pairing prompt delivered while the native join is awaiting user consent.
pub struct PairingPrompt<'a> {
    /// Host-authorized Windows association endpoint ID.
    pub endpoint: &'a str,
    /// The type of consent requested by Windows.
    pub kind: PairingKind,
    /// Windows PIN for display, when required by the ceremony.
    pub displayed_pin: Option<&'a str>,
    /// Time remaining before the wireless attempt expires.
    pub remaining: Duration,
}

/// Host answer to a Windows pairing ceremony.
pub enum PairingResponse {
    /// Reject the ceremony.
    Reject,
    /// Confirm the ceremony or acknowledge the displayed PIN.
    Accept,
    /// Return the 4 to 8 digit PIN displayed by the remote peer.
    ProvidePin(String),
}

/// Host policy for uplink changes and Wi-Fi Direct pairing.
pub trait WirelessPolicy: Send + Sync {
    /// Returns whether this plan may change the current Windows uplink.
    fn allow_uplink_change(&self, plan: &WirelessPlan) -> bool;

    /// Lets Windows handle user interaction for first-time pairing.
    fn use_system_pairing(&self) -> bool {
        false
    }

    /// Resolves a pairing prompt within the time supplied by the driver.
    fn pair(&self, _prompt: PairingPrompt<'_>) -> PairingResponse {
        PairingResponse::Reject
    }
}

/// Windows station, legacy access point, and native Wi-Fi Direct group client driver.
///
/// The host supplies hardware-verified roles and explicit uplink consent.
#[derive(Clone)]
pub struct WindowsWireless {
    api: Arc<dyn WfdApi>,
    network: Arc<dyn Network>,
    adapter: [u8; 16],
    verified_modes: Vec<WifiRole>,
    policy: Arc<dyn WirelessPolicy>,
    busy: Arc<AtomicBool>,
    legacy_sta_consent: Option<bool>,
    sta_status: Arc<StaStatus>,
}

/// A Wi-Fi Direct association endpoint reported by Windows discovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveredP2pDevice {
    /// Association endpoint ID to use as the plan target.
    pub endpoint: String,
    /// Device name reported by Windows, or empty when unavailable.
    pub name: String,
}

/// Numeric native status attached to a Wi-Fi Direct request failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WfdFailureStatus {
    /// Bridge status.
    pub code: u32,
    /// Optional native error domain and value. Domain 4 is a Windows pairing result,
    /// domain 5 identifies an endpoint validation failure, domain 6 identifies a GC admission failure,
    /// and domain 7 identifies a strict station admission or restoration failure.
    pub native: Option<(u64, u64)>,
}

impl WindowsWireless {
    /// Restricts the driver to credential-joined, authenticated Wi-Fi Direct offers.
    /// An already associated adapter requires explicit approval and a recoverable profile.
    #[must_use]
    pub fn with_legacy_sta_handoff(mut self, allow_uplink_change: bool) -> Self {
        self.verified_modes
            .retain(|role| *role == WifiRole::LegacySta);
        self.legacy_sta_consent = Some(allow_uplink_change);
        self
    }

    /// Returns the selected adapter's most recent preflight and cleanup results.
    #[must_use]
    pub fn legacy_sta_status(&self) -> LegacyStaStatus {
        self.sta_status.get()
    }

    /// Checks the selected adapter without changing its WLAN association.
    ///
    /// # Errors
    /// Fails if the native bridge lacks strict station support, the adapter is busy,
    /// a recovery journal is pending, or an active profile cannot safely be interrupted.
    pub fn legacy_sta_preflight(&self, attempt: &WirelessAttempt) -> io::Result<LegacyStaStatus> {
        self.legacy_sta_preflight_with_cancel(attempt, || false)
    }

    /// Checks the selected adapter with a host cancellation check before admission and after completion.
    ///
    /// # Errors
    /// Returns a preflight error or an interruption when the host signal is set.
    pub fn legacy_sta_preflight_with_cancel(
        &self,
        attempt: &WirelessAttempt,
        cancelled: impl Fn() -> bool + Sync,
    ) -> io::Result<LegacyStaStatus> {
        self.legacy_sta_control(attempt, false, &cancelled)
    }

    /// Recovers any interrupted strict handoff on this explicitly selected adapter.
    ///
    /// # Errors
    /// Fails if recovery cannot run or cannot verify that WLAN state was safely restored.
    pub fn recover_legacy_sta(&self, attempt: &WirelessAttempt) -> io::Result<LegacyStaStatus> {
        self.recover_legacy_sta_with_cancel(attempt, || false)
    }

    /// Checks for host cancellation before recovery and again after Windows finishes restoring the adapter.
    ///
    /// # Errors
    /// Returns a recovery error or an interruption when the host signal is set.
    pub fn recover_legacy_sta_with_cancel(
        &self,
        attempt: &WirelessAttempt,
        cancelled: impl Fn() -> bool + Sync,
    ) -> io::Result<LegacyStaStatus> {
        self.legacy_sta_control(attempt, true, &cancelled)
    }

    fn legacy_sta_control(
        &self,
        attempt: &WirelessAttempt,
        recover: bool,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> io::Result<LegacyStaStatus> {
        self.verify_plan(&WirelessPlan::new(WifiRole::LegacySta))?;
        let allow = self
            .legacy_sta_consent
            .ok_or_else(|| Error::status("select strict Windows station handoff", 2))?;
        let check = || {
            if cancelled() {
                attempt.cancel();
            }
            attempt.check()
        };
        check()?;
        self.with_adapter(|adapter| {
            require_modes(adapter, STRICT_STA_CAPS)?;
            check()?;
            if recover {
                attempt.authorize_side_effect()?;
                self.sta_status.begin_mutation();
                adapter.recover_sta()?;
            } else {
                self.sta_status.begin_check();
                adapter.sta_check(allow)?;
            }
            check()?;
            let status = self.sta_status.get();
            if !recover {
                match status.association {
                    Some(LegacyStaAssociation::AssociatedRecoverable) if !allow => {
                        return Err(Error::status("authorize Windows uplink change", 7));
                    }
                    None => return Err(Error::status("measure Windows WLAN adapter state", 3)),
                    _ => {}
                }
            }
            Ok(status)
        })
    }

    /// Returns the numeric status from a Windows Wi-Fi Direct request error.
    #[must_use]
    pub fn failure_status(error: &io::Error) -> Option<WfdFailureStatus> {
        match error.get_ref()?.downcast_ref::<Error>()? {
            Error::Status { code, native, .. } => Some(WfdFailureStatus {
                code: *code,
                native: *native,
            }),
            _ => None,
        }
    }

    /// Scans for Wi-Fi Direct devices through Windows device discovery.
    ///
    /// # Errors
    /// Returns an error if discovery is unavailable, busy, or cancelled.
    pub fn discover_p2p(&self, attempt: &WirelessAttempt) -> io::Result<Vec<DiscoveredP2pDevice>> {
        if !self.verified_modes.contains(&WifiRole::P2pClient) {
            return Err(Error::status("select host-verified Windows Wi-Fi Direct", 2).into());
        }
        attempt.check()?;
        self.with_adapter(|adapter| {
            require_modes(adapter, 4)?;
            let mut op = Operation::new(attempt, &*self.policy, None);
            adapter.scan(&remaining(attempt)?, &mut op)?;
            op.check()?;
            Ok(op.devices)
        })
    }

    pub(crate) fn new(
        api: Arc<dyn WfdApi>,
        network: Arc<dyn Network>,
        adapter: [u8; 16],
        verified_modes: impl IntoIterator<Item = WifiRole>,
        policy: Arc<dyn WirelessPolicy>,
    ) -> io::Result<Self> {
        let mut roles = Vec::new();
        for role in verified_modes {
            if !roles.contains(&role) {
                roles.push(role);
            }
        }
        if !roles.is_empty() && adapter == [0; 16] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing Windows Wi-Fi adapter GUID",
            ));
        }
        Ok(Self {
            api,
            network,
            adapter,
            verified_modes: roles,
            policy,
            busy: Arc::default(),
            legacy_sta_consent: None,
            sta_status: Arc::default(),
        })
    }

    fn verify_plan(&self, plan: &WirelessPlan) -> io::Result<()> {
        if !self.verified_modes.contains(&plan.role) || plan.band.is_some() {
            return Err(Error::status("select host-verified Windows WLAN mode", 2).into());
        }
        Ok(())
    }

    fn claim(&self) -> Result<Permit, Error> {
        if self.busy.swap(true, Ordering::AcqRel) {
            return Err(Error::status("Windows adapter already in use", 12));
        }
        Ok(Permit(self.busy.clone()))
    }

    // Isolate short-lived COM operations from callers in a UI apartment.
    fn with_adapter<T: Send>(
        &self,
        run: impl FnOnce(&mut dyn Adapter) -> Result<T, Error> + Send,
    ) -> io::Result<T> {
        let _permit = self.claim()?;
        thread::scope(|scope| {
            thread::Builder::new()
                .spawn_scoped(scope, || {
                    let mut adapter = self.api.open(&self.adapter, &self.sta_status)?;
                    run(&mut *adapter)
                })?
                .join()
                .map_err(|_| worker_failed())?
                .map_err(Into::into)
        })
    }

    fn start(
        &self,
        adapter: &mut dyn Adapter,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
    ) -> Result<Fields, Error> {
        let strict = self.legacy_sta_consent;
        let role = plan.role;
        let offered = role == WifiRole::P2pClient && offered_gc(plan);
        let mut op = Operation::new(attempt, &*self.policy, plan.target.clone());
        op.check()?;
        if strict.is_none() && matches!(role, WifiRole::LegacySta | WifiRole::SoftAp) {
            attempt.authorize_side_effect()?;
            adapter.recover()?;
        }
        let required = match role {
            WifiRole::LegacySta if strict.is_some() => STRICT_STA_CAPS,
            WifiRole::LegacySta => 1,
            WifiRole::SoftAp | WifiRole::P2pGo => 2,
            WifiRole::P2pClient => 4,
        };
        require_modes(adapter, required)?;
        let mut fields = remaining(attempt)?;
        if offered || strict.is_some() {
            let Some(std::net::IpAddr::V4(remote)) = plan.remote else {
                return Err(Error::status("missing Wi-Fi Direct address", 5));
            };
            fields.remote = Buffer::new(&remote.octets())?;
            fields.frequency_mhz = plan.frequency_mhz.unwrap_or_default();
        }
        if offered || role == WifiRole::LegacySta {
            fields.ssid = Buffer::new(plan.ssid.as_deref().unwrap_or_default())?;
        }
        if role == WifiRole::P2pClient {
            fields.aep = Buffer::new(plan.target.as_deref().unwrap_or_default().as_bytes())?;
        }
        let system_pairing = role == WifiRole::P2pClient && self.policy.use_system_pairing();
        if offered {
            if !system_pairing {
                return Err(Error::status(
                    "require Windows system pairing for offered group",
                    7,
                ));
            }
            adapter.scan(&fields, &mut op)?;
            fields.remaining_ms = remaining_ms(attempt)?;
            let [selected] = op.devices.as_slice() else {
                return Err(Error::status(
                    "resolve a single Windows association endpoint",
                    3,
                ));
            };
            if plan
                .target
                .as_ref()
                .is_some_and(|target| *target != selected.endpoint)
            {
                return Err(Error::status("validate selected Windows AEP", 3));
            }
            fields.aep = Buffer::new(selected.endpoint.as_bytes())?;
            op.target = Some(selected.endpoint.clone());
        }
        fields.system_pairing = u32::from(system_pairing);
        if role == WifiRole::LegacySta {
            fields.pass = Buffer::new(plan.passphrase.as_deref().unwrap_or_default())?;
            // An idle preflight never authorizes disruption of a new association.
            if strict == Some(true)
                && self.sta_status.get().association != Some(LegacyStaAssociation::Idle)
                && self.policy.allow_uplink_change(plan)
            {
                fields.sta_allow_disruption = 1;
            }
        }
        if strict.is_some() || matches!(role, WifiRole::P2pGo | WifiRole::P2pClient) {
            attempt.authorize_side_effect()?;
        }
        op.check()?;
        if strict.is_some() {
            self.sta_status.begin_mutation();
        }
        fields.consent = 1;
        match adapter.start(role, &fields, &mut op) {
            Ok(result) => {
                if strict.is_some() {
                    self.sta_status.uncertain();
                }
                Ok(result)
            }
            Err(error) => {
                let cleanup = if strict.is_some() {
                    adapter.abort_sta()
                } else {
                    adapter.release()
                };
                cleanup?;
                Err(error)
            }
        }
    }

    fn lease(
        &self,
        plan: &WirelessPlan,
        fields: &Fields,
        connection: Arc<Connection>,
        strict_sta: bool,
    ) -> Result<Lease, Error> {
        let invalid = || Error::status("validate Windows WLAN lease", 26);
        let interface = Interface::parse(fields)?;
        if strict_sta
            && (interface.guid != self.adapter
                || !interface.address.is_ipv4()
                || fields.uplink_changed().is_none())
        {
            return Err(invalid());
        }
        if self.legacy_sta_consent == Some(false) && fields.uplink_changed() == Some(true) {
            return Err(Error::status("verify Windows uplink preservation", 7));
        }
        if fields.frequency_mhz != 0 && !crate::wfd::valid_group_frequency(fields.frequency_mhz) {
            return Err(invalid());
        }
        let remote = if plan.role == WifiRole::P2pClient || strict_sta {
            let remote = address(fields.remote.bytes()?)?;
            if !usable(remote)
                || remote == interface.address
                || plan.remote.is_some_and(|expected| expected != remote)
                || remote.is_ipv4() != interface.address.is_ipv4()
            {
                return Err(Error::status(
                    "match Wi-Fi Direct peer to authenticated address",
                    3,
                ));
            }
            Some(remote)
        } else {
            None
        };
        let credentials = if matches!(plan.role, WifiRole::SoftAp | WifiRole::P2pGo) {
            let ssid = fields.ssid.bytes()?;
            let pass = fields.pass.bytes()?;
            if ssid.is_empty() || pass.len() < 8 || !pass.iter().all(|b| (32..=126).contains(b)) {
                return Err(invalid());
            }
            Some(WifiCredentials {
                ssid: ssid.to_vec(),
                passphrase: pass.to_vec(),
            })
        } else {
            None
        };
        let frequency_mhz = (fields.frequency_mhz != 0).then_some(fields.frequency_mhz);
        if (strict_sta || (plan.role == WifiRole::P2pClient && offered_gc(plan)))
            && (frequency_mhz.is_none() || plan.frequency_mhz != frequency_mhz)
        {
            return Err(Error::Status {
                operation: "validate Windows WLAN frequency",
                code: 3,
                native: Some(if strict_sta {
                    (7, 7)
                } else {
                    (6, if frequency_mhz.is_none() { 3 } else { 4 })
                }),
            });
        }
        let lease = Lease {
            role: plan.role,
            network: self.network.clone(),
            interface,
            remote,
            frequency_mhz,
            strict_sta,
            connection,
            credentials: Mutex::new(credentials),
        };
        lease.check()?;
        if strict_sta {
            lease.verify_sockets()?;
        }
        Ok(lease)
    }
}

impl WirelessDriver for WindowsWireless {
    fn capabilities(&self) -> WifiCapabilities {
        WifiCapabilities {
            roles: self.verified_modes.clone(),
            can_discover_p2p: self.verified_modes.contains(&WifiRole::P2pClient),
            can_keep_uplink: self
                .verified_modes
                .iter()
                .any(|role| matches!(role, WifiRole::P2pGo | WifiRole::P2pClient)),
            ..WifiCapabilities::default()
        }
    }

    fn preflight(&self, plan: &WirelessPlan) -> io::Result<WirelessImpact> {
        self.verify_plan(plan)?;
        if self.legacy_sta_consent.is_some() {
            if !ready_legacy_sta(plan) {
                return Err(
                    Error::status("validate authenticated Windows station offer", 5).into(),
                );
            }
            let attempt = WirelessAttempt::new(1, 1, Instant::now() + STA_PREFLIGHT_TIMEOUT);
            let status = self.legacy_sta_preflight(&attempt)?;
            let may_interrupt_uplink =
                status.association == Some(LegacyStaAssociation::AssociatedRecoverable);
            return Ok(WirelessImpact {
                may_interrupt_uplink,
                credentials_ready: true,
                authorized: !may_interrupt_uplink || self.policy.allow_uplink_change(plan),
            });
        }
        Ok(WirelessImpact {
            may_interrupt_uplink: matches!(plan.role, WifiRole::LegacySta | WifiRole::SoftAp),
            credentials_ready: ready(plan),
            authorized: self.policy.allow_uplink_change(plan),
        })
    }

    fn prepare(
        &self,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
    ) -> io::Result<Arc<dyn WirelessLease>> {
        self.verify_plan(plan)?;
        let sta = self.legacy_sta_consent;
        if !sta.map_or_else(|| ready(plan), |_| ready_legacy_sta(plan)) {
            return Err(Error::status("verify Windows WLAN inputs", 5).into());
        }
        if sta.is_none() && !self.policy.allow_uplink_change(plan) {
            return Err(Error::status("authorize Windows uplink change", 7).into());
        }
        let permit = self.claim()?;
        let driver = self.clone();
        let verify_uplink = sta.is_some()
            || matches!(plan.role, WifiRole::P2pGo | WifiRole::SoftAp)
            || (plan.role == WifiRole::P2pClient && offered_gc(plan));
        let (ready, result) = mpsc::sync_channel(0);
        let loss = LeaseLoss::default();
        let worker = thread::Builder::new().name("windows-wlan".into()).spawn({
            let plan = plan.clone();
            let attempt = attempt.clone();
            let loss = loss.clone();
            move || {
                // The adapter lock and WinRT apartment must be released on their owning thread.
                let _permit = permit;
                let mut adapter = driver.api.open(&driver.adapter, &driver.sta_status)?;
                let fields = driver.start(&mut *adapter, &attempt, &plan)?;
                drop(plan);
                let established = attempt.check();
                drop(attempt);
                let mut health = Ok(());
                if established.is_ok() && ready.send(fields).is_ok() {
                    while !loss.is_lost() {
                        thread::park_timeout(Duration::from_millis(100));
                        if loss.is_lost() {
                            break;
                        }
                        if let Err(error) = adapter.refresh() {
                            if verify_uplink {
                                health = Err(error);
                            }
                            break;
                        }
                    }
                }
                loss.mark_lost();
                if sta.is_some() {
                    driver.sta_status.uncertain();
                }
                match adapter.release() {
                    Err(Error::Status { code: 12 | 21, .. }) => adapter.release()?,
                    other => other?,
                }
                established?;
                // A peer can remove its group before our final close. The loss
                // notification above still ends the data path. For strict STA,
                // report cleanup separately, only after successful native release
                // and evidence matching the original association.
                if sta.is_some()
                    && matches!(health, Err(Error::Status { code: 20, .. }))
                    && driver
                        .sta_status
                        .get()
                        .cleanup_outcome(true, true)
                        .is_clean()
                {
                    return Ok(());
                }
                health
            }
        })?;
        let connection = Arc::new(Connection {
            id: attempt.request_id(),
            loss,
            worker: Mutex::new(Some(worker)),
        });
        let lease = (|| {
            let fields = result.recv().map_err(|_| worker_failed())?;
            attempt.check()?;
            let lease = self.lease(plan, &fields, connection.clone(), sta.is_some())?;
            attempt.check()?;
            Ok::<_, Error>(lease)
        })();
        match lease {
            Ok(lease) => Ok(Arc::new(lease)),
            Err(error) => {
                connection.close()?;
                Err(error.into())
            }
        }
    }
}

struct Permit(Arc<AtomicBool>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(crate) struct Connection {
    pub(crate) loss: LeaseLoss,
    pub(crate) id: u64,
    worker: Mutex<Option<thread::JoinHandle<Result<(), Error>>>>,
}

fn worker_failed() -> Error {
    Error::status("Windows adapter thread exited", 13)
}

impl Connection {
    pub(crate) fn close(&self) -> Result<(), Error> {
        let mut worker = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.loss.mark_lost();
        if let Some(owner) = worker.take() {
            owner.thread().unpark();
            owner.join().map_err(|_| worker_failed())??;
        }
        Ok(())
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

pub(crate) struct Operation<'a> {
    attempt: &'a WirelessAttempt,
    policy: &'a dyn WirelessPolicy,
    target: Option<String>,
    devices: Vec<DiscoveredP2pDevice>,
}

impl<'a> Operation<'a> {
    pub(crate) fn new(
        attempt: &'a WirelessAttempt,
        policy: &'a dyn WirelessPolicy,
        target: Option<String>,
    ) -> Self {
        Self {
            attempt,
            policy,
            target,
            devices: Vec::new(),
        }
    }
    pub(crate) fn check(&self) -> Result<(), Error> {
        self.attempt.check().map_err(Into::into)
    }
    pub(crate) fn found(&mut self, fields: &Fields) -> Result<(), Error> {
        self.check()?;
        let endpoint = fields.aep.text()?;
        if endpoint.is_empty() {
            return Err(Error::status("empty Windows association endpoint", 3));
        }
        let name = fields.name.text()?;
        if let Some(existing) = self.devices.iter_mut().find(|d| d.endpoint == endpoint) {
            name.clone_into(&mut existing.name);
        } else {
            self.devices.push(DiscoveredP2pDevice {
                endpoint: endpoint.to_owned(),
                name: name.to_owned(),
            });
        }
        Ok(())
    }
    pub(crate) fn pair(&self, fields: &Fields) -> Result<Buffer<8>, Error> {
        self.check()?;
        let denied = || Error::status("authorize Windows pairing", 7);
        let endpoint = fields.aep.text()?;
        if self.target.as_deref() != Some(endpoint) {
            return Err(Error::status("validate Windows pairing endpoint", 9));
        }
        let valid_pin = |p: &[u8]| (4..=8).contains(&p.len()) && p.iter().all(u8::is_ascii_digit);
        let kind = match fields.pair_kind {
            1 if fields.pin.is_empty() => PairingKind::Confirm,
            2 if valid_pin(fields.pin.bytes()?) => PairingKind::DisplayPin,
            3 if fields.pin.is_empty() => PairingKind::ProvidePin,
            _ => return Err(denied()),
        };
        let answer = self.policy.pair(PairingPrompt {
            endpoint,
            kind,
            displayed_pin: (kind == PairingKind::DisplayPin).then_some(fields.pin.text()?),
            remaining: self
                .attempt
                .deadline()
                .saturating_duration_since(Instant::now()),
        });
        let result = match answer {
            PairingResponse::Accept if kind != PairingKind::ProvidePin => Buffer::default(),
            PairingResponse::ProvidePin(pin) => {
                let pin = zeroize::Zeroizing::new(pin.into_bytes());
                if kind != PairingKind::ProvidePin || !valid_pin(&pin) {
                    return Err(denied());
                }
                Buffer::new(&pin)?
            }
            _ => return Err(denied()),
        };
        self.check()?;
        Ok(result)
    }
}

fn require_modes(adapter: &mut dyn Adapter, required: u32) -> Result<(), Error> {
    if adapter.capabilities()? & required != required {
        return Err(Error::status("select supported Windows WLAN mode", 2));
    }
    Ok(())
}

fn ready(plan: &WirelessPlan) -> bool {
    match plan.role {
        WifiRole::LegacySta => {
            plan.ssid
                .as_ref()
                .is_some_and(|v| (1..=32).contains(&v.len()))
                && plan.passphrase.as_ref().is_some_and(|v| {
                    (8..=63).contains(&v.len()) && v.iter().all(|c| (32..=126).contains(c))
                })
        }
        WifiRole::P2pClient => {
            let valid_target = |v: &str| (1..=1024).contains(&v.len()) && !v.contains('\0');
            if offered_gc(plan) {
                plan.target.as_deref().is_none_or(valid_target) && valid_group(plan)
            } else {
                plan.target.as_deref().is_some_and(valid_target)
            }
        }
        WifiRole::SoftAp | WifiRole::P2pGo => true,
    }
}

fn ready_legacy_sta(plan: &WirelessPlan) -> bool {
    plan.role == WifiRole::LegacySta && ready(plan) && plan.target.is_none() && valid_group(plan)
}

fn valid_group(plan: &WirelessPlan) -> bool {
    plan.ssid
        .as_deref()
        .is_some_and(|ssid| (9..=32).contains(&ssid.len()) && ssid.starts_with(b"DIRECT-"))
        && matches!(plan.remote, Some(std::net::IpAddr::V4(ip)) if usable(ip.into()) && !ip.is_link_local())
        && plan
            .frequency_mhz
            .is_some_and(crate::wfd::valid_group_frequency)
}

fn offered_gc(plan: &WirelessPlan) -> bool {
    plan.ssid.is_some() || plan.frequency_mhz.is_some()
}

fn remaining(attempt: &WirelessAttempt) -> Result<Fields, Error> {
    Ok(Fields {
        remaining_ms: remaining_ms(attempt)?,
        ..Fields::default()
    })
}

fn remaining_ms(attempt: &WirelessAttempt) -> Result<u32, Error> {
    attempt.check()?;
    let millis = attempt
        .deadline()
        .saturating_duration_since(std::time::Instant::now())
        .as_millis()
        .clamp(1, 60_000);
    Ok(u32::try_from(millis).expect("bounded Windows WLAN deadline"))
}
