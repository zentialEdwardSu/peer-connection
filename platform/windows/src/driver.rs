use crate::{
    Error,
    legacy_sta::{LegacyStaAssociation, LegacyStaStatus, StaStatus},
    network::{Interface, Lease, Network, address, usable},
    session::{Reply, Session, WfdApi},
    wfd::{Buffer, Fields, Frame, Kind},
};
use peer_platform::{
    WifiCapabilities, WifiCredentials, WifiRole, WirelessAttempt, WirelessDriver, WirelessImpact,
    WirelessLease, WirelessPlan,
};
use std::{
    io,
    sync::{Arc, Mutex, MutexGuard, TryLockError},
    thread,
    time::{Duration, Instant},
};

const STRICT_STA_CAPS: u32 = 0x9;
const STA_PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(3);
const STA_CLEANUP_TIMEOUT: Duration = Duration::from_secs(15);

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
pub struct WindowsWireless {
    api: Arc<dyn WfdApi>,
    network: Arc<dyn Network>,
    adapter: [u8; 16],
    verified_modes: Vec<WifiRole>,
    policy: Arc<dyn WirelessPolicy>,
    session: Mutex<Option<Arc<Session>>>,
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

    /// Checks the selected adapter while polling a host cancellation signal.
    ///
    /// # Errors
    /// Returns a preflight error or an interruption when the host signal is set.
    pub fn legacy_sta_preflight_with_cancel(
        &self,
        attempt: &WirelessAttempt,
        cancelled: impl Fn() -> bool,
    ) -> io::Result<LegacyStaStatus> {
        self.legacy_sta_control(attempt, Kind::STA_CHECK, &cancelled)
    }

    /// Recovers any interrupted strict handoff on this explicitly selected adapter.
    ///
    /// # Errors
    /// Fails if recovery cannot run or cannot verify that WLAN state was safely restored.
    pub fn recover_legacy_sta(&self, attempt: &WirelessAttempt) -> io::Result<LegacyStaStatus> {
        self.recover_legacy_sta_with_cancel(attempt, || false)
    }

    /// Recovers the selected adapter while polling a host cancellation signal.
    ///
    /// # Errors
    /// Returns a recovery error or an interruption when the host signal is set.
    pub fn recover_legacy_sta_with_cancel(
        &self,
        attempt: &WirelessAttempt,
        cancelled: impl Fn() -> bool,
    ) -> io::Result<LegacyStaStatus> {
        self.legacy_sta_control(attempt, Kind::RECOVER_STA, &cancelled)
    }

    fn legacy_sta_control(
        &self,
        attempt: &WirelessAttempt,
        kind: Kind,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<LegacyStaStatus> {
        let check = || {
            if cancelled() {
                attempt.cancel();
            }
            attempt.check()
        };
        self.verify_plan(&WirelessPlan::new(WifiRole::LegacySta))?;
        let allow_uplink_change = self
            .legacy_sta_consent
            .ok_or_else(|| Error::status("select strict Windows station handoff", 2))?;
        let mut slot = self.session_slot(&check)?;
        if slot
            .as_ref()
            .is_some_and(|session| session.has_live_lease())
        {
            return Err(Error::status("check or recover WLAN while a lease is active", 12).into());
        }
        let session = self.session(&mut slot)?;
        session.quiesce(&check)?;
        Self::strict_sta_caps(session, attempt.generation(), &check)?;
        let mut fields = Fields::default();
        if kind == Kind::STA_CHECK && allow_uplink_change {
            fields.sta_allow_disruption = 1;
        }
        if kind == Kind::RECOVER_STA {
            check()?;
            attempt.authorize_side_effect()?;
        }
        let result = session.request(kind, attempt.generation(), fields, &check, |_, _| {
            Err(Error::status(
                "receive unexpected WLAN station control progress",
                3,
            ))
        });
        if let Err(error) = result {
            if kind == Kind::RECOVER_STA && quiesce_for(session, STA_CLEANUP_TIMEOUT).is_err() {
                let retiring = slot.take().expect("session opened");
                let _ = retiring.shutdown();
            }
            return Err(error.into());
        }
        let status = self.sta_status.get();
        if kind == Kind::STA_CHECK {
            match status.association {
                Some(LegacyStaAssociation::Idle) => {}
                Some(LegacyStaAssociation::AssociatedRecoverable) if allow_uplink_change => {}
                Some(LegacyStaAssociation::AssociatedRecoverable) => {
                    return Err(Error::status("authorize Windows uplink change", 7).into());
                }
                None => return Err(Error::status("measure Windows WLAN adapter state", 3).into()),
            }
        }
        Ok(status)
    }

    fn strict_sta_caps(
        session: &Session,
        generation: u64,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<(), Error> {
        let caps = session.control(Kind::QUERY, generation, check)?;
        if caps.event.fields.modes & STRICT_STA_CAPS == STRICT_STA_CAPS {
            Ok(())
        } else {
            Err(Error::status("select supported Windows station handoff", 2))
        }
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
        let mut slot = self.session_slot(&|| attempt.check())?;
        if slot
            .as_ref()
            .is_some_and(|session| session.has_live_lease())
        {
            return Err(
                Error::status("discover Windows Wi-Fi Direct while a lease is active", 12).into(),
            );
        }
        let session = self.session(&mut slot)?;
        session.quiesce(&|| attempt.check())?;
        let caps = session.control(Kind::QUERY, attempt.generation(), &|| attempt.check())?;
        if caps.event.fields.modes & mode(WifiRole::P2pClient).mask == 0 {
            return Err(Error::status("select supported Windows Wi-Fi Direct", 2).into());
        }
        Ok(discover(session, attempt)?)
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
            session: Mutex::default(),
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

    fn session<'a>(&self, slot: &'a mut Option<Arc<Session>>) -> Result<&'a Arc<Session>, Error> {
        Ok(match slot {
            Some(session) => session,
            slot @ None => slot.insert(Arc::new(Session::open_tracked(
                self.api.clone(),
                &self.adapter,
                self.sta_status.clone(),
            )?)),
        })
    }

    fn prepare_legacy_sta(
        &self,
        session: &Arc<Session>,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
        allow_uplink_change: bool,
    ) -> Result<Lease, Error> {
        Self::strict_sta_caps(session, attempt.generation(), &|| attempt.check())?;
        let mut fields = group_fields(attempt, plan, None)?;
        fields.consent = 1;
        fields.pass = Buffer::new(
            plan.passphrase
                .as_deref()
                .expect("validated station passphrase"),
        )?;
        // Never widen an idle preflight into permission to break a newly
        // established association. The host may further restrict CLI consent.
        if allow_uplink_change
            && self.sta_status.get().association != Some(LegacyStaAssociation::Idle)
            && self.policy.allow_uplink_change(plan)
        {
            fields.sta_allow_disruption = 1;
        }
        attempt.authorize_side_effect()?;
        let reply = session.request(
            Kind::JOIN_STA,
            attempt.generation(),
            fields,
            &|| attempt.check(),
            |_, _| {
                Err(Error::status(
                    "receive unexpected Windows station join progress",
                    3,
                ))
            },
        )?;
        if !allow_uplink_change && reply.event.fields.uplink_changed() == Some(true) {
            return Err(Error::status("verify Windows uplink preservation", 7));
        }
        self.lease(plan, reply, session.clone(), true)
    }

    fn session_slot(
        &self,
        check: &dyn Fn() -> io::Result<()>,
    ) -> io::Result<MutexGuard<'_, Option<Arc<Session>>>> {
        loop {
            check()?;
            match self.session.try_lock() {
                Ok(slot) => return Ok(slot),
                Err(TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(10)),
                Err(TryLockError::Poisoned(_)) => {
                    return Err(io::Error::other("Windows WFD driver unavailable"));
                }
            }
        }
    }

    fn prepare_on(
        &self,
        session: &Arc<Session>,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
        selected: Mode,
    ) -> Result<Lease, Error> {
        let generation = attempt.generation();
        let check = || attempt.check();
        let caps = session.control(Kind::QUERY, generation, &check)?;
        if caps.event.fields.modes & selected.mask == 0 {
            return Err(Error::status("select supported Windows WLAN mode", 2));
        }
        if !self.policy.allow_uplink_change(plan) {
            return Err(Error::status("authorize Windows uplink change", 7));
        }
        let resolved = if selected.kind == Kind::JOIN_GC && offered_gc(plan) {
            if !self.policy.use_system_pairing() {
                return Err(Error::status(
                    "require Windows system pairing for offered group",
                    7,
                ));
            }
            let target = plan.target.as_deref();
            let fields = group_fields(attempt, plan, target)?;
            let mut endpoint = None;
            session.request(Kind::FIND_GC, generation, fields, &check, |event, _| {
                let value = event.fields.aep.text()?;
                if endpoint.is_some() || target.is_some_and(|target| target != value) {
                    return Err(Error::status("validate selected Windows AEP", 3));
                }
                endpoint = Some(value.to_owned());
                Ok(())
            })?;
            let endpoint = endpoint.ok_or_else(|| Error::status("resolve Windows AEP", 3))?;
            attempt.authorize_side_effect()?;
            Some(endpoint)
        } else {
            None
        };
        let target = resolved.as_deref().or(plan.target.as_deref());
        let mut fields = join_fields(attempt, plan, selected.kind, target)?;
        if selected.kind == Kind::JOIN_GC && self.policy.use_system_pairing() {
            fields.system_pairing = 1;
        }
        let reply = session.request(selected.kind, generation, fields, &check, |event, id| {
            self.pair(session, attempt, target, event, id)
        })?;
        self.lease(plan, reply, session.clone(), false)
    }

    fn pair(
        &self,
        session: &Session,
        attempt: &WirelessAttempt,
        target: Option<&str>,
        frame: &Frame,
        id: u64,
    ) -> Result<(), Error> {
        let denied = || Error::status("validate Windows pairing endpoint", 9);
        let endpoint = frame.fields.aep.text()?;
        if target != Some(endpoint) {
            return Err(denied());
        }
        let kind = match frame.fields.pair_kind {
            1 => PairingKind::Confirm,
            2 => PairingKind::DisplayPin,
            3 => PairingKind::ProvidePin,
            _ => return Err(denied()),
        };
        let displayed_pin = if kind == PairingKind::DisplayPin {
            Some(frame.fields.pin.text()?)
        } else {
            None
        };
        let answer = self.policy.pair(PairingPrompt {
            endpoint,
            kind,
            displayed_pin,
            remaining: attempt
                .deadline()
                .saturating_duration_since(std::time::Instant::now()),
        });
        let mut fields = Fields {
            target: id,
            ..Fields::default()
        };
        match answer {
            PairingResponse::Accept if kind != PairingKind::ProvidePin => {
                fields.consent = 1;
            }
            PairingResponse::ProvidePin(pin) => {
                let pin = zeroize::Zeroizing::new(pin.into_bytes());
                if kind == PairingKind::ProvidePin
                    && (4..=8).contains(&pin.len())
                    && pin.iter().all(u8::is_ascii_digit)
                {
                    fields.consent = 1;
                    fields.pin = Buffer::new(&pin)?;
                }
            }
            _ => {}
        }
        session.request(
            Kind::ANSWER,
            attempt.generation(),
            fields,
            &|| attempt.check(),
            |_, _| Err(denied()),
        )?;
        Ok(())
    }

    fn lease(
        &self,
        plan: &WirelessPlan,
        reply: Reply,
        session: Arc<Session>,
        strict_sta: bool,
    ) -> Result<Lease, Error> {
        let invalid = || Error::status("validate Windows WLAN lease", 26);
        let token = reply.lease.ok_or_else(invalid)?;
        let interface = Interface::parse(&reply.event)?;
        if strict_sta
            && (interface.guid != self.adapter
                || !interface.address.is_ipv4()
                || reply.event.fields.uplink_changed().is_none())
        {
            return Err(invalid());
        }
        let remote = if plan.role == WifiRole::P2pClient || strict_sta {
            let remote = address(reply.event.fields.remote.bytes()?)?;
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
            let ssid = reply.event.fields.ssid.bytes()?;
            let pass = reply.event.fields.pass.bytes()?;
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
        let frequency_mhz =
            (reply.event.fields.frequency_mhz != 0).then_some(reply.event.fields.frequency_mhz);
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
            token,
            credentials: Mutex::new(credentials),
            session: Mutex::new(Some(session)),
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
        let mut slot = self.session_slot(&|| attempt.check())?;
        if slot
            .as_ref()
            .is_some_and(|session| session.has_live_lease())
        {
            return Err(Error::status("prepare Windows WLAN while a lease is active", 12).into());
        }

        let session = self.session(&mut slot)?;
        if sta.is_none() && (plan.role != WifiRole::P2pClient || !offered_gc(plan)) {
            attempt.authorize_side_effect()?;
        }
        let result = if let Some(allow_uplink_change) = sta {
            session
                .quiesce(&|| attempt.check())
                .and_then(|()| self.prepare_legacy_sta(session, attempt, plan, allow_uplink_change))
        } else {
            let recovery = if matches!(plan.role, WifiRole::P2pClient | WifiRole::P2pGo) {
                session.quiesce(&|| attempt.check())
            } else {
                session.recover(attempt.generation(), &|| attempt.check())
            };
            recovery.and_then(|()| self.prepare_on(session, attempt, plan, mode(plan.role)))
        };
        let result = result.and_then(|lease| {
            attempt.check()?;
            Ok(lease)
        });
        match result {
            Ok(lease) => Ok(Arc::new(lease)),
            Err(error) => {
                // Native close cancels ongoing work, releases any group acquired during
                // the cancellation race, and restores the saved WLAN state.
                let budget = if sta.is_some() {
                    STA_CLEANUP_TIMEOUT
                } else {
                    Duration::from_millis(250)
                };
                let _ = quiesce_for(session, budget);
                let retiring = slot.take().expect("session opened");
                match retiring.shutdown() {
                    Ok(()) => Err(error.into()),
                    Err(cleanup) => {
                        let kind = io::Error::from(error.clone()).kind();
                        Err(io::Error::new(
                            kind,
                            format!("{error}. Windows WLAN cleanup failed: {cleanup}"),
                        ))
                    }
                }
            }
        }
    }
}

fn quiesce_for(session: &Session, timeout: Duration) -> Result<(), Error> {
    let deadline = Instant::now() + timeout;
    session.quiesce(&|| {
        if Instant::now() < deadline {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Windows WLAN teardown",
            ))
        }
    })
}

#[derive(Clone, Copy)]
struct Mode {
    kind: Kind,
    mask: u32,
}

fn mode(role: WifiRole) -> Mode {
    let (kind, mask) = match role {
        WifiRole::LegacySta => (Kind::JOIN_STA, 1),
        WifiRole::SoftAp | WifiRole::P2pGo => (Kind::START_AP, 2),
        WifiRole::P2pClient => (Kind::JOIN_GC, 4),
    };
    Mode { kind, mask }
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
                plan.target.as_deref().is_none_or(valid_target)
                    && plan.ssid.as_ref().is_some_and(|ssid| {
                        (9..=32).contains(&ssid.len()) && ssid.starts_with(b"DIRECT-")
                    })
                    && plan.remote.is_some_and(|ip| ip.is_ipv4() && usable(ip))
                    && plan
                        .frequency_mhz
                        .is_some_and(crate::wfd::valid_group_frequency)
            } else {
                plan.target.as_deref().is_some_and(valid_target)
            }
        }
        WifiRole::SoftAp | WifiRole::P2pGo => true,
    }
}

fn ready_legacy_sta(plan: &WirelessPlan) -> bool {
    plan.role == WifiRole::LegacySta
        && ready(plan)
        && plan.target.is_none()
        && plan
            .ssid
            .as_deref()
            .is_some_and(|ssid| ssid.len() >= 9 && ssid.starts_with(b"DIRECT-"))
        && matches!(plan.remote, Some(std::net::IpAddr::V4(ip)) if usable(ip.into()) && !ip.is_link_local())
        && plan
            .frequency_mhz
            .is_some_and(crate::wfd::valid_group_frequency)
}

fn offered_gc(plan: &WirelessPlan) -> bool {
    plan.ssid.is_some() || plan.frequency_mhz.is_some()
}

fn group_fields(
    attempt: &WirelessAttempt,
    plan: &WirelessPlan,
    target: Option<&str>,
) -> Result<Fields, Error> {
    let mut fields = remaining(attempt)?;
    fields.ssid = Buffer::new(plan.ssid.as_deref().expect("validated GO SSID"))?;
    fields.aep = Buffer::new(target.unwrap_or_default().as_bytes())?;
    let Some(std::net::IpAddr::V4(remote)) = plan.remote else {
        unreachable!("validated GO IPv4")
    };
    fields.remote = Buffer::new(&remote.octets())?;
    fields.frequency_mhz = plan.frequency_mhz.expect("validated GO frequency");
    Ok(fields)
}

fn discover(
    session: &Session,
    attempt: &WirelessAttempt,
) -> Result<Vec<DiscoveredP2pDevice>, Error> {
    let mut devices: Vec<DiscoveredP2pDevice> = Vec::new();
    session.request(
        Kind::FIND_GC,
        attempt.generation(),
        remaining(attempt)?,
        &|| attempt.check(),
        |event, _| {
            let endpoint = event.fields.aep.text()?;
            let name = event.fields.name.text()?;
            if let Some(existing) = devices
                .iter_mut()
                .find(|device| device.endpoint == endpoint)
            {
                name.clone_into(&mut existing.name);
            } else {
                devices.push(DiscoveredP2pDevice {
                    endpoint: endpoint.to_owned(),
                    name: name.to_owned(),
                });
            }
            Ok(())
        },
    )?;
    Ok(devices)
}

fn remaining(attempt: &WirelessAttempt) -> Result<Fields, Error> {
    attempt.check()?;
    let millis = attempt
        .deadline()
        .saturating_duration_since(std::time::Instant::now())
        .as_millis()
        .clamp(1, 60_000);
    let millis = u32::try_from(millis).expect("bounded Windows WLAN deadline");
    Ok(Fields {
        remaining_ms: millis,
        ..Fields::default()
    })
}

fn join_fields(
    attempt: &WirelessAttempt,
    plan: &WirelessPlan,
    kind: Kind,
    target: Option<&str>,
) -> Result<Fields, Error> {
    let mut fields = match kind {
        Kind::JOIN_GC if offered_gc(plan) => group_fields(attempt, plan, target)?,
        Kind::JOIN_GC => Fields {
            aep: Buffer::new(target.expect("selected Wi-Fi Direct endpoint").as_bytes())?,
            ..remaining(attempt)?
        },
        Kind::JOIN_STA => Fields {
            ssid: Buffer::new(plan.ssid.as_deref().expect("validated station SSID"))?,
            pass: Buffer::new(
                plan.passphrase
                    .as_deref()
                    .expect("validated station passphrase"),
            )?,
            ..remaining(attempt)?
        },
        _ => remaining(attempt)?,
    };
    fields.consent = 1;
    Ok(fields)
}
