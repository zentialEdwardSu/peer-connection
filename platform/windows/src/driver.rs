use crate::{
    Error,
    network::{Interface, Lease, Network, address, usable},
    session::{Reply, Session, WfdApi},
    wire::{Fields, Frame, Kind, Tag},
};
use peer_platform::{
    WifiCapabilities, WifiCredentials, WifiRole, WirelessAttempt, WirelessDriver, WirelessImpact,
    WirelessLease, WirelessPlan,
};
use std::{
    io,
    sync::{Arc, Mutex, MutexGuard, TryLockError},
    thread,
    time::Duration,
};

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
    /// and domain 5 identifies an endpoint validation failure.
    pub native: Option<(u64, u64)>,
}

impl WindowsWireless {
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
        let mut slot = self.session_slot(attempt)?;
        if slot
            .as_ref()
            .is_some_and(|session| session.has_live_lease())
        {
            return Err(
                Error::status("discover Windows Wi-Fi Direct while a lease is active", 12).into(),
            );
        }
        let session = match &mut *slot {
            Some(session) => session,
            slot @ None => slot.insert(Arc::new(Session::open(self.api.clone(), &self.adapter)?)),
        };
        session.quiesce(&|| attempt.check())?;
        let caps = session.control(Kind::Query, attempt.generation(), &|| attempt.check())?;
        if caps.event.number(Tag::Modes)? & mode(WifiRole::P2pClient).mask == 0 {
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
        })
    }

    fn verify_plan(&self, plan: &WirelessPlan) -> io::Result<()> {
        if !self.verified_modes.contains(&plan.role) || plan.band.is_some() {
            return Err(Error::status("select host-verified Windows WLAN mode", 2).into());
        }
        Ok(())
    }

    fn session_slot(
        &self,
        attempt: &WirelessAttempt,
    ) -> io::Result<MutexGuard<'_, Option<Arc<Session>>>> {
        loop {
            attempt.check()?;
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
        let caps = session.control(Kind::Query, generation, &check)?;
        if caps.event.number(Tag::Modes)? & selected.mask == 0 {
            return Err(Error::status("select supported Windows WLAN mode", 2));
        }
        if !self.policy.allow_uplink_change(plan) {
            return Err(Error::status("authorize Windows uplink change", 7));
        }
        let mut fields = join_fields(attempt, plan, selected.kind)?;
        if selected.kind == Kind::JoinGc && self.policy.use_system_pairing() {
            fields.insert(Tag::SystemPairing, vec![1]);
        }
        let reply = session.request(selected.kind, generation, fields, &check, |event, id| {
            self.pair(session, attempt, plan, event, id)
        })?;
        self.lease(plan, reply, session.clone())
    }

    fn pair(
        &self,
        session: &Session,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
        frame: &Frame,
        id: u64,
    ) -> Result<(), Error> {
        let denied = || Error::status("validate Windows pairing endpoint", 9);
        let endpoint = str::from_utf8(frame.get(Tag::Aep)?).map_err(|_| denied())?;
        if plan.role != WifiRole::P2pClient || plan.target.as_deref() != Some(endpoint) {
            return Err(denied());
        }
        let kind = match frame.number(Tag::PairKind)? {
            1 => PairingKind::Confirm,
            2 => PairingKind::DisplayPin,
            3 => PairingKind::ProvidePin,
            _ => return Err(denied()),
        };
        let displayed_pin = frame
            .fields
            .get(&Tag::Pin)
            .map(|bytes| str::from_utf8(bytes))
            .transpose()
            .map_err(|_| denied())?;
        let answer = self.policy.pair(PairingPrompt {
            endpoint,
            kind,
            displayed_pin,
            remaining: attempt
                .deadline()
                .saturating_duration_since(std::time::Instant::now()),
        });
        let mut fields = Fields::from([
            (Tag::Consent, vec![0]),
            (Tag::Target, id.to_le_bytes().to_vec()),
        ]);
        match answer {
            PairingResponse::Accept if kind != PairingKind::ProvidePin => {
                fields.insert(Tag::Consent, vec![1]);
            }
            PairingResponse::ProvidePin(pin) => {
                let mut pin = pin.into_bytes();
                if kind == PairingKind::ProvidePin
                    && (4..=8).contains(&pin.len())
                    && pin.iter().all(u8::is_ascii_digit)
                {
                    fields.insert(Tag::Consent, vec![1]);
                    fields.insert(Tag::Pin, pin);
                } else {
                    crate::wipe(&mut pin);
                }
            }
            _ => {}
        }
        session.request(
            Kind::Answer,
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
    ) -> Result<Lease, Error> {
        let invalid = || Error::status("validate Windows WLAN lease", 26);
        let token = reply.lease.ok_or_else(invalid)?;
        let interface = Interface::parse(&reply.event)?;
        let remote = if plan.role == WifiRole::P2pClient {
            let remote = address(reply.event.get(Tag::Remote)?)?;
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
            Some(WifiCredentials {
                ssid: reply.event.get(Tag::Ssid)?.to_vec(),
                passphrase: reply.event.get(Tag::Pass)?.to_vec(),
            })
        } else {
            None
        };
        let lease = Lease {
            role: plan.role,
            network: self.network.clone(),
            interface,
            remote,
            token,
            credentials: Mutex::new(credentials),
            session: Mutex::new(Some(session)),
        };
        lease.check()?;
        Ok(lease)
    }
}

impl WirelessDriver for WindowsWireless {
    fn capabilities(&self) -> WifiCapabilities {
        WifiCapabilities {
            roles: self.verified_modes.clone(),
            can_discover_p2p: self.verified_modes.contains(&WifiRole::P2pClient),
            ..WifiCapabilities::default()
        }
    }

    fn preflight(&self, plan: &WirelessPlan) -> io::Result<WirelessImpact> {
        self.verify_plan(plan)?;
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
        if !ready(plan) {
            return Err(Error::status("verify Windows WLAN inputs", 5).into());
        }
        if !self.policy.allow_uplink_change(plan) {
            return Err(Error::status("authorize Windows uplink change", 7).into());
        }
        let mut slot = self.session_slot(attempt)?;
        if slot
            .as_ref()
            .is_some_and(|session| session.has_live_lease())
        {
            return Err(Error::status("prepare Windows WLAN while a lease is active", 12).into());
        }

        if slot.is_none() {
            *slot = Some(Arc::new(Session::open(self.api.clone(), &self.adapter)?));
        }
        let session = slot.as_ref().expect("session opened");
        attempt.authorize_side_effect()?;
        let recovery = if matches!(plan.role, WifiRole::P2pClient | WifiRole::P2pGo) {
            session.quiesce(&|| attempt.check())
        } else {
            session.recover(attempt.generation(), &|| attempt.check())
        };
        let result = recovery
            .and_then(|()| self.prepare_on(session, attempt, plan, mode(plan.role)))
            .and_then(|lease| {
                attempt.check()?;
                Ok(lease)
            });
        match result {
            Ok(lease) => Ok(Arc::new(lease)),
            Err(error) => {
                // Native close cancels ongoing work, releases any group acquired during
                // the cancellation race, and restores the saved WLAN state.
                let cleanup_deadline = std::time::Instant::now() + Duration::from_millis(250);
                let _ = session.quiesce(&|| {
                    if std::time::Instant::now() < cleanup_deadline {
                        Ok(())
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "Windows WLAN teardown",
                        ))
                    }
                });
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

#[derive(Clone, Copy)]
struct Mode {
    kind: Kind,
    mask: u64,
}

fn mode(role: WifiRole) -> Mode {
    let (kind, mask) = match role {
        WifiRole::LegacySta => (Kind::JoinSta, 1),
        WifiRole::SoftAp | WifiRole::P2pGo => (Kind::StartAp, 2),
        WifiRole::P2pClient => (Kind::JoinGc, 4),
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
        WifiRole::P2pClient => plan
            .target
            .as_ref()
            .is_some_and(|v| (1..=1024).contains(&v.len()) && !v.contains('\0')),
        WifiRole::SoftAp | WifiRole::P2pGo => true,
    }
}

fn discover(
    session: &Session,
    attempt: &WirelessAttempt,
) -> Result<Vec<DiscoveredP2pDevice>, Error> {
    let mut devices: Vec<DiscoveredP2pDevice> = Vec::new();
    session.request(
        Kind::FindGc,
        attempt.generation(),
        remaining(attempt)?,
        &|| attempt.check(),
        |event, _| {
            let endpoint = str::from_utf8(event.get(Tag::Aep)?).expect("validated AEP");
            let name = event.fields.get(&Tag::Name).map_or("", |bytes| {
                str::from_utf8(bytes).expect("validated device name")
            });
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
    Ok(Fields::from([(
        Tag::Remaining,
        millis.to_le_bytes().to_vec(),
    )]))
}

fn join_fields(
    attempt: &WirelessAttempt,
    plan: &WirelessPlan,
    kind: Kind,
) -> Result<Fields, Error> {
    let mut fields = remaining(attempt)?;
    fields.insert(Tag::Consent, vec![1]);
    match kind {
        Kind::JoinSta => {
            fields.insert(
                Tag::Ssid,
                plan.ssid.clone().expect("validated station SSID"),
            );
            fields.insert(
                Tag::Pass,
                plan.passphrase
                    .clone()
                    .expect("validated station passphrase"),
            );
        }
        Kind::JoinGc => {
            fields.insert(
                Tag::Aep,
                plan.target
                    .as_deref()
                    .expect("validated Windows Wi-Fi Direct endpoint")
                    .as_bytes()
                    .to_vec(),
            );
        }
        _ => {}
    }
    Ok(fields)
}
