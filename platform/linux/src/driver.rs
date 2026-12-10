use std::{
    fs, io,
    net::{IpAddr, TcpListener, UdpSocket},
    os::unix::net::UnixDatagram,
    path::PathBuf,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use peer_platform::{
    LeaseLoss, Socket, WifiCapabilities, WifiCredentials, WifiRole, WirelessAttempt,
    WirelessDriver, WirelessImpact, WirelessLease, WirelessPlan,
};
use socket2::Type;

use crate::{
    control::{Control, Events, field, invalid_reply, probe_endpoint, valid_mac},
    journal::{Identity, Pending, Store, lock},
    network::{Binding, Interface, interface, source, valid_name},
};

mod transactions;

const POLL: Duration = Duration::from_millis(100);
const MAX_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// Linux supplicant configuration. Mutations require an isolated secondary radio.
#[derive(Clone, Debug)]
pub struct LinuxOptions {
    /// Kernel name of the dedicated interface.
    pub interface: String,
    /// Per-interface Unix datagram endpoint, named after the kernel interface.
    pub control_endpoint: PathBuf,
    /// Stable private directory used for recovery. Parent must already exist.
    pub state_dir: PathBuf,
    /// Upper bound for each control request.
    pub command_timeout: Duration,
    /// Explicit permission to manage the dedicated interface.
    pub allow_mutation: bool,
}

impl LinuxOptions {
    /// Builds read-only options. Use the same state directory across restarts.
    pub fn new(
        interface: impl Into<String>,
        control_endpoint: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            interface: interface.into(),
            control_endpoint: control_endpoint.into(),
            state_dir: state_dir.into(),
            command_timeout: Duration::from_secs(1),
            allow_mutation: false,
        }
    }
}

/// Driver for an isolated supplicant and preconfigured host IP provisioning.
pub struct LinuxDriver {
    options: LinuxOptions,
    control: Control,
}

impl LinuxDriver {
    /// Configures an adapter without issuing control commands.
    ///
    /// An opted-in interface requires a dedicated supplicant instance and
    /// kernel IP provisioning (static addressing or an external network hook).
    /// The supplicant should use `update_config=0` and omit key logging.
    ///
    /// # Errors
    /// Returns an error for malformed options.
    pub fn new(options: LinuxOptions) -> io::Result<Self> {
        if !valid_name(&options.interface)
            || options.command_timeout.is_zero()
            || options.command_timeout > MAX_COMMAND_TIMEOUT
            || options
                .control_endpoint
                .file_name()
                .is_none_or(|name| name != options.interface.as_str())
            || !options.control_endpoint.is_absolute()
            || (options.allow_mutation && !options.state_dir.is_absolute())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Linux wireless options",
            ));
        }
        let control = Control::new(options.control_endpoint.clone(), options.command_timeout);
        Ok(Self { options, control })
    }

    /// Returns cached scan results without triggering a wireless scan.
    ///
    /// # Errors
    /// Returns an error for an unavailable endpoint or malformed response.
    pub fn scan_results(&self) -> io::Result<String> {
        self.read_scan_results(self.control.deadline())
    }

    /// Starts a scan on an opted-in secondary radio and waits for results.
    ///
    /// # Errors
    /// Returns an error on denial, timeout, cancellation or scan failure.
    pub fn scan(&self, attempt: &WirelessAttempt) -> io::Result<String> {
        let (_lock, _, _) = self.exclusive(attempt)?;
        self.scan_on_secondary(attempt)
    }

    fn scan_on_secondary(&self, attempt: &WirelessAttempt) -> io::Result<String> {
        let deadline = attempt.deadline();
        let events = self.control.subscribe(deadline)?;
        attempt.authorize_side_effect()?;
        self.control.ok("SCAN", deadline)?;
        loop {
            let event = next_event(&events, attempt)?;
            if event.starts_with("CTRL-EVENT-SCAN-RESULTS") {
                let results = self.read_scan_results(deadline)?;
                attempt.check()?;
                return Ok(results);
            }
            if event.starts_with("CTRL-EVENT-SCAN-FAILED") {
                return Err(io::Error::other("supplicant scan failed"));
            }
        }
    }

    fn read_scan_results(&self, deadline: Instant) -> io::Result<String> {
        let reply = self.control.query("SCAN_RESULTS", deadline)?;
        if !reply.starts_with("bssid / frequency / signal level / flags / ssid") {
            return Err(invalid_reply());
        }
        Ok(reply.to_string())
    }

    /// Discovers P2P peers for at most the given interval on the secondary radio.
    ///
    /// # Errors
    /// Returns an error on unsupported P2P, denial, timeout or cleanup failure.
    pub fn discover_p2p(
        &self,
        attempt: &WirelessAttempt,
        duration: Duration,
    ) -> io::Result<Vec<String>> {
        let deadline = attempt.deadline();
        let (guard, identity, store) = self.exclusive(attempt)?;
        if !self.probe_p2p(deadline)? {
            return Err(unsupported());
        }
        let end = Instant::now()
            .checked_add(duration)
            .filter(|end| *end < deadline && !duration.is_zero())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid P2P discovery duration",
                )
            })?;
        let pending = Pending::Discovery;
        self.idle_status(deadline)?;
        attempt.authorize_side_effect()?;
        let transaction = self.transaction(guard, identity, store, &pending)?;
        let result = (|| {
            attempt.check()?;
            let seconds = duration
                .as_secs()
                .saturating_add(u64::from(duration.subsec_nanos() > 0));
            self.control.ok(&format!("P2P_FIND {seconds}"), deadline)?;
            while Instant::now() < end {
                attempt.check()?;
                thread::sleep(end.saturating_duration_since(Instant::now()).min(POLL));
            }
            let peers = self.p2p_peers(attempt)?;
            attempt.check()?;
            Ok(peers)
        })();
        finish(result, transaction)
    }

    /// Recovers a transaction left by another process using the same options.
    ///
    /// # Errors
    /// Returns an error when recovery would be ambiguous or the interface is in use.
    pub fn recover(&self) -> io::Result<()> {
        let interface = self.recovery_interface()?;
        let _lock = lock(interface.index)?;
        let identity = Identity::new(interface.index, &self.control.endpoint)?;
        let store = Store::open(&self.options.state_dir, &self.options.interface)?;
        self.recover_store(&store, &identity)
    }

    fn exclusive(&self, attempt: &WirelessAttempt) -> io::Result<(UnixDatagram, Identity, Store)> {
        attempt.check()?;
        let interface = self.recovery_interface()?;
        let lock = lock(interface.index)?;
        let identity = Identity::new(interface.index, &self.control.endpoint)?;
        let store = Store::open(&self.options.state_dir, &self.options.interface)?;
        attempt.check()?;
        self.recover_store(&store, &identity)?;
        self.idle_status(attempt.deadline())?;
        if self.guard_interface()?.index != interface.index {
            return Err(denied());
        }
        attempt.check()?;
        Ok((lock, identity, store))
    }

    fn recover_store(&self, store: &Store, identity: &Identity) -> io::Result<()> {
        if let Some((recorded, pending)) = store.read()? {
            if recorded.same_boot(identity) {
                if recorded != *identity {
                    return Err(io::Error::other(
                        "supplicant changed while recovery was pending",
                    ));
                }
                self.cleanup(&pending)?;
            }
            store.clear()?;
        }
        Ok(())
    }

    fn recovery_interface(&self) -> io::Result<Interface> {
        let name = &self.options.interface;
        if !self.options.allow_mutation || name == "wlan0" {
            return Err(denied());
        }
        interface(name)
    }

    fn guard_interface(&self) -> io::Result<Interface> {
        let interface = self.recovery_interface()?;
        let name = &interface.name;
        if !interface.is_up || interface.is_loopback || has_default_route(name)? {
            return Err(denied());
        }
        let path = PathBuf::from("/sys/class/net").join(name);
        let phy = path.join("phy80211").canonicalize()?;
        // Protect an active interface on the same physical radio, including
        // wpa_supplicant builds that share channel state across virtual devices.
        for sibling in crate::interfaces()? {
            if sibling.index != interface.index
                && sibling.is_up
                && PathBuf::from("/sys/class/net")
                    .join(&sibling.name)
                    .join("phy80211")
                    .canonicalize()
                    .is_ok_and(|other| other == phy)
            {
                return Err(denied());
            }
        }
        Ok(interface)
    }

    fn idle_status(&self, deadline: Instant) -> io::Result<bool> {
        self.validate_control_target(deadline)?;
        if !self.group_names(deadline)?.is_empty() {
            return Err(denied());
        }
        let status = self.control.query("STATUS", deadline)?;
        if field(&status, "mode").is_some() {
            return Err(denied());
        }
        match field(&status, "wpa_state") {
            Some("DISCONNECTED") => Ok(true),
            Some("INACTIVE") => Ok(false),
            _ => Err(denied()),
        }
    }

    fn validate_control_target(&self, deadline: Instant) -> io::Result<()> {
        let status = self.control.query("STATUS", deadline)?;
        let path = PathBuf::from("/sys/class/net")
            .join(&self.options.interface)
            .join("address");
        let expected = fs::read_to_string(path)?;
        if !field(&status, "address")
            .is_some_and(|value| value.eq_ignore_ascii_case(expected.trim()))
        {
            return Err(denied());
        }
        Ok(())
    }

    fn transaction(
        &self,
        guard: UnixDatagram,
        identity: Identity,
        store: Store,
        pending: &Pending,
    ) -> io::Result<Transaction> {
        if Identity::new(identity.index(), &self.control.endpoint)? != identity {
            return Err(denied());
        }
        store.write(&identity, pending)?;
        Ok(Transaction {
            driver: Self {
                options: self.options.clone(),
                control: self.control.clone(),
            },
            identity,
            store,
            guard: Some(guard),
        })
    }

    fn probe_p2p(&self, deadline: Instant) -> io::Result<bool> {
        let timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(self.options.command_timeout);
        Ok(probe_endpoint(&self.control.endpoint, timeout)?.p2p_supported)
    }
}

fn has_default_route(name: &str) -> io::Result<bool> {
    let ipv4 = fs::read_to_string("/proc/net/route")?;
    let ipv6 = match fs::read_to_string("/proc/net/ipv6_route") {
        Ok(routes) => routes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error),
    };
    Ok(ipv4.lines().skip(1).any(|line| {
        let mut fields = line.split_whitespace();
        fields.next() == Some(name) && fields.next() == Some("00000000")
    }) || ipv6.lines().any(|line| {
        let mut fields = line.split_whitespace();
        fields.next() == Some("00000000000000000000000000000000")
            && fields.next() == Some("00")
            && fields.last() == Some(name)
    }))
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "wireless mutation requires a dedicated idle secondary radio",
    )
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "wireless operation is unavailable on this supplicant",
    )
}

impl WirelessDriver for LinuxDriver {
    fn capabilities(&self) -> WifiCapabilities {
        if self.guard_interface().is_err() {
            return WifiCapabilities::default();
        }
        let deadline = self.control.deadline();
        if self.idle_status(deadline).is_err() {
            return WifiCapabilities::default();
        }
        let p2p = self.probe_p2p(deadline).unwrap_or(false);
        let mut roles = vec![WifiRole::LegacySta];
        if p2p {
            roles.extend([WifiRole::P2pGo, WifiRole::P2pClient]);
        }
        WifiCapabilities {
            roles,
            can_keep_uplink: true,
            can_discover_p2p: p2p,
            ..WifiCapabilities::default()
        }
    }

    fn preflight(&self, plan: &WirelessPlan) -> io::Result<WirelessImpact> {
        let credentials_ready = validate_plan(plan).is_ok();
        let capabilities = self.capabilities();
        Ok(WirelessImpact {
            may_interrupt_uplink: false,
            credentials_ready,
            authorized: credentials_ready && capabilities.roles.contains(&plan.role),
        })
    }

    fn prepare(
        &self,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
    ) -> io::Result<Arc<dyn WirelessLease>> {
        validate_plan(plan)?;
        let (guard, identity, store) = self.exclusive(attempt)?;
        let lease = match plan.role {
            WifiRole::LegacySta => self.join_sta(attempt, plan, guard, identity, store)?,
            WifiRole::P2pGo | WifiRole::P2pClient => {
                self.join_group(attempt, plan, guard, identity, store)?
            }
            WifiRole::SoftAp => return Err(unsupported()),
        };
        Ok(lease)
    }
}

fn validate_plan(plan: &WirelessPlan) -> io::Result<()> {
    if plan.band.is_some() {
        return Err(unsupported());
    }
    let valid = match plan.role {
        WifiRole::LegacySta => {
            plan.target.as_deref().is_none_or(valid_mac)
                && plan
                    .ssid
                    .as_ref()
                    .is_some_and(|ssid| (1..=32).contains(&ssid.len()))
                && plan.passphrase.as_ref().is_none_or(|password| {
                    ((8..=63).contains(&password.len())
                        && password.iter().all(|byte| (32..=126).contains(byte)))
                        || (password.len() == 64 && password.iter().all(u8::is_ascii_hexdigit))
                })
        }
        WifiRole::P2pClient => {
            plan.target.as_deref().is_some_and(valid_mac)
                && plan
                    .passphrase
                    .as_ref()
                    .is_some_and(|pin| pin.len() == 8 && pin.iter().all(u8::is_ascii_digit))
        }
        WifiRole::P2pGo => true,
        WifiRole::SoftAp => return Err(unsupported()),
    };
    if valid {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid wireless plan or credentials",
        ))
    }
}

fn next_event(
    events: &Events,
    attempt: &WirelessAttempt,
) -> io::Result<zeroize::Zeroizing<String>> {
    loop {
        attempt.check()?;
        let deadline = attempt.deadline().min(Instant::now() + POLL);
        match events.next(deadline) {
            Err(error) if error.kind() == io::ErrorKind::TimedOut => (),
            result => return result,
        }
    }
}

struct Transaction {
    driver: LinuxDriver,
    identity: Identity,
    store: Store,
    guard: Option<UnixDatagram>,
}

impl Transaction {
    fn save(&self, pending: &Pending) -> io::Result<()> {
        self.store.write(&self.identity, pending)
    }

    fn restore(&mut self) -> io::Result<()> {
        if self.guard.is_none() {
            return Ok(());
        }
        let identity = Identity::new(self.identity.index(), &self.driver.control.endpoint)?;
        if self.identity != identity {
            return Err(io::Error::other("supplicant identity changed"));
        }
        self.driver.recover_store(&self.store, &self.identity)?;
        self.guard.take();
        Ok(())
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

fn finish<T>(result: io::Result<T>, mut transaction: Transaction) -> io::Result<T> {
    transaction.restore()?;
    result
}

struct Lease {
    binding: Binding,
    role: WifiRole,
    loss: LeaseLoss,
    station_id: Option<u32>,
    group_control: Option<Control>,
    credentials: Option<WifiCredentials>,
    transaction: Mutex<Transaction>,
}

impl Lease {
    fn new(
        binding: Binding,
        role: WifiRole,
        station_id: Option<u32>,
        group_control: Option<Control>,
        credentials: Option<WifiCredentials>,
        transaction: Transaction,
    ) -> io::Result<Arc<Self>> {
        let lease = Arc::new(Self {
            binding,
            role,
            loss: LeaseLoss::default(),
            station_id,
            group_control,
            credentials,
            transaction: Mutex::new(transaction),
        });
        let weak = Arc::downgrade(&lease);
        thread::Builder::new()
            .name("peer-linux-wireless".into())
            .spawn(move || {
                loop {
                    thread::sleep(POLL);
                    let Some(lease) = weak.upgrade() else { break };
                    if lease.loss.is_lost() {
                        break;
                    }
                    let transaction = lease
                        .transaction
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !lease.live(&transaction) {
                        lease.loss.mark_lost();
                        break;
                    }
                }
            })?;
        Ok(lease)
    }

    fn live(&self, transaction: &Transaction) -> bool {
        if !self.binding.present().unwrap_or(false) {
            return false;
        }
        if !Identity::new(
            transaction.identity.index(),
            &transaction.driver.control.endpoint,
        )
        .is_ok_and(|identity| identity == transaction.identity)
        {
            return false;
        }
        let control = self
            .group_control
            .as_ref()
            .unwrap_or(&transaction.driver.control);
        match control.query("STATUS", control.deadline()) {
            Ok(status) => {
                field(&status, "wpa_state") == Some("COMPLETED")
                    && self.station_id.is_none_or(|id| {
                        field(&status, "id").and_then(|id| id.parse::<u32>().ok()) == Some(id)
                    })
            }
            Err(_) => false,
        }
    }

    fn socket(&self, kind: Type, port: u16) -> io::Result<Socket> {
        let _transaction = self
            .transaction
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.loss.is_lost() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "wireless lease is lost",
            ));
        }
        let result = self.binding.socket(kind, port);
        if !self.binding.present().unwrap_or(false) {
            self.loss.mark_lost();
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "wireless lease interface or address disappeared",
            ));
        }
        result
    }
}

impl WirelessLease for Lease {
    fn credentials(&self) -> Option<WifiCredentials> {
        self.credentials
            .as_ref()
            .filter(|_| !self.loss.is_lost())
            .map(|credentials| WifiCredentials {
                ssid: credentials.ssid.clone(),
                passphrase: credentials.passphrase.clone(),
            })
    }
    fn role(&self) -> WifiRole {
        self.role
    }
    fn local_addr(&self) -> IpAddr {
        self.binding.source.ip()
    }
    fn interface_index(&self) -> u32 {
        self.binding.index
    }
    fn loss(&self) -> &LeaseLoss {
        &self.loss
    }
    fn tcp_socket(&self) -> io::Result<Socket> {
        self.socket(Type::STREAM, 0)
    }
    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        let socket = self.socket(Type::STREAM, port)?;
        socket.listen(128)?;
        Ok(socket.into())
    }
    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        Ok(self.socket(Type::DGRAM, port)?.into())
    }
    fn close(&self) -> io::Result<()> {
        self.loss.mark_lost();
        self.transaction
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .restore()
    }
}

fn wait_binding(
    control: &Control,
    name: &str,
    remote: Option<IpAddr>,
    id: Option<u32>,
    attempt: &WirelessAttempt,
) -> io::Result<Binding> {
    loop {
        attempt.check()?;
        let status = control.query("STATUS", attempt.deadline())?;
        if field(&status, "wpa_state") == Some("COMPLETED")
            && id.is_none_or(|id| {
                field(&status, "id").and_then(|id| id.parse::<u32>().ok()) == Some(id)
            })
        {
            let interface = interface(name)?;
            if let Some(source) = source(&interface, remote) {
                attempt.check()?;
                return Ok(Binding {
                    name: interface.name,
                    index: interface.index,
                    source,
                });
            }
        }
        thread::sleep(
            attempt
                .deadline()
                .saturating_duration_since(Instant::now())
                .min(POLL),
        );
    }
}

#[cfg(test)]
mod tests;
