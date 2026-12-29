use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    process::{Command, Stdio},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use peer_platform::{
    LocalInterfaceLease, PathKind, WifiCapabilities, WirelessAttempt, WirelessDriver,
    WirelessImpact, WirelessLease, WirelessPlan,
};
use peer_platform_linux::{
    BoundInterface, Ipv4Gateway, Ipv4GatewayProbe, default_ipv4_gateway, default_ipv4_gateway_for,
    interfaces,
};
use peer_proto::bootstrap::WifiBand;
use rustix::time;

use crate::KindleGroupDriver;

const WLAN: &str = "wlan0";
const PROBE_INTERVAL: Duration = Duration::from_secs(1);
const FRESH_MICROS: u64 = 3_000_000;

/// The selected IPv4 address and prefix of the stock Kindle WLAN interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KindleWlanAddress {
    /// IPv4 source assigned to the stock WLAN.
    pub source: Ipv4Addr,
    /// Prefix of the assigned source address.
    pub prefix: u8,
    index: u32,
}

impl KindleWlanAddress {
    /// Capture the stock WLAN address before starting discovery or a supervised join.
    ///
    /// # Errors
    /// Returns an error if the stock interface has no single usable IPv4 address.
    pub fn current() -> io::Result<Self> {
        let interface = interfaces()?
            .into_iter()
            .find(|i| i.name == WLAN && i.is_up && !i.is_loopback)
            .ok_or(io::ErrorKind::NotConnected)?;
        // On Scribe the old DHCP address can outlive the association.
        // Don't bind discovery or start a gateway probe on a dead link.
        if std::fs::read_to_string("/sys/class/net/wlan0/carrier")?.trim() != "1" {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let mut addresses = interface
            .addresses
            .iter()
            .filter_map(|address| match address.ip() {
                IpAddr::V4(ip) if !ip.is_link_local() && !ip.is_unspecified() => Some(ip),
                _ => None,
            });
        let source = addresses.next().ok_or(io::ErrorKind::AddrNotAvailable)?;
        if addresses.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "multiple original WLAN addresses",
            ));
        }
        let prefix = interface.ipv4_prefix_len(source)?;
        Ok(Self {
            source,
            prefix,
            index: interface.index,
        })
    }

    /// Open a LAN lease that binds sockets to the stock interface and selected address.
    ///
    /// # Errors
    /// Rejects a changed WLAN address, prefix, or interface, or reports a lease error.
    pub fn lease(self) -> io::Result<Arc<dyn LocalInterfaceLease>> {
        if Self::current()? != self {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let lease = BoundInterface::open_kind(WLAN, self.source.into(), PathKind::Lan)?
            .require_device_binding();
        if lease.interface_index() != self.index {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(Arc::new(lease))
    }
}

#[derive(Clone, Eq, PartialEq)]
struct Station {
    address: KindleWlanAddress,
    association: String,
    frequency: u32,
    gateway: Option<Ipv4Gateway>,
    effective_default: Option<Ipv4Gateway>,
}

impl Station {
    fn current() -> io::Result<Self> {
        let address = KindleWlanAddress::current()?;
        let link = Command::new("timeout")
            .args(["2", "iw", "dev", WLAN, "link"])
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()?;
        if !link.status.success() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let link = std::str::from_utf8(&link.stdout).map_err(io::Error::other)?;
        let (association, frequency) = association(link).ok_or(io::ErrorKind::NotConnected)?;
        Ok(Self {
            address,
            association: association.to_owned(),
            frequency,
            gateway: default_ipv4_gateway_for(WLAN)?,
            effective_default: default_ipv4_gateway()?,
        })
    }

    fn route_preserved(&self) -> io::Result<bool> {
        Ok(KindleWlanAddress::current()? == self.address
            && default_ipv4_gateway_for(WLAN)? == self.gateway
            && default_ipv4_gateway()? == self.effective_default)
    }
}

fn association(link: &str) -> Option<(&str, u32)> {
    let id = link.lines().find_map(|line| {
        line.strip_prefix("Connected to ")?
            .split_ascii_whitespace()
            .next()
    })?;
    let freq = link
        .lines()
        .find_map(|line| line.trim().strip_prefix("freq:")?.trim().parse().ok())?;
    (id.len() == 17 && WifiBand::from_frequency_mhz(freq).is_some()).then_some((id, freq))
}

/// A single Wi-Fi Direct join that supervises the continued use of the stock WLAN.
///
/// Same-channel operations rely on the Kindle group supervisor. A cross-channel join
/// additionally requires an active, interface-bound heartbeat on the original gateway.
pub struct SupervisedKindleGroupDriver {
    original: Station,
    selected: OnceLock<Result<(u32, KindleGroupDriver), io::ErrorKind>>,
    cancelled: Box<dyn Fn() -> bool + Send + Sync>,
}

impl SupervisedKindleGroupDriver {
    /// Frequency of the original WLAN captured for this attempt. The driver
    /// checks the same association again before authorizing the actual join.
    #[must_use]
    pub const fn uplink_frequency_mhz(&self) -> u32 {
        self.original.frequency
    }

    /// Capture the WLAN association and route selected for this join attempt.
    ///
    /// The cancellation check must return promptly. It is checked while establishing
    /// the heartbeat when a join requires a different channel.
    ///
    /// # Errors
    /// Rejects an unavailable association or a change from the selected WLAN address.
    pub fn new(
        original: KindleWlanAddress,
        cancelled: impl Fn() -> bool + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let station = Station::current()?;
        if station.address != original {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(Self {
            original: station,
            selected: OnceLock::new(),
            cancelled: Box::new(cancelled),
        })
    }

    fn driver(&self, plan: &WirelessPlan) -> io::Result<&KindleGroupDriver> {
        let frequency = plan.frequency_mhz.ok_or(io::ErrorKind::InvalidInput)?;
        if Station::current()? != self.original || (self.cancelled)() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let (chosen, driver) = self
            .selected
            .get_or_init(|| {
                let driver = KindleGroupDriver::default();
                if frequency == self.original.frequency {
                    return Ok((frequency, driver));
                }
                let heartbeat = Heartbeat::start(self.original.clone(), &*self.cancelled)
                    .map_err(|error| error.kind())?;
                Ok((
                    frequency,
                    driver.with_original_heartbeat(move || heartbeat.live()),
                ))
            })
            .as_ref()
            .map_err(|&error| io::Error::from(error))?;
        if frequency != *chosen {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(driver)
    }
}

impl WirelessDriver for SupervisedKindleGroupDriver {
    fn capabilities(&self) -> WifiCapabilities {
        KindleGroupDriver::default().capabilities()
    }

    fn preflight(&self, plan: &WirelessPlan) -> io::Result<WirelessImpact> {
        self.driver(plan)?.preflight(plan)
    }

    fn preflight_attempt(
        &self,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
    ) -> io::Result<WirelessImpact> {
        attempt.check()?;
        self.driver(plan)?.preflight_attempt(attempt, plan)
    }

    fn prepare(
        &self,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
    ) -> io::Result<Arc<dyn WirelessLease>> {
        attempt.check()?;
        self.driver(plan)?.prepare(attempt, plan)
    }
}

#[derive(Default)]
struct ProbeState {
    last: AtomicU64,
    stop: AtomicBool,
}

struct Heartbeat {
    state: Arc<ProbeState>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Heartbeat {
    fn start(station: Station, cancelled: &dyn Fn() -> bool) -> io::Result<Self> {
        let gateway = station
            .gateway
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?
            .address;
        let mut probe =
            Ipv4GatewayProbe::open(WLAN, station.address.index, station.address.source, gateway)?;
        let state = Arc::new(ProbeState::default());
        let update = state.clone();
        let (signal, ready) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("peer-kindle-uplink".into())
            .spawn(move || {
                probe_loop(&update, &mut probe, &station, &signal);
                update.last.store(0, Ordering::Release);
            })?;
        let heartbeat = Self {
            state,
            worker: Some(worker),
        };
        let until = Instant::now() + Duration::from_secs(4);
        while !cancelled() && Instant::now() < until {
            match ready.recv_timeout(Duration::from_millis(100)) {
                Ok(()) if heartbeat.live() => return Ok(heartbeat),
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "original WLAN gateway heartbeat unavailable",
        ))
    }

    fn live(&self) -> bool {
        let last = self.state.last.load(Ordering::Acquire);
        last != 0 && boot_micros().saturating_sub(last) < FRESH_MICROS
    }
}

impl Drop for Heartbeat {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

fn boot_micros() -> u64 {
    let now = time::clock_gettime(time::ClockId::Boottime);
    u64::try_from(now.tv_sec)
        .unwrap_or_default()
        .saturating_mul(1_000_000)
        + u64::try_from(now.tv_nsec).unwrap_or_default() / 1_000
}

fn probe_loop(
    state: &ProbeState,
    probe: &mut Ipv4GatewayProbe,
    station: &Station,
    ready: &mpsc::SyncSender<()>,
) {
    let mut replies = 0_u8;
    while !state.stop.load(Ordering::Acquire) && station.route_preserved().unwrap_or(false) {
        let start = Instant::now();
        if probe.send().is_err() {
            break;
        }
        while start.elapsed() < PROBE_INTERVAL && !state.stop.load(Ordering::Acquire) {
            match probe.poll_reply() {
                Ok(true) => {
                    state.last.store(boot_micros(), Ordering::Release);
                    replies = replies.saturating_add(1);
                    if replies == 2 {
                        let _ = ready.try_send(());
                    }
                    thread::park_timeout(PROBE_INTERVAL.saturating_sub(start.elapsed()));
                    break;
                }
                Ok(false) => thread::park_timeout(Duration::from_millis(20)),
                Err(_) => return,
            }
        }
    }
}

#[test]
fn extracts_actual_association_and_rejects_disconnected_wlan() {
    assert_eq!(
        association("Connected to 10:20:30:40:50:60 (on wlan0)\n\tfreq: 5220\n"),
        Some(("10:20:30:40:50:60", 5220))
    );
    assert_eq!(association("Not connected.\n"), None);
}
