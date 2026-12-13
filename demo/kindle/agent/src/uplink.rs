use std::{
    io,
    mem::{MaybeUninit, size_of},
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    os::fd::{AsRawFd, OwnedFd},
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
    PathKind, WifiCapabilities, WirelessAttempt, WirelessDriver, WirelessImpact, WirelessLease,
    WirelessPlan,
};
use peer_platform_kindle::KindleGroupDriver;
use peer_platform_linux::{
    BoundInterface, Ipv4Gateway, default_ipv4_gateway, default_ipv4_gateway_for, interfaces,
};
use rustix::{net, time};

const WLAN: &str = "wlan0";
const PROBE_INTERVAL: Duration = Duration::from_secs(1);
const FRESH_MICROS: u64 = 3_000_000;
const ECHO_LEN: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Address {
    pub source: Ipv4Addr,
    pub prefix: u8,
    index: u32,
}

impl Address {
    pub fn current() -> io::Result<Self> {
        let interface = interfaces()?
            .into_iter()
            .find(|i| i.name == WLAN && i.is_up && !i.is_loopback)
            .ok_or(io::ErrorKind::NotConnected)?;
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

    pub fn lease(self) -> io::Result<Arc<BoundInterface>> {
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
    address: Address,
    association: String,
    frequency: u32,
    gateway: Option<Ipv4Gateway>,
    effective_default: Option<Ipv4Gateway>,
}

impl Station {
    fn current() -> io::Result<Self> {
        let address = Address::current()?;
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
        Ok(Address::current()? == self.address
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
    (id.len() == 17 && peer_runtime::bootstrap::production::p2p_frequency_is_valid(freq))
        .then_some((id, freq))
}

pub struct GroupDriver {
    original: Station,
    selected: OnceLock<Result<(u32, KindleGroupDriver), io::ErrorKind>>,
    cancelled: Arc<AtomicBool>,
}

impl GroupDriver {
    pub fn new(original: Address, cancelled: Arc<AtomicBool>) -> io::Result<Self> {
        let station = Station::current()?;
        if station.address != original {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(Self {
            original: station,
            selected: OnceLock::new(),
            cancelled,
        })
    }

    fn driver(&self, plan: &WirelessPlan) -> io::Result<&KindleGroupDriver> {
        let frequency = plan.frequency_mhz.ok_or(io::ErrorKind::InvalidInput)?;
        if Station::current()? != self.original || self.cancelled.load(Ordering::Acquire) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let (chosen, driver) = self
            .selected
            .get_or_init(|| {
                let driver = KindleGroupDriver::default();
                if frequency == self.original.frequency {
                    return Ok((frequency, driver));
                }
                let heartbeat = Heartbeat::start(self.original.clone(), &self.cancelled)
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

impl WirelessDriver for GroupDriver {
    fn capabilities(&self) -> WifiCapabilities {
        KindleGroupDriver::default().capabilities()
    }

    fn preflight(&self, plan: &WirelessPlan) -> io::Result<WirelessImpact> {
        self.driver(plan)?.preflight(plan)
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
    fn start(station: Station, cancelled: &AtomicBool) -> io::Result<Self> {
        let gateway = station
            .gateway
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?
            .address;
        let socket = echo_socket(station.address.source)?;
        let state = Arc::new(ProbeState::default());
        let update = state.clone();
        let (signal, ready) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("peer-demo-uplink".into())
            .spawn(move || {
                probe_loop(&update, &socket, &station, gateway, &signal);
                update.last.store(0, Ordering::Release);
            })?;
        let heartbeat = Self {
            state,
            worker: Some(worker),
        };
        let until = Instant::now() + Duration::from_secs(4);
        while !cancelled.load(Ordering::Acquire) && Instant::now() < until {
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
    socket: &OwnedFd,
    station: &Station,
    gateway: Ipv4Addr,
    ready: &mpsc::SyncSender<()>,
) {
    let target = SocketAddrV4::new(gateway, 0);
    let mut id = [0; 2];
    if getrandom::fill(&mut id).is_err() {
        return;
    }
    let mut sequence = 0_u16;
    let mut replies = 0_u8;
    while !state.stop.load(Ordering::Acquire) && station.route_preserved().unwrap_or(false) {
        let start = Instant::now();
        sequence = sequence.wrapping_add(1);
        let Ok(request) = request(id, sequence) else {
            break;
        };
        if net::sendto(socket, &request, net::SendFlags::empty(), &target) != Ok(request.len()) {
            break;
        }
        while start.elapsed() < PROBE_INTERVAL && !state.stop.load(Ordering::Acquire) {
            match recv_echo(socket, station.address, gateway, &request) {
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

fn echo_socket(source: Ipv4Addr) -> io::Result<OwnedFd> {
    let socket = net::socket_with(
        net::AddressFamily::INET,
        net::SocketType::RAW,
        net::SocketFlags::NONBLOCK | net::SocketFlags::CLOEXEC,
        Some(net::ipproto::ICMP),
    )?;
    configure(&socket, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, b"wlan0\0")?;
    configure(&socket, libc::IPPROTO_IP, libc::IP_PKTINFO, &1_i32)?;
    net::bind(&socket, &SocketAddrV4::new(source, 0))?;
    Ok(socket)
}

fn configure<T>(fd: &OwnedFd, level: i32, option: i32, value: &T) -> io::Result<()> {
    let bytes = libc::socklen_t::try_from(size_of::<T>()).map_err(io::Error::other)?;
    // The two callers pass an initialized Linux socket-option value of the exact ABI size.
    let result = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            option,
            std::ptr::from_ref(value).cast(),
            bytes,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn request(id: [u8; 2], sequence: u16) -> io::Result<[u8; ECHO_LEN]> {
    let mut bytes = [0; ECHO_LEN];
    bytes[0] = 8;
    bytes[4..6].copy_from_slice(&id);
    bytes[6..8].copy_from_slice(&sequence.to_be_bytes());
    getrandom::fill(&mut bytes[8..]).map_err(|_| io::Error::other("echo nonce unavailable"))?;
    let checksum = checksum(&bytes);
    bytes[2..4].copy_from_slice(&checksum.to_be_bytes());
    Ok(bytes)
}

fn checksum(bytes: &[u8; ECHO_LEN]) -> u16 {
    let total = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|word| u32::from(u16::from_be_bytes(*word)))
        .sum::<u32>();
    let folded = (total & 0xffff) + (total >> 16);
    !u16::try_from((folded & 0xffff) + (folded >> 16)).expect("folded checksum")
}

fn valid_echo(packet: &[u8], local: Ipv4Addr, gateway: Ipv4Addr, request: &[u8; ECHO_LEN]) -> bool {
    if packet.len() < 20
        || packet[0] >> 4 != 4
        || packet[9] != 1
        || packet[12..16] != gateway.octets()
        || packet[16..20] != local.octets()
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
        || u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0
    {
        return false;
    }
    let header = usize::from(packet[0] & 0x0f) * 4;
    let Some(echo) = (header >= 20)
        .then(|| packet.get(header..))
        .flatten()
        .and_then(|bytes| <&[u8; ECHO_LEN]>::try_from(bytes).ok())
    else {
        return false;
    };
    echo[0] == 0 && echo[1] == 0 && checksum(echo) == 0 && echo[4..] == request[4..]
}

fn recv_echo(
    fd: &OwnedFd,
    address: Address,
    gateway: Ipv4Addr,
    request: &[u8; ECHO_LEN],
) -> io::Result<bool> {
    let mut bytes = [0_u8; 60 + ECHO_LEN];
    let mut data = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut control = [MaybeUninit::<libc::cmsghdr>::uninit(); 4];
    // msghdr is a Linux C descriptor. The omitted name and flags are initialized to zero.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut data;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = ancillary_capacity(std::mem::size_of_val(&control));
    // The structure points to live, writable packet and aligned ancillary buffers.
    let received = unsafe { libc::recvmsg(fd.as_raw_fd(), &raw mut msg, 0) };
    if received < 0 {
        let error = io::Error::last_os_error();
        return match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(false),
            _ => Err(error),
        };
    }
    if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Ok(false);
    }
    let received = usize::try_from(received).map_err(io::Error::other)?;
    if !bytes
        .get(..received)
        .is_some_and(|packet| valid_echo(packet, address.source, gateway, request))
    {
        return Ok(false);
    }
    // Linux supplies the authenticated ingress interface metadata in a complete cmsghdr chain.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&raw const msg);
        while !header.is_null() {
            if (*header).cmsg_level == libc::IPPROTO_IP
                && (*header).cmsg_type == libc::IP_PKTINFO
                && (*header).cmsg_len as u64
                    >= u64::from(libc::CMSG_LEN(
                        u32::try_from(size_of::<libc::in_pktinfo>()).expect("small C structure"),
                    ))
            {
                let info = libc::CMSG_DATA(header)
                    .cast::<libc::in_pktinfo>()
                    .read_unaligned();
                return Ok(u32::try_from(info.ipi_ifindex) == Ok(address.index)
                    && info.ipi_addr.s_addr.to_ne_bytes() == address.source.octets());
            }
            header = libc::CMSG_NXTHDR(&raw const msg, header);
        }
    }
    Ok(false)
}

fn ancillary_capacity<T: TryFrom<usize>>(len: usize) -> T {
    T::try_from(len).ok().expect("small ancillary buffer")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echoes_bind_route_header_id_sequence_and_nonce() {
        let local = Ipv4Addr::new(192, 168, 1, 7);
        let gateway = Ipv4Addr::new(192, 168, 1, 1);
        let request = request([71, 90], 111).unwrap();
        let mut echo = request;
        echo[0..4].fill(0);
        let crc = checksum(&echo);
        echo[2..4].copy_from_slice(&crc.to_be_bytes());
        let mut packet = [0_u8; 36];
        packet[0] = 0x45;
        packet[3] = 36;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&gateway.octets());
        packet[16..20].copy_from_slice(&local.octets());
        packet[20..].copy_from_slice(&echo);
        assert!(valid_echo(&packet, local, gateway, &request));
        assert!(!valid_echo(&packet, gateway, local, &request));
        assert!(!valid_echo(&packet[..35], local, gateway, &request));
        for position in [4, 6, 8] {
            let mut wrong = request;
            wrong[position] ^= 1;
            assert!(!valid_echo(&packet, local, gateway, &wrong));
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
}
