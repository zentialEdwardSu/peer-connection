use std::{
    collections::BTreeMap,
    ffi::CStr,
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use peer_platform::{LeaseLoss, LocalInterfaceLease, PathKind};
use socket2::{Domain, Socket, Type};

/// A Linux network interface and its address snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    /// Kernel interface name.
    pub name: String,
    /// Interface index, also used for IPv6 link-local addresses.
    pub index: u32,
    /// Whether the interface is administratively up.
    pub is_up: bool,
    /// Whether the interface is loopback.
    pub is_loopback: bool,
    /// Addresses assigned to the interface, with port zero.
    pub addresses: Vec<SocketAddr>,
}

/// Enumerates IPv4 and IPv6 addresses without wireless control commands.
///
/// # Errors
/// Returns the Linux interface enumeration error.
pub fn interfaces() -> io::Result<Vec<Interface>> {
    os::interfaces(|_, _, _| {})
}

impl Interface {
    /// Read the kernel prefix of this assigned IPv4 address, without guessing a default.
    ///
    /// # Errors
    /// Returns an enumeration error or rejects missing and non-contiguous netmasks.
    pub fn ipv4_prefix_len(&self, address: Ipv4Addr) -> io::Result<u8> {
        let mut prefix = None;
        os::interfaces(|index, ip, mask| {
            if index == self.index && ip == address {
                prefix = mask_prefix(mask);
            }
        })?;
        prefix.ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "missing interface prefix")
        })
    }
}

fn mask_prefix(network_mask: u32) -> Option<u8> {
    let mask = u32::from_be(network_mask);
    if mask.leading_ones() + mask.trailing_zeros() != 32 {
        return None;
    }
    u8::try_from(mask.leading_ones()).ok()
}

#[test]
fn kernel_mask_is_contiguous_and_in_network_order() {
    for (octets, prefix) in [
        ([0; 4], Some(0)),
        ([255; 4], Some(32)),
        ([255, 255, 252, 0], Some(22)),
        ([255, 0, 255, 0], None),
    ] {
        assert_eq!(mask_prefix(u32::from_ne_bytes(octets)), prefix);
    }
    let local = interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.name == "lo")
        .unwrap();
    assert!(local.ipv4_prefix_len(Ipv4Addr::LOCALHOST).is_ok());
    assert!(local.ipv4_prefix_len(Ipv4Addr::BROADCAST).is_err());
}

/// Detects the Scribe's secondary wireless netdev without changing radio state.
#[must_use]
pub fn is_group_interface(name: &str) -> bool {
    name == "p2p0" && Path::new("/sys/class/net/p2p0/phy80211").exists()
}

/// The gateway and interface of a Linux IPv4 default route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv4Gateway {
    /// Kernel interface name.
    pub interface: String,
    /// Next hop on this interface.
    pub address: Ipv4Addr,
}

/// Reads the lowest-metric active gateway from the kernel IPv4 routing table.
///
/// # Errors
/// Returns an error if the routing table cannot be read.
pub fn default_ipv4_gateway() -> io::Result<Option<Ipv4Gateway>> {
    read_ipv4_gateway(None)
}

/// Reads the lowest-metric active gateway on a specific Linux interface.
///
/// # Errors
/// Returns an error if the routing table cannot be read.
pub fn default_ipv4_gateway_for(name: &str) -> io::Result<Option<Ipv4Gateway>> {
    read_ipv4_gateway(Some(name))
}

fn read_ipv4_gateway(name: Option<&str>) -> io::Result<Option<Ipv4Gateway>> {
    Ok(parse_ipv4_gateway(
        &fs::read_to_string("/proc/net/route")?,
        name,
    ))
}

fn parse_ipv4_gateway(routes: &str, name: Option<&str>) -> Option<Ipv4Gateway> {
    routes
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let interface = fields.next()?;
            let destination = fields.next()?;
            let gateway = u32::from_str_radix(fields.next()?, 16).ok()?;
            let flags = u32::from_str_radix(fields.next()?, 16).ok()?;
            let metric = fields.nth(2)?.parse::<u32>().ok()?;
            let mask = fields.next()?;
            let address = Ipv4Addr::from(gateway.to_ne_bytes());
            let required = u32::from(libc::RTF_UP | libc::RTF_GATEWAY);
            if !valid_name(interface)
                || name.is_some_and(|name| name != interface)
                || destination != "00000000"
                || mask != "00000000"
                || flags & required != required
                || flags & u32::from(libc::RTF_REJECT) != 0
                || address.is_unspecified()
                || address.is_multicast()
                || address.is_broadcast()
            {
                return None;
            }
            Some((
                metric,
                Ipv4Gateway {
                    interface: interface.into(),
                    address,
                },
            ))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gateway)| gateway)
}

/// Identifies a USB network interface through its Linux sysfs bus or the
/// standard virtual USB gadget interface name.
///
/// # Errors
/// Returns an error on an invalid name, a missing interface, or a sysfs read failure.
pub fn is_usb_network_interface(name: &str) -> io::Result<bool> {
    if !valid_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid interface name",
        ));
    }
    let path = Path::new("/sys/class/net").join(name);
    let interface = fs::canonicalize(&path)?;
    if interface.join("wireless").try_exists()? || interface.join("phy80211").try_exists()? {
        return Ok(false);
    }
    if interface.starts_with("/sys/devices/virtual/net") && name == "usb0" {
        return Ok(true);
    }
    for ancestor in interface.ancestors().skip(1) {
        match fs::read_link(ancestor.join("subsystem")) {
            Ok(subsystem) if subsystem.ends_with("bus/usb") => return Ok(true),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

pub(crate) fn interface(name: &str) -> io::Result<Interface> {
    interfaces()?
        .into_iter()
        .find(|interface| interface.name == name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "network interface missing"))
}

pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < libc::IFNAMSIZ
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        && !matches!(name, "." | "..")
}

pub(crate) struct Binding {
    pub name: String,
    pub index: u32,
    pub source: SocketAddr,
    source_only: AtomicBool,
    require_device: bool,
}

impl Binding {
    pub fn new(name: String, index: u32, source: SocketAddr) -> Self {
        Self {
            name,
            index,
            source,
            source_only: AtomicBool::new(false),
            require_device: false,
        }
    }

    pub fn present(&self) -> io::Result<bool> {
        Ok(self.route_present(&interfaces()?))
    }

    fn route_present(&self, interfaces: &[Interface]) -> bool {
        if self.source_only.load(Ordering::Acquire) {
            self.can_source_bind(interfaces)
        } else {
            self.is_present(interfaces)
        }
    }

    fn is_present(&self, interfaces: &[Interface]) -> bool {
        interfaces.iter().any(|interface| {
            interface.index == self.index
                && interface.name == self.name
                && interface.is_up
                && interface.addresses.contains(&self.source)
        })
    }

    pub fn socket(&self, kind: Type, port: u16, loss: &LeaseLoss) -> io::Result<Socket> {
        if loss.is_lost() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let result = self.bind(kind, port);
        let interfaces = interfaces().inspect_err(|_| loss.mark_lost())?;
        if loss.is_lost() || !self.route_present(&interfaces) {
            loss.mark_lost();
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "bound route disappeared or became ambiguous",
            ));
        }
        let (socket, device_error) = result?;
        if let Some(error) = device_error {
            if self.require_device || !self.can_source_bind(&interfaces) {
                return Err(error);
            }
            // Later observations also protect sockets that rely on source binding.
            self.source_only.store(true, Ordering::Release);
        }
        Ok(socket)
    }

    fn bind(&self, kind: Type, port: u16) -> io::Result<(Socket, Option<io::Error>)> {
        let domain = Domain::for_address(self.source);
        let socket = Socket::new(domain, kind, None)?;
        if domain == Domain::IPV6 {
            socket.set_only_v6(true)?;
        }
        let device_error = match socket.bind_device(Some(self.name.as_bytes())) {
            Ok(()) => None,
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EPERM | libc::EACCES | libc::ENOPROTOOPT | libc::EOPNOTSUPP)
                ) =>
            {
                Some(error)
            }
            Err(error) => return Err(error),
        };
        let mut source = self.source;
        source.set_port(port);
        socket.bind(&source.into())?;
        Ok((socket, device_error))
    }

    fn can_source_bind(&self, interfaces: &[Interface]) -> bool {
        // A scoped address selects the IPv6 link. For other addresses Linux's
        // weak-host routing can choose a different egress despite bind(2).
        if !self.is_present(interfaces) {
            return false;
        }
        let scoped = matches!(self.source, SocketAddr::V6(addr) if addr.scope_id() == self.index);
        interfaces
            .iter()
            .filter(|iface| iface.index != self.index)
            .all(|iface| {
                !iface
                    .addresses
                    .iter()
                    .any(|addr| addr.ip() == self.source.ip())
                    && (!iface.is_up
                        || scoped
                        || (iface.is_loopback && !self.source.ip().is_loopback()))
            })
    }
}

pub(crate) fn source(interface: &Interface, remote: Option<IpAddr>) -> Option<SocketAddr> {
    if !interface.is_up {
        return None;
    }
    // Prefer globally scoped IPv4 on an unspecified peer. Actual address
    // selection by subnet requires knowing the peer and kernel routing policy.
    interface
        .addresses
        .iter()
        .copied()
        .filter(|addr| {
            !addr.ip().is_unspecified()
                && !addr.ip().is_multicast()
                && (addr.ip().is_loopback()
                    == (interface.is_loopback && remote.is_some_and(|ip| ip.is_loopback())))
                && remote.is_none_or(|remote| match (remote, addr.ip()) {
                    (IpAddr::V4(_), IpAddr::V4(_)) => true,
                    (IpAddr::V6(remote), IpAddr::V6(local)) => {
                        remote.is_unicast_link_local() == local.is_unicast_link_local()
                    }
                    _ => false,
                })
        })
        .min_by_key(|addr| match addr {
            SocketAddr::V4(addr) if !addr.ip().is_link_local() => 0,
            SocketAddr::V6(addr) if addr.scope_id() == 0 => 1,
            _ => 2,
        })
}

#[allow(unsafe_code)]
mod os {
    use super::{BTreeMap, CStr, Interface, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, io};

    struct IfAddrs(*mut libc::ifaddrs);

    impl Drop for IfAddrs {
        fn drop(&mut self) {
            // SAFETY: This is the original head from a successful getifaddrs.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }

    pub(super) fn interfaces(
        mut observe: impl FnMut(u32, Ipv4Addr, u32),
    ) -> io::Result<Vec<Interface>> {
        let mut head = std::ptr::null_mut();
        // SAFETY: head is valid writable storage for the list pointer.
        if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let list = IfAddrs(head);
        // SAFETY: list owns every node and linked address throughout both passes.
        let nodes = std::iter::successors(unsafe { list.0.as_ref() }, |node| {
            // SAFETY: a non-null next points to a node owned by the same list.
            unsafe { node.ifa_next.as_ref() }
        });
        let mut interfaces = BTreeMap::new();
        for node in nodes.clone() {
            // SAFETY: getifaddrs supplies the valid address and C name for this node.
            let Some(address) = (unsafe { node.ifa_addr.as_ref() }) else {
                continue;
            };
            if i32::from(address.sa_family) != libc::AF_PACKET {
                continue;
            }
            // SAFETY: Linux supplies a sockaddr_ll for each AF_PACKET row.
            let packet = unsafe { node.ifa_addr.cast::<libc::sockaddr_ll>().read_unaligned() };
            let Ok(index) = u32::try_from(packet.sll_ifindex) else {
                continue;
            };
            if node.ifa_name.is_null() {
                continue;
            }
            // SAFETY: getifaddrs supplies a NUL-terminated interface name.
            let name = unsafe { CStr::from_ptr(node.ifa_name) };
            interfaces.entry(name).or_insert_with(|| Interface {
                name: name.to_string_lossy().into_owned(),
                index,
                is_up: node.ifa_flags & libc::c_uint::try_from(libc::IFF_UP).unwrap() != 0,
                is_loopback: node.ifa_flags & libc::c_uint::try_from(libc::IFF_LOOPBACK).unwrap()
                    != 0,
                addresses: Vec::new(),
            });
        }
        for node in nodes {
            if node.ifa_name.is_null() {
                continue;
            }
            // SAFETY: the name points into the live getifaddrs list.
            let name = unsafe { CStr::from_ptr(node.ifa_name) };
            let Some(interface) = interfaces.get_mut(name) else {
                continue;
            };
            let index = interface.index;
            // SAFETY: The sockaddr family indicates the allocation's concrete
            // size. read_unaligned avoids assuming any extra alignment.
            let addr = unsafe {
                node.ifa_addr
                    .as_ref()
                    .and_then(|addr| match i32::from(addr.sa_family) {
                        libc::AF_INET => {
                            let addr = node.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned();
                            if !node.ifa_netmask.is_null() {
                                // SAFETY: getifaddrs pairs this AF_INET row with a sockaddr_in mask.
                                let mask = node
                                    .ifa_netmask
                                    .cast::<libc::sockaddr_in>()
                                    .read_unaligned();
                                observe(
                                    index,
                                    Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()),
                                    mask.sin_addr.s_addr,
                                );
                            }
                            Some(SocketAddr::from((
                                Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()),
                                0,
                            )))
                        }
                        libc::AF_INET6 => {
                            let addr = node.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned();
                            let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
                            let scope = if ip.is_unicast_link_local() && addr.sin6_scope_id == 0 {
                                index
                            } else {
                                addr.sin6_scope_id
                            };
                            Some(SocketAddrV6::new(ip, 0, 0, scope).into())
                        }
                        _ => None,
                    })
            };
            if let Some(addr) = addr {
                interface.addresses.push(addr);
            }
        }
        let mut interfaces: Vec<_> = interfaces.into_values().collect();
        for interface in &mut interfaces {
            interface.addresses.sort_unstable();
            interface.addresses.dedup();
        }
        interfaces.sort_unstable_by_key(|interface| interface.index);
        Ok(interfaces)
    }
}

/// Socket factories for an existing network interface and local address.
///
/// This adapter uses only kernel network APIs and can bind sockets on an
/// existing uplink. Interface or address disappearance is sticky after it is
/// observed by a factory call.
pub struct BoundInterface {
    binding: Binding,
    loss: LeaseLoss,
    kind: PathKind,
}

impl BoundInterface {
    /// Require binding every socket to the named device.
    #[must_use]
    pub fn require_device_binding(mut self) -> Self {
        self.binding.require_device = true;
        self
    }

    /// Creates an adapter for an existing interface address.
    ///
    /// # Errors
    /// Returns an error when the interface or its address is unavailable.
    pub fn open(name: &str, local_addr: IpAddr) -> io::Result<Self> {
        Self::open_kind(name, local_addr, PathKind::Lan)
    }

    /// Binds an existing address and labels the lease with its local path.
    ///
    /// # Errors
    /// Returns an error for an unavailable interface/address or unsupported path.
    pub fn open_kind(name: &str, local_addr: IpAddr, kind: PathKind) -> io::Result<Self> {
        let interface = interface(name)?;
        let source = interface
            .addresses
            .iter()
            .copied()
            .find(|address| interface.is_up && address.ip() == local_addr)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "interface address unavailable",
                )
            })?;
        Self::from_interface(interface, source, kind)
    }

    /// Binds an existing IPv4 address on an active, non-loopback interface.
    ///
    /// # Errors
    /// Returns an error for an unavailable interface/address or unsupported path.
    pub fn open_ipv4(name: &str, kind: PathKind) -> io::Result<Self> {
        let interface = interface(name)?;
        let ipv4 =
            source(&interface, Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "interface IPv4 address unavailable",
                )
            })?;
        Self::from_interface(interface, ipv4, kind)
    }

    fn from_interface(
        interface: Interface,
        source: SocketAddr,
        kind: PathKind,
    ) -> io::Result<Self> {
        match kind {
            PathKind::Lan | PathKind::Hotspot => {}
            PathKind::Usb if is_usb_network_interface(&interface.name)? => {}
            PathKind::DirectWifi if is_group_interface(&interface.name) => {}
            PathKind::Usb | PathKind::DirectWifi | PathKind::Bluetooth => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "interface does not support the requested path",
                ));
            }
        }
        Ok(Self {
            binding: Binding::new(interface.name, interface.index, source),
            loss: LeaseLoss::default(),
            kind,
        })
    }

    /// Returns the local source address with any kernel IPv6 scope.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.binding.source
    }

    /// Returns the kernel interface index.
    #[must_use]
    pub fn interface_index(&self) -> u32 {
        self.binding.index
    }

    /// Returns the sticky notification updated when a factory observes loss.
    #[must_use]
    pub fn loss(&self) -> &peer_platform::LeaseLoss {
        &self.loss
    }

    /// Creates an unconnected TCP socket bound to this interface and source.
    ///
    /// # Errors
    /// Returns an error when binding fails or the interface is lost.
    pub fn tcp_socket(&self) -> io::Result<Socket> {
        self.socket(Type::STREAM, 0)
    }

    /// Creates a TCP listener bound to this interface and source.
    ///
    /// # Errors
    /// Returns an error when binding fails or the interface is lost.
    pub fn tcp_listener(&self, port: u16) -> io::Result<std::net::TcpListener> {
        let socket = self.socket(Type::STREAM, port)?;
        socket.listen(128)?;
        Ok(socket.into())
    }

    /// Creates a UDP socket bound to this interface and source.
    ///
    /// # Errors
    /// Returns an error when binding fails or the interface is lost.
    pub fn udp_socket(&self, port: u16) -> io::Result<std::net::UdpSocket> {
        Ok(self.socket(Type::DGRAM, port)?.into())
    }

    fn socket(&self, kind: Type, port: u16) -> io::Result<Socket> {
        self.binding.socket(kind, port, &self.loss)
    }
}

impl LocalInterfaceLease for BoundInterface {
    fn path_kind(&self) -> PathKind {
        self.kind
    }

    fn local_addr(&self) -> IpAddr {
        self.local_addr().ip()
    }

    fn interface_index(&self) -> u32 {
        self.interface_index()
    }

    fn loss(&self) -> &LeaseLoss {
        self.loss()
    }

    fn refresh_loss(&self) {
        if !self.loss.is_lost() && !self.binding.present().unwrap_or(false) {
            self.loss.mark_lost();
        }
    }

    fn tcp_socket(&self) -> io::Result<Socket> {
        self.tcp_socket()
    }

    fn tcp_listener(&self, port: u16) -> io::Result<std::net::TcpListener> {
        self.tcp_listener(port)
    }

    fn udp_socket(&self, port: u16) -> io::Result<std::net::UdpSocket> {
        self.udp_socket(port)
    }

    fn discovery_socket(&self, port: u16) -> io::Result<std::net::UdpSocket> {
        self.refresh_loss();
        if self.loss.is_lost() || !self.binding.source.is_ipv4() {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        // An IPv4 unicast bind on Linux excludes directed broadcast packets.
        // Keep the unicast-only fallback when the OS denies SO_BINDTODEVICE.
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
        if socket
            .bind_device(Some(self.binding.name.as_bytes()))
            .is_err()
        {
            return self.udp_socket(port);
        }
        socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
        self.refresh_loss();
        if self.loss.is_lost() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(socket.into())
    }

    fn close(&self) -> io::Result<()> {
        self.loss.mark_lost();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Binding, Interface, parse_ipv4_gateway};

    #[test]
    fn gateway_uses_lowest_metric_active_default_route() {
        let routes = "\
Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
eth0 00000000 010200C0 0003 0 0 500 00000000 0 0 0
wlan0 00000000 016433C6 0003 0 0 100 00000000 0 0 0
usb0 00000000 00000000 0001 0 0 0 00000000 0 0 0
eth1 00000000 010200C0 0002 0 0 1 00000000 0 0 0
eth2 00000000 010200C0 0203 0 0 2 00000000 0 0 0
eth3 00000000 010200C0 0003 0 0 3 00FFFFFF 0 0 0";
        let gateway = parse_ipv4_gateway(routes, None).unwrap();
        assert_eq!(gateway.interface, "wlan0");
        assert_eq!(gateway.address, std::net::Ipv4Addr::new(198, 51, 100, 1));
        assert_eq!(
            parse_ipv4_gateway(routes, Some("eth0")).unwrap().interface,
            "eth0"
        );
        assert!(parse_ipv4_gateway(routes, Some("usb0")).is_none());
    }

    #[test]
    fn source_fallback_requires_unambiguous_interface_or_ipv6_scope() {
        let make_interface = |index, up, addresses| Interface {
            name: format!("fixture{index}"),
            index,
            is_up: up,
            is_loopback: false,
            addresses,
        };
        let source = "192.0.2.1:0".parse().unwrap();
        let lease = Binding::new("fixture1".into(), 1, source);
        let mut interfaces = vec![
            make_interface(1, true, vec![source]),
            make_interface(2, false, vec!["198.51.100.1:0".parse().unwrap()]),
        ];
        assert!(lease.can_source_bind(&interfaces));
        interfaces[1].is_up = true;
        assert!(!lease.can_source_bind(&interfaces));
        assert!(lease.route_present(&interfaces));
        lease.source_only.store(true, super::Ordering::Release);
        assert!(!lease.route_present(&interfaces));
        interfaces[1].is_up = false;
        interfaces[1].addresses = vec![source];
        assert!(!lease.can_source_bind(&interfaces));

        let scoped = "[fe80::1%1]:0".parse().unwrap();
        let lease = Binding::new("fixture1".into(), 1, scoped);
        interfaces[0].addresses = vec![scoped];
        interfaces[1].is_up = true;
        assert!(lease.can_source_bind(&interfaces));
        interfaces[1].addresses = vec!["[fe80::1%2]:0".parse().unwrap()];
        assert!(!lease.can_source_bind(&interfaces));
    }
}
