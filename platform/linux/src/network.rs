use std::{
    collections::BTreeMap,
    ffi::CStr,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
};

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
    os::interfaces()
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
}

impl Binding {
    pub fn present(&self) -> io::Result<bool> {
        let interfaces = interfaces()?;
        Ok(self.is_present(&interfaces))
    }

    fn is_present(&self, interfaces: &[Interface]) -> bool {
        interfaces.iter().any(|interface| {
            interface.index == self.index
                && interface.name == self.name
                && interface.is_up
                && interface.addresses.contains(&self.source)
        })
    }

    pub fn socket(&self, kind: Type, port: u16) -> io::Result<Socket> {
        let interfaces = interfaces()?;
        if !self.is_present(&interfaces) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "lease address disappeared",
            ));
        }
        let domain = Domain::for_address(self.source);
        let socket = Socket::new(domain, kind, None)?;
        if domain == Domain::IPV6 {
            socket.set_only_v6(true)?;
        }
        if let Err(error) = socket.bind_device(Some(self.name.as_bytes()))
            && (!matches!(
                error.raw_os_error(),
                Some(libc::EPERM | libc::EACCES | libc::ENOPROTOOPT | libc::EOPNOTSUPP)
            ) || !self.can_source_bind(&interfaces))
        {
            return Err(error);
        }

        let mut source = self.source;
        source.set_port(port);
        socket.bind(&source.into())?;
        Ok(socket)
    }

    fn can_source_bind(&self, interfaces: &[Interface]) -> bool {
        // A scoped address selects the IPv6 link. For other addresses Linux's
        // weak-host routing can choose a different egress despite bind(2).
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
    let mut addresses: Vec<_> = interface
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
        .collect();
    // Prefer globally scoped IPv4 on an unspecified peer. Actual address
    // selection by subnet requires knowing the peer and kernel routing policy.
    addresses.sort_by_key(|addr| match addr {
        SocketAddr::V4(addr) if !addr.ip().is_link_local() => 0,
        SocketAddr::V6(addr) if addr.scope_id() == 0 => 1,
        _ => 2,
    });
    addresses.first().copied()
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

    pub(super) fn interfaces() -> io::Result<Vec<Interface>> {
        let mut head = std::ptr::null_mut();
        // SAFETY: head is valid writable storage for the list pointer.
        if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let list = IfAddrs(head);
        let mut current = list.0;
        let mut interfaces = BTreeMap::new();
        // SAFETY: The list and its nodes, sockaddr values and NUL-terminated
        // names are held alive by list. Null addresses are explicitly skipped.
        while let Some(node) = unsafe { current.as_ref() } {
            current = node.ifa_next;
            // SAFETY: getifaddrs supplies a NUL-terminated interface name.
            let name = unsafe { CStr::from_ptr(node.ifa_name) };
            // SAFETY: name remains a valid C string for the call.
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            if index == 0 {
                continue;
            }

            let interface = interfaces.entry(index).or_insert_with(|| Interface {
                name: name.to_string_lossy().into_owned(),
                index,
                is_up: node.ifa_flags & libc::c_uint::try_from(libc::IFF_UP).unwrap() != 0,
                is_loopback: node.ifa_flags & libc::c_uint::try_from(libc::IFF_LOOPBACK).unwrap()
                    != 0,
                addresses: Vec::new(),
            });
            // SAFETY: The sockaddr family indicates the allocation's concrete
            // size. read_unaligned avoids assuming any extra alignment.
            let addr = unsafe {
                node.ifa_addr
                    .as_ref()
                    .and_then(|addr| match i32::from(addr.sa_family) {
                        libc::AF_INET => {
                            let addr = node.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned();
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
        Ok(interfaces
            .into_values()
            .map(|mut interface| {
                interface.addresses.sort_unstable();
                interface.addresses.dedup();
                interface
            })
            .collect())
    }
}

/// Socket factories for an existing network interface and local address.
///
/// This adapter uses only kernel network APIs and can bind sockets on an
/// existing uplink. Interface or address disappearance is sticky after it is
/// observed by a factory call.
pub struct BoundInterface {
    binding: Binding,
    loss: peer_platform::LeaseLoss,
}

impl BoundInterface {
    /// Creates an adapter for an existing interface address.
    ///
    /// # Errors
    /// Returns an error when the interface or its address is unavailable.
    pub fn open(name: &str, local_addr: IpAddr) -> io::Result<Self> {
        let interface = interface(name)?;
        let source = interface
            .addresses
            .into_iter()
            .find(|address| interface.is_up && address.ip() == local_addr)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "interface address unavailable",
                )
            })?;
        Ok(Self {
            binding: Binding {
                name: interface.name,
                index: interface.index,
                source,
            },
            loss: peer_platform::LeaseLoss::default(),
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
        if self.loss.is_lost() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "bound interface is lost",
            ));
        }
        let result = self.binding.socket(kind, port);
        if !self.binding.present().unwrap_or(false) {
            self.loss.mark_lost();
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "interface or address disappeared",
            ));
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::{Binding, Interface};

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
        let lease = Binding {
            name: "fixture1".into(),
            index: 1,
            source,
        };
        let mut interfaces = vec![
            make_interface(1, true, vec![source]),
            make_interface(2, false, vec!["198.51.100.1:0".parse().unwrap()]),
        ];
        assert!(lease.can_source_bind(&interfaces));
        interfaces[1].is_up = true;
        assert!(!lease.can_source_bind(&interfaces));
        interfaces[1].is_up = false;
        interfaces[1].addresses = vec![source];
        assert!(!lease.can_source_bind(&interfaces));

        let scoped = "[fe80::1%1]:0".parse().unwrap();
        let lease = Binding {
            name: "fixture1".into(),
            index: 1,
            source: scoped,
        };
        interfaces[0].addresses = vec![scoped];
        interfaces[1].is_up = true;
        assert!(lease.can_source_bind(&interfaces));
        interfaces[1].addresses = vec!["[fe80::1%2]:0".parse().unwrap()];
        assert!(!lease.can_source_bind(&interfaces));
    }
}
