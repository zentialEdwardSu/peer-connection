use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6, UdpSocket},
    num::NonZeroU32,
};

use peer_platform::Socket;
use socket2::{Domain, Protocol, Type};

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Stream,
    Listener,
    Datagram,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub(crate) enum Binding {
    Network,
    Interface,
    SourceVerified,
}

pub(crate) fn bound(
    address: IpAddr,
    index: u32,
    network: u64,
    port: u16,
    kind: Kind,
) -> io::Result<Socket> {
    if network == 0 {
        return Err(io::ErrorKind::AddrNotAvailable.into());
    }
    bound_wireless(address, index, network, port, kind, || Ok(false)).map(|(socket, _)| socket)
}

pub(crate) fn discovery_socket(network: u64, port: u16) -> io::Result<UdpSocket> {
    if network == 0 {
        return Err(io::ErrorKind::AddrNotAvailable.into());
    }
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    select_network(&socket, network)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
    Ok(socket.into())
}

pub(crate) fn bound_wireless(
    address: IpAddr,
    index: u32,
    network: u64,
    port: u16,
    kind: Kind,
    verify_source: impl FnOnce() -> io::Result<bool>,
) -> io::Result<(Socket, Binding)> {
    let index = NonZeroU32::new(index).ok_or(io::ErrorKind::AddrNotAvailable)?;
    if address.is_unspecified() || address.is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "invalid Android lease source",
        ));
    }
    let (kind, protocol) = match kind {
        Kind::Stream | Kind::Listener => (Type::STREAM, Protocol::TCP),
        Kind::Datagram => (Type::DGRAM, Protocol::UDP),
    };
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    // socket2 owns the new descriptor. Android borrows it for routing and never closes it.
    // Consuming the socket into the Rust listener/UDP type transfers the same owned descriptor.
    let socket = Socket::new(domain, kind, Some(protocol))?;
    let binding = if network != 0 {
        select_network(&socket, network)?;
        Binding::Network
    } else {
        if !address.is_ipv4() {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        select_interface(bind_interface(&socket, index), verify_source)?
    };
    socket.bind(&source(address, index.get(), port).into())?;
    Ok((socket, binding))
}

fn select_interface(
    result: io::Result<()>,
    verify_source: impl FnOnce() -> io::Result<bool>,
) -> io::Result<Binding> {
    match result {
        Ok(()) => Ok(Binding::Interface),
        // Linux/Android ENOPROTOOPT. PermissionDenied includes EPERM and EACCES.
        Err(error)
            if error.kind() == io::ErrorKind::PermissionDenied
                || error.raw_os_error() == Some(92) =>
        {
            if verify_source()? {
                Ok(Binding::SourceVerified)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "ambiguous Android P2P route",
                ))
            }
        }
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "android")]
fn bind_interface(socket: &Socket, index: NonZeroU32) -> io::Result<()> {
    socket.bind_device_by_index_v4(Some(index))
}

#[cfg(not(target_os = "android"))]
fn bind_interface(_socket: &Socket, _index: NonZeroU32) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(crate) fn is_connected_peer(source: Ipv4Addr, remote: Ipv4Addr, prefix: u8) -> bool {
    if !(1..=32).contains(&prefix) || source == remote || !remote.is_private() {
        return false;
    }
    let mask = u32::MAX << (32 - prefix);
    let local = u32::from(source);
    let remote = u32::from(remote);
    let host = |ip: u32| prefix >= 31 || (ip & !mask != 0 && ip & !mask != !mask);
    local & mask == remote & mask && host(local) && host(remote)
}

fn source(address: IpAddr, index: u32, port: u16) -> SocketAddr {
    match address {
        IpAddr::V6(ip) if ip.is_unicast_link_local() => {
            SocketAddrV6::new(ip, port, 0, index).into()
        }
        _ => SocketAddr::new(address, port),
    }
}

#[cfg(target_os = "android")]
#[allow(unsafe_code)] // The Android NDK call borrows a valid descriptor.
fn select_network(socket: &Socket, network: u64) -> io::Result<()> {
    use std::os::fd::{AsFd, AsRawFd};
    #[link(name = "android")]
    unsafe extern "C" {
        fn android_setsocknetwork(network: u64, socket: std::ffi::c_int) -> std::ffi::c_int;
    }
    let borrowed = socket.as_fd();
    // SAFETY: borrowed refers to a live socket that remains owned by the caller.
    if unsafe { android_setsocknetwork(network, borrowed.as_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "android"))]
fn select_network(_socket: &Socket, _network: u64) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Android network binding is unavailable on this host",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_fallback_requires_exclusive_subnet_verification() {
        assert_eq!(
            select_interface(Ok(()), || panic!("no fallback on success")).unwrap(),
            Binding::Interface
        );
        assert_eq!(
            select_interface(Err(io::ErrorKind::PermissionDenied.into()), || Ok(true)).unwrap(),
            Binding::SourceVerified,
        );
        assert_eq!(
            select_interface(Err(io::Error::from_raw_os_error(92)), || Ok(false))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrNotAvailable,
        );
        assert_eq!(
            select_interface(Err(io::ErrorKind::AddrNotAvailable.into()), || panic!(
                "invalid interface must fail"
            ))
            .unwrap_err()
            .kind(),
            io::ErrorKind::AddrNotAvailable,
        );
    }

    #[test]
    fn scope_is_added_only_to_link_local_ipv6() {
        assert_eq!(
            source("fe80::1".parse().unwrap(), 7, 80).to_string(),
            "[fe80::1%7]:80"
        );
        assert_eq!(
            source("fd00::1".parse().unwrap(), 7, 80).to_string(),
            "[fd00::1]:80"
        );
        assert_eq!(
            source("192.168.49.1".parse().unwrap(), 7, 80).to_string(),
            "192.168.49.1:80"
        );
    }
}
