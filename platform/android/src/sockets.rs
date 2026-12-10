use std::{
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
};

use peer_platform::Socket;
use socket2::{Domain, Protocol, Type};

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Stream,
    Listener,
    Datagram,
}

pub(crate) fn bound(
    address: IpAddr,
    index: u32,
    network: u64,
    port: u16,
    kind: Kind,
) -> io::Result<Socket> {
    if index == 0 || address.is_unspecified() || address.is_loopback() {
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
    select_network(&socket, network)?;
    socket.bind(&source(address, index, port).into())?;
    Ok(socket)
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
    // A P2P group owner has an interface-local source but no ConnectivityManager handle.
    if network == 0 {
        return Ok(());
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
