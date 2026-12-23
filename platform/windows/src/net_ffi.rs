use crate::network::{Interface, Network};
use peer_platform::Socket;
use socket2::{Domain, Protocol, Type};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::windows::io::AsRawSocket,
    ptr::NonNull,
};
use windows_sys::{
    Win32::{
        NetworkManagement::{
            IpHelper::{
                FreeMibTable, GetIfEntry2, GetIfTable2, GetIpForwardTable2,
                GetUnicastIpAddressTable, MIB_IF_ROW2, MIB_IF_TABLE2, MIB_IPFORWARD_ROW2,
                MIB_IPFORWARD_TABLE2, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
            },
            Ndis::{IfOperStatusUp, NET_LUID_LH},
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF,
            IpDadStatePreferred, WSAGetLastError, setsockopt,
        },
    },
    core::GUID,
};

pub(crate) struct Table(NonNull<MIB_UNICASTIPADDRESS_TABLE>);

impl Table {
    pub(crate) fn load(is_ipv4: bool) -> io::Result<Self> {
        let family = if is_ipv4 { AF_INET } else { AF_INET6 };
        let mut table = std::ptr::null_mut();
        // SAFETY: the out-pointer is writable and is released by the returned Table.
        let status = unsafe { GetUnicastIpAddressTable(family, &raw mut table) };
        win32(status)?;
        NonNull::new(table)
            .map(Self)
            .ok_or_else(|| io::Error::other("Windows returned an empty MIB pointer"))
    }

    pub(crate) fn rows(&self) -> &[MIB_UNICASTIPADDRESS_ROW] {
        // SAFETY: the API reports NumEntries initialized rows starting at Table,
        // an SDK flexible array backed by the returned allocation until FreeMibTable.
        unsafe {
            let table = self.0.as_ptr();
            std::slice::from_raw_parts(
                (&raw const (*table).Table).cast(),
                (*table).NumEntries as usize,
            )
        }
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        // SAFETY: the successful table allocation is owned exclusively by self.
        unsafe { FreeMibTable(self.0.as_ptr().cast()) };
    }
}

pub(crate) fn row_ip(row: &MIB_UNICASTIPADDRESS_ROW) -> Option<IpAddr> {
    // SAFETY: si_family tags the initialized socket address union member.
    // The IPv4 address is a network-order DWORD and IPv6 supplies octets.
    unsafe {
        match row.Address.si_family {
            AF_INET => {
                Some(Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into())
            }
            AF_INET6 => Some(Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

pub(crate) fn luid(row: &MIB_UNICASTIPADDRESS_ROW) -> u64 {
    // SAFETY: Value represents the entire initialized NET_LUID union.
    unsafe { row.InterfaceLuid.Value }
}

pub(crate) fn interface_row(luid: u64) -> io::Result<MIB_IF_ROW2> {
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: luid },
        ..Default::default()
    };
    // SAFETY: row is writable SDK storage initialized with the interface LUID key.
    win32(unsafe { GetIfEntry2(&raw mut row) })?;
    Ok(row)
}

pub(crate) struct InterfaceTable(NonNull<MIB_IF_TABLE2>);

impl InterfaceTable {
    pub(crate) fn load() -> io::Result<Self> {
        let mut table = std::ptr::null_mut();
        // SAFETY: IP Helper writes the table pointer on success.
        win32(unsafe { GetIfTable2(&raw mut table) })?;
        NonNull::new(table)
            .map(Self)
            .ok_or_else(|| io::Error::other("empty Windows interface table"))
    }

    pub(crate) fn rows(&self) -> &[MIB_IF_ROW2] {
        // SAFETY: the table contains NumEntries initialized SDK rows until FreeMibTable.
        unsafe {
            let table = self.0.as_ptr();
            std::slice::from_raw_parts(
                (&raw const (*table).Table).cast(),
                (*table).NumEntries as usize,
            )
        }
    }
}

impl Drop for InterfaceTable {
    fn drop(&mut self) {
        // SAFETY: the successful table allocation is owned exclusively by self.
        unsafe { FreeMibTable(self.0.as_ptr().cast()) };
    }
}

pub(crate) fn canonical(guid: GUID) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[0..4].copy_from_slice(&guid.data1.to_be_bytes());
    bytes[4..6].copy_from_slice(&guid.data2.to_be_bytes());
    bytes[6..8].copy_from_slice(&guid.data3.to_be_bytes());
    bytes[8..].copy_from_slice(&guid.data4);
    bytes
}

pub(crate) struct WindowsNetwork;

pub(crate) fn broadcast_listener(interface: Interface, port: u16) -> io::Result<Socket> {
    use windows_sys::Win32::Networking::WinSock::{IP_ADD_IFLIST, IP_IFLIST};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    let raw = usize::try_from(socket.as_raw_socket()).expect("Windows socket fits usize");
    // IP_UNICAST_IF selects egress only. A wildcard listener also needs
    // IP_IFLIST to restrict reception to the authorized adapter.
    for (option, value) in [
        (IP_IFLIST, 1_u32.to_ne_bytes()),
        (IP_ADD_IFLIST, interface.index.to_ne_bytes()),
        (IP_UNICAST_IF, interface.index.to_be_bytes()),
    ] {
        // SAFETY: the owned socket and four-byte DWORD remain live for this call.
        unsafe {
            if setsockopt(raw, IPPROTO_IP, option, value.as_ptr(), 4) != 0 {
                return Err(io::Error::from_raw_os_error(WSAGetLastError()));
            }
        }
    }
    socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
    Ok(socket)
}

struct Ipv4Routes(NonNull<MIB_IPFORWARD_TABLE2>);

impl Ipv4Routes {
    fn load() -> io::Result<Self> {
        let mut table = std::ptr::null_mut();
        // SAFETY: IP Helper writes the table pointer on success.
        win32(unsafe { GetIpForwardTable2(AF_INET, &raw mut table) })?;
        NonNull::new(table)
            .map(Self)
            .ok_or_else(|| io::Error::other("empty Windows routing table"))
    }

    fn rows(&self) -> &[MIB_IPFORWARD_ROW2] {
        // SAFETY: the allocation contains NumEntries SDK rows until FreeMibTable.
        unsafe {
            let table = self.0.as_ptr();
            std::slice::from_raw_parts(
                (&raw const (*table).Table).cast(),
                (*table).NumEntries as usize,
            )
        }
    }
}

impl Drop for Ipv4Routes {
    fn drop(&mut self) {
        // SAFETY: the successful route table allocation is owned exclusively by self.
        unsafe { FreeMibTable(self.0.as_ptr().cast()) };
    }
}

pub(crate) fn default_routes() -> io::Result<Vec<(u64, u64, u32, Ipv4Addr)>> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
    };
    let table = Ipv4Routes::load()?;
    let mut result = Vec::new();
    let mut interfaces = HashMap::new();
    for row in table.rows() {
        if row.DestinationPrefix.PrefixLength != 0 {
            continue;
        }
        // SAFETY: the route table is IPv4 and contains an initialized interface LUID.
        let (gateway, luid) = unsafe {
            (
                Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                row.InterfaceLuid.Value,
            )
        };
        if gateway.is_unspecified() {
            continue;
        }
        let entry = interfaces.entry(luid).or_insert_with(|| {
            let mut entry = MIB_IPINTERFACE_ROW {
                Family: AF_INET,
                InterfaceLuid: row.InterfaceLuid,
                ..Default::default()
            };
            // SAFETY: entry is writable and identifies an existing IP interface.
            (unsafe { GetIpInterfaceEntry(&raw mut entry) } == 0).then_some(entry)
        });
        if let Some(entry) = entry
            && entry.InterfaceIndex == row.InterfaceIndex
            && entry.Connected
        {
            result.push((
                u64::from(entry.Metric) + u64::from(row.Metric),
                luid,
                row.InterfaceIndex,
                gateway,
            ));
        }
    }
    result.sort_unstable();
    Ok(result)
}

impl Network for WindowsNetwork {
    fn check(&self, interface: Interface) -> io::Result<()> {
        let row = interface_row(interface.luid)?;
        if row.OperStatus != IfOperStatusUp
            || row.InterfaceIndex != interface.index
            || canonical(row.InterfaceGuid) != interface.guid
        {
            return Err(invalid_interface());
        }
        let scoped = matches!(interface.address, IpAddr::V6(ip) if ip.is_unicast_link_local());
        let table = Table::load(interface.address.is_ipv4())?;
        let mut owned = false;
        for entry in table
            .rows()
            .iter()
            .filter(|row| row_ip(row) == Some(interface.address))
        {
            if luid(entry) == interface.luid && entry.InterfaceIndex == interface.index {
                owned |= entry.DadState == IpDadStatePreferred;
            } else if !scoped && interface_row(luid(entry))?.OperStatus == IfOperStatusUp {
                return Err(invalid_interface());
            }
        }
        if owned {
            Ok(())
        } else {
            Err(invalid_interface())
        }
    }

    fn check_direct_route(&self, interface: Interface, remote: Ipv4Addr) -> io::Result<()> {
        let IpAddr::V4(local) = interface.address else {
            return Err(invalid_route());
        };
        let unicast = Table::load(true)?;
        if !unicast.rows().iter().any(|row| {
            luid(row) == interface.luid
                && row.InterfaceIndex == interface.index
                && row.DadState == IpDadStatePreferred
                && row_ip(row) == Some(interface.address)
                && prefix_contains(local, row.OnLinkPrefixLength, remote)
        }) {
            return Err(invalid_route());
        }
        let mut routes = Vec::new();
        let table = Ipv4Routes::load()?;
        for route in table.rows() {
            // SAFETY: the rows come from the IPv4 table. Prefix and next hop use their IPv4 member.
            let (destination, next_hop, luid) = unsafe {
                (
                    Ipv4Addr::from(
                        route
                            .DestinationPrefix
                            .Prefix
                            .Ipv4
                            .sin_addr
                            .S_un
                            .S_addr
                            .to_ne_bytes(),
                    ),
                    Ipv4Addr::from(route.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                    route.InterfaceLuid.Value,
                )
            };
            let prefix_len = route.DestinationPrefix.PrefixLength;
            if !prefix_contains(destination, prefix_len, remote) {
                continue;
            }
            let entry = interface_row(luid)?;
            if entry.InterfaceIndex != route.InterfaceIndex {
                return Err(invalid_route());
            }
            if entry.OperStatus == IfOperStatusUp {
                routes.push((
                    luid == interface.luid && route.InterfaceIndex == interface.index,
                    prefix_len,
                    next_hop.is_unspecified(),
                ));
            }
        }
        check_peer_routes(&routes)
    }

    fn bind(&self, interface: Interface, address: SocketAddr, stream: bool) -> io::Result<Socket> {
        let (kind, protocol) = if stream {
            (Type::STREAM, Protocol::TCP)
        } else {
            (Type::DGRAM, Protocol::UDP)
        };
        let socket = Socket::new(Domain::for_address(address), kind, Some(protocol))?;
        let (level, option, index) = socket_option(interface);
        let raw = usize::try_from(socket.as_raw_socket()).expect("Windows socket fits usize");
        // SAFETY: the socket remains open and index is a four-byte buffer valid
        // through setsockopt. WSAGetLastError reports the failing call for this thread.
        unsafe {
            if setsockopt(raw, level, option, index.as_ptr(), 4) != 0 {
                return Err(io::Error::from_raw_os_error(WSAGetLastError()));
            }
        }
        socket.bind(&address.into())?;
        if socket
            .local_addr()?
            .as_socket()
            .is_none_or(|bound| bound.ip() != address.ip())
        {
            return Err(invalid_interface());
        }
        Ok(socket)
    }
}

fn prefix_contains(network: Ipv4Addr, prefix_len: u8, addr: Ipv4Addr) -> bool {
    prefix_len != 0
        && u32::from(prefix_len) <= (u32::from(network) ^ u32::from(addr)).leading_zeros()
}

fn check_peer_routes(routes: &[(bool, u8, bool)]) -> io::Result<()> {
    if routes.iter().any(|(selected, _, _)| !selected) {
        return Err(invalid_route());
    }
    let longest = routes
        .iter()
        .map(|(_, len, _)| *len)
        .max()
        .ok_or_else(invalid_route)?;
    if routes
        .iter()
        .any(|(_, len, on_link)| *len == longest && !on_link)
    {
        return Err(invalid_route());
    }
    Ok(())
}

fn socket_option(interface: Interface) -> (i32, i32, [u8; 4]) {
    if interface.address.is_ipv4() {
        (IPPROTO_IP, IP_UNICAST_IF, interface.index.to_be_bytes())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, interface.index.to_ne_bytes())
    }
}

pub(crate) fn win32(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(i32::from_ne_bytes(
            status.to_ne_bytes(),
        )))
    }
}

fn invalid_interface() -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "Windows interface no longer uniquely owns the leased address",
    )
}

fn invalid_route() -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "Windows peer route is missing, indirect, or overlaps another interface",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Networking::WinSock::getsockopt;

    #[test]
    fn direct_peer_route_rejects_overlap_or_a_more_specific_gateway() {
        let route = "192.168.49.0".parse().unwrap();
        let remote = "192.168.49.1".parse().unwrap();
        assert!(!prefix_contains(Ipv4Addr::UNSPECIFIED, 0, remote));
        assert!(!prefix_contains(route, 32, remote));
        assert!(prefix_contains(route, 24, remote));
        assert!(check_peer_routes(&[(true, 24, true), (true, 16, false)]).is_ok());
        assert!(check_peer_routes(&[(true, 24, true), (false, 24, true)]).is_err());
        assert!(check_peer_routes(&[(true, 24, true), (true, 32, false)]).is_err());
        assert!(check_peer_routes(&[]).is_err());
    }

    #[test]
    fn bind_actual_windows_interface_by_luid_index_and_ip() {
        if std::env::var_os("PEER_WINDOWS_DLL_TEST").is_none() {
            return;
        }
        let capabilities = WindowsNetwork;
        let mut verified = 0;
        for ipv4 in [true, false] {
            let Ok(table) = Table::load(ipv4) else {
                continue;
            };
            let interface = table.rows().iter().find_map(|row| {
                let ip = row_ip(row)?;
                if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                    return None;
                }
                let luid = luid(row);
                let iface = interface_row(luid).ok()?;
                let candidate = Interface {
                    address: ip,
                    index: row.InterfaceIndex,
                    luid,
                    guid: canonical(iface.InterfaceGuid),
                };
                capabilities.check(candidate).ok()?;
                Some(candidate)
            });
            let Some(interface) = interface else {
                continue;
            };
            let mut mismatched = interface;
            mismatched.guid[0] ^= 1;
            assert_eq!(
                capabilities.check(mismatched).unwrap_err().kind(),
                io::ErrorKind::AddrNotAvailable
            );
            for stream in [true, false] {
                let address = interface.socket_addr(0);
                let socket = capabilities.bind(interface, address, stream).unwrap();
                let bound = socket.local_addr().unwrap().as_socket().unwrap();
                assert_eq!(bound.ip(), address.ip());
                assert_ne!(bound.port(), 0);
                let (level, option, _) = socket_option(interface);
                let mut selected = [0; 4];
                let mut len = 4;
                let raw = usize::try_from(socket.as_raw_socket()).unwrap();
                // SAFETY: socket remains live, selected and len are writable out buffers.
                let status =
                    unsafe { getsockopt(raw, level, option, selected.as_mut_ptr(), &raw mut len) };
                assert_eq!(status, 0);
                assert_eq!(len, 4);
                assert_eq!(u32::from_ne_bytes(selected), interface.index);
                if stream {
                    socket.listen(1).unwrap();
                }
            }
            verified += 1;
        }
        assert!(
            verified > 0,
            "no live non-loopback Windows interface available"
        );
        eprintln!("Verified Windows binding on {verified} address families");
    }
}
