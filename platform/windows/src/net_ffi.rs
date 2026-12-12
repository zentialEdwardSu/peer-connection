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
                FreeMibTable, GetIfEntry2, GetUnicastIpAddressTable, MIB_IF_ROW2,
                MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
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

pub(crate) fn canonical(guid: GUID) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[0..4].copy_from_slice(&guid.data1.to_be_bytes());
    bytes[4..6].copy_from_slice(&guid.data2.to_be_bytes());
    bytes[6..8].copy_from_slice(&guid.data3.to_be_bytes());
    bytes[8..].copy_from_slice(&guid.data4);
    bytes
}

pub(crate) struct WindowsNetwork;

pub(crate) fn default_routes() -> io::Result<Vec<(u64, u64, u32, Ipv4Addr)>> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIpForwardTable2, GetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
    };
    let mut table = std::ptr::null_mut();
    // SAFETY: IP Helper writes the table pointer on success.
    win32(unsafe { GetIpForwardTable2(AF_INET, &raw mut table) })?;
    let table =
        NonNull::new(table).ok_or_else(|| io::Error::other("empty Windows routing table"))?;
    // SAFETY: the allocation contains exactly NumEntries rows, until FreeMibTable below.
    let rows = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*table.as_ptr()).Table)
                .cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2>(),
            (*table.as_ptr()).NumEntries as usize,
        )
    };
    let mut result = Vec::new();
    let mut interfaces = HashMap::new();
    for row in rows {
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
    // SAFETY: the last borrowed row is out of use, and this call owns the OS allocation.
    unsafe { FreeMibTable(table.as_ptr().cast()) };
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
        Ok(socket)
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Networking::WinSock::getsockopt;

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
