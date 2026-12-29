use crate::{
    adapter_devices::{self, AdapterKind},
    ics,
    net_ffi::{self, WindowsNetwork},
    network::{Interface, Network, usable},
};
use peer_platform::{LeaseLoss, LocalInterfaceLease, PathKind, Socket};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket},
    sync::Arc,
};
use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{
            IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2,
        },
        Ndis::{IfOperStatusUp, NdisPhysicalMediumNative802_11, NdisPhysicalMediumWirelessLan},
    },
    Networking::WinSock::IpDadStatePreferred,
};

/// An active IPv4 address and its Windows interface identity.
#[derive(Clone)]
pub struct WindowsLocalInterface {
    /// OS adapter alias.
    pub name: String,
    /// Interface index.
    pub index: u32,
    /// Local unicast IP.
    pub address: Ipv4Addr,
    /// Discovered path or selected gateway connection kind.
    pub kind: PathKind,
    native: Interface,
    prefix_len: u8,
}

/// Connected default route and its source interface.
pub struct WindowsIpv4Gateway {
    /// First hop of this route.
    pub gateway: Ipv4Addr,
    /// Binding used for discovery and handshake.
    pub interface: WindowsLocalInterface,
}

/// OS identity of a hardware network adapter, independent of IP configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsPhysicalAdapter {
    /// OS adapter alias.
    pub name: String,
    /// Interface index.
    pub index: u32,
    /// Interface GUID in RFC 4122 byte order.
    pub guid: [u8; 16],
    /// Whether the underlying medium is Wi-Fi.
    pub is_wifi: bool,
}

/// Lists hardware network adapters, including disconnected adapters.
///
/// # Errors
/// Fails when Windows cannot enumerate its interface table.
pub fn windows_physical_adapters() -> io::Result<Vec<WindowsPhysicalAdapter>> {
    let mut result: Vec<_> = net_ffi::InterfaceTable::load()?
        .rows()
        .iter()
        .filter_map(physical_adapter)
        .collect();
    result.sort_unstable_by_key(|adapter| adapter.index);
    Ok(result)
}

fn adapter_name(alias: &[u16]) -> String {
    let end = alias.iter().position(|c| *c == 0).unwrap_or(alias.len());
    String::from_utf16_lossy(&alias[..end])
}

fn physical_adapter(row: &MIB_IF_ROW2) -> Option<WindowsPhysicalAdapter> {
    // HardwareInterface is the first bit in the IP Helper status bitfield.
    if row.InterfaceAndOperStatusFlags._bitfield & 1 == 0 || row.InterfaceIndex == 0 {
        return None;
    }
    Some(WindowsPhysicalAdapter {
        name: adapter_name(&row.Alias),
        index: row.InterfaceIndex,
        guid: net_ffi::canonical(row.InterfaceGuid),
        is_wifi: row.Type == IF_TYPE_IEEE80211
            || row.PhysicalMediumType == NdisPhysicalMediumNative802_11
            || row.PhysicalMediumType == NdisPhysicalMediumWirelessLan,
    })
}

/// Reads current IPv4 LAN addresses and the active Wi-Fi SSID.
///
/// # Errors
/// Returns the address enumeration error or [`io::ErrorKind::AddrNotAvailable`]
/// when there are no eligible LAN addresses.
pub fn windows_lan_info() -> io::Result<crate::LanInfo> {
    let table = net_ffi::Table::load(true)?;
    let mut seen = HashSet::new();
    let mut addresses = Vec::new();
    for (_, luid, index, _) in net_ffi::default_routes()? {
        if !seen.insert((luid, index)) {
            continue;
        }
        let Ok(adapter) = net_ffi::interface_row(luid) else {
            continue;
        };
        if adapter.OperStatus != IfOperStatusUp
            || adapter.InterfaceIndex != index
            || !matches!(adapter.Type, IF_TYPE_IEEE80211 | IF_TYPE_ETHERNET_CSMACD)
        {
            continue;
        }
        let description = adapter_name(&adapter.Description);
        if ["Hyper-V", "Virtual", "VPN"]
            .iter()
            .any(|name| description.contains(name))
        {
            continue;
        }
        for row in table.rows() {
            if row.InterfaceIndex == index
                && net_ffi::luid(row) == luid
                && let Some(IpAddr::V4(address)) = net_ffi::row_ip(row)
                && !address.is_link_local()
            {
                addresses.push((adapter.Type != IF_TYPE_IEEE80211, address));
            }
        }
    }
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "No LAN IPv4 address is available",
        ));
    }
    addresses.sort_by_key(|(ethernet, _)| *ethernet);
    Ok(crate::LanInfo {
        addresses: addresses.into_iter().map(|(_, address)| address).collect(),
        ssid: crate::wlan::connected_ssid(),
    })
}

/// Enumerates live non-loopback IPv4 interfaces using IP Helper.
/// # Errors
/// Fails when the unicast table is unavailable.
pub fn windows_local_interfaces() -> io::Result<Vec<WindowsLocalInterface>> {
    let devices = adapter_devices::adapters().unwrap_or_default();
    let shared = ics::private_adapters().unwrap_or_default();
    let mut result = Vec::new();
    let mut adapters = HashMap::new();
    for item in net_ffi::Table::load(true)?.rows() {
        let Some(IpAddr::V4(address)) = net_ffi::row_ip(item) else {
            continue;
        };
        let luid = net_ffi::luid(item);
        if item.DadState != IpDadStatePreferred || !usable(address.into()) {
            continue;
        }
        let Some(row) = adapters
            .entry(luid)
            .or_insert_with(|| net_ffi::interface_row(luid).ok())
            .as_ref()
        else {
            continue;
        };
        if row.OperStatus != IfOperStatusUp
            || row.Type == IF_TYPE_SOFTWARE_LOOPBACK
            || row.InterfaceIndex != item.InterfaceIndex
        {
            continue;
        }
        let guid = net_ffi::canonical(row.InterfaceGuid);
        let kind = match devices.get(&guid) {
            Some(AdapterKind::Usb) => PathKind::Usb,
            Some(AdapterKind::WifiDirect) if shared.contains(&guid) => PathKind::Hotspot,
            Some(AdapterKind::WifiDirect) => PathKind::DirectWifi,
            None => PathKind::Lan,
        };
        let index = row.InterfaceIndex;
        result.push(WindowsLocalInterface {
            name: adapter_name(&row.Alias),
            address,
            index,
            kind,
            prefix_len: item.OnLinkPrefixLength,
            native: Interface {
                address: address.into(),
                index,
                luid,
                guid,
            },
        });
    }
    Ok(result)
}

/// Enumerates usable IPv4 gateways in order of routing cost.
/// # Errors
/// Fails if route or address tables are unavailable.
pub fn windows_ipv4_gateways() -> io::Result<Vec<WindowsIpv4Gateway>> {
    let interfaces = windows_local_interfaces()?;
    Ok(net_ffi::default_routes()?
        .into_iter()
        .filter_map(|(_, luid, index, gateway)| {
            let candidates = interfaces
                .iter()
                .filter(|i| i.native.luid == luid && i.index == index);
            Some(WindowsIpv4Gateway {
                gateway,
                interface: gateway_source(candidates, gateway)?.clone(),
            })
        })
        .collect())
}

fn gateway_source<'a>(
    mut candidates: impl Iterator<Item = &'a WindowsLocalInterface>,
    gateway: Ipv4Addr,
) -> Option<&'a WindowsLocalInterface> {
    let first = candidates.next()?;
    let Some(second) = candidates.next() else {
        return (first.prefix_len != 0).then_some(first);
    };
    let mut best = None;
    let mut best_prefix = None;
    for candidate in [first, second].into_iter().chain(candidates) {
        let prefix = candidate.prefix_len;
        let offset = u32::from(candidate.address) ^ u32::from(gateway);
        if prefix == 0 || u32::from(prefix) > offset.leading_zeros() {
            continue;
        }
        if best_prefix.is_none_or(|best| prefix > best) {
            best = Some(candidate);
            best_prefix = Some(prefix);
        } else if best_prefix == Some(prefix) {
            best = None;
        }
    }
    best
}

impl WindowsLocalInterface {
    /// Actual on-link prefix length from the assigned IPv4 address.
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Opens a lease on this exact adapter and IP without changing system routing.
    /// # Errors
    /// Fails if the address is no longer present.
    pub fn open(&self) -> io::Result<Arc<dyn LocalInterfaceLease>> {
        WindowsNetwork.check(self.native)?;
        Ok(Arc::new(Bound {
            interface: self.clone(),
            loss: LeaseLoss::default(),
        }))
    }
}

struct Bound {
    interface: WindowsLocalInterface,
    loss: LeaseLoss,
}
impl Bound {
    fn socket(&self, port: u16, stream: bool) -> io::Result<Socket> {
        if self.loss.is_lost() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let native = self.interface.native;
        WindowsNetwork
            .check(native)
            .inspect_err(|_| self.loss.mark_lost())?;
        let result = WindowsNetwork.bind(native, native.socket_addr(port), stream);
        WindowsNetwork
            .check(native)
            .inspect_err(|_| self.loss.mark_lost())?;
        if self.loss.is_lost() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        result
    }
}
impl LocalInterfaceLease for Bound {
    fn path_kind(&self) -> PathKind {
        self.interface.kind
    }
    fn local_addr(&self) -> IpAddr {
        self.interface.address.into()
    }
    fn interface_index(&self) -> u32 {
        self.interface.index
    }
    fn loss(&self) -> &LeaseLoss {
        &self.loss
    }
    fn refresh_loss(&self) {
        if !self.loss.is_lost() && WindowsNetwork.check(self.interface.native).is_err() {
            self.loss.mark_lost();
        }
    }
    fn tcp_socket(&self) -> io::Result<Socket> {
        self.socket(0, true)
    }
    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        let sock = self.socket(port, true)?;
        sock.listen(128)?;
        Ok(sock.into())
    }
    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        self.socket(port, false).map(Into::into)
    }
    fn discovery_socket(&self, port: u16) -> io::Result<UdpSocket> {
        self.refresh_loss();
        if self.loss.is_lost() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let socket = net_ffi::broadcast_listener(self.interface.native, port)?;
        WindowsNetwork
            .check(self.interface.native)
            .inspect_err(|_| self.loss.mark_lost())?;
        Ok(socket.into())
    }
    fn close(&self) -> io::Result<()> {
        self.loss.mark_lost();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_gateway_uses_a_unique_longest_source_prefix() {
        let fixture = |address: &str, prefix_len| {
            let address: Ipv4Addr = address.parse().unwrap();
            WindowsLocalInterface {
                name: "fixture".into(),
                index: 1,
                address,
                kind: PathKind::Lan,
                native: Interface {
                    address: address.into(),
                    index: 1,
                    luid: 2,
                    guid: [1; 16],
                },
                prefix_len,
            }
        };
        let a = fixture("192.0.2.10", 24);
        let b = fixture("192.0.2.74", 26);
        let c = fixture("192.0.2.75", 26);
        assert_eq!(b.prefix_len(), 26);
        let gw = "192.0.2.65".parse().unwrap();
        let unknown = fixture("192.0.2.66", 0);
        assert!(gateway_source([&unknown].into_iter(), gw).is_none());
        assert!(
            gateway_source([&unknown, &a].into_iter(), "198.51.100.1".parse().unwrap()).is_none()
        );
        assert_eq!(
            gateway_source([&a, &b].into_iter(), gw).unwrap().address,
            b.address
        );
        assert!(gateway_source([&a, &b, &c].into_iter(), gw).is_none());
        assert!(gateway_source([&a, &b].into_iter(), "198.51.100.1".parse().unwrap()).is_none());
    }

    #[test]
    fn physical_adapter_excludes_virtual_and_retains_unconfigured_wifi() {
        let mut row = MIB_IF_ROW2 {
            InterfaceGuid: windows_sys::core::GUID::from_u128(
                0x12345678_1234_4321_2468_001122334455,
            ),
            InterfaceIndex: 9,
            Type: IF_TYPE_IEEE80211,
            ..Default::default()
        };
        row.Alias[..5].copy_from_slice(&[0x57, 0x69, 0x46, 0x69, 0]);
        assert!(physical_adapter(&row).is_none());
        row.InterfaceAndOperStatusFlags._bitfield = 1;
        assert_eq!(
            physical_adapter(&row),
            Some(WindowsPhysicalAdapter {
                name: "WiFi".into(),
                index: 9,
                guid: 0x12345678_1234_4321_2468_001122334455_u128.to_be_bytes(),
                is_wifi: true,
            })
        );
    }
}
