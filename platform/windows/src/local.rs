use crate::{
    adapter_devices::{self, AdapterKind},
    ics,
    net_ffi::{self, WindowsNetwork},
    network::{Interface, Network, usable},
};
use peer_platform::{LeaseLoss, LocalInterfaceLease, PathKind, Socket};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket},
    sync::Arc,
};
use windows_sys::Win32::{
    NetworkManagement::{IpHelper::IF_TYPE_SOFTWARE_LOOPBACK, Ndis::IfOperStatusUp},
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
        let len = row
            .Alias
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(row.Alias.len());
        let index = row.InterfaceIndex;
        result.push(WindowsLocalInterface {
            name: String::from_utf16_lossy(&row.Alias[..len]),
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
        return Some(first);
    };
    let mut best = None;
    let mut best_prefix = None;
    for candidate in [first, second].into_iter().chain(candidates) {
        let prefix = candidate.prefix_len;
        let offset = u32::from(candidate.address) ^ u32::from(gateway);
        if u32::from(prefix) > offset.leading_zeros() {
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
        let gw = "192.0.2.65".parse().unwrap();
        assert_eq!(
            gateway_source([&a, &b].into_iter(), gw).unwrap().address,
            b.address
        );
        assert!(gateway_source([&a, &b, &c].into_iter(), gw).is_none());
        assert!(gateway_source([&a, &b].into_iter(), "198.51.100.1".parse().unwrap()).is_none());
    }
}
