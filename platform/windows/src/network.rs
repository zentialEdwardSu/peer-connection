use crate::wire::{Frame, Tag};
use peer_platform::{LeaseLoss, PathKind, Socket, WifiCredentials, WifiRole, WirelessLease};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, UdpSocket},
    sync::{Arc, Mutex},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Interface {
    pub(crate) address: IpAddr,
    pub(crate) index: u32,
    pub(crate) luid: u64,
    pub(crate) guid: [u8; 16],
}

impl Interface {
    pub(crate) fn parse(frame: &Frame) -> Result<Self, crate::Error> {
        let address = address(frame.get(Tag::Local)?)?;
        if !usable(address) {
            return Err(crate::Error::status("validate WLAN endpoint", 26));
        }
        let index = u32::try_from(frame.number(Tag::IfIndex)?).expect("validated interface index");
        let luid = frame.number(Tag::Luid)?;
        let guid = frame.get(Tag::Guid)?.try_into().expect("validated GUID");
        Ok(Self {
            address,
            index,
            luid,
            guid,
        })
    }

    pub(crate) fn socket_addr(self, port: u16) -> SocketAddr {
        match self.address {
            IpAddr::V6(addr) if addr.is_unicast_link_local() => {
                SocketAddrV6::new(addr, port, 0, self.index).into()
            }
            addr => SocketAddr::new(addr, port),
        }
    }
}

pub(crate) fn address(bytes: &[u8]) -> Result<IpAddr, crate::Error> {
    match bytes.len() {
        4 => Ok(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).expect("checked address length")).into()),
        16 => {
            Ok(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).expect("checked address length")).into())
        }
        _ => Err(crate::Error::status("decode WLAN address", 3)),
    }
}

pub(crate) fn usable(addr: IpAddr) -> bool {
    if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
        return false;
    }
    match addr {
        IpAddr::V4(addr) => addr.octets()[0] != 0 && addr.octets()[0] < 224,
        IpAddr::V6(addr) => addr.to_ipv4_mapped().is_none(),
    }
}

pub(crate) trait Network: Send + Sync {
    fn check(&self, interface: Interface) -> io::Result<()>;
    fn check_direct_route(&self, interface: Interface, remote: Ipv4Addr) -> io::Result<()>;
    fn bind(&self, interface: Interface, addr: SocketAddr, stream: bool) -> io::Result<Socket>;
}

pub(crate) struct Lease {
    pub(crate) network: Arc<dyn Network>,
    pub(crate) interface: Interface,
    pub(crate) remote: Option<IpAddr>,
    pub(crate) frequency_mhz: Option<u32>,
    pub(crate) role: WifiRole,
    pub(crate) strict_sta: bool,
    pub(crate) credentials: Mutex<Option<WifiCredentials>>,
    pub(crate) token: Arc<crate::session::LeaseToken>,
    // Drop the token first so its retirement can reach the native session.
    pub(crate) session: Mutex<Option<Arc<crate::session::Session>>>,
}

impl Lease {
    fn socket(&self, port: u16, stream: bool) -> io::Result<Socket> {
        self.check()?;
        self.network
            .bind(self.interface, self.interface.socket_addr(port), stream)
    }

    pub(crate) fn check(&self) -> io::Result<()> {
        if self.token.loss.is_lost() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Windows wireless lease lost",
            ));
        }
        self.verify_interface()
            .inspect_err(|_| self.token.loss.mark_lost())
    }

    fn verify_interface(&self) -> io::Result<()> {
        self.network.check(self.interface)?;
        if self.strict_sta {
            let Some(IpAddr::V4(remote)) = self.remote else {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            };
            self.network.check_direct_route(self.interface, remote)?;
        }
        Ok(())
    }

    pub(crate) fn verify_sockets(&self) -> io::Result<()> {
        let tcp = self
            .network
            .bind(self.interface, self.interface.socket_addr(0), true)?;
        let udp = self
            .network
            .bind(self.interface, self.interface.socket_addr(0), false)?;
        drop((tcp, udp));
        self.check()
    }
}

impl WirelessLease for Lease {
    fn path_kind(&self) -> PathKind {
        match self.role {
            WifiRole::LegacySta if self.strict_sta => PathKind::DirectWifi,
            WifiRole::LegacySta => PathKind::Lan,
            WifiRole::SoftAp => PathKind::Hotspot,
            WifiRole::P2pGo | WifiRole::P2pClient => PathKind::DirectWifi,
        }
    }

    fn role(&self) -> WifiRole {
        self.role
    }

    fn local_addr(&self) -> IpAddr {
        self.interface.address
    }

    fn operating_frequency_mhz(&self) -> Option<u32> {
        (!self.token.loss.is_lost())
            .then_some(self.frequency_mhz)
            .flatten()
    }

    fn remote_addr(&self) -> Option<IpAddr> {
        self.remote
    }

    fn interface_index(&self) -> u32 {
        self.interface.index
    }

    fn lease_id(&self) -> Option<u64> {
        Some(self.token.id())
    }

    fn loss(&self) -> &LeaseLoss {
        &self.token.loss
    }

    fn tcp_socket(&self) -> io::Result<Socket> {
        let socket = self.socket(0, true)?;
        self.check()?;
        Ok(socket)
    }

    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        let socket = self.socket(port, true)?;
        socket.listen(128)?;
        self.check()?;
        Ok(socket.into())
    }

    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        let socket = self.socket(port, false)?;
        self.check()?;
        Ok(socket.into())
    }

    fn credentials(&self) -> Option<WifiCredentials> {
        if self.token.loss.is_lost() {
            return None;
        }
        let credentials = self.credentials.lock().unwrap();
        credentials.as_ref().map(|value| WifiCredentials {
            ssid: value.ssid.clone(),
            passphrase: value.passphrase.clone(),
        })
    }

    fn close(&self) -> io::Result<()> {
        self.credentials.lock().unwrap().take();
        let mut owner = self.session.lock().unwrap();
        let result = self.token.close();
        owner.take();
        result
    }
}
