use std::{
    io,
    net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket},
};

use peer_platform::{LeaseLoss, PathKind, Socket, WifiRole, WirelessLease};
use peer_platform_linux::BoundInterface;

use super::supervisor::{GroupSupervisor, Ready};

pub(super) struct KindleGroupLease {
    supervisor: GroupSupervisor,
    bound: BoundInterface,
    owner: Ipv4Addr,
    generation: u64,
    frequency: u32,
}

impl KindleGroupLease {
    pub(super) fn new(
        owner: Ipv4Addr,
        supervisor: GroupSupervisor,
        ready: Ready,
    ) -> io::Result<Self> {
        let bound = BoundInterface::open_kind("p2p0", ready.source.into(), PathKind::DirectWifi)?
            .require_device_binding();
        if bound.interface_index() != ready.interface_index || supervisor.loss().is_lost() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(Self {
            supervisor,
            bound,
            owner,
            generation: ready.generation,
            frequency: ready.frequency,
        })
    }

    fn socket<T>(&self, open: impl FnOnce(&BoundInterface) -> io::Result<T>) -> io::Result<T> {
        if self.is_lost() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let result = open(&self.bound);
        if self.bound.loss().is_lost() {
            self.loss().mark_lost();
        }
        if self.is_lost() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        result
    }
}

impl WirelessLease for KindleGroupLease {
    fn path_kind(&self) -> PathKind {
        PathKind::DirectWifi
    }
    fn role(&self) -> WifiRole {
        WifiRole::LegacySta
    }
    fn operating_frequency_mhz(&self) -> Option<u32> {
        Some(self.frequency)
    }
    fn remote_addr(&self) -> Option<IpAddr> {
        Some(self.owner.into())
    }
    fn local_addr(&self) -> IpAddr {
        self.bound.local_addr().ip()
    }
    fn interface_index(&self) -> u32 {
        self.bound.interface_index()
    }
    fn lease_id(&self) -> Option<u64> {
        Some(self.generation)
    }
    fn loss(&self) -> &LeaseLoss {
        self.supervisor.loss()
    }
    fn tcp_socket(&self) -> io::Result<Socket> {
        self.socket(BoundInterface::tcp_socket)
    }
    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        self.socket(|bound| bound.tcp_listener(port))
    }
    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        self.socket(|bound| bound.udp_socket(port))
    }
    fn close(&self) -> io::Result<()> {
        self.supervisor.close()
    }
}
