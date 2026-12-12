//! Route binding for standalone hardware measurements.

use peer_runtime::PeerRuntime;
use std::{env, error::Error, net::IpAddr};

type RouteResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

pub fn configure(runtime: PeerRuntime) -> RouteResult<PeerRuntime> {
    let interface = env::var("PEER_BENCH_INTERFACE").ok();
    let source = env::var("PEER_BENCH_SOURCE").ok();
    match source {
        Some(source) => {
            Ok(runtime.on_local_interface(open(source.parse()?, interface.as_deref())?)?)
        }
        None if interface.is_some() => {
            Err("PEER_BENCH_INTERFACE requires PEER_BENCH_SOURCE".into())
        }
        None => Ok(runtime),
    }
}

#[cfg(target_os = "linux")]
fn open(
    source: IpAddr,
    interface: Option<&str>,
) -> RouteResult<std::sync::Arc<dyn peer_platform::LocalInterfaceLease>> {
    use peer_platform::PathKind;
    use peer_platform_linux::{
        BoundInterface, interfaces, is_group_interface, is_usb_network_interface,
    };

    let available = interfaces()?;
    let mut matching = available.iter().filter(|entry| {
        entry.is_up
            && interface.is_none_or(|name| name == entry.name)
            && entry.addresses.iter().any(|address| address.ip() == source)
    });
    let interface = matching
        .next()
        .ok_or("source address is absent from the selected interface")?;
    if matching.next().is_some() {
        return Err("source address is ambiguous; set PEER_BENCH_INTERFACE".into());
    }
    let kind = if is_group_interface(&interface.name) {
        PathKind::DirectWifi
    } else if is_usb_network_interface(&interface.name)? {
        PathKind::Usb
    } else {
        PathKind::Lan
    };
    Ok(std::sync::Arc::new(BoundInterface::open_kind(
        &interface.name,
        source,
        kind,
    )?))
}

#[cfg(windows)]
fn open(
    source: IpAddr,
    interface: Option<&str>,
) -> RouteResult<std::sync::Arc<dyn peer_platform::LocalInterfaceLease>> {
    let mut matching = peer_platform_windows::windows_local_interfaces()?
        .into_iter()
        .filter(|entry| {
            IpAddr::V4(entry.address) == source
                && interface.is_none_or(|name| name.eq_ignore_ascii_case(&entry.name))
        });
    let selected = matching
        .next()
        .ok_or("source address is absent from the selected IPv4 adapter")?;
    if matching.next().is_some() {
        return Err("source address is ambiguous; set PEER_BENCH_INTERFACE".into());
    }
    Ok(selected.open()?)
}

#[cfg(target_os = "android")]
fn open(
    source: IpAddr,
    interface: Option<&str>,
) -> RouteResult<std::sync::Arc<dyn peer_platform::LocalInterfaceLease>> {
    use peer_platform::{LeaseLoss, LocalInterfaceLease, PathKind};
    use socket2::{Domain, Socket, Type};
    use std::{
        io,
        net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket},
    };

    struct AndroidGroup {
        address: Ipv4Addr,
        interface: String,
        loss: LeaseLoss,
    }

    impl AndroidGroup {
        fn socket(&self, kind: Type, port: u16) -> io::Result<Socket> {
            if self.loss.is_lost() {
                return Err(io::Error::from(io::ErrorKind::NotConnected));
            }
            let socket = Socket::new(Domain::IPV4, kind, None)?;
            socket.bind_device(Some(self.interface.as_bytes()))?;
            socket.bind(&SocketAddrV4::new(self.address, port).into())?;
            Ok(socket)
        }
    }

    impl LocalInterfaceLease for AndroidGroup {
        fn path_kind(&self) -> PathKind {
            PathKind::DirectWifi
        }
        fn local_addr(&self) -> IpAddr {
            self.address.into()
        }
        fn interface_index(&self) -> u32 {
            0
        } // This standalone lease accepts IPv4 only.
        fn loss(&self) -> &LeaseLoss {
            &self.loss
        }
        fn tcp_socket(&self) -> io::Result<Socket> {
            self.socket(Type::STREAM, 0)
        }
        fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
            let socket = self.socket(Type::STREAM, port)?;
            socket.listen(32)?;
            Ok(socket.into())
        }
        fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
            Ok(self.socket(Type::DGRAM, port)?.into())
        }
        fn close(&self) -> io::Result<()> {
            self.loss.mark_lost();
            Ok(())
        }
    }

    let IpAddr::V4(address) = source else {
        return Err("Android group binding requires an IPv4 address".into());
    };
    let interface = interface.ok_or("Android group binding requires PEER_BENCH_INTERFACE")?;
    Ok(std::sync::Arc::new(AndroidGroup {
        address,
        interface: interface.to_owned(),
        loss: LeaseLoss::default(),
    }))
}

#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
fn open(
    _: IpAddr,
    _: Option<&str>,
) -> RouteResult<std::sync::Arc<dyn peer_platform::LocalInterfaceLease>> {
    Err("source routing is unavailable on this platform".into())
}
