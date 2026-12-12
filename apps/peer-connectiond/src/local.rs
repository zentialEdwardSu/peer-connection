//! Existing IP interfaces. Selecting an interface only binds application sockets.
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use peer_platform::{LocalInterfaceLease, PathKind};
use peer_runtime::{Candidate, PeerRuntime};
use serde::Serialize;

use crate::{App, Failure};

type Lease = Arc<dyn LocalInterfaceLease>;

#[derive(Serialize)]
pub(crate) struct Interface {
    name: String,
    index: u32,
    address: IpAddr,
    path: &'static str,
}

pub(crate) async fn inventory() -> io::Result<Vec<Interface>> {
    tokio::task::spawn_blocking(interfaces)
        .await
        .map_err(io::Error::other)?
}

#[cfg(windows)]
fn interfaces() -> io::Result<Vec<Interface>> {
    Ok(peer_platform_windows::windows_local_interfaces()?
        .into_iter()
        .map(|i| Interface {
            name: i.name,
            index: i.index,
            address: i.address.into(),
            path: i.kind.as_str(),
        })
        .collect())
}

#[cfg(target_os = "linux")]
fn interfaces() -> io::Result<Vec<Interface>> {
    let mut entries = Vec::new();
    for i in peer_platform_linux::interfaces()? {
        if !i.is_up || i.is_loopback {
            continue;
        }
        let kind = if peer_platform_linux::is_group_interface(&i.name) {
            PathKind::DirectWifi
        } else if peer_platform_linux::is_usb_network_interface(&i.name)? {
            PathKind::Usb
        } else {
            PathKind::Lan
        };
        for address in i.addresses {
            entries.push(Interface {
                name: i.name.clone(),
                index: i.index,
                address: address.ip(),
                path: kind.as_str(),
            });
        }
    }
    Ok(entries)
}

#[cfg(not(any(target_os = "linux", windows)))]
fn interfaces() -> io::Result<Vec<Interface>> {
    Ok(Vec::new())
}

#[cfg(target_os = "linux")]
pub(crate) fn lease(ip: IpAddr) -> io::Result<Lease> {
    let mut matching = interfaces()?.into_iter().filter(|i| i.address == ip);
    let i = matching.next().ok_or(io::ErrorKind::AddrNotAvailable)?;
    if matching.next().is_some() {
        return Err(io::ErrorKind::AddrNotAvailable.into());
    }
    let kind = if i.path == PathKind::DirectWifi.as_str() {
        PathKind::DirectWifi
    } else if i.path == PathKind::Usb.as_str() {
        PathKind::Usb
    } else {
        PathKind::Lan
    };
    Ok(Arc::new(peer_platform_linux::BoundInterface::open_kind(
        &i.name, ip, kind,
    )?))
}

#[cfg(windows)]
pub(crate) fn lease(ip: IpAddr) -> io::Result<Lease> {
    let all = peer_platform_windows::windows_local_interfaces()?;
    let mut matching = all.iter().filter(|i| IpAddr::V4(i.address) == ip);
    let i = matching.next().ok_or(io::ErrorKind::AddrNotAvailable)?;
    if matching.next().is_some() {
        return Err(io::ErrorKind::AddrNotAvailable.into());
    }
    i.open()
}

#[cfg(not(any(target_os = "linux", windows)))]
pub(crate) fn lease(_: IpAddr) -> io::Result<Lease> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(target_os = "linux")]
fn gateway(source: Option<IpAddr>) -> io::Result<(Ipv4Addr, Lease)> {
    use peer_platform_linux::{BoundInterface, default_ipv4_gateway, is_usb_network_interface};
    let route = default_ipv4_gateway()?.ok_or(io::ErrorKind::NetworkUnreachable)?;
    let kind = if is_usb_network_interface(&route.interface)? {
        PathKind::Usb
    } else {
        PathKind::Hotspot
    };
    let bound = match source {
        Some(ip) => BoundInterface::open_kind(&route.interface, ip, kind)?,
        None => BoundInterface::open_ipv4(&route.interface, kind)?,
    };
    Ok((route.address, Arc::new(bound)))
}

#[cfg(windows)]
fn gateway(source: Option<IpAddr>) -> io::Result<(Ipv4Addr, Lease)> {
    let mut route = peer_platform_windows::windows_ipv4_gateways()?
        .into_iter()
        .find(|g| source.is_none_or(|ip| ip == IpAddr::V4(g.interface.address)))
        .ok_or(io::ErrorKind::NetworkUnreachable)?;
    if route.interface.kind == PathKind::Lan {
        route.interface.kind = PathKind::Hotspot;
    }
    Ok((route.gateway, route.interface.open()?))
}

#[cfg(not(any(target_os = "linux", windows)))]
fn gateway(_: Option<IpAddr>) -> io::Result<(Ipv4Addr, Lease)> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(crate) struct GatewayRoute {
    endpoint: SocketAddr,
    lease: Lease,
    runtime: PeerRuntime,
}

impl GatewayRoute {
    fn same_interface(&self, lease: &Lease, gateway: IpAddr) -> bool {
        self.endpoint.ip() == gateway
            && !self.lease.is_lost()
            && self.lease.local_addr() == lease.local_addr()
            && self.lease.path_kind() == lease.path_kind()
            && self.lease.interface_index() == lease.interface_index()
            && self.lease.lease_id() == lease.lease_id()
    }
}

pub(crate) async fn gateway_discovery(app: &App) -> Result<(PeerRuntime, Vec<Candidate>), Failure> {
    let source = app.interface;
    let (ip, lease) = tokio::task::spawn_blocking(move || gateway(source))
        .await
        .map_err(|_| Failure::Transport)?
        .map_err(|_| Failure::GatewayUnavailable)?;
    let target = SocketAddr::new(ip.into(), peer_connectiond::DISCOVERY_PORT);
    let mut cached = app.gateway_route.lock().await;
    let (runtime, lease) = match cached.as_ref() {
        Some(route) if route.same_interface(&lease, target.ip()) => {
            (route.runtime.clone(), route.lease.clone())
        }
        _ => {
            cached.take();
            let runtime = app
                .runtime
                .on_local_interface(lease.clone())
                .map_err(|_| Failure::Transport)?;
            (runtime, lease)
        }
    };
    let mut found = runtime
        .client()
        .discover(target, Duration::from_millis(350))
        .await?;
    found.retain(|c| c.endpoint.ip() == target.ip());
    if let [candidate] = found.as_slice() {
        *cached = Some(GatewayRoute {
            endpoint: candidate.endpoint,
            runtime: runtime.clone(),
            lease,
        });
    } else {
        cached.take();
    }
    Ok((runtime, found))
}

pub(crate) async fn gateway_host(app: &App) -> Result<(PeerRuntime, SocketAddr), Failure> {
    let (runtime, found) = gateway_discovery(app).await?;
    match found.as_slice() {
        [candidate] => Ok((runtime, candidate.endpoint)),
        _ => Err(Failure::GatewayPeerUnavailable),
    }
}

pub(crate) async fn cached_route(app: &App, endpoint: SocketAddr) -> Option<PeerRuntime> {
    app.gateway_route
        .lock()
        .await
        .as_ref()
        .filter(|route| route.endpoint == endpoint)
        .map(|route| route.runtime.clone())
}

pub(crate) async fn outbound(app: &App, endpoint: SocketAddr) -> PeerRuntime {
    cached_route(app, endpoint)
        .await
        .unwrap_or_else(|| app.runtime.clone())
}
