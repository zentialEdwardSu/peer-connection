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

#[derive(Clone)]
struct GatewayRoute {
    generation: u64,
    gateway: IpAddr,
    endpoint: Option<SocketAddr>,
    lease: Lease,
    runtime: PeerRuntime,
}

impl GatewayRoute {
    fn same_interface(&self, lease: &Lease, gateway: IpAddr) -> bool {
        self.gateway == gateway
            && !self.lease.is_lost()
            && !lease.is_lost()
            && self.lease.local_addr() == lease.local_addr()
            && self.lease.path_kind() == lease.path_kind()
            && self.lease.interface_index() == lease.interface_index()
            && self.lease.lease_id() == lease.lease_id()
    }
}

#[derive(Default)]
pub(crate) struct GatewayCache {
    next_request: u64,
    selected: u64,
    published: u64,
    route: Option<GatewayRoute>,
    // A remembered gateway endpoint must not fall back to an unbound dial
    // while its interface is unavailable or a replacement is being probed.
    last_endpoint: Option<SocketAddr>,
}

impl GatewayCache {
    fn begin(&mut self) -> u64 {
        self.next_request += 1;
        self.next_request
    }

    fn invalidate(&mut self, request: u64) {
        if request >= self.selected {
            self.selected = request;
            self.route = None;
        }
    }

    fn select(
        &mut self,
        request: u64,
        gateway: IpAddr,
        lease: Lease,
        base: &PeerRuntime,
    ) -> Result<GatewayRoute, Failure> {
        if let Some(route) = self
            .route
            .as_ref()
            .filter(|r| r.same_interface(&lease, gateway))
        {
            self.selected = self.selected.max(request);
            return Ok(route.clone());
        }
        if request < self.selected {
            return Err(Failure::GatewayUnavailable);
        }
        self.invalidate(request);
        let runtime = base
            .on_local_interface(lease.clone())
            .map_err(|_| Failure::Transport)?;
        let route = GatewayRoute {
            generation: request,
            gateway,
            endpoint: None,
            lease,
            runtime,
        };
        self.route = Some(route.clone());
        Ok(route)
    }

    fn publish(
        &mut self,
        request: u64,
        generation: u64,
        endpoint: Option<SocketAddr>,
    ) -> Result<(), Failure> {
        let route = self
            .route
            .as_mut()
            .filter(|r| r.generation == generation && !r.lease.is_lost())
            .ok_or(Failure::GatewayUnavailable)?;
        if request >= self.published {
            self.published = request;
            route.endpoint = endpoint;
            if endpoint.is_some() {
                self.last_endpoint = endpoint;
            }
        } else if route.endpoint != endpoint {
            return Err(Failure::GatewayPeerUnavailable);
        }
        Ok(())
    }

    fn runtime_for(&self, endpoint: SocketAddr) -> Result<Option<PeerRuntime>, Failure> {
        if self.last_endpoint != Some(endpoint) {
            return Ok(None);
        }
        let route = self
            .route
            .as_ref()
            .filter(|route| route.endpoint == Some(endpoint) && !route.lease.is_lost())
            .ok_or(Failure::GatewayUnavailable)?;
        Ok(Some(route.runtime.clone()))
    }
}

async fn probe_gateway(source: Option<IpAddr>) -> Result<(IpAddr, Lease), Failure> {
    let (ip, lease) = tokio::task::spawn_blocking(move || gateway(source))
        .await
        .map_err(|_| Failure::Transport)?
        .map_err(|_| Failure::GatewayUnavailable)?;
    Ok((ip.into(), lease))
}

pub(crate) async fn gateway_discovery(app: &App) -> Result<(PeerRuntime, Vec<Candidate>), Failure> {
    let request = app.gateway_route.lock().await.begin();
    let (ip, lease) = match probe_gateway(app.interface).await {
        Ok(route) => route,
        Err(error) => {
            app.gateway_route.lock().await.invalidate(request);
            return Err(error);
        }
    };
    let route = app
        .gateway_route
        .lock()
        .await
        .select(request, ip, lease, &app.runtime)?;
    let target = SocketAddr::new(ip, peer_connectiond::DISCOVERY_PORT);
    let mut found = route
        .runtime
        .client()
        .discover(target, Duration::from_millis(350))
        .await?;
    found.retain(|c| c.endpoint.ip() == target.ip());
    let current = probe_gateway(app.interface).await;
    let mut cache = app.gateway_route.lock().await;
    if !current.is_ok_and(|(ip, lease)| route.same_interface(&lease, ip)) {
        cache.invalidate(request);
        return Err(Failure::GatewayUnavailable);
    }
    let endpoint = match found.as_slice() {
        [candidate] => Some(candidate.endpoint),
        _ => None,
    };
    cache.publish(request, route.generation, endpoint)?;
    Ok((route.runtime, found))
}

pub(crate) async fn gateway_host(app: &App) -> Result<(PeerRuntime, SocketAddr), Failure> {
    let (runtime, found) = gateway_discovery(app).await?;
    match found.as_slice() {
        [candidate] => Ok((runtime, candidate.endpoint)),
        _ => Err(Failure::GatewayPeerUnavailable),
    }
}

pub(crate) async fn cached_route(
    app: &App,
    endpoint: SocketAddr,
) -> Result<Option<PeerRuntime>, Failure> {
    app.gateway_route.lock().await.runtime_for(endpoint)
}

pub(crate) async fn outbound(app: &App, endpoint: SocketAddr) -> Result<PeerRuntime, Failure> {
    Ok(cached_route(app, endpoint)
        .await?
        .unwrap_or_else(|| app.runtime.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use peer_platform::{LeaseLoss, Socket};
    use tokio::sync::{Mutex, oneshot};

    struct TestLease {
        index: u32,
        loss: LeaseLoss,
    }

    impl LocalInterfaceLease for TestLease {
        fn path_kind(&self) -> PathKind {
            PathKind::Hotspot
        }
        fn local_addr(&self) -> IpAddr {
            std::net::Ipv4Addr::LOCALHOST.into()
        }
        fn interface_index(&self) -> u32 {
            self.index
        }
        fn loss(&self) -> &LeaseLoss {
            &self.loss
        }
        fn tcp_socket(&self) -> io::Result<Socket> {
            unreachable!()
        }
        fn tcp_listener(&self, _: u16) -> io::Result<std::net::TcpListener> {
            unreachable!()
        }
        fn udp_socket(&self, _: u16) -> io::Result<std::net::UdpSocket> {
            unreachable!()
        }
        fn close(&self) -> io::Result<()> {
            self.loss.mark_lost();
            Ok(())
        }
    }

    #[tokio::test]
    async fn delayed_gateway_results_cannot_replace_a_newer_route_or_endpoint() {
        let directory = tempfile::tempdir().unwrap();
        let runtime = PeerRuntime::open(directory.path().join("device")).unwrap();
        let cache = Arc::new(Mutex::new(GatewayCache::default()));
        let old_lease = Arc::new(TestLease {
            index: 1,
            loss: LeaseLoss::default(),
        });
        let new_lease = Arc::new(TestLease {
            index: 2,
            loss: LeaseLoss::default(),
        });
        let old_endpoint: SocketAddr = "127.0.0.1:9998".parse().unwrap();
        let new_endpoint: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let ip = old_endpoint.ip();
        let (selected, ready) = oneshot::channel();
        let (resume, wait) = oneshot::channel();
        let delayed = tokio::spawn({
            let (runtime, cache, old_lease) = (runtime.clone(), cache.clone(), old_lease.clone());
            async move {
                let (request, route) = {
                    let mut cache = cache.lock().await;
                    let request = cache.begin();
                    let route = cache.select(request, ip, old_lease, &runtime).unwrap();
                    (request, route)
                };
                selected.send(()).unwrap();
                wait.await.unwrap();
                let mut cache = cache.lock().await;
                assert!(matches!(
                    cache.publish(request, route.generation, Some(old_endpoint)),
                    Err(Failure::GatewayUnavailable)
                ));
            }
        });
        ready.await.unwrap();
        {
            let mut cache = cache.lock().await;
            let old_probe = cache.begin();
            let first = cache.begin();
            let active = cache
                .select(first, ip, new_lease.clone(), &runtime)
                .unwrap();
            assert!(matches!(
                cache.select(old_probe, ip, old_lease, &runtime),
                Err(Failure::GatewayUnavailable)
            ));
            let newer = cache.begin();
            let newer_route = cache
                .select(newer, ip, new_lease.clone(), &runtime)
                .unwrap();
            assert_eq!(active.generation, newer_route.generation);
            assert!(
                cache
                    .publish(newer, newer_route.generation, Some(new_endpoint))
                    .is_ok()
            );
            assert!(matches!(
                cache.publish(first, active.generation, Some(old_endpoint)),
                Err(Failure::GatewayPeerUnavailable)
            ));
            assert!(cache.runtime_for(new_endpoint).unwrap().is_some());
        }
        resume.send(()).unwrap();
        delayed.await.unwrap();
        assert!(
            cache
                .lock()
                .await
                .runtime_for(new_endpoint)
                .unwrap()
                .is_some()
        );
        new_lease.close().unwrap();
        let mut cache = cache.lock().await;
        assert!(matches!(
            cache.runtime_for(new_endpoint),
            Err(Failure::GatewayUnavailable)
        ));
        let request = cache.begin();
        let replacement = Arc::new(TestLease {
            index: 3,
            loss: LeaseLoss::default(),
        });
        cache.select(request, ip, replacement, &runtime).unwrap();
        assert!(matches!(
            cache.runtime_for(new_endpoint),
            Err(Failure::GatewayUnavailable)
        ));
        cache.invalidate(request);
        assert!(matches!(
            cache.runtime_for(new_endpoint),
            Err(Failure::GatewayUnavailable)
        ));
        assert!(cache.runtime_for(old_endpoint).unwrap().is_none());
    }
}
