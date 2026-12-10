use std::{
    future::pending,
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
};

use peer_platform::{
    ConnectionPolicy, WirelessAttempt, WirelessDriver, WirelessLease, WirelessPlan,
};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    sync::watch,
};

use crate::{Error, PeerRuntime};

struct HeldLease {
    lease: Arc<dyn WirelessLease>,
    owned: bool,
    generation: u64,
}

impl Drop for HeldLease {
    fn drop(&mut self) {
        // A WLAN restore can wait for an OS event. Keep that wait off the
        // reactor. The guard also runs if a shutting-down executor drops the job.
        struct Release(Arc<dyn WirelessLease>);
        impl Drop for Release {
            fn drop(&mut self) {
                let _ = self.0.close();
            }
        }
        if !self.owned {
            return;
        }
        let release = Release(self.lease.clone());
        if let Ok(executor) = tokio::runtime::Handle::try_current() {
            executor.spawn_blocking(move || drop(release));
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct SocketRoute(Option<Arc<HeldLease>>);

fn lost() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "wireless lease lost")
}

impl PeerRuntime {
    /// Shares the device identity, pin store and revocation registry, routing
    /// every new TCP and UDP socket through the supplied network lease.
    /// The caller retains responsibility for explicitly closing its lease.
    ///
    /// # Errors
    /// Returns an error if the lease has already been lost.
    pub fn on_lease(&self, lease: Arc<dyn WirelessLease>) -> io::Result<Self> {
        let route = SocketRoute(Some(Arc::new(HeldLease {
            lease,
            owned: false,
            generation: 0,
        })));
        route.check()?;
        Ok(self.scoped(route))
    }

    /// Preflights proposals in caller preference order on a blocking worker.
    /// Prepares the first permitted proposal; a failed OS operation is returned
    /// without attempting a second network change. This scope owns the lease.
    ///
    /// # Errors
    /// Returns a denial, expiry, cancellation, driver or lease error.
    pub async fn prepare_wireless(
        &self,
        driver: Arc<dyn WirelessDriver>,
        plans: Vec<WirelessPlan>,
        policy: ConnectionPolicy,
        attempt: WirelessAttempt,
    ) -> Result<Self, Error> {
        struct Cancel(Option<WirelessAttempt>);
        impl Drop for Cancel {
            fn drop(&mut self) {
                if let Some(attempt) = &self.0 {
                    attempt.cancel();
                }
            }
        }
        let deadline = attempt.deadline();
        let mut guard = Cancel(Some(attempt.clone()));
        let task = tokio::task::spawn_blocking(move || {
            let caps = driver.capabilities();
            for plan in &plans {
                attempt.check()?;
                if !caps.roles.contains(&plan.role) {
                    continue;
                }
                let impact = match driver.preflight(plan) {
                    Err(e) if e.kind() == io::ErrorKind::Unsupported => continue,
                    result => result?,
                };
                if !policy.permits(&caps, plan, impact) {
                    continue;
                }
                attempt.check()?;
                let lease = driver.prepare(&attempt, plan)?;
                let held = Arc::new(HeldLease {
                    lease,
                    owned: true,
                    generation: attempt.generation(),
                });
                attempt.check()?;
                if !attempt.was_authorized() || held.lease.role() != plan.role {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "wireless driver returned an unauthorized or mismatched lease",
                    ));
                }
                let route = SocketRoute(Some(held));
                route.check()?;
                return Ok(route);
            }
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no permitted wireless plan",
            ))
        });
        let route = tokio::time::timeout_at(deadline.into(), task)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(io::Error::other)??;
        guard.0.take();
        Ok(self.scoped(route))
    }
}

impl SocketRoute {
    pub(crate) fn lease(&self) -> Option<&dyn WirelessLease> {
        self.0.as_ref().map(|held| held.lease.as_ref())
    }

    pub(crate) fn link(&self, carrier: peer_core::Carrier) -> peer_core::LinkRoute {
        use peer_core::{LinkIdentity, LinkRoute, Medium, NetworkRole};
        use peer_platform::WifiRole;
        let mut link = LinkRoute {
            medium: Medium::Lan,
            carrier,
            local_role: NetworkRole::Unspecified,
            remote_role: NetworkRole::Unspecified,
            identity: LinkIdentity::default(),
        };
        if let Some(h) = &self.0 {
            link.local_role = match h.lease.role() {
                WifiRole::P2pGo => NetworkRole::P2pGo,
                WifiRole::P2pClient => NetworkRole::P2pClient,
                WifiRole::SoftAp => NetworkRole::SoftAp,
                WifiRole::LegacySta => NetworkRole::LegacySta,
            };
            if matches!(h.lease.role(), WifiRole::P2pGo | WifiRole::P2pClient) {
                link.medium = Medium::WifiDirect;
            }
            link.identity = LinkIdentity {
                lease_id: h.lease.lease_id(),
                generation: h.generation,
            };
        }
        link
    }

    pub(crate) fn check(&self) -> io::Result<()> {
        if self.0.as_ref().is_some_and(|h| h.lease.loss().is_lost()) {
            Err(lost())
        } else {
            Ok(())
        }
    }

    pub(crate) async fn lost(&self) {
        if let Some(h) = &self.0 {
            let mut loss = h.lease.loss().subscribe();
            let _ = loss.wait_for(|v| *v).await;
        } else {
            pending::<()>().await;
        }
    }

    /// Holds an owned lease as long as this host or connection can use it.
    pub(crate) fn watch(&self, signal: &watch::Sender<bool>) {
        if self.0.is_some() {
            let route = self.clone();
            let signal = signal.clone();
            tokio::spawn(async move {
                tokio::select! {
                    () = route.lost() => { signal.send_replace(true); }
                    () = signal.closed() => {}
                }
            });
        }
    }

    pub(crate) fn destination(&self, mut address: SocketAddr) -> io::Result<SocketAddr> {
        self.check()?;
        if let Some(h) = &self.0 {
            if h.lease.local_addr().is_ipv4() != address.is_ipv4() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "peer address family differs from lease",
                ));
            }
            if let SocketAddr::V6(ref mut v6) = address
                && v6.ip().is_unicast_link_local()
            {
                let index = h.lease.interface_index();
                if index == 0 || (v6.scope_id() != 0 && v6.scope_id() != index) {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "invalid link-local interface",
                    ));
                }
                v6.set_scope_id(index);
            }
        }
        Ok(address)
    }

    fn verify_local(&self, requested: SocketAddr, actual: SocketAddr) -> io::Result<()> {
        self.check()?;
        if let Some(h) = &self.0
            && (actual.ip() != h.lease.local_addr()
                || requested.is_ipv4() != actual.is_ipv4()
                || (!requested.ip().is_unspecified() && requested.ip() != actual.ip())
                || (requested.port() != 0 && requested.port() != actual.port()))
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "socket address does not match wireless lease",
            ));
        }
        Ok(())
    }

    pub(crate) async fn connect(&self, remote: SocketAddr) -> io::Result<TcpStream> {
        let remote = self.destination(remote)?;
        let socket = if let Some(h) = &self.0 {
            let held = h.clone();
            let socket = tokio::task::spawn_blocking(move || held.lease.tcp_socket())
                .await
                .map_err(io::Error::other)??;
            let local = socket
                .local_addr()?
                .as_socket()
                .ok_or_else(|| io::Error::other("not an IP socket"))?;
            self.verify_local(SocketAddr::new(h.lease.local_addr(), 0), local)?;
            socket.set_nonblocking(true)?;
            TcpSocket::from_std_stream(socket.into())
                .connect(remote)
                .await?
        } else {
            TcpStream::connect(remote).await?
        };
        self.check()?;
        socket.set_nodelay(true)?;
        Ok(socket)
    }

    pub(crate) async fn listen(&self, address: SocketAddr) -> io::Result<TcpListener> {
        self.check()?;
        if let Some(h) = &self.0 {
            let held = h.clone();
            let listener =
                tokio::task::spawn_blocking(move || held.lease.tcp_listener(address.port()))
                    .await
                    .map_err(io::Error::other)??;
            self.verify_local(address, listener.local_addr()?)?;
            listener.set_nonblocking(true)?;
            TcpListener::from_std(listener)
        } else {
            TcpListener::bind(address).await
        }
    }

    pub(crate) async fn udp(&self, address: SocketAddr) -> io::Result<UdpSocket> {
        self.check()?;
        let socket = if let Some(h) = &self.0 {
            let held = h.clone();
            let socket = tokio::task::spawn_blocking(move || held.lease.udp_socket(address.port()))
                .await
                .map_err(io::Error::other)??;
            self.verify_local(address, socket.local_addr()?)?;
            socket
        } else {
            UdpSocket::bind(address)?
        };
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}
