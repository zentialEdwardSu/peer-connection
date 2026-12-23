use std::{
    future::pending,
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::{Arc, OnceLock, Weak},
};

use peer_platform::{
    ConnectionPolicy, LeaseLoss, LocalInterfaceLease, PathKind, WifiRole, WirelessAttempt,
    WirelessDriver, WirelessLease, WirelessPlan,
};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    sync::watch,
};

use crate::{Error, PeerRuntime};

struct WirelessInterface(Arc<dyn WirelessLease>);

impl LocalInterfaceLease for WirelessInterface {
    fn path_kind(&self) -> PathKind {
        self.0.path_kind()
    }

    fn local_addr(&self) -> IpAddr {
        self.0.local_addr()
    }

    fn interface_index(&self) -> u32 {
        self.0.interface_index()
    }

    fn lease_id(&self) -> Option<u64> {
        self.0.lease_id()
    }

    fn loss(&self) -> &LeaseLoss {
        self.0.loss()
    }

    fn tcp_socket(&self) -> io::Result<peer_platform::Socket> {
        self.0.tcp_socket()
    }

    fn tcp_listener(&self, port: u16) -> io::Result<std::net::TcpListener> {
        self.0.tcp_listener(port)
    }

    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        self.0.udp_socket(port)
    }

    fn close(&self) -> io::Result<()> {
        self.0.close()
    }
}

struct HeldLease {
    lease: Arc<dyn LocalInterfaceLease>,
    wireless: Option<Arc<dyn WirelessLease>>,
    owned: bool,
    closed: OnceLock<Result<(), io::ErrorKind>>,
    generation: u64,
}

struct CancelPreparation(Option<WirelessAttempt>);

impl Drop for CancelPreparation {
    fn drop(&mut self) {
        if let Some(attempt) = &self.0 {
            attempt.cancel();
        }
    }
}

impl Drop for HeldLease {
    fn drop(&mut self) {
        // A WLAN restore can wait for an OS event. Keep that wait off the
        // reactor. The guard also runs if a shutting-down executor drops the job.
        struct Release(Arc<dyn LocalInterfaceLease>);
        impl Drop for Release {
            fn drop(&mut self) {
                let _ = self.0.close();
            }
        }
        if !self.owned || self.closed.get().is_some() {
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

#[derive(Clone)]
pub(crate) struct RouteIdentity(Option<Weak<HeldLease>>);

impl RouteIdentity {
    pub(crate) fn is_live(&self) -> bool {
        self.0.as_ref().is_none_or(|scope| {
            scope
                .upgrade()
                .is_some_and(|held| !held.lease.loss().is_lost())
        })
    }
}

fn lost() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "local interface lease lost")
}

impl PeerRuntime {
    /// Shares the device identity, pin store and revocation registry, routing
    /// every new TCP and UDP socket through the supplied network lease.
    /// The caller retains responsibility for explicitly closing its lease.
    ///
    /// # Errors
    /// Returns an error if the lease has already been lost.
    pub fn on_lease(&self, lease: Arc<dyn WirelessLease>) -> io::Result<Self> {
        self.with_interface(Arc::new(WirelessInterface(lease.clone())), Some(lease))
    }

    /// Shares identity and pins while routing new sockets through the given interface.
    /// The caller retains responsibility for explicitly closing its lease.
    ///
    /// # Errors
    /// Returns an error if the lease has already been lost.
    pub fn on_local_interface(&self, lease: Arc<dyn LocalInterfaceLease>) -> io::Result<Self> {
        self.with_interface(lease, None)
    }

    fn with_interface(
        &self,
        lease: Arc<dyn LocalInterfaceLease>,
        wireless: Option<Arc<dyn WirelessLease>>,
    ) -> io::Result<Self> {
        let route = SocketRoute(Some(Arc::new(HeldLease {
            lease,
            wireless,
            owned: false,
            closed: OnceLock::new(),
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
        let deadline = attempt.deadline();
        let mut guard = CancelPreparation(Some(attempt.clone()));
        let task = prepare_on_worker(driver, plans, policy, attempt);
        let route = tokio::time::timeout_at(deadline.into(), task)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(io::Error::other)??;
        guard.0.take();
        Ok(self.scoped(route))
    }

    /// Wait for the platform worker to finish cleanup even when the handoff is cancelled.
    pub(crate) async fn prepare_wireless_drained(
        &self,
        driver: Arc<dyn WirelessDriver>,
        plan: WirelessPlan,
        policy: ConnectionPolicy,
        attempt: WirelessAttempt,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        if cancelled() {
            attempt.cancel();
            return Err(Error::Cancelled);
        }
        let mut guard = CancelPreparation(Some(attempt.clone()));
        let mut task = prepare_on_worker(driver, vec![plan], policy, attempt.clone());
        let interrupted = tokio::select! {
            biased;
            () = async {
                while !cancelled() {
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            } => Error::Cancelled,
            () = tokio::time::sleep_until(attempt.deadline().into()) => Error::Timeout,
            result = &mut task => {
                let route = result.map_err(io::Error::other)??;
                guard.0.take();
                return Ok(self.scoped(route));
            }
        };
        attempt.cancel();
        if let Ok(route) = task.await.map_err(io::Error::other)? {
            // The worker may have finished just before cancellation won the select.
            tokio::task::spawn_blocking(move || route.close_owned_wireless())
                .await
                .map_err(io::Error::other)??;
        }
        Err(interrupted)
    }
}

fn prepare_on_worker(
    driver: Arc<dyn WirelessDriver>,
    plans: Vec<WirelessPlan>,
    policy: ConnectionPolicy,
    attempt: WirelessAttempt,
) -> tokio::task::JoinHandle<io::Result<SocketRoute>> {
    tokio::task::spawn_blocking(move || {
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
            let valid = attempt.check().and_then(|()| {
                if !attempt.was_authorized() || lease.role() != plan.role {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "wireless driver returned an unauthorized or mismatched lease",
                    ))
                } else if lease.loss().is_lost() {
                    Err(lost())
                } else {
                    Ok(())
                }
            });
            if let Err(error) = valid {
                lease.close()?;
                return Err(error);
            }
            let held = Arc::new(HeldLease {
                lease: Arc::new(WirelessInterface(lease.clone())),
                wireless: Some(lease.clone()),
                owned: true,
                closed: OnceLock::new(),
                generation: attempt.generation(),
            });
            return Ok(SocketRoute(Some(held)));
        }
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no permitted wireless plan",
        ))
    })
}

impl SocketRoute {
    pub(crate) fn close_owned_wireless(&self) -> io::Result<()> {
        let Some(held) = self.0.as_ref().filter(|held| held.owned) else {
            return Ok(());
        };
        held.closed
            .get_or_init(|| held.lease.close().map_err(|e| e.kind()))
            .map_err(Into::into)
    }

    pub(crate) fn lan_source(&self) -> Option<IpAddr> {
        self.0
            .as_ref()
            .filter(|held| held.lease.path_kind() == PathKind::Lan)
            .map(|held| held.lease.local_addr())
    }

    pub(crate) fn identity(&self) -> RouteIdentity {
        RouteIdentity(self.0.as_ref().map(Arc::downgrade))
    }

    pub(crate) fn same_route(&self, other: &RouteIdentity) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(left), Some(right)) => std::ptr::eq(Arc::as_ptr(left), right.as_ptr()),
            _ => false,
        }
    }

    pub(crate) fn scope_id(&self) -> usize {
        self.0.as_ref().map_or(0, |held| Arc::as_ptr(held) as usize)
    }

    #[cfg(feature = "quic")]
    pub(crate) fn lease_bound(&self) -> bool {
        self.0.is_some()
    }

    pub(crate) fn lease(&self) -> Option<&dyn WirelessLease> {
        self.0.as_ref().and_then(|held| held.wireless.as_deref())
    }

    pub(crate) fn path_kind(&self) -> PathKind {
        self.0
            .as_ref()
            .map_or(PathKind::Lan, |held| held.lease.path_kind())
    }

    pub(crate) fn link(&self, carrier: peer_core::Carrier) -> peer_core::LinkRoute {
        use peer_core::{LinkIdentity, LinkRoute, Medium, NetworkRole};
        let mut link = LinkRoute {
            medium: Medium::Lan,
            carrier,
            local_role: NetworkRole::Unspecified,
            remote_role: NetworkRole::Unspecified,
            identity: LinkIdentity::default(),
        };
        if let Some(h) = &self.0 {
            link.medium = match h.lease.path_kind() {
                PathKind::Lan | PathKind::Hotspot => Medium::Lan,
                PathKind::DirectWifi => Medium::WifiDirect,
                PathKind::Usb => Medium::Usb,
                PathKind::Bluetooth => Medium::Bluetooth,
            };
            if let Some(wireless) = &h.wireless {
                link.local_role = match wireless.role() {
                    WifiRole::P2pGo => NetworkRole::P2pGo,
                    WifiRole::P2pClient => NetworkRole::P2pClient,
                    WifiRole::SoftAp => NetworkRole::SoftAp,
                    WifiRole::LegacySta => NetworkRole::LegacySta,
                };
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
                "socket address does not match local interface lease",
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
        let route = self.clone();
        tokio::task::spawn_blocking(move || route.bind_udp(address))
            .await
            .map_err(io::Error::other)?
    }

    pub(crate) fn bind_udp(&self, address: SocketAddr) -> io::Result<UdpSocket> {
        self.check()?;
        let socket = if let Some(h) = &self.0 {
            h.lease.udp_socket(address.port())?
        } else {
            UdpSocket::bind(address)?
        };
        self.verify_local(address, socket.local_addr()?)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}
