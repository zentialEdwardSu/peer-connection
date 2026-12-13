//! Routes real sockets through a lease and checks isolation when it is lost.
use peer_platform::{
    ConnectionPolicy, LeaseLoss, LocalInterfaceLease, PathKind, Socket, WifiCapabilities, WifiRole,
    WirelessAttempt, WirelessDriver, WirelessImpact, WirelessLease, WirelessPlan,
};
use peer_runtime::PeerRuntime;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Default)]
struct Lease {
    loss: LeaseLoss,
    legacy_group: bool,
    dial: AtomicUsize,
    listen: AtomicUsize,
    udp: AtomicUsize,
}
impl WirelessLease for Lease {
    fn role(&self) -> WifiRole {
        if self.legacy_group {
            WifiRole::LegacySta
        } else {
            WifiRole::P2pGo
        }
    }
    fn path_kind(&self) -> PathKind {
        PathKind::DirectWifi
    }
    fn local_addr(&self) -> IpAddr {
        Ipv4Addr::LOCALHOST.into()
    }
    fn interface_index(&self) -> u32 {
        1
    }
    fn loss(&self) -> &LeaseLoss {
        &self.loss
    }
    fn tcp_socket(&self) -> io::Result<Socket> {
        self.dial.fetch_add(1, Ordering::SeqCst);
        let s = Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        s.bind(&SocketAddr::new(self.local_addr(), 0).into())?;
        Ok(s)
    }
    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        self.listen.fetch_add(1, Ordering::SeqCst);
        TcpListener::bind((self.local_addr(), port))
    }
    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        self.udp.fetch_add(1, Ordering::SeqCst);
        UdpSocket::bind((self.local_addr(), port))
    }
    fn close(&self) -> io::Result<()> {
        self.loss.mark_lost();
        Ok(())
    }
}

struct Driver(Arc<Lease>);
impl WirelessDriver for Driver {
    fn capabilities(&self) -> WifiCapabilities {
        WifiCapabilities {
            roles: vec![WifiRole::P2pGo],
            ..WifiCapabilities::default()
        }
    }
    fn preflight(&self, _: &WirelessPlan) -> io::Result<WirelessImpact> {
        Ok(WirelessImpact {
            may_interrupt_uplink: false,
            authorized: true,
            credentials_ready: true,
        })
    }
    fn prepare(&self, a: &WirelessAttempt, _: &WirelessPlan) -> io::Result<Arc<dyn WirelessLease>> {
        a.authorize_side_effect()?;
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn scoped_discovery_pairing_carriers_and_loss() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let tmp = tempfile::tempdir().unwrap();
        let a = PeerRuntime::open(tmp.path().join("a")).unwrap();
        let b = PeerRuntime::open(tmp.path().join("b")).unwrap();
        let source = Arc::new(Lease {
            legacy_group: true,
            ..Lease::default()
        });
        let sink = Arc::new(Lease::default());
        let scoped = a.on_lease(source.clone()).unwrap();
        let serving = b
            .prepare_wireless(
                Arc::new(Driver(sink.clone())),
                vec![
                    WirelessPlan::new(WifiRole::LegacySta),
                    WirelessPlan::new(WifiRole::P2pGo),
                ],
                ConnectionPolicy::default(),
                WirelessAttempt::new(7, 1, Instant::now() + Duration::from_secs(10)),
            )
            .await
            .unwrap();
        let any = SocketAddr::from(([0, 0, 0, 0], 0));
        #[cfg(feature = "quic")]
        let mut host = serving.host_quic(any).await.unwrap();
        #[cfg(not(feature = "quic"))]
        let mut host = serving.host(any).await.unwrap();
        let udp = host.enable_discovery(any).await.unwrap();
        let client = scoped.client();
        assert_eq!(
            client
                .discover(udp, Duration::from_millis(100))
                .await
                .unwrap()[0]
                .endpoint,
            host.local_addr()
        );
        let invitation = host.open_invitation().unwrap();
        let peer = client
            .pair(host.local_addr(), invitation.code())
            .await
            .unwrap();
        let incoming = host.accept().await.unwrap();
        assert_eq!(incoming.control_route().identity.generation, 1);
        assert_eq!(
            peer.control_route().local_role,
            peer_core::NetworkRole::LegacySta
        );
        assert_eq!(peer.control_route().medium, peer_core::Medium::WifiDirect);
        assert_eq!(source.dial.load(Ordering::SeqCst), 1);
        assert_eq!(sink.listen.load(Ordering::SeqCst), 1);
        let other = a
            .client()
            .connect(host.local_addr(), b.peer_id())
            .await
            .unwrap();
        let accepted = host.accept().await.unwrap();
        let (pipe, remote_pipe) = tokio::join!(peer.open_pipe("lease-loss"), async {
            let Some(peer_runtime::Event::Pipe(offer)) = incoming.next_event().await else {
                panic!("missing pipe")
            };
            offer.accept().await.unwrap()
        });
        let (_, mut writer) = pipe.unwrap().split();
        source.loss.mark_lost();
        peer.wait_closed().await;
        assert!(writer.write_all(b"closed by lease loss").await.is_err());
        drop(remote_pipe);
        assert!(
            client
                .connect(host.local_addr(), b.peer_id())
                .await
                .is_err()
        );
        assert_eq!(source.dial.load(Ordering::SeqCst), 1);
        let (response, ()) = tokio::join!(other.call(vec![1]), async {
            let Some(peer_runtime::Event::Call(call)) = accepted.next_event().await else {
                panic!("missing call")
            };
            call.reply(vec![2]).await.unwrap();
        });
        assert_eq!(response.unwrap(), [2]);
        sink.loss.mark_lost();
        other.wait_closed().await;
        assert!(host.accept().await.is_none());
    })
    .await
    .unwrap();
}

struct DelayedDriver {
    lease: Arc<Lease>,
    started: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    resume: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl WirelessDriver for DelayedDriver {
    fn capabilities(&self) -> WifiCapabilities {
        Driver(self.lease.clone()).capabilities()
    }
    fn preflight(&self, _: &WirelessPlan) -> io::Result<WirelessImpact> {
        Ok(WirelessImpact {
            may_interrupt_uplink: true,
            credentials_ready: true,
            authorized: true,
        })
    }
    fn prepare(&self, a: &WirelessAttempt, _: &WirelessPlan) -> io::Result<Arc<dyn WirelessLease>> {
        a.authorize_side_effect()?;
        self.started
            .lock()
            .unwrap()
            .take()
            .unwrap()
            .send(())
            .unwrap();
        self.resume
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .map_err(io::Error::other)?;
        Ok(self.lease.clone())
    }
}

#[tokio::test]
async fn cancelled_os_preparation_releases_late_lease() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = PeerRuntime::open(directory.path().join("state")).unwrap();
    let lease = Arc::new(Lease::default());
    let (signal, started) = tokio::sync::oneshot::channel();
    let (resume, receiver) = std::sync::mpsc::channel();
    let driver = Arc::new(DelayedDriver {
        lease: lease.clone(),
        started: std::sync::Mutex::new(Some(signal)),
        resume: std::sync::Mutex::new(receiver),
    });
    let scope = peer_platform::AttemptScope::default();
    let expiration = Instant::now() + Duration::from_secs(10);
    let denied = scope.begin(9, expiration).unwrap();
    assert!(
        runtime
            .prepare_wireless(
                driver.clone(),
                vec![WirelessPlan::new(WifiRole::P2pGo)],
                ConnectionPolicy::default(),
                denied.clone()
            )
            .await
            .is_err()
    );
    assert!(!denied.was_authorized());
    let attempt = scope.begin(10, expiration).unwrap();
    let working = attempt.clone();
    let operation = tokio::spawn(async move {
        runtime
            .prepare_wireless(
                driver,
                vec![WirelessPlan::new(WifiRole::P2pGo)],
                ConnectionPolicy {
                    allow_uplink_change: true,
                    ..Default::default()
                },
                working,
            )
            .await
    });
    started.await.unwrap();
    operation.abort();
    assert!(operation.await.is_err());
    assert!(attempt.check().is_err());
    resume.send(()).unwrap();
    let mut loss = lease.loss().subscribe();
    tokio::time::timeout(Duration::from_secs(5), loss.wait_for(|v| *v))
        .await
        .unwrap()
        .unwrap();
}

struct UsbLease(Lease);

impl LocalInterfaceLease for UsbLease {
    fn path_kind(&self) -> PathKind {
        PathKind::Usb
    }
    fn local_addr(&self) -> IpAddr {
        self.0.local_addr()
    }
    fn interface_index(&self) -> u32 {
        self.0.interface_index()
    }
    fn loss(&self) -> &LeaseLoss {
        self.0.loss()
    }
    fn tcp_socket(&self) -> io::Result<Socket> {
        self.0.tcp_socket()
    }
    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        self.0.tcp_listener(port)
    }
    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        self.0.udp_socket(port)
    }
    fn close(&self) -> io::Result<()> {
        self.0.close()
    }
}

#[tokio::test]
async fn local_interface_routes_discovery_pairing_and_pipes() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let directory = tempfile::tempdir().unwrap();
        let client_runtime = PeerRuntime::open(directory.path().join("a")).unwrap();
        let server_runtime = PeerRuntime::open(directory.path().join("b")).unwrap();
        let source = Arc::new(UsbLease(Lease::default()));
        let sink = Arc::new(UsbLease(Lease::default()));
        let client = client_runtime
            .on_local_interface(source.clone())
            .unwrap()
            .client();
        let server = server_runtime.on_local_interface(sink.clone()).unwrap();
        let wildcard = SocketAddr::from(([0, 0, 0, 0], 0));
        #[cfg(feature = "quic")]
        let mut host = server.host_quic(wildcard).await.unwrap();
        #[cfg(not(feature = "quic"))]
        let mut host = server.host(wildcard).await.unwrap();
        assert_eq!(host.path_kind(), PathKind::Usb);
        assert_eq!(host.local_addr().ip(), sink.local_addr());
        #[cfg(feature = "quic")]
        assert_eq!(host.quic_addr(), Some(host.local_addr()));
        let discovery = host.enable_discovery(wildcard).await.unwrap();
        assert_eq!(discovery.ip(), sink.local_addr());
        let candidates = client
            .discover(discovery, Duration::from_millis(100))
            .await
            .unwrap();
        assert_eq!(candidates[0].endpoint, host.local_addr());

        let issuer = host.invitation_issuer();
        let invitation = issuer.open_invitation().unwrap();
        let outgoing = client
            .pair(candidates[0].endpoint, invitation.code())
            .await
            .unwrap();
        let incoming = host.accept().await.unwrap();
        for peer in [&outgoing, &incoming] {
            assert_eq!(peer.path_kind(), PathKind::Usb);
            assert_eq!(peer.control_route().medium, peer_core::Medium::Usb);
        }
        let (sent, received) = tokio::join!(outgoing.open_pipe("usb"), async {
            let Some(peer_runtime::Event::Pipe(pipe)) = incoming.next_event().await else {
                panic!("expected a pipe offer")
            };
            pipe.accept().await
        });
        for pipe in [sent.unwrap(), received.unwrap()] {
            assert_eq!(pipe.path_kind(), PathKind::Usb);
            assert_eq!(pipe.carrier(), peer_runtime::Carrier::Tcp);
        }

        assert_eq!(source.0.dial.load(Ordering::SeqCst), 1);
        assert_eq!(sink.0.listen.load(Ordering::SeqCst), 1);
        let expected_udp = if cfg!(feature = "quic") { 2 } else { 1 };
        assert_eq!(source.0.udp.load(Ordering::SeqCst), 1);
        assert_eq!(sink.0.udp.load(Ordering::SeqCst), expected_udp);
        #[cfg(feature = "quic")]
        {
            let direct = client
                .connect_quic(host.quic_addr().unwrap(), server.peer_id())
                .await
                .unwrap();
            let accepted = host.accept().await.unwrap();
            for peer in [&direct, &accepted] {
                assert_eq!(peer.path_kind(), PathKind::Usb);
                assert_eq!(peer.control_route().carrier, peer_runtime::Carrier::Quic);
            }
            let another = client
                .connect_quic(host.quic_addr().unwrap(), server.peer_id())
                .await
                .unwrap();
            let next = host.accept().await.unwrap();
            assert!(!direct.same_session(&another));
            assert!(server.matches_route(&next));
            assert_eq!(source.0.udp.load(Ordering::SeqCst), 2);
        }

        source.close().unwrap();
        outgoing.wait_closed().await;
        drop(host);
        assert!(!sink.is_lost());

        let fresh = server.host(wildcard).await.unwrap();
        let issuer = fresh.invitation_issuer();
        drop(fresh);
        assert!(matches!(
            issuer.open_invitation(),
            Err(peer_runtime::Error::InvitationUnavailable)
        ));
    })
    .await
    .unwrap();
}
