//! Simulated radio control with a real leased TCP/QUIC listener and pinned peer.
use super::*;
use peer_platform::{
    LeaseLoss, Socket, WifiCapabilities, WifiCredentials, WirelessImpact, WirelessLease,
};
use std::net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct Publisher {
    acquired: AtomicUsize,
    loss: LeaseLoss,
}
impl WirelessLease for Publisher {
    fn role(&self) -> WifiRole {
        WifiRole::SoftAp
    }
    fn credentials(&self) -> Option<WifiCredentials> {
        Some(WifiCredentials {
            ssid: b"software-group".to_vec(),
            passphrase: b"test-only-secret".to_vec(),
        })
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
        Err(io::ErrorKind::Unsupported.into())
    }
    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        TcpListener::bind((self.local_addr(), port))
    }
    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        UdpSocket::bind((self.local_addr(), port))
    }
    fn close(&self) -> io::Result<()> {
        self.loss.mark_lost();
        Ok(())
    }
}

struct Driver(Arc<Publisher>);
impl WirelessDriver for Driver {
    fn capabilities(&self) -> WifiCapabilities {
        WifiCapabilities {
            roles: vec![WifiRole::SoftAp],
            ..Default::default()
        }
    }
    fn preflight(&self, _: &WirelessPlan) -> io::Result<WirelessImpact> {
        Ok(WirelessImpact {
            may_interrupt_uplink: true,
            credentials_ready: true,
            authorized: true,
        })
    }
    fn prepare(
        &self,
        attempt: &WirelessAttempt,
        _: &WirelessPlan,
    ) -> io::Result<Arc<dyn WirelessLease>> {
        attempt.authorize_side_effect()?;
        self.0.acquired.fetch_add(1, Ordering::SeqCst);
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn radio_offer_is_peer_scoped_and_installs_only_after_key_proof() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let directory = tempfile::tempdir().unwrap();
        let remote = PeerRuntime::open(directory.path().join("remote")).unwrap();
        let state_dir = directory.path().join("local");
        let local = PeerRuntime::open(&state_dir).unwrap();
        let network = Arc::new(Publisher::default());
        let wifi = State {
            driver: Some(Arc::new(Driver(network.clone()))),
            allowed: Some(remote.peer_id()),
            scope: AttemptScope::default(),
            preparing: Mutex::default(),
        };
        assert!(matches!(
            wifi.begin([0; 32], WifiRole::SoftAp).await,
            Err(Failure::Rejected)
        ));
        let mut host = local
            .host(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = host.local_addr();
        let id = local.peer_id();
        let quic = cfg!(feature = "quic").then_some(addr);
        let app = Arc::new(
            App::new(
                local,
                addr,
                addr,
                quic,
                &state_dir,
                wifi,
                crate::platform::Platform::start(crate::platform::Profile::Default),
            )
            .unwrap(),
        );
        let invitation = host.open_invitation().unwrap();
        let initial = remote.client().pair(addr, invitation.code()).await.unwrap();
        let first = host.accept().await.unwrap();
        assert!(app.start_session(first, false, false).is_ok());
        assert!(initial.call(b"unknown service".to_vec()).await.is_err());
        assert_eq!(network.acquired.load(Ordering::SeqCst), 0);
        let bytes = Zeroizing::new(initial.call(REQUEST.to_vec()).await.unwrap());
        let offer: Offer = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(offer.password, b"test-only-secret");
        assert_eq!(offer.quic, cfg!(feature = "quic"));
        assert_eq!(network.acquired.load(Ordering::SeqCst), 1);
        #[cfg(feature = "quic")]
        let replacement = remote
            .client()
            .connect_quic(offer.address, id)
            .await
            .unwrap();
        #[cfg(not(feature = "quic"))]
        let replacement = remote.client().connect(offer.address, id).await.unwrap();
        initial.wait_closed().await;
        let installed = app
            .session(peer_connectiond::PeerId(remote.peer_id()))
            .unwrap();
        assert_eq!(installed.peer.control_route().identity.generation, 1);
        assert!(!installed.outbound);
        let mut duplex = replacement.open_pipe("echo").await.unwrap();
        duplex.write_all(b"leased path").await.unwrap();
        duplex.finish().await.unwrap();
        assert_eq!(duplex.read_chunk().await.unwrap().unwrap(), b"leased path");
        replacement.close();
        installed.peer.wait_closed().await;
        drop(installed);
        let mut lost = network.loss.subscribe();
        lost.wait_for(|v| *v).await.unwrap();
    })
    .await
    .unwrap();
}
