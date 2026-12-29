use std::{fs, net::Ipv4Addr, path::PathBuf};

use peer_platform::{LeaseLoss, LocalInterfaceLease, PathKind, Socket};
use peer_proto::bootstrap::{
    BootstrapAccept, BootstrapCapabilities, BootstrapMessage, BootstrapMode, BootstrapOffer,
    BootstrapRequest, BootstrapRole, HandoffId, WifiBand,
};
use peer_security::bootstrap::{
    BootstrapHello, BootstrapRole as SpakeRole, SpakeConfirmation, SpakeExchange, SpakeInvitation,
};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use super::*;
use crate::bootstrap::SecureBootstrap;
use crate::transport::{NORMAL, PAIR};

const CODE: &str = "124578";
const HANDOFF: [u8; 16] = [13; 16];
const LOOPBACK: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

struct TestPeers {
    directory: tempfile::TempDir,
    client: PeerRuntime,
    server: PeerRuntime,
}

impl TestPeers {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let client = PeerRuntime::open(directory.path().join("client")).unwrap();
        let server = PeerRuntime::open(directory.path().join("server")).unwrap();
        Self {
            directory,
            client,
            server,
        }
    }

    fn server_pins(&self) -> PathBuf {
        self.directory.path().join("server/pins")
    }

    async fn armed(&self) -> (FirstPair, FirstPairListener, SocketAddr) {
        let pair = start(&self.server);
        let listener = pair.listen(LOOPBACK).await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        (pair, listener, endpoint)
    }

    fn pending(&self, ttl: u16) -> (PendingBootstrap, PendingBootstrap) {
        pending(&self.client, &self.server, ttl)
    }
}

fn start(runtime: &PeerRuntime) -> FirstPair {
    FirstPair::begin(
        runtime,
        std::time::Instant::now() + Duration::from_secs(10),
        Arc::new(|| false),
    )
    .unwrap()
}

fn pending(
    client: &PeerRuntime,
    server: &PeerRuntime,
    ttl: u16,
) -> (PendingBootstrap, PendingBootstrap) {
    let caps = BootstrapCapabilities::LAN;
    let a = BootstrapHello::generate(caps.bits()).unwrap();
    let b = BootstrapHello::generate(caps.bits()).unwrap();
    let secret = || SpakeInvitation::new(CODE, Duration::from_secs(10)).unwrap();
    let ca = SpakeExchange::start(
        SpakeRole::Initiator,
        a,
        b,
        secret(),
        client.peer_id(),
        client.trust_epoch(),
    )
    .unwrap();
    let cb = SpakeExchange::start(
        SpakeRole::Responder,
        b,
        a,
        secret(),
        server.peer_id(),
        server.trust_epoch(),
    )
    .unwrap();
    let point_a = *ca.point().unwrap();
    let point_b = *cb.point().unwrap();
    let SpakeConfirmation::Initiator(a) = ca.receive(&point_b).unwrap() else {
        unreachable!()
    };
    let SpakeConfirmation::Responder(b) = cb.receive(&point_a).unwrap() else {
        unreachable!()
    };
    let (tag, wait) = a.send().unwrap();
    let (other_tag, channel_b) = b.receive(&tag).unwrap();
    let mut a = SecureBootstrap::new(wait.receive(&other_tag).unwrap());
    let mut b = SecureBootstrap::new(channel_b);
    let request = BootstrapMessage::Request(BootstrapRequest {
        capabilities: caps,
        mode: BootstrapMode::Lan,
        peer_id: Some(client.peer_id()),
    });
    let handoff_id = HandoffId::new(HANDOFF).unwrap();
    let offer = BootstrapMessage::Offer(BootstrapOffer {
        handoff_id,
        ttl_seconds: ttl,
        role: BootstrapRole::LanHost,
        mode: BootstrapMode::Lan,
        band: WifiBand::Unspecified,
        channel: 0,
        address: Ipv4Addr::new(192, 168, 44, 5),
        port: 19092,
        ssid: &[],
        passphrase: &[],
        peer_id: Some(server.peer_id()),
    });
    let accept = BootstrapMessage::Accept(BootstrapAccept { handoff_id });
    a.seal(4, &request)
        .and_then(|record| b.open(&record, |m| assert_eq!(m, request)))
        .unwrap();
    b.seal(4, &offer)
        .and_then(|record| a.open(&record, |m| assert_eq!(m, offer)))
        .unwrap();
    a.seal(5, &accept)
        .and_then(|record| b.open(&record, |m| assert_eq!(m, accept)))
        .unwrap();
    (a.into_pending().unwrap(), b.into_pending().unwrap())
}

async fn connect_raw(
    endpoint: SocketAddr,
    runtime: &PeerRuntime,
    pending: &PendingBootstrap,
) -> io::Result<TlsStream<TcpStream>> {
    let mut socket = TcpStream::connect(endpoint).await?;
    socket.write_all(FIRST_PAIR).await?;
    socket.write_all(&HANDOFF).await?;
    TlsConnector::from(
        pending
            .client_config(&runtime.0.identity, runtime.trust_epoch())
            .unwrap(),
    )
    .connect(server_name(), socket)
    .await
}

async fn pause_in_proof(
    client: &PeerRuntime,
    endpoint: SocketAddr,
    pending: PendingBootstrap,
) -> TlsStream<TcpStream> {
    let mut tls = connect_raw(endpoint, client, &pending).await.unwrap();
    let epoch = client.trust_epoch();
    let proof = pending
        .into_client_tls_proof(epoch, tls.get_ref().1)
        .unwrap();
    tls.write_all(&proof.tag(epoch).unwrap()).await.unwrap();
    tls.flush().await.unwrap();
    let tag = read_tag(&mut tls).await.unwrap();
    proof.verify_peer(epoch, &tag).unwrap().unwrap();
    tls
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_promotion_does_not_delay_a_valid_proof() {
    let peers = TestPeers::new();
    let (server, listener, address) = peers.armed().await;
    let (client_pending, server_pending) = peers.pending(10);
    let stalled = TcpStream::connect(address).await.unwrap();
    let accepted = server.accept_stream(
        || async { listener.0.accept().await.map(|(stream, _)| stream) },
        server_pending,
        Duration::from_secs(8),
    );
    tokio::time::timeout(Duration::from_secs(4), async {
        let (a, b) = tokio::try_join!(
            Box::pin(accepted),
            Box::pin(start(&peers.client).dial(address, client_pending))
        )
        .unwrap();
        a.close();
        b.close();
    })
    .await
    .unwrap();
    drop(stalled);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_modes_handoff_identity_or_tag_do_not_consume_single_pending() {
    let peers = TestPeers::new();
    let (server, listener, address) = peers.armed().await;
    let (client_pending, server_pending) = peers.pending(10);
    let accepted = tokio::spawn(server.accept(listener, server_pending));
    for mode in [NORMAL, PAIR, b"PCV5\x03", FIRST_PAIR] {
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket.write_all(mode).await.unwrap();
        if mode == FIRST_PAIR {
            socket.write_all(&[0; 16]).await.unwrap();
        }
        assert!(socket.read_u8().await.is_err());
    }
    let mut stalled = TcpStream::connect(address).await.unwrap();
    stalled.write_all(FIRST_PAIR).await.unwrap();
    stalled.write_all(&HANDOFF).await.unwrap();
    assert!(
        tokio::time::timeout(ATTEMPT_BUDGET + Duration::from_secs(1), stalled.read_u8())
            .await
            .unwrap()
            .is_err()
    );
    let rogue = PeerRuntime::open(peers.directory.path().join("rogue")).unwrap();
    let (rogue_pending, _) = pending(&rogue, &peers.server, 10);
    if let Ok(mut tls) = connect_raw(address, &rogue, &rogue_pending).await {
        assert!(tls.read_u8().await.is_err());
    }
    let mut tls = connect_raw(address, &peers.client, &client_pending)
        .await
        .unwrap();
    tls.write_all(&[0; 32]).await.unwrap();
    tls.flush().await.unwrap();
    assert!(tls.read_u8().await.is_err());
    assert!(!peers.server.0.pins.contains(peers.client.peer_id()));
    let dialed = start(&peers.client)
        .dial(address, client_pending)
        .await
        .unwrap();
    let accepted = accepted.await.unwrap().unwrap();
    assert!(peers.server.0.pins.contains(peers.client.peer_id()));
    assert_eq!(dialed.peer_id(), peers.server.peer_id());
    assert_eq!(accepted.peer_id(), peers.client.peer_id());
    assert!(
        TcpStream::connect(address).await.is_err(),
        "the claimed listener must be gone"
    );
    dialed.close();
    accepted.close();
    let (server, listener, address) = peers.armed().await;
    let (client_pending, server_pending) = peers.pending(10);
    assert!(matches!(
        server.accept(listener, server_pending).await,
        Err(Error::Security(peer_security::Error::FirstPinConflict))
    ));
    assert!(matches!(
        start(&peers.client).dial(address, client_pending).await,
        Err(Error::Security(peer_security::Error::FirstPinConflict))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_pending_never_authenticates_or_persists() {
    let peers = TestPeers::new();
    let (server, listener, address) = peers.armed().await;
    let (a, b) = peers.pending(1);
    tokio::time::sleep_until(a.deadline().max(b.deadline()).into()).await;
    assert!(matches!(
        server.accept(listener, b).await,
        Err(Error::Timeout)
    ));
    assert!(matches!(
        start(&peers.client).dial(address, a).await,
        Err(Error::Timeout)
    ));
    assert!(!peers.server.0.pins.contains(peers.client.peer_id()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_while_proof_is_in_flight_closes_without_reinserting_the_pin() {
    let peers = TestPeers::new();
    let (server, listener, address) = peers.armed().await;
    let (a, b) = peers.pending(10);
    let accepted = tokio::spawn(server.accept(listener, b));
    let mut tls = pause_in_proof(&peers.client, address, a).await;
    peers.server.revoke(peers.client.peer_id()).await.unwrap();
    let _ = write_stored(&mut tls).await;
    assert!(matches!(accepted.await.unwrap(), Err(Error::UntrustedPeer)));
    assert!(!peers.server.0.pins.contains(peers.client.peer_id()));
    assert!(read_stored(&mut tls).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_pin_store_update_conflicts_after_the_proof() {
    let peers = TestPeers::new();
    let (server, listener, address) = peers.armed().await;
    let (a, b) = peers.pending(10);
    let accepted = tokio::spawn(server.accept(listener, b));
    let mut tls = pause_in_proof(&peers.client, address, a).await;
    let mut ordinary = peers.server.host(LOOPBACK).await.unwrap();
    let invite = ordinary.open_invitation().unwrap();
    let endpoint = ordinary.local_addr();
    let client = peers.client.client();
    let (other_server, other_client) =
        tokio::join!(ordinary.accept(), client.pair(endpoint, invite.code()));
    other_server.unwrap().close();
    other_client.unwrap().close();
    let original = peers
        .server
        .0
        .pins
        .noise_epoch(peers.client.peer_id())
        .unwrap();
    write_stored(&mut tls).await.unwrap();
    assert!(matches!(
        accepted.await.unwrap(),
        Err(Error::Security(peer_security::Error::FirstPinConflict))
    ));
    assert_eq!(
        peers.server.0.pins.noise_epoch(peers.client.peer_id()),
        Some(original)
    );
    assert!(read_stored(&mut tls).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_persistence_leaves_partial_trust_without_a_successful_session() {
    let peers = TestPeers::new();
    let (server, listener, address) = peers.armed().await;
    let (a, b) = peers.pending(10);
    fs::create_dir(peers.server_pins()).unwrap();
    let (server, client) = tokio::join!(
        server.accept(listener, b),
        start(&peers.client).dial(address, a)
    );
    assert!(matches!(
        server,
        Err(Error::Security(peer_security::Error::Io(_)))
    ));
    assert!(client.is_err());
    assert!(!peers.server.0.pins.contains(peers.client.peer_id()));
    assert!(peers.client.0.pins.contains(peers.server.peer_id()));
}

#[derive(Default)]
struct Lease(LeaseLoss);

impl LocalInterfaceLease for Lease {
    fn path_kind(&self) -> PathKind {
        PathKind::Lan
    }
    fn local_addr(&self) -> std::net::IpAddr {
        Ipv4Addr::LOCALHOST.into()
    }
    fn interface_index(&self) -> u32 {
        1
    }
    fn loss(&self) -> &LeaseLoss {
        &self.0
    }
    fn tcp_socket(&self) -> io::Result<Socket> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn tcp_listener(&self, port: u16) -> io::Result<std::net::TcpListener> {
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
    }
    fn udp_socket(&self, _: u16) -> io::Result<std::net::UdpSocket> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn close(&self) -> io::Result<()> {
        self.0.mark_lost();
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lease_loss_during_promotion_stops_authentication_and_closes_the_listener() {
    let mut peers = TestPeers::new();
    let lease = Arc::new(Lease::default());
    peers.server = peers.server.on_local_interface(lease.clone()).unwrap();
    let (server, listener, address) = peers.armed().await;
    let (a, b) = peers.pending(10);
    let accepted = tokio::spawn(server.accept(listener, b));
    let mut tls = pause_in_proof(&peers.client, address, a).await;
    lease.close().unwrap();
    assert!(matches!(accepted.await.unwrap(), Err(Error::Disconnected)));
    assert!(read_stored(&mut tls).await.is_err());
    assert!(TcpStream::connect(address).await.is_err());
    assert!(!peers.server.0.pins.contains(peers.client.peer_id()));
}
