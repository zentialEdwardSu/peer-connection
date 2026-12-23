//! Multi-medium sessions over loopback IP and simulated Bluetooth Classic sockets.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use peer_platform::{
    BleDriver, BleEvent, BleGeneration, BleLinkId, BleRole, CandidateId, LeaseLoss,
    LocalInterfaceLease, Socket,
    bluetooth::{
        BluetoothAddress, BoxBluetoothStream, RfcommEndpoint, RfcommFuture, RfcommListener,
        RfcommProvider, RfcommService,
    },
};
use peer_runtime::{
    Carrier, CloseReason, ConnectedPeer, Error, Event, Host, PathKind, PeerRuntime, PeerSdk, Pipe,
    SessionPaths,
    bootstrap::{ConnectionRoute, SpakeInvitation},
};
use tokio::{
    io::{DuplexStream, duplex},
    sync::{Mutex as AsyncMutex, mpsc, watch},
    time::{sleep, timeout},
};

const SERVICE: RfcommService = peer_platform::bluetooth::DEFAULT_SERVICE;
const ADDRESS: [u8; 6] = [0x02, 0x21, 0x22, 0x23, 0x24, 0x25];
const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const DEADLINE: Duration = Duration::from_secs(20);
const RECOVERY: Duration = Duration::from_secs(4);

#[derive(Default)]
struct LoopbackLease {
    local: Option<Ipv4Addr>,
    loss: LeaseLoss,
    closes: AtomicUsize,
}

impl LocalInterfaceLease for LoopbackLease {
    fn path_kind(&self) -> PathKind {
        PathKind::Lan
    }

    fn local_addr(&self) -> IpAddr {
        self.local.unwrap_or(LOOPBACK).into()
    }

    fn interface_index(&self) -> u32 {
        1
    }

    fn loss(&self) -> &LeaseLoss {
        &self.loss
    }

    fn tcp_socket(&self) -> io::Result<Socket> {
        let socket = Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.bind(&SocketAddr::new(self.local_addr(), 0).into())?;
        Ok(socket)
    }

    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        TcpListener::bind((self.local_addr(), port))
    }

    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        UdpSocket::bind((self.local_addr(), port))
    }

    fn close(&self) -> io::Result<()> {
        self.closes.fetch_add(1, Ordering::SeqCst);
        self.loss.mark_lost();
        Ok(())
    }
}

type Registration = Arc<Mutex<Option<mpsc::Sender<DuplexStream>>>>;

struct SimulatedBluetooth {
    registration: Registration,
    ready: watch::Sender<bool>,
    dials: AtomicUsize,
    bonded: AtomicBool,
    bond_checks: AtomicUsize,
}

// A radio whose BLE scanner is unavailable can still carry Classic data.
struct ClassicOnly(Arc<SimulatedBluetooth>);

impl BleDriver for ClassicOnly {
    fn rfcomm_provider(&self) -> Option<Arc<dyn RfcommProvider>> {
        Some(self.0.clone())
    }
    fn roles(&self) -> Vec<BleRole> {
        Vec::new()
    }
    fn start_scan(&self, _: BleGeneration) -> io::Result<()> {
        unreachable!()
    }
    fn start_advertising(&self, _: BleGeneration, _: Option<&[u8]>) -> io::Result<()> {
        unreachable!()
    }
    fn connect(&self, _: BleGeneration, _: CandidateId) -> io::Result<()> {
        unreachable!()
    }
    fn send(&self, _: BleGeneration, _: BleLinkId, _: &[u8]) -> io::Result<()> {
        unreachable!()
    }
    fn disconnect(&self, _: BleGeneration, _: BleLinkId) -> io::Result<()> {
        unreachable!()
    }
    fn stop(&self, _: BleGeneration) -> io::Result<()> {
        unreachable!()
    }
    fn next_event(&self, _: Duration) -> io::Result<Option<BleEvent>> {
        unreachable!()
    }
}

impl SimulatedBluetooth {
    fn new(ready_to_dial: bool) -> Self {
        Self {
            registration: Arc::default(),
            ready: watch::channel(ready_to_dial).0,
            dials: AtomicUsize::new(0),
            bonded: AtomicBool::new(true),
            bond_checks: AtomicUsize::new(0),
        }
    }

    fn endpoint() -> RfcommEndpoint {
        RfcommEndpoint {
            address: BluetoothAddress::new(ADDRESS).unwrap(),
            service: SERVICE,
        }
    }
}

struct SimulatedListener {
    registration: Registration,
    incoming: AsyncMutex<mpsc::Receiver<DuplexStream>>,
    sender: mpsc::Sender<DuplexStream>,
}

impl Drop for SimulatedListener {
    fn drop(&mut self) {
        let mut registration = self.registration.lock().unwrap();
        if registration
            .as_ref()
            .is_some_and(|tx| tx.same_channel(&self.sender))
        {
            registration.take();
        }
    }
}

impl RfcommListener for SimulatedListener {
    fn local_address(&self) -> Option<BluetoothAddress> {
        Some(SimulatedBluetooth::endpoint().address)
    }

    fn service(&self) -> RfcommService {
        SERVICE
    }

    fn accept(&self) -> RfcommFuture<'_, BoxBluetoothStream> {
        Box::pin(async {
            let stream = self
                .incoming
                .lock()
                .await
                .recv()
                .await
                .ok_or(io::ErrorKind::ConnectionAborted)?;
            Ok(Box::new(stream) as BoxBluetoothStream)
        })
    }
}

impl RfcommProvider for SimulatedBluetooth {
    fn is_bonded(&self, address: BluetoothAddress) -> RfcommFuture<'_, bool> {
        Box::pin(async move {
            self.bond_checks.fetch_add(1, Ordering::SeqCst);
            Ok(self.bonded.load(Ordering::SeqCst) && address == Self::endpoint().address)
        })
    }

    fn listen(&self, service: RfcommService) -> RfcommFuture<'_, Box<dyn RfcommListener>> {
        Box::pin(async move {
            assert_eq!(service, SERVICE);
            let mut registered = self.registration.lock().unwrap();
            if registered.is_some() {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            let (sender, incoming) = mpsc::channel(2);
            *registered = Some(sender.clone());
            let listener = SimulatedListener {
                registration: self.registration.clone(),
                incoming: AsyncMutex::new(incoming),
                sender,
            };
            Ok(Box::new(listener) as Box<dyn RfcommListener>)
        })
    }

    fn dial(&self, endpoint: RfcommEndpoint) -> RfcommFuture<'_, BoxBluetoothStream> {
        Box::pin(async move {
            assert_eq!(endpoint, Self::endpoint());
            self.ready
                .subscribe()
                .wait_for(|ready| *ready)
                .await
                .map_err(|_| io::ErrorKind::ConnectionAborted)?;
            let sender = self
                .registration
                .lock()
                .unwrap()
                .clone()
                .ok_or(io::ErrorKind::ConnectionRefused)?;
            let (client, server) = duplex(1021);
            sender
                .send(server)
                .await
                .map_err(|_| io::ErrorKind::ConnectionRefused)?;
            self.dials.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(client) as BoxBluetoothStream)
        })
    }
}

async fn open_pipe(client: &ConnectedPeer, server: &ConnectedPeer) -> (Pipe, Pipe) {
    let (outgoing, incoming) = tokio::join!(client.open_pipe("opaque"), async {
        let Some(Event::Pipe(offer)) = server.next_event().await else {
            panic!("expected a pipe offer")
        };
        assert_eq!(offer.name(), "opaque");
        offer.accept().await.unwrap()
    });
    (outgoing.unwrap(), incoming)
}

async fn read_pipe(pipe: &mut Pipe) -> Vec<u8> {
    let mut bytes = Vec::new();
    while let Some(chunk) = pipe.read_chunk().await.unwrap() {
        bytes.extend(chunk);
    }
    bytes
}

async fn wait_for_route(
    left: &ConnectedPeer,
    right: &ConnectedPeer,
    kind: PathKind,
    carrier: Carrier,
) {
    while left.path_kind() != kind || right.path_kind() != kind {
        sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(left.control_route().carrier, carrier);
    assert_eq!(right.control_route().carrier, carrier);
}

async fn exchange(client: &ConnectedPeer, server: &ConnectedPeer) {
    let (reply, ()) = tokio::join!(client.call(vec![42]), async {
        let Some(Event::Call(call)) = server.next_event().await else {
            panic!("expected a call")
        };
        assert_eq!(call.payload(), [42]);
        call.reply(vec![43]).await.unwrap();
    });
    assert_eq!(reply.unwrap(), [43]);
}

async fn paired_lan(
    server: &PeerRuntime,
    client: &PeerRuntime,
) -> (Host, ConnectedPeer, ConnectedPeer) {
    let mut host = server.host((LOOPBACK, 0).into()).await.unwrap();
    let code = host.open_invitation().unwrap();
    let initial_client = client
        .client()
        .pair(host.local_addr(), code.code())
        .await
        .unwrap();
    let initial_server = host.accept().await.unwrap();
    (host, initial_client, initial_server)
}

fn leased_runtime(
    dir: &tempfile::TempDir,
    name: &str,
    lease: Arc<LoopbackLease>,
    paths: SessionPaths,
) -> PeerRuntime {
    PeerRuntime::open(dir.path().join(name))
        .unwrap()
        .on_local_interface(lease)
        .unwrap()
        .with_session_paths(paths)
}

#[tokio::test]
async fn default_picker_keeps_one_pipe_across_lan_loss_without_manual_promotion() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let port = UdpSocket::bind((LOOPBACK, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let radio = Arc::new(SimulatedBluetooth::new(true));
        let make = |name: &str, local, remote| {
            let lease = Arc::new(LoopbackLease {
                local: Some(local),
                ..Default::default()
            });
            let sdk = PeerSdk::new(
                PeerRuntime::open(dir.path().join(name)).unwrap(),
                Arc::new(ClassicOnly(radio.clone())),
                ConnectionRoute::Lan {
                    interface: lease.clone(),
                    prefix: 8,
                },
            )
            .with_udp_discovery_target(SocketAddrV4::new(remote, port))
            .with_pairing(|_, _, _| Ok(SpakeInvitation::new("672158", DEADLINE).unwrap()));
            (sdk, lease)
        };
        let other = Ipv4Addr::new(127, 0, 0, 2);
        let (mut caller, client_lease) = make("client", LOOPBACK, other);
        let (mut listener, server_lease) = make("server", other, LOOPBACK);
        let (client, server) = tokio::try_join!(
            async {
                let device = caller.discover().await?.next().await?;
                caller.connect(device).await
            },
            listener.accept()
        )
        .unwrap();
        let (mut sender, mut receiver) = open_pipe(&client, &server).await;
        assert_eq!(sender.path_kind(), PathKind::Lan);
        sender.write_all(b"one").await.unwrap();
        assert_eq!(receiver.read_chunk().await.unwrap().unwrap(), b"one");
        client_lease.loss.mark_lost();
        server_lease.loss.mark_lost();
        wait_for_route(&client, &server, PathKind::Bluetooth, Carrier::Rfcomm).await;
        sender.write_all(b"two").await.unwrap();
        sender.finish().await.unwrap();
        assert_eq!(read_pipe(&mut receiver).await, b"two");
        exchange(&client, &server).await;
        assert_eq!(radio.dials.load(Ordering::SeqCst), 1);
        tokio::try_join!(client.close(), server.close()).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn lan_loss_preserves_inflight_call_notification_and_bidirectional_pipe_over_rfcomm() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let client_lease = Arc::new(LoopbackLease::default());
        let server_lease = Arc::new(LoopbackLease::default());
        let radio = Arc::new(SimulatedBluetooth::new(false));
        let paths = SessionPaths::default().with_recovery_timeout(RECOVERY);
        let server_paths = paths.clone().with_bluetooth(radio.clone(), SERVICE, None);
        let client_paths = paths.with_bluetooth(radio.clone(), SERVICE, None);
        let server = leased_runtime(&dir, "server", server_lease.clone(), server_paths);
        let client = leased_runtime(&dir, "client", client_lease.clone(), client_paths);
        let (host, initial_client, initial_server) = paired_lan(&server, &client).await;
        let endpoint = host.local_addr();

        let (client_session, server_session) = tokio::try_join!(
            client.start_session(initial_client, Some(endpoint)),
            server.accept_session(initial_server, Some(host), None),
        )
        .unwrap();
        assert_eq!(client_session.path_kind(), PathKind::Lan);
        assert_eq!(server_session.path_kind(), PathKind::Lan);
        let client_peer = client_session.peer().clone();
        let server_peer = server_session.peer().clone();
        let (mut outgoing, mut incoming) = open_pipe(&client_peer, &server_peer).await;
        outgoing.write_all(b"prefix").await.unwrap();
        assert_eq!(incoming.read_chunk().await.unwrap().unwrap(), b"prefix");
        let suffix: Vec<u8> = (0..250_001_u32)
            .map(|index| (index % 251).to_le_bytes()[0])
            .collect();
        let queued = 31;

        let response = tokio::spawn({
            let client_peer = client_peer.clone();
            async move { client_peer.call(vec![21]).await }
        });
        let Some(Event::Call(call)) = server_peer.next_event().await else {
            panic!("expected a call")
        };
        assert_eq!(call.payload(), [21]);
        client_lease.loss.mark_lost();
        server_lease.loss.mark_lost();
        call.reply(vec![22]).await.unwrap();
        client_peer.notify(vec![31]).await.unwrap();
        outgoing.write_all(&suffix[..queued]).await.unwrap();
        assert!(client_peer.is_live());
        assert!(server_peer.is_live());
        assert_eq!(radio.dials.load(Ordering::SeqCst), 0);
        radio.ready.send_replace(true);

        assert_eq!(
            timeout(RECOVERY, response)
                .await
                .expect("call reply stalled during recovery")
                .unwrap()
                .unwrap(),
            [22]
        );
        let Some(Event::Notification(value)) = server_peer.next_event().await else {
            panic!("expected a notification")
        };
        assert_eq!(value, [31]);
        wait_for_route(
            &client_peer,
            &server_peer,
            PathKind::Bluetooth,
            Carrier::Rfcomm,
        )
        .await;
        assert!(radio.dials.load(Ordering::SeqCst) >= 1);
        assert_eq!(outgoing.carrier(), Carrier::Rfcomm);
        assert_eq!(incoming.path_kind(), PathKind::Bluetooth);

        let ((), after_cut) = tokio::join!(
            async {
                outgoing.write_all(&suffix[queued..]).await.unwrap();
                outgoing.finish().await.unwrap();
            },
            read_pipe(&mut incoming)
        );
        assert_eq!(after_cut, suffix);
        incoming.write_all(b"reverse after FIN").await.unwrap();
        incoming.finish().await.unwrap();
        assert_eq!(read_pipe(&mut outgoing).await, b"reverse after FIN");
        exchange(&server_peer, &client_peer).await;

        assert!(server.revoke(client.peer_id()).await.unwrap());
        tokio::join!(server_peer.wait_closed(), client_peer.wait_closed());
        assert!(matches!(
            server_peer.close_reason(),
            Some(CloseReason::Revoked)
        ));
        assert!(client_peer.call(vec![99]).await.is_err());
        assert!(server_peer.next_event().await.is_none());
        tokio::try_join!(client_session.shutdown(), server_session.shutdown()).unwrap();
        assert_eq!(client_lease.closes.load(Ordering::SeqCst), 0);
        assert_eq!(server_lease.closes.load(Ordering::SeqCst), 0);
        assert!(radio.registration.lock().unwrap().is_none());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bluetooth_pairing_reconnect_and_lan_upgrade_use_the_same_public_handles() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let client_lease = Arc::new(LoopbackLease::default());
        let server_lease = Arc::new(LoopbackLease::default());
        let server = PeerRuntime::open(dir.path().join("server"))
            .unwrap()
            .with_session_paths(
                SessionPaths::default()
                    .with_interface(server_lease.clone(), LOOPBACK)
                    .unwrap(),
            );
        let client = PeerRuntime::open(dir.path().join("client"))
            .unwrap()
            .with_session_paths(
                SessionPaths::default()
                    .with_interface(client_lease.clone(), LOOPBACK)
                    .unwrap(),
            );
        let radio = SimulatedBluetooth::new(true);
        let mut host = server.host_bluetooth(&radio, SERVICE).await.unwrap();
        let endpoint = host.endpoint().unwrap();
        let code = host.open_invitation().unwrap();
        let connector = client.client();
        let (client_peer, server_peer) = tokio::try_join!(
            connector.pair_bluetooth(&radio, endpoint, code.code()),
            host.accept(),
        )
        .unwrap();
        for peer in [&client_peer, &server_peer] {
            assert_eq!(peer.path_kind(), PathKind::Bluetooth);
            assert_eq!(peer.control_route().carrier, Carrier::Rfcomm);
        }
        let (out, incoming) = open_pipe(&client_peer, &server_peer).await;
        assert_eq!(out.carrier(), Carrier::Rfcomm);
        assert_eq!(incoming.path_kind(), PathKind::Bluetooth);
        drop((out, incoming));
        exchange(&client_peer, &server_peer).await;
        client_peer.close();
        server_peer.close();
        tokio::join!(client_peer.wait_closed(), server_peer.wait_closed());

        let (client_peer, server_peer) = tokio::try_join!(
            connector.connect_bluetooth(&radio, endpoint, server.peer_id()),
            host.accept(),
        )
        .unwrap();
        assert_eq!(client_peer.peer_id(), server.peer_id());
        assert_eq!(server_peer.peer_id(), client.peer_id());
        assert_eq!(radio.dials.load(Ordering::SeqCst), 2);

        let (client_session, server_session) = tokio::try_join!(
            client.start_session(client_peer, None),
            server.accept_session(server_peer, None, Some(host)),
        )
        .unwrap();
        assert_eq!(client_session.path_kind(), PathKind::Bluetooth);
        assert_eq!(server_session.path_kind(), PathKind::Bluetooth);
        let (mut out, mut incoming) = open_pipe(&client_session, &server_session).await;
        out.write_all(b"opaque Bluetooth bytes").await.unwrap();
        assert_eq!(
            incoming.read_chunk().await.unwrap().unwrap(),
            b"opaque Bluetooth bytes"
        );

        #[cfg(feature = "quic")]
        let upgraded = Carrier::Quic;
        #[cfg(not(feature = "quic"))]
        let upgraded = Carrier::Tcp;
        wait_for_route(&client_session, &server_session, PathKind::Lan, upgraded).await;
        out.write_all(b"opaque LAN bytes").await.unwrap();
        out.finish().await.unwrap();
        assert_eq!(read_pipe(&mut incoming).await, b"opaque LAN bytes");
        exchange(&client_session, &server_session).await;
        tokio::try_join!(client_session.shutdown(), server_session.shutdown()).unwrap();
        assert!(radio.registration.lock().unwrap().is_none());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn all_paths_lost_close_the_original_handles_at_the_recovery_deadline() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let client_lease = Arc::new(LoopbackLease::default());
        let server_lease = Arc::new(LoopbackLease::default());
        let radio = Arc::new(SimulatedBluetooth::new(true));
        let paths = SessionPaths::default()
            .with_bluetooth(radio.clone(), SERVICE, None)
            .with_recovery_timeout(Duration::from_millis(600));
        let client = leased_runtime(&dir, "client", client_lease.clone(), paths.clone());
        let server = leased_runtime(&dir, "server", server_lease.clone(), paths);
        let (host, initial_client, initial_server) = paired_lan(&server, &client).await;
        let endpoint = host.local_addr();
        let (client_session, server_session) = tokio::try_join!(
            client.start_session(initial_client, Some(endpoint)),
            server.accept_session(initial_server, Some(host), None),
        ).unwrap();
        let call_and_loss = async {
            let Some(Event::Call(_unanswered)) = server_session.next_event().await else {
                panic!("expected a call before losing the path");
            };
            // A bond can be withdrawn after the authenticated capability exchange.
            radio.bonded.store(false, Ordering::SeqCst);
            client_lease.loss.mark_lost();
            server_lease.loss.mark_lost();
            assert!(client_session.is_live());
            assert!(server_session.is_live());
            tokio::join!(client_session.wait_closed(), server_session.wait_closed());
        };
        let (response, ()) = tokio::join!(client_session.call(vec![9]), call_and_loss);
        assert!(response.is_err());
        assert!(radio.bond_checks.load(Ordering::SeqCst) > 0);
        assert_eq!(radio.dials.load(Ordering::SeqCst), 0);
        for peer in [client_session.peer(), server_session.peer()] {
            let Some(CloseReason::Failed(error)) = peer.close_reason() else {
                panic!("expected terminal I/O error, got {:?}", peer.close_reason());
            };
            assert!(matches!(error.as_ref(), Error::Io(error) if error.kind() == io::ErrorKind::TimedOut));
        }
        tokio::try_join!(client_session.shutdown(), server_session.shutdown()).unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn a_second_pinned_connection_cannot_join_without_the_session_secret() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let server = PeerRuntime::open(dir.path().join("server")).unwrap();
        let client = PeerRuntime::open(dir.path().join("client")).unwrap();
        let (host, dialed, accepted) = paired_lan(&server, &client).await;
        let endpoint = host.local_addr();
        let (left, right) = tokio::try_join!(
            client.start_session(dialed, Some(endpoint)),
            server.accept_session(accepted, Some(host), None),
        )
        .unwrap();
        let original = right.control_route();
        let second = client
            .client()
            .connect_with_policy(
                endpoint,
                server.peer_id(),
                peer_runtime::TransportPolicy::TcpOnly,
            )
            .await
            .unwrap();
        let mut pipe = second.open_pipe("peer.session/1").await.unwrap();
        let mut join = b"PCJ1".to_vec();
        join.extend(500_u64.to_be_bytes());
        join.extend([0; 32]);
        pipe.write_all(&join).await.unwrap();
        let _ = pipe.flush().await;
        second.wait_closed().await;
        exchange(&left, &right).await;
        assert_eq!(right.control_route(), original);
        tokio::try_join!(left.shutdown(), right.shutdown()).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sharing_a_pin_does_not_authorize_another_runtime_to_promote_a_session() {
    let dir = tempfile::tempdir().unwrap();
    let server = PeerRuntime::open(dir.path().join("server")).unwrap();
    let client = PeerRuntime::open(dir.path().join("client")).unwrap();
    let other = PeerRuntime::open(dir.path().join("other")).unwrap();
    let (host, first, first_peer) = paired_lan(&server, &client).await;
    let (_second, second, second_peer) = paired_lan(&server, &other).await;
    assert!(other.is_pinned(first.peer_id()));
    assert!(!other.matches_route(&first));
    assert!(matches!(
        client
            .start_session(first.clone(), Some(host.local_addr()))
            .await,
        Err(Error::Protocol(_))
    ));
    assert!(matches!(
        other
            .start_session(first.clone(), Some(host.local_addr()))
            .await,
        Err(Error::UntrustedPeer)
    ));
    exchange(&first, &first_peer).await;
    for peer in [first, first_peer, second, second_peer] {
        peer.close();
    }
}
