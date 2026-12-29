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
        APPLICATION_SERVICE, BluetoothAddress, BluetoothPairingMode, BoxBluetoothStream,
        RfcommEndpoint, RfcommFuture, RfcommListener, RfcommProvider, RfcommService,
    },
};
use peer_runtime::{
    Carrier, CloseReason, ConnectedPeer, Error, Event, Host, LinkSelection, PathKind, PeerRuntime,
    PeerSdk, Pipe, SessionPaths,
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
    kind: Option<PathKind>,
    local: Option<Ipv4Addr>,
    no_listen: bool,
    tcp_dials: AtomicUsize,
    deny_tcp: bool,
    tcp_listeners: AtomicUsize,
    udp_opens: AtomicUsize,
    deny_udp: AtomicBool,
    loss: LeaseLoss,
    closes: AtomicUsize,
}

impl LocalInterfaceLease for LoopbackLease {
    fn path_kind(&self) -> PathKind {
        self.kind.unwrap_or(PathKind::Lan)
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
        self.tcp_dials.fetch_add(1, Ordering::SeqCst);
        if self.deny_tcp {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let socket = Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.bind(&SocketAddr::new(self.local_addr(), 0).into())?;
        Ok(socket)
    }

    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        self.tcp_listeners.fetch_add(1, Ordering::SeqCst);
        if self.no_listen {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        TcpListener::bind((self.local_addr(), port))
    }

    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        self.udp_opens.fetch_add(1, Ordering::SeqCst);
        if self.deny_udp.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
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
    mode: BluetoothPairingMode,
    socket_capacity: usize,
    hide_address: bool,
    registration: Registration,
    ready: watch::Sender<bool>,
    interrupt: watch::Sender<u64>,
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
            socket_capacity: 1021,
            mode: BluetoothPairingMode::System,
            registration: Arc::default(),
            hide_address: false,
            ready: watch::channel(ready_to_dial).0,
            interrupt: watch::channel(0).0,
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

    fn application() -> Self {
        Self {
            mode: BluetoothPairingMode::Application,
            bonded: AtomicBool::new(false),
            ..Self::new(true)
        }
    }

    fn target(&self) -> RfcommEndpoint {
        RfcommEndpoint {
            service: self.mode.default_service(),
            ..Self::endpoint()
        }
    }
}

struct SimulatedListener {
    service: RfcommService,
    hide_address: bool,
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
        (!self.hide_address).then(|| SimulatedBluetooth::endpoint().address)
    }

    fn service(&self) -> RfcommService {
        self.service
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
    fn pairing_mode(&self) -> BluetoothPairingMode {
        self.mode
    }
    fn is_bonded(&self, address: BluetoothAddress) -> RfcommFuture<'_, bool> {
        Box::pin(async move {
            self.bond_checks.fetch_add(1, Ordering::SeqCst);
            Ok(self.bonded.load(Ordering::SeqCst) && address == Self::endpoint().address)
        })
    }

    fn listen(&self, service: RfcommService) -> RfcommFuture<'_, Box<dyn RfcommListener>> {
        Box::pin(async move {
            self.mode.validate_service(service)?;
            let mut registered = self.registration.lock().unwrap();
            if registered.is_some() {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            let (sender, incoming) = mpsc::channel(2);
            *registered = Some(sender.clone());
            let listener = SimulatedListener {
                service,
                hide_address: self.hide_address,
                registration: self.registration.clone(),
                incoming: AsyncMutex::new(incoming),
                sender,
            };
            Ok(Box::new(listener) as Box<dyn RfcommListener>)
        })
    }

    fn dial(&self, endpoint: RfcommEndpoint) -> RfcommFuture<'_, BoxBluetoothStream> {
        Box::pin(async move {
            assert_eq!(endpoint, self.target());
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
            let (client, mut inbound) = duplex(1021);
            let (mut outbound, server) = duplex(self.socket_capacity);
            let mut lost = self.interrupt.subscribe();
            tokio::spawn(async move {
                tokio::select! {
                    _ = lost.changed()=>{},
                    _ = tokio::io::copy_bidirectional(&mut inbound,&mut outbound)=>{},
                }
            });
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
async fn configured_picker_keeps_one_pipe_across_lan_loss_without_manual_promotion() {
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
                PeerRuntime::open(dir.path().join(name))
                    .unwrap()
                    .with_session_paths(
                        SessionPaths::default()
                            .with_fallbacks(vec![LinkSelection::new(PathKind::Bluetooth)]),
                    ),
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
        let paths = SessionPaths::default()
            .with_fallbacks(vec![LinkSelection::new(PathKind::Bluetooth)])
            .with_recovery_timeout(RECOVERY);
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
        let mut watch = client_session.subscribe_candidates().unwrap();
        let target = LinkSelection::exact(PathKind::Lan, upgraded);
        watch.wait_for(|c| c.contains(&target)).await.unwrap();
        sleep(Duration::from_millis(5200)).await;
        assert_eq!(client_session.path_kind(), PathKind::Bluetooth);
        assert!(
            client_session
                .upgrade(LinkSelection::exact(PathKind::Bluetooth, Carrier::Gatt))
                .await
                .is_err()
        );
        client_session.upgrade(target).await.unwrap();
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
            .with_fallbacks(vec![LinkSelection::new(PathKind::Bluetooth)])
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

async fn paired_classic(
    client: &PeerRuntime,
    server: &PeerRuntime,
    radio: &SimulatedBluetooth,
) -> (peer_runtime::Connection, peer_runtime::Connection) {
    let mut host = server
        .host_bluetooth(radio, radio.target().service)
        .await
        .unwrap();
    assert_eq!(host.endpoint().is_none(), radio.hide_address);
    let code = host.open_invitation().unwrap();
    let connector = client.client();
    let (a, b) = tokio::try_join!(
        connector.pair_bluetooth(radio, radio.target(), code.code()),
        host.accept()
    )
    .unwrap();
    tokio::try_join!(
        client.start_session(a, None),
        server.accept_session(b, None, Some(host))
    )
    .unwrap()
}

#[tokio::test]
async fn clean_close_reaches_the_peer_before_the_next_classic_listener_is_reused() {
    timeout(DEADLINE, async {
        let directory = tempfile::tempdir().unwrap();
        let mut slow = SimulatedBluetooth::new(true);
        slow.socket_capacity = 1;
        let radio = Arc::new(slow);
        let paths = SessionPaths::default().with_bluetooth(radio.clone(), SERVICE, None);
        let runtime = |name| {
            PeerRuntime::open(directory.path().join(name))
                .unwrap()
                .with_session_paths(paths.clone())
        };
        let (client, server) = (runtime("client"), runtime("server"));
        let (left, right) = paired_classic(&client, &server, &radio).await;
        exchange(&left, &right).await;
        let before = radio.dials.load(Ordering::SeqCst);
        right.shutdown().await.unwrap();
        let _next_listener = server
            .host_bluetooth(radio.as_ref(), SERVICE)
            .await
            .unwrap();
        let closed = timeout(Duration::from_secs(2), left.wait_closed()).await;
        assert_eq!(
            radio.dials.load(Ordering::SeqCst),
            before,
            "clean closure must not redial"
        );
        assert!(
            closed.is_ok(),
            "the peer interpreted a clean close as a lost link"
        );
        left.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn explicit_default_budget_pauses_only_during_recovery_and_bluetooth_only_survives_repeated_loss()
 {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let radio = Arc::new(SimulatedBluetooth {
            hide_address: true,
            ..SimulatedBluetooth::new(true)
        });
        let paths = SessionPaths::default()
            .with_bluetooth(radio.clone(), SERVICE, Some(SimulatedBluetooth::endpoint()))
            .with_recovery_timeout(RECOVERY);
        let forbidden = Arc::new(LoopbackLease::default());
        let client = PeerRuntime::open(dir.path().join("client"))
            .unwrap()
            .with_session_paths(paths.clone())
            .bluetooth_only();
        let server = PeerRuntime::open(dir.path().join("server"))
            .unwrap()
            .with_session_paths(
                paths
                    .clone()
                    .with_interface(forbidden.clone(), LOOPBACK)
                    .unwrap(),
            );
        let (left, right) = paired_classic(&client, &server, radio.as_ref()).await;
        let (mut forward, mut reverse) = open_pipe(&left, &right).await;
        let mut notices = left.subscribe_candidates().unwrap();
        notices
            .wait_for(|c| c.iter().any(|s| s.path == PathKind::Bluetooth))
            .await
            .unwrap();
        left.update_session_paths(
            paths
                .with_bluetooth(radio.clone(), SERVICE, None)
                .with_interface(forbidden.clone(), LOOPBACK)
                .unwrap(),
        )
        .await
        .unwrap();
        assert!(
            left.upgrade(LinkSelection::new(PathKind::Lan))
                .await
                .is_err()
        );
        for generation in 1..=2 {
            radio.ready.send_replace(false);
            radio.interrupt.send_replace(generation);
            let session = left.peer().clone();
            let task = tokio::spawn(async move {
                session
                    .with_default_timeout(Duration::from_millis(300), session.call(vec![42]))
                    .await
            });
            sleep(Duration::from_millis(400)).await;
            assert!(!task.is_finished());
            assert!(matches!(
                left.call_with_timeout(vec![12], Duration::from_millis(40))
                    .await,
                Err(Error::Timeout)
            ));
            radio.ready.send_replace(true);
            for expected in [42, 12] {
                let Some(Event::Call(call)) = right.next_event().await else {
                    panic!("pending call lost")
                };
                assert_eq!(call.payload(), [expected]);
                call.reply(vec![expected]).await.unwrap();
            }
            assert_eq!(task.await.unwrap().unwrap().unwrap(), [42]);
            assert_eq!(left.control_route().identity.generation, generation);
            assert_eq!(right.control_route().identity.generation, generation);
            assert!(
                notices
                    .borrow()
                    .iter()
                    .all(|s| s.path == PathKind::Bluetooth)
            );
            forward.write_all(b"same").await.unwrap();
            assert_eq!(reverse.read_chunk().await.unwrap().unwrap(), b"same");
            assert_eq!(forbidden.tcp_dials.load(Ordering::SeqCst), 0);
            assert_eq!(forbidden.tcp_listeners.load(Ordering::SeqCst), 0);
            assert_eq!(forbidden.udp_opens.load(Ordering::SeqCst), 0);
        }
        tokio::try_join!(left.shutdown(), right.shutdown()).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn changed_interfaces_withdraw_candidates_and_competing_joins_commit_once() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let radio = Arc::new(SimulatedBluetooth::new(true));
        let paths = SessionPaths::default()
            .with_bluetooth(radio.clone(), SERVICE, None)
            .with_fallbacks(vec![LinkSelection::new(PathKind::Bluetooth)]);
        let client = PeerRuntime::open(dir.path().join("client"))
            .unwrap()
            .with_session_paths(paths.clone());
        let server = PeerRuntime::open(dir.path().join("server"))
            .unwrap()
            .with_session_paths(paths.clone());
        let (left, right) = paired_classic(&client, &server, radio.as_ref()).await;
        let (mut forward, mut reverse) = open_pipe(&left, &right).await;
        let mut l = left.subscribe_candidates().unwrap();
        let mut r = right.subscribe_candidates().unwrap();
        let lan = LinkSelection::exact(PathKind::Lan, Carrier::Tcp);
        let bt = LinkSelection::exact(PathKind::Bluetooth, Carrier::Rfcomm);
        // A rejected replacement must leave the old listener available for recovery.
        let busy = Arc::new(SimulatedBluetooth::new(true));
        let _occupied = busy.listen(SERVICE).await.unwrap();
        let replacement = paths.clone().with_bluetooth(busy, SERVICE, None);
        assert!(right.update_session_paths(replacement).await.is_err());
        exchange(&left, &right).await;
        for round in 0..2u64 {
            let a = Arc::new(LoopbackLease::default());
            let b = Arc::new(LoopbackLease::default());
            let config =
                |lease: Arc<LoopbackLease>| paths.clone().with_interface(lease, LOOPBACK).unwrap();
            tokio::try_join!(
                left.update_session_paths(config(a.clone())),
                right.update_session_paths(config(b.clone()))
            )
            .unwrap();
            l.wait_for(|c| c.contains(&lan)).await.unwrap();
            r.wait_for(|c| c.contains(&lan)).await.unwrap();
            if round == 0 {
                #[cfg(feature = "quic")]
                {
                    let quic = LinkSelection::exact(PathKind::Lan, Carrier::Quic);
                    l.wait_for(|c| c.contains(&quic)).await.unwrap();
                    let initial_opens = a.udp_opens.load(Ordering::SeqCst);
                    a.deny_udp.store(true, Ordering::SeqCst);
                    assert!(left.upgrade(quic).await.is_err());
                    assert!(a.udp_opens.load(Ordering::SeqCst) > initial_opens);
                    assert_eq!(a.tcp_dials.load(Ordering::SeqCst), 0);
                    assert_eq!(left.path_kind(), PathKind::Bluetooth);
                    exchange(&left, &right).await;
                    a.deny_udp.store(false, Ordering::SeqCst);
                }
                right.update_session_paths(paths.clone()).await.unwrap();
                l.wait_for(|c| !c.contains(&lan)).await.unwrap();
                assert!(left.upgrade(lan).await.is_err());
                assert_eq!(left.path_kind(), PathKind::Bluetooth);
                right.update_session_paths(config(b.clone())).await.unwrap();
                l.wait_for(|c| c.contains(&lan)).await.unwrap();
                r.wait_for(|c| c.contains(&lan)).await.unwrap();
            }
            if round == 1 {
                // Restoring a faster interface after a fault only updates the list.
                sleep(Duration::from_millis(5200)).await;
                assert_eq!(left.path_kind(), PathKind::Bluetooth);
                assert_eq!(right.path_kind(), PathKind::Bluetooth);
                assert_eq!(a.tcp_dials.load(Ordering::SeqCst), 0);
                assert_eq!(b.tcp_dials.load(Ordering::SeqCst), 0);
            }
            let udp_opens =
                || a.udp_opens.load(Ordering::SeqCst) + b.udp_opens.load(Ordering::SeqCst);
            let before = udp_opens();
            let (a_result, b_result) = tokio::join!(left.upgrade(lan), right.upgrade(lan));
            assert_eq!(udp_opens(), before);
            assert!(
                a_result.is_ok() || b_result.is_ok(),
                "{a_result:?} {b_result:?}"
            );
            wait_for_route(&left, &right, PathKind::Lan, Carrier::Tcp).await;
            assert_eq!(left.control_route().identity.generation, 2 * round + 1);
            assert_eq!(right.control_route().identity.generation, 2 * round + 1);
            forward.write_all(b"live").await.unwrap();
            assert_eq!(reverse.read_chunk().await.unwrap().unwrap(), b"live");
            a.loss.mark_lost();
            b.loss.mark_lost();
            wait_for_route(&left, &right, PathKind::Bluetooth, Carrier::Rfcomm).await;
            assert_eq!(left.control_route().identity.generation, 2 * round + 2);
            assert_eq!(right.control_route().identity.generation, 2 * round + 2);
            l.wait_for(|c| !c.contains(&lan) && c.contains(&bt))
                .await
                .unwrap();
            r.wait_for(|c| !c.contains(&lan) && c.contains(&bt))
                .await
                .unwrap();
            exchange(&right, &left).await;
        }
        tokio::try_join!(left.shutdown(), right.shutdown()).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn all_ip_media_keep_the_same_pipe_across_explicit_switch_and_authorized_fallback() {
    timeout(DEADLINE, async {
        let directory = tempfile::tempdir().unwrap();
        let radio = Arc::new(SimulatedBluetooth::new(true));
        let bt = LinkSelection::exact(PathKind::Bluetooth, Carrier::Rfcomm);
        let paths = SessionPaths::default()
            .with_bluetooth(radio.clone(), SERVICE, None)
            .with_fallbacks(vec![bt]);
        let runtime = |name| {
            PeerRuntime::open(directory.path().join(name))
                .unwrap()
                .with_session_paths(paths.clone())
        };
        let (left, right) = paired_classic(&runtime("left"), &runtime("right"), &radio).await;
        let (mut sender, mut receiver) = open_pipe(&left, &right).await;
        let mut local = left.subscribe_candidates().unwrap();
        let mut remote = right.subscribe_candidates().unwrap();
        for kind in [
            PathKind::Usb,
            PathKind::Hotspot,
            PathKind::DirectWifi,
            PathKind::Lan,
        ] {
            let lease = || {
                Arc::new(LoopbackLease {
                    kind: Some(kind),
                    ..Default::default()
                })
            };
            let (a, b) = (lease(), lease());
            tokio::try_join!(
                left.update_session_paths(
                    paths.clone().with_interface(a.clone(), LOOPBACK).unwrap()
                ),
                right.update_session_paths(
                    paths.clone().with_interface(b.clone(), LOOPBACK).unwrap()
                ),
            )
            .unwrap();
            let target = LinkSelection::exact(kind, Carrier::Tcp);
            local.wait_for(|c| c.contains(&target)).await.unwrap();
            remote.wait_for(|c| c.contains(&target)).await.unwrap();
            // All leases use the same test address. No other medium is authorized.
            assert!(local.borrow().iter().all(|c| c.path == kind || *c == bt));
            assert_eq!(left.path_kind(), PathKind::Bluetooth);
            assert_eq!(a.tcp_dials.load(Ordering::SeqCst), 0);
            assert_eq!(b.tcp_dials.load(Ordering::SeqCst), 0);
            right.upgrade(target).await.unwrap();
            wait_for_route(&left, &right, kind, Carrier::Tcp).await;
            assert_eq!(sender.path_kind(), kind);
            sender.write_all(b"out").await.unwrap();
            assert_eq!(receiver.read_chunk().await.unwrap().unwrap(), b"out");
            a.loss.mark_lost();
            b.loss.mark_lost();
            wait_for_route(&left, &right, PathKind::Bluetooth, Carrier::Rfcomm).await;
            local.wait_for(|c| !c.contains(&target)).await.unwrap();
            remote.wait_for(|c| !c.contains(&target)).await.unwrap();
            assert_eq!(receiver.carrier(), Carrier::Rfcomm);
            receiver.write_all(b"back").await.unwrap();
            assert_eq!(sender.read_chunk().await.unwrap().unwrap(), b"back");
        }
        assert_eq!(left.control_route().identity.generation, 8);
        assert_eq!(right.control_route().identity.generation, 8);
        tokio::try_join!(left.shutdown(), right.shutdown()).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn incompatible_heartbeat_rejected_before_publishing_session() {
    let dir = tempfile::tempdir().unwrap();
    let server = PeerRuntime::open(dir.path().join("server")).unwrap();
    let client = PeerRuntime::open(dir.path().join("client"))
        .unwrap()
        .with_session_paths(
            SessionPaths::default().with_heartbeat_interval(Duration::from_secs(20)),
        );
    let (host, a, b) = paired_lan(&server, &client).await;
    let (left, right) = tokio::join!(
        client.start_session(a, Some(host.local_addr())),
        server.accept_session(b, Some(host), None)
    );
    assert!(left.is_err() && right.is_err());
}

#[tokio::test]
async fn ending_mobility_on_one_side_preserves_the_healthy_pipe() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let server = PeerRuntime::open(dir.path().join("server")).unwrap();
        let client = PeerRuntime::open(dir.path().join("client")).unwrap();
        let (host, a, b) = paired_lan(&server, &client).await;
        let (left, right) = tokio::try_join!(
            client.start_session(a, Some(host.local_addr())),
            server.accept_session(b, Some(host), None)
        )
        .unwrap();
        let (mut forward, mut reverse) = open_pipe(&left, &right).await;
        let mut candidates = left.subscribe_candidates().unwrap();
        candidates.wait_for(|c| !c.is_empty()).await.unwrap();
        let auxiliary = Arc::new(LoopbackLease::default());
        left.update_session_paths(
            SessionPaths::default()
                .with_interface(auxiliary.clone(), LOOPBACK)
                .unwrap(),
        )
        .await
        .unwrap();
        let denied = Arc::new(LoopbackLease {
            no_listen: true,
            ..LoopbackLease::default()
        });
        assert!(
            left.update_session_paths(
                SessionPaths::default()
                    .with_interface(denied, LOOPBACK)
                    .unwrap()
            )
            .await
            .is_err()
        );
        auxiliary.loss.mark_lost();
        sleep(Duration::from_millis(500)).await;
        exchange(&left, &right).await;
        right.end_on_disconnect();
        candidates.wait_for(Vec::is_empty).await.unwrap();
        assert!(
            left.upgrade(LinkSelection::new(PathKind::Lan))
                .await
                .is_err()
        );
        forward.write_all(b"no migration").await.unwrap();
        assert_eq!(
            reverse.read_chunk().await.unwrap().unwrap(),
            b"no migration"
        );
        exchange(&right, &left).await;
        tokio::try_join!(left.shutdown(), right.shutdown()).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unilateral_fallback_permission_cannot_override_other_endpoint() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let client_lease = Arc::new(LoopbackLease::default());
        let server_lease = Arc::new(LoopbackLease::default());
        let radio = Arc::new(SimulatedBluetooth::new(true));
        let paths = SessionPaths::default()
            .with_bluetooth(radio.clone(), SERVICE, None)
            .with_recovery_timeout(Duration::from_millis(850));
        let server = leased_runtime(&dir, "server", server_lease.clone(), paths.clone());
        let client = leased_runtime(
            &dir,
            "client",
            client_lease.clone(),
            paths.with_fallbacks(vec![LinkSelection::new(PathKind::Bluetooth)]),
        );
        let (host, a, b) = paired_lan(&server, &client).await;
        let (left, right) = tokio::try_join!(
            client.start_session(a, Some(host.local_addr())),
            server.accept_session(b, Some(host), None)
        )
        .unwrap();
        let mut notices = right.subscribe_candidates().unwrap();
        notices
            .wait_for(|c| c.iter().any(|s| s.path == PathKind::Bluetooth))
            .await
            .unwrap();
        client_lease.loss.mark_lost();
        server_lease.loss.mark_lost();
        tokio::join!(left.wait_closed(), right.wait_closed());
        assert_eq!(left.path_kind(), PathKind::Lan);
        assert_eq!(right.path_kind(), PathKind::Lan);
        assert_eq!(radio.dials.load(Ordering::SeqCst), 0);
        tokio::try_join!(left.shutdown(), right.shutdown()).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn either_side_can_recover_the_same_medium_and_overlapping_retries_commit_once() {
    for server_only in [true, false] {
        timeout(DEADLINE, async {
            let dir = tempfile::tempdir().unwrap();
            let client_lease = Arc::new(LoopbackLease::default());
            let server_lease = Arc::new(LoopbackLease::default());
            let paths = |no_listen| {
                SessionPaths::default()
                    .with_interface(
                        Arc::new(LoopbackLease {
                            no_listen,
                            ..Default::default()
                        }),
                        LOOPBACK,
                    )
                    .unwrap()
            };
            let server = leased_runtime(&dir, "server", server_lease.clone(), paths(server_only));
            let client = leased_runtime(&dir, "client", client_lease.clone(), paths(false));
            let (host, a, b) = paired_lan(&server, &client).await;
            let (left, right) = tokio::try_join!(
                client.start_session(a, Some(host.local_addr())),
                server.accept_session(b, Some(host), None)
            )
            .unwrap();
            let carrier = left.control_route().carrier;
            let (mut forward, mut reverse) = open_pipe(&left, &right).await;
            let mut route = forward.route_observer().unwrap();
            server_lease.loss.mark_lost();
            client_lease.loss.mark_lost();
            route
                .wait_for(|(_, r)| r.identity.generation == 1)
                .await
                .unwrap();
            forward
                .write_all(b"after overlapping proposals")
                .await
                .unwrap();
            assert_eq!(
                reverse.read_chunk().await.unwrap().unwrap(),
                b"after overlapping proposals"
            );
            sleep(Duration::from_millis(450)).await;
            for peer in [left.peer(), right.peer()] {
                assert_eq!(peer.control_route().carrier, carrier);
                assert_eq!(peer.control_route().identity.generation, 1);
            }
            tokio::try_join!(left.shutdown(), right.shutdown()).unwrap();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn cancelled_reverse_upgrade_cannot_switch_a_healthy_session_later() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let radio = Arc::new(SimulatedBluetooth::new(false));
        let paths = SessionPaths::default().with_bluetooth(radio.clone(), SERVICE, None);
        let server = PeerRuntime::open(dir.path().join("server"))
            .unwrap()
            .with_session_paths(paths.clone());
        let client = PeerRuntime::open(dir.path().join("client"))
            .unwrap()
            .with_session_paths(paths);
        let (host, a, b) = paired_lan(&server, &client).await;
        let (left, right) = tokio::try_join!(
            client.start_session(a, Some(host.local_addr())),
            server.accept_session(b, Some(host), None)
        )
        .unwrap();
        let mut notices = right.subscribe_candidates().unwrap();
        let target = LinkSelection::exact(PathKind::Bluetooth, Carrier::Rfcomm);
        notices.wait_for(|c| c.contains(&target)).await.unwrap();
        assert!(
            timeout(Duration::from_millis(180), right.upgrade(target))
                .await
                .is_err()
        );
        assert!(radio.bond_checks.load(Ordering::SeqCst) > 0);
        radio.ready.send_replace(true);
        sleep(Duration::from_millis(260)).await;
        assert_eq!(left.path_kind(), PathKind::Lan);
        assert_eq!(right.path_kind(), PathKind::Lan);
        exchange(&left, &right).await;
        right.upgrade(target).await.unwrap();
        wait_for_route(&left, &right, PathKind::Bluetooth, Carrier::Rfcomm).await;
        assert_eq!(left.control_route().identity.generation, 1);
        tokio::try_join!(left.shutdown(), right.shutdown()).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn revoking_trust_while_recovering_stops_the_pending_operation_and_dial() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let client_lease = Arc::new(LoopbackLease::default());
        let server_lease = Arc::new(LoopbackLease::default());
        let radio = Arc::new(SimulatedBluetooth::new(false));
        let paths = SessionPaths::default()
            .with_bluetooth(radio.clone(), SERVICE, None)
            .with_fallbacks(vec![LinkSelection::new(PathKind::Bluetooth)]);
        let server = leased_runtime(&dir, "server", server_lease.clone(), paths.clone());
        let client = leased_runtime(&dir, "client", client_lease.clone(), paths);
        let (host, a, b) = paired_lan(&server, &client).await;
        let (left, right) = tokio::try_join!(
            client.start_session(a, Some(host.local_addr())),
            server.accept_session(b, Some(host), None)
        )
        .unwrap();
        client_lease.loss.mark_lost();
        server_lease.loss.mark_lost();
        let pending = tokio::spawn({
            let peer = left.peer().clone();
            async move {
                peer.with_default_timeout(Duration::from_secs(2), peer.call(vec![8]))
                    .await
            }
        });
        while radio.bond_checks.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
        assert!(!pending.is_finished());
        assert!(client.revoke(server.peer_id()).await.unwrap());
        timeout(RECOVERY, left.wait_closed()).await.unwrap();
        assert!(matches!(left.close_reason(), Some(CloseReason::Revoked)));
        assert!(pending.await.unwrap().unwrap().is_err());
        left.shutdown().await.unwrap();
        radio.ready.send_replace(true);
        sleep(Duration::from_millis(320)).await;
        assert_eq!(radio.dials.load(Ordering::SeqCst), 0);
        right.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn manual_tcp_retries_another_permitted_interface_without_switching_carriers() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let radio = Arc::new(SimulatedBluetooth::new(true));
        let denied = Arc::new(LoopbackLease {
            deny_tcp: true,
            ..Default::default()
        });
        let working = Arc::new(LoopbackLease::default());
        let paths = SessionPaths::default().with_bluetooth(radio.clone(), SERVICE, None);
        let client = PeerRuntime::open(dir.path().join("client"))
            .unwrap()
            .with_session_paths(
                paths
                    .clone()
                    .with_interface(denied.clone(), LOOPBACK)
                    .unwrap()
                    .with_interface(working.clone(), LOOPBACK)
                    .unwrap(),
            );
        let server = PeerRuntime::open(dir.path().join("server"))
            .unwrap()
            .with_session_paths(
                paths
                    .with_interface(Arc::new(LoopbackLease::default()), LOOPBACK)
                    .unwrap(),
            );
        let (left, right) = paired_classic(&client, &server, &radio).await;
        let tcp = LinkSelection::exact(PathKind::Lan, Carrier::Tcp);
        let udp =
            || denied.udp_opens.load(Ordering::SeqCst) + working.udp_opens.load(Ordering::SeqCst);
        let before = udp();
        left.upgrade(tcp).await.unwrap();
        wait_for_route(&left, &right, PathKind::Lan, Carrier::Tcp).await;
        assert!(denied.tcp_dials.load(Ordering::SeqCst) > 0);
        assert!(working.tcp_dials.load(Ordering::SeqCst) > 0);
        assert_eq!(udp(), before);
        exchange(&left, &right).await;
        tokio::try_join!(left.shutdown(), right.shutdown()).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn path_update_burst_during_recovery_does_not_close_the_session() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let radio = Arc::new(SimulatedBluetooth::new(true));
        let paths = SessionPaths::default().with_bluetooth(radio.clone(), SERVICE, None);
        let client = PeerRuntime::open(dir.path().join("client"))
            .unwrap()
            .with_session_paths(paths.clone());
        let server = PeerRuntime::open(dir.path().join("server"))
            .unwrap()
            .with_session_paths(paths.clone());
        let (left, right) = paired_classic(&client, &server, &radio).await;
        let (mut tx, mut rx) = open_pipe(&left, &right).await;
        radio.ready.send_replace(false);
        radio.interrupt.send_replace(1);
        sleep(Duration::from_millis(100)).await;
        for _ in 0..128 {
            left.update_session_paths(paths.clone()).await.unwrap();
        }
        radio.ready.send_replace(true);
        tx.write_all(b"resumed").await.unwrap();
        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), b"resumed");
        assert_eq!(left.control_route().identity.generation, 1);
        exchange(&left, &right).await;
        tokio::try_join!(left.shutdown(), right.shutdown()).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unresponsive_original_radio_leaves_time_for_the_authorized_tcp_fallback() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let radio = Arc::new(SimulatedBluetooth::new(true));
        let lan = LinkSelection::exact(PathKind::Lan, Carrier::Tcp);
        let paths = SessionPaths::default()
            .with_bluetooth(radio.clone(), SERVICE, None)
            .with_recovery_timeout(Duration::from_secs(2));
        let outgoing = Arc::new(LoopbackLease {
            no_listen: true,
            ..Default::default()
        });
        let listener = Arc::new(LoopbackLease::default());
        let client = PeerRuntime::open(dir.path().join("client"))
            .unwrap()
            .with_session_paths(
                paths
                    .clone()
                    .with_fallbacks(vec![LinkSelection::new(PathKind::Lan)])
                    .with_interface(outgoing.clone(), LOOPBACK)
                    .unwrap(),
            );
        let server = PeerRuntime::open(dir.path().join("server"))
            .unwrap()
            .with_session_paths(
                paths
                    .with_fallbacks(vec![lan])
                    .with_interface(listener, LOOPBACK)
                    .unwrap(),
            );
        let (left, right) = paired_classic(&client, &server, &radio).await;
        let (mut tx, mut rx) = open_pipe(&left, &right).await;
        let before = outgoing.udp_opens.load(Ordering::SeqCst);
        radio.ready.send_replace(false);
        radio.interrupt.send_replace(1);
        tx.write_all(b"fallback").await.unwrap();
        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), b"fallback");
        wait_for_route(&left, &right, PathKind::Lan, Carrier::Tcp).await;
        assert!(radio.bond_checks.load(Ordering::SeqCst) > 0);
        assert!(outgoing.tcp_dials.load(Ordering::SeqCst) > 0);
        assert_eq!(outgoing.udp_opens.load(Ordering::SeqCst), before);
        radio.ready.send_replace(true);
        sleep(Duration::from_millis(450)).await;
        assert_eq!(left.control_route().identity.generation, 1);
        exchange(&left, &right).await;
        tokio::try_join!(left.shutdown(), right.shutdown()).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn classic_shutdown_never_redials_into_a_republished_listener() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        // A one-byte send buffer forces the physical writer to yield between
        // accepting a CLOSE into the pipe and delivering its encrypted frame.
        let radio = Arc::new(SimulatedBluetooth {
            socket_capacity: 1,
            ..SimulatedBluetooth::new(true)
        });
        let paths = SessionPaths::default().with_bluetooth(radio.clone(), SERVICE, None);
        let client = PeerRuntime::open(dir.path().join("client"))
            .unwrap()
            .with_session_paths(paths.clone());
        let server = PeerRuntime::open(dir.path().join("server"))
            .unwrap()
            .with_session_paths(paths);
        let (left, right) = paired_classic(&client, &server, &radio).await;
        let (mut tx, mut rx) = open_pipe(&left, &right).await;
        tx.write_all(b"DONE").await.unwrap();
        tx.finish().await.unwrap();
        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), b"DONE");
        assert!(rx.read_chunk().await.unwrap().is_none());
        right.peer().close();
        right.shutdown().await.unwrap();
        let mut next = server
            .host_bluetooth(radio.as_ref(), SERVICE)
            .await
            .unwrap();
        let closed = timeout(Duration::from_secs(2), left.wait_closed()).await;
        assert_eq!(
            radio.bond_checks.load(Ordering::SeqCst),
            0,
            "clean shutdown retried the original path"
        );
        assert_eq!(radio.dials.load(Ordering::SeqCst), 1);
        closed.unwrap();
        left.shutdown().await.unwrap();
        let connector = client.client();
        let (a, b) = tokio::try_join!(
            connector.connect_bluetooth(
                radio.as_ref(),
                SimulatedBluetooth::endpoint(),
                server.peer_id()
            ),
            next.accept(),
        )
        .unwrap();
        assert_eq!(radio.dials.load(Ordering::SeqCst), 2);
        exchange(&a, &b).await;
        a.close();
        b.close();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn application_pairing_recovers_the_authenticated_endpoint_without_an_os_bond() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let radio = Arc::new(SimulatedBluetooth {
            hide_address: true,
            ..SimulatedBluetooth::application()
        });
        let paths = SessionPaths::default()
            .with_bluetooth(radio.clone(), APPLICATION_SERVICE, None)
            .with_recovery_timeout(RECOVERY);
        let client = PeerRuntime::open(dir.path().join("client"))
            .unwrap()
            .with_session_paths(paths.clone());
        let server = PeerRuntime::open(dir.path().join("server"))
            .unwrap()
            .with_session_paths(paths.clone());
        assert!(!client.is_pinned(server.peer_id()));
        let (left, right) = paired_classic(&client, &server, &radio).await;
        assert!(client.is_pinned(server.peer_id()) && server.is_pinned(client.peer_id()));
        let (mut tx, mut rx) = open_pipe(&left, &right).await;
        tx.write_all(b"before").await.unwrap();
        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), b"before");
        rx.write_all(b"reply").await.unwrap();
        assert_eq!(tx.read_chunk().await.unwrap().unwrap(), b"reply");

        // A monitor cannot silently swap to another service or redirect recovery.
        left.update_session_paths(paths.clone().without_bluetooth())
            .await
            .unwrap();
        let system = Arc::new(SimulatedBluetooth::new(true));
        assert!(
            left.update_session_paths(paths.clone().with_bluetooth(system.clone(), SERVICE, None))
                .await
                .is_err()
        );
        let wrong = RfcommEndpoint {
            address: BluetoothAddress::new([2, 3, 4, 5, 6, 7]).unwrap(),
            service: APPLICATION_SERVICE,
        };
        assert!(
            left.update_session_paths(paths.clone().with_bluetooth(
                radio.clone(),
                APPLICATION_SERVICE,
                Some(wrong)
            ))
            .await
            .is_err()
        );
        left.update_session_paths(paths).await.unwrap();
        radio.interrupt.send_replace(1);
        tx.write_all(b"after").await.unwrap();
        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), b"after");
        rx.write_all(b"returned").await.unwrap();
        assert_eq!(tx.read_chunk().await.unwrap().unwrap(), b"returned");
        assert_eq!(left.control_route().identity.generation, 1);
        assert_eq!(right.control_route().identity.generation, 1);
        assert_eq!(radio.dials.load(Ordering::SeqCst), 2);
        assert_eq!(system.dials.load(Ordering::SeqCst), 0);
        assert_eq!(radio.bond_checks.load(Ordering::SeqCst), 0);
        tokio::try_join!(left.shutdown(), right.shutdown()).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn application_service_cannot_switch_modes_or_pair_with_a_system_listener() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let app = SimulatedBluetooth::application();
        let system = SimulatedBluetooth {
            registration: app.registration.clone(),
            ..SimulatedBluetooth::new(true)
        };
        let client = PeerRuntime::open(dir.path().join("client")).unwrap();
        let server = PeerRuntime::open(dir.path().join("server")).unwrap();
        assert!(server.host_bluetooth(&app, SERVICE).await.is_err());
        assert!(
            server
                .host_bluetooth(&system, APPLICATION_SERVICE)
                .await
                .is_err()
        );
        let mut host = server.host_bluetooth(&system, SERVICE).await.unwrap();
        let code = host.open_invitation().unwrap();
        let caller = client.client();
        assert!(
            caller
                .pair_bluetooth(&app, system.target(), code.code())
                .await
                .is_err()
        );
        assert_eq!(app.dials.load(Ordering::SeqCst), 0);
        // Even a stale RFCOMM channel routing Application to a System service
        // cannot consume the peer's invitation or authorize the wrong mode.
        let (a, b) = tokio::join!(
            caller.pair_bluetooth(&app, app.target(), code.code()),
            host.accept()
        );
        assert!(a.is_err() && b.is_err());
        assert!(!client.is_pinned(server.peer_id()) && !server.is_pinned(client.peer_id()));
        let (a, b) = tokio::try_join!(
            caller.pair_bluetooth(&system, system.target(), code.code()),
            host.accept()
        )
        .unwrap();
        a.close();
        b.close();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn application_recovery_rejects_a_different_identity_on_the_same_radio() {
    timeout(DEADLINE, async {
        let dir = tempfile::tempdir().unwrap();
        let radio = Arc::new(SimulatedBluetooth::application());
        let paths = SessionPaths::default()
            .with_bluetooth(radio.clone(), APPLICATION_SERVICE, None)
            .with_recovery_timeout(Duration::from_secs(2));
        let client = PeerRuntime::open(dir.path().join("client"))
            .unwrap()
            .with_session_paths(paths.clone());
        let server = PeerRuntime::open(dir.path().join("server"))
            .unwrap()
            .with_session_paths(paths);
        let other = PeerRuntime::open(dir.path().join("other")).unwrap();
        let (host, a, b) = paired_lan(&other, &client).await;
        a.close();
        b.close();
        drop(host);
        assert!(client.is_pinned(other.peer_id()));
        let (left, right) = paired_classic(&client, &server, &radio).await;
        let (mut tx, _rx) = open_pipe(&left, &right).await;
        // Replace the SDP registration with another mutually paired app.
        radio.registration.lock().unwrap().take();
        let mut other_host = other
            .host_bluetooth(radio.as_ref(), APPLICATION_SERVICE)
            .await
            .unwrap();
        radio.interrupt.send_replace(1);
        let accepted = other_host.accept().await;
        if let Ok(peer) = accepted {
            assert!(peer.next_event().await.is_none());
        }
        left.wait_closed().await;
        assert_eq!(left.control_route().identity.generation, 0);
        assert!(tx.write_all(b"not delivered").await.is_err());
        assert_eq!(radio.bond_checks.load(Ordering::SeqCst), 0);
        tokio::try_join!(left.shutdown(), right.shutdown()).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn application_rfcomm_fallback_requires_a_prior_authenticated_socket_in_this_session() {
    for authorize_manually in [false, true] {
        timeout(DEADLINE, async {
            let dir = tempfile::tempdir().unwrap();
            let radio = Arc::new(SimulatedBluetooth::application());
            let bt = LinkSelection::new(PathKind::Bluetooth);
            let paths = SessionPaths::default()
                .with_bluetooth(radio.clone(), APPLICATION_SERVICE, Some(radio.target()))
                .with_fallbacks(vec![bt])
                .with_recovery_timeout(Duration::from_millis(1400));
            let a = Arc::new(LoopbackLease::default());
            let b = Arc::new(LoopbackLease::default());
            let client = leased_runtime(&dir, "client", a.clone(), paths.clone());
            let server = leased_runtime(&dir, "server", b.clone(), paths);
            let (host, first, second) = paired_lan(&server, &client).await;
            let (left, right) = tokio::try_join!(
                client.start_session(first, Some(host.local_addr())),
                server.accept_session(second, Some(host), None),
            )
            .unwrap();
            let (mut tx, mut rx) = open_pipe(&left, &right).await;
            if authorize_manually {
                left.upgrade(bt).await.unwrap();
                wait_for_route(&left, &right, PathKind::Bluetooth, Carrier::Rfcomm).await;
                left.upgrade(LinkSelection::exact(PathKind::Lan, Carrier::Tcp))
                    .await
                    .unwrap();
                wait_for_route(&left, &right, PathKind::Lan, Carrier::Tcp).await;
            }
            a.loss.mark_lost();
            b.loss.mark_lost();
            if authorize_manually {
                tx.write_all(b"resumed").await.unwrap();
                assert_eq!(rx.read_chunk().await.unwrap().unwrap(), b"resumed");
                assert_eq!(left.path_kind(), PathKind::Bluetooth);
                assert_eq!(radio.dials.load(Ordering::SeqCst), 2);
            } else {
                tokio::join!(left.wait_closed(), right.wait_closed());
                assert_eq!(radio.dials.load(Ordering::SeqCst), 0);
            }
            assert_eq!(radio.bond_checks.load(Ordering::SeqCst), 0);
            tokio::try_join!(left.shutdown(), right.shutdown()).unwrap();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn explicit_application_provider_beats_driver_defaults_but_respects_session_settings() {
    let dir = tempfile::tempdir().unwrap();
    let rt = PeerRuntime::open(dir.path()).unwrap();
    let system = Arc::new(SimulatedBluetooth::new(true));
    let app = Arc::new(SimulatedBluetooth::application());
    let sdk = PeerSdk::new(
        rt.clone(),
        Arc::new(ClassicOnly(system.clone())),
        ConnectionRoute::Bluetooth,
    )
    .with_rfcomm(app.clone());
    let host = sdk.publish_classic().await.unwrap();
    assert_eq!(host.endpoint(), Some(app.target()));
    drop(host);
    let custom = [0x42; 16];
    let configured =
        rt.with_session_paths(SessionPaths::default().with_bluetooth(system.clone(), custom, None));
    let sdk = PeerSdk::bluetooth(configured.clone(), app.clone());
    assert!(sdk.publish_classic().await.is_err());
    let app_configured = rt.with_session_paths(SessionPaths::default().with_bluetooth(
        app.clone(),
        APPLICATION_SERVICE,
        None,
    ));
    assert!(
        PeerSdk::bluetooth(app_configured, system.clone())
            .publish_classic()
            .await
            .is_err()
    );
    let sdk = PeerSdk::bluetooth(configured.clone(), system);
    let host = sdk.publish_classic().await.unwrap();
    assert_eq!(host.endpoint().unwrap().service, custom);
    drop(host);
    assert!(
        configured
            .host_bluetooth(app.as_ref(), APPLICATION_SERVICE)
            .await
            .is_err()
    );
    let disabled = rt.with_session_paths(SessionPaths::default().without_bluetooth());
    assert!(
        PeerSdk::bluetooth(disabled, app)
            .publish_classic()
            .await
            .is_err()
    );
}
