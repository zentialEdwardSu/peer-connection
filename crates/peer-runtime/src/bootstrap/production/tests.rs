use std::{
    net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
};

use peer_platform::bluetooth::{
    BluetoothAddress, BluetoothPairingMode, BoxBluetoothStream, DEFAULT_SERVICE, RfcommEndpoint,
    RfcommFuture, RfcommListener, RfcommProvider, RfcommService,
};
use peer_platform::{
    BleDiscovery, BleEvent, BleRole, D1Hint, LeaseLoss, LocalInterfaceLease, PathKind, SelectedBle,
    Socket,
};
use socket2::{Domain, Protocol, Type};

mod bluetooth;
mod radio;
use super::attempts::{Verification, verify, verify_pair};
use super::p2p::{verify_p2p_pair, verify_p2p_resume};
use super::*;
use crate::bootstrap::handoff::Report;
use crate::bootstrap::{ConnectOptions, ConnectionRoute, WifiDirectOptions, tests::noise_tls};
use crate::{Carrier, Error};
use radio::{Driver, Duplex, Fault};

const MIB: u64 = 1024 * 1024;

#[derive(Default)]
struct Observations {
    stop_required: AtomicBool,
    sockets: AtomicUsize,
}

struct Lease {
    address: Ipv4Addr,
    loss: LeaseLoss,
    observations: Arc<Observations>,
}

impl Lease {
    fn socket(&self, port: u16, kind: Type, protocol: Protocol) -> io::Result<Socket> {
        assert!(
            !self.observations.stop_required.load(Ordering::Acquire),
            "socket opened before BLE stop"
        );
        self.observations.sockets.fetch_add(1, Ordering::Relaxed);
        let socket = Socket::new(Domain::IPV4, kind, Some(protocol))?;
        socket.bind(&SocketAddrV4::new(self.address, port).into())?;
        Ok(socket)
    }
}

impl LocalInterfaceLease for Lease {
    fn path_kind(&self) -> PathKind {
        PathKind::Lan
    }
    fn local_addr(&self) -> IpAddr {
        self.address.into()
    }
    fn interface_index(&self) -> u32 {
        1
    }
    fn lease_id(&self) -> Option<u64> {
        Some(1)
    }
    fn loss(&self) -> &LeaseLoss {
        &self.loss
    }
    fn tcp_socket(&self) -> io::Result<Socket> {
        self.socket(0, Type::STREAM, Protocol::TCP)
    }
    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        let socket = self.socket(port, Type::STREAM, Protocol::TCP)?;
        socket.listen(16)?;
        Ok(socket.into())
    }
    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        self.socket(port, Type::DGRAM, Protocol::UDP)
            .map(Into::into)
    }
    fn close(&self) -> io::Result<()> {
        self.loss.mark_lost();
        Ok(())
    }
}

struct Pair {
    _directory: tempfile::TempDir,
    executor: tokio::runtime::Runtime,
    central: LanScope,
    peripheral: LanScope,
    central_lease: Arc<Lease>,
}

impl Pair {
    fn paired() -> Self {
        Self::devices(true)
    }

    fn devices(pinned: bool) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let executor = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        // Query the kernel's local IPv4 selection without sending a UDP packet.
        // The wire rejects loopback offers, so both ends bind the same local LAN address.
        let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        probe.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).unwrap();
        let IpAddr::V4(bind) = probe.local_addr().unwrap().ip() else {
            unreachable!()
        };
        let mut other = bind.octets();
        other[3] ^= 1;
        let device = |name| {
            let runtime = PeerRuntime::open(directory.path().join(name)).unwrap();
            let lease = Arc::new(Lease {
                address: bind,
                loss: LeaseLoss::default(),
                observations: Arc::default(),
            });
            (
                LanScope::new(runtime.on_local_interface(lease.clone()).unwrap(), 16).unwrap(),
                lease,
            )
        };
        let (mut central, central_lease) = device("central");
        central.simulated_neighbor(other.into());
        let (peripheral, _) = device("peripheral");
        if pinned {
            executor.block_on(async {
                let mut host = peripheral
                    .runtime()
                    .host(SocketAddrV4::new(bind, 0).into())
                    .await
                    .unwrap();
                let invite = host.open_invitation().unwrap();
                let client = central.runtime().client();
                let session = client.pair(host.local_addr(), invite.code()).await.unwrap();
                let accepted = tokio::time::timeout(Duration::from_secs(2), host.accept())
                    .await
                    .unwrap()
                    .unwrap();
                accepted.close();
                session.close();
            });
        }
        Self {
            _directory: directory,
            executor,
            central,
            peripheral,
            central_lease,
        }
    }

    fn provision(&self) {
        self.executor.block_on(async {
            let server = self.peripheral.runtime();
            let client = self.central.runtime();
            let armed = server
                .arm_ble_provisioning(
                    SocketAddrV4::new(self.peripheral.source(), 0).into(),
                    client.peer_id(),
                )
                .await
                .unwrap();
            let endpoint = armed.local_addr().unwrap();
            // Neither a truncated preamble nor a silent connection consumes the arm.
            drop(tokio::net::TcpStream::connect(endpoint).await.unwrap());
            let _silent = tokio::net::TcpStream::connect(endpoint).await.unwrap();
            let client = client.client();
            let (server, client) = tokio::join!(
                armed.provision(),
                client.provision_ble_psk(endpoint, server.peer_id())
            );
            server.unwrap();
            client.unwrap();
        });
    }

    fn listener(&self) -> Host {
        self.executor
            .block_on(
                self.peripheral
                    .runtime()
                    .host(SocketAddrV4::new(self.peripheral.source(), 0).into()),
            )
            .unwrap()
    }

    fn exchange(
        &self,
        radio: &Duplex,
        host: &Host,
    ) -> (io::Result<AcceptedHandoff>, io::Result<AcceptedHandoff>) {
        thread::scope(|scope| {
            let peripheral = scope.spawn(|| {
                attempt(
                    &Driver {
                        duplex: radio,
                        side: 1,
                    },
                    self.central.runtime().peer_id(),
                )
                .respond(&self.peripheral, host, &mut |_| Ok(()))
            });
            let central = attempt(
                &Driver {
                    duplex: radio,
                    side: 0,
                },
                self.peripheral.runtime().peer_id(),
            )
            .initiate(&self.central);
            (central, peripheral.join().unwrap())
        })
    }

    fn tested_radio(&self) -> Duplex {
        let mut radio = Duplex::new(247, Fault::None);
        let observed = self.central_lease.observations.clone();
        radio.before_stop = Some(Box::new(move |side| {
            if side == 0 {
                observed.stop_required.store(false, Ordering::Release);
            }
            Ok(())
        }));
        radio
    }
}

fn first_attempt(driver: &dyn BleDriver) -> super::Pair<'_> {
    super::Pair {
        ble: driver,
        generation: BleGeneration(901),
        invitation: SpakeInvitation::new("023571", Duration::from_secs(12)).unwrap(),
        deadline: Instant::now() + Duration::from_secs(12),
        cancelled: Arc::new(|| false),
    }
}

fn live_lan(
    executor: &tokio::runtime::Runtime,
    lan: &LanScope,
    ble: &SelectedBle,
    peer: Option<PeerId>,
    invitation: Option<Invitation<'_>>,
    deadline: Instant,
) -> Result<HandoffSession, Error> {
    let mut stages = Vec::new();
    let session = live::establish(
        Executor::OwnedByCaller(executor),
        ble,
        live::LiveAttempt {
            peer,
            invitation,
            deadline,
            cancelled: Arc::new(|| false),
        },
        live::Route::Lan(lan, (ble.role() == BleRole::Peripheral).then_some(0)),
        &mut |stage| {
            stages.push(stage);
            Ok(())
        },
    )?;
    assert_eq!(
        stages,
        [HandoffStage::BleStopped, HandoffStage::SessionReady]
    );
    Ok(session)
}

async fn live_call(client: &HandoffSession, server: &HandoffSession) {
    tokio::time::timeout(Duration::from_secs(3), async {
        let (response, ()) = tokio::join!(client.peer().call(b"application".to_vec()), async {
            let Some(crate::Event::Call(call)) = server.peer().next_event().await else {
                panic!("application call never arrived");
            };
            assert_eq!(call.payload(), b"application");
            call.reply(b"confirmed".to_vec()).await.unwrap();
        });
        assert_eq!(response.unwrap(), b"confirmed");
    })
    .await
    .unwrap();
}

async fn shutdown_live_pair(client: HandoffSession, server: HandoffSession) {
    let peer = client.peer().clone();
    let (client, server) = tokio::join!(client.shutdown(), server.shutdown());
    client.unwrap();
    server.unwrap();
    assert!(!peer.is_live());
    assert!(peer.call(Vec::new()).await.is_err());
}

#[test]
fn live_lan_binds_d2_discovery_and_routes_incoming_noise_to_the_confirmed_pin() {
    let devices = Pair::devices(false);
    let server_peer = devices.peripheral.runtime().peer_id();
    for pairing in [true, false] {
        let radio = Arc::new(devices.tested_radio());
        let advertiser = devices.peripheral.runtime();
        let hint = advertiser
            .nearby_hint(
                D1Hint::connectable_flags(false, false),
                advertiser.nearby_id().unwrap(),
            )
            .unwrap();
        let (outgoing, incoming) = selected_pair(&radio, hint);
        let (display, input) = mpsc::channel();
        let deadline = Instant::now() + Duration::from_secs(4);
        let (client, server) = thread::scope(|scope| {
            let server = scope.spawn(|| {
                let invitation = Invitation::Deferred(Box::new(move |_, _| {
                    assert!(pairing, "resumption requested a pairing code");
                    let invitation = SpakeInvitation::generate(Duration::from_secs(4)).unwrap();
                    display.send(invitation.code().unwrap().to_owned()).unwrap();
                    Ok(invitation)
                }));
                live_lan(
                    &devices.executor,
                    &devices.peripheral,
                    &incoming,
                    None,
                    Some(invitation),
                    deadline,
                )
            });
            devices
                .central_lease
                .observations
                .stop_required
                .store(true, Ordering::Release);
            let invitation = if pairing {
                Some(Invitation::Deferred(Box::new(move |until, _| {
                    let code = input
                        .recv_timeout(until.saturating_duration_since(Instant::now()))
                        .unwrap();
                    Ok(SpakeInvitation::new(
                        std::str::from_utf8(&code).unwrap(),
                        Duration::from_secs(4),
                    )
                    .unwrap())
                })))
            } else {
                None
            };
            let client = live_lan(
                &devices.executor,
                &devices.central,
                &outgoing,
                (!pairing).then_some(server_peer),
                invitation,
                deadline,
            );
            (client.unwrap(), server.join().unwrap().unwrap())
        });
        assert_eq!(client.info().peer_id, server_peer);
        assert_eq!(server.info().peer_id, devices.central.runtime().peer_id());
        assert_eq!(client.info().path, PathKind::Lan);
        if pairing {
            thread::sleep(
                deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(25),
            );
        }
        devices.executor.block_on(async {
            live_call(&client, &server).await;
            if !pairing {
                devices.central.runtime().revoke(server_peer).await.unwrap();
                tokio::time::timeout(Duration::from_secs(2), client.peer().wait_closed())
                    .await
                    .unwrap();
            }
            shutdown_live_pair(client, server).await;
        });
    }
}

#[test]
fn live_lan_rejects_a_d2_token_for_a_different_authenticated_advertiser() {
    let devices = Pair::devices(false);
    let radio = Arc::new(devices.tested_radio());
    let advertiser = devices.peripheral.runtime();
    let mut mismatched = advertiser
        .nearby_hint(
            D1Hint::connectable_flags(false, false),
            advertiser.nearby_id().unwrap(),
        )
        .unwrap()
        .bytes();
    mismatched[9] ^= 1;
    let hint = D1Hint::decode(mismatched).unwrap();
    let (outgoing, incoming) = selected_pair(&radio, hint);
    let deadline = Instant::now() + Duration::from_secs(3);
    let invitation = || {
        Some(Invitation::Ready(
            SpakeInvitation::new("023571", Duration::from_secs(3)).unwrap(),
        ))
    };
    let (central, peripheral) = thread::scope(|scope| {
        let incoming = scope.spawn(|| {
            live_lan(
                &devices.executor,
                &devices.peripheral,
                &incoming,
                None,
                invitation(),
                deadline,
            )
        });
        let outgoing = live_lan(
            &devices.executor,
            &devices.central,
            &outgoing,
            None,
            invitation(),
            deadline,
        );
        (outgoing, incoming.join().unwrap())
    });
    assert!(matches!(central, Err(Error::UntrustedPeer)));
    assert!(peripheral.is_err());
    for runtime in [devices.central.runtime(), devices.peripheral.runtime()] {
        assert_eq!(runtime.paired_peers(), [] as [(PeerId, bool); 0]);
    }
    assert!(radio.stopped(0) && radio.stopped(1));
}

#[derive(Clone)]
struct TestRfcomm {
    mode: BluetoothPairingMode,
    dials: Arc<AtomicUsize>,
    incoming: Arc<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<tokio::io::DuplexStream>>>,
    outgoing: tokio::sync::mpsc::Sender<tokio::io::DuplexStream>,
}

impl TestRfcomm {
    fn new() -> Self {
        Self::with_mode(BluetoothPairingMode::System)
    }

    fn with_mode(mode: BluetoothPairingMode) -> Self {
        let (outgoing, incoming) = tokio::sync::mpsc::channel(1);
        Self {
            mode,
            dials: Arc::default(),
            incoming: Arc::new(tokio::sync::Mutex::new(incoming)),
            outgoing,
        }
    }

    fn address() -> BluetoothAddress {
        BluetoothAddress::new([2, 0x12, 0x34, 0x56, 0x78, 0x90]).unwrap()
    }
}

impl RfcommProvider for TestRfcomm {
    fn pairing_mode(&self) -> BluetoothPairingMode {
        self.mode
    }

    fn inquire(
        &self,
        service: RfcommService,
    ) -> RfcommFuture<'_, Box<dyn peer_platform::bluetooth::ClassicInquiry>> {
        bluetooth::inquiry(service)
    }

    fn is_bonded(&self, address: BluetoothAddress) -> RfcommFuture<'_, bool> {
        Box::pin(async move {
            Ok(self.mode == BluetoothPairingMode::System && address == Self::address())
        })
    }

    fn listen(&self, service: RfcommService) -> RfcommFuture<'_, Box<dyn RfcommListener>> {
        Box::pin(async move {
            assert_eq!(service, self.mode.default_service());
            Ok(Box::new(self.clone()) as Box<dyn RfcommListener>)
        })
    }

    fn dial(&self, endpoint: RfcommEndpoint) -> RfcommFuture<'_, BoxBluetoothStream> {
        Box::pin(async move {
            assert_eq!(endpoint.address, Self::address());
            assert_eq!(endpoint.service, self.mode.default_service());
            self.dials.fetch_add(1, Ordering::SeqCst);
            let (local, remote) = tokio::io::duplex(1021);
            self.outgoing
                .send(remote)
                .await
                .map_err(|_| io::ErrorKind::ConnectionAborted)?;
            Ok(Box::new(local) as BoxBluetoothStream)
        })
    }
}

impl RfcommListener for TestRfcomm {
    fn local_address(&self) -> Option<BluetoothAddress> {
        Some(Self::address())
    }

    fn service(&self) -> RfcommService {
        self.mode.default_service()
    }

    fn accept(&self) -> RfcommFuture<'_, BoxBluetoothStream> {
        Box::pin(async {
            let remote = self
                .incoming
                .lock()
                .await
                .recv()
                .await
                .ok_or(io::ErrorKind::ConnectionAborted)?;
            Ok(Box::new(remote) as BoxBluetoothStream)
        })
    }
}

fn selected_pair(radio: &Arc<Duplex>, hint: D1Hint) -> (SelectedBle, SelectedBle) {
    let (client, server, link) = subscribed_pair(radio, hint);
    (
        client,
        server.select_incoming(BleGeneration(901), link).unwrap(),
    )
}

fn subscribed_pair(
    radio: &Arc<Duplex>,
    hint: D1Hint,
) -> (SelectedBle, BleDiscovery, peer_platform::BleLinkId) {
    let mut server = BleDiscovery::start(
        Arc::new(Driver {
            duplex: radio.clone(),
            side: 1,
        }),
        BleGeneration(900),
        Some((BleGeneration(901), hint)),
    )
    .unwrap();
    let mut client = BleDiscovery::start(
        Arc::new(Driver {
            duplex: radio.clone(),
            side: 0,
        }),
        BleGeneration(901),
        None,
    )
    .unwrap();
    let candidate = loop {
        if let BleEvent::CandidateFound { candidate, .. } =
            client.next_event(Duration::from_secs(2)).unwrap().unwrap()
        {
            break candidate.id;
        }
    };
    let client = client
        .select_outgoing(BleGeneration(901), candidate, hint)
        .unwrap();
    let link = loop {
        if let BleEvent::LinkReady { link, .. } =
            server.next_event(Duration::from_secs(2)).unwrap().unwrap()
        {
            break link;
        }
    };
    (client, server, link)
}

#[test]
fn d3_manual_picker_exchanges_uplink_and_actual_group_frequency_over_ble() {
    let mut fixture = P2pFixture::new(Some(5745));
    // Like WinRT, the owner cannot request the client's preferred channel.
    Arc::get_mut(&mut fixture.owner)
        .unwrap()
        .expected_preference = None;
    let host = fixture.devices.peripheral.runtime();
    let reader = fixture.devices.central.runtime();
    for pair in [true, false] {
        let radio = Arc::new(Duplex::new(23, Fault::None));
        let hint = host.direct_owner_hint(false, false).unwrap();
        let (mut client, mut server, link) = subscribed_pair(&radio, hint);
        assert!(reader.prepare_direct_initiator(&mut client, 5221).is_err());
        reader
            .prepare_direct_initiator(&mut client, if pair { 5220 } else { 0 })
            .unwrap();
        client.request_owner_uplink();
        assert!(reader.prepare_direct_initiator(&mut client, 5220).is_err());
        let deadline = Instant::now() + Duration::from_secs(8);
        let open = |peripheral: bool, selected| {
            let (runtime, driver) = if peripheral {
                (host, fixture.owner.clone())
            } else {
                (reader, fixture.client.clone())
            };
            let mut wifi = WifiDirectOptions::new(driver);
            if !peripheral {
                wifi.client_mode = Some(P2pClientMode::LegacySta {
                    allow_uplink_change: false,
                });
            }
            let mut options = ConnectOptions::new(ConnectionRoute::WifiDirect(wifi), deadline);
            if pair {
                options.invitation = Some(Invitation::Ready(
                    SpakeInvitation::new("502948", Duration::from_secs(8)).unwrap(),
                ));
            } else if !peripheral {
                options.peer = Some(host.peer_id());
            }
            runtime
                .connect_selected(&fixture.devices.executor, selected, options)
                .unwrap()
        };
        let (client, server) = thread::scope(|scope| {
            let caller = scope.spawn(|| open(false, client));
            let (selected, _) = server
                .nearby_request(Duration::from_secs(3))
                .unwrap()
                .unwrap();
            assert_eq!(link, selected);
            assert_eq!(server.incoming_uplink_mhz(), pair.then_some(5220));
            let mut incoming = server
                .select_incoming(BleGeneration(901), selected)
                .unwrap();
            incoming.set_uplink_hint(if pair { 5180 } else { 0 });
            let server = open(true, incoming);
            (caller.join().unwrap(), server)
        });
        assert_eq!(client.info().frequency_mhz, Some(5745));
        assert_eq!(client.info().peer_uplink_mhz, pair.then_some(5180));
        assert_eq!(server.info().peer_uplink_mhz, pair.then_some(5220));
        assert_eq!(server.info().frequency_mhz, Some(5745));
        fixture.devices.executor.block_on(async {
            live_call(&client, &server).await;
            shutdown_live_pair(client, server).await;
        });
        P2pFixture::assert_closed(&fixture.client);
        P2pFixture::assert_closed(&fixture.owner);
    }
}

#[test]
fn live_lan_consumes_discovery_selection_and_uses_the_existing_link() {
    let devices = Pair::paired();
    devices.provision();
    let radio = Arc::new(devices.tested_radio());
    let hint = devices
        .peripheral
        .runtime()
        .discovery_hint(0x18, [1, 2, 3, 4], 0, None)
        .unwrap();
    let (client, server) = selected_pair(&radio, hint);
    devices
        .central_lease
        .observations
        .stop_required
        .store(true, Ordering::Release);
    let deadline = Instant::now() + Duration::from_secs(4);
    let (client, server) = thread::scope(|scope| {
        let server = scope.spawn(|| {
            live_lan(
                &devices.executor,
                &devices.peripheral,
                &server,
                None,
                None,
                deadline,
            )
        });
        let client = live_lan(
            &devices.executor,
            &devices.central,
            &client,
            Some(devices.peripheral.runtime().peer_id()),
            None,
            deadline,
        );
        (client.unwrap(), server.join().unwrap().unwrap())
    });
    assert!(radio.stopped(0) && radio.stopped(1));
    devices.executor.block_on(async {
        live_call(&client, &server).await;
        shutdown_live_pair(client, server).await;
    });
}

#[test]
fn selected_connection_rejects_first_pair_when_the_hint_matches_a_pin() {
    let devices = Pair::paired();
    devices.provision();
    let radio = Arc::new(devices.tested_radio());
    let hint = devices
        .peripheral
        .runtime()
        .discovery_hint(D1Hint::connectable_flags(false, false), [1; 4], 0, None)
        .unwrap();
    let (client, _server) = selected_pair(&radio, hint);
    let mut options = ConnectOptions::new(
        ConnectionRoute::Lan {
            interface: devices.central_lease.clone(),
            prefix: 16,
        },
        Instant::now() + Duration::from_secs(2),
    );
    options.invitation = Some(Invitation::Deferred(Box::new(|_, _| {
        panic!("first pairing must be rejected before prompting")
    })));
    assert!(matches!(
        devices
            .central
            .runtime()
            .connect_selected(&devices.executor, client, options),
        Err(Error::UntrustedPeer)
    ));
    assert!(radio.stopped(0));
}

#[test]
fn selected_connection_reports_unconfirmed_stop_on_preflight_failure() {
    let devices = Pair::devices(false);
    let mut radio = devices.tested_radio();
    radio.before_stop = Some(Box::new(|side| {
        if side == 0 {
            return Err(io::Error::other("private platform detail"));
        }
        Ok(())
    }));
    let radio = Arc::new(radio);
    let hint = devices
        .peripheral
        .runtime()
        .discovery_hint(D1Hint::connectable_flags(false, false), [1; 4], 0, None)
        .unwrap();
    let (client, _server) = selected_pair(&radio, hint);
    let mut options = ConnectOptions::new(
        ConnectionRoute::Lan {
            interface: devices.central_lease.clone(),
            prefix: 16,
        },
        Instant::now() + Duration::from_secs(2),
    );
    options.cancelled = Arc::new(|| true);
    let result = devices
        .central
        .runtime()
        .connect_selected(&devices.executor, client, options);
    assert!(matches!(
        result,
        Err(Error::Io(error)) if error.to_string() == "BLE stop could not be confirmed"
    ));
    assert!(radio.stopped(0));
}

#[test]
fn first_production_pair_promotes_after_confirmed_stop_then_resumes_without_code() {
    let devices = Pair::devices(false);
    let radio = devices.tested_radio();
    let (advertising, ready) = mpsc::channel();
    thread::scope(|scope| {
        let server = scope.spawn(|| {
            let driver = Driver {
                duplex: &radio,
                side: 1,
            };
            verify_pair(
                &devices.executor,
                &devices.peripheral,
                first_attempt(&driver),
                Some(0),
                MIB,
                &mut |line| {
                    if line.starts_with("advertising=") {
                        advertising.send(()).unwrap();
                    }
                    Ok(())
                },
            )
        });
        ready.recv_timeout(Duration::from_secs(3)).unwrap();
        devices
            .central_lease
            .observations
            .stop_required
            .store(true, Ordering::Release);
        let driver = Driver {
            duplex: &radio,
            side: 0,
        };
        let client = verify_pair(
            &devices.executor,
            &devices.central,
            first_attempt(&driver),
            None,
            MIB,
            &mut |_| Ok(()),
        );
        let server = server.join().unwrap();
        assert!(
            client.is_ok() && server.is_ok(),
            "client={:?} server={:?}",
            client.err(),
            server.err()
        );
        let client = client.unwrap();
        let server = server.unwrap();
        assert_eq!(client.peer, devices.peripheral.runtime().peer_id());
        assert_eq!(server.peer, devices.central.runtime().peer_id());
        for report in [client, server] {
            assert_eq!(report.carrier, Carrier::Tcp);
        }
    });

    let mut host = devices.listener();
    let (client, server) = devices.exchange(&devices.tested_radio(), &host);
    let client = client.unwrap();
    let server = server.unwrap();
    let (client, server) = devices.executor.block_on(async {
        tokio::join!(client.dial(None, MIB), server.accept(&mut host, None, MIB))
    });
    assert!(
        client.is_ok() && server.is_ok(),
        "client={:?} server={:?}",
        client.err(),
        server.err()
    );
}

fn attempt(ble: &dyn BleDriver, peer: PeerId) -> Resume<'_> {
    Resume {
        ble,
        peer,
        generation: BleGeneration(901),
        deadline: Instant::now() + Duration::from_secs(12),
        cancelled: &|| false,
    }
}

#[test]
fn provisioning_is_explicit_and_rebuilds_a_missing_psk() {
    let pair = Pair::paired();
    let host = pair.listener();
    let server = pair.peripheral.runtime();
    let client = pair.central.runtime();
    assert!(
        NoiseInitiator::start(
            client.bootstrap_identity().0,
            client.bootstrap_identity().1,
            server.peer_id()
        )
        .is_err()
    );
    assert!(
        pair.executor
            .block_on(
                client
                    .client()
                    .provision_ble_psk(host.local_addr(), server.peer_id())
            )
            .is_err()
    );
    assert!(
        NoiseInitiator::start(
            client.bootstrap_identity().0,
            client.bootstrap_identity().1,
            server.peer_id()
        )
        .is_err()
    );
    pair.provision();
    let (client, server) = pair.exchange(&pair.tested_radio(), &host);
    assert!(client.is_ok(), "{:?}", client.err());
    assert!(server.is_ok(), "{:?}", server.err());
}

fn verify_transfer(prewarm: bool, udp_unavailable: bool, bytes: u64, carrier: Carrier) {
    let pair = Pair::paired();
    pair.provision();
    let radio = pair.tested_radio();
    let (ready, endpoint) = mpsc::channel::<SocketAddrV4>();
    let (client, server) = thread::scope(|scope| {
        let server = scope.spawn(|| {
            verify(
                &pair.executor,
                &pair.peripheral,
                &attempt(
                    &Driver {
                        duplex: &radio,
                        side: 1,
                    },
                    pair.central.runtime().peer_id(),
                ),
                Verification::Peripheral {
                    port: 0,
                    warm: prewarm,
                    udp_unavailable,
                },
                bytes,
                &mut |line| {
                    if let Some(addr) = line.strip_prefix("listening=") {
                        ready
                            .send(
                                addr.split_ascii_whitespace()
                                    .next()
                                    .unwrap()
                                    .parse()
                                    .unwrap(),
                            )
                            .unwrap();
                    }
                    Ok(())
                },
            )
        });
        let endpoint = endpoint.recv_timeout(Duration::from_secs(2)).unwrap();
        let baseline = pair
            .central_lease
            .observations
            .sockets
            .load(Ordering::Relaxed);
        if !prewarm {
            pair.central_lease
                .observations
                .stop_required
                .store(true, Ordering::Release);
        }
        let client = verify(
            &pair.executor,
            &pair.central,
            &attempt(
                &Driver {
                    duplex: &radio,
                    side: 0,
                },
                pair.peripheral.runtime().peer_id(),
            ),
            Verification::Central {
                warm: prewarm.then_some(endpoint),
            },
            bytes,
            &mut |_| Ok(()),
        );
        let server = server.join().unwrap();
        assert!(
            client.is_ok() && server.is_ok(),
            "central={:?} peripheral={:?}",
            client.as_ref().err(),
            server.as_ref().err()
        );
        assert!(
            pair.central_lease
                .observations
                .sockets
                .load(Ordering::Relaxed)
                > baseline
        );
        (client.unwrap(), server.unwrap())
    });
    check_transfer_reports([client, server], prewarm, udp_unavailable, bytes, carrier);
}

fn check_transfer_reports(
    reports: [Report; 2],
    prewarm: bool,
    udp_unavailable: bool,
    bytes: u64,
    carrier: Carrier,
) {
    for report in reports {
        assert_eq!(report.reused, prewarm);
        assert_eq!(report.carrier, carrier);
        assert_eq!(report.bytes, bytes);
        if !prewarm && udp_unavailable {
            assert!(
                report.connect < Duration::from_secs(5),
                "TCP fallback exceeded five seconds"
            );
        }
    }
}

#[cfg(feature = "quic")]
#[test]
fn cold_quic_verifies_eight_mib_and_warm_quic_reuses_session_for_one_hundred_mib() {
    verify_transfer(false, false, 8 * MIB, Carrier::Quic);
    verify_transfer(true, false, 100 * MIB, Carrier::Quic);
}

#[test]
fn unavailable_udp_falls_back_to_tcp_and_verifies_a_full_duplex_pipe() {
    verify_transfer(false, true, 8 * MIB, Carrier::Tcp);
    verify_transfer(false, true, 100 * MIB, Carrier::Tcp);
}

#[test]
fn legacy_driver_is_rejected_before_starting_ble_or_v5() {
    let pair = Pair::paired();
    let mut radio = Duplex::new(247, Fault::None);
    radio.confirmed_stop = false;
    let central = attempt(
        &Driver {
            duplex: &radio,
            side: 0,
        },
        pair.peripheral.runtime().peer_id(),
    )
    .initiate(&pair.central);
    let peripheral = attempt(
        &Driver {
            duplex: &radio,
            side: 1,
        },
        pair.central.runtime().peer_id(),
    )
    .respond(&pair.peripheral, &pair.listener(), &mut |_| {
        panic!("issued BLE readiness")
    });
    for result in [central, peripheral] {
        let error = result.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            error.to_string(),
            "production BLE handoff requires confirmed stop"
        );
    }
    let error = verify(
        &pair.executor,
        &pair.peripheral,
        &attempt(
            &Driver {
                duplex: &radio,
                side: 1,
            },
            pair.central.runtime().peer_id(),
        ),
        Verification::Peripheral {
            port: 0,
            warm: true,
            udp_unavailable: false,
        },
        8 * MIB,
        &mut |_| panic!("started V5 verification"),
    )
    .err()
    .unwrap();
    assert!(matches!(error, Error::Io(e) if e.kind() == io::ErrorKind::Unsupported));
}

#[test]
fn windows_v3_failure_or_drain_timeout_cannot_issue_a_peripheral_handoff() {
    let pair = Pair::paired();
    pair.provision();
    let host = pair.listener();
    for (kind, native_message) in [
        (io::ErrorKind::Other, "confirm Windows BLE stop"),
        (
            io::ErrorKind::TimedOut,
            "Windows BLE writes did not drain during stop",
        ),
        (
            io::ErrorKind::TimedOut,
            "Windows BLE CCCD callbacks did not drain during stop",
        ),
    ] {
        let mut radio = Duplex::new(247, Fault::None);
        radio.before_stop = Some(Box::new(move |side| {
            if side == 1 {
                Err(io::Error::new(kind, native_message))
            } else {
                Ok(())
            }
        }));
        let (central, peripheral) = pair.exchange(&radio, &host);
        assert!(central.is_ok(), "the Central completed the BLE exchange");
        let error = peripheral
            .err()
            .expect("failed native stop must not issue a handoff");
        assert_eq!(error.kind(), kind);
        assert_eq!(error.to_string(), "BLE stop failed");
    }
}

#[test]
fn wrong_psk_and_failed_stop_do_not_dial() {
    let pair = Pair::paired();
    pair.provision();
    let host = pair.listener();
    let mut radio = Duplex::new(247, Fault::None);
    radio.before_stop = Some(Box::new(|side| {
        if side == 0 {
            Err(io::Error::other("simulated scanner stop failure"))
        } else {
            Ok(())
        }
    }));
    let observed = &pair.central_lease.observations;
    let before = observed.sockets.load(Ordering::Relaxed);
    observed.stop_required.store(true, Ordering::Release);
    let (client, server) = pair.exchange(&radio, &host);
    assert!(client.is_err());
    assert!(server.is_ok(), "{:?}", server.err());
    assert_eq!(before, observed.sockets.load(Ordering::Relaxed));

    let (a, a_pins) = pair.central.runtime().bootstrap_identity();
    let (b, b_pins) = pair.peripheral.runtime().bootstrap_identity();
    let (fresh_tls, _) = noise_tls(a, b, a_pins, b_pins);
    a_pins
        .install_noise_psk_as_client(
            a,
            b.peer_id(),
            a_pins.noise_epoch(b.peer_id()).unwrap(),
            &fresh_tls,
        )
        .unwrap();
    let (client, server) = pair.exchange(&Duplex::new(247, Fault::None), &host);
    assert!(client.is_err());
    assert_eq!(
        server.err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(before, observed.sockets.load(Ordering::Relaxed));
}

#[test]
fn authentic_resume_init_with_a_tampered_request_never_opens_a_socket() {
    let pair = Pair::paired();
    pair.provision();
    let host = pair.listener();
    let radio = Duplex::new(247, Fault::Tamper(RecordKind::EncryptedRequest));
    let observed = &pair.central_lease.observations;
    observed.stop_required.store(true, Ordering::Release);
    let (central, peripheral) = pair.exchange(&radio, &host);
    assert!(central.is_err());
    assert_eq!(
        peripheral.err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn accepted_handoffs_reject_revocation_lost_lease_and_expired_ttl_before_dial() {
    for failure in ["revoked", "lost", "expired"] {
        let pair = Pair::paired();
        pair.provision();
        let host = pair.listener();
        let (accepted, responder) = pair.exchange(&pair.tested_radio(), &host);
        let accepted = accepted.unwrap();
        assert!(responder.is_ok());
        pair.central_lease
            .observations
            .stop_required
            .store(true, Ordering::Release);
        match failure {
            "revoked" => assert!(
                pair.executor
                    .block_on(
                        pair.central
                            .runtime()
                            .revoke(pair.peripheral.runtime().peer_id())
                    )
                    .unwrap()
            ),
            "lost" => pair.central_lease.loss.mark_lost(),
            "expired" => thread::sleep(Duration::from_secs(15)),
            _ => unreachable!(),
        }
        let error = pair
            .executor
            .block_on(accepted.dial(None, 8 * MIB))
            .err()
            .unwrap();
        match failure {
            "revoked" => assert!(matches!(error, Error::UntrustedPeer), "{error:?}"),
            "lost" => {
                assert!(matches!(error, Error::Io(e) if e.kind() == io::ErrorKind::NotConnected));
            }
            "expired" => assert!(matches!(error, Error::Timeout), "{error:?}"),
            _ => unreachable!(),
        }
    }
}

struct GroupDriver {
    role: peer_platform::WifiRole,
    dual_role: bool,
    bind: Ipv4Addr,
    frequency: Option<u32>,
    expected_preference: Option<u32>,
    remote_override: Option<IpAddr>,
    path_kind: PathKind,
    may_interrupt_uplink: bool,
    close_fails: bool,
    udp_blocked: AtomicBool,
    preparations: AtomicUsize,
    allocated: Mutex<Option<Arc<GroupLease>>>,
}

struct GroupLease {
    socket: Lease,
    role: peer_platform::WifiRole,
    remote: Option<IpAddr>,
    frequency: Option<u32>,
    path_kind: PathKind,
    close_fails: bool,
    closes: AtomicUsize,
    udp_blocked: bool,
}

impl peer_platform::WirelessLease for GroupLease {
    fn path_kind(&self) -> PathKind {
        self.path_kind
    }
    fn role(&self) -> peer_platform::WifiRole {
        self.role
    }
    fn operating_frequency_mhz(&self) -> Option<u32> {
        self.frequency
    }
    fn local_addr(&self) -> IpAddr {
        self.socket.local_addr()
    }
    fn remote_addr(&self) -> Option<IpAddr> {
        self.remote
    }
    fn interface_index(&self) -> u32 {
        self.socket.interface_index()
    }
    fn loss(&self) -> &LeaseLoss {
        self.socket.loss()
    }
    fn tcp_socket(&self) -> io::Result<Socket> {
        self.socket.tcp_socket()
    }
    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        self.socket.tcp_listener(port)
    }
    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        if self.udp_blocked {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.socket.udp_socket(port)
    }
    fn close(&self) -> io::Result<()> {
        self.closes.fetch_add(1, Ordering::AcqRel);
        self.socket.close()?;
        if self.close_fails {
            return Err(io::Error::other("simulated restore failure"));
        }
        Ok(())
    }

    fn credentials(&self) -> Option<peer_platform::WifiCredentials> {
        (self.role == peer_platform::WifiRole::P2pGo).then(|| peer_platform::WifiCredentials {
            ssid: b"DIRECT-fixture".to_vec(),
            passphrase: b"fixture-password".to_vec(),
        })
    }
}

impl peer_platform::WirelessDriver for GroupDriver {
    fn capabilities(&self) -> peer_platform::WifiCapabilities {
        peer_platform::WifiCapabilities {
            roles: if self.dual_role {
                vec![
                    peer_platform::WifiRole::P2pGo,
                    peer_platform::WifiRole::LegacySta,
                ]
            } else {
                vec![self.role]
            },
            can_keep_uplink: self.dual_role || self.role == peer_platform::WifiRole::P2pGo,
            ..peer_platform::WifiCapabilities::default()
        }
    }

    fn preflight(
        &self,
        _: &peer_platform::WirelessPlan,
    ) -> io::Result<peer_platform::WirelessImpact> {
        Ok(peer_platform::WirelessImpact {
            may_interrupt_uplink: self.may_interrupt_uplink,
            credentials_ready: true,
            authorized: true,
        })
    }

    fn prepare(
        &self,
        attempt: &peer_platform::WirelessAttempt,
        plan: &peer_platform::WirelessPlan,
    ) -> io::Result<Arc<dyn peer_platform::WirelessLease>> {
        assert_eq!(plan.role, self.role);
        self.preparations.fetch_add(1, Ordering::Release);
        assert_eq!(plan.frequency_mhz, self.expected_preference);
        attempt.authorize_side_effect()?;
        if self.role == peer_platform::WifiRole::LegacySta {
            assert_eq!(plan.remote, Some(self.bind.into()));
            assert_eq!(plan.ssid.as_deref(), Some(b"DIRECT-fixture".as_slice()));
            let correct = plan.passphrase.as_deref() == Some(b"fixture-password".as_slice());
            if !correct {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
        }
        let lease = Arc::new(GroupLease {
            socket: Lease {
                address: self.bind,
                loss: LeaseLoss::default(),
                observations: Arc::default(),
            },
            role: self.role,
            remote: self.remote_override.or(plan.remote),
            frequency: self.frequency,
            path_kind: self.path_kind,
            close_fails: self.close_fails,
            closes: AtomicUsize::new(0),
            udp_blocked: self.udp_blocked.load(Ordering::Acquire),
        });
        *self.allocated.lock().unwrap() = Some(lease.clone());
        Ok(lease)
    }
}

struct P2pFixture {
    devices: Pair,
    owner: Arc<GroupDriver>,
    client: Arc<GroupDriver>,
    allow_uplink_change: bool,
}

impl P2pFixture {
    fn new(owner_frequency: Option<u32>) -> Self {
        use peer_platform::WifiRole;
        let devices = Pair::devices(false);
        let bind = devices.peripheral.source();
        assert!(
            bind.is_private(),
            "offline P2P test requires a private local IPv4 address"
        );
        let driver = |role, frequency, expected_preference| {
            Arc::new(GroupDriver {
                role,
                dual_role: false,
                bind,
                frequency,
                expected_preference,
                remote_override: None,
                path_kind: PathKind::DirectWifi,
                may_interrupt_uplink: false,
                close_fails: false,
                udp_blocked: AtomicBool::default(),
                preparations: AtomicUsize::default(),
                allocated: Mutex::default(),
            })
        };
        Self {
            devices,
            owner: driver(WifiRole::P2pGo, owner_frequency, Some(5220)),
            client: driver(WifiRole::LegacySta, Some(5745), Some(5745)),
            allow_uplink_change: false,
        }
    }

    fn run(
        &self,
        radio: &Duplex,
        mode: &str,
        wrong: bool,
        no_udp: bool,
        bytes: u64,
        timeout: Duration,
    ) -> (Result<Report, Error>, Result<Report, Error>) {
        let deadline = Instant::now() + timeout;
        let operation = |side, responder| {
            let (local, remote) = if responder {
                (
                    self.devices.peripheral.runtime(),
                    self.devices.central.runtime(),
                )
            } else {
                (
                    self.devices.central.runtime(),
                    self.devices.peripheral.runtime(),
                )
            };
            let driver = Driver {
                duplex: radio,
                side,
            };
            let p2p = self.config(responder, wrong, no_udp);
            let mut report = |line: &str| {
                assert!(!line.contains("fixture-password") && !line.contains("502948"));
                if line.starts_with("stage=ble_stopped") {
                    assert!(radio.stopped(side), "BLE helper still owns the radio");
                    if !responder {
                        assert!(
                            self.client.allocated.lock().unwrap().is_none(),
                            "client acquired Wi-Fi before the BLE stop barrier"
                        );
                    }
                }
                Ok(())
            };
            if mode == "resume" {
                verify_p2p_resume(
                    &self.devices.executor,
                    local,
                    &Resume {
                        ble: &driver,
                        generation: BleGeneration(901),
                        peer: remote.peer_id(),
                        deadline,
                        cancelled: &|| false,
                    },
                    &p2p,
                    bytes,
                    &mut report,
                )
            } else {
                let code = if mode == "invalid" && responder {
                    "420671"
                } else {
                    "502948"
                };
                verify_p2p_pair(
                    &self.devices.executor,
                    local,
                    super::Pair {
                        ble: &driver,
                        generation: BleGeneration(901),
                        invitation: SpakeInvitation::new(code, timeout).unwrap(),
                        deadline,
                        cancelled: Arc::new(|| false),
                    },
                    &p2p,
                    bytes,
                    &mut report,
                )
            }
        };
        thread::scope(|scope| {
            let go = scope.spawn(|| operation(1, true));
            (operation(0, false), go.join().unwrap())
        })
    }

    fn config(&self, responder: bool, wrong: bool, no_udp: bool) -> P2p {
        P2p {
            driver: if responder {
                self.owner.clone()
            } else {
                self.client.clone()
            },
            port: responder.then_some(0),
            client_mode: (!responder).then_some(P2pClientMode::LegacySta {
                allow_uplink_change: self.allow_uplink_change,
            }),
            preferred_frequency_mhz: responder.then_some(5220),
            udp_unavailable: no_udp,
            wrong_credentials: wrong && !responder,
        }
    }

    fn assert_closed(driver: &GroupDriver) {
        let lease = driver.allocated.lock().unwrap().take().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !lease.socket.loss.is_lost() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(lease.socket.loss.is_lost(), "wireless lease not closed");
    }
}

#[test]
fn selected_wifi_direct_pairs_resumes_and_recovers_over_lan_after_lease_loss() {
    selected_wifi_direct_recovers_after_lease_loss(PathKind::Lan);
}

#[test]
fn selected_wifi_direct_recovers_over_authorized_bonded_rfcomm() {
    selected_wifi_direct_recovers_after_lease_loss(PathKind::Bluetooth);
}

fn selected_wifi_direct_recovers_after_lease_loss(backup: PathKind) {
    let fixture = P2pFixture::new(Some(5745));
    let runtime = |rt: &PeerRuntime| {
        let mut paths =
            crate::SessionPaths::default().with_fallbacks(vec![crate::LinkSelection::new(backup)]);
        if backup == PathKind::Lan {
            paths = paths
                .with_interface(
                    fixture.devices.central_lease.clone(),
                    fixture.devices.peripheral.source(),
                )
                .unwrap();
        }
        rt.with_session_paths(paths)
    };
    let central = runtime(fixture.devices.central.runtime());
    let peripheral = runtime(fixture.devices.peripheral.runtime());
    for (pairing, temporary) in [(true, false), (false, false), (false, true)] {
        let mut radio = Duplex::new(247, Fault::None);
        if backup == PathKind::Bluetooth {
            radio.rfcomm = Some(Arc::new(TestRfcomm::new()));
        }
        let radio = Arc::new(radio);
        let hint = peripheral
            .discovery_hint(D1Hint::connectable_flags(false, true), [0; 4], 0, None)
            .unwrap();
        let (client, server) = selected_pair(&radio, hint);
        let deadline = Instant::now() + Duration::from_secs(6);
        let client_preparations = &fixture.client.preparations;
        let prepared = client_preparations.load(Ordering::Acquire);
        let establish = |ble: SelectedBle, side| {
            let responder = side == 1;
            let (runtime, driver) = if responder {
                (&peripheral, fixture.owner.clone())
            } else {
                (&central, fixture.client.clone())
            };
            let mut wireless = WifiDirectOptions::new(driver);
            wireless.client_mode = Some(P2pClientMode::LegacySta {
                allow_uplink_change: false,
            });
            wireless.preferred_frequency_mhz = responder.then_some(5220);
            let mut options = ConnectOptions::new(ConnectionRoute::WifiDirect(wireless), deadline);
            if !responder {
                // Only a peripheral opens a listener, regardless of this option.
                options.listen_port = 65535;
                options.peer = (!pairing).then(|| peripheral.peer_id());
            }
            options.invitation = Some(if pairing {
                Invitation::Ready(SpakeInvitation::new("502948", Duration::from_secs(6)).unwrap())
            } else {
                Invitation::Deferred(Box::new(|_, _| panic!("resumption must never prompt")))
            });
            let radio = &radio;
            options.on_stage = Some(Box::new(move |stage| {
                if stage == HandoffStage::BleStopped {
                    assert!(radio.stopped(side));
                    if !responder {
                        assert_eq!(client_preparations.load(Ordering::Acquire), prepared);
                    }
                }
                Ok(())
            }));
            runtime.connect_selected(&fixture.devices.executor, ble, options)
        };
        let (client, server) = thread::scope(|scope| {
            let server = scope.spawn(|| establish(server, 1));
            (
                establish(client, 0).unwrap(),
                server.join().unwrap().unwrap(),
            )
        });
        assert_eq!(client.info().role, BleRole::Central);
        assert_eq!(server.info().role, BleRole::Peripheral);
        assert_eq!(client.info().peer_id, peripheral.peer_id());
        assert_eq!(server.info().peer_id, central.peer_id());
        assert_eq!(client.info().path, PathKind::DirectWifi);
        assert_eq!(client.info().frequency_mhz, Some(5745));
        assert_eq!(server.info().frequency_mhz, Some(5745));
        let lease = fixture.client.allocated.lock().unwrap().clone().unwrap();
        let owner = fixture.owner.allocated.lock().unwrap().clone().unwrap();
        assert!(!lease.socket.loss.is_lost());
        assert!(!owner.socket.loss.is_lost());
        if temporary {
            fixture
                .devices
                .executor
                .block_on(check_temporary_lease_loss(client, server, &lease));
            assert!(
                central.is_pinned(peripheral.peer_id()) && peripheral.is_pinned(central.peer_id())
            );
        } else {
            fixture.devices.executor.block_on(check_physical_lease_loss(
                client, server, &lease, &owner, backup,
            ));
        }
        P2pFixture::assert_closed(&fixture.client);
        P2pFixture::assert_closed(&fixture.owner);
    }
}

async fn check_temporary_lease_loss(
    client: HandoffSession,
    server: HandoffSession,
    lease: &GroupLease,
) {
    client.end_on_disconnect();
    server.end_on_disconnect();
    live_call(&client, &server).await;
    lease.socket.loss.mark_lost();
    tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(client.wait_closed(), server.wait_closed());
    })
    .await
    .unwrap();
    shutdown_live_pair(client, server).await;
}

async fn check_physical_lease_loss(
    client: HandoffSession,
    server: HandoffSession,
    lease: &GroupLease,
    owner: &GroupLease,
    backup: PathKind,
) {
    live_call(&client, &server).await;
    lease.socket.loss.mark_lost();
    assert!(client.is_live() && server.is_live());
    tokio::time::timeout(Duration::from_secs(5), async {
        while client.path_kind() != backup
            || server.path_kind() != backup
            || lease.closes.load(Ordering::Acquire) == 0
            || owner.closes.load(Ordering::Acquire) == 0
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    live_call(&client, &server).await;
    assert_eq!(lease.closes.load(Ordering::Acquire), 1);
    assert_eq!(owner.closes.load(Ordering::Acquire), 1);
    shutdown_live_pair(client, server).await;
    assert!(owner.socket.loss.is_lost());
    assert_eq!(owner.closes.load(Ordering::Acquire), 1);
    assert_eq!(lease.closes.load(Ordering::Acquire), 1);
}

#[test]
fn p2p_first_pair_then_resume_use_observed_channel_and_release_both_leases() {
    let p2p = P2pFixture::new(Some(5745));
    for (mode, no_udp, bytes) in [
        ("pair", false, 8 * MIB),
        ("resume", false, 8 * MIB),
        ("resume", true, 100 * MIB),
    ] {
        let radio = Duplex::new(247, Fault::None);
        let (client, owner) = p2p.run(&radio, mode, false, no_udp, bytes, Duration::from_secs(40));
        let carrier = if mode == "resume" && !no_udp && cfg!(feature = "quic") {
            Carrier::Quic
        } else {
            Carrier::Tcp
        };
        for result in [client.unwrap(), owner.unwrap()] {
            assert_eq!(result.carrier, carrier);
            assert_eq!(result.bytes, bytes);
            assert_eq!(result.frequency, Some((5745, WifiBand::Ghz5, 149)));
        }
        P2pFixture::assert_closed(&p2p.owner);
        P2pFixture::assert_closed(&p2p.client);
    }
}

#[cfg(feature = "quic")]
#[test]
fn p2p_local_udp_unavailable_still_uses_the_same_lease_for_tcp() {
    let p2p = P2pFixture::new(Some(5745));
    let radio = Duplex::new(247, Fault::None);
    let (client, owner) = p2p.run(&radio, "pair", false, false, MIB, Duration::from_secs(15));
    client.unwrap();
    owner.unwrap();
    P2pFixture::assert_closed(&p2p.owner);
    P2pFixture::assert_closed(&p2p.client);
    for blocked in [&p2p.owner, &p2p.client] {
        blocked.udp_blocked.store(true, Ordering::Release);
        let radio = Duplex::new(247, Fault::None);
        let (client, owner) = p2p.run(&radio, "resume", false, false, MIB, Duration::from_secs(15));
        for verified in [client.unwrap(), owner.unwrap()] {
            assert_eq!(verified.carrier, Carrier::Tcp);
            assert!(!verified.reused);
        }
        blocked.udp_blocked.store(false, Ordering::Release);
        P2pFixture::assert_closed(&p2p.owner);
        P2pFixture::assert_closed(&p2p.client);
    }
}

#[test]
fn p2p_unknown_go_frequency_is_rejected_before_offer_and_join() {
    let p2p = P2pFixture::new(None);
    let radio = Duplex::new(247, Fault::None);
    let (client, owner) = p2p.run(&radio, "pair", false, false, MIB, Duration::from_secs(4));
    assert!(client.is_err());
    assert!(
        matches!(owner, Err(Error::Io(ref error)) if error.kind() == io::ErrorKind::Unsupported)
    );
    assert_eq!(p2p.client.preparations.load(Ordering::Acquire), 0);
    P2pFixture::assert_closed(&p2p.owner);
}

#[test]
fn p2p_wrong_invitation_never_authorizes_go_or_client() {
    let p2p = P2pFixture::new(Some(5745));
    let radio = Duplex::new(247, Fault::None);
    let (client, owner) = p2p.run(&radio, "invalid", false, false, MIB, Duration::from_secs(4));
    assert!(client.is_err() && owner.is_err());
    assert_eq!(p2p.owner.preparations.load(Ordering::Acquire), 0);
    assert_eq!(p2p.client.preparations.load(Ordering::Acquire), 0);
}

#[test]
fn p2p_peer_close_after_accept_still_joins_after_confirmed_stop() {
    for fault in [Fault::CloseAfterAccept, Fault::CloseDuringDisconnect] {
        let p2p = P2pFixture::new(Some(5745));
        let radio = Duplex::new(247, fault);
        let (client, owner) = p2p.run(&radio, "pair", false, false, MIB, Duration::from_secs(8));
        client.unwrap();
        owner.unwrap();
        assert!(radio.stopped(0) && radio.stopped(1));
        assert_eq!(p2p.client.preparations.load(Ordering::Acquire), 1);
        P2pFixture::assert_closed(&p2p.owner);
        P2pFixture::assert_closed(&p2p.client);
    }
}

#[test]
fn p2p_peer_close_before_accept_does_not_join() {
    let p2p = P2pFixture::new(Some(5745));
    let radio = Duplex::new(247, Fault::CloseBeforeAccept);
    let (client, owner) = p2p.run(&radio, "pair", false, false, MIB, Duration::from_secs(8));
    assert!(
        matches!(client, Err(Error::Io(ref error)) if error.kind() == io::ErrorKind::ConnectionAborted)
    );
    assert!(owner.is_err());
    assert!(radio.stopped(0) && radio.stopped(1));
    assert_eq!(p2p.client.preparations.load(Ordering::Acquire), 0);
    P2pFixture::assert_closed(&p2p.owner);
}

#[test]
fn p2p_client_stop_failure_never_joins_and_owner_deadline_cleans_up() {
    let p2p = P2pFixture::new(Some(5745));
    let mut radio = Duplex::new(247, Fault::CloseAfterAccept);
    radio.before_stop = Some(Box::new(|side| {
        if side == 0 {
            Err(io::ErrorKind::Other.into())
        } else {
            Ok(())
        }
    }));
    let (client, owner) = p2p.run(&radio, "pair", false, false, MIB, Duration::from_secs(4));
    assert!(client.is_err() && matches!(owner, Err(Error::Timeout)));
    assert_eq!(p2p.client.preparations.load(Ordering::Acquire), 0);
    P2pFixture::assert_closed(&p2p.owner);
}

#[test]
fn p2p_wrong_wireless_credential_never_reaches_transport() {
    let p2p = P2pFixture::new(Some(5745));
    let radio = Duplex::new(247, Fault::None);
    let (client, owner) = p2p.run(&radio, "pair", true, false, MIB, Duration::from_secs(4));
    assert!(
        matches!(client, Err(Error::Io(ref error)) if error.kind() == io::ErrorKind::ConnectionRefused)
    );
    assert!(matches!(owner, Err(Error::Timeout)));
    assert_eq!(p2p.client.preparations.load(Ordering::Acquire), 1);
    P2pFixture::assert_closed(&p2p.owner);
}

#[test]
fn p2p_legacy_sta_active_uplink_requires_explicit_consent() {
    let mut p2p = P2pFixture::new(Some(5745));
    Arc::get_mut(&mut p2p.client).unwrap().may_interrupt_uplink = true;
    let radio = Duplex::new(247, Fault::None);
    let (client, owner) = p2p.run(&radio, "pair", false, false, MIB, Duration::from_secs(4));
    assert!(
        matches!(client, Err(Error::Io(ref error)) if error.kind() == io::ErrorKind::Unsupported)
    );
    assert!(owner.is_err());
    assert_eq!(p2p.client.preparations.load(Ordering::Acquire), 0);
    P2pFixture::assert_closed(&p2p.owner);

    p2p.allow_uplink_change = true;
    let radio = Duplex::new(247, Fault::None);
    let (client, owner) = p2p.run(&radio, "pair", false, false, MIB, Duration::from_secs(8));
    client.unwrap();
    owner.unwrap();
    assert_eq!(p2p.client.preparations.load(Ordering::Acquire), 1);
    P2pFixture::assert_closed(&p2p.owner);
    P2pFixture::assert_closed(&p2p.client);
}

#[test]
fn p2p_legacy_sta_rejects_unverified_route_and_releases_it_before_returning() {
    for mismatch in ["frequency", "remote", "path"] {
        let mut p2p = P2pFixture::new(Some(5745));
        let driver = Arc::get_mut(&mut p2p.client).unwrap();
        match mismatch {
            "frequency" => driver.frequency = Some(5220),
            "remote" => driver.remote_override = Some(Ipv4Addr::new(10, 1, 23, 77).into()),
            "path" => driver.path_kind = PathKind::Lan,
            _ => unreachable!(),
        }
        let radio = Duplex::new(247, Fault::None);
        let (client, owner) = p2p.run(&radio, "pair", false, false, MIB, Duration::from_secs(4));
        assert!(matches!(client, Err(Error::Protocol(_))));
        assert!(owner.is_err());
        let allocated = p2p.client.allocated.lock().unwrap();
        let lease = allocated.as_ref().unwrap();
        assert!(lease.socket.loss.is_lost());
        assert_eq!(lease.socket.observations.sockets.load(Ordering::Acquire), 0);
        P2pFixture::assert_closed(&p2p.owner);
    }
}

#[test]
fn failed_lease_close_preserves_error_and_allows_retry() {
    let mut fixture = P2pFixture::new(Some(5745));
    Arc::get_mut(&mut fixture.owner).unwrap().close_fails = true;
    let attempt =
        peer_platform::WirelessAttempt::new(1, 1, Instant::now() + Duration::from_secs(4));
    let route = fixture
        .devices
        .executor
        .block_on(p2p::prepare_group_owner(
            fixture.devices.peripheral.runtime(),
            fixture.owner.clone(),
            attempt,
            Some(5220),
        ))
        .unwrap();
    for count in 1..=2 {
        assert_eq!(
            route.close_owned_wireless().unwrap_err().to_string(),
            "simulated restore failure"
        );
        assert_eq!(
            fixture
                .owner
                .allocated
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .closes
                .load(Ordering::Acquire),
            count
        );
    }
}

#[test]
fn p2p_legacy_sta_restore_failure_suppresses_verified_report() {
    let mut p2p = P2pFixture::new(Some(5745));
    Arc::get_mut(&mut p2p.client).unwrap().close_fails = true;
    let radio = Duplex::new(247, Fault::None);
    let (client, owner) = p2p.run(&radio, "pair", false, false, MIB, Duration::from_secs(8));
    assert!(matches!(client, Err(Error::Io(error)) if error.kind() == io::ErrorKind::Other));
    owner.unwrap();
    P2pFixture::assert_closed(&p2p.owner);
    P2pFixture::assert_closed(&p2p.client);
}

#[test]
fn p2p_lease_loss_before_promotion_aborts_and_releases_owner() {
    let p2p = P2pFixture::new(Some(5745));
    let mut radio = Duplex::new(247, Fault::None);
    let owner_lease = p2p.owner.clone();
    radio.before_stop = Some(Box::new(move |side| {
        if side == 1 {
            owner_lease
                .allocated
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .socket
                .loss
                .mark_lost();
        }
        Ok(())
    }));
    let (client, owner) = p2p.run(&radio, "pair", false, false, MIB, Duration::from_secs(4));
    assert!(client.is_err() && owner.is_err());
    P2pFixture::assert_closed(&p2p.owner);
}

#[test]
fn nearby_connect_and_accept_pair_then_resume_with_the_same_api() {
    nearby_pair_and_resume(false);
}

#[test]
fn nearby_channel_planning_requests_client_wlan_and_joins_observed_frequency() {
    nearby_pair_and_resume(true);
}

fn nearby_pair_and_resume(planning: bool) {
    // The GO driver asserts a 5220 MHz preference, but actually gets 5745.
    // The client must receive 5745 on both first pairing and resumption.
    let mut fixture = P2pFixture::new(Some(5745));
    Arc::get_mut(&mut fixture.client).unwrap().dual_role = planning;
    Arc::get_mut(&mut fixture.owner).unwrap().dual_role = planning;
    let central = fixture.devices.central.runtime();
    let peripheral = fixture.devices.peripheral.runtime();
    for pair in [true, false] {
        let radio = Arc::new(Duplex::new(247, Fault::None));
        let sdk = |side: usize| {
            let (runtime, driver) = if side == 0 {
                (central, fixture.client.clone())
            } else {
                (peripheral, fixture.owner.clone())
            };
            let mut wifi = WifiDirectOptions::new(driver);
            wifi.client_mode = Some(P2pClientMode::LegacySta {
                allow_uplink_change: false,
            });
            wifi.preferred_frequency_mhz = (!planning && side == 1).then_some(5220);
            let ble = Arc::new(Driver {
                duplex: radio.clone(),
                side,
            });
            let runtime = runtime.clone();
            if planning {
                let sdk = if pair {
                    crate::PeerSdk::new(runtime, ble, ConnectionRoute::WifiDirect(wifi))
                } else {
                    // Both leases are live, but self-addressed probes cannot discover a peer.
                    let lease = fixture.devices.central_lease.clone();
                    let socket = UdpSocket::bind((lease.address, 0)).unwrap();
                    let target =
                        SocketAddrV4::new(lease.address, socket.local_addr().unwrap().port());
                    crate::PeerSdk::automatic(runtime, ble, lease, 16, wifi)
                        .with_udp_discovery_target(target)
                };
                if side == 0 {
                    sdk.with_channel_planning(Some(5220), &[]).unwrap()
                } else {
                    sdk.with_channel_planning(Some(5745), &[5220, 5745])
                        .unwrap()
                }
            } else if side == 0 {
                crate::PeerSdk::automatic(
                    runtime,
                    ble,
                    fixture.devices.central_lease.clone(),
                    16,
                    wifi,
                )
            } else {
                crate::PeerSdk::new(runtime, ble, ConnectionRoute::WifiDirect(wifi))
            }
            .with_timeout(Duration::from_secs(6))
            .with_pairing(move |_, _, _| {
                assert!(pair, "resumption must not prompt");
                Ok(SpakeInvitation::new("502948", Duration::from_secs(6)).unwrap())
            })
        };
        let (mut caller, mut host) = (sdk(0), sdk(1));
        fixture.devices.executor.block_on(async {
            tokio::time::timeout(Duration::from_secs(12), async {
                // Cancelling a UI wait must not discard the active radio or
                // start a second scan when the caller next polls discovery.
                let mut picker = caller.discover().await.unwrap();
                assert!(
                    tokio::time::timeout(Duration::from_millis(20), picker.next())
                        .await
                        .is_err()
                );
                let connect = async {
                    let device = caller.discover().await.unwrap().next().await.unwrap();
                    assert!(device.is_wifi_direct());
                    assert_eq!(
                        device.possible_peer(),
                        (!pair).then(|| peripheral.peer_id())
                    );
                    caller.connect(device).await.unwrap()
                };
                let (a, b) = tokio::join!(connect, host.accept());
                let b = b.unwrap();
                if planning {
                    assert_eq!(a.info().peer_uplink_mhz, Some(5745));
                    assert_eq!(b.info().peer_uplink_mhz, Some(5220));
                }
                assert_eq!(a.info().peer_id, peripheral.peer_id());
                assert_eq!(b.info().peer_id, central.peer_id());
                a.notify(vec![42]).await.unwrap();
                assert!(
                    matches!(b.next_event().await,Some(crate::Event::Notification(n)) if n==[42])
                );
                let (a, b) = tokio::join!(a.close(), b.close());
                a.unwrap();
                b.unwrap();
            })
            .await
            .unwrap();
        });
        assert!(radio.stopped(0) && radio.stopped(1));
        P2pFixture::assert_closed(&fixture.client);
        P2pFixture::assert_closed(&fixture.owner);
    }
}

#[test]
fn temporary_ble_confirms_before_direct_and_never_enables_resume() {
    let fixture = P2pFixture::new(Some(5745));
    let central = fixture.devices.central.runtime();
    let peripheral = fixture.devices.peripheral.runtime();
    for (approve, caller_owns) in [(false, false), (true, false), (true, true)] {
        let codes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let radio = Arc::new(Duplex::new(23, Fault::None));
        let make = |side, runtime: &PeerRuntime| {
            let shown = codes.clone();
            let owns = (side == 0) == caller_owns;
            let mut wifi = WifiDirectOptions::new(if owns {
                fixture.owner.clone()
            } else {
                fixture.client.clone()
            });
            wifi.client_mode = Some(P2pClientMode::LegacySta {
                allow_uplink_change: false,
            });
            wifi.preferred_frequency_mhz = owns.then_some(5220);
            let sdk = crate::PeerSdk::new(
                runtime.clone(),
                Arc::new(Driver {
                    duplex: radio.clone(),
                    side,
                }),
                ConnectionRoute::WifiDirect(wifi.clone()),
            )
            .with_timeout(Duration::from_secs(8))
            .with_pairing(|_, _, _| panic!("manual pairing invoked"))
            .with_temporary_confirmation(move |role, digits, _, _| {
                assert_eq!(role == BleRole::Central, side == 0);
                shown.lock().unwrap().push((role, digits));
                Ok(approve || role == BleRole::Central)
            });
            if !caller_owns {
                sdk
            } else if owns {
                sdk.prefer_wifi_direct_owner()
            } else {
                sdk.with_wifi_direct_role_authorizer(move |_, role, _| {
                    assert_eq!(role, crate::DirectRole::Client);
                    std::future::ready(Ok(wifi.clone()))
                })
            }
        };
        let mut caller = make(0, central);
        let mut host = make(1, peripheral);
        fixture.devices.executor.block_on(async {
            tokio::time::timeout(Duration::from_secs(12), async {
                let connect = async {
                    let device = caller.discover().await.unwrap().next().await.unwrap();
                    caller.connect_temporary(device).await
                };
                let accept = async {
                    let mut picker = host.discover().await.unwrap();
                    let device = picker.next().await.unwrap();
                    assert!(device.incoming() && device.temporary_invitation());
                    picker.connect_temporary(device).await
                };
                let (tx, rx) = tokio::join!(connect, accept);
                if approve {
                    let (tx, rx) = (tx.unwrap(), rx.unwrap());
                    live_call(&tx, &rx).await;
                    live_call(&rx, &tx).await;
                    shutdown_live_pair(tx, rx).await;
                } else {
                    assert!(tx.is_err() && rx.is_err());
                    assert_eq!(fixture.owner.preparations.load(Ordering::Acquire), 0);
                    assert_eq!(fixture.client.preparations.load(Ordering::Acquire), 0);
                }
            })
            .await
            .unwrap();
        });
        let shown = codes.lock().unwrap();
        assert_eq!(shown.len(), 2);
        assert_eq!(shown[0].1, shown[1].1);
        assert_ne!(shown[0].0, shown[1].0);
        assert!(radio.stopped(0) && radio.stopped(1));
        assert!(central.paired_peers().is_empty() && peripheral.paired_peers().is_empty());
    }
}

#[test]
fn caller_group_keeps_application_roles_and_supports_duplex_calls() {
    // Same pair, opposite GATT initiators. Only the radio owner may listen.
    let fixture = P2pFixture::new(Some(5745));
    let computer = fixture.devices.central.runtime();
    let phone = fixture.devices.peripheral.runtime();
    for (pair, phone_calls) in [(true, true), (false, true), (false, false)] {
        let radio = Arc::new(Duplex::new(23, Fault::None));
        let sdk = |is_phone: bool| {
            let caller = is_phone == phone_calls;
            let runtime = if is_phone { phone } else { computer };
            let driver = Arc::new(Driver {
                duplex: radio.clone(),
                side: usize::from(!caller),
            });
            let mut options = WifiDirectOptions::new(fixture.owner.clone());
            options.preferred_frequency_mhz = Some(5220);
            let sdk = crate::PeerSdk::new(
                runtime.clone(),
                driver,
                ConnectionRoute::WifiDirect(options),
            )
            .with_timeout(Duration::from_secs(8))
            .with_pairing(move |role, _, _| {
                assert!(pair);
                assert_eq!(role == BleRole::Central, caller);
                Ok(SpakeInvitation::new("502948", Duration::from_secs(6)).unwrap())
            });
            if is_phone {
                sdk.prefer_wifi_direct_owner()
            } else {
                let driver = fixture.client.clone();
                sdk.with_wifi_direct_role_authorizer(move |_, role, _| {
                    assert_eq!(role, crate::DirectRole::Client);
                    let mut options = WifiDirectOptions::new(driver.clone());
                    options.client_mode = Some(P2pClientMode::LegacySta {
                        allow_uplink_change: false,
                    });
                    async move { Ok(options) }
                })
            }
        };
        let (mut caller, mut other) = (sdk(phone_calls), sdk(!phone_calls));
        fixture.devices.executor.block_on(async {
            tokio::time::timeout(Duration::from_secs(12), async {
                let connect = async {
                    let device = caller.discover().await.unwrap().next().await.unwrap();
                    assert!(device.is_wifi_direct());
                    caller.connect(device).await
                };
                let (a, b) = tokio::join!(connect, other.accept());
                let (a, b) = (a.unwrap(), b.unwrap());
                assert_eq!(a.info().role, BleRole::Central);
                assert_eq!(b.info().role, BleRole::Peripheral);
                assert_eq!(a.info().peer_id, other.peer_id());
                assert_eq!(b.info().peer_id, caller.peer_id());
                assert_eq!(a.info().frequency_mhz, Some(5745));
                live_call(&a, &b).await;
                live_call(&b, &a).await;
                shutdown_live_pair(a, b).await;
            })
            .await
            .unwrap();
        });
        assert!(radio.stopped(0) && radio.stopped(1));
        P2pFixture::assert_closed(&fixture.client);
        P2pFixture::assert_closed(&fixture.owner);
    }
}

#[test]
fn caller_group_refusal_never_prepares_wireless() {
    let fixture = P2pFixture::new(Some(5745));
    let radio = Arc::new(Duplex::new(247, Fault::None));
    let sdk = |side, rt: &PeerRuntime| {
        crate::PeerSdk::new(
            rt.clone(),
            Arc::new(Driver {
                duplex: radio.clone(),
                side,
            }),
            ConnectionRoute::WifiDirect(WifiDirectOptions::new(fixture.owner.clone())),
        )
        .with_timeout(Duration::from_secs(3))
        .with_pairing(|_, _, _| panic!("no pairing after refusal"))
    };
    let mut caller = sdk(0, fixture.devices.central.runtime()).prefer_wifi_direct_owner();
    let mut other = sdk(1, fixture.devices.peripheral.runtime()).with_wifi_direct_role_authorizer(
        |_, role, _| async move {
            assert_eq!(role, crate::DirectRole::Client);
            Err(Error::Cancelled)
        },
    );
    fixture.devices.executor.block_on(async {
        let connect = async {
            let device = caller.discover().await.unwrap().next().await.unwrap();
            caller.connect(device).await
        };
        let (a, b) = tokio::join!(connect, other.accept());
        assert!(matches!(b, Err(Error::Cancelled)));
        assert!(a.is_err());
    });
    assert_eq!(fixture.owner.preparations.load(Ordering::Acquire), 0);
    assert_eq!(fixture.client.preparations.load(Ordering::Acquire), 0);
    assert!(radio.stopped(0) && radio.stopped(1));
}

#[test]
fn cancelled_nearby_attempt_releases_radio_before_wireless_setup() {
    let fixture = P2pFixture::new(Some(5745));
    let radio = Arc::new(Duplex::new(247, Fault::None));
    let make = |side, runtime: &PeerRuntime, driver: Arc<GroupDriver>| {
        crate::PeerSdk::new(
            runtime.clone(),
            Arc::new(Driver {
                duplex: radio.clone(),
                side,
            }),
            ConnectionRoute::WifiDirect(WifiDirectOptions::new(driver)),
        )
        .with_pairing(|_, _, _| panic!("no Hello from the remote endpoint"))
    };
    let mut caller = make(0, fixture.devices.central.runtime(), fixture.client.clone());
    let mut host = make(
        1,
        fixture.devices.peripheral.runtime(),
        fixture.owner.clone(),
    );
    fixture.devices.executor.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            host.discover().await.unwrap();
            let device = caller.discover().await.unwrap().next().await.unwrap();
            {
                let pending = caller.connect(device);
                tokio::pin!(pending);
                let mut picker = host.discover().await.unwrap();
                tokio::select! {
                    _ = &mut pending=>panic!("no remote handshake"),
                    request = picker.next()=>assert!(request.unwrap().incoming()),
                }
            }
            while !radio.stopped(0) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            host.stop_discovery().await.unwrap();
            assert!(radio.stopped(1));
            assert_eq!(fixture.client.preparations.load(Ordering::Acquire), 0);
        })
        .await
        .unwrap();
    });
}
