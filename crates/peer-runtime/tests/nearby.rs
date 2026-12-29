//! Nearby source scheduling and no-BLE LAN connections on the local network stack.
use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use peer_platform::{
    BleCandidate, BleDriver, BleEvent, BleGeneration, BleLinkId, BleRole, CandidateId, D1Hint,
    LeaseLoss, LocalInterfaceLease, PathKind, Socket,
};
use peer_runtime::{
    Carrier, DiscoveryOptions, DiscoverySources, Event, LinkSelection, PeerRuntime, PeerSdk,
    bootstrap::SpakeInvitation,
};

#[derive(Default)]
struct Gate {
    starts: AtomicUsize,
    open: Mutex<bool>,
    release: Condvar,
}

impl Gate {
    fn arrive(&self) {
        self.starts.fetch_add(1, Ordering::Release);
        let open = self.open.lock().unwrap();
        drop(self.release.wait_while(open, |open| !*open).unwrap());
    }

    fn unblock(&self) {
        *self.open.lock().unwrap() = true;
        self.release.notify_all();
    }
}

struct Unblock(Arc<Gate>, Arc<Gate>);
impl Drop for Unblock {
    fn drop(&mut self) {
        self.0.unblock();
        self.1.unblock();
    }
}

struct Loopback {
    address: Ipv4Addr,
    loss: LeaseLoss,
    startup: Option<Arc<Gate>>,
}

impl Loopback {
    fn new(last_octet: u8, startup: Option<Arc<Gate>>) -> Arc<Self> {
        Arc::new(Self {
            address: Ipv4Addr::new(127, 0, 0, last_octet),
            loss: LeaseLoss::default(),
            startup,
        })
    }
}

impl LocalInterfaceLease for Loopback {
    fn path_kind(&self) -> PathKind {
        PathKind::Lan
    }
    fn local_addr(&self) -> IpAddr {
        self.address.into()
    }
    fn interface_index(&self) -> u32 {
        1
    }
    fn loss(&self) -> &LeaseLoss {
        &self.loss
    }
    fn tcp_socket(&self) -> io::Result<Socket> {
        let socket = Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
        socket.bind(&SocketAddr::from((self.address, 0)).into())?;
        Ok(socket)
    }
    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        TcpListener::bind((self.address, port))
    }
    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        if let Some(gate) = &self.startup {
            gate.arrive();
        }
        UdpSocket::bind((self.address, port))
    }
    fn close(&self) -> io::Result<()> {
        self.loss.mark_lost();
        Ok(())
    }
}

#[derive(Default)]
struct Radio {
    pending: Mutex<Option<BleGeneration>>,
    fail_start: bool,
    stops: AtomicUsize,
    selected: AtomicUsize,
    legacy: bool,
    direct: bool,
    request: Option<RadioRequest>,
}

struct RadioRequest {
    remote: [u8; 8],
    advertised: Mutex<Option<(BleGeneration, [u8; 8])>>,
    events: Mutex<VecDeque<BleEvent>>,
}

impl RadioRequest {
    fn new(remote: [u8; 8]) -> Self {
        Self {
            remote,
            advertised: Mutex::new(None),
            events: Mutex::default(),
        }
    }

    fn link_ready(&self) {
        let (generation, _) = self.advertised.lock().unwrap().unwrap();
        self.events.lock().unwrap().push_back(BleEvent::LinkReady {
            generation,
            link: BleLinkId(9),
            mtu: 23,
        });
    }

    fn publish_id(&self) {
        let (generation, local) = self.advertised.lock().unwrap().unwrap();
        let bytes = [b"PCR2".as_slice(), &self.remote, &local].concat();
        self.events.lock().unwrap().extend([
            BleEvent::LinkReady {
                generation,
                link: BleLinkId(10),
                mtu: 23,
            },
            BleEvent::LinkClosed {
                generation,
                link: BleLinkId(9),
            },
            BleEvent::RecordReceived {
                generation,
                link: BleLinkId(10),
                bytes,
            },
        ]);
    }
}

impl BleDriver for Radio {
    fn roles(&self) -> Vec<BleRole> {
        if self.request.is_some() {
            vec![BleRole::Central, BleRole::Peripheral]
        } else {
            vec![BleRole::Central]
        }
    }
    fn supports_confirmed_stop(&self) -> bool {
        true
    }
    fn supports_dual_discovery(&self) -> bool {
        self.request.is_some()
    }
    fn start_discovery_advertising(
        &self,
        generation: BleGeneration,
        hint: [u8; 10],
    ) -> io::Result<()> {
        let id = D1Hint::decode(hint)?.round_id().unwrap();
        *self.request.as_ref().unwrap().advertised.lock().unwrap() = Some((generation, id));
        Ok(())
    }
    fn start_discovery_scan(&self, generation: BleGeneration) -> io::Result<()> {
        *self.pending.lock().unwrap() = Some(generation);
        Ok(())
    }
    fn connect_discovered(&self, _: BleGeneration, _: CandidateId, _: [u8; 10]) -> io::Result<()> {
        self.selected.fetch_add(1, Ordering::AcqRel);
        Err(io::ErrorKind::ConnectionRefused.into())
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
    fn disconnect(&self, _: BleGeneration, link: BleLinkId) -> io::Result<()> {
        assert_eq!(link, BleLinkId(10));
        Ok(())
    }

    fn next_event(&self, timeout: Duration) -> io::Result<Option<BleEvent>> {
        if let Some(generation) = self.pending.lock().unwrap().take() {
            if self.fail_start {
                return Ok(Some(BleEvent::Failed {
                    generation,
                    link: None,
                    reason: peer_platform::BleFailure::Unavailable,
                }));
            }
            return Ok(Some(BleEvent::CandidateFound {
                generation,
                candidate: BleCandidate {
                    id: CandidateId(42),
                    rssi: Some(-40),
                    connectable: Some(true),
                    service_data: Some(if self.legacy {
                        vec![0xd1, 0x1c, 1, 2, 3, 4, 0, 0, 0, 0]
                    } else if let Some(request) = &self.request {
                        [
                            [0xd2, D1Hint::connectable_flags(false, self.direct)].as_slice(),
                            &request.remote,
                        ]
                        .concat()
                    } else {
                        vec![
                            0xd2,
                            D1Hint::connectable_flags(false, self.direct),
                            8,
                            7,
                            6,
                            5,
                            1,
                            2,
                            3,
                            4,
                        ]
                    }),
                    manufacturer_data: None,
                },
            }));
        }
        if let Some(request) = &self.request
            && let Some(event) = request.events.lock().unwrap().pop_front()
        {
            return Ok(Some(event));
        }
        std::thread::sleep(timeout);
        Ok(None)
    }

    fn stop(&self, _: BleGeneration) -> io::Result<()> {
        self.stops.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

fn unused_port() -> u16 {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(12), future)
        .await
        .unwrap()
}

fn invite() -> SpakeInvitation {
    SpakeInvitation::new("548931", Duration::from_secs(10)).unwrap()
}

fn d2_hint(peer: peer_runtime::PeerId) -> D1Hint {
    let salt = [11, 22, 33, 44];
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &peer);
    let mut mac = ring::hmac::Context::with_key(&key);
    mac.update(b"peer-connection/discovery/d2");
    mac.update(&salt);
    let mut bytes = [0xd2, 0x1c, 0, 0, 0, 0, 0, 0, 0, 0];
    bytes[2..6].copy_from_slice(&salt);
    bytes[6..].copy_from_slice(&mac.sign().as_ref()[..4]);
    D1Hint::decode(bytes).unwrap()
}

#[tokio::test]
async fn temporary_lan_compares_both_sides_and_never_persists_a_pin() {
    let port = unused_port();
    let left = tempfile::tempdir().unwrap();
    let right = tempfile::tempdir().unwrap();
    let left_runtime = PeerRuntime::open(left.path()).unwrap();
    let right_runtime = PeerRuntime::open(right.path()).unwrap();
    let displayed = Arc::new(Mutex::new(Vec::new()));
    let make = |runtime: &PeerRuntime, local, remote| {
        let shown = displayed.clone();
        PeerSdk::lan(runtime.clone(), Loopback::new(local, None), 8)
            .with_udp_discovery_target(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, remote), port))
            .with_pairing(|_, _, _| panic!("temporary must not enter manual pairing"))
            .with_temporary_confirmation(move |role, digits, _, cancelled| {
                assert!(!cancelled());
                shown.lock().unwrap().push((role, digits));
                Ok(true)
            })
    };
    let (mut a, mut b) = (make(&left_runtime, 72, 73), make(&right_runtime, 73, 72));
    let options = DiscoveryOptions {
        ble: false,
        udp: true,
    };
    let mut sender = a.discover_with_options(options).await.unwrap();
    let mut receiver = b.discover_with_options(options).await.unwrap();
    let (tx, rx) = within(Box::pin(async {
        tokio::join!(
            async {
                let device = sender.next().await.unwrap();
                assert!(!device.temporary_invitation());
                sender.connect_temporary(device).await.unwrap()
            },
            async {
                loop {
                    if let peer_runtime::DiscoveryEvent::Upsert(device) =
                        receiver.next_event().await.unwrap()
                        && device.incoming()
                    {
                        assert!(device.temporary_invitation());
                        assert!(matches!(
                            b.connect(device).await,
                            Err(peer_runtime::Error::UntrustedPeer)
                        ));
                        break receiver.connect_temporary(device).await.unwrap();
                    }
                }
            }
        )
    }))
    .await;
    assert_eq!(tx.info().peer_id, right_runtime.peer_id());
    assert_eq!(rx.info().peer_id, left_runtime.peer_id());
    {
        let codes = displayed.lock().unwrap();
        assert_eq!(codes.len(), 2);
        assert_ne!(codes[0].0, codes[1].0);
        assert_eq!(codes[0].1, codes[1].1);
        assert_eq!(codes[0].1.len(), 6);
    }
    tx.notify(vec![42]).await.unwrap();
    assert!(matches!(within(rx.next_event()).await, Some(Event::Notification(n)) if n == [42]));
    for (local, dir) in [(&left_runtime, left.path()), (&right_runtime, right.path())] {
        assert_eq!(local.paired_peers().len(), 0);
        assert!(!dir.join("pins").exists());
    }
    tx.close().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), rx.wait_closed())
        .await
        .unwrap();
    rx.close().await.unwrap();
}

#[tokio::test]
async fn udp_only_pairs_and_resumes_without_any_ble_initialization() {
    let port = unused_port();
    let left = tempfile::tempdir().unwrap();
    let right = tempfile::tempdir().unwrap();
    let left_runtime = PeerRuntime::open(left.path()).unwrap();
    let right_runtime = PeerRuntime::open(right.path()).unwrap();

    for pair in [true, false] {
        let (left_if, right_if) = (Loopback::new(1, None), Loopback::new(2, None));
        let prompts = Arc::new(AtomicUsize::new(0));
        let make = |runtime: &PeerRuntime, interface: Arc<Loopback>, remote: Ipv4Addr| {
            let prompts = prompts.clone();
            PeerSdk::lan(runtime.clone(), interface, 8)
                .with_udp_discovery_target(SocketAddrV4::new(remote, port))
                .with_foreground(pair)
                .with_ble_factory(|| panic!("UDP-only discovery initialized BLE"))
                .with_pairing(move |_, _, _| {
                    assert!(pair, "LAN pin must be enough to resume");
                    prompts.fetch_add(1, Ordering::AcqRel);
                    Ok(invite())
                })
        };
        let (mut a, mut b) = (
            make(&left_runtime, left_if.clone(), right_if.address),
            make(&right_runtime, right_if, left_if.address),
        );
        let options = DiscoveryOptions {
            ble: false,
            udp: true,
        };
        a.discover_with_options(options).await.unwrap();
        b.discover_with_options(options).await.unwrap();
        let (sender, receiver) = within(async {
            tokio::join!(
                async {
                    let device = a
                        .discover_with_options(options)
                        .await
                        .unwrap()
                        .next()
                        .await
                        .unwrap();
                    assert!(device.has_lan() && !device.has_ble());
                    assert_eq!(
                        device.possible_peer(),
                        (!pair).then(|| right_runtime.peer_id())
                    );
                    a.connect(device).await.unwrap()
                },
                async { b.accept().await.unwrap() },
            )
        })
        .await;
        assert_eq!(sender.info().peer_id, right_runtime.peer_id());
        assert_eq!(receiver.info().peer_id, left_runtime.peer_id());
        sender.notify(vec![42]).await.unwrap();
        assert!(
            matches!(within(receiver.next_event()).await, Some(Event::Notification(n)) if n == [42])
        );
        let (a, b) = tokio::join!(sender.close(), receiver.close());
        a.unwrap();
        b.unwrap();
        assert_eq!(prompts.load(Ordering::Acquire), if pair { 2 } else { 0 });
    }
    for (local, remote) in [
        (&left_runtime, &right_runtime),
        (&right_runtime, &left_runtime),
    ] {
        let peer = remote.peer_id();
        assert_eq!(local.paired_peers(), [(peer, true)]);
        assert_eq!(local.discovery_matches(d2_hint(peer)).unwrap(), [peer]);
    }
}

#[tokio::test]
async fn foreground_and_name_changes_refresh_one_remote_lan_row() {
    use peer_runtime::DiscoveryEvent;

    let port = unused_port();
    let left = tempfile::tempdir().unwrap();
    let right = tempfile::tempdir().unwrap();
    let make = |path: &std::path::Path, local: u8, remote: u8| {
        PeerSdk::lan(
            PeerRuntime::open(path).unwrap(),
            Loopback::new(local, None),
            8,
        )
        .with_udp_discovery_target(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, remote), port))
        .with_pairing(|_, _, _| Ok(invite()))
    };
    let mut a = make(left.path(), 21, 22);
    let mut b = make(right.path(), 22, 21)
        .with_device_name("原始阅读器")
        .unwrap()
        .with_foreground(false);
    let options = DiscoveryOptions {
        ble: false,
        udp: true,
    };
    let mut picker_a = a.discover_with_options(options).await.unwrap();
    let mut picker_b = b.discover_with_options(options).await.unwrap();
    let (a_hidden, b_hidden) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(2), picker_a.next()),
        tokio::time::timeout(Duration::from_secs(2), picker_b.next()),
    );
    assert!(a_hidden.is_err() && b_hidden.is_err());
    b.set_foreground(true).await.unwrap();
    let foreground = b.discover_with_options(options).await.unwrap();
    let original = within(async {
        loop {
            if let DiscoveryEvent::Upsert(device) = picker_a.next_event().await.unwrap()
                && device.display_name() == Some("原始阅读器")
            {
                break device;
            }
        }
    })
    .await;
    b.set_device_name(Some("更新后的阅读器")).await.unwrap();
    let renamed = b.discover_with_options(options).await.unwrap();
    let changed = within(async {
        loop {
            if let DiscoveryEvent::Upsert(device) = picker_a.next_event().await.unwrap()
                && device.display_name() == Some("更新后的阅读器")
            {
                break device;
            }
        }
    })
    .await;
    assert_eq!(changed.id(), original.id());
    // Mobile clients may close the whole SDK/runtime scope after a foreground
    // transition. A new runtime opened with the identical device key must keep
    // the bounded nearby identity so the remote picker cannot show two rows.
    b.stop_discovery().await.unwrap();
    drop(picker_b);
    drop(foreground);
    drop(renamed);
    drop(b);
    let mut b = make(right.path(), 22, 21)
        .with_device_name("重建后的阅读器")
        .unwrap();
    let _reopened = b.discover_with_options(options).await.unwrap();
    let reopened = within(async {
        loop {
            if let DiscoveryEvent::Upsert(device) = picker_a.next_event().await.unwrap()
                && device.display_name() == Some("重建后的阅读器")
            {
                break device;
            }
        }
    })
    .await;
    assert_eq!(reopened.id(), original.id());
    b.set_device_name(None).await.unwrap();
    let _unnamed = b.discover_with_options(options).await.unwrap();
    let cleared = within(async {
        loop {
            if let DiscoveryEvent::Upsert(device) = picker_a.next_event().await.unwrap()
                && device.display_name().is_none()
            {
                break device;
            }
        }
    })
    .await;
    assert_eq!(cleared.id(), original.id());
    b.set_foreground(false).await.unwrap();
    let _hidden = b.discover_with_options(options).await.unwrap();
    within(async {
        loop {
            if picker_a.next_event().await.unwrap() == DiscoveryEvent::Removed(original.id()) {
                break;
            }
        }
    })
    .await;
    a.stop_discovery().await.unwrap();
    b.stop_discovery().await.unwrap();
}
#[tokio::test]
async fn both_starts_enter_before_either_is_released_and_each_can_publish_first() {
    for release_ble in [false, true] {
        let port = unused_port();
        let udp = Arc::new(Gate::default());
        let ble = Arc::new(Gate::default());
        let _unblock = Unblock(udp.clone(), ble.clone());
        let dir = tempfile::tempdir().unwrap();
        let remote = tempfile::tempdir().unwrap();
        let local = Loopback::new(3, Some(udp.clone()));
        let right = Loopback::new(4, None);
        let radio = Arc::new(Radio::default());
        let mut sdk = PeerSdk::lan(PeerRuntime::open(dir.path()).unwrap(), local.clone(), 8)
            .with_udp_discovery_target(SocketAddrV4::new(right.address, port))
            .with_ble_factory({
                let ble = ble.clone();
                let radio = radio.clone();
                move || {
                    ble.arrive();
                    Ok(radio.clone())
                }
            })
            .with_pairing(|_, _, _| Ok(invite()));
        let mut other = PeerSdk::lan(PeerRuntime::open(remote.path()).unwrap(), right, 8)
            .with_udp_discovery_target(SocketAddrV4::new(local.address, port))
            .with_pairing(|_, _, _| Ok(invite()));

        other
            .discover_with_options(DiscoveryOptions {
                ble: false,
                udp: true,
            })
            .await
            .unwrap();
        let mut picker = sdk.discover().await.unwrap();
        within(async {
            while ble.starts.load(Ordering::Acquire) == 0 || udp.starts.load(Ordering::Acquire) == 0
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        if release_ble {
            ble.unblock();
        } else {
            udp.unblock();
        }
        let first = within(picker.next()).await.unwrap();
        assert_eq!(first.has_ble(), release_ble);
        assert_eq!(first.has_lan(), !release_ble);

        ble.unblock();
        udp.unblock();
        let second = within(picker.next()).await.unwrap();
        assert_ne!(first.id(), second.id());
        assert_ne!(first.has_ble(), second.has_ble());
        sdk.stop_discovery().await.unwrap();
        other.stop_discovery().await.unwrap();
        assert_eq!(radio.stops.load(Ordering::Acquire), 1);
    }
}

#[tokio::test]
async fn disabled_udp_is_never_initialized_and_all_disabled_is_rejected() {
    let gate = Arc::new(Gate::default());
    let _unblock = Unblock(gate.clone(), gate.clone());
    let dir = tempfile::tempdir().unwrap();
    let mut sdk = PeerSdk::lan(
        PeerRuntime::open(dir.path()).unwrap(),
        Loopback::new(1, Some(gate.clone())),
        8,
    )
    .with_udp_discovery_target(SocketAddrV4::new(
        Ipv4Addr::new(127, 0, 0, 2),
        unused_port(),
    ))
    .with_ble_factory(|| Ok(Arc::new(Radio::default())))
    .with_pairing(|_, _, _| Ok(invite()));
    assert!(
        sdk.discover_with_options(DiscoveryOptions {
            ble: false,
            udp: false
        })
        .await
        .is_err()
    );
    let mut picker = sdk
        .discover_with_options(DiscoveryOptions {
            ble: true,
            udp: false,
        })
        .await
        .unwrap();
    let device = within(picker.next()).await.unwrap();
    assert!(device.has_ble());
    assert!(device.short_code().is_some());
    let reader = tokio::spawn(async move { picker.next().await });
    tokio::task::yield_now().await;
    within(sdk.stop_discovery()).await.unwrap();
    assert!(within(reader).await.unwrap().is_err());
    assert!(sdk.connect_id(device.device_id()).await.is_err());
    assert_eq!(gate.starts.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn simultaneous_lan_selection_delivers_one_connection_and_one_prompt_per_peer() {
    let port = unused_port();
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let runtimes = directories
        .each_ref()
        .map(|dir| PeerRuntime::open(dir.path()).unwrap());
    let interfaces = [Loopback::new(5, None), Loopback::new(6, None)];
    let prompts = Arc::new(AtomicUsize::new(0));
    let make = |side: usize| {
        let prompts = prompts.clone();
        PeerSdk::lan(runtimes[side].clone(), interfaces[side].clone(), 8)
            .with_udp_discovery_target(SocketAddrV4::new(interfaces[1 - side].address, port))
            .with_pairing(move |_, _, _| {
                prompts.fetch_add(1, Ordering::AcqRel);
                Ok(invite())
            })
    };
    let (mut a, mut b) = (make(0), make(1));
    let options = DiscoveryOptions {
        ble: false,
        udp: true,
    };
    let (mut a_picker, mut b_picker) = (
        a.discover_with_options(options).await.unwrap(),
        b.discover_with_options(options).await.unwrap(),
    );
    let (a_device, b_device) =
        within(async { tokio::join!(a_picker.next(), b_picker.next()) }).await;
    let (a_device, b_device) = (a_device.unwrap(), b_device.unwrap());
    let (first, second) =
        within(async { tokio::join!(a.connect(a_device), b.connect(b_device)) }).await;
    let (first, second) = (first.unwrap(), second.unwrap());
    assert_eq!(first.info().peer_id, runtimes[1].peer_id());
    assert_eq!(second.info().peer_id, runtimes[0].peer_id());
    assert_ne!(first.info().role, second.info().role);
    assert_eq!(prompts.load(Ordering::Acquire), 2);
    assert!(a.connect(a_device).await.is_err());
    assert!(b.connect(b_device).await.is_err());
    let (left, right) = tokio::join!(first.close(), second.close());
    left.unwrap();
    right.unwrap();
}

#[tokio::test]
async fn requested_lan_failure_never_selects_the_correlated_ble_offer() {
    use peer_proto::NearbyDiscovery as Datagram;
    use std::num::NonZeroU16;

    let local = Loopback::new(7, None);
    let remote_address = Ipv4Addr::new(127, 0, 0, 8);
    let udp = tokio::net::UdpSocket::bind((remote_address, 0))
        .await
        .unwrap();
    let dead = TcpListener::bind((remote_address, 0)).unwrap();
    let closed_port = NonZeroU16::new(dead.local_addr().unwrap().port()).unwrap();
    drop(dead);
    let port = udp.local_addr().unwrap().port();
    let knocks = Arc::new(AtomicUsize::new(0));
    let test_knocks = knocks.clone();
    let responder = tokio::spawn(async move {
        let mut data = [0; 128];
        while let Ok((len, from)) = udp.recv_from(&mut data).await {
            match Datagram::decode(&data[..len]) {
                Ok(Datagram::Probe(nonce)) => {
                    let response = Datagram::Announce {
                        nonce,
                        port: closed_port,
                        id: [8, 7, 6, 5, 1, 2, 3, 4],
                        peer_hint: [9; 16],
                        pairing: true,
                    };
                    udp.send_to(&response.encode(), from).await.unwrap();
                }
                Ok(Datagram::Connect { .. }) => {
                    test_knocks.fetch_add(1, Ordering::AcqRel);
                }
                _ => {}
            }
        }
    });

    let directory = tempfile::tempdir().unwrap();
    let radio = Arc::new(Radio::default());
    let mut sdk = PeerSdk::lan(PeerRuntime::open(directory.path()).unwrap(), local, 8)
        .with_ble_factory({
            let radio = radio.clone();
            move || Ok(radio.clone())
        })
        .with_udp_discovery_target(SocketAddrV4::new(remote_address, port))
        .with_timeout(Duration::from_secs(1))
        .with_pairing(|_, _, _| panic!("preauthorization should not call the pairing prompt"));
    let device = within(async {
        let mut picker = sdk.discover().await.unwrap();
        let first = picker.next().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(450), picker.next())
                .await
                .is_err(),
            "a second medium must not yield a second device"
        );
        first
    })
    .await;
    assert!(matches!(
        within(sdk.connect_via(device, LinkSelection::new(PathKind::Lan))).await,
        Err(peer_runtime::Error::Timeout)
    ));
    assert!(
        knocks.load(Ordering::Acquire) > 0,
        "UDP readiness must precede TCP admission"
    );
    assert_eq!(radio.selected.load(Ordering::Acquire), 0);
    responder.abort();
}

#[tokio::test]
async fn callers_can_pause_and_resume_each_source_without_restarting_the_picker() {
    use peer_runtime::DiscoveryEvent;
    let directory = tempfile::tempdir().unwrap();
    let radio = Arc::new(Radio::default());
    let mut sdk = PeerSdk::lan(
        PeerRuntime::open(directory.path()).unwrap(),
        Loopback::new(44, None),
        8,
    )
    .with_ble_factory({
        let radio = radio.clone();
        move || Ok(radio.clone())
    })
    .with_pairing(|_, _, _| panic!("must not connect"));
    let paused = DiscoverySources {
        udp: false,
        ble: false,
        classic: false,
    };
    let ble = DiscoverySources {
        ble: true,
        ..paused
    };
    let mut picker = sdk.discover_with_sources(ble).await.unwrap();
    let row = within(picker.next()).await.unwrap();
    assert!(row.has_ble());
    // A failed, unrelated backend must not stop or replace BLE.
    sdk.set_discovery_sources(DiscoverySources {
        classic: true,
        ..ble
    })
    .await
    .unwrap();
    picker.set_sources(ble).await.unwrap();
    assert_eq!(radio.stops.load(Ordering::Acquire), 0);
    picker.set_sources(paused).await.unwrap();
    assert_eq!(radio.stops.load(Ordering::Acquire), 1);
    let mut again = sdk.discover().await.unwrap();
    assert_eq!(
        within(again.next_event()).await.unwrap(),
        DiscoveryEvent::Removed(row.id())
    );
    assert!(sdk.connect(row).await.is_err());
    assert!(
        tokio::time::timeout(Duration::from_millis(100), picker.next())
            .await
            .is_err()
    );
    sdk.set_discovery_sources(ble).await.unwrap();
    let next = within(picker.next()).await.unwrap();
    assert_eq!(next.id().0, row.id().0);
    assert_ne!(next.id(), row.id());
    assert!(next.has_ble());
    picker.stop().await.unwrap();
    assert_eq!(radio.stops.load(Ordering::Acquire), 2);
}

#[tokio::test]
async fn mixed_row_requires_explicit_selection_and_uses_only_the_chosen_medium() {
    use peer_proto::NearbyDiscovery as Packet;
    let ip = Ipv4Addr::new(127, 0, 0, 25);
    let udp = tokio::net::UdpSocket::bind((ip, 0)).await.unwrap();
    let port = udp.local_addr().unwrap().port();
    let (selected, wait) = tokio::sync::oneshot::channel();
    let responder = tokio::spawn(async move {
        let mut bytes = [0; 128];
        let (len, source) = udp.recv_from(&mut bytes).await.unwrap();
        let Packet::Probe(nonce) = Packet::decode(&bytes[..len]).unwrap() else {
            panic!()
        };
        wait.await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let response = Packet::Announce {
            nonce,
            port: std::num::NonZeroU16::new(47188).unwrap(),
            id: [8, 7, 6, 5, 1, 2, 3, 4],
            peer_hint: [9; 16],
            pairing: true,
        };
        udp.send_to(&response.encode(), source).await.unwrap();
        let (len, source) = udp.recv_from(&mut bytes).await.unwrap();
        let Packet::Connect { client, server, .. } = Packet::decode(&bytes[..len]).unwrap() else {
            panic!()
        };
        udp.send_to(&Packet::Pending { client, server }.encode(), source)
            .await
            .unwrap();
        // The caller may take time to accept the invitation.
        tokio::time::sleep(Duration::from_millis(3000)).await;
        udp.send_to(&Packet::Ready { client, server }.encode(), source)
            .await
            .unwrap();
    });
    let directory = tempfile::tempdir().unwrap();
    let radio = Arc::new(Radio {
        direct: true,
        ..Radio::default()
    });
    let prompts = Arc::new(AtomicUsize::new(0));
    let mut sdk = PeerSdk::lan(
        PeerRuntime::open(directory.path()).unwrap(),
        Loopback::new(24, None),
        8,
    )
    .with_udp_discovery_target(SocketAddrV4::new(ip, port))
    .with_ble_factory({
        let radio = radio.clone();
        move || Ok(radio.clone())
    })
    .with_wifi_direct_authorizer(|_, _, _| async { panic!("LAN is reachable") })
    .with_pairing({
        let prompts = prompts.clone();
        move |_, _, _| {
            prompts.fetch_add(1, Ordering::Relaxed);
            Err(io::ErrorKind::Interrupted.into())
        }
    });
    let mut picker = sdk.discover().await.unwrap();
    let first = within(picker.next()).await.unwrap();
    assert!(first.is_wifi_direct() && !first.has_lan());
    selected.send(()).unwrap();
    let both = within(async {
        loop {
            if let peer_runtime::DiscoveryEvent::Upsert(d) = picker.next_event().await.unwrap()
                && d.has_lan()
                && d.is_wifi_direct()
            {
                break d;
            }
        }
    })
    .await;
    assert_eq!(both.id(), first.id());
    assert_eq!(
        both.links(),
        [
            LinkSelection::exact(PathKind::Lan, Carrier::Tcp),
            LinkSelection::exact(PathKind::DirectWifi, Carrier::Tcp),
        ]
    );
    assert!(matches!(
        sdk.connect(both).await,
        Err(peer_runtime::Error::Protocol(_))
    ));
    assert!(
        sdk.connect_via(both, LinkSelection::exact(PathKind::Lan, Carrier::Quic))
            .await
            .is_err()
    );
    assert!(
        within(sdk.connect_via(both, LinkSelection::exact(PathKind::Lan, Carrier::Tcp)))
            .await
            .is_err()
    );
    within(responder).await.unwrap();
    assert_eq!(prompts.load(Ordering::Relaxed), 1);
    assert_eq!(radio.selected.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn lan_receiver_acknowledges_before_selection_or_pairing_prompt() {
    use peer_proto::NearbyDiscovery as Packet;
    let directory = tempfile::tempdir().unwrap();
    let port = unused_port();
    let local = Loopback::new(19, None);
    let remote_ip = Ipv4Addr::new(127, 0, 0, 20);
    let remote = tokio::net::UdpSocket::bind((remote_ip, 0)).await.unwrap();
    let mut sdk = PeerSdk::lan(
        PeerRuntime::open(directory.path()).unwrap(),
        local.clone(),
        8,
    )
    .with_udp_discovery_target(SocketAddrV4::new(remote_ip, port))
    .with_pairing(|_, _, _| panic!("an unselected request must not open the pairing prompt"));
    let mut picker = sdk
        .discover_with_options(DiscoveryOptions {
            ble: false,
            udp: true,
        })
        .await
        .unwrap();
    let responder = (local.address, port);
    let nonce = [17; 16];
    let mut buffer = [0; 128];
    let server = within(async {
        loop {
            remote
                .send_to(&Packet::Probe(nonce).encode(), responder)
                .await
                .unwrap();
            if let Ok(Ok((len, _))) =
                tokio::time::timeout(Duration::from_millis(200), remote.recv_from(&mut buffer))
                    .await
            {
                match Packet::decode(&buffer[..len]).unwrap() {
                    Packet::Announce {
                        nonce: echoed, id, ..
                    }
                    | Packet::AnnounceNamed {
                        nonce: echoed, id, ..
                    } if echoed == nonce => break id,
                    _ => {}
                }
            }
        }
    })
    .await;
    let client = [23; 8];
    remote
        .send_to(
            &Packet::Connect {
                client,
                server,
                peer_hint: [7; 16],
            }
            .encode(),
            responder,
        )
        .await
        .unwrap();
    within(async {
        loop {
            let (len, _) = remote.recv_from(&mut buffer).await.unwrap();
            if Packet::decode(&buffer[..len]) == Ok(Packet::Pending { client, server }) {
                break;
            }
        }
    })
    .await;
    let incoming = within(picker.next()).await.unwrap();
    assert!(incoming.incoming() && incoming.has_lan());
    picker.stop().await.unwrap();
}

#[tokio::test]
async fn direct_authorization_waits_for_selection_and_denial_never_dials() {
    let directory = tempfile::tempdir().unwrap();
    let radio = Arc::new(Radio {
        direct: true,
        ..Radio::default()
    });
    let (approvals, mut requested) = tokio::sync::mpsc::unbounded_channel();
    let mut sdk = PeerSdk::lan(
        PeerRuntime::open(directory.path()).unwrap(),
        Loopback::new(9, None),
        8,
    )
    .with_ble_factory({
        let radio = radio.clone();
        move || Ok(radio.clone())
    })
    .with_pairing(|_, _, _| panic!("denial must precede pairing"))
    .with_wifi_direct_authorizer(move |id, role, _| {
        approvals.send((id, role)).unwrap();
        async { Err(peer_runtime::Error::Cancelled) }
    });
    let mut picker = sdk
        .discover_with_options(DiscoveryOptions {
            ble: true,
            udp: false,
        })
        .await
        .unwrap();
    let device = within(picker.next()).await.unwrap();
    assert!(device.is_wifi_direct());
    assert!(requested.is_empty());
    assert!(matches!(
        within(picker.connect(device)).await,
        Err(peer_runtime::Error::Cancelled)
    ));
    assert_eq!(
        requested.try_recv().unwrap(),
        (device.device_id(), BleRole::Central)
    );
    assert_eq!(radio.selected.load(Ordering::Acquire), 0);
    assert!(radio.stops.load(Ordering::Acquire) > 0);
}

#[tokio::test]
async fn late_incoming_offer_cannot_change_the_authorized_role() {
    use peer_platform::{
        WifiCapabilities, WirelessAttempt, WirelessDriver, WirelessImpact, WirelessLease,
        WirelessPlan,
    };
    use peer_runtime::bootstrap::WifiDirectOptions;
    struct Unused;
    impl WirelessDriver for Unused {
        fn capabilities(&self) -> WifiCapabilities {
            unreachable!()
        }
        fn preflight(&self, _: &WirelessPlan) -> io::Result<WirelessImpact> {
            unreachable!()
        }
        fn prepare(
            &self,
            _: &WirelessAttempt,
            _: &WirelessPlan,
        ) -> io::Result<Arc<dyn WirelessLease>> {
            unreachable!()
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let radio = Arc::new(Radio {
        direct: true,
        request: Some(RadioRequest::new([17, 18, 19, 20, 1, 2, 3, 4])),
        ..Radio::default()
    });
    let mut sdk = PeerSdk::lan(
        PeerRuntime::open(dir.path()).unwrap(),
        Loopback::new(8, None),
        8,
    )
    .with_ble_factory({
        let radio = radio.clone();
        move || Ok(radio.clone())
    })
    .with_pairing(|_, _, _| panic!("test dial fails before pairing"))
    .with_wifi_direct_authorizer({
        let radio = radio.clone();
        move |_, role, _| {
            assert_eq!(role, BleRole::Central);
            let radio = radio.clone();
            async move {
                let request = radio.request.as_ref().unwrap();
                request.link_ready();
                request.publish_id();
                while !request.events.lock().unwrap().is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Ok(WifiDirectOptions::new(Arc::new(Unused)))
            }
        }
    });
    let mut picker = sdk
        .discover_with_options(DiscoveryOptions {
            ble: true,
            udp: false,
        })
        .await
        .unwrap();
    let device = within(picker.next()).await.unwrap();
    assert!(within(picker.connect(device)).await.is_err());
    assert_eq!(radio.selected.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn ble_async_start_failure_is_visible_while_lan_works() {
    let directory = tempfile::tempdir().unwrap();
    let updates = Arc::new(Mutex::new(Vec::new()));
    let mut sdk = PeerSdk::lan(
        PeerRuntime::open(directory.path()).unwrap(),
        Loopback::new(20, None),
        8,
    )
    .with_ble_factory(|| {
        Ok(Arc::new(Radio {
            fail_start: true,
            ..Radio::default()
        }))
    })
    .with_udp_discovery_target(SocketAddrV4::new(
        Ipv4Addr::new(127, 0, 0, 19),
        unused_port(),
    ))
    .with_discovery_status({
        let updates = updates.clone();
        move |source, available, reason| updates.lock().unwrap().push((source, available, reason))
    });
    let mut picker = sdk.discover().await.unwrap();
    // More than one retry must not produce false recovery notifications.
    assert!(
        tokio::time::timeout(Duration::from_millis(1300), picker.next_event())
            .await
            .is_err()
    );
    sdk.stop_discovery().await.unwrap();
    let observed = updates.lock().unwrap();
    assert!(observed.contains(&("lan", true, String::new())));
    assert!(
        observed
            .iter()
            .any(|(source, ok, reason)| *source == "ble" && !ok && reason.contains("Unavailable"))
    );
    assert_eq!(observed.len(), 2);
}

#[tokio::test]
async fn permission_recovery_restarts_ble_and_old_round_selection_expires() {
    let directory = tempfile::tempdir().unwrap();
    let radio = Arc::new(Radio::default());
    let attempts = Arc::new(AtomicUsize::new(0));
    let updates = Arc::new(Mutex::new(Vec::new()));
    let mut sdk = PeerSdk::lan(
        PeerRuntime::open(directory.path()).unwrap(),
        Loopback::new(9, None),
        8,
    )
    .with_discovery_status({
        let updates = updates.clone();
        move |source, available, reason| updates.lock().unwrap().push((source, available, reason))
    })
    .with_ble_factory({
        let attempts = attempts.clone();
        move || {
            if attempts.fetch_add(1, Ordering::AcqRel) == 0 {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "mock BLE permission",
                ))
            } else {
                Ok(radio.clone())
            }
        }
    })
    .with_pairing(|_, _, _| Ok(invite()));
    let ble = DiscoveryOptions {
        ble: true,
        udp: false,
    };
    let mut picker = sdk.discover_with_options(ble).await.unwrap();
    let failure = within(picker.next()).await.unwrap_err();
    assert!(failure.to_string().contains("mock BLE permission"));
    let old = within(picker.next()).await.unwrap();
    assert_eq!(attempts.load(Ordering::Acquire), 2);
    {
        let observed = updates.lock().unwrap();
        assert_eq!(observed.len(), 2);
        assert_eq!((observed[0].0, observed[0].1), ("ble", false));
        assert!(observed[0].2.contains("mock BLE permission"));
        assert_eq!(observed[1], ("ble", true, String::new()));
    }

    sdk.stop_discovery().await.unwrap();
    let current = within(sdk.discover_with_options(ble).await.unwrap().next())
        .await
        .unwrap();
    assert_ne!(old.id().0, current.id().0);
    assert!(sdk.connect(old).await.is_err());
}

#[tokio::test]
async fn unified_picker_ignores_d1_ads_and_pcd5_responses() {
    use peer_proto::{Discovery as V5, NearbyDiscovery as Pcd6};
    use std::num::NonZeroU16;

    let remote = Ipv4Addr::new(127, 0, 0, 11);
    let udp = tokio::net::UdpSocket::bind((remote, 0)).await.unwrap();
    let port = udp.local_addr().unwrap().port();
    let responder = tokio::spawn(async move {
        let mut data = [0; 128];
        let (len, from) = udp.recv_from(&mut data).await.unwrap();
        let Pcd6::Probe(nonce) = Pcd6::decode(&data[..len]).unwrap() else {
            panic!("expected PCD6 probe");
        };
        let response = V5::Announce {
            nonce,
            port: NonZeroU16::new(5555).unwrap(),
        };
        udp.send_to(&response.encode(), from).await.unwrap();
    });
    let directory = tempfile::tempdir().unwrap();
    let radio = Arc::new(Radio {
        legacy: true,
        ..Radio::default()
    });
    let mut sdk = PeerSdk::lan(
        PeerRuntime::open(directory.path()).unwrap(),
        Loopback::new(10, None),
        8,
    )
    .with_ble_factory(move || Ok(radio.clone()))
    .with_udp_discovery_target(SocketAddrV4::new(remote, port))
    .with_pairing(|_, _, _| Ok(invite()));
    let mut picker = sdk.discover().await.unwrap();
    within(responder).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(250), picker.next())
            .await
            .is_err()
    );
    sdk.stop_discovery().await.unwrap();
}

#[tokio::test]
async fn incoming_ble_preface_joins_the_live_lan_and_ble_row_and_wins_selection() {
    use peer_proto::NearbyDiscovery as Packet;
    use std::num::NonZeroU16;

    let remote_ip = Ipv4Addr::new(127, 0, 0, 13);
    let token = [17, 18, 19, 20, 1, 2, 3, 4];
    let udp = tokio::net::UdpSocket::bind((remote_ip, 0)).await.unwrap();
    let port = udp.local_addr().unwrap().port();
    let reachable = tokio::net::TcpListener::bind((remote_ip, 0)).await.unwrap();
    let tcp_port = NonZeroU16::new(reachable.local_addr().unwrap().port()).unwrap();
    let responder = tokio::spawn(async move {
        let mut bytes = [0; 128];
        while let Ok((len, source)) = udp.recv_from(&mut bytes).await {
            match Packet::decode(&bytes[..len]) {
                Ok(Packet::Probe(nonce)) => {
                    let response = Packet::Announce {
                        nonce,
                        port: tcp_port,
                        id: token,
                        peer_hint: [9; 16],
                        pairing: true,
                    };
                    udp.send_to(&response.encode(), source).await.unwrap();
                }
                Ok(Packet::Connect { .. }) => {
                    panic!("a pending BLE request must win over the LAN offer")
                }
                _ => {}
            }
        }
    });

    let directory = tempfile::tempdir().unwrap();
    let radio = Arc::new(Radio {
        request: Some(RadioRequest::new(token)),
        ..Radio::default()
    });
    let request = radio.request.as_ref().unwrap();
    let mut sdk = PeerSdk::lan(
        PeerRuntime::open(directory.path()).unwrap(),
        Loopback::new(12, None),
        8,
    )
    .with_udp_discovery_target(SocketAddrV4::new(remote_ip, port))
    .with_ble_factory({
        let radio = radio.clone();
        move || Ok(radio.clone())
    })
    .with_pairing(|_, _, _| panic!("closing before SPAKE2 must not prompt"));

    let mut picker = sdk.discover().await.unwrap();
    let outgoing = within(async {
        let first = picker.next().await.unwrap();
        let peer_runtime::DiscoveryEvent::Upsert(both) = picker.next_event().await.unwrap() else {
            panic!("expected merged paths")
        };
        assert_eq!(both.id(), first.id());
        assert!(both.has_lan() && both.has_ble() && !both.incoming());
        both
    })
    .await;
    request.link_ready();
    assert!(
        tokio::time::timeout(Duration::from_millis(250), picker.next())
            .await
            .is_err()
    );
    request.publish_id();

    let peer_runtime::DiscoveryEvent::Upsert(incoming) = within(picker.next_event()).await.unwrap()
    else {
        panic!("expected incoming path")
    };
    assert_eq!(incoming.id(), outgoing.id());
    assert!(incoming.incoming() && incoming.has_ble() && incoming.has_lan());
    // The BLE handoff validates its LAN scope and rejects the loopback address.
    assert!(matches!(
        within(sdk.connect(outgoing)).await,
        Err(peer_runtime::Error::Protocol("invalid LAN subnet"))
    ));
    assert_eq!(radio.selected.load(Ordering::Acquire), 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(150), reachable.accept())
            .await
            .is_err()
    );
    assert!(!responder.is_finished());
    responder.abort();
}
