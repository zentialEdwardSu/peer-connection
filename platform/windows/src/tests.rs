use crate::{
    Error,
    ble::{BleConfig, BlePoll, RadioApi, WindowsBle},
    driver::{PairingKind, PairingPrompt, PairingResponse, WindowsWireless, WirelessPolicy},
    network::{Interface, Network},
    session::{Session, WfdApi},
    wire::{Fields, Frame, Kind, Tag},
};
use peer_platform::{
    BleDriver, BleEvent, BleRole, Socket, WifiRole, WirelessAttempt, WirelessDriver, WirelessPlan,
};
use std::{
    collections::VecDeque,
    ffi::CString,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(3);
const ADAPTER: [u8; 16] = [0x11; 16];

#[derive(Default)]
struct MockRadio {
    events: Mutex<VecDeque<Record>>,
    polls: Mutex<Vec<(usize, usize, i32, thread::ThreadId)>>,
    notifications: Mutex<Vec<thread::ThreadId>>,
    started: AtomicBool,
    stopped: AtomicBool,
}

struct Record {
    kind: i32,
    peer: String,
    bytes: Vec<u8>,
}

impl RadioApi for MockRadio {
    fn configure(&self, _: &CString, _: &CString, _: u16) -> Result<(), Error> {
        Ok(())
    }
    fn start(&self, _: &[u8]) -> Result<(), Error> {
        self.started.store(true, Ordering::Release);
        Ok(())
    }
    fn update(&self, _: &[u8]) -> Result<(), Error> {
        Ok(())
    }
    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }
    fn notify(&self, _: &CString, _: &[u8]) -> Result<(), Error> {
        self.notifications
            .lock()
            .unwrap()
            .push(thread::current().id());
        Ok(())
    }

    fn poll(&self, client: &mut [u8], payload: &mut [u8], timeout: i32) -> Result<BlePoll, Error> {
        self.polls.lock().unwrap().push((
            client.len(),
            payload.len(),
            timeout,
            thread::current().id(),
        ));
        let mut queue = self.events.lock().unwrap();
        let Some(event) = queue.front() else {
            drop(queue);
            thread::sleep(Duration::from_millis(
                u64::try_from(timeout).unwrap().min(10),
            ));
            return Ok(BlePoll::Timeout);
        };
        if client.len() <= event.peer.len() || payload.len() < event.bytes.len() {
            return Ok(BlePoll::Grow(event.bytes.len().max(1)));
        }
        let event = queue.pop_front().unwrap();
        payload[..event.bytes.len()].copy_from_slice(&event.bytes);
        Ok(BlePoll::Event {
            kind: event.kind,
            peer: event.peer,
            len: event.bytes.len(),
        })
    }
}

#[test]
fn ble_retries_same_queued_record_and_reports_mtu() {
    let radio = Arc::new(MockRadio::default());
    let peer = "a".repeat(1025);
    let bytes = vec![0x41; 8500];
    radio.events.lock().unwrap().extend([
        Record {
            kind: 2,
            peer: peer.clone(),
            bytes: Vec::new(),
        },
        Record {
            kind: 1,
            peer: peer.clone(),
            bytes: bytes.clone(),
        },
        Record {
            kind: 4,
            peer: peer.clone(),
            bytes: 247u16.to_le_bytes().to_vec(),
        },
        Record {
            kind: 3,
            peer: peer.clone(),
            bytes: Vec::new(),
        },
    ]);
    let driver = WindowsBle::new(
        radio.clone(),
        true,
        BleConfig {
            service_uuid: "abc".into(),
            control_uuid: "def".into(),
            manufacturer_id: 1,
            advertisement: vec![1],
        },
        Arc::new(()),
    )
    .unwrap();
    assert_eq!(driver.roles(), vec![BleRole::Peripheral]);
    assert!(driver.start(BleRole::Central).is_err());
    driver.start(BleRole::Peripheral).unwrap();
    assert_eq!(
        driver.next_event(WAIT).unwrap(),
        Some(BleEvent::Connected(peer.clone()))
    );
    assert_eq!(
        driver.next_event(WAIT).unwrap(),
        Some(BleEvent::Data {
            peer: peer.clone(),
            bytes
        })
    );
    assert_eq!(
        driver.next_event(WAIT).unwrap(),
        Some(BleEvent::Mtu {
            peer: peer.clone(),
            mtu: 247
        })
    );
    assert_eq!(
        driver.next_event(WAIT).unwrap(),
        Some(BleEvent::Disconnected(peer))
    );
    driver.update_advertisement(&[2]).unwrap();
    driver.write("client", b"hello").unwrap();
    driver.stop().unwrap();
    assert!(radio.stopped.load(Ordering::Acquire));
    let polls = radio.polls.lock().unwrap();
    let reader = polls[0].3;
    assert_ne!(reader, thread::current().id());
    assert_eq!(*radio.notifications.lock().unwrap(), [reader]);
    assert!(polls.iter().all(|poll| poll.3 == reader));
    assert_eq!((polls[0].0, polls[0].1, polls[0].2), (512, 4096, 100));
    assert_eq!((polls[1].0, polls[1].1, polls[1].2), (1024, 4096, 0));
    assert_eq!((polls[2].0, polls[2].1, polls[2].2), (2048, 4096, 0));
    assert!(polls.iter().any(|poll| poll.1 == 8500 && poll.2 == 0));
    assert!(driver.next_event(Duration::ZERO).is_err());
}

#[test]
fn ble_stop_wakes_waiter_even_with_long_receive_timeout() {
    let radio = Arc::new(MockRadio::default());
    let driver = WindowsBle::new(
        radio,
        true,
        BleConfig {
            service_uuid: "svc".into(),
            control_uuid: "ctrl".into(),
            manufacturer_id: 1,
            advertisement: vec![1],
        },
        Arc::new(()),
    )
    .unwrap();
    driver.start(BleRole::Peripheral).unwrap();
    thread::scope(|scope| {
        let receive = scope.spawn(|| driver.next_event(Duration::from_secs(3600)));
        driver.stop().unwrap();
        assert_eq!(
            receive.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
    });
}

#[test]
fn ble_flushes_writes_and_stops_while_event_receiver_is_full() {
    let radio = Arc::new(MockRadio::default());
    radio
        .events
        .lock()
        .unwrap()
        .extend((0..100).map(|_| Record {
            kind: 1,
            peer: "client".into(),
            bytes: vec![1],
        }));
    let driver = WindowsBle::new(
        radio.clone(),
        true,
        BleConfig {
            service_uuid: "svc".into(),
            control_uuid: "ctrl".into(),
            manufacturer_id: 1,
            advertisement: vec![1],
        },
        Arc::new(()),
    )
    .unwrap();
    driver.start(BleRole::Peripheral).unwrap();
    // One pending event beyond the 64 queued ones means the worker has hit backpressure.
    until(|| radio.events.lock().unwrap().len() == 35);
    driver.write("client", b"still writable").unwrap();
    assert_eq!(
        radio.notifications.lock().unwrap()[0],
        radio.polls.lock().unwrap()[0].3
    );
    driver.stop().unwrap();
    assert!(radio.stopped.load(Ordering::Acquire));
    assert_eq!(
        driver.write("client", b"closed").unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
}

#[test]
fn wire_has_exact_header_and_rejects_invalid_tlvs() {
    let frame = Frame::request(
        Kind::StartAp,
        0x0102,
        0x0304,
        0,
        Fields::from([
            (Tag::Remaining, 500u32.to_le_bytes().to_vec()),
            (Tag::Consent, vec![1]),
        ]),
    );
    let bytes = frame.encode().unwrap();
    assert_eq!(
        &bytes[..40],
        &[
            51, 0, 0, 0, 1, 0, 1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 4, 3, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]
    );
    assert_eq!(&bytes[40..], &[6, 1, 0, 1, 15, 4, 0, 244, 1, 0, 0]);
    assert_eq!(
        Frame::decode(&bytes).unwrap().number(Tag::Remaining),
        Ok(500)
    );
    for (index, value) in [
        (0, 52),
        (4, 2),
        (6, 0),
        (10, 1),
        (40, 17),
        (41, 255),
        (43, 2),
        (44, 6),
    ] {
        let mut invalid = bytes.clone();
        invalid[index] = value;
        assert!(Frame::decode(&invalid).is_err());
    }
    assert!(Frame::decode(&bytes[..39]).is_err());
}

#[derive(Default)]
struct MockWfd {
    queue: Mutex<VecDeque<Vec<u8>>>,
    operations: Mutex<Vec<Observed>>,
    closes: AtomicUsize,
    pending: Mutex<Option<Frame>>,
    modes: u8,
    behavior: Behavior,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Behavior {
    #[default]
    Basic,
    Cancel,
    LateUp,
    Pair,
    PairConfirm,
    Fail,
    RetryRelease,
}

#[derive(Debug)]
struct Observed {
    kind: Kind,
    id: u64,
    generation: u64,
    lease: u64,
    target: Option<u64>,
    consent: Option<u64>,
}

impl MockWfd {
    fn push(&self, frame: &Frame) {
        self.queue
            .lock()
            .unwrap()
            .push_back(frame.encode().unwrap());
    }

    fn operations(&self) -> Vec<Kind> {
        self.operations
            .lock()
            .unwrap()
            .iter()
            .map(|entry| entry.kind)
            .collect()
    }
}

impl WfdApi for MockWfd {
    fn open(&self, guid: &[u8; 16]) -> Result<u64, Error> {
        assert_eq!(guid, &ADAPTER);
        Ok(17)
    }

    #[allow(clippy::too_many_lines)]
    fn submit(&self, context: u64, bytes: &[u8]) -> Result<(), Error> {
        assert_eq!(context, 17);
        let frame = Frame::decode(bytes)?;
        {
            let mut operations = self.operations.lock().unwrap();
            assert!(operations.last().is_none_or(|prior| prior.id < frame.id) || frame.id == 1);
            operations.push(Observed {
                kind: frame.kind,
                id: frame.id,
                generation: frame.generation,
                lease: frame.lease,
                target: frame.number(Tag::Target).ok(),
                consent: frame.number(Tag::Consent).ok(),
            });
        }
        match frame.kind {
            Kind::Query => {
                self.push(&Frame::request(
                    Kind::Caps,
                    frame.id,
                    frame.generation + 1,
                    0,
                    Fields::from([(Tag::Modes, vec![0; 4])]),
                ));
                self.push(&reply(
                    &frame,
                    Kind::Caps,
                    Fields::from([(Tag::Modes, vec![self.modes, 0, 0, 0])]),
                ));
            }
            Kind::FindGc => {
                self.push(&reply(
                    &frame,
                    Kind::Found,
                    Fields::from([(Tag::Aep, b"another device".to_vec())]),
                ));
                self.push(&reply(
                    &frame,
                    Kind::Found,
                    Fields::from([
                        (Tag::Aep, b"authorized AEP".to_vec()),
                        (Tag::Name, "Android \u{2603}".as_bytes().to_vec()),
                    ]),
                ));
                self.push(&reply(&frame, Kind::ScanEnd, Fields::new()));
            }
            Kind::JoinGc if matches!(self.behavior, Behavior::Pair | Behavior::PairConfirm) => {
                let ceremony = if self.behavior == Behavior::Pair {
                    3
                } else {
                    1
                };
                self.push(&reply(
                    &frame,
                    Kind::Ceremony,
                    Fields::from([
                        (Tag::Aep, b"authorized AEP".to_vec()),
                        (Tag::PairKind, vec![ceremony]),
                    ]),
                ));
                *self.pending.lock().unwrap() = Some(frame);
            }
            Kind::JoinSta | Kind::StartAp
                if matches!(self.behavior, Behavior::Cancel | Behavior::LateUp) =>
            {
                *self.pending.lock().unwrap() = Some(frame);
            }
            Kind::JoinSta if self.behavior == Behavior::Fail => {
                let mut failed = reply(
                    &frame,
                    Kind::Failed,
                    Fields::from([
                        (Tag::ErrorDomain, vec![2]),
                        (Tag::ErrorValue, 0x8000_4005u32.to_le_bytes().to_vec()),
                    ]),
                );
                failed.status = 13;
                self.push(&failed);
            }
            Kind::JoinSta | Kind::StartAp | Kind::JoinGc => self.push(&up(&frame)),
            Kind::Answer => {
                match self.behavior {
                    Behavior::Pair => assert_eq!(frame.get(Tag::Pin)?, b"1234"),
                    Behavior::PairConfirm => assert!(!frame.fields.contains_key(&Tag::Pin)),
                    _ => panic!("unexpected pairing response"),
                }
                self.push(&reply(&frame, Kind::Done, Fields::new()));
                let original = self.pending.lock().unwrap().take().unwrap();
                assert_eq!(frame.number(Tag::Target)?, original.id);
                self.push(&up(&original));
            }
            Kind::Cancel => {
                let original = self.pending.lock().unwrap().take().unwrap();
                assert_eq!(frame.number(Tag::Target)?, original.id);
                if self.behavior == Behavior::LateUp {
                    self.push(&up(&original));
                    return Err(Error::status("mock cancel", 15));
                }
                self.push(&reply(&frame, Kind::Done, Fields::new()));
                let mut failed = reply(&original, Kind::Failed, Fields::new());
                failed.status = 11;
                self.push(&failed);
            }
            Kind::Release
                if self.behavior == Behavior::RetryRelease
                    && self
                        .operations()
                        .iter()
                        .filter(|&&kind| kind == Kind::Release)
                        .count()
                        == 1 =>
            {
                return Err(Error::status("mock release backpressure", 21));
            }
            _ => self.push(&reply(&frame, Kind::Done, Fields::new())),
        }
        Ok(())
    }

    fn poll(&self, context: u64, timeout: u32) -> Result<Option<Vec<u8>>, Error> {
        assert_eq!(context, 17);
        let next = self.queue.lock().unwrap().pop_front();
        if next.is_none() {
            thread::sleep(Duration::from_millis(u64::from(timeout.min(5))));
        }
        Ok(next)
    }

    fn close(&self, context: u64) -> Result<(), Error> {
        assert_eq!(context, 17);
        self.closes.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

fn reply(request: &Frame, kind: Kind, fields: Fields) -> Frame {
    Frame::request(kind, request.id, request.generation, request.lease, fields)
}

fn up(request: &Frame) -> Frame {
    let mut fields = Fields::from([
        (Tag::Guid, ADAPTER.to_vec()),
        (Tag::Luid, 17u64.to_le_bytes().to_vec()),
        (Tag::IfIndex, 23u32.to_le_bytes().to_vec()),
        (Tag::Local, vec![192, 168, 49, 42]),
    ]);
    match request.kind {
        Kind::StartAp => {
            fields.insert(Tag::Ssid, b"DIRECT-example".to_vec());
            fields.insert(Tag::Pass, b"some-password".to_vec());
        }
        Kind::JoinGc => {
            fields.insert(Tag::Remote, vec![192, 168, 49, 1]);
        }
        _ => {}
    }
    Frame::request(Kind::Up, request.id, request.generation, request.id, fields)
}

#[derive(Default)]
struct MockNetwork {
    invalid: AtomicBool,
    bound: Mutex<Vec<(Interface, SocketAddr, bool)>>,
}

impl Network for MockNetwork {
    fn check(&self, interface: Interface) -> io::Result<()> {
        assert_eq!(interface.index, 23);
        assert_eq!(interface.luid, 17);
        assert_eq!(interface.guid, ADAPTER);
        if self.invalid.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "mock address lost",
            ));
        }
        Ok(())
    }

    fn bind(&self, interface: Interface, addr: SocketAddr, stream: bool) -> io::Result<Socket> {
        self.bound.lock().unwrap().push((interface, addr, stream));
        let local = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), addr.port());
        if stream {
            // OS socket factories themselves are exercised separately with a real NIC.
            let listener = std::net::TcpListener::bind(local)?;
            Ok(listener.into())
        } else {
            Ok(std::net::UdpSocket::bind(local)?.into())
        }
    }
}

struct Policy {
    consent: bool,
    pair: bool,
}

impl WirelessPolicy for Policy {
    fn allow_uplink_change(&self, _: &WirelessPlan) -> bool {
        self.consent
    }

    fn pair(&self, prompt: PairingPrompt<'_>) -> PairingResponse {
        assert_eq!(prompt.endpoint, "authorized AEP");
        assert!(prompt.displayed_pin.is_none());
        assert!(!prompt.remaining.is_zero());
        match (self.pair, prompt.kind) {
            (true, PairingKind::Confirm) => PairingResponse::Accept,
            (true, PairingKind::ProvidePin) => PairingResponse::ProvidePin("1234".into()),
            _ => PairingResponse::Reject,
        }
    }
}

fn driver(
    api: Arc<MockWfd>,
    network: Arc<MockNetwork>,
    roles: &[WifiRole],
    consent: bool,
) -> WindowsWireless {
    WindowsWireless::new(
        api,
        network,
        ADAPTER,
        roles.iter().copied(),
        Arc::new(Policy {
            consent,
            pair: true,
        }),
    )
    .unwrap()
}

fn attempt(generation: u64) -> WirelessAttempt {
    WirelessAttempt::new(90, generation, Instant::now() + WAIT)
}

fn station() -> WirelessPlan {
    let mut plan = WirelessPlan::new(WifiRole::LegacySta);
    plan.ssid = Some(b"test-network".to_vec());
    plan.passphrase = Some(b"test-password".to_vec());
    plan
}

#[test]
fn wireless_modes_are_host_allowlisted_and_query_filters_hardware() {
    let api = Arc::new(MockWfd {
        modes: 2,
        ..MockWfd::default()
    });
    let provider = driver(
        api.clone(),
        Arc::new(MockNetwork::default()),
        &[WifiRole::LegacySta],
        true,
    );
    assert_eq!(provider.capabilities().roles, vec![WifiRole::LegacySta]);
    let denied = provider
        .prepare(&attempt(1), &WirelessPlan::new(WifiRole::SoftAp))
        .err()
        .unwrap();
    assert_eq!(denied.kind(), io::ErrorKind::Unsupported);
    assert_eq!(api.operations(), []);
    assert!(provider.preflight(&station()).unwrap().credentials_ready);
    let unsupported = provider.prepare(&attempt(2), &station()).err().unwrap();
    assert_eq!(unsupported.kind(), io::ErrorKind::Unsupported);
    assert_eq!(api.operations(), [Kind::Recover, Kind::Query]);
    assert_eq!(api.closes.load(Ordering::Acquire), 1);
}

#[test]
fn sta_lease_binds_data_plane_and_release_precedes_next_recovery() {
    let api = Arc::new(MockWfd {
        modes: 1,
        behavior: Behavior::RetryRelease,
        ..MockWfd::default()
    });
    let net = Arc::new(MockNetwork::default());
    let provider = driver(api.clone(), net.clone(), &[WifiRole::LegacySta], true);
    let lease = provider.prepare(&attempt(1), &station()).unwrap();
    assert!(lease.lease_id().is_some());
    assert_eq!(lease.interface_index(), 23);
    assert_eq!(
        lease.local_addr(),
        IpAddr::V4(Ipv4Addr::new(192, 168, 49, 42))
    );
    assert!(lease.udp_socket(0).is_ok());
    assert_eq!(net.bound.lock().unwrap()[0].1.ip(), lease.local_addr());
    assert!(provider.prepare(&attempt(2), &station()).is_err()); // active lease
    net.invalid.store(true, Ordering::Release);
    assert_eq!(
        lease.udp_socket(0).unwrap_err().kind(),
        io::ErrorKind::AddrNotAvailable
    );
    assert!(lease.loss().is_lost());
    lease.close().unwrap();
    lease.close().unwrap();
    net.invalid.store(false, Ordering::Release);
    let later_lease = provider.prepare(&attempt(3), &station()).unwrap();
    assert_eq!(
        api.operations(),
        [
            Kind::Recover,
            Kind::Query,
            Kind::JoinSta,
            Kind::Release,
            Kind::Release,
            Kind::Recover,
            Kind::Query,
            Kind::JoinSta,
        ]
    );
    let requests = api.operations.lock().unwrap();
    assert_eq!(requests[3].lease, requests[2].id);
    assert_eq!(requests[3].generation, requests[2].generation);
    assert_eq!(requests[2].consent, Some(1));
    assert!(!later_lease.loss().is_lost());
}

#[test]
fn lease_keeps_native_context_open_after_wireless_driver_drops() {
    let api = Arc::new(MockWfd {
        modes: 1,
        ..MockWfd::default()
    });
    let network = Arc::new(MockNetwork::default());
    let provider = driver(api.clone(), network.clone(), &[WifiRole::LegacySta], true);
    let lease = provider.prepare(&attempt(1), &station()).unwrap();
    drop(provider);

    assert_eq!(api.closes.load(Ordering::Acquire), 0);
    assert!(!lease.is_lost());
    lease.udp_socket(0).unwrap();
    assert_eq!(network.bound.lock().unwrap()[0].1.ip(), lease.local_addr());
    lease.close().unwrap();
    assert!(lease.is_lost());
    assert_eq!(
        api.operations(),
        [Kind::Recover, Kind::Query, Kind::JoinSta, Kind::Release]
    );
    assert_eq!(api.closes.load(Ordering::Acquire), 1);
    drop(lease);
    assert_eq!(api.closes.load(Ordering::Acquire), 1);
}

#[test]
fn soft_ap_credentials_are_lease_scoped_and_loss_is_correlated() {
    let api = Arc::new(MockWfd {
        modes: 2,
        ..MockWfd::default()
    });
    let provider = driver(
        api.clone(),
        Arc::new(MockNetwork::default()),
        &[WifiRole::SoftAp],
        true,
    );
    let lease = provider
        .prepare(&attempt(7), &WirelessPlan::new(WifiRole::SoftAp))
        .unwrap();
    assert_eq!(lease.credentials().unwrap().ssid, b"DIRECT-example");
    let id = api.operations.lock().unwrap().last().unwrap().id;
    for generation in [6, 7] {
        let mut loss = Frame::request(Kind::Lost, id, generation, id, Fields::new());
        loss.status = 20;
        api.push(&loss);
        if generation == 6 {
            thread::sleep(Duration::from_millis(30));
            assert!(!lease.loss().is_lost());
        }
    }
    until(|| lease.loss().is_lost());
    assert!(lease.credentials().is_none());
    assert!(lease.udp_socket(0).is_err());
    lease.close().unwrap();
}

#[test]
fn autonomous_go_uses_its_own_interface_and_returns_group_credentials() {
    let api = Arc::new(MockWfd {
        modes: 2,
        ..MockWfd::default()
    });
    let provider = driver(
        api.clone(),
        Arc::new(MockNetwork::default()),
        &[WifiRole::P2pGo],
        true,
    );
    let plan = WirelessPlan::new(WifiRole::P2pGo);
    assert!(!provider.preflight(&plan).unwrap().may_interrupt_uplink);
    let lease = provider.prepare(&attempt(1), &plan).unwrap();
    assert_eq!(lease.role(), WifiRole::P2pGo);
    assert_eq!(lease.credentials().unwrap().ssid, b"DIRECT-example");
    lease.close().unwrap();
    assert_eq!(
        api.operations(),
        [Kind::Query, Kind::StartAp, Kind::Release]
    );
}

#[test]
fn gc_pairs_only_authorized_endpoint_and_checks_authenticated_remote() {
    let api = Arc::new(MockWfd {
        modes: 4,
        behavior: Behavior::Pair,
        ..MockWfd::default()
    });
    let provider = driver(
        api.clone(),
        Arc::new(MockNetwork::default()),
        &[WifiRole::P2pClient],
        true,
    );
    let mut plan = WirelessPlan::new(WifiRole::P2pClient);
    plan.target = Some("authorized AEP".into());
    plan.remote = Some(Ipv4Addr::new(192, 168, 49, 2).into());
    let error = provider.prepare(&attempt(1), &plan).err().unwrap();
    assert!(error.to_string().contains("authenticated address"));
    let status = WindowsWireless::failure_status(&error).unwrap();
    assert_eq!(status.code, 3);
    assert_eq!(status.native, None);
    assert_eq!(
        api.operations(),
        [Kind::Query, Kind::JoinGc, Kind::Answer, Kind::Release]
    );
    assert_eq!(api.closes.load(Ordering::Acquire), 1);
    let operations = api.operations.lock().unwrap();
    assert_eq!(operations[2].target, Some(operations[1].id));
    assert_eq!(operations[2].consent, Some(1));
}

#[test]
fn gc_confirmation_acquires_lease_for_authenticated_peer() {
    let api = Arc::new(MockWfd {
        modes: 4,
        behavior: Behavior::PairConfirm,
        ..MockWfd::default()
    });
    let provider = driver(
        api.clone(),
        Arc::new(MockNetwork::default()),
        &[WifiRole::P2pClient],
        true,
    );
    let mut plan = WirelessPlan::new(WifiRole::P2pClient);
    plan.target = Some("authorized AEP".into());
    let lease = provider.prepare(&attempt(20), &plan).unwrap();
    assert!(!lease.loss().is_lost());
    assert_eq!(
        lease.remote_addr(),
        Some(Ipv4Addr::new(192, 168, 49, 1).into())
    );
    let operations = api.operations.lock().unwrap();
    assert_eq!(operations[2].kind, Kind::Answer);
    assert_eq!(operations[2].consent, Some(1));
    assert_eq!(operations[2].target, lease.lease_id());
    drop(operations);
    lease.close().unwrap();
}

#[test]
fn gc_discovery_and_reconnect_skip_station_recovery() {
    let api = Arc::new(MockWfd {
        modes: 4,
        ..MockWfd::default()
    });
    let provider = driver(
        api.clone(),
        Arc::new(MockNetwork::default()),
        &[WifiRole::P2pClient],
        true,
    );
    let devices = provider.discover_p2p(&attempt(1)).unwrap();
    let device = devices
        .iter()
        .find(|device| device.name == "Android \u{2603}")
        .unwrap();
    let mut plan = WirelessPlan::new(WifiRole::P2pClient);
    plan.target = Some(device.endpoint.clone());
    assert!(!provider.preflight(&plan).unwrap().may_interrupt_uplink);
    for generation in [2, 3] {
        let lease = provider.prepare(&attempt(generation), &plan).unwrap();
        assert_eq!(
            lease.remote_addr(),
            Some(Ipv4Addr::new(192, 168, 49, 1).into())
        );
        lease.close().unwrap();
    }
    assert_eq!(
        api.operations(),
        [
            Kind::Query,
            Kind::FindGc,
            Kind::Query,
            Kind::JoinGc,
            Kind::Release,
            Kind::Query,
            Kind::JoinGc,
            Kind::Release,
        ],
    );
}

#[test]
fn cancellation_targets_exact_request_and_releases_late_up() {
    for behavior in [Behavior::Cancel, Behavior::LateUp] {
        let api = Arc::new(MockWfd {
            modes: 1,
            behavior,
            ..MockWfd::default()
        });
        let provider = driver(
            api.clone(),
            Arc::new(MockNetwork::default()),
            &[WifiRole::LegacySta],
            true,
        );
        let operation = attempt(99);
        let source = operation.clone();
        let result = thread::scope(|scope| {
            let run = scope.spawn(|| provider.prepare(&operation, &station()));
            until(|| api.operations().contains(&Kind::JoinSta));
            source.cancel();
            run.join().unwrap()
        });
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::Interrupted);
        let requests = api.operations.lock().unwrap();
        assert_eq!(requests[3].kind, Kind::Cancel);
        assert_eq!(requests[3].target, Some(requests[2].id));
        assert_eq!(requests[3].generation, 99);
        if behavior == Behavior::LateUp {
            assert_eq!(requests[4].kind, Kind::Release);
            assert_eq!(requests[4].lease, requests[2].id);
        }
        assert_eq!(api.closes.load(Ordering::Acquire), 1);
    }
}

#[test]
fn direct_session_reports_native_error_domain_and_value() {
    let api = Arc::new(MockWfd {
        modes: 1,
        behavior: Behavior::Fail,
        ..MockWfd::default()
    });
    let connection = Session::open(api, &ADAPTER).unwrap();
    let fields = Fields::from([
        (Tag::Ssid, b"ssid".to_vec()),
        (Tag::Pass, b"test-password".to_vec()),
        (Tag::Consent, vec![1]),
        (Tag::Remaining, 200u32.to_le_bytes().to_vec()),
    ]);
    let error = connection
        .request(Kind::JoinSta, 1, fields, &|| Ok(()), |_, _| Ok(()))
        .err()
        .unwrap();
    assert!(matches!(
        error,
        Error::Status {
            code: 13,
            native: Some((2, 0x8000_4005)),
            ..
        }
    ));
}

fn until(condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(
            start.elapsed() < WAIT,
            "timed out waiting for mock callback"
        );
        thread::sleep(Duration::from_millis(5));
    }
}
