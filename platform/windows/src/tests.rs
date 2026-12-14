use crate::{
    Error,
    driver::{PairingKind, PairingPrompt, PairingResponse, WindowsWireless, WirelessPolicy},
    legacy_sta::{LegacyStaAssociation, LegacyStaRecovery},
    network::{Interface, Network},
    session::{Session, WfdApi},
    wire::{Fields, Frame, Kind, Tag},
};
use peer_platform::{PathKind, Socket, WifiRole, WirelessAttempt, WirelessDriver, WirelessPlan};
use std::{
    collections::VecDeque,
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
            51, 0, 0, 0, 1, 0, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 4, 3, 0, 0, 0,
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
    frequency_mhz: Option<u32>,
    behavior: Behavior,
    sta_associated: AtomicBool,
    sta_displaced: Mutex<Option<bool>>,
    sta_recovery: Option<(u8, Option<u8>)>,
    sta_observed_remote: Option<[u8; 4]>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Behavior {
    #[default]
    Basic,
    Cancel,
    LateUp,
    Pair,
    PairConfirm,
    Offered,
    MissingAep,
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
    sta_allow_disruption: Option<u64>,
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
                sta_allow_disruption: frame.number(Tag::StaAllowDisruption).ok(),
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
            Kind::StaCheck => {
                let associated = self.sta_associated.load(Ordering::Acquire);
                self.push(
                    &if associated && frame.number(Tag::StaAllowDisruption) != Ok(1) {
                        sta_disruption_denied(&frame)
                    } else {
                        reply(
                            &frame,
                            Kind::Done,
                            Fields::from([(
                                Tag::StaAssociation,
                                vec![if associated { 2 } else { 1 }],
                            )]),
                        )
                    },
                );
            }
            Kind::RecoverSta => {
                let mut fields = Fields::new();
                if let Some((outcome, changed)) = self.sta_recovery {
                    fields.insert(Tag::StaRecoveryOutcome, vec![outcome]);
                    if let Some(changed) = changed {
                        fields.insert(Tag::StaUplinkChanged, vec![changed]);
                    }
                }
                let mut event = reply(&frame, Kind::Done, fields);
                if self.sta_recovery.is_some_and(|(outcome, _)| outcome == 5) {
                    event.kind = Kind::Failed;
                    event.status = 13;
                }
                self.push(&event);
            }
            Kind::FindGc => {
                if frame.fields.contains_key(&Tag::Ssid) {
                    assert_eq!(frame.get(Tag::Ssid)?, b"DIRECT-BH-0123456789");
                    assert!(!frame.fields.contains_key(&Tag::Pass));
                    assert!(!frame.fields.contains_key(&Tag::Consent));
                    if self.behavior == Behavior::MissingAep {
                        self.push(&reply(&frame, Kind::ScanEnd, Fields::new()));
                        return Ok(());
                    }
                } else {
                    self.push(&reply(
                        &frame,
                        Kind::Found,
                        Fields::from([(Tag::Aep, b"another device".to_vec())]),
                    ));
                }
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
            Kind::JoinSta if frame.fields.contains_key(&Tag::Remote) => {
                assert_eq!(frame.get(Tag::Ssid)?, b"DIRECT-example");
                assert_eq!(frame.get(Tag::Pass)?, b"test-password");
                assert_eq!(frame.get(Tag::Remote)?, [192, 168, 49, 1]);
                assert_eq!(frame.number(Tag::FrequencyMhz)?, 5745);
                let associated = self.sta_associated.load(Ordering::Acquire);
                if associated && frame.number(Tag::StaAllowDisruption) != Ok(1) {
                    self.push(&sta_disruption_denied(&frame));
                    return Ok(());
                }
                *self.sta_displaced.lock().unwrap() = Some(associated);
                self.push(&self.sta_up(&frame, associated));
            }
            Kind::StartAp => {
                let mut event = up(&frame);
                if let Some(frequency) = self.frequency_mhz {
                    event
                        .fields
                        .insert(Tag::FrequencyMhz, frequency.to_le_bytes().to_vec());
                }
                self.push(&event);
            }
            Kind::JoinGc if self.behavior == Behavior::Offered => {
                assert_eq!(frame.get(Tag::Aep)?, b"authorized AEP");
                assert_eq!(frame.number(Tag::SystemPairing)?, 1);
                assert_eq!(frame.number(Tag::FrequencyMhz)?, 5745);
                assert!(!frame.fields.contains_key(&Tag::Pass));
                self.push(&reply(
                    &frame,
                    Kind::Progress,
                    Fields::from([(Tag::PhaseCode, vec![1])]),
                ));
                let mut event = up(&frame);
                if let Some(frequency) = self.frequency_mhz {
                    event
                        .fields
                        .insert(Tag::FrequencyMhz, frequency.to_le_bytes().to_vec());
                }
                self.push(&event);
            }
            Kind::JoinSta | Kind::JoinGc => self.push(&up(&frame)),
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
                    if original.fields.contains_key(&Tag::Remote) {
                        *self.sta_displaced.lock().unwrap() = Some(false);
                        self.push(&self.sta_up(&original, false));
                    } else {
                        self.push(&up(&original));
                    }
                    return Err(Error::status("mock cancel", 15));
                }
                self.push(&reply(&frame, Kind::Done, Fields::new()));
                let mut failed = reply(&original, Kind::Failed, Fields::new());
                failed.status = 11;
                if original.fields.contains_key(&Tag::Remote) {
                    failed.fields = sta_cleanup_fields(true);
                }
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
            Kind::Release => {
                let displaced = self.sta_displaced.lock().unwrap().take();
                self.push(&reply(
                    &frame,
                    Kind::Done,
                    displaced.map_or_else(Fields::new, sta_cleanup_fields),
                ));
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

impl MockWfd {
    fn sta_up(&self, request: &Frame, changed: bool) -> Frame {
        let mut event = up(request);
        event.fields.insert(
            Tag::Remote,
            self.sta_observed_remote
                .unwrap_or([192, 168, 49, 1])
                .to_vec(),
        );
        event.fields.insert(
            Tag::FrequencyMhz,
            self.frequency_mhz.unwrap_or(5745).to_le_bytes().to_vec(),
        );
        event
            .fields
            .insert(Tag::StaUplinkChanged, vec![u8::from(changed)]);
        event
    }
}

fn sta_disruption_denied(request: &Frame) -> Frame {
    let mut response = reply(
        request,
        Kind::Failed,
        Fields::from([
            (Tag::ErrorDomain, vec![7]),
            (Tag::ErrorValue, 4u32.to_le_bytes().to_vec()),
        ]),
    );
    response.status = 7;
    response
}

fn sta_cleanup_fields(changed: bool) -> Fields {
    Fields::from([
        (Tag::StaUplinkChanged, vec![u8::from(changed)]),
        (Tag::StaRecoveryOutcome, vec![if changed { 1 } else { 2 }]),
    ])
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
    overlapping: AtomicBool,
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

    fn check_direct_route(&self, interface: Interface, remote: Ipv4Addr) -> io::Result<()> {
        assert_eq!(interface.guid, ADAPTER);
        assert_eq!(remote, Ipv4Addr::new(192, 168, 49, 1));
        if self.overlapping.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "mock overlapping route",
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

fn offered_station() -> WirelessPlan {
    let mut plan = station();
    plan.ssid = Some(b"DIRECT-example".to_vec());
    plan.remote = Some("192.168.49.1".parse().unwrap());
    plan.frequency_mhz = Some(5745);
    plan
}

#[test]
fn strict_station_accepts_idle_without_spoofing_concurrency_or_sending_disruption_consent() {
    let api = Arc::new(MockWfd {
        modes: 9,
        ..MockWfd::default()
    });
    let network = Arc::new(MockNetwork::default());
    let radio = driver(
        api.clone(),
        network.clone(),
        &[WifiRole::LegacySta, WifiRole::P2pClient],
        true,
    )
    .with_legacy_sta_handoff(false);
    assert_eq!(radio.capabilities().roles, [WifiRole::LegacySta]);
    assert!(!radio.capabilities().can_keep_uplink);
    assert!(!radio.capabilities().can_discover_p2p);
    let check = radio.legacy_sta_preflight(&attempt(15)).unwrap();
    assert_eq!(check.association, Some(LegacyStaAssociation::Idle));
    let plan = offered_station();
    let impact = radio.preflight(&plan).unwrap();
    assert!(!impact.may_interrupt_uplink);
    assert!(impact.authorized && impact.credentials_ready);
    let lease = radio.prepare(&attempt(16), &plan).unwrap();
    assert_eq!(lease.path_kind(), PathKind::DirectWifi);
    assert_eq!(lease.role(), WifiRole::LegacySta);
    assert_eq!(lease.remote_addr(), plan.remote);
    assert_eq!(lease.operating_frequency_mhz(), plan.frequency_mhz);
    assert_eq!(radio.legacy_sta_status().uplink_changed, Some(false));
    assert_eq!(
        radio.legacy_sta_status().recovery,
        Some(LegacyStaRecovery::Pending)
    );
    assert_eq!(network.bound.lock().unwrap().len(), 2);
    for (interface, address, _) in network.bound.lock().unwrap().iter() {
        assert_eq!(interface.guid, ADAPTER);
        assert_eq!(address.ip(), lease.local_addr());
    }
    lease.close().unwrap();
    let status = radio.legacy_sta_status();
    assert_eq!(
        status.recovery,
        Some(LegacyStaRecovery::PreviouslyDisconnected)
    );
    assert_eq!(status.uplink_changed, Some(false));
    assert!(
        api.operations
            .lock()
            .unwrap()
            .iter()
            .all(|operation| operation.sta_allow_disruption.is_none())
    );
    assert!(!api.operations().contains(&Kind::Recover));
}

#[test]
fn strict_station_consent_cannot_override_host_policy_or_expand_idle_preflight() {
    for host_allows in [false, true] {
        let api = Arc::new(MockWfd {
            modes: 9,
            sta_associated: AtomicBool::new(!host_allows),
            ..MockWfd::default()
        });
        let radio = driver(
            api.clone(),
            Arc::new(MockNetwork::default()),
            &[WifiRole::LegacySta],
            host_allows,
        )
        .with_legacy_sta_handoff(true);
        let plan = offered_station();
        let impact = radio.preflight(&plan).unwrap();
        assert_eq!(impact.authorized, host_allows);
        api.sta_associated.store(true, Ordering::Release);
        let error = radio.prepare(&attempt(31), &plan).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            api.operations
                .lock()
                .unwrap()
                .iter()
                .all(|op| { op.kind != Kind::JoinSta || op.sta_allow_disruption.is_none() })
        );
    }
}

#[test]
fn strict_station_rejects_active_adapter_without_consent_and_rechecks_after_idle_preflight() {
    let api = Arc::new(MockWfd {
        modes: 9,
        ..MockWfd::default()
    });
    let radio = driver(
        api.clone(),
        Arc::new(MockNetwork::default()),
        &[WifiRole::LegacySta],
        true,
    )
    .with_legacy_sta_handoff(false);
    let plan = offered_station();
    assert!(!radio.preflight(&plan).unwrap().may_interrupt_uplink);
    api.sta_associated.store(true, Ordering::Release);
    let rejected = radio.legacy_sta_preflight(&attempt(17)).unwrap_err();
    assert_eq!(rejected.kind(), io::ErrorKind::PermissionDenied);
    let error = radio.prepare(&attempt(18), &plan).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        WindowsWireless::failure_status(&error).unwrap().native,
        Some((7, 4))
    );
    assert!(!api.operations().contains(&Kind::Release));
    assert_eq!(radio.legacy_sta_status().uplink_changed, None);

    let radio = driver(
        api.clone(),
        Arc::new(MockNetwork::default()),
        &[WifiRole::LegacySta],
        true,
    )
    .with_legacy_sta_handoff(true);
    let impact = radio.preflight(&plan).unwrap();
    assert!(impact.authorized && impact.may_interrupt_uplink && impact.credentials_ready);
    assert!(!radio.capabilities().can_keep_uplink);
    let lease = radio.prepare(&attempt(19), &plan).unwrap();
    assert_eq!(radio.legacy_sta_status().uplink_changed, Some(true));
    lease.close().unwrap();
    assert_eq!(
        radio.legacy_sta_status().recovery,
        Some(LegacyStaRecovery::Restored)
    );
    assert_eq!(
        api.operations
            .lock()
            .unwrap()
            .iter()
            .rev()
            .nth(1)
            .unwrap()
            .sta_allow_disruption,
        Some(1)
    );
}

#[test]
fn strict_station_rejects_ordinary_plans_and_old_bridges_without_joining() {
    let api = Arc::new(MockWfd {
        modes: 1,
        ..MockWfd::default()
    });
    let radio = driver(
        api.clone(),
        Arc::new(MockNetwork::default()),
        &[WifiRole::LegacySta],
        true,
    )
    .with_legacy_sta_handoff(true);
    for invalid in [
        station(),
        {
            let mut plan = offered_station();
            plan.remote = Some("169.254.1.2".parse().unwrap());
            plan
        },
        {
            let mut plan = offered_station();
            plan.frequency_mhz = None;
            plan
        },
    ] {
        assert!(radio.preflight(&invalid).is_err());
        assert!(radio.prepare(&attempt(21), &invalid).is_err());
    }
    assert_eq!(api.operations(), []);
    let error = radio.legacy_sta_preflight(&attempt(22)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    let error = radio.recover_legacy_sta(&attempt(23)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    let error = radio
        .prepare(&attempt(24), &offered_station())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert_eq!(api.operations(), [Kind::Query; 3]);
}

#[test]
fn strict_station_releases_unverified_peer_frequency_and_overlapping_route() {
    for (remote, frequency, overlapping) in [
        (Some([192, 168, 49, 2]), None, false),
        (None, Some(2437), false),
        (None, None, true),
    ] {
        let api = Arc::new(MockWfd {
            modes: 9,
            sta_observed_remote: remote,
            frequency_mhz: frequency,
            ..MockWfd::default()
        });
        let network = Arc::new(MockNetwork::default());
        network.overlapping.store(overlapping, Ordering::Release);
        let radio = driver(api.clone(), network.clone(), &[WifiRole::LegacySta], true)
            .with_legacy_sta_handoff(false);
        assert!(radio.prepare(&attempt(25), &offered_station()).is_err());
        assert_eq!(
            api.operations(),
            [Kind::Query, Kind::JoinSta, Kind::Release]
        );
        assert!(network.bound.lock().unwrap().is_empty());
        assert_eq!(
            radio.legacy_sta_status().recovery,
            Some(LegacyStaRecovery::PreviouslyDisconnected)
        );
    }
}

#[test]
fn station_control_checks_host_cancellation_before_recovery_admission() {
    let api = Arc::new(MockWfd {
        modes: 9,
        ..MockWfd::default()
    });
    let radio = driver(
        api.clone(),
        Arc::new(MockNetwork::default()),
        &[WifiRole::LegacySta],
        true,
    )
    .with_legacy_sta_handoff(false);

    let preflight = attempt(28);
    let error = radio
        .legacy_sta_preflight_with_cancel(&preflight, || true)
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(api.operations(), []);

    let recovery = attempt(29);
    let error = radio
        .recover_legacy_sta_with_cancel(&recovery, || api.operations().contains(&Kind::Query))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert!(!recovery.was_authorized());
    assert_eq!(api.operations(), [Kind::Query]);
}

#[test]
fn strict_station_reports_recovery_on_cancel_and_restart() {
    for behavior in [Behavior::Cancel, Behavior::LateUp] {
        let api = Arc::new(MockWfd {
            modes: 9,
            behavior,
            ..MockWfd::default()
        });
        let radio = Arc::new(
            driver(
                api.clone(),
                Arc::new(MockNetwork::default()),
                &[WifiRole::LegacySta],
                true,
            )
            .with_legacy_sta_handoff(true),
        );
        let attempt = attempt(26);
        let worker = thread::spawn({
            let attempt = attempt.clone();
            let radio = radio.clone();
            move || {
                radio
                    .prepare(&attempt, &offered_station())
                    .err()
                    .unwrap()
                    .kind()
            }
        });
        until(|| api.operations().contains(&Kind::JoinSta));
        attempt.cancel();
        assert_eq!(worker.join().unwrap(), io::ErrorKind::Interrupted);
        let status = radio.legacy_sta_status();
        let displaced = behavior == Behavior::Cancel;
        assert_eq!(status.uplink_changed, Some(displaced));
        assert_eq!(
            status.recovery,
            Some(if displaced {
                LegacyStaRecovery::Restored
            } else {
                LegacyStaRecovery::PreviouslyDisconnected
            })
        );
    }
    let api = Arc::new(MockWfd {
        modes: 9,
        sta_recovery: Some((5, Some(1))),
        ..MockWfd::default()
    });
    let radio = driver(
        api.clone(),
        Arc::new(MockNetwork::default()),
        &[WifiRole::LegacySta],
        true,
    )
    .with_legacy_sta_handoff(false);
    assert!(radio.recover_legacy_sta(&attempt(27)).is_err());
    let status = radio.legacy_sta_status();
    assert_eq!(status.recovery, Some(LegacyStaRecovery::RestoreFailed));
    assert_eq!(status.uplink_changed, Some(true));
    assert_eq!(api.operations(), [Kind::Query, Kind::RecoverSta]);
}

#[test]
fn go_frequency_is_native_observation_and_is_invalidated_on_loss() {
    for observed in [Some(5745), None] {
        let api = Arc::new(MockWfd {
            modes: 2,
            frequency_mhz: observed,
            ..MockWfd::default()
        });
        let network = Arc::new(MockNetwork::default());
        let provider = driver(api.clone(), network.clone(), &[WifiRole::P2pGo], true);
        let mut plan = WirelessPlan::new(WifiRole::P2pGo);
        plan.frequency_mhz = Some(5220);
        let lease = provider.prepare(&attempt(7), &plan).unwrap();
        assert_eq!(lease.operating_frequency_mhz(), observed);
        network.invalid.store(true, Ordering::Release);
        assert!(lease.tcp_socket().is_err());
        assert_eq!(lease.operating_frequency_mhz(), None);
        lease.close().unwrap();
        assert!(api.operations().contains(&Kind::Release));
    }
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
fn offered_gc_resolves_before_authorizing_and_validates_the_observed_lease() {
    struct SystemConsent;
    impl WirelessPolicy for SystemConsent {
        fn allow_uplink_change(&self, _: &WirelessPlan) -> bool {
            true
        }
        fn use_system_pairing(&self) -> bool {
            true
        }
    }
    let mut plan = WirelessPlan::new(WifiRole::P2pClient);
    plan.ssid = Some(b"DIRECT-BH-0123456789".to_vec());
    plan.passphrase = Some(b"not-for-windows-pairing".to_vec());
    plan.frequency_mhz = Some(5745);
    plan.remote = Some(Ipv4Addr::new(192, 168, 49, 1).into());

    for (behavior, frequency, explicit, expected_error) in [
        (Behavior::Offered, Some(5745), false, None),
        (Behavior::Offered, Some(5745), true, None),
        (Behavior::Offered, Some(5220), false, Some((6, 4))),
        (Behavior::Offered, None, false, Some((6, 3))),
        (Behavior::MissingAep, None, false, None),
    ] {
        let api = Arc::new(MockWfd {
            modes: 4,
            behavior,
            frequency_mhz: frequency,
            ..MockWfd::default()
        });
        let provider = WindowsWireless::new(
            api.clone(),
            Arc::new(MockNetwork::default()),
            ADAPTER,
            [WifiRole::P2pClient],
            Arc::new(SystemConsent),
        )
        .unwrap();
        plan.target = explicit.then(|| "authorized AEP".into());
        let attempt = attempt(20);
        assert!(provider.capabilities().can_keep_uplink);
        let result = provider.prepare(&attempt, &plan);
        if behavior == Behavior::MissingAep {
            assert!(result.is_err());
            assert!(!attempt.was_authorized());
            assert_eq!(api.operations(), [Kind::Query, Kind::FindGc]);
            continue;
        }
        assert!(attempt.was_authorized());
        if let Some(expected_error) = expected_error {
            let status = WindowsWireless::failure_status(&result.err().unwrap()).unwrap();
            assert_eq!(status.native, Some(expected_error));
        } else {
            let lease = result.unwrap();
            assert_eq!(lease.operating_frequency_mhz(), Some(5745));
            assert_eq!(lease.remote_addr(), plan.remote);
            lease.close().unwrap();
        }
        assert_eq!(
            api.operations(),
            [Kind::Query, Kind::FindGc, Kind::JoinGc, Kind::Release]
        );
    }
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
