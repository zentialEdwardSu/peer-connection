use crate::{
    Error,
    driver::{
        Operation, PairingKind, PairingPrompt, PairingResponse, WindowsWireless, WirelessPolicy,
    },
    legacy_sta::{LegacyStaAssociation, LegacyStaRecovery, StaStatus},
    network::{Interface, Network},
    wfd::{Adapter, Buffer, Fields, WfdApi},
};
use peer_platform::{PathKind, Socket, WifiRole, WirelessAttempt, WirelessDriver, WirelessPlan};
use std::{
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
const ENDPOINT: &str = "authorized AEP";
const SSID: &[u8] = b"DIRECT-example";
const PASSWORD: &[u8] = b"test-password";
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 168, 49, 42);
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 168, 49, 1);
const FREQUENCY: u32 = 5745;

#[test]
fn native_error_preserves_operation_and_detail_when_converted_to_io() {
    let error = io::Error::from(Error::Native {
        operation: "load WFD DLL",
        detail: "missing export".into(),
    });
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(error.to_string(), "load WFD DLL: missing export");
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Call {
    Capabilities,
    Recover,
    RecoverSta,
    StaCheck(bool),
    Scan,
    Start(WifiRole, bool),
    Release,
    AbortSta,
}

#[derive(Default)]
enum Start {
    #[default]
    Ready,
    Cancel(bool),
    Pair {
        kind: u32,
        endpoint: &'static str,
    },
    Fail,
}

#[derive(Default)]
struct Mock {
    calls: Mutex<Vec<Call>>,
    opens: AtomicUsize,
    drops: AtomicUsize,
    abandoned: AtomicUsize,
    start_waiting: AtomicBool,
    unhealthy: AtomicBool,
    release_busy: AtomicBool,
    sta_associated: AtomicBool,
    modes: u32,
    frequency: u32,
    remote: Option<Ipv4Addr>,
    omit_uplink_evidence: bool,
    wrong_credentials: bool,
    resolve: Option<&'static str>,
    start: Start,
    recovery_fails: bool,
}

impl Mock {
    fn new(modes: u32) -> Self {
        Self {
            modes,
            resolve: Some(ENDPOINT),
            ..Self::default()
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn record(&self, call: Call) {
        self.calls.lock().unwrap().push(call);
    }
}

struct Radio<'a> {
    mock: &'a Mock,
    sta: &'a StaStatus,
    active: bool,
    displaced: Option<bool>,
}

impl WfdApi for Mock {
    fn open<'a>(
        &'a self,
        guid: &[u8; 16],
        sta: &'a StaStatus,
    ) -> Result<Box<dyn Adapter + 'a>, Error> {
        assert_eq!(guid, &ADAPTER);
        self.opens.fetch_add(1, Ordering::AcqRel);
        Ok(Box::new(Radio {
            mock: self,
            sta,
            active: false,
            displaced: None,
        }))
    }
}

impl Drop for Radio<'_> {
    fn drop(&mut self) {
        if self.active {
            self.mock.abandoned.fetch_add(1, Ordering::AcqRel);
        }
        self.mock.drops.fetch_add(1, Ordering::AcqRel);
    }
}

impl Radio<'_> {
    fn complete_sta_cleanup(&mut self) {
        if let Some(changed) = self.displaced.take() {
            self.sta.observe(&Fields {
                sta_uplink_changed: u32::from(changed) + 1,
                sta_recovery_outcome: if changed { 1 } else { 2 },
                ..Fields::default()
            });
        }
    }
}

impl Adapter for Radio<'_> {
    fn capabilities(&mut self) -> Result<u32, Error> {
        self.mock.record(Call::Capabilities);
        Ok(self.mock.modes)
    }

    fn recover(&mut self) -> Result<(), Error> {
        self.mock.record(Call::Recover);
        Ok(())
    }

    fn recover_sta(&mut self) -> Result<(), Error> {
        self.mock.record(Call::RecoverSta);
        let failed = self.mock.recovery_fails;
        self.sta.observe(&Fields {
            sta_recovery_outcome: if failed { 5 } else { 1 },
            sta_uplink_changed: 2,
            ..Fields::default()
        });
        if failed {
            Err(Error::status("mock recover", 13))
        } else {
            Ok(())
        }
    }

    fn sta_check(&mut self, allow_disruption: bool) -> Result<(), Error> {
        self.mock.record(Call::StaCheck(allow_disruption));
        let associated = self.mock.sta_associated.load(Ordering::Acquire);
        if associated && !allow_disruption {
            return Err(disruption_denied());
        }
        self.sta.observe(&Fields {
            sta_association: if associated { 2 } else { 1 },
            ..Fields::default()
        });
        Ok(())
    }

    fn scan(&mut self, input: &Fields, op: &mut Operation<'_>) -> Result<(), Error> {
        self.mock.record(Call::Scan);
        op.check()?;
        assert!((1..=60_000).contains(&input.remaining_ms));
        assert!(input.pass.is_empty());
        assert_eq!(input.consent, 0);
        if input.ssid.is_empty() {
            op.found(&Fields {
                aep: Buffer::new(b"another device")?,
                ..Fields::default()
            })?;
        } else {
            assert_eq!(input.ssid.bytes()?, SSID);
        }
        if let Some(endpoint) = self.mock.resolve {
            op.found(&Fields {
                aep: Buffer::new(endpoint.as_bytes())?,
                name: Buffer::new("Android \u{2603}".as_bytes())?,
                ..Fields::default()
            })?;
        }
        Ok(())
    }

    fn start(
        &mut self,
        role: WifiRole,
        input: &Fields,
        op: &mut Operation<'_>,
    ) -> Result<Fields, Error> {
        let allow_disruption = input.sta_allow_disruption == 1;
        self.mock.record(Call::Start(role, allow_disruption));
        op.check()?;
        assert_eq!(input.consent, 1);
        assert!((1..=60_000).contains(&input.remaining_ms));
        let strict = role == WifiRole::LegacySta && !input.remote.is_empty();
        if strict {
            assert_eq!(input.ssid.bytes()?, SSID);
            assert_eq!(input.pass.bytes()?, PASSWORD);
            assert_eq!(input.remote.bytes()?, REMOTE.octets());
            assert_eq!(input.frequency_mhz, FREQUENCY);
            let associated = self.mock.sta_associated.load(Ordering::Acquire);
            if associated && !allow_disruption {
                return Err(disruption_denied());
            }
            self.displaced = Some(associated);
        }
        if role == WifiRole::P2pClient {
            assert_eq!(input.aep.text()?, ENDPOINT);
            if !input.ssid.is_empty() {
                assert_eq!(input.ssid.bytes()?, SSID);
                assert!(input.pass.is_empty());
                assert_eq!(input.system_pairing, 1);
                assert_eq!(input.frequency_mhz, FREQUENCY);
            }
        }
        match self.mock.start {
            Start::Ready => {}
            Start::Cancel(late) => {
                self.mock.start_waiting.store(true, Ordering::Release);
                until(|| op.check().is_err());
                if !late {
                    op.check()?;
                }
            }
            Start::Pair { kind, endpoint } => {
                let pin = op.pair(&Fields {
                    pair_kind: kind,
                    aep: Buffer::new(endpoint.as_bytes())?,
                    pin: Buffer::new(if kind == 2 { b"4321" } else { b"" })?,
                    ..Fields::default()
                })?;
                let expected: &[u8] = if kind == 3 { b"1234" } else { b"" };
                assert_eq!(pin.bytes()?, expected);
            }
            Start::Fail => {
                return Err(Error::Status {
                    operation: "mock start",
                    code: 13,
                    native: Some((2, 0x8000_4005)),
                });
            }
        }
        self.active = true;
        let mut fields = Fields {
            guid: ADAPTER,
            luid: 17,
            if_index: 23,
            local: Buffer::new(&LOCAL.octets())?,
            frequency_mhz: self.mock.frequency,
            ..Fields::default()
        };
        if strict || role == WifiRole::P2pClient {
            fields.remote = Buffer::new(&self.mock.remote.unwrap_or(REMOTE).octets())?;
        }
        if matches!(role, WifiRole::P2pGo | WifiRole::SoftAp) {
            fields.ssid = Buffer::new(SSID)?;
            if !self.mock.wrong_credentials {
                fields.pass = Buffer::new(PASSWORD)?;
            }
        }
        if let Some(changed) = self.displaced.filter(|_| !self.mock.omit_uplink_evidence) {
            fields.sta_uplink_changed = u32::from(changed) + 1;
            fields.sta_recovery_outcome = 4;
            self.sta.observe(&fields);
        }
        Ok(fields)
    }

    fn refresh(&mut self) -> Result<(), Error> {
        assert!(self.active);
        if self.mock.unhealthy.load(Ordering::Acquire) {
            Err(Error::status("mock loss", 20))
        } else {
            Ok(())
        }
    }

    fn release(&mut self) -> Result<(), Error> {
        self.mock.record(Call::Release);
        if self.mock.release_busy.swap(false, Ordering::AcqRel) {
            return Err(Error::status("mock release busy", 21));
        }
        self.complete_sta_cleanup();
        self.active = false;
        Ok(())
    }

    fn abort_sta(&mut self) -> Result<(), Error> {
        self.mock.record(Call::AbortSta);
        self.complete_sta_cleanup();
        Ok(())
    }
}

fn disruption_denied() -> Error {
    Error::Status {
        operation: "mock uplink consent",
        code: 7,
        native: Some((7, 4)),
    }
}

#[derive(Default)]
struct MockNetwork {
    invalid: AtomicBool,
    overlapping: bool,
    bound: Mutex<Vec<(SocketAddr, bool)>>,
}

impl Network for MockNetwork {
    fn check(&self, interface: Interface) -> io::Result<()> {
        assert_eq!(interface.index, 23);
        assert_eq!(interface.luid, 17);
        assert_eq!(interface.guid, ADAPTER);
        if self.invalid.load(Ordering::Acquire) {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        Ok(())
    }

    fn check_direct_route(&self, interface: Interface, remote: Ipv4Addr) -> io::Result<()> {
        assert_eq!(interface.guid, ADAPTER);
        assert_eq!(remote, REMOTE);
        if self.overlapping {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        Ok(())
    }

    fn bind(&self, interface: Interface, addr: SocketAddr, stream: bool) -> io::Result<Socket> {
        assert_eq!(interface.guid, ADAPTER);
        self.bound.lock().unwrap().push((addr, stream));
        let loopback = (Ipv4Addr::LOCALHOST, addr.port());
        if stream {
            Ok(std::net::TcpListener::bind(loopback)?.into())
        } else {
            Ok(std::net::UdpSocket::bind(loopback)?.into())
        }
    }
}

#[derive(Clone, Copy)]
struct Policy {
    allow: bool,
    system: bool,
    pin: &'static str,
}

const CONSENT: Policy = Policy {
    allow: true,
    system: false,
    pin: "1234",
};

impl WirelessPolicy for Policy {
    fn allow_uplink_change(&self, _: &WirelessPlan) -> bool {
        self.allow
    }

    fn use_system_pairing(&self) -> bool {
        self.system
    }

    fn pair(&self, prompt: PairingPrompt<'_>) -> PairingResponse {
        assert_eq!(prompt.endpoint, ENDPOINT);
        assert!(!prompt.remaining.is_zero());
        match prompt.kind {
            PairingKind::Confirm => {
                assert_eq!(prompt.displayed_pin, None);
                PairingResponse::Accept
            }
            PairingKind::DisplayPin => {
                assert_eq!(prompt.displayed_pin, Some("4321"));
                PairingResponse::Accept
            }
            PairingKind::ProvidePin => {
                assert_eq!(prompt.displayed_pin, None);
                PairingResponse::ProvidePin(self.pin.into())
            }
        }
    }
}

fn driver(
    api: &Arc<Mock>,
    network: &Arc<MockNetwork>,
    roles: &[WifiRole],
    policy: Policy,
) -> WindowsWireless {
    WindowsWireless::new(
        api.clone(),
        network.clone(),
        ADAPTER,
        roles.iter().copied(),
        Arc::new(policy),
    )
    .unwrap()
}

fn attempt(id: u64) -> WirelessAttempt {
    WirelessAttempt::new(id, 1, Instant::now() + WAIT)
}

fn station() -> WirelessPlan {
    let mut plan = WirelessPlan::new(WifiRole::LegacySta);
    plan.ssid = Some(SSID.to_vec());
    plan.passphrase = Some(PASSWORD.to_vec());
    plan
}

fn offered(role: WifiRole) -> WirelessPlan {
    let mut plan = station();
    plan.role = role;
    plan.remote = Some(REMOTE.into());
    plan.frequency_mhz = Some(FREQUENCY);
    plan
}

fn selected_gc() -> WirelessPlan {
    let mut plan = WirelessPlan::new(WifiRole::P2pClient);
    plan.target = Some(ENDPOINT.into());
    plan
}

fn until(condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < WAIT, "timed out waiting for mock adapter");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn abi_buffers_check_length_and_embedded_nul() {
    assert_eq!(Buffer::<4>::new(b"abcd").unwrap().bytes().unwrap(), b"abcd");
    assert!(Buffer::<4>::new(b"abcde").is_err());
    assert!(Buffer::<4>::new(b"a\0b").unwrap().text().is_err());
}

#[test]
fn host_modes_consent_and_native_capabilities_gate_preparation() {
    let api = Arc::new(Mock::new(2));
    let network = Arc::default();
    let radio = driver(&api, &network, &[WifiRole::LegacySta], CONSENT);
    assert_eq!(radio.capabilities().roles, [WifiRole::LegacySta]);
    assert!(
        radio
            .prepare(&attempt(1), &WirelessPlan::new(WifiRole::SoftAp))
            .is_err()
    );
    let denied = driver(
        &api,
        &network,
        &[WifiRole::LegacySta],
        Policy {
            allow: false,
            ..CONSENT
        },
    );
    assert!(!denied.preflight(&station()).unwrap().authorized);
    assert_eq!(
        denied
            .prepare(&attempt(2), &station())
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(api.opens.load(Ordering::Acquire), 0);
    assert_eq!(
        radio.prepare(&attempt(3), &station()).err().unwrap().kind(),
        io::ErrorKind::Unsupported
    );
    assert_eq!(api.calls(), [Call::Recover, Call::Capabilities]);
    assert_eq!(api.drops.load(Ordering::Acquire), 1);
}

#[test]
fn strict_station_does_not_widen_idle_preflight_or_override_host_policy() {
    for host_consent in [false, true] {
        let api = Arc::new(Mock {
            frequency: FREQUENCY,
            ..Mock::new(9)
        });
        let network = Arc::default();
        let radio = driver(
            &api,
            &network,
            &[WifiRole::LegacySta, WifiRole::P2pClient],
            Policy {
                allow: host_consent,
                ..CONSENT
            },
        )
        .with_legacy_sta_handoff(true);
        let plan = offered(WifiRole::LegacySta);
        let caps = radio.capabilities();
        assert_eq!(caps.roles, [WifiRole::LegacySta]);
        assert!(!caps.can_keep_uplink && !caps.can_discover_p2p);
        api.sta_associated.store(!host_consent, Ordering::Release);
        let preflight = radio.preflight(&plan).unwrap();
        assert_eq!(preflight.authorized, host_consent);
        assert_eq!(preflight.may_interrupt_uplink, !host_consent);
        api.sta_associated.store(true, Ordering::Release);
        let error = radio.prepare(&attempt(1), &plan).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            WindowsWireless::failure_status(&error).unwrap().native,
            Some((7, 4))
        );
        assert!(
            api.calls()
                .contains(&Call::Start(WifiRole::LegacySta, false))
        );
        assert!(!api.calls().contains(&Call::Release));
        assert!(network.bound.lock().unwrap().is_empty());
        let no_disruption =
            driver(&api, &network, &[WifiRole::LegacySta], CONSENT).with_legacy_sta_handoff(false);
        assert_eq!(
            no_disruption
                .legacy_sta_preflight(&attempt(2))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(api.calls().last(), Some(&Call::StaCheck(false)));
    }
}

#[test]
fn strict_station_verifies_interface_and_restores_the_observed_association() {
    for associated in [false, true] {
        let api = Arc::new(Mock {
            frequency: FREQUENCY,
            sta_associated: AtomicBool::new(associated),
            ..Mock::new(9)
        });
        let network = Arc::default();
        let radio = driver(&api, &network, &[WifiRole::LegacySta], CONSENT)
            .with_legacy_sta_handoff(associated);
        let plan = offered(WifiRole::LegacySta);
        let check = radio.legacy_sta_preflight(&attempt(1)).unwrap();
        assert_eq!(
            check.association,
            Some(if associated {
                LegacyStaAssociation::AssociatedRecoverable
            } else {
                LegacyStaAssociation::Idle
            })
        );
        let lease = radio.prepare(&attempt(2), &plan).unwrap();
        assert_eq!(lease.path_kind(), PathKind::DirectWifi);
        assert_eq!(lease.role(), WifiRole::LegacySta);
        assert_eq!(lease.lease_id(), Some(2));
        assert_eq!(lease.remote_addr(), plan.remote);
        assert_eq!(lease.operating_frequency_mhz(), Some(FREQUENCY));
        assert_eq!(radio.legacy_sta_status().uplink_changed, Some(associated));
        assert_eq!(
            radio.legacy_sta_status().recovery,
            Some(LegacyStaRecovery::Pending)
        );
        assert_eq!(
            *network.bound.lock().unwrap(),
            [
                (SocketAddr::new(LOCAL.into(), 0), true),
                (SocketAddr::new(LOCAL.into(), 0), false)
            ]
        );
        lease.close().unwrap();
        assert_eq!(
            radio.legacy_sta_status().recovery,
            Some(if associated {
                LegacyStaRecovery::Restored
            } else {
                LegacyStaRecovery::PreviouslyDisconnected
            })
        );
        assert_eq!(
            api.calls(),
            [
                Call::Capabilities,
                Call::StaCheck(associated),
                Call::Capabilities,
                Call::Start(WifiRole::LegacySta, associated),
                Call::Release
            ]
        );
        assert_eq!(api.opens.load(Ordering::Acquire), 2);
        assert_eq!(api.drops.load(Ordering::Acquire), 2);
    }
}

#[test]
fn strict_station_group_loss_notifies_the_session_but_cleanup_verifies_restoration() {
    for associated in [false, true] {
        let api = Arc::new(Mock {
            frequency: FREQUENCY,
            sta_associated: AtomicBool::new(associated),
            ..Mock::new(9)
        });
        let radio = driver(&api, &Arc::default(), &[WifiRole::LegacySta], CONSENT)
            .with_legacy_sta_handoff(associated);
        let lease = radio
            .prepare(&attempt(1), &offered(WifiRole::LegacySta))
            .unwrap();
        api.unhealthy.store(true, Ordering::Release);
        until(|| lease.is_lost());
        assert!(lease.udp_socket(0).is_err());
        lease.close().unwrap();
        assert!(
            radio
                .legacy_sta_status()
                .cleanup_outcome(true, true)
                .is_clean()
        );
        assert_eq!(
            api.calls()
                .iter()
                .filter(|&&call| call == Call::Release)
                .count(),
            1
        );
    }
}

#[test]
fn strict_station_rejects_invalid_offers_and_legacy_only_adapters() {
    let api = Arc::new(Mock::new(1));
    let radio = driver(&api, &Arc::default(), &[WifiRole::LegacySta], CONSENT)
        .with_legacy_sta_handoff(false);
    let valid = offered(WifiRole::LegacySta);
    let mut link_local = offered(WifiRole::LegacySta);
    link_local.remote = Some("169.254.1.2".parse().unwrap());
    let mut unknown_frequency = offered(WifiRole::LegacySta);
    unknown_frequency.frequency_mhz = None;
    for invalid in [station(), link_local, unknown_frequency] {
        assert!(radio.preflight(&invalid).is_err());
        assert!(radio.prepare(&attempt(1), &invalid).is_err());
    }
    assert_eq!(api.calls(), []);
    assert_eq!(
        radio.legacy_sta_preflight(&attempt(2)).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    assert_eq!(
        radio.recover_legacy_sta(&attempt(3)).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    assert_eq!(
        radio.prepare(&attempt(4), &valid).err().unwrap().kind(),
        io::ErrorKind::Unsupported
    );
    assert_eq!(api.calls(), [Call::Capabilities; 3]);
}

#[test]
fn strict_station_releases_unverified_leases_before_binding() {
    for (remote, frequency, overlapping, omit_uplink_evidence) in [
        (
            Some(Ipv4Addr::new(192, 168, 49, 2)),
            FREQUENCY,
            false,
            false,
        ),
        (None, 2437, false, false),
        (None, FREQUENCY, true, false),
        (None, FREQUENCY, false, true),
    ] {
        let api = Arc::new(Mock {
            frequency,
            remote,
            omit_uplink_evidence,
            ..Mock::new(9)
        });
        let network = Arc::new(MockNetwork {
            overlapping,
            ..MockNetwork::default()
        });
        let radio =
            driver(&api, &network, &[WifiRole::LegacySta], CONSENT).with_legacy_sta_handoff(false);
        assert!(
            radio
                .prepare(&attempt(1), &offered(WifiRole::LegacySta))
                .is_err()
        );
        assert!(network.bound.lock().unwrap().is_empty());
        assert_eq!(
            radio.legacy_sta_status().recovery,
            Some(LegacyStaRecovery::PreviouslyDisconnected)
        );
        assert_eq!(
            api.calls(),
            [
                Call::Capabilities,
                Call::Start(WifiRole::LegacySta, false),
                Call::Release
            ]
        );
        assert_eq!(api.abandoned.load(Ordering::Acquire), 0);
    }
}

#[test]
fn station_control_checks_cancellation_before_recovery_and_records_failed_restoration() {
    let api = Arc::new(Mock {
        recovery_fails: true,
        ..Mock::new(9)
    });
    let radio = driver(&api, &Arc::default(), &[WifiRole::LegacySta], CONSENT)
        .with_legacy_sta_handoff(false);
    assert_eq!(
        radio
            .legacy_sta_preflight_with_cancel(&attempt(1), || true)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(api.calls(), []);
    let op = attempt(2);
    assert_eq!(
        radio
            .recover_legacy_sta_with_cancel(&op, || api.calls().contains(&Call::Capabilities))
            .unwrap_err()
            .kind(),
        io::ErrorKind::Interrupted
    );
    assert!(!op.was_authorized());
    assert_eq!(api.calls(), [Call::Capabilities]);
    assert!(radio.recover_legacy_sta(&attempt(3)).is_err());
    assert_eq!(
        radio.legacy_sta_status().recovery,
        Some(LegacyStaRecovery::RestoreFailed)
    );
    assert_eq!(radio.legacy_sta_status().uplink_changed, Some(true));
    assert_eq!(
        api.calls(),
        [Call::Capabilities, Call::Capabilities, Call::RecoverSta]
    );
}

#[test]
fn cancelled_operations_abort_strict_sta_or_release_late_success() {
    for (strict, late) in [(false, false), (false, true), (true, false), (true, true)] {
        let associated = strict && !late;
        let api = Arc::new(Mock {
            start: Start::Cancel(late),
            sta_associated: AtomicBool::new(associated),
            frequency: FREQUENCY,
            ..Mock::new(9)
        });
        let network = Arc::default();
        let mut radio = driver(&api, &network, &[WifiRole::LegacySta], CONSENT);
        let plan = if strict {
            radio = radio.with_legacy_sta_handoff(associated);
            offered(WifiRole::LegacySta)
        } else {
            station()
        };
        let op = attempt(1);
        thread::scope(|scope| {
            let worker = scope.spawn(|| radio.prepare(&op, &plan));
            until(|| api.start_waiting.load(Ordering::Acquire));
            op.cancel();
            assert_eq!(
                worker.join().unwrap().err().unwrap().kind(),
                io::ErrorKind::Interrupted
            );
        });
        let calls = api.calls();
        assert_eq!(calls.contains(&Call::Release), !strict || late);
        assert_eq!(calls.contains(&Call::AbortSta), strict && !late);
        if strict {
            let status = radio.legacy_sta_status();
            assert_eq!(status.uplink_changed, Some(associated));
            assert_eq!(
                status.recovery,
                Some(if associated {
                    LegacyStaRecovery::Restored
                } else {
                    LegacyStaRecovery::PreviouslyDisconnected
                })
            );
        }
        assert!(network.bound.lock().unwrap().is_empty());
        assert_eq!(api.drops.load(Ordering::Acquire), 1);
        assert_eq!(api.abandoned.load(Ordering::Acquire), 0);
    }
}

#[test]
fn station_lease_outlives_driver_and_retries_release_before_next_recovery() {
    let api = Arc::new(Mock {
        release_busy: AtomicBool::new(true),
        ..Mock::new(1)
    });
    let network = Arc::default();
    let radio = driver(&api, &network, &[WifiRole::LegacySta], CONSENT);
    let lease = radio.prepare(&attempt(41), &station()).unwrap();
    assert_eq!(lease.lease_id(), Some(41));
    assert_eq!(lease.interface_index(), 23);
    assert_eq!(lease.local_addr(), IpAddr::V4(LOCAL));
    assert_eq!(
        radio
            .prepare(&attempt(42), &station())
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    network.invalid.store(true, Ordering::Release);
    assert!(lease.udp_socket(0).is_err());
    assert!(lease.loss().is_lost());
    lease.close().unwrap();
    lease.close().unwrap();
    network.invalid.store(false, Ordering::Release);
    let later = radio.prepare(&attempt(43), &station()).unwrap();
    drop(radio);
    assert_eq!(api.drops.load(Ordering::Acquire), 1);
    assert!(!later.is_lost());
    later.udp_socket(0).unwrap();
    assert_eq!(network.bound.lock().unwrap()[0].0.ip(), later.local_addr());
    drop(later);
    assert_eq!(api.abandoned.load(Ordering::Acquire), 0);
    assert_eq!(api.drops.load(Ordering::Acquire), 2);
    assert_eq!(
        api.calls(),
        [
            Call::Recover,
            Call::Capabilities,
            Call::Start(WifiRole::LegacySta, false),
            Call::Release,
            Call::Release,
            Call::Recover,
            Call::Capabilities,
            Call::Start(WifiRole::LegacySta, false),
            Call::Release
        ]
    );
}

#[test]
fn hotspot_and_go_credentials_expire_on_native_health_loss() {
    for (role, path) in [
        (WifiRole::SoftAp, PathKind::Hotspot),
        (WifiRole::P2pGo, PathKind::DirectWifi),
    ] {
        for frequency in [0, FREQUENCY] {
            let api = Arc::new(Mock {
                frequency,
                ..Mock::new(2)
            });
            let radio = driver(&api, &Arc::default(), &[role], CONSENT);
            let mut plan = WirelessPlan::new(role);
            plan.frequency_mhz = Some(5220);
            assert_eq!(
                radio.preflight(&plan).unwrap().may_interrupt_uplink,
                role == WifiRole::SoftAp
            );
            let lease = radio.prepare(&attempt(1), &plan).unwrap();
            assert_eq!(lease.path_kind(), path);
            assert_eq!(lease.credentials().unwrap().ssid, SSID);
            assert_eq!(
                lease.operating_frequency_mhz(),
                (frequency != 0).then_some(frequency)
            );
            api.unhealthy.store(true, Ordering::Release);
            until(|| lease.is_lost() && api.calls().contains(&Call::Release));
            assert!(lease.credentials().is_none());
            assert_eq!(lease.operating_frequency_mhz(), None);
            assert!(lease.udp_socket(0).is_err());
            assert_eq!(
                lease.close().unwrap_err().kind(),
                io::ErrorKind::ConnectionAborted
            );
            assert_eq!(
                api.calls().contains(&Call::Recover),
                role == WifiRole::SoftAp
            );
            assert_eq!(api.abandoned.load(Ordering::Acquire), 0);
        }
    }
}

#[test]
fn bad_go_credentials_release_an_acquired_adapter() {
    let api = Arc::new(Mock {
        wrong_credentials: true,
        ..Mock::new(2)
    });
    let radio = driver(&api, &Arc::default(), &[WifiRole::P2pGo], CONSENT);
    assert!(
        radio
            .prepare(&attempt(1), &WirelessPlan::new(WifiRole::P2pGo))
            .is_err()
    );
    assert_eq!(
        api.calls(),
        [
            Call::Capabilities,
            Call::Start(WifiRole::P2pGo, false),
            Call::Release
        ]
    );
    assert_eq!(api.abandoned.load(Ordering::Acquire), 0);
}

#[test]
fn gc_pairs_only_the_selected_endpoint_and_validates_pin_and_authenticated_address() {
    for (kind, endpoint, pin, match_address, expected) in [
        (1, ENDPOINT, "1234", true, None),
        (2, ENDPOINT, "1234", true, None),
        (3, ENDPOINT, "1234", false, Some(3)),
        (3, ENDPOINT, "12ab", true, Some(7)),
        (1, "untrusted AEP", "1234", true, Some(9)),
    ] {
        let api = Arc::new(Mock {
            start: Start::Pair { kind, endpoint },
            ..Mock::new(4)
        });
        let radio = driver(
            &api,
            &Arc::default(),
            &[WifiRole::P2pClient],
            Policy { pin, ..CONSENT },
        );
        let mut plan = selected_gc();
        if !match_address {
            plan.remote = Some(Ipv4Addr::new(192, 168, 49, 2).into());
        }
        let result = radio.prepare(&attempt(1), &plan);
        if let Some(code) = expected {
            assert_eq!(
                WindowsWireless::failure_status(&result.err().unwrap())
                    .unwrap()
                    .code,
                code
            );
        } else {
            let lease = result.unwrap();
            assert_eq!(lease.remote_addr(), Some(REMOTE.into()));
            lease.close().unwrap();
        }
        assert!(api.calls().contains(&Call::Release));
        assert_eq!(api.abandoned.load(Ordering::Acquire), 0);
    }
}

#[test]
fn standalone_gc_discovery_and_reconnect_open_independent_adapters_without_sta_recovery() {
    let api = Arc::new(Mock::new(4));
    let radio = driver(&api, &Arc::default(), &[WifiRole::P2pClient], CONSENT);
    let devices = radio.discover_p2p(&attempt(1)).unwrap();
    assert!(
        devices
            .iter()
            .any(|device| device.name == "Android \u{2603}" && device.endpoint == ENDPOINT)
    );
    assert_eq!(api.drops.load(Ordering::Acquire), 1);
    let plan = selected_gc();
    assert!(!radio.preflight(&plan).unwrap().may_interrupt_uplink);
    for id in [2, 3] {
        let lease = radio.prepare(&attempt(id), &plan).unwrap();
        assert_eq!(lease.remote_addr(), Some(REMOTE.into()));
        drop(lease);
        until(|| api.drops.load(Ordering::Acquire) == usize::try_from(id).unwrap());
    }
    assert_eq!(
        api.calls(),
        [
            Call::Capabilities,
            Call::Scan,
            Call::Capabilities,
            Call::Start(WifiRole::P2pClient, false),
            Call::Release,
            Call::Capabilities,
            Call::Start(WifiRole::P2pClient, false),
            Call::Release
        ]
    );
    assert_eq!(api.opens.load(Ordering::Acquire), 3);
}

#[test]
fn offered_gc_resolves_before_authorization_and_checks_the_native_frequency() {
    for (resolve, frequency, explicit, status) in [
        (Some(ENDPOINT), FREQUENCY, false, None),
        (Some(ENDPOINT), FREQUENCY, true, None),
        (Some(ENDPOINT), 5220, false, Some((6, 4))),
        (Some(ENDPOINT), 0, false, Some((6, 3))),
        (None, 0, false, None),
        (Some("unexpected AEP"), 0, true, None),
    ] {
        let api = Arc::new(Mock {
            frequency,
            resolve,
            ..Mock::new(4)
        });
        let radio = driver(
            &api,
            &Arc::default(),
            &[WifiRole::P2pClient],
            Policy {
                system: true,
                ..CONSENT
            },
        );
        let mut plan = offered(WifiRole::P2pClient);
        plan.target = explicit.then(|| ENDPOINT.into());
        let op = attempt(1);
        let result = radio.prepare(&op, &plan);
        assert!(radio.capabilities().can_keep_uplink);
        if resolve != Some(ENDPOINT) {
            assert!(result.is_err());
            assert!(!op.was_authorized());
            assert_eq!(api.calls(), [Call::Capabilities, Call::Scan]);
            continue;
        }
        assert!(op.was_authorized());
        if let Some(status) = status {
            assert_eq!(
                WindowsWireless::failure_status(&result.err().unwrap())
                    .unwrap()
                    .native,
                Some(status)
            );
        } else {
            let lease = result.unwrap();
            assert_eq!(lease.operating_frequency_mhz(), Some(FREQUENCY));
            assert_eq!(lease.remote_addr(), plan.remote);
            lease.close().unwrap();
        }
        assert_eq!(
            api.calls(),
            [
                Call::Capabilities,
                Call::Scan,
                Call::Start(WifiRole::P2pClient, false),
                Call::Release
            ]
        );
    }
}

#[test]
fn native_failure_keeps_its_error_domain_and_value() {
    let api = Arc::new(Mock {
        start: Start::Fail,
        ..Mock::new(1)
    });
    let radio = driver(&api, &Arc::default(), &[WifiRole::LegacySta], CONSENT);
    let error = radio.prepare(&attempt(1), &station()).err().unwrap();
    let status = WindowsWireless::failure_status(&error).unwrap();
    assert_eq!(status.code, 13);
    assert_eq!(status.native, Some((2, 0x8000_4005)));
    assert!(api.calls().contains(&Call::Release));
}
