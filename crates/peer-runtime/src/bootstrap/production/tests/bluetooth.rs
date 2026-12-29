//! No LAN lease, IP address, or wireless driver is supplied in these tests.
use super::*;
use crate::{DiscoverySources, Event, LinkSelection, PeerSdk};
use peer_platform::bluetooth::{ClassicDevice, ClassicInquiry};

const CLASSIC: DiscoverySources = DiscoverySources {
    udp: false,
    ble: false,
    classic: true,
};
const LINK: LinkSelection = LinkSelection::exact(PathKind::Bluetooth, Carrier::Rfcomm);

struct HiddenAddress(Arc<TestRfcomm>);

impl RfcommProvider for HiddenAddress {
    fn pairing_mode(&self) -> BluetoothPairingMode {
        self.0.mode
    }

    fn can_offer_endpoint(&self) -> bool {
        false
    }

    fn is_bonded(&self, address: BluetoothAddress) -> RfcommFuture<'_, bool> {
        RfcommProvider::is_bonded(self.0.as_ref(), address)
    }

    fn listen(&self, service: RfcommService) -> RfcommFuture<'_, Box<dyn RfcommListener>> {
        self.0.listen(service)
    }

    fn dial(&self, endpoint: RfcommEndpoint) -> RfcommFuture<'_, BoxBluetoothStream> {
        self.0.dial(endpoint)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_classic_address_suppresses_gatt_offer_but_not_sdp() {
    let directory = tempfile::tempdir().unwrap();
    let provider = Arc::new(HiddenAddress(Arc::new(TestRfcomm::new())));
    let driver = Arc::new(Driver {
        duplex: Arc::new(Duplex::new(23, Fault::None)),
        side: 1,
    });
    let mut sdk = PeerSdk::bluetooth(PeerRuntime::open(directory.path()).unwrap(), provider)
        .with_ble_factory(move || Ok(driver.clone()));
    let mut picker = sdk.discover().await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(3), picker.next())
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("no discovery sources available"));
    picker.stop().await.unwrap();
    drop(sdk.publish_classic().await.unwrap());
}

#[tokio::test]
async fn a_classic_listener_cannot_be_accepted_into_another_identity_or_service_scope() {
    let directory = tempfile::tempdir().unwrap();
    let a = PeerRuntime::open(directory.path().join("a")).unwrap();
    let b = PeerRuntime::open(directory.path().join("b")).unwrap();
    let radio = Arc::new(TestRfcomm::new());
    let sdk = PeerSdk::bluetooth(a.clone(), radio.clone());
    for other in [
        PeerSdk::bluetooth(b, radio),
        PeerSdk::bluetooth(a, Arc::new(TestRfcomm::new())),
    ] {
        let host = sdk.publish_classic().await.unwrap();
        assert!(matches!(
            other.accept_classic(host).await,
            Err(Error::Protocol(_))
        ));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_only_adapter_reports_d4_but_cannot_open_a_data_path() {
    let directory = tempfile::tempdir().unwrap();
    let radio = Arc::new(Duplex::new(23, Fault::None));
    let ble = |side| {
        Arc::new(Driver {
            duplex: radio.clone(),
            side,
        })
    };
    let mut caller = PeerSdk::new(
        PeerRuntime::open(directory.path().join("scan")).unwrap(),
        ble(0),
        ConnectionRoute::Bluetooth,
    )
    .with_pairing(|_, _, _| panic!("unavailable service must not prompt"));
    let host_driver = ble(1);
    let mut host = PeerSdk::bluetooth(
        PeerRuntime::open(directory.path().join("listen")).unwrap(),
        Arc::new(TestRfcomm::new()),
    )
    .with_ble_factory(move || Ok(host_driver.clone()))
    .with_pairing(|_, _, _| panic!("no connect request expected"));
    let serving = host.discover().await.unwrap();
    let mut picker = caller.discover().await.unwrap();
    let visible = tokio::time::timeout(Duration::from_secs(4), picker.next())
        .await
        .unwrap()
        .unwrap();
    assert!(visible.has_ble() && visible.links().is_empty());
    assert_eq!(
        visible.bluetooth_status(),
        crate::BluetoothStatus::NoLocalProvider
    );
    assert_eq!(
        visible.short_code(),
        Some(serving.local_short_code().await.unwrap())
    );
    assert!(matches!(caller.connect_via(visible, LINK).await,
        Err(Error::Io(e)) if e.kind()==io::ErrorKind::Unsupported));
    picker.stop().await.unwrap();
    serving.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mismatched_approved_endpoint_fails_without_ip_even_in_a_mixed_picker() {
    let directory = tempfile::tempdir().unwrap();
    let client = PeerRuntime::open(directory.path().join("caller")).unwrap();
    let server = PeerRuntime::open(directory.path().join("server")).unwrap();
    let radio = Arc::new(Duplex::new(247, Fault::None));
    let sockets = Arc::new(TestRfcomm::new());
    let observations = Arc::new(Observations::default());
    let permitted = RfcommEndpoint {
        address: BluetoothAddress::new([4, 5, 6, 7, 8, 9]).unwrap(),
        service: DEFAULT_SERVICE,
    };
    let setup = |runtime: &PeerRuntime, side| {
        let remote = (side == 0).then_some(permitted);
        let paths = crate::SessionPaths::default()
            .with_bluetooth(sockets.clone(), DEFAULT_SERVICE, remote)
            .with_fallbacks(vec![LinkSelection::new(PathKind::Lan)]);
        let lease = Arc::new(Lease {
            address: Ipv4Addr::LOCALHOST,
            loss: LeaseLoss::default(),
            observations: observations.clone(),
        });
        let driver = Arc::new(Driver {
            duplex: radio.clone(),
            side,
        });
        PeerSdk::lan(runtime.with_session_paths(paths), lease, 8)
            .with_rfcomm(sockets.clone())
            .with_ble_factory(move || Ok(driver.clone()))
            .with_pairing(|_, _, _| {
                Ok(SpakeInvitation::new("103274", Duration::from_secs(5)).unwrap())
            })
            .with_timeout(Duration::from_secs(5))
    };
    let (mut a, mut b) = (setup(&client, 0), setup(&server, 1));
    let ble = DiscoverySources {
        udp: false,
        ble: true,
        classic: false,
    };
    let mut picker = a.discover_with_sources(ble).await.unwrap();
    let _host = b.discover_with_sources(ble).await.unwrap();
    let row = tokio::time::timeout(Duration::from_secs(5), picker.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.bluetooth_status(),
        crate::BluetoothStatus::NeedsBootstrap
    );
    assert_eq!(
        row.links(),
        [LinkSelection::exact(PathKind::Lan, Carrier::Tcp), LINK]
    );
    assert!(a.connect(row).await.is_err());
    let (dial, accept) = tokio::time::timeout(Duration::from_secs(9), async {
        tokio::join!(a.connect_via(row, LINK), b.accept())
    })
    .await
    .unwrap();
    assert!(dial.is_err() && accept.is_err());
    assert!(client.paired_peers().is_empty() && server.paired_peers().is_empty());
    assert_eq!(observations.sockets.load(Ordering::Acquire), 0);
}

struct Inquiry(Option<ClassicDevice>);

impl ClassicInquiry for Inquiry {
    fn next(&mut self) -> RfcommFuture<'_, Option<ClassicDevice>> {
        Box::pin(async { Ok(self.0.take()) })
    }
}

pub(super) fn inquiry(service: RfcommService) -> RfcommFuture<'static, Box<dyn ClassicInquiry>> {
    Box::pin(async move {
        let device = ClassicDevice {
            endpoint: RfcommEndpoint {
                address: TestRfcomm::address(),
                service,
            },
            name: Some("Classic test".into()),
        };
        Ok(Box::new(Inquiry(Some(device))) as Box<dyn ClassicInquiry>)
    })
}

async fn check_data(a: HandoffSession, b: HandoffSession) {
    for session in [&a, &b] {
        assert_eq!(session.info().path, PathKind::Bluetooth);
        assert_eq!(session.control_route().carrier, Carrier::Rfcomm);
        if let Some(candidates) = session.subscribe_candidates() {
            assert!(
                candidates
                    .borrow()
                    .iter()
                    .all(|l| l.path == PathKind::Bluetooth)
            );
        }
        assert!(
            session
                .upgrade(LinkSelection::new(PathKind::Lan))
                .await
                .is_err()
        );
    }
    live_call(&a, &b).await;
    live_call(&b, &a).await;
    let (from, mut to) = tokio::join!(a.open_pipe("duplex"), async {
        let Some(Event::Pipe(offer)) = b.next_event().await else {
            panic!("missing stream")
        };
        offer.accept().await.unwrap()
    });
    let mut from = from.unwrap();
    assert_eq!(from.carrier(), Carrier::Rfcomm);
    let data: Vec<u8> = (0..=255).cycle().take(720_000).collect();
    tokio::join!(
        async {
            from.write_all(&data).await.unwrap();
            from.finish().await.unwrap();
            assert_eq!(
                from.read_chunk().await.unwrap().unwrap().as_slice(),
                b"received"
            );
            assert!(from.read_chunk().await.unwrap().is_none());
        },
        async {
            let mut bytes = Vec::new();
            while let Some(chunk) = to.read_chunk().await.unwrap() {
                bytes.extend(chunk);
            }
            assert_eq!(bytes, data);
            to.write_all(b"received").await.unwrap();
            to.finish().await.unwrap();
        }
    );
    shutdown_live_pair(a, b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gatt_bootstraps_rfcomm_first_pair_and_code_free_resume_without_ip() {
    check_gatt_pair_and_resume(BluetoothPairingMode::System).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gatt_application_pair_and_resume_never_require_a_system_bond() {
    check_gatt_pair_and_resume(BluetoothPairingMode::Application).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mismatched_gatt_policies_fail_before_dial_or_trust() {
    use BluetoothPairingMode::{Application, System};
    for (dial_mode, listen_mode) in [(Application, System), (System, Application)] {
        let directory = tempfile::tempdir().unwrap();
        let client = PeerRuntime::open(directory.path().join("caller")).unwrap();
        let server = PeerRuntime::open(directory.path().join("server")).unwrap();
        let radio = Arc::new(Duplex::new(247, Fault::None));
        let dialer = Arc::new(TestRfcomm::with_mode(dial_mode));
        let listener = Arc::new(TestRfcomm::with_mode(listen_mode));
        let make = |runtime: &PeerRuntime, side, provider: Arc<TestRfcomm>| {
            let driver = Arc::new(Driver {
                duplex: radio.clone(),
                side,
            });
            PeerSdk::bluetooth(runtime.clone(), provider)
                .with_ble_factory(move || Ok(driver.clone()))
                .with_timeout(Duration::from_secs(4))
                .with_pairing(|_, _, _| {
                    Ok(SpakeInvitation::new("106502", Duration::from_secs(4)).unwrap())
                })
        };
        let mut caller = make(&client, 0, dialer.clone());
        let mut host = make(&server, 1, listener.clone());
        let (dial, accept) = tokio::time::timeout(Duration::from_secs(8), async {
            let outgoing = async {
                let mut picker = caller.discover().await.unwrap();
                let row = picker.next().await.unwrap();
                picker.connect_via(row, LINK).await
            };
            tokio::join!(outgoing, host.accept())
        })
        .await
        .unwrap();
        assert!(dial.is_err() && accept.is_err());
        assert_eq!(dialer.dials.load(Ordering::SeqCst), 0);
        assert_eq!(listener.dials.load(Ordering::SeqCst), 0);
        assert!(client.paired_peers().is_empty() && server.paired_peers().is_empty());
    }
}

async fn check_gatt_pair_and_resume(mode: BluetoothPairingMode) {
    let directory = tempfile::tempdir().unwrap();
    for first in [true, false] {
        let client_rt = PeerRuntime::open(directory.path().join("caller")).unwrap();
        let server_rt = PeerRuntime::open(directory.path().join("listener")).unwrap();
        let radio = Arc::new(Duplex::new(if first { 23 } else { 247 }, Fault::None));
        let sockets = Arc::new(TestRfcomm::with_mode(mode));
        let make = |runtime: &PeerRuntime, side| {
            let ble = Arc::new(Driver {
                duplex: radio.clone(),
                side,
            });
            let provider: Arc<dyn RfcommProvider> = if side == 0 {
                Arc::new(HiddenAddress(sockets.clone()))
            } else {
                sockets.clone()
            };
            PeerSdk::bluetooth(runtime.clone(), provider)
                .with_ble_factory(move || Ok(ble.clone()))
                .with_timeout(Duration::from_secs(9))
                .with_pairing(move |_, _, _| {
                    assert!(first, "resumption must not prompt");
                    Ok(SpakeInvitation::new("059418", Duration::from_secs(9)).unwrap())
                })
        };
        let (mut caller, mut host) = (make(&client_rt, 0), make(&server_rt, 1));
        assert!(
            caller
                .discover_with_sources(DiscoverySources::default())
                .await
                .is_err()
        );
        let establish = async {
            let dial = async {
                let mut picker = caller.discover().await.unwrap();
                let row = picker.next().await.unwrap();
                assert!(row.has_ble() && !row.has_classic() && !row.has_lan());
                assert_eq!(row.links(), [LINK]);
                assert_eq!(row.possible_peer(), (!first).then(|| server_rt.peer_id()));
                assert!(
                    caller
                        .connect_via(
                            row,
                            LinkSelection::exact(PathKind::Bluetooth, Carrier::Gatt)
                        )
                        .await
                        .is_err()
                );
                picker
                    .connect_via(
                        row,
                        if first {
                            LINK
                        } else {
                            LinkSelection::new(PathKind::Bluetooth)
                        },
                    )
                    .await
            };
            tokio::join!(dial, host.accept())
        };
        let (a, b) = tokio::time::timeout(Duration::from_secs(15), establish)
            .await
            .unwrap();
        let (a, b) = match (a, b) {
            (Ok(a), Ok(b)) => (a, b),
            errors => panic!("establishment failed {errors:?}"),
        };
        assert_eq!(a.peer_id(), server_rt.peer_id());
        assert_eq!(b.peer_id(), client_rt.peer_id());
        assert_eq!(client_rt.paired_peers(), [(server_rt.peer_id(), true)]);
        assert_eq!(server_rt.paired_peers(), [(client_rt.peer_id(), true)]);
        assert!(radio.stopped(0) && radio.stopped(1));
        tokio::time::timeout(Duration::from_secs(15), check_data(a, b))
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn classic_inquiry_works_without_ble_and_requires_the_selected_identity_for_resume() {
    let directory = tempfile::tempdir().unwrap();
    let caller = PeerRuntime::open(directory.path().join("c")).unwrap();
    let server = PeerRuntime::open(directory.path().join("s")).unwrap();
    for first in [true, false] {
        let rfcomm = Arc::new(TestRfcomm::new());
        let b = PeerSdk::bluetooth(server.clone(), rfcomm.clone());
        let host = b.publish_classic().await.unwrap();
        // Losing an async waiter must not cancel the native server registration.
        assert!(
            tokio::time::timeout(Duration::from_millis(10), host.accept_bootstrap_stream())
                .await
                .is_err()
        );
        assert!(rfcomm.incoming.try_lock().is_err());
        let _stalled = rfcomm.dial(host.endpoint().unwrap()).await.unwrap();
        let invitation = first.then(|| host.open_invitation().unwrap());
        let mut a = PeerSdk::bluetooth(caller.clone(), rfcomm).with_pairing(move |_, _, _| {
            Ok(
                SpakeInvitation::new(invitation.as_ref().unwrap().code(), Duration::from_secs(10))
                    .unwrap(),
            )
        });
        let mut picker = a.discover_with_sources(CLASSIC).await.unwrap();
        let row = tokio::time::timeout(Duration::from_secs(3), picker.next())
            .await
            .unwrap()
            .unwrap();
        assert!(row.has_classic() && !row.has_ble() && !row.has_lan());
        assert_eq!(row.display_name(), Some("Classic test"));
        assert_eq!(row.links(), [LINK]);
        let dial = async {
            if first {
                a.connect_via(row, LINK).await
            } else {
                a.connect_classic_pinned(row, server.peer_id()).await
            }
        };
        let (client, host) = tokio::time::timeout(Duration::from_secs(7), async {
            tokio::join!(dial, b.accept_classic(host))
        })
        .await
        .unwrap();
        tokio::time::timeout(
            Duration::from_secs(15),
            check_data(client.unwrap(), host.unwrap()),
        )
        .await
        .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn bluetooth_first_adds_authorized_ip_only_after_both_devices_join_lan() {
    tokio::time::timeout(Duration::from_secs(18), async {
        let directory = tempfile::tempdir().unwrap();
        let radio = Arc::new(TestRfcomm::new());
        let sdk = |name| {
            PeerSdk::bluetooth_first(
                PeerRuntime::open(directory.path().join(name)).unwrap(),
                radio.clone(),
            )
        };
        let host = sdk("host");
        let service = host.publish_classic().await.unwrap();
        let pin = service.open_invitation().unwrap();
        let mut client = sdk("client").with_pairing(move |_, _, _| {
            Ok(SpakeInvitation::new(pin.code(), Duration::from_secs(10)).unwrap())
        });
        let mut picker = client.discover_with_sources(CLASSIC).await.unwrap();
        let row = picker.next().await.unwrap();
        let (caller, server) =
            tokio::try_join!(picker.connect_via(row, LINK), host.accept_classic(service)).unwrap();
        let mut changes = caller.subscribe_candidates().unwrap();
        let lan = LinkSelection::exact(PathKind::Lan, Carrier::Tcp);
        assert!(!changes.borrow().contains(&lan));
        let paths = || {
            crate::SessionPaths::default()
                .with_bluetooth(radio.clone(), DEFAULT_SERVICE, None)
                .with_interface(
                    Arc::new(Lease {
                        address: Ipv4Addr::LOCALHOST,
                        loss: LeaseLoss::default(),
                        observations: Arc::new(Observations::default()),
                    }),
                    Ipv4Addr::LOCALHOST,
                )
                .unwrap()
        };
        caller.update_session_paths(paths()).await.unwrap();
        assert_eq!(caller.path_kind(), PathKind::Bluetooth);
        server.update_session_paths(paths()).await.unwrap();
        changes.wait_for(|set| set.contains(&lan)).await.unwrap();
        live_call(&caller, &server).await;
        assert_eq!(caller.path_kind(), PathKind::Bluetooth);
        caller.upgrade(lan).await.unwrap();
        assert_eq!(caller.control_route().carrier, Carrier::Tcp);
        live_call(&caller, &server).await;
        shutdown_live_pair(caller, server).await;
    })
    .await
    .unwrap();
}
