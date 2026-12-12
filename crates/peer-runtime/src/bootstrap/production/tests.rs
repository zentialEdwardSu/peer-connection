use std::{
    net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
};

use peer_platform::{LeaseLoss, LocalInterfaceLease, PathKind, Socket};
use socket2::{Domain, Protocol, Type};

use super::*;
use crate::bootstrap::{
    diagnostic::tests::{Driver, Duplex, Fault},
    tests::noise_tls,
};
use crate::{Carrier, Error};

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

fn attempt(ble: &dyn BleDriver, peer: PeerId) -> Resume<'_> {
    Resume {
        ble,
        peer,
        generation: BleGeneration(901),
        mtu: Mtu::Cap247,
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
    for report in [client, server] {
        let line = report.to_string();
        assert!(
            line.contains(&format!("session_reused={prewarm} carrier={carrier:?}")),
            "{line}"
        );
        assert!(line.contains(&format!("pipe_bytes={bytes}")), "{line}");
        assert!(
            line.contains("sha256_verified=true fin_verified=true"),
            "{line}"
        );
        if !prewarm && udp_unavailable {
            let millis: u64 = line
                .split_ascii_whitespace()
                .find_map(|field| field.strip_prefix("v5_connect_ms="))
                .unwrap()
                .parse()
                .unwrap();
            assert!(millis < 5000, "TCP fallback exceeded five seconds: {line}");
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
                assert!(matches!(error, Error::Io(e) if e.kind() == io::ErrorKind::NotConnected))
            }
            "expired" => assert!(matches!(error, Error::Timeout), "{error:?}"),
            _ => unreachable!(),
        }
    }
}
