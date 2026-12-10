use std::{
    fs, io,
    net::{Ipv4Addr, Ipv6Addr, TcpStream},
    os::unix::{
        fs::PermissionsExt,
        net::{SocketAddr, UnixDatagram},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use peer_platform::{WifiRole, WirelessAttempt, WirelessDriver, WirelessLease, WirelessPlan};
use tempfile::TempDir;

use super::{Identity, LinuxDriver, LinuxOptions, Pending, Store, lock};
use crate::{BoundInterface, probe_endpoint};

const HEADER: &str = "network id / ssid / bssid / flags\n";
const WAIT: Duration = Duration::from_secs(2);

struct Mock {
    dir: TempDir,
    endpoint: PathBuf,
    commands: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Mock {
    fn new(
        name: &str,
        mut respond: impl FnMut(&str, &SocketAddr, &UnixDatagram) -> Option<String> + Send + 'static,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = dir.path().join(name);
        let socket = UnixDatagram::bind(&endpoint).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let commands = Arc::clone(&commands);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                let mut bytes = [0; 2048];
                while !stop.load(Ordering::Relaxed) {
                    match socket.recv_from(&mut bytes) {
                        Ok((len, addr)) => {
                            let command = std::str::from_utf8(&bytes[..len]).unwrap();
                            commands.lock().unwrap().push(command.to_owned());
                            if let Some(reply) = respond(command, &addr, &socket) {
                                // A timed-out caller may already have closed.
                                let _ = socket.send_to_addr(reply.as_bytes(), &addr);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                        Err(e) => panic!("{e}"),
                    }
                }
            })
        };
        Self {
            dir,
            endpoint,
            commands,
            stop,
            worker: Some(worker),
        }
    }

    fn driver(&self, name: &str) -> LinuxDriver {
        let mut opts = LinuxOptions::new(name, &self.endpoint, self.dir.path().join("state"));
        opts.allow_mutation = true;
        LinuxDriver::new(opts).unwrap()
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
    }
}

fn expired() -> WirelessAttempt {
    WirelessAttempt::new(1, 1, Instant::now())
}

fn open_identity(mock: &Mock, index: u32) -> Identity {
    Identity::new(index, &mock.endpoint).unwrap()
}

#[test]
fn probes_only_read_commands_and_wlan0_rejects_all_mutations() {
    let mock = Mock::new("wlan0", |command, _, _| match command {
        "PING" => Some("PONG\n".into()),
        "STATUS" => Some("wpa_state=COMPLETED\np2p_device_address=00:11:22:33:44:55\n".into()),
        "P2P_PEER FIRST" => Some("UNKNOWN COMMAND\n".into()),
        "SCAN_RESULTS" => Some("bssid / frequency / signal level / flags / ssid\n".into()),
        _ => panic!("unexpected command {command}"),
    });
    let probe = probe_endpoint(&mock.endpoint, WAIT).unwrap();
    assert_eq!(probe.state, "COMPLETED");
    assert!(!probe.p2p_supported);
    let driver = mock.driver("wlan0");
    assert!(driver.scan_results().is_ok());
    assert_eq!(driver.capabilities().roles, [] as [WifiRole; 0]);
    let mut plan = WirelessPlan::new(WifiRole::LegacySta);
    plan.ssid = Some(b"ignored".to_vec());
    let attempt = WirelessAttempt::new(1, 1, Instant::now() + WAIT);
    assert!(driver.prepare(&attempt, &plan).is_err());
    assert!(driver.scan(&attempt).is_err());
    assert!(
        driver
            .discover_p2p(&attempt, Duration::from_millis(1))
            .is_err()
    );
    assert!(driver.recover().is_err());
    assert!(!attempt.was_authorized());
    assert_eq!(
        *mock.commands.lock().unwrap(),
        ["PING", "STATUS", "P2P_PEER FIRST", "SCAN_RESULTS"]
    );
}

#[test]
fn probe_times_out_without_leaving_client_files() {
    let mock = Mock::new("wlan0", |_, _, _| None);
    assert_eq!(
        probe_endpoint(&mock.endpoint, Duration::from_millis(20))
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(fs::read_dir(mock.dir.path()).unwrap().count(), 1);
}

#[test]
fn real_linux_loopback_socket_factories() {
    for address in [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()] {
        if address == Ipv6Addr::LOCALHOST
            && !crate::interfaces().unwrap().iter().any(|interface| {
                interface.name == "lo"
                    && interface.addresses.iter().any(|addr| addr.ip() == address)
            })
        {
            continue;
        }
        let binding = BoundInterface::open("lo", address).unwrap();
        assert!(binding.interface_index() > 0);
        let listener = binding.tcp_listener(0).unwrap();
        let listen_addr = listener.local_addr().unwrap();
        assert_eq!(listen_addr.ip(), address);
        let socket = binding.tcp_socket().unwrap();
        assert_eq!(
            socket.local_addr().unwrap().as_socket().unwrap().ip(),
            address
        );
        socket.connect(&listen_addr.into()).unwrap();
        let stream = TcpStream::from(socket);
        assert_eq!(listener.accept().unwrap().1, stream.local_addr().unwrap());
        let receiver = binding.udp_socket(0).unwrap();
        let target = receiver.local_addr().unwrap();
        let sender = binding.udp_socket(0).unwrap();
        receiver.set_read_timeout(Some(WAIT)).unwrap();
        sender.send_to(b"loopback", target).unwrap();
        let mut bytes = [0; 8];
        let (len, from) = receiver.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..len], b"loopback");
        assert_eq!(from, sender.local_addr().unwrap());
    }
}

#[test]
fn abstract_lock_serializes_processes_and_instances() {
    // A fresh process checks the kernel lock while the parent holds it.
    const CHECK: &str = "PEER_TEST_ABSTRACT_LOCK_INDEX";
    if let Ok(index) = std::env::var(CHECK) {
        assert_eq!(
            lock(index.parse().unwrap()).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        return;
    }
    let index = std::process::id();
    let held = lock(index).unwrap();
    assert_eq!(lock(index).unwrap_err().kind(), io::ErrorKind::AddrInUse);
    assert!(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "driver::tests::abstract_lock_serializes_processes_and_instances"
            ])
            .env(CHECK, index.to_string())
            .status()
            .unwrap()
            .success()
    );
    drop(held);
    assert!(lock(index).is_ok());
}

#[test]
fn sta_timeout_rolls_back_exact_flags_and_does_not_persist_credentials() {
    sta_transaction(false);
}

#[test]
fn sta_joins_and_closes_using_mock_control() {
    sta_transaction(true);
}

fn sta_transaction(complete: bool) {
    let mut candidate = false;
    let mut marker = String::new();
    let mut enabled = true;
    let mut selected = false;
    let mock = Mock::new("lo", move |command, _, _| {
        let reply = match command {
            "STATUS" if selected && complete => {
                "wpa_state=COMPLETED\nid=1\naddress=00:00:00:00:00:00\n".into()
            }
            "STATUS" if selected => {
                "wpa_state=ASSOCIATING\nid=1\naddress=00:00:00:00:00:00\n".into()
            }
            "STATUS" => "wpa_state=DISCONNECTED\naddress=00:00:00:00:00:00\n".into(),
            "INTERFACES" => "lo\n".into(),
            "LIST_NETWORKS" => {
                let disabled = if enabled { "" } else { "[DISABLED]" };
                let mut listing = format!("{HEADER}0\told\tany\t{disabled}\n");
                if candidate {
                    listing.push_str("1\tnew\tany\t[DISABLED]\n");
                }
                listing
            }
            "ADD_NETWORK" => {
                candidate = true;
                "1\n".into()
            }
            "SELECT_NETWORK 1" => {
                enabled = false;
                selected = true;
                if !complete {
                    return None;
                }
                "OK\n".into()
            }
            "DISCONNECT" => {
                selected = false;
                "OK\n".into()
            }
            "GET_NETWORK 1 id_str" => marker.clone(),
            "SET_NETWORK 0 disabled 0" => {
                enabled = true;
                "OK\n".into()
            }
            "REMOVE_NETWORK 1" => {
                candidate = false;
                "OK\n".into()
            }
            val if val.starts_with("SET_NETWORK 1 id_str ") => {
                marker = val.trim_start_matches("SET_NETWORK 1 id_str ").into();
                "OK\n".into()
            }
            val if val.starts_with("SET_NETWORK 1 ") => "OK\n".into(),
            _ => panic!("unexpected command {command}"),
        };
        Some(reply)
    });
    let driver = mock.driver("lo");
    let index = crate::network::interface("lo").unwrap().index;
    let identity = open_identity(&mock, index);
    let store = Store::open(&driver.options.state_dir, "lo").unwrap();
    let guard =
        lock(std::process::id() ^ if complete { 0x1000_0000 } else { 0x2000_0000 }).unwrap();
    let attempt = WirelessAttempt::new(1, 1, Instant::now() + Duration::from_secs(8));
    let mut plan = WirelessPlan::new(WifiRole::LegacySta);
    plan.ssid = Some(vec![0x22, 0xff]);
    plan.passphrase = Some(b"fixture-secret".to_vec());
    plan.remote = Some(Ipv4Addr::LOCALHOST.into());
    let result = driver.join_sta(&attempt, &plan, guard, identity, store);
    if complete {
        let lease = result.unwrap();
        assert_eq!(lease.role(), WifiRole::LegacySta);
        assert_eq!(lease.local_addr(), Ipv4Addr::LOCALHOST);
        assert!(lease.udp_socket(0).is_ok());
        lease.close().unwrap();
    } else {
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
    }
    let store = Store::open(&driver.options.state_dir, "lo").unwrap();
    assert!(store.read().unwrap().is_none());
    let commands = mock.commands.lock().unwrap();
    assert!(commands.contains(&"SET_NETWORK 1 ssid 22ff".into()));
    assert!(commands.contains(&"SET_NETWORK 1 psk \"fixture-secret\"".into()));
    assert!(commands.contains(&"REMOVE_NETWORK 1".into()));
    assert!(commands.contains(&"SET_NETWORK 0 disabled 0".into()));
    assert!(!commands.iter().any(|cmd| cmd.contains("SAVE_CONFIG")));
}

#[test]
fn durable_recovery_rejects_changed_endpoint_and_removes_unconfigured_network() {
    let mut candidate = true;
    let mock = Mock::new("lo", move |command, _, _| {
        Some(match command {
            "STATUS" => "wpa_state=DISCONNECTED\naddress=00:00:00:00:00:00\n".into(),
            "INTERFACES" => "lo\n".into(),
            "LIST_NETWORKS" if candidate => format!("{HEADER}0\t\tany\t[DISABLED]\n"),
            "LIST_NETWORKS" => HEADER.into(),
            "GET_NETWORK 0 id_str" | "GET_NETWORK 0 ssid" => "FAIL\n".into(),
            "REMOVE_NETWORK 0" => {
                candidate = false;
                "OK\n".into()
            }
            _ => panic!("unexpected command {command}"),
        })
    });
    let driver = mock.driver("lo");
    let index = crate::network::interface("lo").unwrap().index;
    let identity = open_identity(&mock, index);
    let store = Store::open(&driver.options.state_dir, "lo").unwrap();
    let pending = Pending::Sta {
        marker: "synthetic".into(),
        disconnected: true,
        selected: false,
        id: None,
        networks: std::collections::BTreeMap::default(),
    };
    store.write(&identity, &pending).unwrap();
    assert_eq!(
        fs::metadata(&driver.options.state_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let path: &Path = &driver.options.state_dir.join("lo.journal");
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        driver
            .recover_store(&store, &open_identity(&mock, index + 1))
            .is_err()
    );
    assert!(mock.commands.lock().unwrap().is_empty());
    assert!(store.read().unwrap().is_some());
    driver.recover_store(&store, &identity).unwrap();
    assert!(store.read().unwrap().is_none());
    assert!(
        mock.commands
            .lock()
            .unwrap()
            .contains(&"REMOVE_NETWORK 0".into())
    );
}

#[test]
fn cancelled_group_issues_no_commands() {
    let mock = Mock::new("lo", |_, _, _| None);
    let driver = mock.driver("lo");
    assert!(
        driver
            .prepare(&expired(), &WirelessPlan::new(WifiRole::P2pGo))
            .is_err()
    );
    assert!(mock.commands.lock().unwrap().is_empty());
}

#[test]
fn p2p_recovery_removes_only_matching_owned_group() {
    let mut active = true;
    let mock = Mock::new("lo", move |command, _, _| {
        Some(match command {
            "INTERFACES" => "lo\n".into(),
            "STATUS" if active => {
                "wpa_state=COMPLETED\nmode=P2P GO\naddress=00:00:00:00:00:00\n".into()
            }
            "STATUS" => "wpa_state=INACTIVE\naddress=00:00:00:00:00:00\n".into(),
            "P2P_GROUP_REMOVE lo" => {
                active = false;
                "OK\n".into()
            }
            _ => panic!("unexpected command {command}"),
        })
    });
    let driver = mock.driver("lo");
    let index = crate::network::interface("lo").unwrap().index;
    let identity = open_identity(&mock, index);
    let store = Store::open(&driver.options.state_dir, "lo").unwrap();
    store
        .write(
            &identity,
            &Pending::Group {
                owned: Some(("lo".into(), index + 1)),
            },
        )
        .unwrap();
    assert!(driver.recover_store(&store, &identity).is_err());
    assert!(store.read().unwrap().is_some());
    assert!(
        !mock
            .commands
            .lock()
            .unwrap()
            .contains(&"P2P_GROUP_REMOVE lo".into())
    );
    store
        .write(
            &identity,
            &Pending::Group {
                owned: Some(("lo".into(), index)),
            },
        )
        .unwrap();
    driver.recover_store(&store, &identity).unwrap();
    assert!(store.read().unwrap().is_none());
    assert!(
        mock.commands
            .lock()
            .unwrap()
            .contains(&"P2P_GROUP_REMOVE lo".into())
    );
}

#[test]
fn lease_loss_is_sticky_and_close_is_idempotent() {
    use super::{Binding, Lease};
    use peer_platform::WirelessLease;

    let connected = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&connected);
    let mock = Mock::new("lo", move |command, _, _| {
        assert_eq!(command, "STATUS");
        Some(if flag.load(Ordering::Relaxed) {
            "wpa_state=COMPLETED\nid=9\n".into()
        } else {
            "wpa_state=DISCONNECTED\n".into()
        })
    });
    let driver = mock.driver("lo");
    let index = crate::network::interface("lo").unwrap().index;
    let identity = open_identity(&mock, index);
    let store = Store::open(&driver.options.state_dir, "lo").unwrap();
    // A synthetic already-clean transaction exercises lease ownership without any
    // mutating commands. The lock namespace is separate from the real lo tests.
    let transaction = super::Transaction {
        driver,
        identity,
        store,
        guard: Some(lock(std::process::id() ^ 0x4000_0000).unwrap()),
    };
    let lease = Lease::new(
        Binding {
            name: "lo".into(),
            index,
            source: (Ipv4Addr::LOCALHOST, 0).into(),
        },
        WifiRole::LegacySta,
        Some(9),
        None,
        None,
        transaction,
    )
    .unwrap();
    let lost = lease.loss().subscribe();
    assert!(lease.udp_socket(0).is_ok());
    connected.store(false, Ordering::Relaxed);
    let deadline = Instant::now() + WAIT;
    while !*lost.borrow() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(*lost.borrow());
    connected.store(true, Ordering::Relaxed);
    assert_eq!(
        lease.tcp_socket().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    lease.close().unwrap();
    lease.close().unwrap();
    assert!(lease.is_lost());
}

#[test]
fn active_scan_waits_for_completion_and_returns_results() {
    let mut monitor = None;
    let mock = Mock::new("lo", move |command, address, socket| {
        match command {
            "ATTACH" => { monitor = Some(address.clone()); Some("OK\n".into()) }
            "SCAN" => {
                socket.send_to_addr(b"<3>CTRL-EVENT-SCAN-RESULTS", monitor.as_ref().unwrap()).unwrap();
                Some("OK\n".into())
            }
            "SCAN_RESULTS" => Some("bssid / frequency / signal level / flags / ssid\n00:11:22:33:44:55\t2412\t-40\t[ESS]\tfixture\n".into()),
            "DETACH" => None,
            _ => panic!("unexpected command {command}"),
        }
    });
    let driver = mock.driver("lo");
    let attempt = WirelessAttempt::new(1, 1, Instant::now() + WAIT);
    let results = driver.scan_on_secondary(&attempt).unwrap();
    assert!(results.ends_with("\tfixture\n"));
    assert!(attempt.was_authorized());
}

#[test]
fn p2p_go_and_client_form_and_release_mock_groups() {
    for role in [WifiRole::P2pGo, WifiRole::P2pClient] {
        let mut monitor = None;
        let mut active = false;
        let mock = Mock::new("lo", move |command, address, socket| {
            let reply = match command {
                "PING" => "PONG\n".into(),
                "INTERFACES" => "lo\n".into(),
                "P2P_PEER FIRST" => "FAIL\n".into(),
                "STATUS" => {
                    let mut status = if active {
                        let mode = if role == WifiRole::P2pGo {
                            "P2P GO"
                        } else {
                            "station"
                        };
                        format!("wpa_state=COMPLETED\nmode={mode}\nssid=DIRECT-fixture\n")
                    } else {
                        "wpa_state=INACTIVE\n".into()
                    };
                    status.push_str(
                        "p2p_device_address=00:11:22:33:44:55\naddress=00:00:00:00:00:00\n",
                    );
                    status
                }
                "ATTACH" => {
                    monitor = Some(address.clone());
                    "OK\n".into()
                }
                "DETACH" => return None,
                "P2P_GROUP_ADD" | "P2P_CONNECT 00:11:22:33:44:55 12345670 keypad join" => {
                    assert_eq!(command == "P2P_GROUP_ADD", role == WifiRole::P2pGo);
                    let group_role = if role == WifiRole::P2pGo {
                        "GO"
                    } else {
                        "client"
                    };
                    let event =
                        format!("<3>P2P-GROUP-STARTED lo {group_role} ssid=\"DIRECT-fixture\"");
                    socket
                        .send_to_addr(event.as_bytes(), monitor.as_ref().unwrap())
                        .unwrap();
                    active = true;
                    "OK\n".into()
                }
                "P2P_GET_PASSPHRASE" => "fixture-psk\n".into(),
                "P2P_GROUP_REMOVE lo" => {
                    active = false;
                    "OK\n".into()
                }
                _ => panic!("unexpected command {command}"),
            };
            Some(reply)
        });
        let driver = mock.driver("lo");
        let index = crate::network::interface("lo").unwrap().index;
        let identity = open_identity(&mock, index);
        let store = Store::open(&driver.options.state_dir, "lo").unwrap();
        let guard = lock(std::process::id() ^ 0x3000_0000).unwrap();
        let attempt = WirelessAttempt::new(1, 1, Instant::now() + Duration::from_secs(8));
        let mut plan = WirelessPlan::new(role);
        plan.remote = Some(Ipv4Addr::LOCALHOST.into());
        if role == WifiRole::P2pClient {
            plan.target = Some("00:11:22:33:44:55".into());
            plan.passphrase = Some(b"12345670".to_vec());
        }
        let lease = driver
            .join_group(&attempt, &plan, guard, identity, store)
            .unwrap();
        assert_eq!(lease.role(), role);
        assert_eq!(lease.local_addr(), Ipv4Addr::LOCALHOST);
        if role == WifiRole::P2pGo {
            let creds = lease.credentials().unwrap();
            assert_eq!(creds.ssid, b"DIRECT-fixture");
            assert_eq!(creds.passphrase, b"fixture-psk");
        } else {
            assert!(lease.credentials().is_none());
        }
        let journal = driver.options.state_dir.join("lo.journal");
        let record = fs::read_to_string(&journal).unwrap();
        assert!(!record.contains("fixture-psk") && !record.contains("12345670"));
        lease.close().unwrap();
        assert!(!journal.exists());
        assert!(
            mock.commands
                .lock()
                .unwrap()
                .contains(&"P2P_GROUP_REMOVE lo".into())
        );
    }
}

#[test]
fn p2p_cancellation_after_command_cancels_pending_negotiation() {
    let attempt = WirelessAttempt::new(1, 1, Instant::now() + Duration::from_secs(8));
    let cancel = attempt.clone();
    let mock = Mock::new("lo", move |command, _, _| {
        Some(match command {
            "PING" => "PONG\n".into(),
            "STATUS" => "wpa_state=INACTIVE\np2p_device_address=00:11:22:33:44:55\naddress=00:00:00:00:00:00\n".into(),
            "INTERFACES" => "lo\n".into(),
            "P2P_PEER FIRST" => "FAIL\n".into(),
            "ATTACH" | "P2P_CANCEL" => "OK\n".into(),
            "DETACH" => return None,
            "P2P_GROUP_ADD" => {
                cancel.cancel();
                "OK\n".into()
            }
            _ => panic!("unexpected command {command}"),
        })
    });
    let driver = mock.driver("lo");
    let index = crate::network::interface("lo").unwrap().index;
    let identity = open_identity(&mock, index);
    let store = Store::open(&driver.options.state_dir, "lo").unwrap();
    let guard = lock(std::process::id() ^ 0x5000_0000).unwrap();
    let error = driver
        .join_group(
            &attempt,
            &WirelessPlan::new(WifiRole::P2pGo),
            guard,
            identity,
            store,
        )
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert!(mock.commands.lock().unwrap().contains(&"P2P_CANCEL".into()));
    assert!(!driver.options.state_dir.join("lo.journal").exists());
}
