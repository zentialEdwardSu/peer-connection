use std::{
    env, fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use super::{wire::Transport, *};

const WAIT: Duration = Duration::from_secs(2);
const GENERATION: BleGeneration = BleGeneration(7);
const LINK: BleLinkId = BleLinkId(42);
static COUNTER: AtomicUsize = AtomicUsize::new(0);

#[test]
fn dynamic_candidate_replacement_and_exact_service() {
    let mock = Mock::new("d1");
    let driver = mock.driver();
    launch_mock(|| driver.start_discovery_scan(GENERATION)).unwrap();
    assert!(matches!(next(&driver), BleEvent::Started { .. }));
    let hint = [0xd1, 0x1f, 0x81, 0x73, 0x4a, 0xb2, 0x10, 0x7c, 0x55, 0xe9];
    loop {
        let BleEvent::CandidateFound { candidate, .. } = next(&driver) else {
            panic!("missing candidate")
        };
        if candidate.rssi == Some(-51) {
            assert_eq!(candidate.service_data.unwrap(), hint);
            assert!(driver.connect(GENERATION, candidate.id).is_err());
            let mut stale = hint;
            stale[9] ^= 1;
            assert!(
                driver
                    .connect_discovered(GENERATION, candidate.id, stale)
                    .is_err()
            );
            driver
                .connect_discovered(GENERATION, candidate.id, hint)
                .unwrap();
            break;
        }
    }
    assert!(matches!(next(&driver), BleEvent::LinkReady { .. }));
    driver.stop(GENERATION).unwrap();
}

#[test]
fn dynamic_scan_round_confirms_helper_exit() {
    let mock = Mock::new("round-ended");
    let driver = mock.driver();
    launch_mock(|| driver.start_discovery_scan(GENERATION)).unwrap();
    assert!(matches!(
        next(&driver),
        BleEvent::Stopped { .. } | BleEvent::Started { .. }
    ));
    if driver
        .shared
        .run
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .socket
        .is_some()
    {
        assert!(matches!(next(&driver), BleEvent::Stopped { .. }));
    }
    driver.stop(GENERATION).unwrap();
}

#[test]
fn closing_accepts_the_current_links_unsolicited_close() {
    let phase = Phase::Closing(LINK, 12);
    assert!(closes(phase, LINK, 0));
    assert!(closes(phase, LINK, 12));
    assert!(!closes(phase, LINK, 11));
    assert!(!closes(phase, BleLinkId(43), 0));
}

struct Mock {
    dir: PathBuf,
}

impl Mock {
    fn new(scenario: &str) -> Self {
        let python = Command::new("python3")
            .args(["-c", "import os; print(os.readlink('/proc/self/exe'))"])
            .output()
            .expect("Kindle driver mock tests require python3");
        assert!(python.status.success());
        let python = String::from_utf8(python.stdout).unwrap();
        let dir = loop {
            let index = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir =
                env::temp_dir().join(format!("peer-kindle-ble-{}-{index}", std::process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => break dir,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("cannot create mock helper directory: {error}"),
            }
        };
        let helper = dir.join("helper");
        fs::write(
            &helper,
            format!(
                "#!{} -I\nSCENARIO = {scenario:?}\n{}",
                python.trim(),
                include_str!("mock_helper.py")
            ),
        )
        .unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
        Self { dir }
    }

    fn driver(&self) -> KindleBleDriver {
        KindleBleDriver::new(self.dir.join("helper")).unwrap()
    }

    fn wait_for(&self, name: &str) -> PathBuf {
        let path = self.dir.join(name);
        assert!(
            until(|| path.is_file()),
            "mock helper did not create {name}"
        );
        path
    }

    fn pid(&self) -> u32 {
        fs::read_to_string(self.wait_for("pid"))
            .unwrap()
            .parse()
            .unwrap()
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        if thread::panicking()
            && let Ok(error) = fs::read_to_string(self.dir.join("error"))
        {
            eprintln!("{error}");
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn until(mut ready: impl FnMut() -> bool) -> bool {
    let began = Instant::now();
    while !ready() {
        if began.elapsed() >= WAIT {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
    true
}

fn next(driver: &KindleBleDriver) -> BleEvent {
    driver.next_event(WAIT).unwrap().unwrap()
}

fn launch_mock(mut start: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    let began = Instant::now();
    loop {
        match start() {
            // A concurrent fork can briefly inherit the generated script's writable fd.
            Err(error)
                if error.kind() == io::ErrorKind::ExecutableFileBusy && began.elapsed() < WAIT =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            result => return result,
        }
    }
}

fn scan(driver: &KindleBleDriver, transport: Transport) -> CandidateId {
    launch_mock(|| driver.start(GENERATION, || Socket::pair(transport))).unwrap();
    assert_eq!(
        next(driver),
        BleEvent::Started {
            generation: GENERATION,
            state: BleStartState::Ready
        }
    );
    let BleEvent::CandidateFound {
        generation,
        candidate,
    } = next(driver)
    else {
        panic!("missing candidate");
    };
    assert_eq!(generation, GENERATION);
    assert_eq!(candidate.id, CandidateId(12));
    assert_eq!(candidate.rssi, Some(-51));
    assert_eq!(candidate.service_data, Some(vec![1, 2]));
    assert_eq!(candidate.connectable, None);
    candidate.id
}

fn connected(driver: &KindleBleDriver, transport: Transport) {
    let candidate = scan(driver, transport);
    assert!(driver.connect(GENERATION, CandidateId(13)).is_err());
    driver.connect(GENERATION, candidate).unwrap();
    assert_eq!(
        next(driver),
        BleEvent::LinkReady {
            generation: GENERATION,
            link: LINK,
            mtu: 247
        }
    );
    let timing = driver.timing(GENERATION).unwrap();
    assert!(timing.cold_start < WAIT);
    assert_eq!(timing.phases_ms, Some([1, 2, 3, 4, 5, 6]));
}

fn reaped(pid: u32) -> bool {
    !Path::new("/proc").join(pid.to_string()).exists()
}

#[test]
fn sends_and_filters_stale_operations_on_both_transports() {
    for transport in [Transport::Seqpacket, Transport::Stream] {
        let mock = Mock::new("normal");
        let driver = mock.driver();
        assert_eq!(driver.roles(), [BleRole::Central]);
        assert!(driver.start_advertising(GENERATION, None).is_err());
        connected(&driver, transport);
        let pid = mock.pid();
        assert!(driver.start_scan(GENERATION).is_err());
        assert!(driver.send(BleGeneration(6), LINK, b"value").is_err());
        assert!(driver.send(GENERATION, BleLinkId(41), b"value").is_err());
        assert!(driver.send(GENERATION, LINK, &[]).is_err());
        assert!(driver.send(GENERATION, LINK, &[0; 245]).is_err());
        driver.stop(BleGeneration(6)).unwrap();
        driver.send(GENERATION, LINK, b"value").unwrap();
        assert_eq!(
            next(&driver),
            BleEvent::MtuChanged {
                generation: GENERATION,
                link: LINK,
                mtu: 185
            }
        );
        assert_eq!(
            next(&driver),
            BleEvent::RecordReceived {
                generation: GENERATION,
                link: LINK,
                bytes: b"response".to_vec()
            }
        );
        driver.disconnect(GENERATION, LINK).unwrap();
        assert_eq!(
            next(&driver),
            BleEvent::LinkClosed {
                generation: GENERATION,
                link: LINK
            }
        );
        assert!(driver.send(GENERATION, LINK, b"value").is_err());
        driver.stop(GENERATION).unwrap();
        assert_eq!(
            next(&driver),
            BleEvent::Stopped {
                generation: GENERATION
            }
        );
        assert!(reaped(pid));
    }
}

#[test]
fn stop_interrupts_a_blocked_writer_and_consumer() {
    let mock = Mock::new("blocked");
    let driver = mock.driver();
    connected(&driver, Transport::Seqpacket);
    let pid = mock.pid();
    thread::scope(|scope| {
        let send = scope.spawn(|| driver.send(GENERATION, LINK, b"value"));
        mock.wait_for("blocked");
        let event = scope.spawn(|| driver.next_event(Duration::from_secs(30)));
        driver.stop(GENERATION).unwrap();
        assert_eq!(
            send.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(
            event.join().unwrap().unwrap(),
            Some(BleEvent::Stopped {
                generation: GENERATION
            })
        );
    });
    assert!(reaped(pid));
    assert!(driver.start_scan(GENERATION).is_err());
    launch_mock(|| driver.start_scan(BleGeneration(GENERATION.0 + 1))).unwrap();
    driver.stop(BleGeneration(GENERATION.0 + 1)).unwrap();
}

#[test]
fn terminal_failure_is_available_before_eof_and_after_stop() {
    for (scenario, transport) in [
        ("failed-connect", Transport::Seqpacket),
        ("failed-connect-eof", Transport::Stream),
    ] {
        let mock = Mock::new(scenario);
        let driver = mock.driver();
        let candidate = scan(&driver, transport);
        driver.connect(GENERATION, candidate).unwrap();
        let pid = mock.pid();
        assert_eq!(
            next(&driver),
            BleEvent::Failed {
                generation: GENERATION,
                link: None,
                reason: BleFailure::Platform,
            }
        );
        assert_eq!(
            driver.next_event(Duration::ZERO).unwrap_err().to_string(),
            "Kindle BLE platform operation failed"
        );
        assert_eq!(
            driver.stop(GENERATION).unwrap_err().to_string(),
            "Kindle BLE platform operation failed"
        );
        assert_eq!(
            driver.failure(GENERATION),
            Some(KindleBleFailure {
                reason: BleFailure::Platform,
                details: Some(KindleBleFailureDetails {
                    stage: KindleBleFailureStage::PreLinkCallback,
                    status: Some(10),
                    state: Some(3),
                    attempts: 2,
                }),
            })
        );
        assert_eq!(driver.failure(BleGeneration(GENERATION.0 - 1)), None);
        assert!(reaped(pid));
    }
}

#[test]
fn reads_a_buffered_failure_after_a_command_write_error() {
    let mock = Mock::new("failure-wins-write");
    let driver = mock.driver();
    let candidate = scan(&driver, Transport::Seqpacket);
    let mut slot = driver.shared.run.lock().unwrap();
    fs::write(mock.dir.join("trigger"), b"").unwrap();
    mock.wait_for("terminal-packet");
    // Hold the reader back until the next command encounters the closed peer.
    let error = slot
        .as_mut()
        .unwrap()
        .command(CONNECT, candidate.0, &[])
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    drop(slot);
    assert_eq!(
        next(&driver),
        BleEvent::Failed {
            generation: GENERATION,
            link: None,
            reason: BleFailure::Unavailable,
        },
    );
    assert_eq!(
        driver.stop(GENERATION).unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
}

#[test]
fn helper_exit_with_unread_start_ends_the_event_stream() {
    for transport in [Transport::Seqpacket, Transport::Stream] {
        let mock = Mock::new("exit-with-unread-start");
        let driver = mock.driver();
        launch_mock(|| driver.start(GENERATION, || Socket::pair(transport))).unwrap();
        assert_eq!(
            driver.next_event(WAIT).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(driver.failure(GENERATION), None);
        assert_eq!(
            driver.stop(GENERATION).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert!(reaped(mock.pid()));
    }
}

#[test]
fn failure_and_abrupt_death_wake_a_blocked_writer_and_consumer() {
    for scenario in ["failed-write", "dead-write"] {
        let mock = Mock::new(scenario);
        let driver = mock.driver();
        connected(&driver, Transport::Seqpacket);
        let pid = mock.pid();
        let expected_kind = if scenario == "failed-write" {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::UnexpectedEof
        };
        thread::scope(|scope| {
            let send = scope.spawn(|| driver.send(GENERATION, LINK, b"value"));
            mock.wait_for("blocked");
            let event = scope.spawn(|| driver.next_event(WAIT));
            let began = Instant::now();
            fs::write(mock.dir.join("exit"), b"").unwrap();
            let report = event.join().unwrap();
            assert_eq!(send.join().unwrap().unwrap_err().kind(), expected_kind);
            assert!(began.elapsed() < WAIT);
            if scenario == "failed-write" {
                assert_eq!(
                    report.unwrap(),
                    Some(BleEvent::Failed {
                        generation: GENERATION,
                        link: Some(LINK),
                        reason: BleFailure::PermissionDenied,
                    })
                );
            } else {
                assert_eq!(report.unwrap_err().kind(), expected_kind);
                assert_eq!(driver.failure(GENERATION), None);
            }
        });
        assert_eq!(driver.stop(GENERATION).unwrap_err().kind(), expected_kind);
        assert!(reaped(pid));
    }
}

#[test]
fn validates_typed_failures_and_accepts_legacy_reasons() {
    assert_eq!(
        failure(&[3]).unwrap(),
        KindleBleFailure {
            reason: BleFailure::Unavailable,
            details: None,
        }
    );
    let mut extension = [5, 1, 0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0];
    assert_eq!(
        failure(&extension).unwrap().details,
        Some(KindleBleFailureDetails {
            stage: KindleBleFailureStage::PreLinkConnect,
            status: None,
            state: None,
            attempts: 0,
        })
    );
    assert!(failure(&extension[..10]).is_err());
    assert!(failure(&[0]).is_err());
    extension[10] = 4;
    assert!(failure(&extension).is_err());
    extension[10] = 1;
    extension[1] = u8::MAX;
    assert!(failure(&extension).is_err());
}

#[test]
fn rejects_uncorrelated_write_acknowledgement() {
    let mock = Mock::new("wrong-write");
    let driver = mock.driver();
    connected(&driver, Transport::Stream);
    let pid = mock.pid();
    assert_eq!(
        driver.send(GENERATION, LINK, b"value").unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(until(|| reaped(pid)));
    assert_eq!(
        driver.stop(GENERATION).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn caps_queued_record_bytes_and_reaps_failed_helper() {
    let mock = Mock::new("overflow");
    let driver = mock.driver();
    connected(&driver, Transport::Seqpacket);
    let pid = mock.pid();
    driver.send(GENERATION, LINK, b"value").unwrap();
    assert!(until(|| reaped(pid)));
    assert_eq!(
        next(&driver),
        BleEvent::Failed {
            generation: GENERATION,
            link: None,
            reason: BleFailure::Overflow
        }
    );
    assert!(driver.stop(GENERATION).is_err());
}

#[test]
fn kills_and_waits_for_an_unresponsive_helper() {
    let mock = Mock::new("hung");
    let driver = mock.driver();
    connected(&driver, Transport::Stream);
    let pid = mock.pid();
    let began = Instant::now();
    assert_eq!(
        driver.stop(GENERATION).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(began.elapsed() >= CLEANUP_TIMEOUT);
    assert!(began.elapsed() < CLEANUP_TIMEOUT + WAIT);
    assert!(reaped(pid));
}
