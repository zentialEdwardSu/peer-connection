use super::*;

#[derive(Default)]
struct MockRadio {
    inbox: Mutex<VecDeque<(i32, u64, Vec<u8>)>>,
    writes: Mutex<Vec<(BleLinkId, Vec<u8>)>>,
    stops: Mutex<usize>,
    starts: Mutex<usize>,
    confirmed_stop: bool,
    reject_start: AtomicBool,
    reject_stop: AtomicBool,
}

impl MockRadio {
    fn push(&self, event: (i32, u64, Vec<u8>)) {
        self.inbox.lock().unwrap().push_back(event);
    }
}

impl RadioApi for MockRadio {
    fn supports_confirmed_stop(&self) -> bool {
        self.confirmed_stop
    }

    fn start(&self, hint: &[u8]) -> Result<BleStartState, Error> {
        *self.starts.lock().unwrap() += 1;
        if self.reject_start.load(Ordering::Acquire) {
            return Err(io::Error::other("mock provider aborted").into());
        }
        Ok(if hint.is_empty() {
            BleStartState::Ready
        } else {
            BleStartState::ReadyWithoutHint
        })
    }

    fn stop(&self) -> Result<(), Error> {
        self.inbox.lock().unwrap().clear();
        *self.stops.lock().unwrap() += 1;
        if self.reject_stop.load(Ordering::Acquire) {
            return Err(io::Error::other("mock provider stop not confirmed").into());
        }
        Ok(())
    }

    fn notify(&self, link: BleLinkId, bytes: &[u8]) -> Result<(), Error> {
        self.writes.lock().unwrap().push((link, bytes.to_vec()));
        Ok(())
    }

    fn disconnect(&self, link: BleLinkId) -> Result<(), Error> {
        self.push((3, link.0, vec![]));
        Ok(())
    }

    fn poll(&self, payload: &mut [u8; MAX_VALUE], _: i32) -> Result<Option<BlePoll>, Error> {
        if let Some((kind, link, data)) = self.inbox.lock().unwrap().pop_front() {
            payload[..data.len()].copy_from_slice(&data);
            return Ok(Some(BlePoll {
                kind,
                link: BleLinkId(link),
                len: data.len(),
            }));
        }
        thread::sleep(Duration::from_millis(1));
        Ok(None)
    }
}

const GEN: BleGeneration = BleGeneration(1);
const LINK: BleLinkId = BleLinkId(17);

fn next(ble: &WindowsBle) -> BleEvent {
    ble.next_event(Duration::from_secs(2)).unwrap().unwrap()
}

#[test]
fn legacy_bridge_supports_diagnostic_advertising_and_stop() {
    let radio = Arc::new(MockRadio::default());
    let ble = WindowsBle::new(radio.clone(), true, Arc::new(()));
    assert_eq!(ble.roles(), vec![BleRole::Peripheral]);
    assert!(!ble.supports_confirmed_stop());
    ble.start_advertising(GEN, Some(&[1])).unwrap();
    assert!(matches!(
        next(&ble),
        BleEvent::Started {
            generation: GEN,
            state: BleStartState::ReadyWithoutHint
        }
    ));
    assert!(ble.send(GEN, LINK, b"before CCCD").is_err());
    radio.push((1, LINK.0, b"before CCCD".to_vec()));
    radio.push((2, LINK.0, vec![23, 0]));
    radio.push((4, LINK.0, vec![0, 2]));
    radio.push((1, LINK.0, b"challenge".to_vec()));
    assert_eq!(
        next(&ble),
        BleEvent::LinkReady {
            generation: GEN,
            link: LINK,
            mtu: 23
        }
    );
    assert_eq!(
        next(&ble),
        BleEvent::MtuChanged {
            generation: GEN,
            link: LINK,
            mtu: 512
        }
    );
    assert_eq!(
        next(&ble),
        BleEvent::RecordReceived {
            generation: GEN,
            link: LINK,
            bytes: b"challenge".to_vec()
        }
    );
    assert!(ble.send(BleGeneration(7), LINK, b"stale").is_err());
    ble.send(GEN, LINK, b"echo").unwrap();
    assert_eq!(
        *radio.writes.lock().unwrap(),
        vec![(LINK, b"echo".to_vec())]
    );
    ble.disconnect(GEN, LINK).unwrap();
    assert_eq!(
        next(&ble),
        BleEvent::LinkClosed {
            generation: GEN,
            link: LINK
        }
    );
    assert!(ble.send(GEN, LINK, b"after close").is_err());
    radio.push((1, LINK.0, b"after close".to_vec()));
    radio.push((2, LINK.0 + 1, vec![23, 0]));
    assert!(matches!(
        next(&ble),
        BleEvent::LinkReady {
            link: BleLinkId(18),
            ..
        }
    ));
    ble.stop(GEN).unwrap();
    assert_eq!(next(&ble), BleEvent::Stopped { generation: GEN });

    let restarted = BleGeneration(2);
    ble.start_advertising(restarted, None).unwrap();
    ble.stop(GEN).unwrap();
    assert!(matches!(
        next(&ble),
        BleEvent::Started {
            generation: BleGeneration(2),
            state: BleStartState::Ready
        }
    ));
    assert!(ble.send(GEN, LINK, b"stale").is_err());
    ble.stop(restarted).unwrap();
    assert!(ble.start_advertising(GEN, None).is_err());
    assert_eq!(*radio.starts.lock().unwrap(), 2);
}

#[test]
fn aborted_start_is_never_reported_as_ready() {
    let radio = Arc::new(MockRadio::default());
    radio.reject_start.store(true, Ordering::Release);
    let ble = WindowsBle::new(radio.clone(), true, Arc::new(()));
    assert!(ble.start_advertising(GEN, None).is_err());
    assert_eq!(next(&ble), failed(GEN, None, BleFailure::Platform));
    assert_eq!(*radio.stops.lock().unwrap(), 1);
}

#[test]
fn failed_stop_does_not_publish_a_stopped_event() {
    let radio = Arc::new(MockRadio {
        confirmed_stop: true,
        ..MockRadio::default()
    });
    radio.reject_stop.store(true, Ordering::Release);
    let ble = WindowsBle::new(radio, true, Arc::new(()));
    assert!(ble.supports_confirmed_stop());
    ble.start_advertising(GEN, None).unwrap();
    assert!(matches!(next(&ble), BleEvent::Started { .. }));
    assert!(ble.stop(GEN).is_err());
    assert_eq!(ble.next_event(Duration::ZERO).unwrap(), None);
}

#[test]
fn confirmed_stop_publishes_stopped_after_the_native_call() {
    let radio = Arc::new(MockRadio {
        confirmed_stop: true,
        ..MockRadio::default()
    });
    let ble = WindowsBle::new(radio.clone(), true, Arc::new(()));
    assert!(ble.supports_confirmed_stop());
    ble.start_advertising(GEN, None).unwrap();
    assert!(matches!(next(&ble), BleEvent::Started { .. }));
    ble.stop(GEN).unwrap();
    assert_eq!(*radio.stops.lock().unwrap(), 1);
    assert_eq!(next(&ble), BleEvent::Stopped { generation: GEN });
}

#[test]
fn native_overflow_and_rust_overflow_are_terminal() {
    for native_overflow in [true, false] {
        let radio = Arc::new(MockRadio::default());
        let ble = WindowsBle::new(radio.clone(), true, Arc::new(()));
        ble.start_advertising(GEN, None).unwrap();
        assert!(matches!(next(&ble), BleEvent::Started { .. }));
        radio.push((2, LINK.0, vec![23, 0]));
        assert!(matches!(next(&ble), BleEvent::LinkReady { .. }));
        if native_overflow {
            radio.push((5, LINK.0, vec![]));
        } else {
            for _ in 0..=MAX_QUEUED_BYTES / MAX_VALUE {
                radio.push((1, LINK.0, vec![7; MAX_VALUE]));
            }
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while *radio.stops.lock().unwrap() == 0 {
            assert!(std::time::Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(next(&ble), failed(GEN, Some(LINK), BleFailure::Overflow));
        assert_eq!(
            next(&ble),
            BleEvent::LinkClosed {
                generation: GEN,
                link: LINK
            }
        );
        assert_eq!(next(&ble), BleEvent::Stopped { generation: GEN });
        assert!(ble.send(GEN, LINK, b"after overflow").is_err());
    }
}

#[test]
fn stopping_wakes_a_long_wait_and_stale_stop_does_not_stop_restart() {
    let radio = Arc::new(MockRadio::default());
    let ble = WindowsBle::new(radio, true, Arc::new(()));
    ble.start_advertising(GEN, None).unwrap();
    assert!(matches!(next(&ble), BleEvent::Started { .. }));
    thread::scope(|scope| {
        let wait = || ble.next_event(Duration::from_secs(30)).unwrap();
        let first = scope.spawn(wait);
        let second = scope.spawn(wait);
        ble.stop(GEN).unwrap();
        let outcomes = [first.join().unwrap(), second.join().unwrap()];
        assert!(outcomes.contains(&Some(BleEvent::Stopped { generation: GEN })));
        assert!(outcomes.contains(&None));
    });
    assert_eq!(ble.next_event(Duration::from_secs(30)).unwrap(), None);
    let restarted = BleGeneration(2);
    ble.start_advertising(restarted, None).unwrap();
    ble.stop(GEN).unwrap();
    assert_eq!(
        next(&ble),
        BleEvent::Started {
            generation: restarted,
            state: BleStartState::Ready
        }
    );
}
