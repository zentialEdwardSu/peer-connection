use super::*;

#[derive(Default)]
struct MockRadio {
    inbox: Mutex<VecDeque<(i32, u64, Vec<u8>)>>,
    writes: Mutex<Vec<(BleLinkId, Vec<u8>)>>,
    stops: Mutex<usize>,
    starts: Mutex<usize>,
    confirmed_stop: bool,
    central: bool,
    central_writes: Mutex<Vec<(BleLinkId, Vec<u8>)>>,
    scans: Mutex<usize>,
    central_stops: Mutex<usize>,
    reject_start: AtomicBool,
    reject_stop: AtomicBool,
    discovery: Option<Mutex<MockDiscovery>>,
}

type DiscoveryFrame = (BleGeneration, i32, BleLinkId, Vec<u8>);

#[derive(Default)]
struct MockDiscovery {
    scan: Option<BleGeneration>,
    advertiser: Option<(BleGeneration, [u8; 10])>,
    frames: VecDeque<DiscoveryFrame>,
    candidate_hint: [u8; 10],
    writes: Vec<(BleGeneration, BleLinkId, Vec<u8>)>,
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

    fn central_supported(&self) -> bool {
        self.central
    }

    fn scan(&self) -> Result<BleStartState, Error> {
        *self.scans.lock().unwrap() += 1;
        Ok(BleStartState::Ready)
    }

    fn connect(&self, candidate: CandidateId) -> Result<(), Error> {
        assert_eq!(candidate, CandidateId(91));
        self.push((2, LINK.0, vec![23, 0]));
        Ok(())
    }

    fn write(&self, link: BleLinkId, bytes: &[u8]) -> Result<(), Error> {
        self.central_writes
            .lock()
            .unwrap()
            .push((link, bytes.to_vec()));
        Ok(())
    }

    fn stop_central(&self) -> Result<(), Error> {
        *self.central_stops.lock().unwrap() += 1;
        self.inbox.lock().unwrap().clear();
        if self.reject_stop.load(Ordering::Acquire) {
            return Err(io::Error::other("mock Central stop unconfirmed").into());
        }
        Ok(())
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

    fn discovery_supported(&self) -> bool {
        self.discovery.is_some()
    }

    fn discovery_scan(&self, generation: BleGeneration) -> Result<(), Error> {
        self.discovery.as_ref().unwrap().lock().unwrap().scan = Some(generation);
        Ok(())
    }

    fn discovery_advertise(&self, generation: BleGeneration, hint: [u8; 10]) -> Result<(), Error> {
        self.discovery.as_ref().unwrap().lock().unwrap().advertiser = Some((generation, hint));
        Ok(())
    }

    fn discovery_connect(
        &self,
        generation: BleGeneration,
        candidate: CandidateId,
        hint: [u8; 10],
    ) -> Result<(), Error> {
        let mut discovery = self.discovery.as_ref().unwrap().lock().unwrap();
        if discovery.scan != Some(generation)
            || discovery.advertiser.is_some()
            || candidate != CandidateId(91)
            || discovery.candidate_hint != hint
        {
            return Err(stale().into());
        }
        discovery
            .frames
            .push_back((generation, 2, LINK, vec![23, 0]));
        Ok(())
    }

    fn discovery_send(
        &self,
        generation: BleGeneration,
        link: BleLinkId,
        data: &[u8],
    ) -> Result<(), Error> {
        self.discovery
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .writes
            .push((generation, link, data.to_vec()));
        Ok(())
    }

    fn discovery_disconnect(
        &self,
        generation: BleGeneration,
        link: BleLinkId,
    ) -> Result<(), Error> {
        self.discovery
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .frames
            .push_back((generation, 3, link, vec![]));
        Ok(())
    }

    fn discovery_stop(&self, generation: BleGeneration) -> Result<(), Error> {
        if self.reject_stop.load(Ordering::Acquire) {
            return Err(io::Error::other("mock discovery stop is unconfirmed").into());
        }
        let mut discovery = self.discovery.as_ref().unwrap().lock().unwrap();
        if discovery.scan == Some(generation) {
            discovery.scan = None;
        }
        if discovery
            .advertiser
            .is_some_and(|(owner, _)| owner == generation)
        {
            discovery.advertiser = None;
        }
        Ok(())
    }

    fn discovery_poll(
        &self,
        payload: &mut [u8; MAX_VALUE],
        _: i32,
    ) -> Result<Option<(BleGeneration, BlePoll)>, Error> {
        let frame = self
            .discovery
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .frames
            .pop_front();
        if let Some((generation, kind, link, data)) = frame {
            payload[..data.len()].copy_from_slice(&data);
            return Ok(Some((
                generation,
                BlePoll {
                    kind,
                    link,
                    len: data.len(),
                },
            )));
        }
        thread::sleep(Duration::from_millis(1));
        Ok(None)
    }
}

const GEN: BleGeneration = BleGeneration(1);
const LINK: BleLinkId = BleLinkId(17);

#[test]
fn discovery_preserves_scan_generation_through_advertiser_stop_and_exact_takeover() {
    let radio = Arc::new(MockRadio {
        central: true,
        confirmed_stop: true,
        discovery: Some(Mutex::default()),
        ..MockRadio::default()
    });
    let ble = WindowsBle::new(radio.clone(), true, Arc::new(()));
    let mock = radio.discovery.as_ref().unwrap();
    let adv = BleGeneration(2);
    let hint = [0xd1, 0x1f, 0x81, 0x73, 0x4a, 0xb2, 0x10, 0x7c, 0x55, 0xe9];
    let mut updated = hint;
    updated[0] = 0xd2;
    updated[5] += 1;
    let advertise_candidate = |hint: [u8; 10]| {
        let mut state = mock.lock().unwrap();
        state.candidate_hint = hint;
        let mut payload = hint.to_vec();
        payload.extend((-64i16).to_le_bytes());
        payload.push(2);
        state.frames.push_back((GEN, 8, BleLinkId(91), payload));
    };

    assert!(ble.supports_dual_discovery());
    ble.start_discovery_scan(GEN).unwrap();
    assert_eq!(
        next(&ble),
        BleEvent::Started {
            generation: GEN,
            state: BleStartState::Ready
        }
    );
    ble.start_discovery_advertising(adv, hint).unwrap();
    assert_eq!(
        next(&ble),
        BleEvent::Started {
            generation: adv,
            state: BleStartState::Ready
        }
    );
    assert!(ble.start_scan(BleGeneration(3)).is_err());
    assert!(ble.connect_discovered(GEN, CandidateId(91), hint).is_err());
    advertise_candidate(hint);
    assert!(
        matches!(next(&ble), BleEvent::CandidateFound { generation: GEN, candidate }
        if candidate.id == CandidateId(91) && candidate.service_data == Some(hint.to_vec()) &&
            candidate.rssi == Some(-64) && candidate.connectable == Some(true))
    );

    radio.reject_stop.store(true, Ordering::Release);
    assert!(ble.stop(adv).is_err());
    advertise_candidate(updated);
    assert!(
        matches!(next(&ble), BleEvent::CandidateFound { generation: GEN, candidate }
        if candidate.id == CandidateId(91) && candidate.service_data == Some(updated.to_vec()))
    );
    radio.reject_stop.store(false, Ordering::Release);
    ble.stop(adv).unwrap();
    assert_eq!(next(&ble), BleEvent::Stopped { generation: adv });
    assert!(ble.connect_discovered(GEN, CandidateId(91), hint).is_err());
    mock.lock()
        .unwrap()
        .frames
        .push_back((adv, 2, LINK, vec![23, 0]));
    ble.connect_discovered(GEN, CandidateId(91), updated)
        .unwrap();
    assert_eq!(
        next(&ble),
        BleEvent::LinkReady {
            generation: GEN,
            link: LINK,
            mtu: 23
        }
    );
    assert!(ble.send(adv, LINK, b"retired").is_err());
    ble.send(GEN, LINK, b"record").unwrap();
    assert_eq!(
        mock.lock().unwrap().writes,
        [(GEN, LINK, b"record".to_vec())]
    );
    ble.disconnect(GEN, LINK).unwrap();
    assert_eq!(
        next(&ble),
        BleEvent::LinkClosed {
            generation: GEN,
            link: LINK
        }
    );
    ble.stop(GEN).unwrap();
    assert_eq!(next(&ble), BleEvent::Stopped { generation: GEN });
}

#[test]
fn discovery_preserves_an_inbound_link_when_watcher_stops() {
    let radio = Arc::new(MockRadio {
        central: true,
        confirmed_stop: true,
        discovery: Some(Mutex::default()),
        ..MockRadio::default()
    });
    let ble = WindowsBle::new(radio.clone(), true, Arc::new(()));
    let mock = radio.discovery.as_ref().unwrap();
    let adv = BleGeneration(2);
    let hint = [0xd2, 0x1e, 0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd];
    ble.start_discovery_scan(GEN).unwrap();
    assert_eq!(next(&ble).generation(), GEN);
    ble.start_discovery_advertising(adv, hint).unwrap();
    assert_eq!(next(&ble).generation(), adv);
    mock.lock()
        .unwrap()
        .frames
        .push_back((adv, 2, LINK, vec![23, 0]));
    assert_eq!(
        next(&ble),
        BleEvent::LinkReady {
            generation: adv,
            link: LINK,
            mtu: 23
        }
    );
    ble.stop(GEN).unwrap();
    assert_eq!(next(&ble), BleEvent::Stopped { generation: GEN });
    assert!(ble.start_discovery_scan(BleGeneration(3)).is_err());
    mock.lock()
        .unwrap()
        .frames
        .push_back((adv, 1, LINK, b"request".to_vec()));
    assert_eq!(
        next(&ble),
        BleEvent::RecordReceived {
            generation: adv,
            link: LINK,
            bytes: b"request".to_vec()
        }
    );
    ble.send(adv, LINK, b"reply").unwrap();
    assert_eq!(
        mock.lock().unwrap().writes,
        [(adv, LINK, b"reply".to_vec())]
    );
    ble.stop(adv).unwrap();
    assert_eq!(next(&ble), BleEvent::Stopped { generation: adv });
}

#[test]
fn central_maps_candidates_and_dispatches_only_gatt_writes() {
    let radio = Arc::new(MockRadio {
        central: true,
        confirmed_stop: true,
        ..MockRadio::default()
    });
    let ble = WindowsBle::new(radio.clone(), true, Arc::new(()));
    assert_eq!(ble.roles(), [BleRole::Peripheral, BleRole::Central]);
    ble.start_scan(GEN).unwrap();
    assert!(ble.start_advertising(BleGeneration(2), None).is_err());
    assert!(matches!(
        next(&ble),
        BleEvent::Started {
            generation: GEN,
            ..
        }
    ));
    radio.push((7, 91, vec![]));
    let BleEvent::CandidateFound {
        generation: GEN,
        candidate,
    } = next(&ble)
    else {
        panic!("expected opaque Central candidate");
    };
    assert_eq!(candidate.id, CandidateId(91));
    assert_eq!(candidate.connectable, None);
    assert!(candidate.service_data.is_none());
    assert!(ble.connect(BleGeneration(2), candidate.id).is_err());
    ble.connect(GEN, candidate.id).unwrap();
    assert!(matches!(
        next(&ble),
        BleEvent::LinkReady {
            generation: GEN,
            link: LINK,
            mtu: 23
        }
    ));
    radio.push((4, LINK.0, vec![247, 0]));
    assert!(matches!(
        next(&ble),
        BleEvent::MtuChanged {
            generation: GEN,
            link: LINK,
            mtu: 247
        }
    ));
    ble.send(GEN, LINK, &[1, 2]).unwrap();
    assert_eq!(
        *radio.central_writes.lock().unwrap(),
        vec![(LINK, vec![1, 2])]
    );
    assert!(radio.writes.lock().unwrap().is_empty());
    ble.disconnect(GEN, LINK).unwrap();
    assert!(matches!(
        next(&ble),
        BleEvent::LinkClosed {
            generation: GEN,
            link: LINK
        }
    ));
    ble.stop(GEN).unwrap();
    assert!(matches!(next(&ble), BleEvent::Stopped { generation: GEN }));
    assert_eq!(*radio.central_stops.lock().unwrap(), 1);
    assert_eq!(*radio.stops.lock().unwrap(), 0);
}

#[test]
fn central_overflow_and_unconfirmed_stop_block_new_generations() {
    let radio = Arc::new(MockRadio {
        central: true,
        ..MockRadio::default()
    });
    let ble = WindowsBle::new(radio.clone(), false, Arc::new(()));
    ble.start_scan(GEN).unwrap();
    let _ = next(&ble);
    radio.reject_stop.store(true, Ordering::Release);
    radio.push((5, 0, vec![]));
    assert!(matches!(
        next(&ble),
        BleEvent::Failed {
            reason: BleFailure::Overflow,
            ..
        }
    ));
    assert!(ble.stop(GEN).is_err());
    assert!(ble.stop(GEN).is_err());
    assert!(ble.start_scan(BleGeneration(2)).is_err());
    radio.reject_stop.store(false, Ordering::Release);
    ble.stop(GEN).unwrap();
    ble.start_scan(BleGeneration(2)).unwrap();
    ble.stop(BleGeneration(2)).unwrap();
}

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

#[test]
fn poisoned_inbox_and_worker_still_allow_poll_and_drop() {
    let ble = WindowsBle::new(Arc::new(MockRadio::default()), true, Arc::new(()));
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _worker = ble.worker.lock().unwrap();
        let mut inbox = ble.events.inbox.lock().unwrap();
        inbox.active = Some(GEN);
        panic!("simulate worker panic");
    }));
    assert!(poisoned.is_err());
    assert!(ble.next_event(Duration::from_millis(1)).unwrap().is_none());
    drop(ble);
}
