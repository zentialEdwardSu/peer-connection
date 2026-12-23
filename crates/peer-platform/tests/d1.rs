//! Offline D1 wire vectors and single-owner takeover tests.
use peer_platform::{
    BleCandidate, BleDiscovery, BleDriver, BleEvent, BleGeneration, BleLinkId, BleRole,
    CandidateId, D1Hint,
};
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

const WIN: [u8; 10] = [0xd1, 0x1e, 0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd];
const PHONE: [u8; 10] = [0xd1, 0x1f, 0x81, 0x73, 0x4a, 0xb2, 0x10, 0x7c, 0x55, 0xe9];
const SCAN: BleGeneration = BleGeneration(1);
const ADV: BleGeneration = BleGeneration(2);
const ID: CandidateId = CandidateId(8);
const LINK: BleLinkId = BleLinkId(17);

#[test]
fn canonical_d1_vectors_and_rejection() {
    for bytes in [WIN, PHONE] {
        let h = D1Hint::decode(bytes).unwrap();
        let uuid = h.uuid();
        assert_eq!(uuid[..6], [0xd3, 0x6f, 0x7a, 0x91, 0x94, 0x52]);
        assert_eq!(uuid[6..], bytes);
        assert_eq!(D1Hint::from_uuid(uuid).unwrap(), h);
        let mut invalid = uuid;
        invalid[0] ^= 1;
        assert!(D1Hint::from_uuid(invalid).is_err());
    }
    for (i, v) in [(0, 0xd3), (1, 0x80), (1, 0x13)] {
        let mut bad = WIN;
        bad[i] = v;
        assert!(D1Hint::decode(bad).is_err());
    }
    let mut zero = PHONE;
    zero[2..6].fill(0);
    assert!(D1Hint::decode(zero).is_err());
}

#[test]
fn d2_has_a_whole_round_id_and_no_directed_or_paged_modes() {
    let mut bytes = WIN;
    bytes[0] = 0xd2;
    let hint = D1Hint::decode(bytes).unwrap();
    assert_eq!(D1Hint::from_uuid(hint.uuid()).unwrap(), hint);
    assert_eq!(
        hint.round_id(),
        Some([0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd])
    );
    assert_eq!(D1Hint::decode(WIN).unwrap().round_id(), None);
    for flags in [0x10, 0x3c, 0x5c, 0x9c] {
        bytes[1] = flags;
        assert!(D1Hint::decode(bytes).is_err());
    }
    bytes[1] = 0x1c;
    bytes[2..6].fill(0);
    assert!(D1Hint::decode(bytes).is_err());
}

#[derive(Default)]
struct Driver {
    events: Mutex<VecDeque<BleEvent>>,
    calls: Mutex<Vec<(&'static str, BleGeneration)>>,
    fail_stop: Option<BleGeneration>,
}
impl Driver {
    fn call(&self, op: &'static str, g: BleGeneration) {
        self.calls.lock().unwrap().push((op, g));
    }
    fn post(&self, event: BleEvent) {
        self.events.lock().unwrap().push_back(event);
    }
    fn candidate(&self, hint: [u8; 10]) {
        self.post(BleEvent::CandidateFound {
            generation: SCAN,
            candidate: BleCandidate {
                id: ID,
                service_data: Some(hint.to_vec()),
                manufacturer_data: None,
                rssi: Some(-42),
                connectable: Some(true),
            },
        });
    }
    fn discover(self: &Arc<Self>) -> BleDiscovery {
        BleDiscovery::start(
            self.clone(),
            SCAN,
            Some((ADV, D1Hint::decode(WIN).unwrap())),
        )
        .unwrap()
    }
}
impl BleDriver for Driver {
    fn roles(&self) -> Vec<BleRole> {
        vec![BleRole::Central, BleRole::Peripheral]
    }
    fn supports_dual_discovery(&self) -> bool {
        true
    }
    fn supports_confirmed_stop(&self) -> bool {
        true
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
    fn start_discovery_scan(&self, g: BleGeneration) -> io::Result<()> {
        self.call("scan", g);
        Ok(())
    }
    fn start_discovery_advertising(&self, g: BleGeneration, _: [u8; 10]) -> io::Result<()> {
        self.call("advertise", g);
        Ok(())
    }
    fn connect_discovered(
        &self,
        g: BleGeneration,
        id: CandidateId,
        hint: [u8; 10],
    ) -> io::Result<()> {
        assert_eq!((id, hint), (ID, PHONE));
        self.call("connect", g);
        Ok(())
    }
    fn next_event(&self, _: Duration) -> io::Result<Option<BleEvent>> {
        Ok(self.events.lock().unwrap().pop_front())
    }
    fn stop(&self, g: BleGeneration) -> io::Result<()> {
        self.call("stop", g);
        if Some(g) == self.fail_stop {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
    fn send(&self, _: BleGeneration, _: BleLinkId, _: &[u8]) -> io::Result<()> {
        unreachable!()
    }
    fn disconnect(&self, _: BleGeneration, _: BleLinkId) -> io::Result<()> {
        unreachable!()
    }
}

#[test]
fn takeover_requires_exact_hint_and_confirmed_other_stop() {
    for (stale, failed) in [(true, false), (false, true), (false, false)] {
        let d = Arc::new(Driver {
            fail_stop: failed.then_some(ADV),
            ..Driver::default()
        });
        let mut pump = d.discover();
        d.candidate(WIN);
        d.candidate(PHONE);
        for _ in 0..2 {
            assert!(matches!(
                pump.next_event(Duration::ZERO).unwrap(),
                Some(BleEvent::CandidateFound { .. })
            ));
        }
        let selected = pump.select_outgoing(
            SCAN,
            ID,
            D1Hint::decode(if stale { WIN } else { PHONE }).unwrap(),
        );
        if stale || failed {
            assert!(selected.is_err());
            assert!(!d.calls.lock().unwrap().contains(&("connect", SCAN)));
        } else {
            let selected = selected.unwrap();
            assert_eq!(selected.role(), BleRole::Central);
            selected.stop(SCAN).unwrap();
            drop(selected);
            assert_eq!(
                d.calls.lock().unwrap()[2..],
                [("stop", ADV), ("connect", SCAN), ("stop", SCAN)]
            );
        }
    }
}

#[test]
fn inbound_handoff_replays_link_before_first_record() {
    let d = Arc::new(Driver::default());
    let mut pump = d.discover();
    let current = BleGeneration(3);
    pump.update_advertising(current, D1Hint::decode(WIN).unwrap())
        .unwrap();
    for generation in [ADV, current] {
        d.post(BleEvent::LinkReady {
            generation,
            link: LINK,
            mtu: 247,
        });
    }
    let record = BleEvent::RecordReceived {
        generation: current,
        link: LINK,
        bytes: vec![1, 2],
    };
    d.post(record.clone());
    let first = pump.next_event(Duration::from_secs(1)).unwrap().unwrap();
    assert_eq!(first.generation(), current);
    assert!(pump.next_event(Duration::ZERO).is_err());
    let selected = pump.select_incoming(current, LINK).unwrap();
    assert_eq!(selected.role(), BleRole::Peripheral);
    assert_eq!(selected.next_event(Duration::ZERO).unwrap(), Some(first));
    assert_eq!(selected.next_event(Duration::ZERO).unwrap(), Some(record));
    drop(selected);
    assert_eq!(
        d.calls.lock().unwrap()[2..],
        [
            ("stop", ADV),
            ("advertise", current),
            ("stop", SCAN),
            ("stop", current)
        ]
    );
}

#[test]
fn reused_handles_cannot_select_a_different_generation() {
    let d = Arc::new(Driver::default());
    let mut pump = d.discover();
    pump.stop_scan().unwrap();
    let current = BleGeneration(3);
    pump.restart_scan(current).unwrap();
    d.post(BleEvent::CandidateFound {
        generation: current,
        candidate: BleCandidate {
            id: ID,
            service_data: Some(PHONE.to_vec()),
            manufacturer_data: None,
            rssi: None,
            connectable: Some(true),
        },
    });
    assert!(pump.next_event(Duration::ZERO).unwrap().is_some());
    assert!(
        pump.select_outgoing(SCAN, ID, D1Hint::decode(PHONE).unwrap())
            .is_err()
    );
    assert!(!d.calls.lock().unwrap().contains(&("connect", current)));

    let d = Arc::new(Driver::default());
    let mut pump = d.discover();
    pump.update_advertising(current, D1Hint::decode(WIN).unwrap())
        .unwrap();
    d.post(BleEvent::LinkReady {
        generation: current,
        link: LINK,
        mtu: 247,
    });
    assert!(pump.next_event(Duration::ZERO).unwrap().is_some());
    assert!(pump.select_incoming(ADV, LINK).is_err());
}
