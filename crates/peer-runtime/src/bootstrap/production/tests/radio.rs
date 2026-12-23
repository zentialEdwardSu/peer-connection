use std::{
    collections::VecDeque,
    io,
    ops::Deref,
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

use peer_platform::{
    BleCandidate, BleEvent, BleFailure, BleLinkId, BleRole, BleStartState, CandidateId,
};
use peer_proto::bootstrap::value_limit;

use peer_platform::bluetooth::RfcommProvider;
use peer_platform::{BleDriver, BleGeneration};
use peer_proto::bootstrap::RecordKind;

const CANDIDATE: CandidateId = CandidateId(67);
const PERIPHERAL: BleGeneration = BleGeneration(901);
const STALE: BleGeneration = BleGeneration(0);
const NATIVE_ERROR: &str = "private native error and device identifier";

#[derive(Clone, Copy)]
pub(in crate::bootstrap) enum Fault {
    None,
    Tamper(RecordKind),
    CloseBeforeAccept,
    CloseAfterAccept,
    CloseDuringDisconnect,
}

#[derive(Default)]
struct Radio {
    generations: [Option<BleGeneration>; 2],
    peripheral_scan: Option<BleGeneration>,
    advertised_hint: Option<[u8; 10]>,
    advertised_generation: Option<BleGeneration>,
    events: [VecDeque<BleEvent>; 2],
    starts: [usize; 2],
    stops: [usize; 2],
    disconnects: [usize; 2],
    sent: [Vec<u8>; 2],
    link: Option<BleLinkId>,
    last_link: u64,
}

impl Radio {
    fn event(&mut self, side: usize, event: impl FnOnce(BleGeneration) -> BleEvent) {
        if let Some(generation) = self.generations[side] {
            self.events[side].push_back(event(generation));
        }
    }

    fn publish_candidate(&mut self) {
        if self.generations[1].is_some() {
            let service_data = self.advertised_hint.map(|hint| hint.to_vec());
            self.event(0, |generation| BleEvent::CandidateFound {
                generation,
                candidate: BleCandidate {
                    id: CANDIDATE,
                    service_data,
                    manufacturer_data: None,
                    rssi: None,
                    connectable: Some(true),
                },
            });
        }
    }

    fn close(&mut self) {
        let link = self.link.take().unwrap();
        for side in 0..2 {
            // The native peripheral can reset the reported MTU while removing a client.
            self.event(side, |generation| BleEvent::MtuChanged {
                generation,
                link,
                mtu: 23,
            });
            self.event(side, |generation| BleEvent::LinkClosed { generation, link });
        }
    }
}

pub(in crate::bootstrap) struct Duplex {
    radio: Mutex<Radio>,
    events: Condvar,
    mtu: u16,
    fault: Fault,
    pub(in crate::bootstrap) confirmed_stop: bool,
    pub(super) rfcomm: Option<Arc<dyn RfcommProvider>>,
    pub(in crate::bootstrap) before_stop:
        Option<Box<dyn Fn(usize) -> io::Result<()> + Send + Sync>>,
}

impl Duplex {
    pub(in crate::bootstrap) fn stopped(&self, side: usize) -> bool {
        self.radio.lock().unwrap().stops[side] != 0
    }

    pub(in crate::bootstrap) fn new(mtu: u16, fault: Fault) -> Self {
        Self {
            radio: Mutex::default(),
            events: Condvar::new(),
            mtu,
            fault,
            confirmed_stop: true,
            rfcomm: None,
            before_stop: None,
        }
    }
}

pub(in crate::bootstrap) struct Driver<D> {
    pub(in crate::bootstrap) duplex: D,
    pub(in crate::bootstrap) side: usize,
}

impl<D: Deref<Target = Duplex>> Driver<D> {
    fn start(&self, generation: BleGeneration) {
        let mut radio = self.duplex.radio.lock().unwrap();
        assert!(radio.generations[self.side].replace(generation).is_none());
        radio.starts[self.side] += 1;
        radio.events[self.side].push_back(BleEvent::Failed {
            generation: STALE,
            link: None,
            reason: BleFailure::Platform,
        });
        radio.event(self.side, |generation| BleEvent::Started {
            generation,
            state: BleStartState::Ready,
        });
        radio.publish_candidate();
        self.duplex.events.notify_all();
    }
}

impl<D: Deref<Target = Duplex> + Send + Sync> BleDriver for Driver<D> {
    fn rfcomm_provider(&self) -> Option<Arc<dyn RfcommProvider>> {
        self.duplex.rfcomm.clone()
    }

    fn supports_confirmed_stop(&self) -> bool {
        self.duplex.confirmed_stop
    }

    fn supports_dual_discovery(&self) -> bool {
        self.side == 1
    }

    fn start_discovery_scan(&self, generation: BleGeneration) -> io::Result<()> {
        if self.side == 0 {
            return self.start_scan(generation);
        }
        let mut radio = self.duplex.radio.lock().unwrap();
        assert!(radio.peripheral_scan.replace(generation).is_none());
        radio.events[1].push_back(BleEvent::Started {
            generation,
            state: BleStartState::Ready,
        });
        self.duplex.events.notify_all();
        Ok(())
    }

    fn start_discovery_advertising(
        &self,
        generation: BleGeneration,
        hint: [u8; 10],
    ) -> io::Result<()> {
        assert_eq!(self.side, 1);
        {
            let mut radio = self.duplex.radio.lock().unwrap();
            radio.advertised_hint = Some(hint);
            radio.advertised_generation = Some(generation);
        }
        self.start_advertising(generation, None)
    }

    fn connect_discovered(
        &self,
        generation: BleGeneration,
        candidate: CandidateId,
        hint: [u8; 10],
    ) -> io::Result<()> {
        assert_eq!(
            self.duplex.radio.lock().unwrap().advertised_hint,
            Some(hint)
        );
        self.connect(generation, candidate)
    }

    fn roles(&self) -> Vec<BleRole> {
        vec![if self.side == 0 {
            BleRole::Central
        } else {
            BleRole::Peripheral
        }]
    }

    fn start_scan(&self, generation: BleGeneration) -> io::Result<()> {
        assert_eq!(self.side, 0);
        self.start(generation);
        Ok(())
    }

    fn start_advertising(&self, generation: BleGeneration, hint: Option<&[u8]>) -> io::Result<()> {
        assert_eq!(self.side, 1);
        assert_eq!(hint, None);
        self.start(generation);
        Ok(())
    }

    fn connect(&self, generation: BleGeneration, candidate: CandidateId) -> io::Result<()> {
        assert_eq!(self.side, 0);
        assert_eq!(candidate, CANDIDATE);
        let mut radio = self.duplex.radio.lock().unwrap();
        assert_eq!(radio.generations[0], Some(generation));
        assert_eq!(
            radio.generations[1],
            Some(radio.advertised_generation.unwrap_or(PERIPHERAL))
        );
        assert!(radio.link.is_none());
        radio.last_link += 1;
        let link = BleLinkId(radio.last_link);
        let stale_link = BleLinkId(radio.last_link - 1);
        radio.link = Some(link);
        for side in 0..2 {
            if side == 1 && radio.last_link > 1 {
                radio.event(side, |generation| BleEvent::LinkReady {
                    generation,
                    link: stale_link,
                    mtu: 23,
                });
            }
            radio.event(side, |generation| BleEvent::LinkReady {
                generation,
                link,
                mtu: 23,
            });
            radio.event(side, |generation| BleEvent::Failed {
                generation,
                link: Some(stale_link),
                reason: BleFailure::Platform,
            });
            radio.event(side, |generation| BleEvent::RecordReceived {
                generation,
                link: stale_link,
                bytes: vec![0],
            });
            radio.event(side, |generation| BleEvent::MtuChanged {
                generation,
                link,
                mtu: self.duplex.mtu,
            });
        }
        self.duplex.events.notify_all();
        Ok(())
    }

    fn send(&self, generation: BleGeneration, link: BleLinkId, bytes: &[u8]) -> io::Result<()> {
        let mut radio = self.duplex.radio.lock().unwrap();
        assert_eq!(radio.generations[self.side], Some(generation));
        if radio.link != Some(link) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, NATIVE_ERROR));
        }
        assert!(bytes.len() <= value_limit(self.duplex.mtu).unwrap());
        let (kind, last) = if let [0x10, kind, _, _, index, count, ..] = bytes {
            if *index == 0 {
                radio.sent[self.side].push(*kind);
            }
            (Some(*kind), index.checked_add(1) == Some(*count))
        } else {
            (None, false)
        };
        let mut bytes = bytes.to_vec();
        match self.duplex.fault {
            Fault::Tamper(record) if last && kind == Some(record as u8) => {
                *bytes.last_mut().unwrap() ^= 0x80;
            }
            _ => {}
        }
        let destination = 1 - self.side;
        radio.event(destination, |generation| BleEvent::RecordReceived {
            generation,
            link,
            bytes,
        });
        if last
            && match self.duplex.fault {
                Fault::CloseBeforeAccept => kind == Some(RecordKind::EncryptedOffer as u8),
                Fault::CloseAfterAccept => kind == Some(RecordKind::EncryptedAccept as u8),
                _ => false,
            }
        {
            radio.close();
        }
        self.duplex.events.notify_all();
        Ok(())
    }

    fn disconnect(&self, generation: BleGeneration, link: BleLinkId) -> io::Result<()> {
        let mut radio = self.duplex.radio.lock().unwrap();
        assert_eq!(radio.generations[self.side], Some(generation));
        if radio.link != Some(link) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, NATIVE_ERROR));
        }
        radio.disconnects[self.side] += 1;
        radio.close();
        self.duplex.events.notify_all();
        if matches!(self.duplex.fault, Fault::CloseDuringDisconnect) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, NATIVE_ERROR));
        }
        Ok(())
    }

    fn stop(&self, generation: BleGeneration) -> io::Result<()> {
        if self.side == 1 {
            let mut radio = self.duplex.radio.lock().unwrap();
            if radio.peripheral_scan == Some(generation) {
                radio.peripheral_scan = None;
                return Ok(());
            }
            radio.advertised_hint = None;
        }
        let stopped = self
            .duplex
            .before_stop
            .as_ref()
            .map_or(Ok(()), |hook| hook(self.side));
        let mut radio = self.duplex.radio.lock().unwrap();
        assert_eq!(radio.generations[self.side].take(), Some(generation));
        radio.stops[self.side] += 1;
        if radio.link.is_some() {
            radio.close();
        }
        self.duplex.events.notify_all();
        stopped
    }

    fn next_event(&self, timeout: Duration) -> io::Result<Option<BleEvent>> {
        let radio = self.duplex.radio.lock().unwrap();
        let (mut radio, _) = self
            .duplex
            .events
            .wait_timeout_while(radio, timeout, |radio| radio.events[self.side].is_empty())
            .unwrap();
        Ok(radio.events[self.side].pop_front())
    }
}
