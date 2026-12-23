use super::{
    BleCandidate, BleEvent, BleFailure, BleGeneration, BleLinkId, BlePoll, BleRole, BleStartState,
    CandidateId, Error, EventQueue, MAX_VALUE, RadioApi, decode_event, failed, read_events, stale,
};
use std::{
    collections::VecDeque,
    io,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const SCAN: usize = 0;
const ADV: usize = 1;
const MAX_CANDIDATES: usize = 32;

#[derive(Default)]
pub(super) struct Discovery {
    events: Arc<Events>,
    reader: Mutex<Option<Reader>>,
}

struct Reader {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<io::Result<()>>,
}

#[derive(Default)]
struct Events {
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    engaged: bool,
    legs: [Leg; 2],
    candidates: VecDeque<(CandidateId, BleEvent)>,
    selected: bool,
}

#[derive(Default)]
struct Leg {
    owner: Option<BleGeneration>,
    live: bool,
    queue: EventQueue,
}

impl State {
    fn index(&self, generation: BleGeneration) -> Option<usize> {
        self.legs
            .iter()
            .position(|leg| leg.owner == Some(generation))
    }

    fn owned(&self) -> bool {
        self.legs.iter().any(|leg| leg.owner.is_some())
    }

    fn has_events(&self) -> bool {
        !self.candidates.is_empty() || self.legs.iter().any(|leg| !leg.queue.events.is_empty())
    }

    fn pop(&mut self) -> Option<BleEvent> {
        self.legs[ADV]
            .queue
            .pop()
            .or_else(|| self.legs[SCAN].queue.pop())
            .or_else(|| self.candidates.pop_front().map(|(_, event)| event))
    }

    fn merge_candidate(&mut self, id: CandidateId, event: BleEvent) {
        if self.selected {
            return;
        }
        if let Some((_, pending)) = self.candidates.iter_mut().find(|(known, _)| *known == id) {
            *pending = event;
        } else {
            if self.candidates.len() == MAX_CANDIDATES {
                self.candidates.pop_front();
            }
            self.candidates.push_back((id, event));
        }
    }

    fn receive(&mut self, index: usize, event: BleEvent) {
        let generation = event.generation();
        let leg = &mut self.legs[index];
        if let Err(closed) = leg.queue.receive(event) {
            leg.live = false;
            if let Some(link) = closed {
                leg.queue.push(BleEvent::LinkClosed { generation, link });
            }
            if index == SCAN {
                self.candidates.clear();
            }
        }
    }

    fn handle(&mut self, generation: BleGeneration, frame: &BlePoll, payload: &[u8; MAX_VALUE]) {
        let Some(index) = self.index(generation) else {
            return;
        };
        if !self.legs[index].live {
            return;
        }
        let role = if index == SCAN {
            BleRole::Central
        } else {
            BleRole::Peripheral
        };
        let event = decode(generation, role, frame, payload);
        if let BleEvent::CandidateFound { candidate, .. } = &event {
            self.merge_candidate(candidate.id, event);
        } else {
            self.receive(index, event);
        }
    }
}

impl Discovery {
    pub(super) fn engaged(&self) -> bool {
        self.events
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .engaged
    }

    pub(super) fn leave(&self) -> io::Result<()> {
        let mut state = self
            .events
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.owned() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Windows BLE discovery is active",
            ));
        }
        *state = State::default();
        self.events.changed.notify_all();
        Ok(())
    }

    pub(super) fn start(
        &self,
        api: &Arc<dyn RadioApi>,
        generation: BleGeneration,
        hint: Option<[u8; 10]>,
        name: Option<&str>,
    ) -> io::Result<()> {
        let index = if hint.is_some() { ADV } else { SCAN };
        let mut reader = self
            .reader
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut state = self
            .events
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.legs[index].owner.is_some()
            || state.selected
            || (index == SCAN && state.legs[ADV].queue.link.is_some())
            || state
                .legs
                .iter()
                .any(|leg| leg.owner.is_some() && !leg.live)
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Windows BLE discovery leg is unavailable",
            ));
        }
        state.engaged = true;
        state.legs[index] = Leg {
            owner: Some(generation),
            ..Leg::default()
        };
        let start = if let Some(hint) = hint {
            api.discovery_advertise_named(generation, hint, name)
        } else {
            api.discovery_scan(generation)
        };
        let result = start.map_err(io::Error::from).and_then(|()| {
            if reader.is_none() {
                *reader = Some(spawn_reader(api.clone(), self.events.clone())?);
            }
            Ok(())
        });
        let leg = &mut state.legs[index];
        if let Err(error) = result {
            if api.discovery_stop(generation).is_ok() {
                leg.owner = None;
            }
            leg.queue
                .push(failed(generation, None, BleFailure::Platform));
            self.events.changed.notify_all();
            return Err(error);
        }
        leg.live = true;
        leg.queue.push(BleEvent::Started {
            generation,
            state: BleStartState::Ready,
        });
        self.events.changed.notify_all();
        Ok(())
    }

    pub(super) fn connect(
        &self,
        api: &dyn RadioApi,
        generation: BleGeneration,
        candidate: CandidateId,
        hint: [u8; 10],
    ) -> io::Result<()> {
        let mut state = self
            .events
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.index(generation) != Some(SCAN)
            || !state.legs[SCAN].live
            || state.selected
            || state.legs[ADV].owner.is_some()
        {
            return Err(stale());
        }
        api.discovery_connect(generation, candidate, hint)
            .map_err(io::Error::from)?;
        state.selected = true;
        state.candidates.clear();
        Ok(())
    }

    pub(super) fn with_link<T>(
        &self,
        generation: BleGeneration,
        link: BleLinkId,
        action: impl FnOnce() -> Result<T, Error>,
    ) -> Option<io::Result<T>> {
        {
            let state = self
                .events
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let leg = &state.legs[state.index(generation)?];
            if !leg.live || leg.queue.link != Some(link) {
                return Some(Err(stale()));
            }
        }
        Some(action().map_err(Into::into))
    }

    pub(super) fn stop(&self, api: &dyn RadioApi, generation: BleGeneration) -> io::Result<bool> {
        let mut state = self
            .events
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(index) = state.index(generation) else {
            return Ok(false);
        };
        let leg = &mut state.legs[index];
        if leg.live {
            leg.live = false;
            leg.queue.link = None;
            leg.queue.clear();
        }
        if index == SCAN {
            state.candidates.clear();
        }
        drop(state);
        api.discovery_stop(generation).map_err(io::Error::from)?;
        let mut state = self
            .events
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let leg = &mut state.legs[index];
        leg.owner = None;
        leg.queue.push(BleEvent::Stopped { generation });
        if index == SCAN {
            state.selected = false;
        }
        let still_owned = state.owned();
        self.events.changed.notify_all();
        drop(state);
        if !still_owned {
            self.halt_reader()?;
        }
        Ok(true)
    }

    pub(super) fn next_event(&self, timeout: Duration) -> Option<BleEvent> {
        let state = self
            .events
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (mut state, _) = self
            .events
            .changed
            .wait_timeout_while(state, timeout, |state| {
                state.engaged && state.owned() && !state.has_events()
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.pop()
    }

    pub(super) fn shutdown(&self, api: &dyn RadioApi) {
        let owned = self
            .events
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .legs
            .each_ref()
            .map(|leg| leg.owner);
        for generation in owned.into_iter().flatten() {
            let _ = self.stop(api, generation);
        }
        let _ = self.halt_reader();
    }

    fn halt_reader(&self) -> io::Result<()> {
        if let Some(reader) = self
            .reader
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            reader.stop.store(true, Ordering::Release);
            reader
                .thread
                .join()
                .map_err(|_| io::Error::other("Windows BLE discovery reader panicked"))??;
        }
        Ok(())
    }
}

fn spawn_reader(api: Arc<dyn RadioApi>, events: Arc<Events>) -> io::Result<Reader> {
    let stop = Arc::new(AtomicBool::new(false));
    let reader_stop = stop.clone();
    let thread = thread::Builder::new()
        .name("peer-windows-discovery".into())
        .spawn(move || {
            read_events(
                &reader_stop,
                |payload, timeout| api.discovery_poll(payload, timeout),
                |frame, payload| {
                    let mut state = events
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let result = if let Ok((generation, frame)) = frame {
                        state.handle(generation, &frame, payload);
                        true
                    } else {
                        for index in [SCAN, ADV] {
                            if let Some(generation) =
                                state.legs[index].owner.filter(|_| state.legs[index].live)
                            {
                                state
                                    .receive(index, failed(generation, None, BleFailure::Platform));
                            }
                        }
                        false
                    };
                    events.changed.notify_all();
                    Ok(result)
                },
            )
        })?;
    Ok(Reader { stop, thread })
}

fn decode(
    generation: BleGeneration,
    role: BleRole,
    frame: &BlePoll,
    payload: &[u8; MAX_VALUE],
) -> BleEvent {
    if frame.kind != 8 && frame.kind != 7 {
        return decode_event(generation, role, frame, payload);
    }
    if role == BleRole::Central
        && frame.kind == 8
        && frame.link.0 != 0
        && let Some(body) = payload.get(..frame.len)
        && let Some((metadata, name)) = body.split_at_checked(13)
        && let [hint @ .., lo, hi, connectable] = metadata
        && let Ok(hint) = <[u8; 10]>::try_from(hint)
        && peer_platform::D1Hint::decode(hint).is_ok()
        && *connectable <= 2
    {
        return BleEvent::CandidateFound {
            generation,
            candidate: BleCandidate {
                id: CandidateId(frame.link.0),
                service_data: Some(hint.to_vec()),
                manufacturer_data: (!name.is_empty() && name.len() <= 48).then(|| name.to_vec()),
                rssi: Some(i16::from_le_bytes([*lo, *hi])),
                connectable: match connectable {
                    1 => Some(false),
                    2 => Some(true),
                    _ => None,
                },
            },
        };
    }
    failed(generation, None, BleFailure::Platform)
}
