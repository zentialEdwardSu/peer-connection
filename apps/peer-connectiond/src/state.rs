use std::{
    collections::{BTreeMap, VecDeque},
    fs::File,
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use peer_connectiond::PeerId;
use peer_runtime::{Carrier, ConnectedPeer, PeerRuntime};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};

use crate::Failure;

const LIMIT: usize = 256;
fn diagnostic_limit(profile: crate::platform::Profile) -> usize {
    if profile.compact() { 16 } else { 64 }
}
const ROUTES_SIZE_LIMIT: u64 = 128 * 1024;

pub(crate) struct App {
    pub(crate) runtime: PeerRuntime,
    pub(crate) platform: crate::platform::Platform,
    pub(crate) wifi: crate::wifi::State,
    pub(crate) tcp: SocketAddr,
    pub(crate) discovery: SocketAddr,
    pub(crate) quic: Option<SocketAddr>,
    pub(crate) mutations: AsyncMutex<()>,
    pub(crate) pipes: Arc<Semaphore>,
    store: PathBuf,
    state: Mutex<State>,
}

struct State {
    endpoints: BTreeMap<PeerId, SocketAddr>,
    sessions: BTreeMap<PeerId, Sessions>,
    events: VecDeque<Diagnostic>,
    event_sequence: u64,
    generation: u64,
    shutting_down: bool,
}

#[derive(Default)]
struct Sessions {
    incoming: Option<Session>,
    outgoing: Option<Session>,
}

impl Sessions {
    fn all(&self) -> impl Iterator<Item = &Session> {
        self.outgoing.iter().chain(&self.incoming)
    }
}

#[derive(Clone)]
pub(crate) struct Session {
    pub(crate) peer: ConnectedPeer,
    pub(crate) generation: u64,
    pub(crate) outbound: bool,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Operation {
    Probe,
    Status,
    Discover,
    Invite,
    Pair,
    Connect,
    Direct,
    Pipe,
    PipeTcp,
    PipeQuic,
    Disconnect,
    Unpair,
    Diagnostics,
    Shutdown,
    Accept,
    RememberEndpoint,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    Ok,
    Error(Failure),
}

#[derive(Clone, Copy, Serialize)]
pub(crate) struct Diagnostic {
    sequence: u64,
    operation: Operation,
    outcome: Outcome,
}

#[derive(Serialize)]
pub(crate) struct SessionStatus {
    peer_id: PeerId,
    carrier: &'static str,
    direct: bool,
}

#[derive(Serialize)]
pub(crate) struct KnownPeer {
    peer_id: PeerId,
    endpoint: SocketAddr,
}

pub(crate) fn valid_endpoint(address: SocketAddr) -> bool {
    address.port() != 0
        && !address.ip().is_unspecified()
        && !address.ip().is_multicast()
        && match address {
            SocketAddr::V4(address) => !address.ip().is_broadcast(),
            SocketAddr::V6(_) => true,
        }
}

impl App {
    pub(crate) fn new(
        runtime: PeerRuntime,
        tcp: SocketAddr,
        discovery: SocketAddr,
        quic: Option<SocketAddr>,
        directory: &Path,
        wifi: crate::wifi::State,
        platform: crate::platform::Platform,
    ) -> io::Result<Self> {
        let store = directory.join("endpoints.json");
        let mut endpoints = read_endpoints(&store)?;
        endpoints.retain(|id, endpoint| runtime.is_pinned(id.0) && valid_endpoint(*endpoint));
        let profile = platform.profile;
        Ok(Self {
            platform,
            runtime,
            wifi,
            tcp,
            discovery,
            quic,
            mutations: AsyncMutex::new(()),
            pipes: Arc::new(Semaphore::new(if profile.compact() { 4 } else { 32 })),
            store,
            state: Mutex::new(State {
                endpoints,
                sessions: BTreeMap::new(),
                events: VecDeque::with_capacity(diagnostic_limit(profile)),
                event_sequence: 0,
                generation: 0,
                shutting_down: false,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("daemon state mutex poisoned")
    }

    pub(crate) fn note(&self, operation: Operation, outcome: Outcome) {
        let mut state = self.lock();
        if state.events.len() == diagnostic_limit(self.platform.profile) {
            state.events.pop_front();
        }
        state.event_sequence += 1;
        let sequence = state.event_sequence;
        state.events.push_back(Diagnostic {
            sequence,
            operation,
            outcome,
        });
    }

    pub(crate) fn diagnostics(&self) -> Vec<Diagnostic> {
        self.lock().events.iter().copied().collect()
    }

    pub(crate) fn endpoint(&self, id: PeerId) -> Result<SocketAddr, Failure> {
        let state = self.lock();
        if !self.runtime.is_pinned(id.0) {
            return Err(Failure::UnknownPeer);
        }
        state
            .endpoints
            .get(&id)
            .copied()
            .ok_or(Failure::UnknownEndpoint)
    }

    pub(crate) fn remember(&self, id: PeerId, endpoint: SocketAddr) -> Result<(), Failure> {
        if !valid_endpoint(endpoint) {
            return Err(Failure::InvalidRequest);
        }
        let mut state = self.lock();
        if !self.runtime.is_pinned(id.0) {
            return Err(Failure::UnknownPeer);
        }
        if state.endpoints.get(&id) == Some(&endpoint) {
            return Ok(());
        }
        if state.endpoints.len() == LIMIT && !state.endpoints.contains_key(&id) {
            return Err(Failure::Capacity);
        }
        let mut endpoints = state.endpoints.clone();
        endpoints.insert(id, endpoint);
        write_endpoints(&self.store, &endpoints).map_err(|_| Failure::Storage)?;
        state.endpoints = endpoints;
        Ok(())
    }

    pub(crate) fn forget(&self, id: PeerId) -> Result<(), Failure> {
        let mut state = self.lock();
        if state.endpoints.remove(&id).is_some() {
            write_endpoints(&self.store, &state.endpoints).map_err(|_| Failure::Storage)?;
        }
        Ok(())
    }

    pub(crate) fn install(
        &self,
        peer: ConnectedPeer,
        outbound: bool,
        exclusive: bool,
    ) -> Result<Session, Failure> {
        let id = PeerId(peer.peer_id());
        let mut state = self.lock();
        if !self.runtime.is_pinned(id.0) {
            peer.close();
            return Err(Failure::UnknownPeer);
        }
        if state.shutting_down {
            peer.close();
            return Err(Failure::Disconnected);
        }
        let session_limit = if self.platform.profile.compact() {
            2
        } else {
            LIMIT
        };
        if state.sessions.len() >= session_limit && !state.sessions.contains_key(&id) {
            peer.close();
            return Err(Failure::Capacity);
        }
        state.generation += 1;
        let session = Session {
            generation: state.generation,
            outbound,
            peer,
        };
        let sessions = state.sessions.entry(id).or_default();
        if exclusive {
            close_sessions(sessions);
            *sessions = Sessions::default();
        }
        let slot = if outbound {
            &mut sessions.outgoing
        } else {
            &mut sessions.incoming
        };
        if let Some(previous) = slot.replace(session.clone()) {
            previous.peer.close();
        }
        Ok(session)
    }

    pub(crate) fn session(&self, id: PeerId) -> Option<Session> {
        let state = self.lock();
        let sessions = state.sessions.get(&id)?;
        sessions
            .all()
            .find(|session| session.peer.has_quic_path())
            .or_else(|| sessions.all().next())
            .cloned()
    }

    pub(crate) fn remove_session(&self, session: &Session) {
        let mut state = self.lock();
        let id = PeerId(session.peer.peer_id());
        if let Some(sessions) = state.sessions.get_mut(&id) {
            let slot = if session.outbound {
                &mut sessions.outgoing
            } else {
                &mut sessions.incoming
            };
            if slot
                .as_ref()
                .is_some_and(|entry| entry.generation == session.generation)
            {
                *slot = None;
            }
            if sessions.all().next().is_none() {
                state.sessions.remove(&id);
            }
        }
    }

    pub(crate) fn disconnect(&self, id: PeerId) -> Vec<ConnectedPeer> {
        let sessions = self.lock().sessions.remove(&id).unwrap_or_default();
        close_sessions(&sessions)
    }

    pub(crate) fn session_status(&self) -> Vec<SessionStatus> {
        self.lock()
            .sessions
            .iter()
            .flat_map(|(id, sessions)| {
                sessions.all().map(|s| SessionStatus {
                    peer_id: *id,
                    carrier: match s.peer.control_route().carrier {
                        Carrier::Gatt => "gatt",
                        Carrier::Tcp => "tcp",
                        Carrier::Quic => "quic",
                    },
                    direct: s.peer.has_quic_path(),
                })
            })
            .collect()
    }

    pub(crate) fn known_peers(&self) -> Vec<KnownPeer> {
        self.lock()
            .endpoints
            .iter()
            .filter(|(id, _)| self.runtime.is_pinned(id.0))
            .map(|(id, endpoint)| KnownPeer {
                peer_id: *id,
                endpoint: *endpoint,
            })
            .collect()
    }

    pub(crate) async fn shutdown(&self) {
        let sessions = {
            let mut state = self.lock();
            state.shutting_down = true;
            std::mem::take(&mut state.sessions)
        };
        let peers: Vec<_> = sessions.values().flat_map(close_sessions).collect();
        wait_closed(&peers).await;
    }
}

fn close_sessions(sessions: &Sessions) -> Vec<ConnectedPeer> {
    sessions
        .all()
        .map(|session| {
            session.peer.close();
            session.peer.clone()
        })
        .collect()
}

pub(crate) async fn wait_closed(peers: &[ConnectedPeer]) {
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        for peer in peers {
            peer.wait_closed().await;
        }
    })
    .await;
}

fn read_endpoints(path: &Path) -> io::Result<BTreeMap<PeerId, SocketAddr>> {
    let mut bytes = Vec::new();
    match File::open(path) {
        Ok(file) => {
            file.take(ROUTES_SIZE_LIMIT + 1).read_to_end(&mut bytes)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error),
    }
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > ROUTES_SIZE_LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let endpoints: BTreeMap<PeerId, SocketAddr> = serde_json::from_slice(&bytes)?;
    if endpoints.len() > LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(endpoints)
}

fn write_endpoints(path: &Path, endpoints: &BTreeMap<PeerId, SocketAddr>) -> io::Result<()> {
    let directory = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let mut file = NamedTempFile::new_in(directory)?;
    serde_json::to_writer(&mut file, endpoints)?;
    file.flush()?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    #[cfg(unix)]
    File::open(directory)?.sync_all()?;
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointAnnouncement {
    pub(crate) endpoint: SocketAddr,
}
