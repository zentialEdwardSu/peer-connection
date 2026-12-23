use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::Duration,
};

use peer_connectiond::PeerId;
use peer_runtime::{Carrier, ConnectedPeer, PeerRuntime};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, watch};

use crate::Failure;

const LIMIT: usize = 256;
const ROUTES_SIZE_LIMIT: u64 = 128 * 1024;

pub(crate) struct App {
    pub(crate) runtime: PeerRuntime,
    pub(crate) platform: crate::platform::Platform,
    #[cfg(windows)]
    pub(crate) gc: Option<crate::p2p::ClientRadio>,
    pub(crate) tcp: SocketAddr,
    pub(crate) discovery: SocketAddr,
    pub(crate) quic: Option<SocketAddr>,
    pub(crate) interface: Option<IpAddr>,
    pub(crate) hotspot: crate::hotspot::State,
    pub(crate) gateway_route: AsyncMutex<crate::local::GatewayCache>,
    mutations: Mutex<BTreeMap<PeerId, Weak<AsyncMutex<()>>>>,
    pub(crate) pipes: Arc<Semaphore>,
    store: PathBuf,
    endpoint_writer: Mutex<()>,
    state: Mutex<State>,
}

struct State {
    endpoints: BTreeMap<PeerId, SocketAddr>,
    endpoints_version: u64,
    durable_endpoints_version: u64,
    sessions: BTreeMap<PeerId, Sessions>,
    announcements: BTreeMap<PeerId, Announcement>,
    dials: BTreeMap<PeerId, Weak<PendingDial>>,
    generation: u64,
    shutting_down: bool,
}

pub(crate) struct PendingDial {
    pub(crate) cancel: watch::Sender<bool>,
    // A waiter rechecks session eligibility after the preceding dial publishes.
    pub(crate) active: AsyncMutex<()>,
}

struct Announcement {
    endpoint: SocketAddr,
    generation: u64,
    cancel: Option<watch::Sender<()>>,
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
    pub(crate) runtime: PeerRuntime,
    pub(crate) dial_endpoint: Option<SocketAddr>,
    pub(crate) peer: ConnectedPeer,
    pub(crate) generation: u64,
    pub(crate) outbound: bool,
    pub(crate) announcement_slot: Arc<AsyncMutex<()>>,
}

#[derive(Serialize)]
pub(crate) struct SessionStatus {
    peer_id: PeerId,
    carrier: &'static str,
    path: &'static str,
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
        platform: crate::platform::Platform,
    ) -> io::Result<Self> {
        let store = directory.join("endpoints.json");
        let mut endpoints = read_endpoints(&store)?;
        endpoints.retain(|id, endpoint| runtime.is_pinned(id.0) && valid_endpoint(*endpoint));
        let profile = platform.profile;
        #[cfg(windows)]
        let gc = crate::p2p::configured_radio(&platform)?;
        Ok(Self {
            platform,
            runtime,
            #[cfg(windows)]
            gc,
            tcp,
            discovery,
            quic,
            interface: None,
            hotspot: crate::hotspot::State::default(),
            gateway_route: AsyncMutex::default(),
            mutations: Mutex::default(),
            pipes: Arc::new(Semaphore::new(if profile.compact() { 4 } else { 32 })),
            store,
            endpoint_writer: Mutex::new(()),
            state: Mutex::new(State {
                endpoints,
                endpoints_version: 0,
                durable_endpoints_version: 0,
                sessions: BTreeMap::new(),
                announcements: BTreeMap::new(),
                dials: BTreeMap::new(),
                generation: 0,
                shutting_down: false,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("daemon state mutex poisoned")
    }

    // Serialize publication and teardown for one identity only. No registry
    // guard survives a wait or a filesystem operation.
    pub(crate) async fn mutation(&self, id: PeerId) -> tokio::sync::OwnedMutexGuard<()> {
        let gate = {
            let mut gates = self
                .mutations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            gates.retain(|_, weak| weak.strong_count() != 0);
            gates.get(&id).and_then(Weak::upgrade).unwrap_or_else(|| {
                let gate = Arc::new(AsyncMutex::new(()));
                gates.insert(id, Arc::downgrade(&gate));
                gate
            })
        };
        gate.lock_owned().await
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

    pub(crate) async fn remember(
        self: &Arc<Self>,
        id: PeerId,
        endpoint: SocketAddr,
        source: Option<ConnectedPeer>,
    ) -> Result<(), Failure> {
        if !valid_endpoint(endpoint) {
            return Err(Failure::InvalidRequest);
        }
        self.update_endpoints(id, Some(endpoint), source).await
    }

    pub(crate) async fn forget(self: &Arc<Self>, id: PeerId) -> Result<(), Failure> {
        self.lock().announcements.remove(&id);
        self.update_endpoints(id, None, None).await
    }

    async fn update_endpoints(
        self: &Arc<Self>,
        id: PeerId,
        endpoint: Option<SocketAddr>,
        source: Option<ConnectedPeer>,
    ) -> Result<(), Failure> {
        let app = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            // Keep serialization and publication in the same blocking task so
            // cancellation of the async caller cannot interrupt a commit.
            let _writer = app
                .endpoint_writer
                .lock()
                .expect("endpoint writer poisoned");
            let replacement = {
                let state = app.lock();
                if endpoint.is_some()
                    && (!app.runtime.is_pinned(id.0) || source.is_some_and(|peer| !peer.is_live()))
                {
                    return Err(Failure::UnknownPeer);
                }
                if state.endpoints.get(&id).copied() == endpoint {
                    if state.endpoints_version == state.durable_endpoints_version {
                        return Ok(());
                    }
                    None
                } else {
                    let mut endpoints = state.endpoints.clone();
                    if let Some(endpoint) = endpoint {
                        endpoints.insert(id, endpoint);
                        if endpoints.len() > LIMIT {
                            return Err(Failure::Capacity);
                        }
                    } else {
                        endpoints.remove(&id);
                    }
                    Some(endpoints)
                }
            };
            app.persist_endpoints(replacement)
        })
        .await
        .map_err(|_| Failure::Storage)?
    }

    fn persist_endpoints(
        &self,
        replacement: Option<BTreeMap<PeerId, SocketAddr>>,
    ) -> Result<(), Failure> {
        if let Some(endpoints) = replacement {
            replace_endpoints(&self.store, &endpoints).map_err(|_| Failure::Storage)?;
            let mut state = self.lock();
            state.endpoints = endpoints;
            state.endpoints_version += 1;
        }
        // After replacement the new map is visible. If directory sync fails,
        // retain its version so an identical retry still attempts the sync.
        #[cfg(unix)]
        sync_endpoint_directory(&self.store).map_err(|_| Failure::Storage)?;
        let mut state = self.lock();
        state.durable_endpoints_version = state.endpoints_version;
        Ok(())
    }

    pub(crate) fn begin_announcement(
        &self,
        session: &Session,
        endpoint: SocketAddr,
    ) -> Option<tokio::sync::watch::Receiver<()>> {
        let id = PeerId(session.peer.peer_id());
        let mut state = self.lock();
        if state.shutting_down || !session.peer.is_live() || !self.runtime.is_pinned(id.0) {
            return None;
        }
        if state.announcements.get(&id).is_some_and(|old| {
            old.generation > session.generation
                || (old.generation == session.generation && old.endpoint == endpoint)
        }) {
            return None;
        }
        let (cancel, rx) = tokio::sync::watch::channel(());
        state.announcements.insert(
            id,
            Announcement {
                endpoint,
                generation: session.generation,
                cancel: Some(cancel),
            },
        );
        Some(rx)
    }

    pub(crate) fn finish_announcement(
        &self,
        session: &Session,
        generation: &watch::Receiver<()>,
        acknowledged: bool,
    ) {
        let mut state = self.lock();
        let id = PeerId(session.peer.peer_id());
        if let Some(entry) = state.announcements.get_mut(&id)
            && entry.generation == session.generation
            && entry
                .cancel
                .as_ref()
                .is_some_and(|cancel| generation.same_channel(&cancel.subscribe()))
        {
            if acknowledged {
                entry.cancel = None;
            } else {
                state.announcements.remove(&id);
            }
        }
    }

    pub(crate) fn install(
        &self,
        peer: ConnectedPeer,
        outbound: bool,
        runtime: &PeerRuntime,
        dial_endpoint: Option<SocketAddr>,
    ) -> Result<(Session, bool), Failure> {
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
        if let Some(existing) = state.sessions.get_mut(&id) {
            for entry in [&mut existing.incoming, &mut existing.outgoing]
                .into_iter()
                .flatten()
            {
                if entry.peer.same_session(&peer) {
                    entry.dial_endpoint = entry.dial_endpoint.or(dial_endpoint);
                    return Ok((entry.clone(), false));
                }
            }
        }
        state.generation += 1;
        let session = Session {
            runtime: runtime.clone(),
            dial_endpoint,
            generation: state.generation,
            outbound,
            peer,
            announcement_slot: Arc::new(AsyncMutex::new(())),
        };
        let sessions = state.sessions.entry(id).or_default();
        let slot = if outbound {
            &mut sessions.outgoing
        } else {
            &mut sessions.incoming
        };
        if let Some(previous) = slot.replace(session.clone()) {
            previous.peer.close();
        }
        Ok((session, true))
    }

    pub(crate) fn session(&self, id: PeerId) -> Option<Session> {
        self.matching_session(id, |_| true)
    }

    pub(crate) fn matching_session(
        &self,
        id: PeerId,
        matches: impl Fn(&Session) -> bool,
    ) -> Option<Session> {
        self.lock()
            .sessions
            .get(&id)?
            .all()
            .filter(|entry| entry.peer.is_live() && matches(entry))
            .max_by_key(|entry| {
                (
                    entry.peer.control_route().carrier == Carrier::Quic,
                    entry.generation,
                )
            })
            .cloned()
    }

    pub(crate) fn remove_session(&self, session: &Session) {
        let mut state = self.lock();
        let id = PeerId(session.peer.peer_id());
        if state
            .announcements
            .get(&id)
            .is_some_and(|entry| entry.generation == session.generation)
        {
            state.announcements.remove(&id);
        }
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

    pub(crate) fn dial_signal(&self, id: PeerId) -> Result<Arc<PendingDial>, Failure> {
        let mut state = self.lock();
        if state.shutting_down {
            return Err(Failure::Disconnected);
        }
        state.dials.retain(|_, signal| signal.strong_count() > 0);
        if let Some(signal) = state.dials.get(&id).and_then(Weak::upgrade) {
            return Ok(signal);
        }
        let signal = Arc::new(PendingDial {
            cancel: watch::channel(false).0,
            active: AsyncMutex::new(()),
        });
        state.dials.insert(id, Arc::downgrade(&signal));
        Ok(signal)
    }

    pub(crate) fn disconnect(&self, id: PeerId) -> (Vec<ConnectedPeer>, bool) {
        let radio_cancelled = crate::p2p::interrupt(self, Some(id));
        let mut state = self.lock();
        state.announcements.remove(&id);
        let signal = state.dials.remove(&id).and_then(|s| s.upgrade());
        if let Some(signal) = &signal {
            signal.cancel.send_replace(true);
        }
        let sessions = state.sessions.remove(&id).unwrap_or_default();
        (
            close_sessions(&sessions),
            radio_cancelled || signal.is_some(),
        )
    }

    pub(crate) fn session_status(&self) -> Vec<SessionStatus> {
        self.lock()
            .sessions
            .iter()
            .flat_map(|(id, sessions)| {
                sessions.all().map(|s| SessionStatus {
                    peer_id: *id,
                    path: s.peer.path_kind().as_str(),
                    carrier: match s.peer.control_route().carrier {
                        Carrier::Gatt => "gatt",
                        Carrier::Rfcomm => "rfcomm",
                        Carrier::Tcp => "tcp",
                        Carrier::Quic => "quic",
                    },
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

    pub(crate) fn begin_shutdown(&self) {
        let mut state = self.lock();
        state.shutting_down = true;
        crate::p2p::interrupt(self, None);
    }

    pub(crate) async fn shutdown(&self) {
        self.begin_shutdown();
        let sessions = {
            let mut state = self.lock();
            state.announcements.clear();
            for signal in std::mem::take(&mut state.dials)
                .into_values()
                .filter_map(|s| s.upgrade())
            {
                signal.cancel.send_replace(true);
            }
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

fn replace_endpoints(path: &Path, endpoints: &BTreeMap<PeerId, SocketAddr>) -> io::Result<()> {
    let directory = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let mut file = NamedTempFile::new_in(directory)?;
    serde_json::to_writer(&mut file, endpoints)?;
    file.flush()?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

#[cfg(unix)]
fn sync_endpoint_directory(path: &Path) -> io::Result<()> {
    File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointAnnouncement {
    pub(crate) endpoint: SocketAddr,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) async fn paired_app(
        directory: &Path,
    ) -> (Arc<App>, ConnectedPeer, ConnectedPeer, SocketAddr) {
        let local = PeerRuntime::open(directory.join("local")).unwrap();
        let remote = PeerRuntime::open(directory.join("remote")).unwrap();
        let bind = "127.0.0.1:0".parse().unwrap();
        let mut host = remote.host(bind).await.unwrap();
        let endpoint = host.local_addr();
        let invite = host.open_invitation().unwrap();
        let client = local.client();
        let (outgoing, incoming) =
            tokio::join!(client.pair(endpoint, invite.code()), host.accept());
        let app = App::new(
            local,
            bind,
            bind,
            None,
            directory,
            crate::platform::Platform::start(crate::platform::Profile::Default),
        )
        .unwrap();
        (
            Arc::new(app),
            outgoing.unwrap(),
            incoming.unwrap(),
            endpoint,
        )
    }

    #[tokio::test]
    async fn failed_pair_publication_rolls_back_only_the_new_pin() {
        for cause in [
            Failure::Capacity,
            Failure::Storage,
            Failure::UnknownPeer,
            Failure::Disconnected,
        ] {
            let directory = tempfile::tempdir().unwrap();
            let (mut app, peer, _remote, endpoint) = paired_app(directory.path()).await;
            let id = peer.peer_id();
            match cause {
                Failure::Capacity => {
                    Arc::get_mut(&mut app).unwrap().platform.profile =
                        crate::platform::Profile::Kindle;
                    let mut state = app.lock();
                    state.sessions.insert(PeerId([1; 32]), Sessions::default());
                    state.sessions.insert(PeerId([2; 32]), Sessions::default());
                }
                Failure::Storage => std::fs::create_dir(&app.store).unwrap(),
                Failure::UnknownPeer => assert!(app.runtime.revoke(id).await.unwrap()),
                Failure::Disconnected => peer.request_close(),
                _ => unreachable!(),
            }
            let error = crate::publish_pair(&app, &app.runtime, peer, endpoint)
                .await
                .unwrap_err();
            assert_eq!(error.code(), cause.code());
            assert!(!app.runtime.is_pinned(id));
        }
    }

    #[tokio::test]
    async fn peer_mutations_only_serialize_the_same_identity() {
        let directory = tempfile::tempdir().unwrap();
        let (app, _peer, _remote, _) = paired_app(directory.path()).await;
        let first = app.mutation(PeerId([1; 32])).await;
        let second = app.mutation(PeerId([1; 32]));
        tokio::pin!(second);
        tokio::select! {
            biased;
            _ = &mut second => panic!("same peer raced"),
            _ = app.mutation(PeerId([2; 32])) => {}
        }
        drop(first);
        drop(second.await);
    }

    #[tokio::test]
    async fn endpoint_mutations_retry_after_failed_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let (app, outgoing, _remote, endpoint) = paired_app(directory.path()).await;
        let id = PeerId(outgoing.peer_id());
        std::fs::create_dir(&app.store).unwrap();
        assert!(matches!(
            app.remember(id, endpoint, None).await,
            Err(Failure::Storage)
        ));
        assert!(matches!(app.endpoint(id), Err(Failure::UnknownEndpoint)));
        std::fs::remove_dir(&app.store).unwrap();
        assert!(app.remember(id, endpoint, None).await.is_ok());
        assert_eq!(
            read_endpoints(&app.store).unwrap().get(&id),
            Some(&endpoint)
        );

        let backup = directory.path().join("saved-endpoints.json");
        std::fs::rename(&app.store, &backup).unwrap();
        std::fs::create_dir(&app.store).unwrap();
        assert!(app.runtime.revoke(id.0).await.unwrap());
        assert!(matches!(app.forget(id).await, Err(Failure::Storage)));
        assert_eq!(read_endpoints(&backup).unwrap().get(&id), Some(&endpoint));
        assert!(app.known_peers().is_empty());
        std::fs::remove_dir(&app.store).unwrap();
        std::fs::rename(backup, &app.store).unwrap();
        assert!(!app.runtime.revoke(id.0).await.unwrap());
        assert!(app.forget(id).await.is_ok());
        assert!(read_endpoints(&app.store).unwrap().is_empty());
    }

    #[tokio::test]
    async fn concurrent_endpoint_updates_publish_the_disk_version() {
        let directory = tempfile::tempdir().unwrap();
        let (app, outgoing, _remote, initial) = paired_app(directory.path()).await;
        let id = PeerId(outgoing.peer_id());
        let changed = SocketAddr::new(initial.ip(), if initial.port() == 1 { 2 } else { 1 });
        let (first, second, deleted) = tokio::join!(
            app.remember(id, initial, None),
            app.remember(id, changed, None),
            app.forget(id),
        );
        assert!(first.is_ok() && second.is_ok() && deleted.is_ok());
        let stored = read_endpoints(&app.store).unwrap();
        let state = app.lock();
        assert_eq!(state.endpoints, stored);
        assert_eq!(state.endpoints_version, state.durable_endpoints_version);
        assert!((2..=3).contains(&state.endpoints_version));
    }
}
