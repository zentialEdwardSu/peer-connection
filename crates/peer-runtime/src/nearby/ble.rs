use std::{
    collections::HashMap,
    io,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

use peer_platform::{
    BleDiscovery, BleEvent, BleLinkId, BleRole, BleStartState, D1Hint, SelectedBle,
};
use peer_proto::DiscoveryName;
use tokio::sync::oneshot;

use super::{
    DriverFactory, Error, Notice, Path, PeerId, PeerRuntime, Source, SourceEvents, generation,
};

type Selection = (Path, oneshot::Sender<Result<SelectedBle, Error>>);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const SELECTION_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) struct Radio {
    command: mpsc::Sender<Selection>,
    join: tokio::task::JoinHandle<Result<(), Error>>,
}

impl Radio {
    pub(super) fn start(factory: Arc<DriverFactory>, events: SourceEvents, config: Config) -> Self {
        let (command, commands) = mpsc::channel::<Selection>();
        let join = tokio::task::spawn_blocking(move || {
            while !events.cancelled() {
                let result = match Active::start(factory.as_ref(), &events, &config) {
                    Ok(mut active) => loop {
                        if events.cancelled() {
                            return active.radio.shutdown().map_err(Into::into);
                        }
                        if let Ok((path, reply)) = commands.try_recv() {
                            let _ = reply.send(active.select(path, &config));
                            return Ok(());
                        }
                        if let Err(error) = active.poll(&events, &config) {
                            break error;
                        }
                    },
                    Err(error) => error,
                };
                events.notify(Notice::Failed(Source::Ble, format!("BLE: {result}")));
                // A permission or hardware change may make a later start possible.
                match commands.recv_timeout(Duration::from_secs(1)) {
                    Ok((_, reply)) => {
                        let _ = reply.send(Err(Error::Disconnected));
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
            Ok(())
        });
        Self { command, join }
    }

    pub(super) async fn stop(self) -> Result<(), Error> {
        drop(self.command);
        self.join.await.map_err(io::Error::other)?
    }

    pub(super) async fn select(&self, path: Path) -> Result<SelectedBle, Error> {
        let (reply, receiver) = oneshot::channel();
        self.command
            .send((path, reply))
            .map_err(|_| Error::Disconnected)?;
        receiver.await.map_err(|_| Error::Disconnected)?
    }
}

pub(super) struct RoutePolicy {
    pub(super) offer_bluetooth: super::ClassicOffer,
    pub(super) automatic: bool,
    pub(super) accept_caller_group: bool,
    pub(super) prefer_owner: bool,
}

pub(super) struct Config {
    pub(super) runtime: PeerRuntime,
    pub(super) route: crate::bootstrap::ConnectionRoute,
    pub(super) fallback: Option<crate::bootstrap::WifiDirectOptions>,
    pub(super) channels: Option<super::channel::Channels>,
    pub(super) policy: RoutePolicy,
    pub(super) udp: bool,
    pub(super) pair: bool,
    pub(super) temporary: bool,
    pub(super) name: Option<DiscoveryName>,
    pub(super) id: [u8; 8],
    pub(super) rfcomm: super::RfcommProviderSlot,
}

struct Active {
    radio: BleDiscovery,
    ready: bool,
    advertising: Option<D1Hint>,
    direct_filter: Option<bool>,
    incoming: HashMap<BleLinkId, Incoming>,
}

struct Incoming {
    mtu: u16,
    preface: Vec<u8>,
    records: Vec<BleEvent>,
    deadline: Instant,
    path: Option<Path>,
}

impl Active {
    fn start(
        factory: &DriverFactory,
        events: &SourceEvents,
        config: &Config,
    ) -> Result<Self, Error> {
        let driver = factory()?;
        let roles = driver.roles();
        let mut central = roles.contains(&BleRole::Central);
        let mut peripheral = roles.contains(&BleRole::Peripheral);
        if let Some(channels) = &config.channels {
            central &= channels.can_join;
            peripheral &= channels.can_own;
        }
        if events.cancelled() {
            return Err(Error::Disconnected);
        }
        if let Some(provider) = driver.rfcomm_provider() {
            let _ = config.rfcomm.set(provider);
        }
        let direct = match &config.route {
            crate::bootstrap::ConnectionRoute::Bluetooth => false,
            crate::bootstrap::ConnectionRoute::WifiDirect(_) => true,
            crate::bootstrap::ConnectionRoute::Lan { interface, .. } => {
                // A local association doesn't prove the peer shares this LAN.
                // UDP advertises the LAN route with the same round identifier.
                config.policy.automatic
                    && (config.udp || interface.is_lost() || config.channels.is_some())
            }
        };
        if direct && let Some(options) = &config.fallback {
            peripheral &= options
                .driver
                .capabilities()
                .roles
                .contains(&peer_platform::WifiRole::P2pGo);
        }
        let can_host = !matches!(config.route, crate::bootstrap::ConnectionRoute::Bluetooth)
            || matches!(config.policy.offer_bluetooth, super::ClassicOffer::Only);
        let advertise = can_host && peripheral && (!central || driver.supports_dual_discovery());
        let hint = if advertise {
            let flags =
                D1Hint::connectable_flags(false, direct) & if config.pair { u8::MAX } else { !4 };
            let flags = if direct && config.policy.accept_caller_group {
                flags | 0x20
            } else {
                flags
            };
            let hint = config.runtime.nearby_hint(flags, config.id)?;
            Some(match &config.channels {
                Some(channels) => hint.with_group_owner(channels.selectable(), central)?,
                None => match config.policy.offer_bluetooth {
                    super::ClassicOffer::Only => hint.with_rfcomm(true)?,
                    super::ClassicOffer::Mixed => hint.with_rfcomm(false)?,
                    super::ClassicOffer::Disabled => hint,
                },
            })
        } else {
            None
        };
        let radio = match (central, hint) {
            (true, hint) => {
                let scan = generation();
                BleDiscovery::start_named(
                    driver,
                    scan,
                    hint.map(|hint| (generation(), hint)),
                    config.name.as_ref().map(DiscoveryName::as_str),
                )?
            }
            (false, Some(hint)) => BleDiscovery::start_named_advertiser(
                driver,
                generation(),
                hint,
                config.name.as_ref().map(DiscoveryName::as_str),
            )?,
            (false, None) => return Err(io::Error::from(io::ErrorKind::Unsupported).into()),
        };
        Ok(Self {
            radio,
            ready: false,
            advertising: hint,
            direct_filter: (!config.policy.automatic).then_some(direct),
            incoming: HashMap::new(),
        })
    }

    fn candidate(
        &self,
        events: &SourceEvents,
        config: &Config,
        generation: peer_platform::BleGeneration,
        candidate: &peer_platform::BleCandidate,
    ) {
        let id = candidate.id;
        let Some(hint) = self.radio.candidate_hint(generation, id) else {
            return;
        };
        let Some(remote) = hint.round_id() else {
            return;
        };
        if remote == config.id
            || !hint.can_accept()
            || !super::channel::should_dial(self.advertising, hint, config.channels.is_some())
            || !config.accepts_hint(hint, self.direct_filter)
        {
            return;
        }
        let (peer, ready) = config.authentication(remote, hint);
        let name_data = candidate.manufacturer_data.as_deref();
        let name = name_data.and_then(|bytes| DiscoveryName::new(bytes).ok());
        let name_available = name.is_some() || name_data == Some(&[0]);
        let path = Path::Ble {
            generation,
            id,
            hint,
            peer,
            rssi: candidate.rssi,
            ready,
            name,
            name_available,
        };
        events.notify(if peer.is_none() && !ready {
            Notice::Hidden(path)
        } else {
            Notice::Path(path)
        });
    }

    fn next(&mut self, events: &SourceEvents) -> Result<Option<BleEvent>, Error> {
        let event = self.radio.next_nearby_event(Duration::from_millis(100))?;
        // A driver accepting the start request does not mean the radio has
        // started. In particular Android can still report scan throttling.
        match &event {
            Some(
                BleEvent::Started {
                    state: BleStartState::Ready,
                    ..
                }
                | BleEvent::CandidateFound { .. }
                | BleEvent::LinkReady { .. },
            ) if !self.ready => {
                self.ready = true;
                events.notify(Notice::Ready(Source::Ble));
            }
            Some(BleEvent::Failed {
                link: None, reason, ..
            }) => return Err(io::Error::other(format!("discovery failed: {reason:?}")).into()),
            Some(BleEvent::Stopped { .. }) => {
                return Err(io::Error::other("discovery stopped").into());
            }
            Some(BleEvent::Started {
                state: BleStartState::ReadyWithoutHint,
                ..
            }) => return Err(io::Error::other("advertisement hint unavailable").into()),
            _ => {}
        }
        Ok(event)
    }

    fn expire_requests(&mut self, events: &SourceEvents) {
        let now = Instant::now();
        self.incoming.retain(|&link, entry| {
            if entry.deadline > now {
                return true;
            }
            self.radio.dismiss_nearby(link);
            if let Some(path) = entry.path {
                events.notify(Notice::Lost(path));
            }
            false
        });
    }

    fn poll(&mut self, events: &SourceEvents, config: &Config) -> Result<(), Error> {
        self.expire_requests(events);
        match self.next(events)? {
            Some(BleEvent::CandidateFound {
                generation,
                candidate,
            }) => {
                self.candidate(events, config, generation, &candidate);
            }
            Some(BleEvent::LinkReady { link, mtu, .. }) => {
                if self.incoming.len() >= 4 && !self.incoming.contains_key(&link) {
                    self.radio.dismiss_nearby(link);
                } else {
                    self.incoming.entry(link).or_insert_with(|| Incoming {
                        mtu,
                        preface: Vec::new(),
                        records: Vec::new(),
                        deadline: Instant::now() + REQUEST_TIMEOUT,
                        path: None,
                    });
                }
            }
            Some(BleEvent::MtuChanged { link, mtu, .. }) => {
                if let Some(entry) = self.incoming.get_mut(&link) {
                    entry.mtu = mtu;
                }
            }
            Some(
                BleEvent::LinkClosed { link, .. }
                | BleEvent::Failed {
                    link: Some(link), ..
                },
            ) => {
                if let Some(path) = self.incoming.remove(&link).and_then(|e| e.path) {
                    events.notify(Notice::Lost(path));
                }
            }
            Some(BleEvent::RecordReceived {
                generation,
                link,
                bytes,
            }) => {
                let Some(entry) = self.incoming.get_mut(&link) else {
                    return Ok(());
                };
                if let Some(path) = entry.path {
                    // Preserve early handshake fragments. A noisy link cannot grow this queue.
                    if entry.records.len() < 32 && bytes.len() <= 512 {
                        entry.records.push(BleEvent::RecordReceived {
                            generation,
                            link,
                            bytes,
                        });
                    } else {
                        self.incoming.remove(&link);
                        self.radio.dismiss_nearby(link);
                        events.notify(Notice::Lost(path));
                    }
                } else if let Ok((round, uplink_mhz)) = self.radio.nearby_request_hint(&bytes) {
                    let hint = self.advertising.ok_or(Error::Disconnected)?;
                    let (peer, ready) = config.authentication(round, hint);
                    let temporary = bytes.starts_with(b"T");
                    if (peer.is_none() && !config.pair)
                        || (temporary && (!config.temporary || peer.is_some()))
                    {
                        self.incoming.remove(&link);
                        self.radio.dismiss_nearby(link);
                        return Ok(());
                    }
                    let rfcomm = bytes.starts_with(b"PCB4");
                    let path = Path::IncomingBle {
                        rfcomm,
                        temporary,
                        generation,
                        link,
                        round,
                        uplink_mhz,
                        peer,
                        direct: !rfcomm && hint.is_p2p(),
                        caller_group: bytes.starts_with(b"PCO2") || bytes.starts_with(b"TCO2"),
                        ready,
                    };
                    entry.preface = bytes;
                    entry.path = Some(path);
                    entry.deadline = Instant::now() + SELECTION_TIMEOUT;
                    events.notify(Notice::Path(path));
                } else {
                    self.incoming.remove(&link);
                    self.radio.dismiss_nearby(link);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn select(mut self, path: Path, config: &Config) -> Result<SelectedBle, Error> {
        // The picker already resolved incoming offers before asking for permission.
        // A later arrival cannot replace the authorized role or network.
        for &link in self.incoming.keys() {
            if !matches!(path, Path::IncomingBle { link: selected, .. } if selected == link) {
                self.radio.dismiss_nearby(link);
            }
        }
        match path {
            Path::IncomingBle {
                generation,
                link,
                round,
                peer,
                ..
            } => {
                let incoming = self.incoming.remove(&link).ok_or(Error::Disconnected)?;
                if incoming.path != Some(path) || Instant::now() >= incoming.deadline {
                    return Err(Error::Disconnected);
                }
                if config.authentication(round, self.advertising.ok_or(Error::Disconnected)?)
                    != (peer, true)
                {
                    return Err(Error::UntrustedPeer);
                }
                self.radio.bind_nearby_request(round, &incoming.preface)?;
                let mut selected = self.radio.select_nearby(
                    generation,
                    link,
                    incoming.mtu,
                    round,
                    incoming.records,
                )?;
                if let Some(channels) = &config.channels {
                    selected.set_uplink_hint(channels.uplink_mhz.unwrap_or_default());
                }
                Ok(selected)
            }
            Path::Ble {
                generation,
                id,
                hint,
                peer,
                ..
            } => {
                if config.authentication(hint.round_id().ok_or(Error::Disconnected)?, hint)
                    != (peer, true)
                {
                    return Err(Error::UntrustedPeer);
                }
                if self
                    .advertising
                    .is_some_and(|local| local.is_p2p() != hint.is_p2p())
                {
                    self.radio.stop_advertising()?;
                }
                let mut selected = self.radio.select_outgoing(generation, id, hint)?;
                selected.set_nearby_initiator(config.id)?;
                if hint.accepts_caller_group() && config.can_offer_group() {
                    selected.request_caller_group()?;
                }
                if let Some(channels) = &config.channels
                    && hint.group_owner().is_some()
                {
                    selected.set_uplink_hint(channels.uplink_mhz.unwrap_or_default());
                    selected.request_owner_uplink();
                }
                Ok(selected)
            }
            _ => Err(Error::Protocol("expected a BLE selection")),
        }
    }
}

impl Config {
    fn accepts_hint(&self, hint: D1Hint, filter: Option<bool>) -> bool {
        // A scan-only device may display a D4 row with no selectable links.
        // It must not advertise a service or request an IP handoff in its place.
        if hint.offers_rfcomm() {
            return true;
        }
        !matches!(self.route, crate::bootstrap::ConnectionRoute::Bluetooth)
            && !hint.bluetooth_only()
            && filter.is_none_or(|only| hint.is_p2p() == only)
    }

    fn can_offer_group(&self) -> bool {
        if !self.policy.prefer_owner {
            return false;
        }
        let ((Some(options), _) | (None, crate::bootstrap::ConnectionRoute::WifiDirect(options))) =
            (&self.fallback, &self.route)
        else {
            return false;
        };
        let caps = options.driver.capabilities();
        caps.can_keep_uplink && caps.roles.contains(&peer_platform::WifiRole::P2pGo)
    }

    fn authentication(&self, id: [u8; 8], hint: D1Hint) -> (Option<PeerId>, bool) {
        let mut pins = self
            .runtime
            .paired_peers()
            .into_iter()
            .filter(|&(peer, _)| crate::transport::nearby_id_matches(peer, id));
        match (pins.next(), pins.next()) {
            (None, _) => (None, self.pair && hint.can_pair()),
            (Some((peer, resumable)), None) => (Some(peer), resumable && hint.bytes()[1] & 8 != 0),
            _ => (None, false),
        }
    }
}
