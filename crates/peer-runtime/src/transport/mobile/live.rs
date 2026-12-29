//! Negotiated session control. PCM1 stays byte-for-byte compatible. Only a
//! dedicated physical tunnel sees the capability notification. New peers open
//! the private control pipe before publishing the logical peer to the caller.
use super::{
    ADDR_START, Arc, AsyncReadExt, AsyncWriteExt, Carrier, ConnectedPeer, Dial, Duration, Error,
    Event, HANDSHAKE, HELLO_SIZE, Host, Ipv4Addr, JoinSet, LinkRoute, LinkSelection, MAGIC,
    MAX_EXTRA, PathKind, PathState, PeerId, PeerRuntime, Pipe, QUIC, RETRY, RFCOMM, RfcommProvider,
    RfcommService, Role, SessionPaths, Side, SocketAddr, Supervisor, TCP, TransportPolicy, Tunnel,
    Work, authentication_failed, bluetooth_dial, confirm, continuity, io, mpsc, policy, sleep,
    timeout, watch,
};
use crate::session::{LinkCommand, LinkControl};
use std::collections::VecDeque;
use tokio::sync::{Mutex, oneshot};

mod join;
use join::Manager;

const EXT: &[u8; 4] = b"PCR2";
const CONTROL: &str = "peer.routes/2";
const OFFER: u8 = 1;
const REQUEST: u8 = 2;
const RESPONSE: u8 = 3;

pub(super) fn capability(paths: &SessionPaths) -> Vec<u8> {
    let mut bytes = EXT.to_vec();
    for d in [paths.timing.heartbeat, paths.timing.stall] {
        bytes.extend_from_slice(
            &u64::try_from(d.as_nanos())
                .expect("bounded duration")
                .to_be_bytes(),
        );
    }
    bytes.push(u8::from(paths.bluetooth_only));
    bytes
}

pub(super) async fn negotiate(
    peer: &ConnectedPeer,
    paths: &SessionPaths,
) -> Result<Option<bool>, Error> {
    let remote = match timeout(Duration::from_secs(1), peer.next_event()).await {
        Err(_) => None,
        Ok(Some(Event::Notification(bytes)))
            if bytes.len() == 21 && bytes.starts_with(EXT) && bytes[20] <= 1 =>
        {
            Some(bytes)
        }
        _ => return Err(Error::Protocol("invalid session capability")),
    };
    let (heartbeat, stall) = remote.as_ref().map_or_else(
        || {
            let timing = continuity::Timing::default();
            (timing.heartbeat, timing.stall)
        },
        |bytes| {
            let duration =
                |i| Duration::from_nanos(u64::from_be_bytes(bytes[i..i + 8].try_into().unwrap()));
            (duration(4), duration(12))
        },
    );
    if heartbeat.is_zero() || heartbeat >= paths.timing.stall || paths.timing.heartbeat >= stall {
        return Err(Error::Protocol(
            "heartbeat must be shorter than peer stall timeout",
        ));
    }
    Ok(remote.map(|bytes| paths.bluetooth_only || bytes[20] == 1))
}

type Route = (PathKind, LinkRoute);
enum Action {
    Refresh,
    Incoming(ConnectedPeer),
    Remote(Option<Message>),
    Local(LinkCommand),
}

fn matches(selection: LinkSelection, actual: LinkSelection) -> bool {
    selection.path == actual.path
        && (selection.carrier.is_none() || selection.carrier == actual.carrier)
}

pub(super) fn can_recover(paths: &SessionPaths, current: Route, actual: LinkSelection) -> bool {
    (!paths.bluetooth_only || actual.path == PathKind::Bluetooth)
        && (actual == LinkSelection::exact(current.0, current.1.carrier)
            || paths.fallbacks.iter().any(|&s| matches(s, actual)))
}

impl Dial {
    fn kind(&self) -> PathKind {
        match self {
            Self::Ip(rt, ..) => rt.1.path_kind(),
            Self::Bluetooth(..) => PathKind::Bluetooth,
        }
    }

    fn select(&self, target: LinkSelection) -> Option<Self> {
        if !target.is_supported() || self.kind() != target.path {
            return None;
        }
        match self {
            Self::Bluetooth(..) => Some(self.clone()),
            Self::Ip(rt, addr, policy) => {
                rt.1.check().ok()?;
                let policy = match (policy, target.carrier) {
                    (TransportPolicy::TcpOnly, Some(Carrier::Quic))
                    | (TransportPolicy::QuicOnly, Some(Carrier::Tcp)) => return None,
                    (_, Some(Carrier::Tcp)) => TransportPolicy::TcpOnly,
                    (_, Some(Carrier::Quic)) => TransportPolicy::QuicOnly,
                    _ => *policy,
                };
                Some(Self::Ip(rt.clone(), *addr, policy))
            }
        }
    }
}

pub(super) fn recovery_dials(dials: &[Dial], paths: &SessionPaths, current: Route) -> Vec<Dial> {
    let original = LinkSelection::exact(current.0, current.1.carrier);
    std::iter::once(original)
        .chain(paths.fallbacks.iter().copied())
        .filter(|s| !paths.bluetooth_only || s.path == PathKind::Bluetooth)
        .flat_map(|s| dials.iter().filter_map(move |d| d.select(s)))
        .collect()
}

// Share one round's remaining time between untried endpoints. Fast failures
// leave their unused time for the next one. Continuity independently enforces
// the absolute recovery deadline across all rounds.
pub(super) fn dial_budgets(
    dials: Vec<Dial>,
    budget: Duration,
) -> impl Iterator<Item = (Dial, Duration)> {
    let deadline = tokio::time::Instant::now() + budget;
    let mut remaining = dials.into_iter();
    std::iter::from_fn(move || {
        let dial = remaining.next()?;
        let count = u32::try_from(remaining.len() + 1).expect("bounded session routes");
        let slice = deadline.saturating_duration_since(tokio::time::Instant::now()) / count;
        (!slice.is_zero()).then_some((dial, slice.min(HANDSHAKE)))
    })
}

const KINDS: [PathKind; 5] = [
    PathKind::Lan,
    PathKind::Usb,
    PathKind::Hotspot,
    PathKind::DirectWifi,
    PathKind::Bluetooth,
];
fn kind_id(kind: PathKind) -> u8 {
    u8::try_from(KINDS.iter().position(|k| *k == kind).unwrap()).unwrap()
}

fn bit(link: LinkSelection) -> u16 {
    1 << (2 * kind_id(link.path) + u8::from(link.carrier == Some(Carrier::Quic)))
}

fn links() -> impl Iterator<Item = LinkSelection> {
    KINDS
        .into_iter()
        .flat_map(|p| {
            [Carrier::Tcp, Carrier::Quic, Carrier::Rfcomm].map(|c| LinkSelection::exact(p, c))
        })
        .filter(|s| s.is_supported())
}

// Full, bounded snapshots make withdrawals and address changes atomic. Only
// advertise reverse dialability after matching an authorized local interface.
#[derive(Clone)]
struct Snapshot {
    hello: [u8; HELLO_SIZE],
    kinds: [u8; MAX_EXTRA],
    revision: u64,
    reverse: u16,
    fallbacks: u16,
}

impl Snapshot {
    fn mask(&self) -> u16 {
        let mut mask = 0;
        if self.hello[37] & RFCOMM != 0 {
            mask |= bit(LinkSelection::exact(PathKind::Bluetooth, Carrier::Rfcomm));
        }
        for (i, slot) in self.slots() {
            if let Some(&kind) = KINDS.get(usize::from(self.kinds[i])) {
                mask |= bit(LinkSelection::exact(kind, Carrier::Tcp));
                if slot[6] & QUIC != 0 {
                    mask |= bit(LinkSelection::exact(kind, Carrier::Quic));
                }
            }
        }
        mask
    }

    fn slots(&self) -> impl Iterator<Item = (usize, &[u8; 7])> {
        self.hello[55..ADDR_START]
            .as_chunks::<7>()
            .0
            .iter()
            .take(usize::from(self.hello[54]))
            .enumerate()
    }

    fn frame(&self) -> Vec<u8> {
        let mut buf = vec![OFFER];
        buf.extend_from_slice(&self.revision.to_be_bytes());
        buf.extend_from_slice(&self.reverse.to_be_bytes());
        buf.extend_from_slice(&self.fallbacks.to_be_bytes());
        buf.extend_from_slice(&self.hello);
        buf.extend_from_slice(&self.kinds);
        buf
    }

    async fn read(reader: &mut crate::PipeReader) -> io::Result<Self> {
        let revision = reader.read_u64().await?;
        let reverse = reader.read_u16().await?;
        let fallbacks = reader.read_u16().await?;
        let mut snapshot = Self {
            hello: [0; HELLO_SIZE],
            kinds: [0; MAX_EXTRA],
            revision,
            reverse,
            fallbacks,
        };
        reader.read_exact(&mut snapshot.hello).await?;
        reader.read_exact(&mut snapshot.kinds).await?;
        if !snapshot.hello.starts_with(MAGIC)
            || snapshot.hello[36] != 1
            || snapshot.hello[37] & !(TCP | QUIC | RFCOMM) != 0
            || usize::from(snapshot.hello[54]) > MAX_EXTRA
            || snapshot.slots().any(|(i, s)| {
                usize::from(snapshot.kinds[i]) >= KINDS.len() - 1
                    || s[4..6] == [0; 2]
                    || s[6] & TCP == 0
                    || s[6] & !(TCP | QUIC) != 0
            })
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(snapshot)
    }

    fn dials(&self, rt: &PeerRuntime, primary: Option<SocketAddr>) -> Vec<Dial> {
        let mut dials = Vec::new();
        if !rt.2.mobile.bluetooth_only {
            if let Some(addr) = primary
                && self.hello[37] & TCP != 0
                && rt.1.check().is_ok()
            {
                dials.push(Dial::Ip(rt.clone(), addr, policy(self.hello[37])));
            }
            for (index, slot) in self.slots() {
                let ip = Ipv4Addr::new(slot[0], slot[1], slot[2], slot[3]);
                let port = u16::from_be_bytes([slot[4], slot[5]]);
                for (interface, allow) in &rt.2.mobile.interfaces {
                    if kind_id(interface.path_kind()) == self.kinds[index]
                        && allow.allows(ip)
                        && !interface.is_lost()
                        && let Ok(scoped) = rt.on_local_interface(interface.clone())
                    {
                        dials.push(Dial::Ip(
                            scoped,
                            SocketAddr::new(ip.into(), port),
                            policy(slot[6]),
                        ));
                    }
                }
            }
        }
        if self.hello[37] & RFCOMM != 0
            && let Some((_, service, _)) = &rt.2.mobile.bluetooth
            && self.hello[38..54] == *service
            && let Some(dial) = bluetooth_dial(rt, &self.hello)
        {
            dials.push(dial);
        }
        dials
    }
}

enum Message {
    Paths(Snapshot),
    Request(u64, u64, u16),
    Response(u64, bool),
}

async fn receive(mut reader: crate::PipeReader, tx: mpsc::Sender<Message>) -> io::Result<()> {
    loop {
        let msg = match reader.read_u8().await? {
            OFFER => Message::Paths(Snapshot::read(&mut reader).await?),
            REQUEST => Message::Request(
                reader.read_u64().await?,
                reader.read_u64().await?,
                reader.read_u16().await?,
            ),
            RESPONSE => Message::Response(
                reader.read_u64().await?,
                match reader.read_u8().await? {
                    0 => false,
                    1 => true,
                    _ => return Err(io::ErrorKind::InvalidData.into()),
                },
            ),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        if tx.send(msg).await.is_err() {
            return Ok(());
        }
    }
}

pub(super) struct Control {
    role: Role,
    only: bool,
    pipe: Pipe,
    commands: mpsc::Receiver<LinkCommand>,
    notices: watch::Sender<Vec<LinkSelection>>,
    ready: oneshot::Sender<()>,
}

// Snapshots replace one another. A disconnected path may block the writer for
// the whole recovery interval, so keep just the latest unsent revision while
// preserving FIFO delivery for individual requests and replies.
struct Outbox {
    snapshot: watch::Sender<Vec<u8>>,
    messages: mpsc::Sender<Vec<u8>>,
}

impl Control {
    pub(super) async fn open(
        peer: &ConnectedPeer,
        role: Role,
        only: bool,
        ready: oneshot::Sender<()>,
    ) -> Result<(Self, LinkControl), Error> {
        let pipe = match role {
            Role::Client => peer.open_pipe(CONTROL).await?,
            Role::Server => match peer.next_event().await {
                Some(Event::Pipe(p)) if p.name() == CONTROL => p.accept().await?,
                _ => return Err(Error::Protocol("missing session route pipe")),
            },
        };
        let (notices, candidates) = watch::channel(vec![]);
        let (tx, commands) = mpsc::channel(8);
        Ok((
            Self {
                role,
                only,
                pipe,
                commands,
                notices,
                ready,
            },
            LinkControl {
                commands: tx,
                candidates,
            },
        ))
    }

    fn channel(pipe: Pipe, tasks: &mut JoinSet<()>) -> (Outbox, mpsc::Receiver<Message>) {
        let (reader, mut writer) = pipe.split();
        let (tx, incoming) = mpsc::channel(8);
        let (messages, mut updates) = mpsc::channel::<Vec<u8>>(16);
        let (snapshot, mut latest) = watch::channel(Vec::new());
        tasks.spawn(async move {
            let _ = receive(reader, tx).await;
        });
        tasks.spawn(async move {
            loop {
                let bytes = tokio::select! {
                    change = latest.changed() => {
                        if change.is_err() { break; }
                        latest.borrow_and_update().clone()
                    }
                    message = updates.recv() => {
                        let Some(bytes) = message else { break; };
                        bytes
                    }
                };
                if writer.write_all(&bytes).await.is_err() || writer.flush().await.is_err() {
                    break;
                }
            }
        });

        (Outbox { snapshot, messages }, incoming)
    }

    pub(super) async fn run(
        mut self,
        supervisor: &Supervisor,
        mut runtime: PeerRuntime,
        work: Work,
        tasks: &mut JoinSet<()>,
    ) {
        if self.only {
            runtime = runtime.bluetooth_only();
        }
        let (out, mut incoming) = Self::channel(self.pipe, tasks);
        let (accepted, mut arrivals) = mpsc::channel(4);
        let mut registry = Registry::new(accepted);
        let Ok((primary, offer)) = registry.initial(&runtime, supervisor.id, work, tasks).await
        else {
            return;
        };
        if out.snapshot.send(offer.frame()).is_err() {
            return;
        }
        let Some(Message::Paths(remote)) = incoming.recv().await else {
            return;
        };
        let manager = Manager {
            supervisor: supervisor.clone(),
            coordinator: self.role == Role::Client,
            gate: Arc::new(Mutex::new(())),
            requests: Arc::default(),
        };
        let mut routing = Routing {
            runtime,
            manager,
            registry,
            primary,
            offer,
            remote,
            dials: Vec::new(),
            dirty: true,
            notices: self.notices,
            out,
            pending: JoinSet::new(),
            requests: JoinSet::new(),
            dialer: JoinSet::new(),
            state: supervisor.controller.subscribe(),
            replies: VecDeque::new(),
            serial: 0,
            last_request: 0,
        };
        let mut ready = Some(self.ready);
        let mut refresh = tokio::time::interval(RETRY);
        loop {
            let Some((policy, listen, visible)) = routing.publish() else {
                return;
            };
            if let Some(ready) = ready.take() {
                let _ = ready.send(());
            }
            if *routing.state.borrow_and_update() == PathState::Closed {
                return;
            }
            routing.replies.retain(|(_, reply)| !reply.is_closed());
            let action = tokio::select! {
                changed = routing.state.changed() => {
                    if changed.is_err() {return;}
                    refresh.reset_immediately();
                    continue;
                }
                _ = refresh.tick() => Action::Refresh,
                Some(result) = routing.dialer.join_next(), if !routing.dialer.is_empty() => {
                    if matches!(result,Ok(Err(ref e)) if authentication_failed(e)) {return;}
                    continue;
                }
                Some(_) = routing.requests.join_next(), if !routing.requests.is_empty() => continue,
                Some(_) = routing.pending.join_next(), if !routing.pending.is_empty() => continue,
                Some(peer) = arrivals.recv(), if routing.pending.len() < 8 => Action::Incoming(peer),
                message = incoming.recv() => Action::Remote(message),
                Some(command) = self.commands.recv(), if routing.pending.len() < 8 => Action::Local(command),
            };
            match action {
                Action::Refresh => routing.refresh(policy).await,
                Action::Incoming(peer) => routing.accept(peer, policy, listen),
                Action::Local(command) => routing.command(command, policy, visible).await,
                Action::Remote(Some(message)) => {
                    if !routing.receive(message, policy).await {
                        return;
                    }
                }
                Action::Remote(None) => {
                    self.commands.close();
                    tasks.shutdown().await;
                    return;
                }
            }
        }
    }
}

impl Drop for Routing {
    fn drop(&mut self) {
        self.notices.send_replace(Vec::new());
    }
}

struct Routing {
    runtime: PeerRuntime,
    manager: Manager,
    registry: Registry,
    primary: Option<SocketAddr>,
    offer: Snapshot,
    remote: Snapshot,
    dials: Vec<Dial>,
    dirty: bool,
    notices: watch::Sender<Vec<LinkSelection>>,
    out: Outbox,
    pending: JoinSet<()>,
    requests: JoinSet<()>,
    dialer: JoinSet<Result<(), Error>>,
    state: watch::Receiver<PathState>,
    replies: VecDeque<(u64, oneshot::Sender<bool>)>,
    serial: u64,
    last_request: u64,
}

impl Routing {
    fn publish(&mut self) -> Option<(Policy, u16, u16)> {
        if self.dirty {
            self.dials = self.remote.dials(&self.runtime, self.primary);
        }
        let policy = Policy {
            paths: self.runtime.2.mobile.clone(),
            local: self.offer.revision,
            remote: self.remote.revision,
            peer_fallbacks: self.remote.fallbacks,
            dials: self.dials.clone(),
        };
        let local = links()
            .filter(|&target| self.dials.iter().any(|d| d.select(target).is_some()))
            .fold(0, |mask, target| mask | bit(target));
        let mut listen = self.offer.mask();
        if self.offer.hello[37] & TCP != 0 {
            listen |= bit(LinkSelection::exact(
                self.runtime.1.path_kind(),
                Carrier::Tcp,
            ));
            if self.offer.hello[37] & QUIC != 0 {
                listen |= bit(LinkSelection::exact(
                    self.runtime.1.path_kind(),
                    Carrier::Quic,
                ));
            }
        }
        let visible = local | (self.remote.reverse & listen);
        let candidates: Vec<_> = links().filter(|&s| visible & bit(s) != 0).collect();
        if self.dirty || *self.notices.borrow() != candidates {
            self.notices.send_replace(candidates);
        }
        if self.dirty || self.offer.reverse != local {
            self.offer.reverse = local;
            self.out.snapshot.send(self.offer.frame()).ok()?;
            self.dirty = false;
        }
        Some((policy, listen, visible))
    }

    fn accept(&mut self, peer: ConnectedPeer, policy: Policy, listen: u16) {
        let target = LinkSelection::exact(peer.path_kind(), peer.control_route().carrier);
        if peer.peer_id() != self.manager.supervisor.id || listen & bit(target) == 0 {
            peer.request_close();
            return;
        }
        let manager = self.manager.clone();
        self.pending.spawn(async move {
            let _ = timeout(HANDSHAKE, manager.join(peer, &policy, None)).await;
        });
    }

    async fn refresh(&mut self, mut policy: Policy) {
        if self.offer.hello[37] & TCP != 0 && self.runtime.1.check().is_err() {
            self.offer.hello[37] &= RFCOMM;
            self.offer.revision += 1;
            policy.local = self.offer.revision;
            self.dirty = true;
        }
        if self
            .runtime
            .2
            .mobile
            .interfaces
            .iter()
            .any(|(i, _)| i.is_lost())
        {
            let mut paths = self.runtime.2.mobile.clone();
            paths.interfaces.retain(|(i, _)| !i.is_lost());
            self.runtime = self.runtime.with_session_paths(paths);
            if let Ok(next) = self
                .registry
                .refresh(
                    &self.runtime,
                    self.manager.supervisor.id,
                    &self.offer,
                    false,
                )
                .await
            {
                self.offer = next;
            } else {
                // Withdraw stale listeners even if a replacement could not bind.
                self.registry.extra.shutdown().await;
                self.offer.hello[54..ADDR_START].fill(0);
                self.offer.kinds.fill(0);
                self.offer.revision += 1;
            }
            policy.local = self.offer.revision;
            policy.paths = self.runtime.2.mobile.clone();
            policy.dials = self.remote.dials(&self.runtime, self.primary);
            self.dirty = true;
            self.dialer.shutdown().await;
        }
        if self.dialer.is_empty()
            && let PathState::Recovering(base) = *self.state.borrow()
        {
            let manager = self.manager.clone();
            self.dialer
                .spawn(async move { manager.recover(policy, base).await });
        }
    }

    async fn receive(&mut self, message: Message, policy: Policy) -> bool {
        match message {
            Message::Paths(next) => {
                if next.revision < self.remote.revision
                    || (next.revision == self.remote.revision
                        && (next.hello != self.remote.hello
                            || next.kinds != self.remote.kinds
                            || next.fallbacks != self.remote.fallbacks))
                {
                    return false;
                }
                if next.revision != self.remote.revision {
                    self.dirty = true;
                    self.dialer.shutdown().await;
                }
                self.remote = next;
            }
            Message::Response(id, success) => {
                if let Some(index) = self.replies.iter().position(|(i, _)| *i == id)
                    && let Some((_, reply)) = self.replies.remove(index)
                {
                    let _ = reply.send(success);
                }
            }
            Message::Request(id, base, mask) => {
                if id <= self.last_request || self.requests.len() >= 4 {
                    return true;
                }
                self.last_request = id;
                let manager = self.manager.clone();
                let out = self.out.messages.clone();
                self.requests.spawn(async move {
                    let success = manager.upgrade(&policy, base, mask, id).await.is_ok();
                    let _ = timeout(
                        HANDSHAKE,
                        out.send(
                            [&[RESPONSE][..], &id.to_be_bytes(), &[u8::from(success)]].concat(),
                        ),
                    )
                    .await;
                });
            }
        }
        true
    }

    async fn command(&mut self, command: LinkCommand, policy: Policy, visible: u16) {
        let local_mask = self.offer.reverse;
        match command {
            LinkCommand::Update(mut paths, reply) => {
                if reply.is_closed() {
                    return;
                }
                paths.recovery = self.runtime.2.mobile.recovery;
                paths.timing = self.runtime.2.mobile.timing;
                paths.application_peer = self.runtime.2.mobile.application_peer.clone();
                paths.session_service = self.runtime.2.mobile.session_service;
                if let Err(error) = paths.validate_radio() {
                    let _ = reply.send(Err(error));
                    return;
                }
                if self.runtime.2.mobile.bluetooth_only {
                    paths = paths.bluetooth_only();
                }
                if paths.bluetooth_only && !self.runtime.2.mobile.bluetooth_only {
                    let _ = reply.send(Err(Error::Protocol(
                        "cannot change negotiated session mode",
                    )));
                    return;
                }
                // A LAN monitor can refresh the interface list without knowing
                // the endpoint verified in the initial GATT/SDP exchange. Keep
                // that binding until the caller replaces or disables the service.
                if let Some(endpoint) = self.runtime.approved_rfcomm_endpoint()
                    && let Some((_, service, remote)) = &mut paths.bluetooth
                    && *service == endpoint.service
                    && remote.is_none()
                {
                    *remote = Some(endpoint);
                }
                let next_runtime = self.runtime.with_session_paths(paths);
                match self
                    .registry
                    .refresh(&next_runtime, self.manager.supervisor.id, &self.offer, true)
                    .await
                {
                    Ok(next) => {
                        self.runtime = next_runtime;
                        self.offer = next;
                        self.dirty = true;
                        self.dialer.shutdown().await;
                        let _ = reply.send(Ok(()));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            LinkCommand::Upgrade(target, mut reply) => {
                if reply.is_closed() {
                    return;
                }
                let PathState::Active(base) = *self.state.borrow() else {
                    let _ = reply.send(Err(Error::Disconnected));
                    return;
                };
                let mask = links()
                    .filter(|&s| matches(target, s))
                    .fold(0, |m, s| m | bit(s))
                    & visible;
                if mask == 0 || !target.is_supported() {
                    let _ = reply.send(Err(Error::Protocol("requested session route unavailable")));
                    return;
                }
                let manager = self.manager.clone();
                if mask & local_mask != 0 {
                    self.pending.spawn(async move {
                        tokio::select! {
                            biased;
                            () = reply.closed() => {},
                            result = manager.upgrade(&policy, base, mask, 0) => {
                                let _ = reply.send(result);
                            }
                        }
                    });
                } else {
                    self.request_reverse(base, mask, reply);
                }
            }
        }
    }

    fn request_reverse(
        &mut self,
        base: u64,
        mask: u16,
        mut reply: oneshot::Sender<Result<(), Error>>,
    ) {
        self.serial += 1;
        let id = self.serial;
        let request = [
            &[REQUEST][..],
            &id.to_be_bytes(),
            &base.to_be_bytes(),
            &mask.to_be_bytes(),
        ]
        .concat();
        if self.out.messages.try_send(request).is_err() {
            let _ = reply.send(Err(io::Error::from(io::ErrorKind::WouldBlock).into()));
            return;
        }
        let (tx, rx) = oneshot::channel();
        self.replies.push_back((id, tx));
        let permit = self.manager.permit(id, base, mask);
        let route = self.manager.supervisor.route.subscribe();
        self.pending.spawn(async move {
            let _permit = permit;
            let result = match tokio::select! {
                biased;
                () = reply.closed() => return,
                response = timeout(HANDSHAKE, rx) => response,
            } {
                Ok(Ok(true))
                    if {
                        let (kind, active) = *route.borrow();
                        active.identity.generation > base
                            && mask & bit(LinkSelection::exact(kind, active.carrier)) != 0
                    } =>
                {
                    Ok(())
                }
                Ok(_) => Err(Error::Protocol("peer could not join requested path")),
                Err(_) => Err(Error::Timeout),
            };
            let _ = reply.send(result);
        });
    }
}

struct Policy {
    paths: SessionPaths,
    local: u64,
    remote: u64,
    peer_fallbacks: u16,
    dials: Vec<Dial>,
}

// Keep the original listener alive across auxiliary interface refreshes.
struct Registry {
    accepted: mpsc::Sender<ConnectedPeer>,
    extra: JoinSet<()>,
    radio: JoinSet<()>,
    provider: Option<(Arc<dyn RfcommProvider>, RfcommService)>,
}

impl Registry {
    fn new(accepted: mpsc::Sender<ConnectedPeer>) -> Self {
        Self {
            accepted,
            extra: JoinSet::new(),
            radio: JoinSet::new(),
            provider: None,
        }
    }

    async fn initial(
        &mut self,
        rt: &PeerRuntime,
        id: PeerId,
        work: Work,
        tasks: &mut JoinSet<()>,
    ) -> Result<(Option<SocketAddr>, Snapshot), Error> {
        let (primary, local) = match work {
            Work::Dial { primary, .. } => (
                primary,
                Work::prepare(rt, id, Side::Server(None, None)).await?,
            ),
            listener @ Work::Listen { .. } => (None, listener),
        };
        Ok((primary, self.register(rt, local, tasks)?))
    }

    fn register(
        &mut self,
        rt: &PeerRuntime,
        work: Work,
        primary_tasks: &mut JoinSet<()>,
    ) -> Result<Snapshot, Error> {
        let hello = work.hello(rt, &[])?;
        let Work::Listen {
            primary,
            extra,
            bluetooth,
        } = work
        else {
            unreachable!()
        };
        let mut kinds = [0; MAX_EXTRA];
        let accept = |mut host: Host, tx: mpsc::Sender<ConnectedPeer>| async move {
            while let Some(peer) = host.accept().await {
                if tx.send(peer).await.is_err() {
                    break;
                }
            }
        };
        if let Some(host) = primary {
            primary_tasks.spawn(accept(host, self.accepted.clone()));
        }
        for (i, host) in extra.into_iter().enumerate() {
            kinds[i] = kind_id(host.route.path_kind());
            self.extra.spawn(accept(host, self.accepted.clone()));
        }
        self.provider = rt.rfcomm_settings();
        if let Some(mut host) = bluetooth {
            let tx = self.accepted.clone();
            self.radio.spawn(async move {
                loop {
                    match host.accept().await {
                        Ok(peer) => {
                            if tx.send(peer).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => sleep(RETRY).await,
                    }
                }
            });
        }
        Ok(Snapshot {
            hello,
            kinds,
            revision: 1,
            reverse: 0,
            fallbacks: links()
                .filter(|&s| {
                    (!rt.2.mobile.bluetooth_only || s.path == PathKind::Bluetooth)
                        && rt.2.mobile.fallbacks.iter().any(|&f| matches(f, s))
                })
                .fold(0, |mask, s| mask | bit(s)),
        })
    }

    async fn refresh(
        &mut self,
        rt: &PeerRuntime,
        id: PeerId,
        old: &Snapshot,
        strict: bool,
    ) -> Result<Snapshot, Error> {
        // Preserve the negotiated direction too. A dial-only peer can share
        // an adapter with the listener, so an IP refresh must not bind it.
        let keep_radio = match (&self.provider, rt.rfcomm_settings()) {
            (Some((a, s)), Some((b, t))) => Arc::ptr_eq(a, &b) && *s == t,
            (None, None) => true,
            _ => false,
        };
        let resume_dial = self.provider.is_none()
            && rt.2.mobile.application_peer.get().is_some_and(|endpoint| {
                rt.rfcomm_settings()
                    .is_some_and(|(_, service)| endpoint.service == service)
            });
        let provider = rt.rfcomm_settings();
        let rt = if keep_radio || resume_dial {
            rt.with_session_paths(rt.2.mobile.clone().without_bluetooth())
        } else {
            rt.clone()
        };
        let work = Work::prepare_listeners(&rt, id, Side::Server(None, None), strict).await?;
        let mut replacement = Self::new(self.accepted.clone());
        let mut next = replacement.register(&rt, work, &mut JoinSet::new())?;
        self.extra.shutdown().await;
        self.extra = replacement.extra;
        if !keep_radio {
            self.radio.shutdown().await;
            self.radio = replacement.radio;
            self.provider = provider;
        }
        next.revision = old.revision + 1;
        next.hello[37] |= old.hello[37] & (TCP | QUIC);
        if keep_radio {
            next.hello[37] |= old.hello[37] & RFCOMM;
            next.hello[38..54].copy_from_slice(&old.hello[38..54]);
            next.hello[ADDR_START..].copy_from_slice(&old.hello[ADDR_START..]);
        }
        Ok(next)
    }
}
