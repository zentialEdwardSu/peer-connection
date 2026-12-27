use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    num::NonZeroU16,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use peer_platform::{BleRole, LocalInterfaceLease};
use peer_proto::{DiscoveryName, NearbyDiscovery as Packet};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
    time,
};

use super::{
    Connection, Error, Notice, Path, PeerId, PeerRuntime, Prompt, Source, SourceEvents, worker,
};
use crate::{
    Host,
    discovery::{DATAGRAM_CAPACITY, ProbeSocket, nearby_peer_hint},
    random,
};

mod temporary;

pub(super) const PORT: u16 = 44195;
type RoundId = [u8; 8];
type Tag = [u8; 16];
type Selection = (Path, oneshot::Sender<Result<Active, Error>>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Offer {
    pub(super) endpoint: SocketAddr,
    pub(super) responder: SocketAddr,
    pub(super) id: RoundId,
    pub(super) peer_hint: Tag,
    pub(super) peer: Option<PeerId>,
    pub(super) name: Option<DiscoveryName>,
    pub(super) name_available: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Request {
    pub(super) commitment: Option<[u8; 32]>,
    pub(super) source: SocketAddr,
    pub(super) client: RoundId,
    pub(super) peer_hint: Tag,
    pub(super) peer: Option<PeerId>,
}

struct Network {
    local: Ipv4Addr,
    mask: u32,
    responder: SocketAddr,
}

impl Network {
    fn new(local: IpAddr, prefix: u8, target: Option<SocketAddrV4>) -> Result<Self, Error> {
        let IpAddr::V4(local) = local else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP discovery requires an IPv4 interface",
            )
            .into());
        };
        if local.is_unspecified() || local.is_multicast() || !(1..=32).contains(&prefix) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        let mask = u32::MAX << (32 - prefix);
        let target = target
            .unwrap_or_else(|| SocketAddrV4::new(Ipv4Addr::from(u32::from(local) | !mask), PORT));
        let network = Self {
            local,
            mask,
            responder: target.into(),
        };
        if target.port() == 0 || !network.in_subnet(*target.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP discovery target is outside the interface subnet",
            )
            .into());
        }
        Ok(network)
    }

    fn in_subnet(&self, address: Ipv4Addr) -> bool {
        (u32::from(address) ^ u32::from(self.local)) & self.mask == 0
    }

    fn allows(&self, source: SocketAddr) -> bool {
        let SocketAddr::V4(source) = source else {
            return false;
        };
        let ip = *source.ip();
        source.port() != 0
            && ip != self.local
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && self.in_subnet(ip)
            && (self.mask >= u32::MAX - 1
                || (u32::from(ip) & !self.mask != 0 && u32::from(ip) & !self.mask != !self.mask))
    }
}

pub(super) struct Config {
    pub(super) temporary: bool,
    pub(super) runtime: PeerRuntime,
    pub(super) interface: Arc<dyn LocalInterfaceLease>,
    pub(super) prefix: u8,
    pub(super) target: Option<SocketAddrV4>,
    pub(super) id: RoundId,
    pub(super) pair: bool,
    pub(super) name: Option<DiscoveryName>,
    pub(super) rfcomm: super::RfcommProviderSlot,
}

pub(super) struct SourceTask {
    command: mpsc::Sender<Selection>,
    join: tokio::task::JoinHandle<()>,
}

impl SourceTask {
    pub(super) fn start(config: Config, events: SourceEvents) -> Self {
        let (command, mut commands) = mpsc::channel::<Selection>(1);
        let join = tokio::spawn(async move {
            while !events.cancelled() {
                let result = match Active::open(&config).await {
                    Ok(mut active) => {
                        events.notify(Notice::Ready(Source::Udp));
                        loop {
                            tokio::select! {
                                biased;
                                () = time::sleep_until(events.expires.into()) => return,
                                command = commands.recv() => {
                                    if let Some((path, reply)) = command {
                                        let result = if active.live(path) { Ok(active) } else { Err(Error::Disconnected) };
                                        let _ = reply.send(result);
                                    }
                                    return;
                                }
                                result = active.poll(&events) => {
                                    if let Err(error) = result { break error; }
                                }
                            }
                        }
                    }
                    Err(error) => error,
                };
                events.notify(Notice::Failed(Source::Udp, format!("UDP: {result}")));
                tokio::select! {
                    () = time::sleep(Duration::from_secs(1)) => {}
                    command = commands.recv() => {
                        if let Some((_, reply)) = command {
                            let _ = reply.send(Err(Error::Disconnected));
                        } else {
                            return;
                        }
                    }
                }
            }
        });
        Self { command, join }
    }

    pub(super) fn abort(&self) {
        self.join.abort();
    }

    pub(super) async fn stop(self) {
        self.abort();
        let _ = self.join.await;
    }

    pub(super) async fn select(&self, path: Path) -> Result<Active, Error> {
        let (reply, receiver) = oneshot::channel();
        self.command
            .send((path, reply))
            .await
            .map_err(|_| Error::Disconnected)?;
        receiver.await.map_err(|_| Error::Disconnected)?
    }
}

pub(super) struct Active {
    temporary: bool,
    runtime: PeerRuntime,
    network: Network,
    host: Host,
    id: RoundId,
    pair: bool,
    name: Option<DiscoveryName>,
    peer_hint: Tag,
    rfcomm: super::RfcommProviderSlot,
    seeker: ProbeSocket,
    listen: UdpSocket,
    next_probe: time::Instant,
    requests: HashMap<(SocketAddr, RoundId), (Request, Instant)>,
    response_budget: (Instant, u8),
    packet: Vec<u8>,
}

impl Active {
    async fn open(config: &Config) -> Result<Self, Error> {
        let interface = config.interface.clone();
        let runtime = config.runtime.clone();
        let prefix = config.prefix;
        let target = config.target;
        let (network, listener, seeker, runtime) = worker(move || {
            interface.refresh_loss();
            if interface.is_lost() {
                return Err(Error::Disconnected);
            }
            let network = Network::new(interface.local_addr(), prefix, target)?;
            let listener = bind_udp(&*interface, &network, network.responder.port())?;
            let seeker = bind_udp(&*interface, &network, 0)?;
            let runtime = runtime.on_local_interface(interface)?;
            Ok((network, listener, seeker, runtime))
        })
        .await?;
        let host_addr = SocketAddr::new(network.local.into(), 0);
        #[cfg(feature = "quic")]
        let host = match runtime.host_quic(host_addr).await {
            Ok(host) => host,
            Err(Error::Quic(_)) => runtime.host(host_addr).await?,
            Err(error) => return Err(error),
        };
        #[cfg(not(feature = "quic"))]
        let host = runtime.host(host_addr).await?;
        let listen = UdpSocket::from_std(listener)?;
        let seeker = ProbeSocket::from_socket(UdpSocket::from_std(seeker)?, network.responder)?;
        Ok(Self {
            temporary: config.temporary,
            runtime,
            network,
            host,
            id: config.id,
            pair: config.pair,
            name: config.name,
            peer_hint: nearby_peer_hint(config.runtime.peer_id(), config.id),
            rfcomm: config.rfcomm.clone(),
            seeker,
            listen,
            next_probe: time::Instant::now(),
            requests: HashMap::new(),
            response_budget: (Instant::now(), 64),
            packet: vec![0; DATAGRAM_CAPACITY],
        })
    }

    async fn poll(&mut self, events: &SourceEvents) -> Result<(), Error> {
        tokio::select! {
            () = self.runtime.route_lost() => return Err(Error::Disconnected),
            () = time::sleep_until(self.next_probe) => {
                if let Err(error) = self.seeker.send(true).await
                    && !matches!(&error, Error::Io(error) if is_icmp(error))
                {
                    return Err(error);
                }
                let mut jitter = [0; 1];
                random(&mut jitter)?;
                self.next_probe = time::Instant::now() + Duration::from_millis(1250 + u64::from(jitter[0]));
            }
            received = self.listen.recv_from(&mut self.packet) => {
                let Some((len, source)) = receive_datagram(received)? else { return Ok(()); };
                if self.network.allows(source) {
                    match Packet::decode(&self.packet[..len]) {
                        Ok(packet @ (Packet::Connect { client, server, peer_hint } |
                            Packet::TemporaryInvite { client, server, peer_hint, .. })) => {
                            let commitment = match packet {
                                Packet::TemporaryInvite { commitment, .. } => Some(commitment),
                                _ => None,
                            };
                            if let Some(request) = self.request(source, client, server, peer_hint, commitment) {
                                events.notify(Notice::Path(Path::IncomingLan(request)));
                                if self.admit_response() {
                                    let pending = Packet::Pending { client, server }.encode();
                                    let _ = self.listen.send_to(&pending, source).await;
                                }
                            }
                        }
                        Ok(Packet::Probe(nonce)) if self.admit_response() => {
                            let port = NonZeroU16::new(self.host.local_addr().port()).ok_or(Error::Protocol("invalid LAN listener port"))?;
                            let reply = Packet::Announce {
                                nonce, port, id: self.id,
                                peer_hint: self.peer_hint, pairing: self.pair,
                            }.encode();
                            let named = Packet::AnnounceNamed {
                                nonce, port, id: self.id,
                                peer_hint: self.peer_hint, pairing: self.pair, name: self.name,
                            }.encode();
                            let _ = self.listen.send_to(&named, source).await;
                            let _ = self.listen.send_to(&reply, source).await;
                        }
                        _ => {}
                    }
                }
            }
            received = self.seeker.recv() => {
                let Some((datagram, source)) = receive_datagram(received)? else { return Ok(()); };
                if self.network.allows(source)
                    && let Ok(packet) = Packet::decode(datagram)
                    && let Some((offer, visible)) = self.offer(packet, source)
                {
                    let path = Path::Lan(offer);
                    events.notify(if visible { Notice::Path(path) } else { Notice::Hidden(path) });
                }
            }
        }
        Ok(())
    }

    fn admit_response(&mut self) -> bool {
        if self.response_budget.0.elapsed() >= Duration::from_secs(1) {
            self.response_budget = (Instant::now(), 64);
        }
        let credits = &mut self.response_budget.1;
        if *credits == 0 {
            return false;
        }
        *credits -= 1;
        true
    }

    fn offer(&self, packet: Packet, source: SocketAddr) -> Option<(Offer, bool)> {
        let (nonce, port, id, peer_hint, pairing, name, name_available) = match packet {
            Packet::Announce {
                nonce,
                port,
                id,
                peer_hint,
                pairing,
            } => (nonce, port, id, peer_hint, pairing, None, false),
            Packet::AnnounceNamed {
                nonce,
                port,
                id,
                peer_hint,
                pairing,
                name,
            } => (nonce, port, id, peer_hint, pairing, name, true),
            _ => return None,
        };
        if id == self.id || !self.seeker.matches(nonce, source) {
            return None;
        }
        let peer = match_pin(&self.runtime, id, peer_hint).ok()?;
        let visible = peer.is_some() || self.pair && pairing;
        Some((
            Offer {
                endpoint: SocketAddr::new(source.ip(), port.get()),
                responder: source,
                id,
                peer_hint,
                peer,
                name,
                name_available,
            },
            visible,
        ))
    }

    fn request(
        &mut self,
        source: SocketAddr,
        client: RoundId,
        server: RoundId,
        peer_hint: Tag,
        commitment: Option<[u8; 32]>,
    ) -> Option<Request> {
        if !self.network.allows(source) || server != self.id || client == self.id {
            return None;
        }
        self.requests
            .retain(|_, (_, seen)| seen.elapsed() < Duration::from_secs(15));
        let key = (source, client);
        if self.requests.get(&key).is_some_and(|(previous, _)| {
            previous.peer_hint != peer_hint || previous.commitment != commitment
        }) {
            return None;
        }
        if !self.requests.contains_key(&key)
            && (self.requests.len() >= 32
                || self
                    .requests
                    .keys()
                    .filter(|(addr, _)| addr.ip() == source.ip())
                    .count()
                    >= 4)
        {
            return None;
        }
        let peer = match_pin(&self.runtime, client, peer_hint).ok()?;
        if (peer.is_none() && !self.pair)
            || (commitment.is_some() && (peer.is_some() || !self.temporary))
        {
            return None;
        }
        let request = Request {
            commitment,
            source,
            client,
            peer_hint,
            peer,
        };
        self.requests.insert(key, (request, Instant::now()));
        Some(request)
    }

    fn live(&self, path: Path) -> bool {
        match path {
            Path::Lan(offer) => self.network.allows(offer.endpoint),
            Path::IncomingLan(request) => self
                .requests
                .get(&(request.source, request.client))
                .is_some_and(|(stored, seen)| {
                    *stored == request && seen.elapsed() < Duration::from_secs(15)
                }),
            _ => false,
        }
    }

    pub(super) async fn connect(
        mut self,
        path: Path,
        fallback: bool,
        committed: &AtomicBool,
        prompt: Option<Arc<Prompt>>,
        deadline: Instant,
    ) -> Result<Connection, Error> {
        match path {
            Path::IncomingLan(request) => self.accept(request, prompt, deadline).await,
            Path::Lan(offer) => {
                let server = offer.id;
                let client = self.id;
                let packet = Packet::Connect {
                    client,
                    server,
                    peer_hint: self.peer_hint,
                }
                .encode();
                let mut retry = time::interval(Duration::from_millis(350));
                // Only a missing acknowledgement permits another medium. A live
                // receiver may require human selection or consent before Ready.
                let acknowledge_until = time::Instant::now() + Duration::from_millis(2500);
                loop {
                    tokio::select! {
                        biased;
                        () = self.runtime.route_lost() => return Err(Error::Disconnected),
                        received = self.listen.recv_from(&mut self.packet) => {
                            let Some((len, source)) = receive_datagram(received)? else { continue; };
                            if let Ok(Packet::Connect { client: other, server: addressed, peer_hint }) = Packet::decode(&self.packet[..len])
                                && other == server
                                && peer_hint == offer.peer_hint
                                && let Some(request) = self.request(source, other, addressed, peer_hint, None)
                            {
                                let local_yields = offer.peer.map_or(client > server, |peer| self.runtime.peer_id() > peer);
                                if local_yields {
                                    committed.store(true, Ordering::Release);
                                    return self.accept(request, prompt, deadline).await;
                                }
                            }
                        }
                        received = self.seeker.recv() => {
                            let Some((bytes, source)) = receive_datagram(received)? else { continue; };
                            if source == offer.responder {
                                match Packet::decode(bytes) {
                                    Ok(Packet::Ready { client: from, server: to }) if (from, to) == (client, server) => {
                                        committed.store(true, Ordering::Release);
                                        break;
                                    }
                                    Ok(Packet::Pending { client: from, server: to }) if (from, to) == (client, server) => {
                                        committed.store(true, Ordering::Release);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        () = time::sleep_until(acknowledge_until), if fallback && !committed.load(Ordering::Acquire) => return Err(Error::Timeout),
                        _ = retry.tick() => {
                            self.seeker.socket.send_to(&packet, offer.responder).await?;
                        }
                    }
                }
                let connection = if let Some(peer) = offer.peer {
                    self.runtime.client().connect(offer.endpoint, peer).await?
                } else {
                    let invitation = prompt_code(prompt, BleRole::Central, deadline).await?;
                    self.runtime
                        .client()
                        .pair_nearby(
                            offer.endpoint,
                            invitation_code(&invitation)?,
                            server,
                            offer.peer_hint,
                        )
                        .await?
                };
                self.runtime
                    .with_default_rfcomm(self.rfcomm.get().cloned())
                    .promote_nearby(
                        connection,
                        None,
                        BleRole::Central,
                        &binding(client, server),
                        Some(offer.endpoint),
                    )
                    .await
            }
            _ => Err(Error::Protocol("expected a LAN selection")),
        }
    }

    async fn accept(
        self,
        request: Request,
        prompt: Option<Arc<Prompt>>,
        deadline: Instant,
    ) -> Result<Connection, Error> {
        let pending = Packet::Pending {
            client: request.client,
            server: self.id,
        }
        .encode();
        self.listen.send_to(&pending, request.source).await?;
        if request.peer.is_none() {
            let invitation = prompt_code(prompt, BleRole::Peripheral, deadline).await?;
            self.host.set_nearby_invitation(
                invitation_code(&invitation)?,
                deadline.min(invitation.deadline()),
                request.client,
                request.peer_hint,
            )?;
        }
        let expected = Packet::Connect {
            client: request.client,
            server: self.id,
            peer_hint: request.peer_hint,
        };
        self.accept_ready(request, expected).await
    }

    async fn accept_ready(
        mut self,
        request: Request,
        expected: Packet,
    ) -> Result<Connection, Error> {
        let ready = Packet::Ready {
            client: request.client,
            server: self.id,
        }
        .encode();
        self.listen.send_to(&ready, request.source).await?;
        let connection = loop {
            tokio::select! {
                biased;
                () = self.runtime.route_lost() => return Err(Error::Disconnected),
                connection = self.host.accept() => {
                    let connection = connection.ok_or(Error::Disconnected)?;
                    if crate::transport::nearby_id_matches(connection.peer_id(), request.client)
                        && nearby_peer_hint(connection.peer_id(), request.client) == request.peer_hint
                        && request.peer.is_none_or(|peer| connection.peer_id() == peer)
                    {
                        break connection;
                    }
                    connection.close();
                }
                received = self.listen.recv_from(&mut self.packet) => {
                    let Some((len, source)) = receive_datagram(received)? else { continue; };
                    if source == request.source && Packet::decode(&self.packet[..len]) == Ok(expected)
                        && self.admit_response() {
                        self.listen.send_to(&ready, request.source).await?;
                    }
                }
            }
        };
        self.runtime
            .with_default_rfcomm(self.rfcomm.get().cloned())
            .promote_nearby(
                connection,
                Some(self.host),
                BleRole::Peripheral,
                &binding(request.client, self.id),
                None,
            )
            .await
    }
}

fn receive_datagram<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if is_icmp(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

fn is_icmp(error: &io::Error) -> bool {
    // A probe can precede the other device's listener. Windows surfaces the
    // resulting ICMP port-unreachable as ConnectionReset on the next read.
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
    )
}

fn bind_udp(
    interface: &dyn LocalInterfaceLease,
    network: &Network,
    port: u16,
) -> io::Result<std::net::UdpSocket> {
    let socket = if port == 0 {
        interface.udp_socket(0)?
    } else {
        interface.discovery_socket(port)?
    };
    let local = socket.local_addr()?;
    let scoped_listener = port != 0 && local.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    if (!scoped_listener && local.ip() != IpAddr::V4(network.local))
        || (port != 0 && local.port() != port)
    {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "UDP socket is outside the selected interface",
        ));
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn match_pin(runtime: &PeerRuntime, id: RoundId, hint: Tag) -> Result<Option<PeerId>, Error> {
    let mut pins = runtime
        .paired_peers()
        .into_iter()
        .filter_map(|(peer, _)| (nearby_peer_hint(peer, id) == hint).then_some(peer));
    let peer = pins.next();
    if pins.next().is_some()
        || peer.is_some_and(|peer| !crate::transport::nearby_id_matches(peer, id))
    {
        return Err(Error::UntrustedPeer);
    }
    Ok(peer)
}

fn binding(client: RoundId, server: RoundId) -> [u8; 16] {
    let mut value = [0; 16];
    value[..8].copy_from_slice(&client);
    value[8..].copy_from_slice(&server);
    value
}

fn invitation_code(invitation: &crate::bootstrap::SpakeInvitation) -> Result<&str, Error> {
    let code = invitation.code().map_err(io::Error::other)?;
    std::str::from_utf8(code).map_err(|_| Error::InvitationUnavailable)
}

async fn prompt_code(
    prompt: Option<Arc<Prompt>>,
    role: BleRole,
    deadline: Instant,
) -> Result<crate::bootstrap::SpakeInvitation, Error> {
    let prompt = prompt.ok_or(Error::InvitationUnavailable)?;
    let cancel = super::Cancel::default();
    let flag = cancel.0.clone();
    worker(move || {
        Ok(prompt(role, deadline, &|| {
            flag.load(std::sync::atomic::Ordering::Acquire)
        })?)
    })
    .await
}
