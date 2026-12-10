use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use peer_proto::{QuicAttachment, Upgrade};
use peer_quic::{Config, Connection, Endpoint, PendingConnection, Preface, Stream};
use tokio::{
    io::AsyncReadExt,
    sync::{Mutex as AsyncMutex, mpsc, watch},
    task::JoinSet,
    time::timeout,
};

use super::{HANDSHAKE_TIMEOUT, HANDSHAKES, PeerRuntime};
use crate::{
    ConnectedPeer, Error, Event, IncomingPipe, PeerId, lock, random,
    session::{self, cancellation, stopped},
};

const PIPE_ADMISSIONS: usize = 8;

pub(crate) enum PathSetup {
    TcpOnly,
    Client {
        runtime: PeerRuntime,
        address: SocketAddr,
    },
    Server {
        runtime: PeerRuntime,
        address: SocketAddr,
    },
    Direct(Connection),
}

impl PathSetup {
    pub(super) fn server(runtime: &PeerRuntime, address: Option<SocketAddr>) -> Self {
        address.map_or(Self::TcpOnly, |address| Self::Server {
            runtime: runtime.clone(),
            address,
        })
    }
}

enum Mode {
    TcpOnly,
    Client {
        runtime: PeerRuntime,
        address: SocketAddr,
    },
    Server {
        runtime: PeerRuntime,
        address: SocketAddr,
        session_id: Option<[u8; 16]>,
    },
    Direct,
}

#[derive(Default)]
struct Links {
    generation: u64,
    admitting: bool,
    active: Option<Arc<Connection>>,
}

pub(crate) struct Paths {
    peer: PeerId,
    mode: Mode,
    events: mpsc::WeakSender<Event>,
    lifetime: session::SessionLifetime,
    links: Mutex<Links>,
    pub(crate) attempt: AsyncMutex<()>,
}

impl Paths {
    pub(crate) fn new(
        setup: PathSetup,
        peer: PeerId,
        events: &mpsc::Sender<Event>,
        lifetime: session::SessionLifetime,
    ) -> Arc<Self> {
        let (mode, direct) = match setup {
            PathSetup::TcpOnly => (Mode::TcpOnly, None),
            PathSetup::Client { runtime, address } => (Mode::Client { runtime, address }, None),
            PathSetup::Server { runtime, address } => {
                let mut session_id = [0; 16];
                let id = random(&mut session_id).ok().map(|()| session_id);
                (
                    Mode::Server {
                        runtime,
                        address,
                        session_id: id,
                    },
                    None,
                )
            }
            PathSetup::Direct(connection) => (Mode::Direct, Some(connection)),
        };
        let paths = Arc::new(Self {
            peer,
            mode,
            events: events.downgrade(),
            lifetime,
            links: Mutex::default(),
            attempt: AsyncMutex::default(),
        });
        if let Some(connection) = direct {
            let _ = paths.install(connection, None);
        }
        paths
    }

    pub(crate) fn direct(&self) -> bool {
        matches!(self.mode, Mode::Direct)
    }

    fn live(&self) -> bool {
        self.lifetime.live()
    }

    pub(crate) fn preferred(&self) -> Option<Arc<Connection>> {
        lock(&self.links)
            .active
            .as_ref()
            .filter(|connection| !connection.is_closed())
            .cloned()
    }

    pub(crate) fn upgrade_endpoint(&self) -> Result<SocketAddr, Error> {
        match self.mode {
            Mode::Client { address, .. } => Ok(address),
            _ => Err(Error::Protocol(
                "only a TCP client can initiate QUIC attachment",
            )),
        }
    }

    pub(crate) async fn connect_attachment(
        self: &Arc<Self>,
        mut address: SocketAddr,
        grant: Upgrade,
    ) -> Result<(), Error> {
        let Mode::Client { runtime, .. } = &self.mode else {
            return Err(Error::Protocol("expected a TCP client session"));
        };
        let Upgrade::Grant {
            udp_port,
            ttl_ms,
            attachment,
        } = grant
        else {
            return Err(Error::Protocol("peer did not offer QUIC attachment"));
        };
        address.set_port(udp_port);
        let mut connection = timeout(
            Duration::from_millis(u64::from(ttl_ms)),
            connect(runtime, address, self.peer, Preface::Attach(attachment)),
        )
        .await
        .map_err(|_| Error::Timeout)??;
        let control = take_control(&mut connection)?;
        self.install(connection, Some(control))
    }

    pub(crate) fn issue_grant(self: &Arc<Self>) -> Result<Upgrade, Error> {
        let Mode::Server {
            ref runtime,
            address,
            session_id: Some(session_id),
        } = self.mode
        else {
            return Ok(Upgrade::Unavailable);
        };
        // Grant issuance and redemption both lock the session before the registry.
        let mut links = lock(&self.links);
        let mut grants = lock(&runtime.0.grants);
        if !self.live()
            || links.admitting
            || links
                .active
                .as_ref()
                .is_some_and(|connection| !connection.is_closed())
        {
            return Ok(Upgrade::Unavailable);
        }
        let generation = links
            .generation
            .checked_add(1)
            .ok_or(Error::Protocol("QUIC attachment generation exhausted"))?;
        let attach_token = grants.issue(
            session_id,
            self.peer,
            generation,
            Arc::downgrade(self),
            Instant::now(),
        )?;
        links.generation = generation;
        Ok(Upgrade::Grant {
            udp_port: address.port(),
            ttl_ms: peer_proto::MAX_UPGRADE_TTL_MS,
            attachment: QuicAttachment {
                session_id,
                generation,
                attach_token,
            },
        })
    }

    fn reserve(
        &self,
        address: SocketAddr,
        peer: PeerId,
        attachment: QuicAttachment,
    ) -> Option<Reservation<'_>> {
        let Mode::Server {
            ref runtime,
            address: bound,
            session_id: Some(session_id),
        } = self.mode
        else {
            return None;
        };
        let QuicAttachment {
            attach_token,
            session_id: offered_id,
            generation,
        } = attachment;
        if address != bound || peer != self.peer || offered_id != session_id {
            return None;
        }
        let mut links = lock(&self.links);
        let mut grants = lock(&runtime.0.grants);
        if !self.live()
            || generation != links.generation
            || links.admitting
            || links
                .active
                .as_ref()
                .is_some_and(|connection| !connection.is_closed())
        {
            return None;
        }
        grants.consume(attach_token, session_id, peer, generation, Instant::now())?;
        links.admitting = true;
        Some(Reservation(self))
    }

    fn install(
        self: &Arc<Self>,
        connection: Connection,
        control: Option<Stream>,
    ) -> Result<(), Error> {
        let connection = Arc::new(connection);
        {
            let mut links = lock(&self.links);
            if !self.live()
                || connection.is_closed()
                || links
                    .active
                    .as_ref()
                    .is_some_and(|active| !active.is_closed())
            {
                connection.close();
                return Err(Error::Disconnected);
            }
            links.active = Some(connection.clone());
        }
        tokio::spawn(self.clone().drive(connection, control));
        Ok(())
    }

    pub(crate) fn close(&self) {
        if let Some(connection) = lock(&self.links).active.take() {
            connection.close();
        }
        if let Mode::Server {
            ref runtime,
            session_id: Some(session_id),
            ..
        } = self.mode
        {
            lock(&runtime.0.grants).evict_session(session_id);
        }
    }

    async fn drive(self: Arc<Self>, connection: Arc<Connection>, control: Option<Stream>) {
        let mut closed = self.lifetime.closed.clone();
        tokio::select! {
            biased;
            () = stopped(self.lifetime.revoked.clone(), self.lifetime.shutdown.clone()) => (),
            () = cancellation(&mut closed) => (),
            _ = connection.closed() => (),
            () = attachment_control(control) => (),
            () = self.incoming_pipes(&connection) => (),
        }
        connection.close();
        let mut links = lock(&self.links);
        if links
            .active
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, &connection))
        {
            links.active = None;
        }
    }

    async fn incoming_pipes(&self, connection: &Arc<Connection>) {
        let mut workers = JoinSet::new();
        for _ in 0..PIPE_ADMISSIONS {
            let lifetime = self.lifetime.clone();
            let connection = connection.clone();
            let events = self.events.clone();
            workers.spawn(async move {
                loop {
                    match connection.accept_pipe().await {
                        Ok(offer) if lifetime.live() => {
                            if let (Some(events), Some(signals)) =
                                (events.upgrade(), lifetime.retain())
                            {
                                let _ = events
                                    .try_send(Event::Pipe(IncomingPipe::native(offer, signals)));
                            }
                        }
                        Ok(_) => break,
                        Err(_) if connection.is_closed() => break,
                        Err(_) => (),
                    }
                }
            });
        }
        while workers.join_next().await.is_some() {}
    }

    pub(crate) fn signals(&self) -> Option<session::SessionSignals> {
        self.lifetime.retain()
    }
}

struct Reservation<'a>(&'a Paths);

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        lock(&self.0.links).admitting = false;
    }
}

async fn attachment_control(control: Option<Stream>) {
    if let Some(mut stream) = control {
        // Attachment keeps control traffic on TCP. EOF, reset or data ends this path.
        let _ = stream.read_u8().await;
    } else {
        std::future::pending::<()>().await;
    }
}

pub(super) async fn connect_direct(
    runtime: &PeerRuntime,
    endpoint: SocketAddr,
    peer: PeerId,
) -> Result<ConnectedPeer, Error> {
    let mut revoked = runtime.0.epoch.subscribe();
    let epoch = *revoked.borrow_and_update();
    tokio::select! {
        biased;
        () = runtime.1.lost() => Err(Error::Disconnected),
        _ = revoked.changed() => Err(Error::UntrustedPeer),
        result = timeout(HANDSHAKE_TIMEOUT, async {
            let connection = connect(runtime, endpoint, peer, Preface::Direct).await?;
            let cancellation = runtime.admit(epoch, peer).await?;
            direct_session(connection, peer_core::Role::Client, cancellation, &runtime.1)
        }) => result.map_err(|_| Error::Timeout)?,
    }
}

async fn connect(
    runtime: &PeerRuntime,
    address: SocketAddr,
    peer: PeerId,
    preface: Preface,
) -> Result<Connection, Error> {
    if !runtime.is_pinned(peer) {
        return Err(Error::UntrustedPeer);
    }
    let local = match address {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let config = peer_quic::ClientTls::new(&runtime.0.identity, &runtime.0.pins, peer)?;
    let address = runtime.1.destination(address)?;
    let socket = runtime.1.udp(local).await?;
    let endpoint = Endpoint::new(socket, None, Config::default())?;
    Ok(endpoint.connect(address, config, preface).await?)
}

fn take_control(connection: &mut Connection) -> Result<Stream, Error> {
    connection
        .take_control()
        .ok_or(Error::Protocol("missing QUIC control stream"))
}

fn direct_session(
    mut connection: Connection,
    role: peer_core::Role,
    cancellation: watch::Receiver<bool>,
    route: &crate::wireless::SocketRoute,
) -> Result<ConnectedPeer, Error> {
    let peer = connection.peer_id();
    let control = take_control(&mut connection)?;
    Ok(session::spawn_with(
        peer,
        role,
        control,
        cancellation,
        route,
        PathSetup::Direct(connection),
    ))
}

pub(super) async fn serve(
    runtime: PeerRuntime,
    endpoint: Endpoint,
    incoming: mpsc::Sender<ConnectedPeer>,
    mut stop: watch::Receiver<bool>,
) {
    let Ok(address) = endpoint.local_addr() else {
        return;
    };
    let mut workers = JoinSet::new();
    for _ in 0..HANDSHAKES {
        let runtime = runtime.clone();
        let endpoint = endpoint.clone();
        let incoming = incoming.clone();
        workers.spawn(async move {
            loop {
                let mut revoked = runtime.0.epoch.subscribe();
                let epoch = *revoked.borrow_and_update();
                let result = tokio::select! {
                    biased;
                    _ = revoked.changed() => continue,
                    result = endpoint.accept() => result,
                };
                match result {
                    Ok(pending) => {
                        let _ = tokio::select! {
                            biased;
                            _ = revoked.changed() => continue,
                            result = timeout(HANDSHAKE_TIMEOUT, admit(&runtime, address, epoch, &incoming, pending)) => result,
                        };
                    }
                    Err(peer_quic::Error::Closed) => return,
                    Err(_) => (),
                }
            }
        });
    }
    tokio::select! {
        () = cancellation(&mut stop) => (),
        () = async { while workers.join_next().await.is_some() {} } => (),
    }
}

async fn admit(
    runtime: &PeerRuntime,
    address: SocketAddr,
    epoch: u64,
    incoming: &mpsc::Sender<ConnectedPeer>,
    pending: PendingConnection,
) -> Result<(), Error> {
    let peer = pending.peer_id();
    match pending.preface() {
        Preface::Direct => {
            let Ok(delivery) = incoming.try_reserve() else {
                pending.reject();
                return Ok(());
            };
            let cancellation = runtime.admit(epoch, peer).await?;
            let connection = pending.accept().await?;
            delivery.send(direct_session(
                connection,
                peer_core::Role::Server,
                cancellation,
                &runtime.1,
            )?);
        }
        Preface::Attach(attachment) => {
            let target = lock(&runtime.0.grants)
                .target(&attachment.attach_token)
                .and_then(std::sync::Weak::upgrade);
            let Some(target) = target else {
                pending.reject();
                return Err(Error::UntrustedPeer);
            };
            let Some(_reservation) = target.reserve(address, peer, attachment) else {
                pending.reject();
                return Err(Error::Disconnected);
            };
            let mut closed = target.lifetime.closed.clone();
            let mut connection = tokio::select! {
                biased;
                () = stopped(target.lifetime.revoked.clone(), target.lifetime.shutdown.clone()) => return Err(Error::Disconnected),
                () = cancellation(&mut closed) => return Err(Error::Disconnected),
                result = pending.accept() => result?,
            };
            let control = take_control(&mut connection)?;
            target.install(connection, Some(control))?;
        }
    }
    Ok(())
}
