use std::sync::{Arc, Weak};

use peer_core::{Carrier, Role};
use peer_quic::{Connection, Endpoint, PendingConnection};
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
    time::{Instant, timeout},
};

use super::{HANDSHAKE_TIMEOUT, PeerRuntime};
use crate::{
    ConnectedPeer, Error, Event, IncomingPipe, PeerId,
    session::{self, cancellation, stopped},
};

pub(crate) enum PathSetup {
    TcpOnly,
    Direct(Arc<Connection>),
}

#[derive(Clone)]
pub(crate) enum Paths {
    Tcp,
    Direct(Arc<DirectPath>),
}

pub(crate) struct DirectPath {
    connection: Weak<Connection>,
    lifetime: session::SessionLifetime,
}

impl Paths {
    pub(crate) fn new(
        setup: PathSetup,
        events: &mpsc::Sender<Event>,
        lifetime: session::SessionLifetime,
    ) -> Self {
        match setup {
            PathSetup::TcpOnly => Self::Tcp,
            PathSetup::Direct(connection) => {
                let path = Arc::new(DirectPath {
                    connection: Arc::downgrade(&connection),
                    lifetime,
                });
                tokio::spawn(path.clone().drive(connection, events.downgrade()));
                Self::Direct(path)
            }
        }
    }

    pub(crate) fn direct(&self) -> bool {
        matches!(self, Self::Direct(_))
    }

    pub(crate) fn preferred(&self) -> Option<Arc<Connection>> {
        match self {
            Self::Tcp => None,
            Self::Direct(path) => path.connection.upgrade().filter(|path| !path.is_closed()),
        }
    }

    pub(crate) fn close(&self) {
        if let Some(connection) = self.preferred() {
            connection.close();
        }
    }

    pub(crate) fn signals(&self) -> Option<session::SessionSignals> {
        match self {
            Self::Tcp => None,
            Self::Direct(path) => path.lifetime.retain(),
        }
    }
}

impl DirectPath {
    async fn drive(self: Arc<Self>, connection: Arc<Connection>, events: mpsc::WeakSender<Event>) {
        let mut closed = self.lifetime.closed.clone();
        tokio::select! {
            biased;
            () = stopped(self.lifetime.revoked.clone(), self.lifetime.shutdown.clone()) => (),
            () = cancellation(&mut closed) => (),
            _ = connection.closed() => (),
            () = self.incoming_pipes(&connection, events) => (),
        }
        connection.close();
    }

    async fn incoming_pipes(&self, connection: &Connection, events: mpsc::WeakSender<Event>) {
        loop {
            match connection.accept_pipe().await {
                Ok(offer) if self.lifetime.live() => {
                    if let (Some(events), Some(signals)) =
                        (events.upgrade(), self.lifetime.retain())
                        && events
                            .send(Event::Pipe(IncomingPipe::native(offer, signals)))
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
                Ok(_) | Err(peer_quic::Error::Closed) => break,
                Err(_) if connection.is_closed() => break,
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            }
        }
    }
}

pub(super) async fn connect_direct(
    runtime: &PeerRuntime,
    endpoint: std::net::SocketAddr,
    peer: PeerId,
    epoch: u64,
    auth_deadline: Option<Instant>,
) -> Result<ConnectedPeer, Error> {
    let address = runtime.1.destination(endpoint)?;
    let config = runtime.client_tls(peer)?;
    let endpoint = match runtime.dial_endpoint(address.is_ipv4()).await {
        Err(Error::Quic(peer_quic::Error::Io(_)))
            if auth_deadline.is_some()
                && runtime.1.path_kind() == peer_platform::PathKind::DirectWifi =>
        {
            runtime.check_route()?;
            return Err(Error::Quic(peer_quic::Error::Unavailable));
        }
        result => result?,
    };
    let connection = if let Some(deadline) = auth_deadline {
        endpoint
            .connect_with_auth_deadline(address, config, deadline)
            .await
    } else {
        endpoint.connect(address, config).await
    }
    .map_err(Error::Quic)?;
    let cancellation = runtime.admit(epoch, peer).await?;
    direct_session(connection, Role::Client, cancellation, runtime)
}

fn direct_session(
    mut connection: Connection,
    role: Role,
    cancellation: watch::Receiver<bool>,
    runtime: &PeerRuntime,
) -> Result<ConnectedPeer, Error> {
    let peer = connection.peer_id();
    let binding = connection.session_binding()?;
    let control = connection
        .take_control()
        .ok_or(Error::Protocol("missing QUIC control stream"))?;
    Ok(session::spawn_with(
        peer,
        role,
        control,
        cancellation,
        &runtime.1,
        runtime.0.compact,
        PathSetup::Direct(Arc::new(connection)),
    )
    .bound(binding, runtime.owner()))
}

pub(super) async fn serve(
    runtime: PeerRuntime,
    endpoint: Endpoint,
    incoming: mpsc::Sender<ConnectedPeer>,
    expected: Option<PeerId>,
    mut stop: watch::Receiver<bool>,
) {
    let mut workers = JoinSet::new();
    for _ in 0..runtime.handshake_slots() {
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
                            result = timeout(HANDSHAKE_TIMEOUT, admit(&runtime, epoch, &incoming, pending, expected)) => result,
                        };
                    }
                    Err(peer_quic::Error::Closed) => return,
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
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
    epoch: u64,
    incoming: &mpsc::Sender<ConnectedPeer>,
    pending: PendingConnection,
    expected: Option<PeerId>,
) -> Result<(), Error> {
    let peer = pending.peer_id();
    if expected.is_some_and(|expected| expected != peer) {
        pending.reject();
        return Err(Error::UntrustedPeer);
    }
    let cancellation = runtime.admit(epoch, peer).await?;
    let attempt = match runtime.inbound_dial(peer, Carrier::Quic) {
        Some(_) if runtime.peer_id() < peer => {
            pending.reject_simultaneous();
            return Ok(());
        }
        Some(attempt) => {
            let Some(admission) = attempt.reserve_incoming() else {
                pending.reject();
                return Ok(());
            };
            Some(admission)
        }

        None => None,
    };
    let connection = pending.accept().await?;
    let Ok(delivery) = incoming.try_reserve() else {
        connection.close();
        return Ok(());
    };
    let connected = direct_session(connection, Role::Server, cancellation, runtime)?;
    if let Some(attempt) = attempt {
        attempt.offer(connected.clone());
    }
    delivery.send(connected);
    Ok(())
}
