use peer_platform::{LeaseLoss, Socket, WifiRole, WirelessLease};
use peer_runtime::{Carrier, ConnectedPeer, Event, Host, PeerId, PeerRuntime, Pipe};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    sync::atomic::{AtomicUsize, Ordering},
};

pub type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub const LOOPBACK: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
#[cfg(feature = "quic")]
pub const CARRIER: Carrier = Carrier::Quic;
#[cfg(not(feature = "quic"))]
pub const CARRIER: Carrier = Carrier::Tcp;

pub async fn host(server: &PeerRuntime) -> Result<Host> {
    #[cfg(feature = "quic")]
    let host = server.host_quic(LOOPBACK).await?;
    #[cfg(not(feature = "quic"))]
    let host = server.host(LOOPBACK).await?;
    Ok(host)
}

pub async fn enroll(client: &PeerRuntime, server: &PeerRuntime, host: &mut Host) -> Result {
    let invite = host.open_invitation()?;
    let initiator = client
        .client()
        .pair(host.local_addr(), invite.code())
        .await?;
    let responder = host.accept().await.ok_or("missing paired session")?;
    assert_eq!(initiator.peer_id(), server.peer_id());
    assert_eq!(responder.peer_id(), client.peer_id());
    assert!(client.is_pinned(server.peer_id()));
    assert!(server.is_pinned(client.peer_id()));
    close(initiator, responder).await;
    Ok(())
}

pub async fn connect(
    client: &PeerRuntime,
    server: PeerId,
    host: &mut Host,
) -> Result<(ConnectedPeer, ConnectedPeer)> {
    #[cfg(feature = "quic")]
    let outgoing = client
        .client()
        .connect_quic(host.quic_addr().ok_or("missing QUIC endpoint")?, server)
        .await?;
    #[cfg(not(feature = "quic"))]
    let outgoing = client.client().connect(host.local_addr(), server).await?;
    let incoming = host.accept().await.ok_or("missing pinned session")?;
    assert_eq!(outgoing.peer_id(), server);
    assert_eq!(incoming.peer_id(), client.peer_id());
    assert_eq!(outgoing.control_route().carrier, CARRIER);
    assert_eq!(incoming.control_route().carrier, CARRIER);
    Ok((outgoing, incoming))
}

pub async fn close(initiator: ConnectedPeer, responder: ConnectedPeer) {
    initiator.close();
    tokio::join!(initiator.wait_closed(), responder.wait_closed());
}

pub async fn pipe(
    initiator: &ConnectedPeer,
    responder: &ConnectedPeer,
    name: &str,
) -> Result<(Pipe, Pipe)> {
    let (outgoing, incoming) = tokio::join!(initiator.open_pipe(name), async {
        let Some(Event::Pipe(offer)) = responder.next_event().await else {
            return Err("expected pipe offer".into());
        };
        assert_eq!(offer.name(), name);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(offer.accept().await?)
    });
    let (outgoing, incoming) = (outgoing?, incoming?);
    assert_eq!(outgoing.carrier(), CARRIER);
    assert_eq!(incoming.carrier(), CARRIER);
    Ok((outgoing, incoming))
}

#[derive(Default)]
pub struct LoopbackLease {
    loss: LeaseLoss,
    sockets_opened: AtomicUsize,
}

impl LoopbackLease {
    pub fn sockets_opened(&self) -> usize {
        self.sockets_opened.load(Ordering::Relaxed)
    }
}

impl WirelessLease for LoopbackLease {
    fn role(&self) -> WifiRole {
        WifiRole::P2pClient
    }

    fn local_addr(&self) -> IpAddr {
        LOOPBACK.ip()
    }

    fn interface_index(&self) -> u32 {
        1
    }

    fn loss(&self) -> &LeaseLoss {
        &self.loss
    }

    fn tcp_socket(&self) -> io::Result<Socket> {
        let socket = Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
        socket.bind(&LOOPBACK.into())?;
        self.sockets_opened.fetch_add(1, Ordering::Relaxed);
        Ok(socket)
    }

    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        let socket = TcpListener::bind((self.local_addr(), port))?;
        self.sockets_opened.fetch_add(1, Ordering::Relaxed);
        Ok(socket)
    }

    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        let socket = UdpSocket::bind((self.local_addr(), port))?;
        self.sockets_opened.fetch_add(1, Ordering::Relaxed);
        Ok(socket)
    }

    fn close(&self) -> io::Result<()> {
        self.loss.mark_lost();
        Ok(())
    }
}
