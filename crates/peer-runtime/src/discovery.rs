use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU16,
    time::Duration,
};

use peer_proto::{Discovery, NearbyDiscovery};
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};

use crate::{Error, PeerId, random, wireless::SocketRoute};

pub(crate) const MAX_CANDIDATES: usize = 256;
pub(crate) const DATAGRAM_CAPACITY: usize = u16::MAX as usize;

/// An unverified TCP endpoint announced over UDP discovery.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Candidate {
    /// The announcement source address and its advertised TCP port.
    pub endpoint: SocketAddr,
}

pub(crate) async fn probe(
    route: &SocketRoute,
    target: SocketAddr,
    window: Duration,
) -> Result<Vec<Candidate>, Error> {
    let mut stream = ProbeSocket::open(route, target).await?;
    stream.send(false).await?;
    let deadline = Instant::now().checked_add(window).ok_or(Error::Timeout)?;
    let mut candidates = BTreeSet::new();
    while let Ok(received) = timeout_at(deadline, stream.next_legacy()).await {
        candidates.insert(received?);
        if candidates.len() == MAX_CANDIDATES || Instant::now() >= deadline {
            break;
        }
    }
    Ok(candidates.into_iter().collect())
}

pub(crate) struct ProbeSocket {
    pub(crate) socket: UdpSocket,
    target: SocketAddr,
    challenge: Option<[u8; 16]>,
    previous: Option<[u8; 16]>,
    buffer: Vec<u8>,
}

impl ProbeSocket {
    pub(crate) async fn open(route: &SocketRoute, target: SocketAddr) -> Result<Self, Error> {
        let ip: IpAddr = if target.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let target = route.destination(target)?;
        let socket = UdpSocket::from_std(route.udp(SocketAddr::new(ip, 0)).await?)?;
        Self::from_socket(socket, target)
    }

    pub(crate) fn from_socket(socket: UdpSocket, target: SocketAddr) -> Result<Self, Error> {
        if target.is_ipv4() {
            socket.set_broadcast(true)?;
        }
        Ok(Self {
            socket,
            target,
            challenge: None,
            previous: None,
            // WSAEMSGSIZE on Windows would otherwise interrupt the receive loop.
            buffer: vec![0; DATAGRAM_CAPACITY],
        })
    }

    pub(crate) async fn send(&mut self, nearby: bool) -> Result<(), Error> {
        let mut nonce = [0; 16];
        random(&mut nonce)?;
        self.previous = self.challenge.replace(nonce);
        let packet = if nearby {
            NearbyDiscovery::Probe(nonce).encode()
        } else {
            Discovery::Probe { nonce }.encode()
        };
        self.socket.send_to(&packet, self.target).await?;
        Ok(())
    }

    pub(crate) async fn recv(&mut self) -> std::io::Result<(&[u8], SocketAddr)> {
        let (len, source) = self.socket.recv_from(&mut self.buffer).await?;
        Ok((&self.buffer[..len], source))
    }

    pub(crate) fn matches(&self, nonce: [u8; 16], source: SocketAddr) -> bool {
        source.port() == self.target.port()
            && (self.challenge == Some(nonce) || self.previous == Some(nonce))
    }

    async fn next_legacy(&mut self) -> Result<Candidate, Error> {
        loop {
            let (bytes, mut endpoint) = self.recv().await?;
            if let Ok(Discovery::Announce { nonce, port }) = Discovery::decode(bytes)
                && self.matches(nonce, endpoint)
            {
                endpoint.set_port(port.get());
                return Ok(Candidate { endpoint });
            }
        }
    }
}

pub(crate) fn nearby_peer_hint(peer: PeerId, round: [u8; 8]) -> [u8; 16] {
    // Both already-paired devices know the public pin. A tag only suggests which
    // pin to try. The selected transport always performs mutual authentication.
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &peer);
    let mut message = *b"peer-connection/nearby/1/00000000";
    message[25..].copy_from_slice(&round);
    ring::hmac::sign(&key, &message).as_ref()[..16]
        .try_into()
        .unwrap()
}

pub(crate) async fn announce(socket: UdpSocket, port: NonZeroU16) {
    let mut buffer = vec![0; DATAGRAM_CAPACITY];
    while let Ok((len, source)) = socket.recv_from(&mut buffer).await {
        if let Ok(Discovery::Probe { nonce }) = Discovery::decode(&buffer[..len]) {
            let _ = socket
                .send_to(&Discovery::Announce { nonce, port }.encode(), source)
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::timeout;

    use super::*;

    #[tokio::test]
    async fn oversized_udp_packet_does_not_stop_responder() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = receiver.local_addr().unwrap();
        let port = NonZeroU16::new(42).unwrap();
        let responder = tokio::spawn(announce(receiver, port));
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender.send_to(&[0; 4096], address).await.unwrap();

        let window = Duration::from_millis(100);
        let candidates = timeout(
            Duration::from_secs(5),
            probe(&crate::wireless::SocketRoute::default(), address, window),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            candidates,
            vec![Candidate {
                endpoint: "127.0.0.1:42".parse().unwrap()
            }],
        );
        responder.abort();
    }
}
