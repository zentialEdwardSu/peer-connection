use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU16,
    time::Duration,
};

use peer_proto::Discovery;
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};

use crate::{Error, random};

/// An unverified TCP endpoint announced over UDP discovery.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Candidate {
    /// The announcement source address and its advertised TCP port.
    pub endpoint: SocketAddr,
}

pub(crate) async fn probe(
    route: &crate::wireless::SocketRoute,
    target: SocketAddr,
    window: Duration,
) -> Result<Vec<Candidate>, Error> {
    const MAX_CANDIDATES: usize = 256;
    let ip: IpAddr = if target.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let target = route.destination(target)?;
    let socket = UdpSocket::from_std(route.udp(SocketAddr::new(ip, 0)).await?)?;
    if target.is_ipv4() {
        socket.set_broadcast(true)?;
    }
    let mut nonce = [0; 16];
    random(&mut nonce)?;
    socket
        .send_to(&Discovery::Probe { nonce }.encode(), target)
        .await?;

    // Windows reports WSAEMSGSIZE rather than truncating an oversized datagram.
    let mut response = vec![0; usize::from(u16::MAX)];
    let deadline = Instant::now().checked_add(window).ok_or(Error::Timeout)?;
    let mut candidates = BTreeSet::new();
    while let Ok(received) = timeout_at(deadline, socket.recv_from(&mut response)).await {
        let (len, mut endpoint) = received?;
        if let Ok(Discovery::Announce { nonce: echo, port }) = Discovery::decode(&response[..len])
            && echo == nonce
            && endpoint.port() == target.port()
        {
            endpoint.set_port(port.get());
            candidates.insert(Candidate { endpoint });
            if candidates.len() == MAX_CANDIDATES {
                break;
            }
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    Ok(candidates.into_iter().collect())
}

pub(crate) async fn announce(socket: UdpSocket, port: NonZeroU16) {
    let mut buffer = vec![0; usize::from(u16::MAX)];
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
