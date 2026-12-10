use super::{Result, ZERO_PORT, publish, read};
use peer_core::Carrier;
use peer_runtime::{ConnectedPeer, Event, PeerRuntime, Pipe};
use std::{net::SocketAddr, path::Path};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream, UdpSocket},
};

async fn incoming(peer: &ConnectedPeer, name: &str, carrier: Carrier) -> Result<Pipe> {
    let Some(Event::Pipe(offer)) = peer.next_event().await else {
        return Err("expected pipe offer on existing ConnectedPeer".into());
    };
    assert_eq!(offer.name(), name);
    let pipe = offer.accept().await?;
    assert_eq!(pipe.carrier(), carrier);
    Ok(pipe)
}

async fn reply(peer: &ConnectedPeer, expected: &[u8]) -> Result {
    let Some(Event::Call(request)) = peer.next_event().await else {
        return Err("expected call".into());
    };
    assert_eq!(request.payload(), expected);
    request.reply(b"ok".to_vec()).await?;
    Ok(())
}

async fn echo(mut pipe: Pipe) -> Result {
    let mut bytes = Vec::new();
    while let Some(part) = pipe.read_chunk().await? {
        bytes.extend(part);
    }
    pipe.write_all(&bytes).await?;
    pipe.finish().await?;
    Ok(())
}

async fn exchange(pipe: &mut Pipe, message: &[u8]) -> Result {
    pipe.write_all(message).await?;
    pipe.finish().await?;
    let mut received = Vec::new();
    while let Some(part) = pipe.read_chunk().await? {
        received.extend(part);
    }
    assert_eq!(received, message);
    Ok(())
}

const BULK: usize = 4 * 1024 * 1024;

async fn receive_bulk(mut pipe: Pipe, lane: u8, mut count: usize) -> Result {
    while let Some(chunk) = pipe.read_chunk().await? {
        assert!(chunk.iter().all(|&byte| byte == lane));
        count += chunk.len();
    }
    assert_eq!(count, BULK);
    pipe.write_all(&[lane]).await?;
    pipe.finish().await?;
    Ok(())
}

async fn four_receivers(peer: &ConnectedPeer) -> Result {
    let mut slow = incoming(peer, "0", Carrier::Quic).await?;
    let first = slow.read_chunk().await?.ok_or("missing slow pipe prefix")?;
    assert!(first.iter().all(|&byte| byte == 0));
    let mut fast = Vec::new();
    for lane in 1..4 {
        let pipe = incoming(peer, &lane.to_string(), Carrier::Quic).await?;
        fast.push(tokio::spawn(receive_bulk(pipe, lane, 0)));
    }
    reply(peer, b"control while slow pipe is full").await?;
    for task in fast {
        task.await??;
    }
    let Some(Event::Notification(message)) = peer.next_event().await else {
        return Err("expected resume notification".into());
    };
    assert_eq!(message, b"read");
    receive_bulk(slow, 0, first.len()).await
}

async fn four_senders(peer: &ConnectedPeer) -> Result {
    let mut jobs = Vec::new();
    let (written, completed) = tokio::sync::oneshot::channel();
    let mut written = Some(written);
    for lane in 0_u8..4 {
        let mut pipe = peer.open_pipe(&lane.to_string()).await?;
        assert_eq!(pipe.carrier(), Carrier::Quic);
        let finished_writing = written.take(); // Only lane zero is paused at the receiver.
        jobs.push(tokio::spawn(async move {
            pipe.write_all(&vec![lane; BULK]).await?;
            if let Some(finished) = finished_writing {
                let _ = finished.send(());
            }
            pipe.finish().await?;
            assert_eq!(pipe.read_chunk().await?, Some(vec![lane]));
            assert!(pipe.read_chunk().await?.is_none());
            Result::Ok(())
        }));
    }
    assert_eq!(
        peer.call(b"control while slow pipe is full".to_vec())
            .await?,
        b"ok"
    );
    for job in jobs.drain(1..) {
        job.await??;
    }
    let mut completed = completed;
    assert_eq!(
        completed.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    );
    peer.notify(b"read".to_vec()).await?;
    jobs.pop().unwrap().await??;
    Ok(())
}

pub(super) async fn host(runtime: &PeerRuntime, dir: &Path) -> Result {
    let mut listener = runtime.host_quic(ZERO_PORT.parse()?).await?;
    publish(dir, "code", listener.open_invitation()?.code().as_bytes())?;
    publish(dir, "host-id", &runtime.peer_id())?;
    publish(
        dir,
        "udp",
        listener
            .quic_addr()
            .ok_or("missing UDP socket")?
            .to_string()
            .as_bytes(),
    )?;
    publish(dir, "tcp", listener.local_addr().to_string().as_bytes())?;
    let attached = listener.accept().await.ok_or("pair failed")?;
    let old = incoming(&attached, "before", Carrier::Tcp).await?;
    let new = incoming(&attached, "after", Carrier::Quic).await?;
    tokio::try_join!(echo(old), echo(new))?;
    reply(&attached, b"attached").await?;
    let held = incoming(&attached, "held", Carrier::Quic).await?;
    let direct = listener.accept().await.ok_or("direct QUIC failed")?;
    assert_eq!(attached.peer_id(), direct.peer_id());
    reply(&direct, b"direct").await?;
    let mut reverse = direct.open_pipe("reverse").await?;
    assert_eq!(reverse.carrier(), Carrier::Quic);
    exchange(&mut reverse, b"server initiated").await?;
    four_receivers(&direct).await?;

    let fallback = listener.accept().await.ok_or("missing TCP via relay")?;
    reply(&fallback, b"udp blocked").await?;
    let tcp = incoming(&fallback, "still tcp", Carrier::Tcp).await?;
    echo(tcp).await?;
    read(dir, "ready-to-revoke").await?;
    assert!(runtime.revoke(attached.peer_id()).await?);
    tokio::join!(
        attached.wait_closed(),
        direct.wait_closed(),
        fallback.wait_closed()
    );
    let mut held = held;
    assert!(held.read_chunk().await.is_err());
    read(dir, "rejection-observed").await?;
    Ok(())
}

async fn address(dir: &Path, name: &str) -> Result<SocketAddr> {
    Ok(String::from_utf8(read(dir, name).await?)?.parse()?)
}

pub(super) async fn client(runtime: &PeerRuntime, dir: &Path) -> Result {
    let tcp = address(dir, "tcp").await?;
    let udp = address(dir, "udp").await?;
    let code = String::from_utf8(read(dir, "code").await?)?;
    let server = read(dir, "host-id")
        .await?
        .try_into()
        .map_err(|_| "invalid host ID")?;
    let client = runtime.client();
    let attached = client.pair(tcp, &code).await?;
    let mut old = attached.open_pipe("before").await?;
    assert_eq!(old.carrier(), Carrier::Tcp);
    attached.attach_quic().await?;
    let mut new = attached.open_pipe("after").await?;
    assert_eq!(new.carrier(), Carrier::Quic);
    tokio::try_join!(
        exchange(&mut old, b"original TCP"),
        exchange(&mut new, b"new QUIC")
    )?;
    assert_eq!(attached.call(b"attached".to_vec()).await?, b"ok");
    let mut held = attached.open_pipe("held").await?;
    let direct = client.connect_quic(udp, server).await?;
    assert_eq!(direct.call(b"direct".to_vec()).await?, b"ok");
    echo(incoming(&direct, "reverse", Carrier::Quic).await?).await?;
    four_senders(&direct).await?;

    // On a second loopback IP, forward only TCP. Keep the matching UDP port
    // open and drop every datagram so the test exercises packet loss.
    let proxy = TcpListener::bind("127.0.0.2:0").await?;
    let addr = proxy.local_addr()?;
    let sink = UdpSocket::bind(SocketAddr::new(addr.ip(), udp.port())).await?;
    let relay = tokio::spawn(async move {
        let (mut downstream, _) = proxy.accept().await?;
        let mut upstream = TcpStream::connect(tcp).await?;
        copy_bidirectional(&mut downstream, &mut upstream).await
    });
    let fallback = client.connect(addr, server).await?;
    let (result, packet) = tokio::join!(fallback.attach_quic(), async {
        let mut packet = vec![0; 65_535];
        sink.recv_from(&mut packet).await
    });
    assert!(packet?.0 > 0);
    assert!(result.is_err());
    assert_eq!(fallback.call(b"udp blocked".to_vec()).await?, b"ok");
    let mut pipe = fallback.open_pipe("still tcp").await?;
    assert_eq!(pipe.carrier(), Carrier::Tcp);
    exchange(&mut pipe, b"fallback stayed usable").await?;
    publish(dir, "ready-to-revoke", b"ready")?;
    tokio::join!(
        attached.wait_closed(),
        direct.wait_closed(),
        fallback.wait_closed()
    );
    assert!(held.read_chunk().await.is_err());
    assert!(attached.call(vec![]).await.is_err());
    assert!(direct.open_pipe("revoked").await.is_err());
    assert!(client.connect_quic(udp, server).await.is_err());
    relay.await??;
    publish(dir, "rejection-observed", b"done")
}
