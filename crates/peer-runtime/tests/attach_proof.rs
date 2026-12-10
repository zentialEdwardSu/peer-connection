//! Redeem TCP-issued upgrade credentials through actual QUIC mutual TLS.
#![cfg(feature = "quic")]

use std::{
    net::{SocketAddr, UdpSocket},
    path::Path,
    sync::Arc,
    time::Duration,
};

use peer_proto::{Decoder, Frame, MAX_FRAME_LEN, MessageType, QuicAttachment, Upgrade};
use peer_quic::{ClientTls, Config, Endpoint, Preface};
use peer_runtime::{Event, PeerRuntime};
use peer_security::{Identity, PinStore, client_config};
use rustls::{ClientConfig, pki_types::ServerName};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const LOCAL: &str = "127.0.0.1:0";

async fn enroll(dir: &Path, server: &PeerRuntime) -> Result<(Arc<ClientConfig>, ClientTls)> {
    let client = PeerRuntime::open(dir)?;
    let mut listener = server.host(LOCAL.parse()?).await?;
    let code = listener.open_invitation()?;
    let session = client
        .client()
        .pair(listener.local_addr(), code.code())
        .await?;
    let accepted = listener.accept().await.ok_or("missing enrollment")?;
    assert_eq!(accepted.peer_id(), client.peer_id());
    session.close();
    session.wait_closed().await;
    // Independent wire client with the enrolled identity and a snapshot of the
    // real pin database; the SDK retains its exclusive lock on the original.
    let copy = dir.join("wire-client-pins");
    std::fs::copy(dir.join("pins"), &copy)?;
    let identity = Identity::load_or_generate(&dir.join("identity"))?;
    let store = PinStore::open(&copy)?;
    Ok((
        client_config(&identity, &store, server.peer_id())?,
        ClientTls::new(&identity, &store, server.peer_id())?,
    ))
}

async fn read_frame(io: &mut TlsStream<TcpStream>) -> Result<Frame> {
    let mut header = [0; 4];
    io.read_exact(&mut header).await?;
    let len = u32::from_be_bytes(header) as usize;
    assert!((12..=MAX_FRAME_LEN - 4).contains(&len));
    let mut wire = vec![0; 4 + len];
    wire[..4].copy_from_slice(&header);
    io.read_exact(&mut wire[4..]).await?;
    Ok(Decoder::new()
        .decode(&mut wire.as_slice())?
        .ok_or("missing frame")?)
}

async fn pinned_tcp(addr: SocketAddr, cfg: Arc<ClientConfig>) -> Result<TlsStream<TcpStream>> {
    let mut socket = TcpStream::connect(addr).await?;
    socket.write_all(b"PCV5\0").await?;
    let mut tls = TlsConnector::from(cfg)
        .connect(ServerName::try_from("peer-connection.invalid")?, socket)
        .await?;
    assert_eq!(
        read_frame(&mut tls).await?,
        Frame::new(MessageType::Pong, 0, vec![])?
    );
    Ok(tls)
}

async fn grant(
    tcp: &mut TlsStream<TcpStream>,
    id: u64,
    addr: SocketAddr,
) -> Result<(QuicAttachment, Duration)> {
    tcp.write_all(&Upgrade::Request.into_frame(id)?.encode())
        .await?;
    tcp.flush().await?;
    let frame = read_frame(tcp).await?;
    assert_eq!(
        (frame.message_type(), frame.request_id()),
        (MessageType::Upgrade, id)
    );
    let Upgrade::Grant {
        udp_port,
        ttl_ms,
        attachment,
    } = Upgrade::decode(frame.payload())?
    else {
        return Err("missing attach grant".into());
    };
    assert_eq!(udp_port, addr.port());
    Ok((attachment, Duration::from_millis(u64::from(ttl_ms))))
}

#[tokio::test]
async fn only_expected_tls_peer_and_live_one_use_grant_can_attach() -> Result {
    timeout(Duration::from_secs(45), check_grants()).await?
}

async fn check_grants() -> Result {
    let dir = tempfile::tempdir()?;
    let server = PeerRuntime::open(dir.path().join("server"))?;
    let (a_tcp, a) = enroll(&dir.path().join("a"), &server).await?;
    let (_, b) = enroll(&dir.path().join("b"), &server).await?;
    let mut listener = server.host_quic(LOCAL.parse()?).await?;
    let udp = listener.quic_addr().ok_or("QUIC unavailable")?;
    let mut tcp = pinned_tcp(listener.local_addr(), a_tcp.clone()).await?;
    let anchor = listener
        .accept()
        .await
        .ok_or("missing authenticated TCP session")?;
    let ep = Endpoint::new(UdpSocket::bind(LOCAL)?, None, Config::default())?;
    let direct_b = ep.connect(udp, b.clone(), Preface::Direct).await?;
    let admitted_b = listener.accept().await.ok_or("B not pinned")?;
    assert_ne!(admitted_b.peer_id(), anchor.peer_id());
    direct_b.close();
    let redeem = |cfg, grant| ep.connect(udp, cfg, Preface::Attach(grant));

    let (original, _) = grant(&mut tcp, 1, udp).await?;
    let mut changed = original;
    changed.attach_token[0] ^= 1;
    assert!(redeem(a.clone(), changed).await.is_err());
    changed = original;
    changed.session_id[0] ^= 1;
    assert!(redeem(a.clone(), changed).await.is_err());
    changed = original;
    changed.generation += 1;
    assert!(redeem(a.clone(), changed).await.is_err());
    // B passes host mTLS as a paired device but cannot claim A's TCP session.
    assert!(redeem(b, original).await.is_err());

    // A separate anchor lets the expiry clock run while the first is tested.
    let mut tcp2 = pinned_tcp(listener.local_addr(), a_tcp).await?;
    let anchor2 = listener.accept().await.ok_or("missing second anchor")?;
    let (expired, ttl) = grant(&mut tcp2, 1, udp).await?;
    let expiration = tokio::time::Instant::now() + ttl;
    let (left, right) = tokio::join!(redeem(a.clone(), original), redeem(a.clone(), original));
    let ((Ok(path), Err(_)) | (Err(_), Ok(path))) = (left, right) else {
        return Err("concurrent redemption must admit exactly one QUIC path".into());
    };
    assert!(redeem(a.clone(), original).await.is_err());
    let accept = async {
        let Some(Event::Pipe(offer)) = anchor.next_event().await else {
            return Err("attachment did not reach original ConnectedPeer".into());
        };
        assert_eq!(offer.name(), "bound-to-original");
        let mut accepted = offer.accept().await?;
        assert_eq!(accepted.read_chunk().await?, Some(b"a".to_vec()));
        assert!(accepted.read_chunk().await?.is_none());
        accepted.finish().await?;
        Result::Ok(())
    };
    let send = async {
        let mut stream = path.open_pipe("bound-to-original").await?;
        stream.write_all(b"a").await?;
        stream.shutdown().await?;
        assert_eq!(stream.read(&mut [0]).await?, 0);
        Result::Ok(())
    };
    tokio::try_join!(accept, send)?;
    path.close();
    after_path_loss(&anchor, &mut tcp).await?;
    tokio::time::sleep_until(expiration).await;
    assert!(redeem(a, expired).await.is_err());
    // All failed admissions left the second TCP anchor usable.
    tcp2.write_all(&Frame::new(MessageType::Ping, 7, b"alive".to_vec())?.encode())
        .await?;
    assert_eq!(read_frame(&mut tcp2).await?.payload(), b"alive");
    anchor2.close();
    Ok(())
}

async fn after_path_loss(
    anchor: &peer_runtime::ConnectedPeer,
    tcp: &mut TlsStream<TcpStream>,
) -> Result {
    // A fresh grant is available only once the host has observed the previous
    // QUIC connection close. Synchronize on that wire event instead of a delay.
    for id in 2.. {
        tcp.write_all(&Upgrade::Request.into_frame(id)?.encode())
            .await?;
        let response = read_frame(tcp).await?;
        assert_eq!(response.request_id(), id);
        if matches!(Upgrade::decode(response.payload())?, Upgrade::Grant { .. }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let receive = async {
        let frame = read_frame(tcp).await?;
        assert_eq!(frame.message_type(), MessageType::PipeOpen);
        assert_eq!(frame.payload(), b"after path loss");
        tcp.write_all(&Frame::new(MessageType::PipeAccept, frame.request_id(), vec![])?.encode())
            .await?;
        Result::Ok(())
    };
    let (outbound, ()) = tokio::try_join!(
        async { Result::Ok(anchor.open_pipe("after path loss").await?) },
        receive
    )?;
    assert_eq!(outbound.carrier(), peer_runtime::Carrier::Tcp);
    Ok(())
}
