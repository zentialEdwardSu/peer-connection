use std::path::Path;

use peer_security::{
    Identity, Pairing, PendingPin, Role, pending_client_config, pending_server_config,
};

use super::*;

#[test]
fn local_profile_keeps_control_and_pipe_credit_headroom() {
    const KIB: u32 = 1024;
    let local = Config::local(false);
    assert_eq!(local.stream_window, 1024 * KIB);
    assert_eq!(local.connection_receive_window(), 2048 * u64::from(KIB));
    assert_eq!(local.connection_send_window(), 2048 * u64::from(KIB));
    let receive = if cfg!(any(target_os = "linux", target_os = "android")) {
        2048
    } else {
        1024
    };
    assert_eq!(local.udp_buffers.receive, Some(receive * 1024));
    assert_eq!(local.udp_buffers.send, Some(1024 * 1024));
    assert!(local.udp_buffers.allow_force);
    for (connection_kib, effective_kib) in
        [(1, 1), (64, 24), (1024, 416), (2048, 864), (4096, 1024)]
    {
        let config = Config {
            receive_window: Some(connection_kib * KIB),
            ..local
        };
        assert_eq!(
            config.effective_stream_receive_window(),
            effective_kib * KIB
        );
    }
    assert_eq!(
        Config::local(true).effective_stream_receive_window(),
        864 * KIB
    );
    let single = Config {
        max_pipes: 1,
        ..local
    };
    assert_eq!(
        single.effective_stream_receive_window(),
        local.stream_window
    );
    let custom = Config {
        stream_window: 128 * KIB,
        ..local
    };
    assert_eq!(custom.effective_stream_receive_window(), 128 * KIB);
    let automatic = Config {
        receive_window: None,
        ..local
    };
    assert_eq!(
        automatic.effective_stream_receive_window(),
        local.stream_window
    );
}

struct Pair {
    client: Endpoint,
    server: Endpoint,
    client_tls: ClientTls,
    client_id: PeerId,
    server_id: PeerId,
}

fn identity(directory: &Path, name: &str) -> Identity {
    Identity::load_or_generate(&directory.join(name)).unwrap()
}

fn pair(a: &Identity, b: &Identity) -> (PendingPin, PendingPin) {
    let a = Pairing::start(Role::Initiator, "123456", a.peer_id()).unwrap();
    let b = Pairing::start(Role::Responder, "123456", b.peer_id()).unwrap();
    let (ha, hb) = (a.hello(), b.hello());
    let a = a.receive_hello(&hb).unwrap();
    let b = b.receive_hello(&ha).unwrap();
    let (pa, pb) = (a.point(), b.point());
    let a = a.receive(&pb).unwrap();
    let b = b.receive(&pa).unwrap();
    let (ta, tb) = (a.tag(), b.tag());
    (a.verify(&tb).unwrap(), b.verify(&ta).unwrap())
}

fn endpoint(server: Option<ServerTls>, config: Config) -> Endpoint {
    Endpoint::from_socket_factory(
        |addr| UdpSocket::bind(addr.unwrap_or_else(|| "127.0.0.1:0".parse().unwrap())),
        server,
        config,
    )
    .unwrap()
}

#[tokio::test]
async fn auto_backend_requires_rebind_factory() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert!(matches!(
        Endpoint::new(socket, None, Config::default()),
        Err(Error::Config)
    ));
}

fn setup(config: Config, wrong_server: bool) -> Pair {
    setup_with(|tls| endpoint(tls, config), wrong_server)
}

fn setup_with(endpoint: impl Fn(Option<ServerTls>) -> Endpoint, wrong_server: bool) -> Pair {
    let dir = tempfile::tempdir().unwrap();
    let a = identity(dir.path(), "a");
    let b = identity(dir.path(), "b");
    let c = identity(dir.path(), "c");
    let (trust_b, trust_a) = pair(&a, &b);
    let server = if wrong_server { &c } else { &b };
    let client = pending_client_config(&a, &trust_b).unwrap();
    Pair {
        client: endpoint(None),
        server: endpoint(Some(ServerTls(
            pending_server_config(server, &trust_a).unwrap(),
        ))),
        client_tls: ClientTls {
            config: Arc::new(QuicClientConfig::try_from(client.clone()).unwrap()),
            tcp: client,
            expected: b.peer_id(),
        },
        client_id: a.peer_id(),
        server_id: b.peer_id(),
    }
}

impl Pair {
    async fn connect(&self) -> Result<Connection, Error> {
        self.client
            .connect(self.server.local_addr().unwrap(), self.client_tls.clone())
            .await
    }

    async fn admit(&self) -> (Connection, Connection) {
        let (client, server) = tokio::join!(self.connect(), async {
            let pending = self.server.accept().await.unwrap();
            assert_eq!(pending.peer_id(), self.client_id);
            pending.accept().await.unwrap()
        });
        let client = client.unwrap();
        assert_eq!(client.peer_id(), self.server_id);
        (client, server)
    }
}

async fn open(from: &Connection, to: &Connection, name: &str) -> (Stream, Stream) {
    let (sending, receiving) = tokio::join!(from.open_pipe(name), async {
        let pending = to.accept_pipe().await.unwrap();
        assert_eq!(pending.name(), name);
        pending.accept().await.unwrap()
    });
    (sending.unwrap(), receiving)
}

#[tokio::test]
async fn cleanup_preserves_the_remote_close_for_pending_pipe_reads() {
    let peers = setup(Config::default(), false);
    let (a, b) = peers.admit().await;
    let (mut pipe, _remote) = open(&a, &b, "bulk").await;
    b.close();
    timeout(Duration::from_secs(3), a.closed()).await.unwrap();
    // Path teardown and a blocked Pipe can wake on the same connection loss.
    a.close();
    let error = pipe.read_u8().await.unwrap_err();
    assert!(
        matches!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<quinn::ReadError>()),
            Some(quinn::ReadError::ConnectionLost(
                quinn::ConnectionError::ApplicationClosed(_)
            ))
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn real_udp_control_and_bidirectional_pipes_isolate_a_slow_reader() {
    let config = Config {
        stream_window: MIN_WINDOW,
        ..Config::default()
    };
    let peers = setup(config, false);
    let (mut a, mut b) = peers.admit().await;
    let mut a_control = a.take_control().unwrap();
    let mut b_control = b.take_control().unwrap();
    assert!(a.take_control().is_none());
    assert!(b.take_control().is_none());
    let (mut slow_a, _slow_b) = open(&a, &b, "slow").await;
    let data = vec![42; 64 * 1024];
    tokio::time::timeout(Duration::from_secs(2), async {
        assert!(
            timeout(Duration::from_millis(60), slow_a.write_all(&data))
                .await
                .is_err()
        );
        a_control.write_all(b"control").await.unwrap();
        let mut control = [0; 7];
        b_control.read_exact(&mut control).await.unwrap();
        assert_eq!(&control, b"control");

        let (fast_b, fast_a) = open(&b, &a, "fast").await;
        let (mut read_a, mut write_a) = fast_a.into_parts();
        let (mut read_b, mut write_b) = fast_b.into_parts();
        write_b.write_all(b"fast").await.unwrap();
        write_b.shutdown().await.unwrap();
        drop(write_b);
        let mut bytes = Vec::new();
        read_a.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"fast");
        write_a.write_all(b"reply").await.unwrap();
        assert_eq!(read_b.read_u8().await.unwrap(), b'r');
        // Dropping a writer aborts it even while its independent reader remains alive.
        drop(write_a);
        assert_eq!(
            read_b
                .read_to_end(&mut Vec::new())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionReset
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn compact_ipv6_transfers_over_a_prebound_socket() {
    let peers = setup_with(
        |tls| {
            let socket = UdpSocket::bind("[::1]:0").unwrap();
            let bound = socket.local_addr().unwrap();
            let endpoint = Endpoint::compact(socket, tls).unwrap();
            assert_eq!(bound, endpoint.local_addr().unwrap());
            endpoint
        },
        false,
    );
    let (a, b) = peers.admit().await;
    let (mut outgoing, mut incoming) = open(&a, &b, "data").await;
    outgoing.write_all(b"compact").await.unwrap();
    outgoing.shutdown().await.unwrap();
    let mut bytes = Vec::new();
    incoming.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, b"compact");
    incoming.write_all(b"ack").await.unwrap();
    let mut ack = [0; 3];
    outgoing.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack, b"ack");
}

#[tokio::test]
async fn requires_tls_pin_and_explicit_control_admission() {
    let wrong = setup(Config::default(), true);
    let (client, server) = tokio::join!(wrong.connect(), wrong.server.accept());
    assert!(!client.err().unwrap().allows_tcp_fallback());
    assert!(server.is_err());

    let peers = setup(Config::default(), false);
    let connect = peers.connect();
    tokio::pin!(connect);
    let pending = tokio::select! {
        result = &mut connect => panic!("returned before authorization: {:?}", result.err()),
        pending = peers.server.accept() => pending.unwrap(),
    };
    assert!(
        timeout(Duration::from_millis(60), &mut connect)
            .await
            .is_err()
    );
    let (client, server) = tokio::join!(connect, pending.accept());
    assert!(client.is_ok());
    assert!(server.is_ok());
}

#[tokio::test]
async fn stalled_control_does_not_block_another_handshake() {
    let peers = setup(Config::default(), false);
    let server = peers.server.clone();
    let accepting =
        tokio::spawn(async move { server.accept().await.unwrap().accept().await.unwrap() });
    let client = quinn::ClientConfig::new(peers.client_tls.config.clone());
    let stalled = peers
        .client
        .inner
        .connect_with(
            client,
            peers.server.local_addr().unwrap(),
            "peer-connection.invalid",
        )
        .unwrap()
        .await
        .unwrap();
    timeout(Duration::from_secs(2), async {
        let (_client, _server) = (peers.connect().await.unwrap(), accepting.await.unwrap());
        assert!(stalled.close_reason().is_none());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn incorrect_same_parity_id_cannot_displace_a_valid_pipe() {
    let peers = setup(
        Config {
            max_pipes: 1,
            ..Config::default()
        },
        false,
    );
    let (a, b) = peers.admit().await;
    let mut stream = Stream::new(a.inner.open_bi().await.unwrap(), None);
    stream.write_all(&QuicStream::Pipe.encode()).await.unwrap();
    let wrong = stream.pipe_id() + 2;
    write_frame(
        &mut stream,
        MessageType::PipeOpen,
        wrong,
        b"invalid".to_vec(),
    )
    .await
    .unwrap();
    assert!(stream.read_u8().await.is_err());
    drop(stream);
    let mut valid = Stream::new(a.inner.open_bi().await.unwrap(), None);
    valid.write_all(&QuicStream::Pipe.encode()).await.unwrap();
    let id = valid.pipe_id();
    write_frame(&mut valid, MessageType::PipeOpen, id, b"valid".to_vec())
        .await
        .unwrap();
    timeout(Duration::from_secs(2), async {
        while !b.offers.lock().await.has_ready() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let offer = b.accept_pipe().await.unwrap();
    assert_eq!(offer.name(), "valid");
    assert!(matches!(b.accept_pipe().await, Err(Error::Protocol)));
}

#[tokio::test]
async fn pipe_admission_rejects_early_data_and_expires() {
    let peers = setup(
        Config {
            max_pipes: 1,
            admission_timeout: Duration::from_millis(500),
            ..Config::default()
        },
        false,
    );
    let (a, b) = peers.admit().await;
    let (mut early_send, mut early_recv) = timeout(Duration::from_secs(2), a.inner.open_bi())
        .await
        .expect("early stream credit")
        .unwrap();
    let mut early = Vec::from(QuicStream::Pipe.encode());
    early.extend_from_slice(
        &Frame::new(
            MessageType::PipeOpen,
            early_send.id().index() * 2 + 1,
            b"early".to_vec(),
        )
        .unwrap()
        .encode(),
    );
    early.extend_from_slice(b"unauthorized bytes");
    early_send.write_all(&early).await.unwrap();
    let pending = timeout(Duration::from_secs(2), b.accept_pipe())
        .await
        .expect("pending pipe arrived")
        .unwrap();
    assert!(matches!(pending.accept().await, Err(Error::EarlyData)));
    assert!(
        matches!(timeout(Duration::from_secs(2), early_recv.read(&mut [0; 1])).await.expect("RESET_STREAM arrived"), Err(quinn::ReadError::Reset(code)) if code.into_inner() == u64::from(STREAM_ABORT))
    );
    assert_eq!(
        timeout(Duration::from_secs(2), early_send.stopped())
            .await
            .expect("STOP_SENDING arrived")
            .unwrap(),
        Some(quinn::VarInt::from_u32(0x02_0000))
    );
    drop((early_send, early_recv));

    let (rejected, reason) = tokio::join!(a.open_pipe("denied"), async {
        timeout(Duration::from_secs(2), b.accept_pipe())
            .await
            .unwrap()
            .unwrap()
            .reject(42, "denied")
            .await
    });
    assert!(reason.is_ok());
    assert!(matches!(rejected, Err(Error::Rejected { code: 42, .. })));

    let (abandoned, ()) = tokio::join!(a.open_pipe("abandoned"), async {
        drop(b.accept_pipe().await.unwrap());
    });
    assert!(matches!(abandoned, Err(Error::Rejected { code: 1, .. })));

    let (timeout_send, timeout_recv) = timeout(Duration::from_secs(2), a.inner.open_bi())
        .await
        .unwrap()
        .unwrap();
    let mut stream = Stream::new((timeout_send, timeout_recv), None);
    stream.write_all(&QuicStream::Pipe.encode()).await.unwrap();
    let id = stream.pipe_id();
    write_frame(&mut stream, MessageType::PipeOpen, id, b"timeout".to_vec())
        .await
        .unwrap();
    let pending = timeout(Duration::from_secs(2), b.accept_pipe())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(b.open_pipe("quota").await, Err(Error::AtCapacity)));
    assert_eq!(
        timeout(Duration::from_secs(2), stream.read_u8())
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::ConnectionReset
    );
    assert!(matches!(pending.accept().await, Err(Error::Timeout)));
    drop(stream);
    let (_sending, _receiving) = open(&a, &b, "expired slot recovered").await;
}

#[tokio::test]
async fn remote_quota_is_distinct_from_abandoning_an_offer() {
    let peers = setup(
        Config {
            max_pipes: 1,
            ..Config::default()
        },
        false,
    );
    let (a, b) = peers.admit().await;
    let reserved = b.pipes.clone().try_acquire_owned().unwrap();
    assert!(matches!(
        a.open_pipe("full").await,
        Err(Error::Rejected { code: 2, .. })
    ));
    assert!(matches!(b.accept_pipe().await, Err(Error::AtCapacity)));
    drop(reserved);
    let (_sending, _receiving) = open(&a, &b, "quota released").await;
}

#[tokio::test]
async fn pipe_cancellation_releases_quota_and_both_halves_hold_the_slot() {
    let peers = setup(
        Config {
            max_pipes: 1,
            ..Config::default()
        },
        false,
    );
    let (a, b) = peers.admit().await;
    let mut opening = Box::pin(a.open_pipe("cancelled"));
    let pending = tokio::select! {
        result = &mut opening => panic!("cancelled pipe opened early: {:?}", result.err()),
        pending = b.accept_pipe() => pending.unwrap(),
    };
    drop(opening);
    // Wait for the manager to see the remote reset and reclaim the stream.
    drop(
        timeout(Duration::from_secs(2), b.pipes.clone().acquire_owned())
            .await
            .unwrap()
            .unwrap(),
    );
    assert!(matches!(
        timeout(Duration::from_secs(2), pending.accept()).await.unwrap(),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::ConnectionReset
    ));

    let (accepted_a, accepted_b) = open(&a, &b, "recovered").await;
    assert!(matches!(
        a.open_pipe("at capacity").await,
        Err(Error::AtCapacity)
    ));
    assert!(matches!(
        b.open_pipe("at capacity").await,
        Err(Error::AtCapacity)
    ));
    let (read, write) = accepted_a.into_parts();
    drop(write);
    assert!(matches!(
        a.open_pipe("reader holds slot").await,
        Err(Error::AtCapacity)
    ));
    drop((read, accepted_b));
    let (_sending, _receiving) = open(&a, &b, "released").await;
}

#[tokio::test]
async fn partial_preface_does_not_block_other_pipe_admissions() {
    let peers = setup(
        Config {
            admission_timeout: Duration::from_millis(500),
            ..Config::default()
        },
        false,
    );
    let (a, b) = peers.admit().await;
    let raw = a.inner.open_bi().await.unwrap();
    let mut stalled = Stream::new(raw, None);
    stalled.write_all(&QuicStream::Pipe.encode()).await.unwrap();

    let reading = b.accept_pipe();
    tokio::pin!(reading);
    assert!(
        timeout(Duration::from_millis(60), &mut reading)
            .await
            .is_err()
    );
    let (sending, receiving) = timeout(Duration::from_millis(250), async {
        tokio::join!(a.open_pipe("ready"), async {
            let pending = reading.await.unwrap();
            assert_eq!(pending.name(), "ready");
            pending.accept().await
        })
    })
    .await
    .unwrap();
    assert!(sending.is_ok() && receiving.is_ok());

    assert!(matches!(b.accept_pipe().await, Err(Error::Timeout)));
    assert_eq!(
        timeout(Duration::from_secs(1), stalled.read_u8())
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::ConnectionReset
    );

    let (dropped, ()) = tokio::join!(a.open_pipe("dropped"), async {
        drop(b.accept_pipe().await.unwrap());
    });
    assert!(matches!(dropped, Err(Error::Rejected { code: 1, .. })));
}

#[tokio::test]
async fn plain_udp_retains_independent_profile_and_window_settings() {
    let config = Config {
        udp_backend: UdpBackend::Plain,
        udp_buffers: UdpBufferConfig {
            receive: Some(1024 * 1024),
            ..UdpBufferConfig::default()
        },
        stream_window: 512 * 1024,
        receive_window: Some(4 * 1024 * 1024),
        send_window: Some(2 * 1024 * 1024),
        ..Config::local(true)
    };
    let peers = setup(config, false);
    for endpoint in [&peers.client, &peers.server] {
        let applied = endpoint.config();
        assert_eq!(applied.max_pipes, 4);
        assert!(applied.compact_admission);
        assert_eq!(applied.connection_receive_window(), 4 * 1024 * 1024);
        assert_eq!(applied.connection_send_window(), 2 * 1024 * 1024);
    }
    let (a, b) = peers.admit().await;
    let (mut send, mut recv) = open(&a, &b, "ordered reads").await;
    send.write_all(b"ready and delivered").await.unwrap();
    send.shutdown().await.unwrap();

    let mut first = [0; 5];
    let mut total = 0;
    while total < first.len() {
        let n = recv.read_into(&mut first[total..]).await.unwrap();
        assert_ne!(n, 0);
        total += n;
    }
    assert_eq!(&first, b"ready");
    let mut remaining = Vec::new();
    while let Some(bytes) = recv.read_chunk(4).await.unwrap() {
        assert!(bytes.len() <= 4);
        remaining.extend_from_slice(&bytes);
    }
    assert_eq!(remaining, b" and delivered");
    assert_eq!(recv.read_into(&mut first).await.unwrap(), 0);
}

#[tokio::test]
async fn distinguishes_no_udp_response_from_post_auth_control_timeout() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let silent_addr = socket.local_addr().unwrap();
    let peers = setup(
        Config {
            connect_timeout: Duration::from_secs(1),
            ..Config::default()
        },
        false,
    );
    let error = peers
        .client
        .connect_with_auth_deadline(
            silent_addr,
            peers.client_tls.clone(),
            Instant::now() + Duration::from_millis(50),
        )
        .await
        .err()
        .unwrap();
    assert!(error.allows_tcp_fallback());

    let (result, _pending) = tokio::join!(peers.connect(), peers.server.accept());
    assert!(matches!(result, Err(Error::Timeout)));
    assert!(!Error::Timeout.allows_tcp_fallback());
}

#[tokio::test]
async fn simultaneous_dial_rejection_is_distinct_and_terminal() {
    let peers = setup(Config::default(), false);
    let (result, ()) = tokio::join!(peers.connect(), async {
        peers.server.accept().await.unwrap().reject_simultaneous();
    });
    assert!(matches!(result, Err(Error::SimultaneousDial)));
    assert!(!Error::SimultaneousDial.allows_tcp_fallback());
}

#[tokio::test]
async fn auto_only_rebinds_on_known_socket_capability_errors() {
    for (kind, retried) in [
        (io::ErrorKind::Unsupported, true),
        (io::ErrorKind::AddrInUse, false),
        (io::ErrorKind::PermissionDenied, false),
    ] {
        let mut bound = None;
        let mut calls = 0;
        let mut factory = |address: Option<SocketAddr>| {
            calls += 1;
            assert_eq!(address, bound);
            let socket = UdpSocket::bind(address.unwrap_or_else(|| ([127, 0, 0, 1], 0).into()))?;
            bound = Some(socket.local_addr()?);
            Ok(socket)
        };
        let result = prepare_udp(
            &mut factory,
            Config::default(),
            &mut quinn::EndpointConfig::default(),
            |socket| {
                drop(socket);
                Err(kind.into())
            },
        );
        assert_eq!(calls, if retried { 2 } else { 1 });
        if retried {
            let socket = result.unwrap();
            assert_eq!(Some(socket.local_addr().unwrap()), bound);
        } else {
            assert!(matches!(result, Err(Error::Io(error)) if error.kind() == kind));
        }
    }
}

#[tokio::test]
async fn explicit_transport_refusal_before_tls_allows_fallback() {
    let peers = setup(Config::default(), false);
    let (result, ()) = tokio::join!(peers.connect(), async {
        peers.server.inner.accept().await.unwrap().refuse();
    });
    assert!(matches!(result, Err(Error::Unavailable)));
    assert!(
        pre_authentication_error(quinn::ConnectionError::VersionMismatch).allows_tcp_fallback()
    );
}
