use std::path::Path;

use peer_security::{
    Identity, Pairing, PendingPin, Role, pending_client_config, pending_server_config,
};

use super::*;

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
    Endpoint::new(UdpSocket::bind("127.0.0.1:0").unwrap(), server, config).unwrap()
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
    Pair {
        client: endpoint(None),
        server: endpoint(Some(ServerTls(
            pending_server_config(server, &trust_a).unwrap(),
        ))),
        client_tls: ClientTls {
            config: pending_client_config(&a, &trust_b).unwrap(),
            expected: b.peer_id(),
        },
        client_id: a.peer_id(),
        server_id: b.peer_id(),
    }
}

impl Pair {
    async fn connect(&self, preface: Preface) -> Result<Connection, Error> {
        self.client
            .connect(
                self.server.local_addr().unwrap(),
                self.client_tls.clone(),
                preface,
            )
            .await
    }

    async fn admit(&self, preface: Preface) -> (Connection, Connection) {
        let (client, server) = tokio::join!(self.connect(preface), async {
            let pending = self.server.accept().await.unwrap();
            assert_eq!(pending.peer_id(), self.client_id);
            assert_eq!(pending.preface(), preface);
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
async fn real_udp_control_and_bidirectional_pipes_isolate_a_slow_reader() {
    let config = Config {
        stream_window: MIN_WINDOW,
        ..Config::default()
    };
    let peers = setup(config, false);
    let (mut a, mut b) = peers.admit(Preface::Direct).await;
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
    let (a, b) = peers.admit(Preface::Direct).await;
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
    let (client, server) = tokio::join!(wrong.connect(Preface::Direct), wrong.server.accept());
    assert!(client.is_err());
    assert!(server.is_err());

    let peers = setup(Config::default(), false);
    let (client, server) = tokio::join!(
        peers.client.connect(
            peers.server.local_addr().unwrap(),
            ClientTls {
                expected: [0; 32],
                ..peers.client_tls.clone()
            },
            Preface::Direct
        ),
        peers.server.accept()
    );
    assert!(matches!(client, Err(Error::Authentication)));
    assert!(server.is_err());

    let attachment = Preface::Attach(QuicAttachment {
        session_id: [9; 16],
        generation: 3,
        attach_token: [7; 32],
    });
    let connect = peers.connect(attachment);
    tokio::pin!(connect);
    let pending = tokio::select! {
        result = &mut connect => panic!("returned before authorization: {:?}", result.err()),
        pending = peers.server.accept() => pending.unwrap(),
    };
    assert_eq!(pending.preface(), attachment);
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
async fn pipe_admission_rejects_early_data_and_expires() {
    let peers = setup(
        Config {
            max_pipes: 1,
            admission_timeout: Duration::from_millis(500),
            ..Config::default()
        },
        false,
    );
    let (a, b) = peers.admit(Preface::Direct).await;
    let (mut early_send, mut early_recv) = timeout(Duration::from_secs(2), a.inner.open_bi())
        .await
        .expect("early stream credit")
        .unwrap();
    let mut early = QuicStream::Pipe.encode().unwrap();
    early.extend_from_slice(
        &Frame::new(MessageType::PipeOpen, 11, b"early".to_vec())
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
        matches!(timeout(Duration::from_secs(2), early_recv.read(&mut [0; 1])).await.expect("RESET_STREAM arrived"), Err(quinn::ReadError::Reset(code)) if code.into_inner() == 1)
    );
    assert_eq!(
        timeout(Duration::from_secs(2), early_send.stopped())
            .await
            .expect("STOP_SENDING arrived")
            .unwrap(),
        Some(quinn::VarInt::from_u32(1))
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

    let (timeout_send, timeout_recv) = timeout(Duration::from_secs(2), a.inner.open_bi())
        .await
        .unwrap()
        .unwrap();
    let mut stream = Stream::new((timeout_send, timeout_recv), None);
    stream
        .write_all(&QuicStream::Pipe.encode().unwrap())
        .await
        .unwrap();
    write_frame(&mut stream, MessageType::PipeOpen, 12, b"timeout".to_vec())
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
async fn pipe_cancellation_releases_quota_and_both_halves_hold_the_slot() {
    let peers = setup(
        Config {
            max_pipes: 1,
            ..Config::default()
        },
        false,
    );
    let (a, b) = peers.admit(Preface::Direct).await;
    let mut opening = Box::pin(a.open_pipe("cancelled"));
    let mut pending = tokio::select! {
        result = &mut opening => panic!("cancelled pipe opened early: {:?}", result.err()),
        pending = b.accept_pipe() => pending.unwrap(),
    };
    drop(opening);
    assert!(matches!(
        timeout(Duration::from_secs(2), &mut pending.admitted).await.unwrap().unwrap(),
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
    let (a, b) = peers.admit(Preface::Direct).await;
    let raw = a.inner.open_bi().await.unwrap();
    let mut stalled = Stream::new(raw, None);
    stalled
        .write_all(&QuicStream::Pipe.encode().unwrap())
        .await
        .unwrap();

    let reading = b.accept_pipe();
    tokio::pin!(reading);
    assert!(
        timeout(Duration::from_millis(60), &mut reading)
            .await
            .is_err()
    );
    let (_sending, _receiving) = timeout(Duration::from_millis(250), open(&a, &b, "ready"))
        .await
        .unwrap();

    assert!(matches!(reading.await, Err(Error::Timeout)));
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
    assert!(
        matches!(dropped, Err(Error::Io(error)) if error.kind() == io::ErrorKind::ConnectionReset)
    );
}
