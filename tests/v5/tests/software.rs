//! Acceptance tests through authenticated TCP and QUIC sockets.

mod common;

use common::{LOOPBACK, LoopbackLease, Result, close, connect, enroll, host, pipe};
use peer_platform::WirelessLease;
use peer_runtime::{
    Carrier, ConnectedPeer, Error, Event, PeerRuntime, Pipe, ResumableFile, StreamCheckpoint,
    TransferId, TransportPolicy,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Read, Seek, Write},
    net::UdpSocket,
    path::Path,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{io::AsyncReadExt, task::JoinSet, time::timeout};

const MIB: usize = 1024 * 1024;
const SCENARIO_LIMIT: Duration = Duration::from_secs(60);
const CLEANUP_LIMIT: Duration = Duration::from_secs(5);

fn data(size: usize, seed: u64) -> Vec<u8> {
    (0_u64..)
        .flat_map(|word| {
            word.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(seed)
                .to_le_bytes()
        })
        .take(size)
        .collect()
}

async fn exchange(pipe: Pipe, send_seed: u64, receive_seed: u64) -> Result {
    let (mut reader, mut writer) = pipe.split();
    tokio::try_join!(
        async {
            writer.write_all(&data(2 * MIB, send_seed)).await?;
            writer.finish().await?;
            Ok::<_, Error>(())
        },
        async {
            let expected = data(2 * MIB, receive_seed);
            let mut received = 0;
            while let Some(chunk) = reader.read_chunk().await? {
                assert_eq!(chunk, expected[received..received + chunk.len()]);
                received += chunk.len();
            }
            assert_eq!(received, expected.len());
            Ok::<_, Error>(())
        },
    )?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_concurrent_full_duplex_pipes() -> Result {
    timeout(SCENARIO_LIMIT, async {
        let temp = tempfile::tempdir()?;
        let client = PeerRuntime::open(temp.path().join("client"))?;
        let server = PeerRuntime::open(temp.path().join("server"))?;
        let mut listener = host(&server).await?;
        enroll(&client, &server, &mut listener).await?;
        let (local, remote) = connect(&client, server.peer_id(), &mut listener).await?;
        let mut jobs = JoinSet::new();
        let start = Arc::new(tokio::sync::Barrier::new(8));
        for lane in 0_u64..4 {
            let (opener, receiver) = if lane % 2 == 0 {
                (&local, &remote)
            } else {
                (&remote, &local)
            };
            let (outgoing, incoming) = pipe(opener, receiver, &format!("lane-{lane}")).await?;
            for (pipe, seed, expected) in [(outgoing, lane, lane + 4), (incoming, lane + 4, lane)] {
                let start = start.clone();
                jobs.spawn(async move {
                    start.wait().await;
                    exchange(pipe, seed, expected).await
                });
            }
        }
        while let Some(task) = jobs.join_next().await {
            task??;
        }
        close(local, remote).await;
        Ok(())
    })
    .await?
}

async fn write_and_spool(
    outgoing: &mut Pipe,
    incoming: &mut Pipe,
    spool: &mut ResumableFile,
    bytes: &[u8],
) -> Result {
    let end = spool.offset() + bytes.len() as u64;
    tokio::try_join!(
        async {
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(outgoing.write_all(bytes).await?)
        },
        async {
            while spool.offset() < end {
                let chunk = incoming
                    .read_chunk()
                    .await?
                    .ok_or("unexpected transfer EOF")?;
                spool.append(spool.offset(), &chunk)?;
            }
            assert_eq!(spool.offset(), end);
            Ok(())
        }
    )?;
    Ok(())
}

async fn receive_exact(pipe: &mut Pipe, bytes: &mut [u8]) -> Result {
    let mut remaining = bytes;
    while !remaining.is_empty() {
        let chunk = pipe.read_chunk().await?.ok_or("missing checkpoint bytes")?;
        let (target, rest) = remaining.split_at_mut(chunk.len());
        target.copy_from_slice(&chunk);
        remaining = rest;
    }
    Ok(())
}

async fn pending_call(
    sender: &ConnectedPeer,
    receiver: &ConnectedPeer,
) -> Result<(
    tokio::task::JoinHandle<std::result::Result<Vec<u8>, Error>>,
    peer_runtime::IncomingCall,
)> {
    let sender = sender.clone();
    let waiting = tokio::spawn(async move { sender.call(b"one-shot operation".to_vec()).await });
    let Some(Event::Call(request)) = receiver.next_event().await else {
        return Err("expected pending call".into());
    };
    assert_eq!(request.payload(), b"one-shot operation");
    Ok((waiting, request))
}

fn bad_spool(path: &Path, id: TransferId, len: u64, digest: [u8; 32]) {
    assert!(matches!(
        ResumableFile::open(path, id, len, digest),
        Err(error) if error.kind() == ErrorKind::InvalidData
    ));
}

fn check_disk_rejections(
    directory: &Path,
    id: TransferId,
    len: u64,
    digest: [u8; 32],
    point: StreamCheckpoint,
) -> Result {
    let stem =
        id.0.iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .concat();
    let checkpoint = directory.join(format!("{stem}.checkpoint"));
    let durable = fs::read(&checkpoint)?;
    let prefix = durable.len() - StreamCheckpoint::ENCODED_LEN;
    assert_eq!(StreamCheckpoint::decode(&durable[prefix..])?, point);
    // A valid encoding for another transfer must not be accepted under this file name.
    let mut wrong = durable.clone();
    wrong[prefix + 4] ^= 1;
    fs::write(&checkpoint, wrong)?;
    bad_spool(directory, id, len, digest);
    fs::write(&checkpoint, &durable)?;
    bad_spool(directory, id, len + 1, digest);
    bad_spool(directory, id, len, [0; 32]);

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(directory.join(format!("{stem}.data")))?;
    let mut byte = [0];
    file.read_exact(&mut byte)?;
    file.rewind()?;
    file.write_all(&[byte[0] ^ 1])?;
    file.sync_all()?;
    bad_spool(directory, id, len, digest);
    assert_eq!(fs::read(checkpoint)?, durable);
    file.rewind()?;
    file.write_all(&byte)?;
    file.sync_all()?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn midstream_loss_resumes_verified_durable_prefix_without_replay() -> Result {
    timeout(SCENARIO_LIMIT, async {
        let temp = tempfile::tempdir()?;
        let client = PeerRuntime::open(temp.path().join("client"))?;
        let server = PeerRuntime::open(temp.path().join("server"))?;
        let mut listener = host(&server).await?;
        enroll(&client, &server, &mut listener).await?;

        let lease = Arc::new(LoopbackLease::default());
        let routed = client.on_lease(lease.clone())?;
        let (local, remote) = connect(&routed, server.peer_id(), &mut listener).await?;
        let contents = data(6 * MIB + 17, 91);
        let id = TransferId([0x17; 16]);
        let length = contents.len() as u64;
        let digest = Sha256::digest(&contents).into();
        let path = temp.path().join("spool");
        fs::create_dir(&path)?;
        let mut spool = ResumableFile::open(&path, id, length, digest)?;
        let (mut outgoing, mut incoming) = pipe(&local, &remote, "transfer-17").await?;
        let committed = 2 * MIB + 19;
        let interrupted = committed + MIB;
        write_and_spool(&mut outgoing, &mut incoming, &mut spool, &contents[..committed]).await?;
        let checkpoint = spool.checkpoint()?;
        assert_eq!(checkpoint.transfer_id(), id);
        assert_eq!(checkpoint.offset(), committed as u64);
        assert_eq!(checkpoint.digest().as_slice(), Sha256::digest(&contents[..committed]).as_slice());
        write_and_spool(&mut outgoing, &mut incoming, &mut spool, &contents[committed..interrupted]).await?;

        local.notify(b"one-shot notification".to_vec()).await?;
        assert!(matches!(remote.next_event().await, Some(Event::Notification(bytes)) if bytes == b"one-shot notification"));
        let (waiting, pending) = pending_call(&local, &remote).await?;
        lease.close()?;
        tokio::join!(local.wait_closed(), remote.wait_closed());
        assert!(matches!(waiting.await?, Err(Error::Disconnected)));
        assert!(pending.reply(vec![]).await.is_err());
        assert!(incoming.read_chunk().await.is_err());
        assert!(outgoing.write_all(b"post-loss data").await.is_err());
        assert!(lease.sockets_opened() >= 1);
        drop((incoming, outgoing, spool, local, remote, routed));

        check_disk_rejections(&path, id, length, digest, checkpoint)?;
        let (local, remote) = connect(&client, server.peer_id(), &mut listener).await?;
        let (mut outgoing, mut incoming) = pipe(&local, &remote, "transfer-17").await?;
        let mut spool = ResumableFile::open(&path, id, length, digest)?;
        assert_eq!(spool.offset(), checkpoint.offset());
        assert!(spool.append(spool.offset() - 1, b"overlap").is_err());
        assert!(spool.append(spool.offset() + 1, b"gap").is_err());
        let restored = spool.checkpoint()?;
        incoming.write_all(&restored.encode()).await?;
        let mut offer = [0; StreamCheckpoint::ENCODED_LEN];
        receive_exact(&mut outgoing, &mut offer).await?;
        let verified = StreamCheckpoint::decode(&offer)?;
        assert_eq!(verified, checkpoint);
        let resume_at = usize::try_from(verified.offset())?;
        write_and_spool(&mut outgoing, &mut incoming, &mut spool, &contents[resume_at..]).await?;
        outgoing.finish().await?;
        assert!(incoming.read_chunk().await?.is_none());
        let mut complete = Vec::new();
        spool.finish()?.read_to_end(&mut complete)?;
        assert_eq!(Sha256::digest(&complete).as_slice(), digest.as_slice());
        assert_eq!(complete, contents);
        incoming.finish().await?;
        assert!(outgoing.read_chunk().await?.is_none());

        local.notify(b"fresh session marker".to_vec()).await?;
        assert!(matches!(remote.next_event().await, Some(Event::Notification(bytes)) if bytes == b"fresh session marker"));
        close(local, remote).await;
        Ok(())
    })
    .await?
}

async fn lease_released(lease: Weak<LoopbackLease>) -> Result {
    timeout(CLEANUP_LIMIT, async {
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        while lease.strong_count() != 0 {
            tick.tick().await;
        }
    })
    .await?;
    Ok(())
}

async fn reclaim_udp(address: std::net::SocketAddr) -> Result<UdpSocket> {
    timeout(CLEANUP_LIMIT, async {
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        loop {
            match UdpSocket::bind(address) {
                Ok(socket) => return Ok(socket),
                Err(error) if error.kind() == ErrorKind::AddrInUse => {
                    tick.tick().await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    })
    .await?
}

async fn cancel_in_progress_dial(
    runtime: &PeerRuntime,
    peer_id: peer_runtime::PeerId,
    stalled: &tokio::net::TcpListener,
) -> Result {
    let address = stalled.local_addr()?;
    let client = runtime.client();
    let connecting = tokio::spawn(async move {
        client
            .connect_with_policy(address, peer_id, TransportPolicy::TcpOnly)
            .await
    });
    let (mut downstream, _) = stalled.accept().await?;
    let mut preface = [0; 5];
    downstream.read_exact(&mut preface).await?;
    assert_eq!(&preface, b"PCV5\x00");
    connecting.abort();
    assert!(matches!(connecting.await, Err(error) if error.is_cancelled()));
    // The peer must observe the dialing socket turn over before each subsequent iteration.
    let mut pending_tls = Vec::new();
    timeout(CLEANUP_LIMIT, downstream.read_to_end(&mut pending_tls)).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_disconnect_cancel_and_loss_release_live_handles() -> Result {
    timeout(SCENARIO_LIMIT, async {
        let temp = tempfile::tempdir()?;
        let client = PeerRuntime::open(temp.path().join("client"))?;
        let server = PeerRuntime::open(temp.path().join("server"))?;
        let host_lease = Arc::new(LoopbackLease::default());
        let host_lifetime = Arc::downgrade(&host_lease);
        let serving = server.on_lease(host_lease.clone())?;
        let mut listener = host(&serving).await?;
        let address = listener.local_addr();
        let discovery = listener.enable_discovery(LOOPBACK).await?;
        #[cfg(feature = "quic")]
        let udp = listener.quic_addr().ok_or("missing UDP listener")?;
        enroll(&client, &server, &mut listener).await?;
        let stalled = tokio::net::TcpListener::bind(LOOPBACK).await?;

        let mut lifetimes = Vec::new();
        for iteration in 0..64 {
            let lease = Arc::new(LoopbackLease::default());
            lifetimes.push(Arc::downgrade(&lease));
            let scoped = client.on_lease(lease.clone())?;
            if iteration % 4 == 0 {
                cancel_in_progress_dial(&scoped, server.peer_id(), &stalled).await?;
            }
            let (local, remote) = connect(&scoped, server.peer_id(), &mut listener).await?;
            let (waiting, request) = pending_call(&local, &remote).await?;
            waiting.abort();
            assert!(matches!(waiting.await, Err(error) if error.is_cancelled()));
            request.reply(vec![]).await?;
            let (mut outgoing, mut incoming) = pipe(&local, &remote, "cycle").await?;
            outgoing.write_all(b"live before teardown").await?;
            let mut received = [0; b"live before teardown".len()];
            receive_exact(&mut incoming, &mut received).await?;
            assert_eq!(&received, b"live before teardown");
            assert!(lease.sockets_opened() >= 1);

            match iteration % 3 {
                0 => local.close(),
                1 => remote.close(),
                _ => lease.close()?,
            }
            tokio::join!(local.wait_closed(), remote.wait_closed());
            assert!(incoming.read_chunk().await.is_err());
            assert!(outgoing.write_all(b"after teardown").await.is_err());
            assert!(local.open_pipe("closed session").await.is_err());
        }

        for lease in lifetimes {
            lease_released(lease).await?;
        }
        assert!(host_lease.sockets_opened() >= 2);
        host_lease.close()?;
        assert!(listener.accept().await.is_none());
        drop((listener, serving, host_lease));
        lease_released(host_lifetime).await?;
        // TCP's TIME_WAIT can keep a closed listener's port reserved.
        assert!(matches!(
            timeout(CLEANUP_LIMIT, tokio::net::TcpStream::connect(address)).await?,
            Err(error) if error.kind() == ErrorKind::ConnectionRefused
        ));
        let _discovery = reclaim_udp(discovery).await?;
        #[cfg(feature = "quic")]
        let _quic = reclaim_udp(udp).await?;
        Ok(())
    })
    .await?
}

fn pipe_capacity() -> usize {
    #[cfg(feature = "quic")]
    {
        usize::try_from(peer_quic::Config::default().max_pipes).unwrap()
    }
    #[cfg(not(feature = "quic"))]
    {
        peer_core::MAX_PIPES
    }
}

async fn check_control(sender: &ConnectedPeer, receiver: &ConnectedPeer) -> Result {
    let (waiting, call) = pending_call(sender, receiver).await?;
    call.reply(b"still live".to_vec()).await?;
    assert_eq!(waiting.await??, b"still live");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_session_recovers_all_pipe_slots_after_cancellations_and_resets() -> Result {
    timeout(SCENARIO_LIMIT, async {
        let temp = tempfile::tempdir()?;
        let client = PeerRuntime::open(temp.path().join("client"))?;
        let server = PeerRuntime::open(temp.path().join("server"))?;
        let mut listener = host(&server).await?;
        enroll(&client, &server, &mut listener).await?;
        let (local, remote) = connect(&client, server.peer_id(), &mut listener).await?;
        let capacity = pipe_capacity();
        for iteration in 0..(2 * capacity) {
            let (opener, receiver) = if iteration % 2 == 0 {
                (&local, &remote)
            } else {
                (&remote, &local)
            };
            let initiator = opener.clone();
            let opening =
                tokio::spawn(async move { initiator.open_pipe("cancelled-admission").await });
            let Some(Event::Pipe(offer)) = receiver.next_event().await else {
                return Err("expected the offer before cancelling admission".into());
            };
            assert_eq!(offer.name(), "cancelled-admission");
            opening.abort();
            assert!(matches!(opening.await, Err(error) if error.is_cancelled()));
            drop(offer);

            let (outgoing, mut incoming) = pipe(opener, receiver, "reset-after-admission").await?;
            drop(outgoing);
            assert!(
                timeout(CLEANUP_LIMIT, incoming.read_chunk())
                    .await?
                    .is_err()
            );
        }

        // Leave every stream open to verify simultaneous capacity on both endpoints.
        let mut admitted = Vec::new();
        for index in 0..capacity {
            let (opener, receiver) = if index % 2 == 0 {
                (&local, &remote)
            } else {
                (&remote, &local)
            };
            admitted.push(pipe(opener, receiver, "all-slots").await?);
        }
        for peer in [&local, &remote] {
            let extra = timeout(CLEANUP_LIMIT, peer.open_pipe("over-capacity")).await?;
            #[cfg(feature = "quic")]
            assert!(matches!(
                extra,
                Err(Error::Quic(peer_quic::Error::AtCapacity))
            ));
            #[cfg(not(feature = "quic"))]
            assert!(matches!(
                extra,
                Err(Error::Session(peer_core::SessionError::QuotaExceeded))
            ));
        }
        check_control(&local, &remote).await?;
        for (outgoing, mut incoming) in admitted {
            drop(outgoing);
            assert!(
                timeout(CLEANUP_LIMIT, incoming.read_chunk())
                    .await?
                    .is_err()
            );
        }
        check_control(&remote, &local).await?;
        let (mut outgoing, mut incoming) = pipe(&local, &remote, "reopened").await?;
        outgoing.write_all(b"again").await?;
        let mut received = [0; 5];
        receive_exact(&mut incoming, &mut received).await?;
        assert_eq!(&received, b"again");
        close(local, remote).await;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn rejected_pipe_on_tcp_fallback_leaves_control_usable_until_revocation() -> Result {
    timeout(SCENARIO_LIMIT, async {
        let temp = tempfile::tempdir()?;
        let client = PeerRuntime::open(temp.path().join("client"))?;
        let server = PeerRuntime::open(temp.path().join("server"))?;
        let mut listener = server.host(LOOPBACK).await?;
        enroll(&client, &server, &mut listener).await?;
        let (first, second) = (
            client.client().connect(listener.local_addr(), server.peer_id()).await?,
            client.client().connect(listener.local_addr(), server.peer_id()).await?,
        );
        let remote = listener.accept().await.ok_or("missing first TCP session")?;
        let other_remote = listener.accept().await.ok_or("missing second TCP session")?;
        for peer in [&first, &second, &remote, &other_remote] {
            assert_eq!(peer.control_route().carrier, Carrier::Tcp);
        }
        let (disallowed, rejected) = tokio::join!(first.open_pipe("denied"), async {
            let Some(Event::Pipe(offer)) = remote.next_event().await else {
                return Err("expected offer to reject".into());
            };
            assert_eq!(offer.name(), "denied");
            offer.reject(7, "denied by service".to_owned()).await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        });
        rejected?;
        assert!(matches!(disallowed, Err(Error::Rejected { code: 7, message }) if message == "denied by service"));
        check_control(&first, &remote).await?;

        let (waiting, unanswered) = pending_call(&second, &other_remote).await?;
        assert!(server.revoke(client.peer_id()).await?);
        tokio::join!(
            first.wait_closed(),
            second.wait_closed(),
            remote.wait_closed(),
            other_remote.wait_closed(),
        );
        assert!(matches!(waiting.await?, Err(Error::Disconnected)));
        assert!(unanswered.reply(vec![]).await.is_err());
        assert!(!server.is_pinned(client.peer_id()));
        assert!(client.is_pinned(server.peer_id()));
        assert!(client.client().connect(listener.local_addr(), server.peer_id()).await.is_err());
        Ok(())
    })
    .await?
}

// A reply to a cancelled future is still a valid V5 reply. A marker sent
// after all replies establishes ordering without assuming any network speed.
#[tokio::test]
async fn late_replies_release_cancelled_calls_without_poisoning_the_session() -> Result {
    timeout(SCENARIO_LIMIT, async {
        let temp = tempfile::tempdir()?;
        let client = PeerRuntime::open(temp.path().join("client"))?;
        let server = PeerRuntime::open(temp.path().join("server"))?;
        let mut listener = host(&server).await?;
        enroll(&client, &server, &mut listener).await?;
        let (local, remote) = connect(&client, server.peer_id(), &mut listener).await?;
        let mut held = Vec::new();
        for _ in 0..peer_core::MAX_PENDING_CALLS {
            let caller = local.clone();
            let task = tokio::spawn(async move { caller.call(vec![1]).await });
            let Some(Event::Call(call)) = remote.next_event().await else {
                return Err("missing call".into());
            };
            held.push(call);
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
        assert!(matches!(
            local.call(vec![2]).await,
            Err(Error::Session(peer_core::SessionError::QuotaExceeded))
        ));
        assert!(matches!(
            local
                .call_with_timeout(vec![9], Duration::from_millis(25))
                .await,
            Err(Error::Timeout)
        ));
        for call in held {
            call.reply(vec![3]).await?;
        }
        remote.notify(vec![4]).await?;
        assert!(matches!(local.next_event().await, Some(Event::Notification(n)) if n == [4]));
        let (reply, sent) = tokio::join!(local.call_with_timeout(vec![5], CLEANUP_LIMIT), async {
            let Some(Event::Call(call)) = remote.next_event().await else {
                return Err(Error::Disconnected);
            };
            call.reply(vec![6]).await
        });
        sent?;
        assert_eq!(reply?, [6]);
        close(local, remote).await;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn unread_notification_burst_preserves_order_and_reverse_progress() -> Result {
    timeout(SCENARIO_LIMIT, async {
        let temp = tempfile::tempdir()?;
        let client = PeerRuntime::open(temp.path().join("client"))?;
        let server = PeerRuntime::open(temp.path().join("server"))?;
        let mut listener = host(&server).await?;
        enroll(&client, &server, &mut listener).await?;
        let (local, remote) = connect(&client, server.peer_id(), &mut listener).await?;
        for n in 0..130u8 {
            local.notify(vec![n]).await?;
        }
        // Reverse traffic must work even before we start consuming the burst.
        remote.notify(vec![255]).await?;
        assert!(matches!(local.next_event().await, Some(Event::Notification(n)) if n == [255]));
        for expected in 0..130u8 {
            assert!(
                matches!(remote.next_event().await, Some(Event::Notification(n)) if n == [expected])
            );
        }
        assert!(remote.is_live());
        close(local, remote).await;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn tokio_copy_finish_and_unfinished_writer_drop_are_portable() -> Result {
    timeout(SCENARIO_LIMIT, async {
        let temp = tempfile::tempdir()?;
        let client = PeerRuntime::open(temp.path().join("client"))?;
        let server = PeerRuntime::open(temp.path().join("server"))?;
        let mut listener = host(&server).await?;
        enroll(&client, &server, &mut listener).await?;
        let (local, remote) = connect(&client, server.peer_id(), &mut listener).await?;
        let (mut sender, mut receiver) = pipe(&local, &remote, "copy").await?;
        let bytes = data(2 * MIB + 7, 11);
        let mut output = Vec::new();
        let (sent, read) = tokio::join!(
            async {
                let n = tokio::io::copy(&mut bytes.as_slice(), &mut sender).await?;
                sender.finish().await?;
                Ok::<_, Error>(n)
            },
            receiver.read_to_end(&mut output)
        );
        assert_eq!(sent?, read? as u64);
        assert_eq!(output, bytes);
        tokio::io::AsyncWriteExt::shutdown(&mut receiver).await?;
        assert!(sender.read_chunk().await?.is_none());

        let (sender, mut receiver) = pipe(&local, &remote, "drop-writer").await?;
        let (reader, writer) = sender.split();
        drop(writer);
        assert!(matches!(
            receiver.read_chunk().await,
            Err(Error::Rejected { code: 1, .. })
        ));
        drop(reader);
        let (sender, mut receiver) = pipe(&local, &remote, "abort").await?;
        sender.abort();
        assert!(receiver.read_chunk().await.is_err());
        assert!(local.is_live());
        close(local, remote).await;
        Ok(())
    })
    .await?
}
