//! Runs each endpoint as a separate OS process, then restarts both endpoints.
#![forbid(unsafe_code)]

use peer_runtime::{ConnectedPeer, Event, PeerRuntime, Pipe, ResumableFile, TransferId};
use std::{
    env, fs,
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};
use tempfile::{NamedTempFile, tempdir};
use tokio::time::{sleep, timeout};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const LIMIT: Duration = Duration::from_secs(45);
const ZERO_PORT: &str = "127.0.0.1:0";

#[cfg(feature = "quic")]
#[path = "process/quic.rs"]
mod quic;

struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn worker(directory: &Path, phase: &str, role: &str) -> Result<Worker> {
    Ok(Worker(
        Command::new(env::current_exe()?)
            .args(["--ignored", "--exact", "endpoint"])
            .env("PEER_WP1_TEST_DIR", directory)
            .env("PEER_WP1_TEST_PHASE", phase)
            .env("PEER_WP1_TEST_ROLE", role)
            .spawn()?,
    ))
}

#[test]
fn pair_restart_transfer_and_revoke() -> Result {
    run_phases(&["wrong-code", "enroll", "transfer"])
}

#[cfg(feature = "quic")]
#[test]
fn quic_upgrade_direct_fallback_and_revoke() -> Result {
    run_phases(&["quic"])
}

fn run_phases(phases: &[&str]) -> Result {
    let directory = tempdir()?;
    for &phase in phases {
        let mut host = worker(directory.path(), phase, "host")?;
        let mut client = worker(directory.path(), phase, "client")?;
        let deadline = Instant::now() + LIMIT + Duration::from_secs(5);
        loop {
            let statuses = [host.0.try_wait()?, client.0.try_wait()?];
            for status in statuses.iter().flatten() {
                assert!(status.success(), "{phase} endpoint exited with {status}");
            }
            if statuses.iter().all(Option::is_some) {
                break;
            }
            assert!(Instant::now() < deadline, "{phase} timed out");
            thread::sleep(Duration::from_millis(15));
        }
    }
    Ok(())
}

fn publish(directory: &Path, name: &str, data: &[u8]) -> Result {
    let mut file = NamedTempFile::new_in(directory)?;
    file.write_all(data)?;
    file.persist_noclobber(directory.join(name))?;
    Ok(())
}

async fn read(directory: &Path, name: &str) -> Result<Vec<u8>> {
    let path = directory.join(name);
    loop {
        match fs::read(&path) {
            Ok(bytes) => return Ok(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                sleep(Duration::from_millis(15)).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

#[test]
#[ignore = "launched by pair_restart_transfer_and_revoke with isolated storage"]
fn endpoint() -> Result {
    let directory = PathBuf::from(env::var_os("PEER_WP1_TEST_DIR").ok_or("missing directory")?);
    let phase = env::var("PEER_WP1_TEST_PHASE")?;
    let role = env::var("PEER_WP1_TEST_ROLE")?;
    let runtime = PeerRuntime::open(directory.join(&role))?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(LIMIT, async {
                #[cfg(feature = "quic")]
                if phase == "quic" {
                    return if role == "host" {
                        quic::host(&runtime, &directory).await
                    } else {
                        quic::client(&runtime, &directory).await
                    };
                }
                if role == "host" {
                    host(&runtime, &directory, &phase).await
                } else {
                    client(&runtime, &directory, &phase).await
                }
            })
            .await?
        })
}

async fn host(runtime: &PeerRuntime, directory: &Path, phase: &str) -> Result {
    let mut listener = runtime.host(ZERO_PORT.parse()?).await?;
    if phase == "wrong-code" {
        let invitation = listener.open_invitation()?;
        publish(directory, "initial-code", invitation.code().as_bytes())?;
        publish(directory, "host-id", &runtime.peer_id())?;
        publish(
            directory,
            "wrong-addr",
            listener.local_addr().to_string().as_bytes(),
        )?;
        let client_id = read(directory, "failed-pair")
            .await?
            .try_into()
            .map_err(|_| "invalid ID")?;
        assert!(!runtime.is_pinned(client_id));
        return Ok(());
    }
    let udp = listener.enable_discovery(ZERO_PORT.parse()?).await?;
    if phase == "enroll" {
        let invitation = listener.open_invitation()?;
        publish(directory, "code", invitation.code().as_bytes())?;
        assert_eq!(read(directory, "host-id").await?, runtime.peer_id());
    }
    publish(
        directory,
        &format!("{phase}-udp"),
        udp.to_string().as_bytes(),
    )?;
    publish(
        directory,
        &format!("{phase}-addr"),
        listener.local_addr().to_string().as_bytes(),
    )?;
    let connection = listener.accept().await.ok_or("host closed")?;
    let peer = connection.peer_id();
    assert!(runtime.is_pinned(peer));
    if phase == "enroll" {
        publish(directory, "client-id", &peer)?;
        let Some(Event::Call(request)) = connection.next_event().await else {
            return Err("expected enrollment call".into());
        };
        request.reply(b"enrolled".to_vec()).await?;
        receive_segment(&connection, directory, false).await?;
        read(directory, "enrolled").await?;
        return Ok(());
    }
    assert_eq!(read(directory, "client-id").await?, peer);
    let other = listener.accept().await.ok_or("second connection missing")?;
    assert_eq!(other.peer_id(), peer);
    receive_segment(&connection, directory, true).await?;
    transfer_server(&connection).await?;
    assert!(runtime.revoke(peer).await?);
    connection.wait_closed().await;
    other.wait_closed().await;
    assert!(!runtime.is_pinned(peer));
    // Keep the TCP listener up so the reconnect test must reach an actual host.
    read(directory, "checked-revocation").await?;
    Ok(())
}

async fn receive_segment(peer: &ConnectedPeer, directory: &Path, final_segment: bool) -> Result {
    let Some(Event::Pipe(offer)) = peer.next_event().await else {
        return Err("missing transfer".into());
    };
    assert_eq!(offer.name(), "resume-7");
    let mut pipe = offer.accept().await?;
    let id = TransferId([7; 16]);
    let mut known = peer_core::TransferVerifier::new(id);
    known.append(0, b"abcdef")?;
    let mut file = ResumableFile::open(directory, id, 6, known.checkpoint().digest())?;
    pipe.write_all(&file.offset().to_be_bytes()).await?;
    while let Some(chunk) = pipe.read_chunk().await? {
        file.append(file.offset(), &chunk)?;
    }
    if final_segment {
        let mut bytes = Vec::new();
        file.finish()?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"abcdef");
    } else {
        assert_eq!(file.checkpoint()?.offset(), 3);
    }
    pipe.finish().await?;
    Ok(())
}

async fn send_segment(peer: &ConnectedPeer, expected_offset: usize) -> Result {
    let mut pipe = peer.open_pipe("resume-7").await?;
    let offset = pipe.read_chunk().await?.ok_or("missing resume offset")?;
    assert_eq!(offset, (expected_offset as u64).to_be_bytes());
    pipe.write_all(&b"abcdef"[expected_offset..expected_offset + 3])
        .await?;
    pipe.finish().await?;
    assert_eq!(pipe.read_chunk().await?, None);
    Ok(())
}

async fn consume(mut pipe: Pipe, value: u8) -> Result {
    let mut count = 0;
    while let Some(chunk) = pipe.read_chunk().await? {
        assert!(chunk.iter().all(|&byte| byte == value));
        count += chunk.len();
    }
    assert_eq!(count, data_len(value));
    // Reply after remote EOF exercises the still-open opposite half.
    pipe.write_all(&[value]).await?;
    pipe.finish().await?;
    Ok(())
}

async fn transfer_server(connection: &ConnectedPeer) -> Result {
    let mut slow = None;
    let mut handlers = Vec::new();
    loop {
        match connection
            .next_event()
            .await
            .ok_or("unexpected session end")?
        {
            Event::Pipe(offer) => {
                let n: u8 = offer.name().parse()?;
                let pipe = offer.accept().await?;
                if n == 0 {
                    slow = Some(pipe);
                } else {
                    handlers.push(tokio::spawn(consume(pipe, n)));
                }
            }
            Event::Call(request) => {
                assert!(slow.is_some());
                assert_eq!(request.payload(), b"while blocked");
                request.reply(b"control".to_vec()).await?;
            }
            Event::Notification(body) if body == b"drain" => {
                handlers.push(tokio::spawn(consume(
                    slow.take().ok_or("slow pipe missing")?,
                    0,
                )));
            }
            Event::Notification(body) if body == b"revoke" => break,
            Event::Notification(_) => return Err("unexpected notification".into()),
        }
    }
    assert_eq!(handlers.len(), 4);
    for handler in handlers {
        handler.await??;
    }
    Ok(())
}

const fn data_len(value: u8) -> usize {
    160_000 + value as usize
}

async fn produce(mut pipe: Pipe, value: u8) -> Result {
    pipe.write_all(&vec![value; data_len(value)]).await?;
    pipe.finish().await?;
    assert_eq!(pipe.read_chunk().await?, Some(vec![value]));
    assert_eq!(pipe.read_chunk().await?, None);
    Ok(())
}

async fn client(runtime: &PeerRuntime, directory: &Path, phase: &str) -> Result {
    let sdk = runtime.client();
    if phase == "wrong-code" {
        let addr = String::from_utf8(read(directory, "wrong-addr").await?)?.parse()?;
        let code = String::from_utf8(read(directory, "initial-code").await?)?;
        let wrong = if code == "000000" { "000001" } else { "000000" };
        let host_id = read(directory, "host-id")
            .await?
            .try_into()
            .map_err(|_| "invalid ID")?;
        assert!(sdk.pair(addr, wrong).await.is_err());
        assert!(sdk.pair(addr, &code).await.is_err());
        assert!(!runtime.is_pinned(host_id));
        return publish(directory, "failed-pair", &runtime.peer_id());
    }
    let addr: SocketAddr =
        String::from_utf8(read(directory, &format!("{phase}-addr")).await?)?.parse()?;
    let host_id = read(directory, "host-id")
        .await?
        .try_into()
        .map_err(|_| "invalid ID")?;
    if phase == "enroll" {
        let udp = String::from_utf8(read(directory, "enroll-udp").await?)?.parse()?;
        let candidates = sdk.discover(udp, Duration::from_millis(200)).await?;
        assert!(
            candidates
                .iter()
                .any(|candidate| candidate.endpoint == addr)
        );
        assert!(!runtime.is_pinned(host_id));
        let code = String::from_utf8(read(directory, "code").await?)?;
        let peer = sdk.pair(addr, &code).await?;
        assert_eq!(peer.peer_id(), host_id);
        assert!(runtime.is_pinned(host_id));
        assert_eq!(peer.call(b"first".to_vec()).await?, b"enrolled");
        send_segment(&peer, 0).await?;
        return publish(directory, "enrolled", b"ok");
    }
    assert_eq!(read(directory, "client-id").await?, runtime.peer_id());
    assert!(runtime.is_pinned(host_id));
    let peer = sdk.connect(addr, host_id).await?;
    let second = sdk.connect(addr, host_id).await?;
    send_segment(&peer, 3).await?;
    let mut producers = Vec::new();
    for value in 0..4 {
        let pipe = peer.open_pipe(&value.to_string()).await?;
        producers.push(tokio::spawn(produce(pipe, value)));
    }
    assert_eq!(peer.call(b"while blocked".to_vec()).await?, b"control");
    // More than one credit window, and the remote application is still stalled.
    assert!(!producers[0].is_finished());
    for task in producers.drain(1..) {
        task.await??;
    }
    peer.notify(b"drain".to_vec()).await?;
    producers.pop().unwrap().await??;
    peer.notify(b"revoke".to_vec()).await?;
    peer.wait_closed().await;
    second.wait_closed().await;
    assert!(peer.call(Vec::new()).await.is_err());
    assert!(sdk.connect(addr, host_id).await.is_err());
    publish(directory, "checked-revocation", b"ok")
}
