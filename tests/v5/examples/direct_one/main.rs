//! Measure an authenticated transfer over one carrier, with SHA-256 and FIN
//! verified at both ends. Both endpoints use two Tokio workers by default.
//!
//! Build with `cargo build --release -p peer-testkit --example direct_one`.
//! The binary is in `target/release/examples`. Use separate private state
//! directories and obtain each identity with `direct_one id STATE`. Then run:
//!
//! ```text
//! direct_one host ./a 127.0.0.1:45251 B_ID quic recv --pair
//! direct_one client ./b 127.0.0.1:45251 A_ID quic send --pair < PRIVATE_INVITE
//! ```
//!
//! The host prints the path of a private temporary file in its state directory.
//! Read the code there and deliver it to the client via a private file or its
//! stdin. The invitation is one use and the runner does not print the code.
//! Pairing uses TCP and is excluded from timing. After pairing, omit `--pair`
//! on both sides. Change `quic` to `tcp` for the TCP comparison, or reverse
//! `send` and `recv` to measure the other direction. Set
//! `PEER_BENCH_PIPES=4` on both endpoints to distribute the payload over four
//! pipes. Set `PEER_BENCH_MIB` on both endpoints to select the total payload
//! in MiB (1 to 512, default 8).
//! Set `PEER_BENCH_COMPACT=1` to use the embedded profile on one endpoint.
//!
//! For an existing Wi-Fi Direct group or USB network, use the host's address
//! on that network and set `PEER_BENCH_SOURCE` to each endpoint's own address.
//! On Linux/KS, select the interface by setting `PEER_BENCH_INTERFACE` to its
//! kernel name. On Windows, the source address selects the IPv4 adapter and
//! the optional interface value is its alias. On Android, run the native binary
//! in an environment authorized to bind the group's interface, with both its
//! IPv4 address and interface name set. An Android shell/app without that
//! permission will return the socket error. The runner leaves group creation
//! and address assignment to the OS or deployment harness.
//!
//! For a Kindle build, use the `ARMv7` musl compiler/linker settings in
//! `scripts/build-kindle.sh` with `cargo build --release --target
//! armv7-unknown-linux-musleabihf -p peer-testkit --example direct_one`.
//! For Android with Cargo NDK configured, build with `cargo ndk -t arm64-v8a
//! build --release -p peer-testkit --example direct_one` and deploy the
//! executable from the target triple's `release/examples` directory.
//!
//! Set these independently per endpoint for controlled comparisons:
//! `PEER_TLS_ORDER=architecture|baseline`, `PEER_QUIC_UDP=auto|native|plain`,
//! `PEER_QUIC_STREAM_KIB`, `PEER_QUIC_RECV_KIB`, `PEER_QUIC_SEND_KIB`, and
//! `PEER_UDP_RECV_BUFFER_KIB` and `PEER_UDP_SEND_BUFFER_KIB` (independently
//! override `PEER_UDP_BUFFER_KIB`; 0 uses the OS default for that direction).
//! Set `PEER_BENCH_READ_MODE=chunk|into64|into128` to select how the receiver
//! reads payloads. The default is `into64`, using a 64 KiB buffer per lane.
//! With the same pin directories, repeat the same direction and pipe count
//! for each configuration.

mod route;
#[cfg(feature = "quic")]
mod udp_queue;

use std::{
    env,
    error::Error,
    fmt::Write as _,
    io::{self, Write as _},
    net::SocketAddr,
    path::Path,
    time::{Duration, Instant},
};

use peer_runtime::{
    Carrier, ConnectedPeer, Event, Host, PeerId, PeerRuntime, Pipe, TransportPolicy,
};
use sha2::{Digest, Sha256};
use tokio::{task::JoinSet, time::timeout};

type Result<T = ()> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
const MIB: usize = 1024 * 1024;
const BLOCK: usize = 32 * 1024;
const DONE: &[u8] = b"direct-one complete";
const USAGE: &str = "direct_one id STATE or direct_one host|client STATE ADDRESS EXPECTED_PEER tcp|quic send|recv [--pair]";

struct Trial {
    host: bool,
    address: SocketAddr,
    expected: PeerId,
    carrier: Carrier,
    send: bool,
    pair: bool,
    pipes: usize,
    payload_mib: u16,
    read_mode: ReadMode,
}

struct Payload {
    block: Vec<u8>,
    digest: [u8; 32],
}

#[derive(Clone, Copy)]
enum ReadMode {
    Chunk,
    Into64,
    Into128,
}

impl ReadMode {
    fn name(self) -> &'static str {
        match self {
            Self::Chunk => "chunk",
            Self::Into64 => "into64",
            Self::Into128 => "into128",
        }
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result {
    timeout(Duration::from_secs(600), run()).await?
}

async fn run() -> Result {
    let args: Vec<_> = env::args().skip(1).collect();
    if let [mode, state] = args.as_slice()
        && mode == "id"
    {
        println!("{}", hex(&PeerRuntime::open(state)?.peer_id()));
        return Ok(());
    }
    let [
        mode,
        state,
        address,
        expected,
        carrier,
        direction,
        options @ ..,
    ] = args.as_slice()
    else {
        return Err(USAGE.into());
    };
    let state = Path::new(state);
    let trial = Trial {
        host: match mode.as_str() {
            "host" => true,
            "client" => false,
            _ => return Err(USAGE.into()),
        },
        address: address.parse()?,
        expected: parse_peer(expected)?,
        carrier: match carrier.as_str() {
            "tcp" => Carrier::Tcp,
            "quic" if cfg!(feature = "quic") => Carrier::Quic,
            _ => return Err("unsupported carrier".into()),
        },
        send: match direction.as_str() {
            "send" => true,
            "recv" => false,
            _ => return Err(USAGE.into()),
        },
        pair: match options {
            [] => false,
            [flag] if flag == "--pair" => true,
            _ => return Err(USAGE.into()),
        },
        pipes: match env::var("PEER_BENCH_PIPES").as_deref() {
            Err(env::VarError::NotPresent) | Ok("1") => 1,
            Ok("4") => 4,
            _ => return Err("PEER_BENCH_PIPES must be 1 or 4".into()),
        },
        payload_mib: match env::var("PEER_BENCH_MIB") {
            Err(env::VarError::NotPresent) => 8,
            value => value
                .ok()
                .and_then(|value| value.parse().ok())
                .filter(|mib| (1..=512).contains(mib))
                .ok_or("PEER_BENCH_MIB must be an integer from 1 to 512")?,
        },
        read_mode: match env::var("PEER_BENCH_READ_MODE").as_deref() {
            Err(env::VarError::NotPresent) | Ok("into64") => ReadMode::Into64,
            Ok("chunk") => ReadMode::Chunk,
            Ok("into128") => ReadMode::Into128,
            _ => return Err("PEER_BENCH_READ_MODE must be chunk, into64 or into128".into()),
        },
    };
    let compact = match env::var("PEER_BENCH_COMPACT").as_deref() {
        Err(env::VarError::NotPresent) | Ok("0") => false,
        Ok("1") => true,
        _ => return Err("PEER_BENCH_COMPACT must be 0 or 1".into()),
    };
    let runtime = if compact {
        PeerRuntime::open_compact(state)?
    } else {
        PeerRuntime::open(state)?
    };
    let runtime = tune_tls(runtime)?;
    #[cfg(feature = "quic")]
    let config = quic_config(compact)?;
    #[cfg(feature = "quic")]
    let runtime = runtime.with_quic_config(config);
    let runtime = route::configure(runtime)?;
    let total_bytes = usize::from(trial.payload_mib) * MIB;
    let bytes_per_lane = total_bytes / trial.pipes;
    let prepared = (0..trial.pipes)
        .map(|lane| prepare_payload(lane, bytes_per_lane / BLOCK))
        .collect::<Vec<_>>();
    let (peer, _host) = connect(&runtime, &trial, state).await?;
    assert_peer(&peer, trial.expected, trial.carrier)?;
    #[cfg(feature = "quic")]
    if trial.carrier == Carrier::Quic {
        println!(
            "QUIC_SETTINGS stream_requested_bytes={} stream_effective_bytes={} receive_window_bytes={} send_window_bytes={}",
            config.stream_window,
            config.effective_stream_receive_window(),
            config.connection_receive_window(),
            config.connection_send_window()
        );
    }
    measure(&peer, &trial, total_bytes, prepared).await?;
    complete(&peer, trial.host).await
}

fn tune_tls(runtime: PeerRuntime) -> Result<PeerRuntime> {
    use peer_runtime::{SuiteOrder, TlsPolicy};
    let runtime = match env::var("PEER_TLS_ORDER").as_deref() {
        Err(env::VarError::NotPresent) | Ok("architecture") => runtime,
        Ok("baseline") => runtime.with_tls_policy(TlsPolicy {
            order: SuiteOrder::Baseline,
            prefer_server: false,
        })?,
        _ => return Err("PEER_TLS_ORDER must be architecture or baseline".into()),
    };
    Ok(runtime)
}

#[cfg(feature = "quic")]
fn quic_config(compact: bool) -> Result<peer_runtime::QuicConfig> {
    use peer_runtime::{QuicConfig, UdpBackend};
    let mut config = QuicConfig::local(compact);
    config.udp_backend = match env::var("PEER_QUIC_UDP").as_deref() {
        Err(env::VarError::NotPresent) | Ok("auto") => UdpBackend::Auto,
        Ok("native") => UdpBackend::Native,
        Ok("plain") => UdpBackend::Plain,
        _ => return Err("PEER_QUIC_UDP must be auto, native or plain".into()),
    };
    if let Some(bytes) = kib("PEER_QUIC_STREAM_KIB")? {
        config.stream_window = bytes;
    }
    if let Some(bytes) = kib("PEER_QUIC_RECV_KIB")? {
        config.receive_window = Some(bytes);
    }
    if let Some(bytes) = kib("PEER_QUIC_SEND_KIB")? {
        config.send_window = Some(bytes);
    }
    let receive = kib("PEER_UDP_RECV_BUFFER_KIB")?;
    let send = kib("PEER_UDP_SEND_BUFFER_KIB")?;
    let both = if receive.is_none() || send.is_none() {
        kib("PEER_UDP_BUFFER_KIB")?
    } else {
        None
    };
    if let Some(bytes) = receive.or(both) {
        config.udp_buffers.receive = (bytes != 0).then(|| usize::try_from(bytes)).transpose()?;
    }
    if let Some(bytes) = send.or(both) {
        config.udp_buffers.send = (bytes != 0).then(|| usize::try_from(bytes)).transpose()?;
    }
    Ok(config)
}

#[cfg(feature = "quic")]
fn kib(name: &'static str) -> Result<Option<u32>> {
    match env::var(name) {
        Ok(value) => Ok(Some(value.parse::<u32>()?.checked_mul(1024).ok_or(name)?)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn parse_peer(value: &str) -> Result<PeerId> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("expected peer ID must contain 64 hexadecimal digits".into());
    }
    let mut peer = [0; 32];
    for (i, byte) in peer.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * i..2 * i + 2], 16)?;
    }
    Ok(peer)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(
        String::with_capacity(2 * bytes.len()),
        |mut result, byte| {
            write!(&mut result, "{byte:02x}").expect("writing to String cannot fail");
            result
        },
    )
}

async fn connect(
    runtime: &PeerRuntime,
    trial: &Trial,
    state: &Path,
) -> Result<(ConnectedPeer, Option<Host>)> {
    if trial.host {
        #[cfg(feature = "quic")]
        let mut host = if trial.carrier == Carrier::Quic {
            runtime.host_quic(trial.address).await?
        } else {
            runtime.host(trial.address).await?
        };
        #[cfg(not(feature = "quic"))]
        let mut host = runtime.host(trial.address).await?;
        let invite = if trial.pair {
            let mut file = tempfile::Builder::new()
                .prefix("bench-invite-")
                .tempfile_in(state)?;
            writeln!(file, "{}", host.open_invitation()?.code())?;
            file.as_file().sync_all()?;
            Some(file)
        } else {
            None
        };
        println!(
            "LISTEN {} peer={}",
            host.local_addr(),
            hex(&runtime.peer_id())
        );
        if let Some(file) = &invite {
            println!("INVITATION_FILE {}", file.path().display());
        }
        io::stdout().flush()?;
        if trial.pair {
            let peer = host.accept().await.ok_or("pairing listener closed")?;
            assert_peer(&peer, trial.expected, Carrier::Tcp)?;
            complete(&peer, true).await?;
        }
        drop(invite);
        let peer = host.accept().await.ok_or("pinned listener closed")?;
        Ok((peer, Some(host)))
    } else {
        let client = runtime.client();
        if trial.pair {
            let invite = tokio::task::spawn_blocking(|| -> io::Result<String> {
                let mut invite = String::new();
                io::stdin().read_line(&mut invite)?;
                Ok(invite)
            })
            .await??;
            let peer = client.pair(trial.address, invite.trim()).await?;
            assert_peer(&peer, trial.expected, Carrier::Tcp)?;
            complete(&peer, false).await?;
        }
        let policy = if trial.carrier == Carrier::Tcp {
            TransportPolicy::TcpOnly
        } else {
            TransportPolicy::QuicOnly
        };
        Ok((
            client
                .connect_with_policy(trial.address, trial.expected, policy)
                .await?,
            None,
        ))
    }
}

fn assert_peer(peer: &ConnectedPeer, expected: PeerId, carrier: Carrier) -> Result {
    if peer.peer_id() != expected || peer.control_route().carrier != carrier {
        return Err("authenticated identity or session carrier differs from expectation".into());
    }
    Ok(())
}

async fn complete(peer: &ConnectedPeer, host: bool) -> Result {
    if host {
        let Some(Event::Call(done)) = peer.next_event().await else {
            return Err("missing trial completion".into());
        };
        if done.payload() != DONE {
            return Err("unexpected trial completion".into());
        }
        done.reply(DONE.to_vec()).await?;
        peer.wait_closed().await;
    } else {
        if peer.call(DONE.to_vec()).await? != DONE {
            return Err("wrong completion reply".into());
        }
        peer.close();
        peer.wait_closed().await;
    }
    Ok(())
}

async fn measure(
    peer: &ConnectedPeer,
    trial: &Trial,
    total_bytes: usize,
    prepared: Vec<Payload>,
) -> Result {
    #[cfg(feature = "quic")]
    let udp = peer.quic_udp_report();
    #[cfg(feature = "quic")]
    let queue_before = udp.and_then(|report| udp_queue::sample(report.inode));
    let bytes = total_bytes / trial.pipes;
    let mut pipes = Vec::with_capacity(trial.pipes);
    for (lane, payload) in prepared.into_iter().enumerate() {
        let name = format!("direct-one-{lane}");
        let pipe = if trial.host {
            let Some(Event::Pipe(offer)) = peer.next_event().await else {
                return Err("missing benchmark pipe".into());
            };
            if offer.name() != name {
                return Err("unexpected benchmark pipe".into());
            }
            offer.accept().await?
        } else {
            peer.open_pipe(&name).await?
        };
        if pipe.carrier() != trial.carrier {
            return Err("pipe carrier differs from expectation".into());
        }
        pipes.push((pipe, payload));
    }
    #[cfg(feature = "quic")]
    let receive_before = peer.quic_udp_receive_stats();
    let start = Instant::now();
    let mut jobs = JoinSet::new();
    let send = trial.send;
    let read_mode = trial.read_mode;
    for (lane, (pipe, payload)) in pipes.into_iter().enumerate() {
        jobs.spawn(async move {
            let lane_start = Instant::now();
            let reads = transfer(pipe, &payload, bytes, send, read_mode).await?;
            Ok::<_, Box<dyn Error + Send + Sync>>((
                lane,
                payload.digest,
                lane_start.elapsed(),
                reads,
            ))
        });
    }
    let mut receipts = Vec::with_capacity(trial.pipes);
    while let Some(result) = jobs.join_next().await {
        receipts.push(result??);
    }
    let seconds = start.elapsed().as_secs_f64();
    #[cfg(feature = "quic")]
    let receive_after = peer.quic_udp_receive_stats();
    #[cfg(feature = "quic")]
    let queue_after = udp.and_then(|report| udp_queue::sample(report.inode));
    receipts.sort_unstable_by_key(|(lane, ..)| *lane);
    for (lane, digest, elapsed, reads) in receipts {
        println!(
            "VERIFIED lane={lane} sha256={} seconds={:.6} read_mode={} payload_reads={reads} avg_payload_read_bytes={:?}",
            hex(&digest),
            elapsed.as_secs_f64(),
            read_mode.name(),
            (reads != 0).then(|| bytes / reads),
        );
    }
    println!(
        "{} carrier={:?} path={:?} pipes={} bytes={total_bytes} seconds={seconds:.6} mib_per_second={:.3}",
        if trial.send { "SENT" } else { "RECEIVED" },
        trial.carrier,
        peer.path_kind(),
        trial.pipes,
        f64::from(trial.payload_mib) / seconds
    );
    #[cfg(feature = "quic")]
    if let (Some(udp), Some(stats)) = (udp, peer.quic_stats()) {
        println!(
            "QUIC udp={:?} fallback_errno={:?} fd_inode={:?} receive_buffer={:?} send_buffer={:?} rtt_us={} cwnd={} mtu={} sent={} lost={} rx_ios={} tx_ios={} ios_scope=quinn_connection",
            udp.backend,
            udp.fallback_errno,
            udp.inode,
            udp.receive,
            udp.send,
            stats.path.rtt.as_micros(),
            stats.path.cwnd,
            stats.path.current_mtu,
            stats.path.sent_packets,
            stats.path.lost_packets,
            stats.udp_rx.ios,
            stats.udp_tx.ios
        );
        udp_queue::report(queue_before, queue_after, receive_before, receive_after);
    }
    Ok(())
}

fn prepare_payload(lane: usize, blocks: usize) -> Payload {
    let mut state = 12_877 + u32::try_from(lane).expect("benchmark has at most four lanes");
    let mut block = Vec::with_capacity(BLOCK);
    for _ in 0..BLOCK / 4 {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        block.extend_from_slice(&state.to_le_bytes());
    }
    let mut hasher = Sha256::new();
    for _ in 0..blocks {
        hasher.update(&block);
    }
    Payload {
        block,
        digest: hasher.finalize().into(),
    }
}

async fn transfer(
    pipe: Pipe,
    payload: &Payload,
    bytes: usize,
    send: bool,
    read_mode: ReadMode,
) -> Result<usize> {
    let (mut rx, mut tx) = pipe.split();
    let digest = &payload.digest;
    let reads = if send {
        if rx.read_chunk().await?.as_deref() != Some(b"R") {
            return Err("missing receiver readiness".into());
        }
        for _ in 0..bytes / BLOCK {
            tx.write_all(&payload.block).await?;
        }
        tx.finish().await?;
        let mut receipt = Vec::with_capacity(digest.len());
        while let Some(chunk) = rx.read_chunk().await? {
            if receipt.len() + chunk.len() > digest.len() {
                return Err("oversized digest receipt".into());
            }
            receipt.extend(chunk);
        }
        if receipt.as_slice() != digest.as_slice() {
            return Err("incorrect digest receipt".into());
        }
        0
    } else {
        let mut buffer = match read_mode {
            ReadMode::Chunk => Vec::new(),
            ReadMode::Into64 => vec![0; 64 * 1024],
            ReadMode::Into128 => vec![0; 128 * 1024],
        };
        let mut received = 0;
        let mut reads = 0;
        let mut hasher = Sha256::new();
        tx.write_all(b"R").await?;
        loop {
            let chunk;
            let payload: &[u8] = if matches!(read_mode, ReadMode::Chunk) {
                chunk = rx.read_chunk().await?;
                let Some(payload) = chunk.as_deref() else {
                    break;
                };
                payload
            } else {
                let size = rx.read_into(&mut buffer).await?;
                if size == 0 {
                    break;
                }
                &buffer[..size]
            };
            received += payload.len();
            if received > bytes {
                return Err("oversized payload".into());
            }
            reads += 1;
            hasher.update(payload);
        }
        if received != bytes || hasher.finalize().as_slice() != digest {
            return Err("payload length or SHA-256 mismatch".into());
        }
        tx.write_all(digest).await?;
        tx.finish().await?;
        reads
    };
    Ok(reads)
}
