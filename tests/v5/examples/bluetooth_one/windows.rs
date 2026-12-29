use std::{
    env,
    error::Error,
    fs,
    io::{self, Write},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use peer_platform::{
    BleDriver, BleRole,
    bluetooth::{BluetoothPairingMode, BoxBluetoothStream, RfcommProvider, RfcommService},
};
use peer_platform_windows::{
    WindowsKeyProtection, WindowsPairingDialog, WindowsPlatform, WindowsRfcomm,
};
use peer_runtime::{
    Carrier, Connection, DiscoveryEvent, Event, LinkSelection, PathKind, PeerRuntime, PeerSdk,
    Pipe, bootstrap::SpakeInvitation,
};
use tempfile::TempPath;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

mod classic;
mod cut;
mod radio;

pub(super) type Result<T = ()> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
const SERVICE: RfcommService = 0xf071acfa_53db_4c64_86fe_848743cd7b19_u128.to_be_bytes();
const LINK: LinkSelection = LinkSelection::exact(PathKind::Bluetooth, Carrier::Rfcomm);
const TEST_BYTES: u32 = 1024 * 1024;
const WAIT: Duration = Duration::from_secs(120);

pub(super) async fn run() -> Result {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [mode, directory] if matches!(mode.as_str(), "app-classic-dial" | "app-classic-recover" | "app-classic-duplex" | "app-classic-host") => {
            timeout(WAIT * 2, classic::application(Path::new(directory), mode)).await?
        }
        [mode, directory] if matches!(mode.as_str(), "classic-dial" | "classic-host") => {
            timeout(WAIT * 2, classic::run(Path::new(directory), mode == "classic-host")).await?
        }
        [mode, directory] if matches!(mode.as_str(), "native" | "native-duplex") => {
            fs::create_dir_all(directory)?;
            timeout(WAIT, native(Path::new(directory), mode == "native-duplex")).await?
        }
        [mode, dll] if mode == "probe" => {
            let platform = WindowsPlatform::load_for_ble_handoff(dll)?;
            let ble = platform.ble()?;
            println!("BLE roles={:?} dual={} confirmed_stop={}", ble.roles(),
                ble.supports_dual_discovery(), ble.supports_confirmed_stop());
            let listener = WindowsRfcomm::default().listen(SERVICE).await?;
            println!("RFCOMM listener=true local_endpoint={}", listener.endpoint().is_some());
            Ok(())
        }
        [mode, directory, dll, rest @ ..] if rest.len() <= 1 => {
            let (policy, mode) = mode.strip_prefix("app-")
                .map_or((BluetoothPairingMode::System, mode.as_str()), |kind| (BluetoothPairingMode::Application, kind));
            if !matches!(mode, "sdk" | "recover" | "duplex") {
                return Err("unknown SDK test mode".into());
            }
            let rounds = rest.first().map(|n| n.parse::<u8>()).transpose()?.unwrap_or(2);
            if !(1..=10).contains(&rounds) {
                return Err("expected 1 to 10 rounds".into());
            }
            let platform = WindowsPlatform::load_for_ble_handoff(dll)?;
            let radio = radio::Radio::open(Path::new(directory), policy)?;
            for index in 1..=rounds {
                println!("ROUND {index}/{rounds}");
                radio.check("before").await?;
                let probe = (mode == "recover").then(|| cut::Probe::new(radio.provider, index % 2 == 0));
                timeout(WAIT * 2, sdk(&platform, Path::new(directory), index > 1, probe, mode == "duplex", &radio)).await??;
                radio.check("closed").await?;
            }
            Ok(())
        }
        _ => Err("usage: bluetooth_one probe DLL | [app-]sdk|[app-]recover|[app-]duplex STATE DLL [ROUNDS] | native|native-duplex|classic-dial|classic-host STATE".into()),
    }
}

fn private_file(directory: &Path, label: &str, value: &[u8]) -> Result<TempPath> {
    let mut file = tempfile::Builder::new()
        .prefix(label)
        .tempfile_in(directory)?;
    file.write_all(value)?;
    file.flush()?;
    // NamedTempFile holds an exclusive Windows handle while it is open.
    let path = file.into_temp_path();
    println!("{label}_file={}", path.display());
    io::stdout().flush()?;
    Ok(path)
}

async fn sdk(
    platform: &WindowsPlatform,
    state: &Path,
    must_resume: bool,
    probe: Option<cut::Probe>,
    simultaneous: bool,
    radio: &radio::Radio,
) -> Result {
    let runtime = PeerRuntime::open_protected(state, &WindowsKeyProtection)?;
    let mut peers = runtime.paired_peers();
    if peers.len() > 1
        || must_resume && peers.len() != 1
        || radio.provider.pairing_mode() == BluetoothPairingMode::Application
            && !must_resume
            && !peers.is_empty()
    {
        return Err("expected one peer in a dedicated test state directory".into());
    }
    let expected = peers.pop().map(|p| p.0);
    let driver = platform.ble()?;
    if !driver.roles().contains(&BleRole::Peripheral) {
        return Err("Windows radio does not expose the BLE peripheral role".into());
    }
    let started = Instant::now();
    let provider: Arc<dyn RfcommProvider> = match &probe {
        Some(probe) => Arc::new(probe.clone()),
        None => Arc::new(radio.provider),
    };
    let mut sdk = PeerSdk::bluetooth(runtime, provider)
        .with_ble_factory(move || Ok(driver.clone()))
        .with_device_name("PC-BT-TEST")?
        .with_discovery_status(move |source, ready, message| {
            println!(
                "SOURCE {source} ready={ready} elapsed_ms={} {message}",
                started.elapsed().as_millis()
            );
        });
    let mut secret = None;
    if expected.is_none() {
        let invitation = SpakeInvitation::generate(WAIT)?;
        secret = Some(private_file(state, "invite", invitation.code()?)?);
        let once = Mutex::new(Some(invitation));
        sdk = sdk.with_pairing(move |role, _, _| {
            if role != BleRole::Peripheral {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            println!("GATT first pair");
            once.lock()
                .map_err(|_| io::Error::other("invitation unavailable"))?
                .take()
                .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
        });
    }
    let mut picker = sdk.discover().await?;
    println!(
        "MARKER {:04X} resume={}",
        picker.local_short_code().await?,
        expected.is_some()
    );
    io::stdout().flush()?;
    let remote = loop {
        if let DiscoveryEvent::Upsert(row) = picker.next_event().await?
            && row.incoming()
            && row.links() == [LINK]
            && row.possible_peer() == expected
        {
            break row;
        }
    };
    let incoming = Instant::now();
    println!("INCOMING elapsed_ms={}", started.elapsed().as_millis());
    let dialog =
        if expected.is_none() && radio.provider.pairing_mode() == BluetoothPairingMode::System {
            Some(WindowsPairingDialog::register(None, WAIT)?)
        } else {
            None
        };
    let session = picker.connect_via(remote, LINK).await?;
    drop(dialog);
    drop(secret);
    println!("HANDOFF incoming_ms={}", incoming.elapsed().as_millis());
    radio.check("connected").await?;
    verify(session, expected, started, probe, simultaneous).await?;
    radio.check("transferred").await
}

async fn verify(
    session: Connection,
    expected: Option<peer_runtime::PeerId>,
    started: Instant,
    probe: Option<cut::Probe>,
    simultaneous: bool,
) -> Result {
    if expected.is_some_and(|peer| session.peer_id() != peer)
        || session.info().path != PathKind::Bluetooth
        || session.control_route().carrier != Carrier::Rfcomm
    {
        session.shutdown().await?;
        return Err("unexpected authenticated route or peer".into());
    }
    println!(
        "CONNECTED carrier=RFCOMM total_ms={}",
        started.elapsed().as_millis()
    );
    let initial = session.control_route().identity;
    let result = sdk_transfer(&session, simultaneous).await;
    let final_route = session.control_route();
    session.shutdown().await?;
    result?;
    if final_route.carrier != Carrier::Rfcomm
        || initial.generation != 0
        || final_route.identity.generation != u64::from(probe.is_some())
    {
        return Err("unexpected RFCOMM generation after transfer".into());
    }
    println!("ROUTE generation={}", final_route.identity.generation);
    if let Some(probe) = probe {
        if !probe.reaccepted() {
            return Err("fault injection did not establish a replacement socket".into());
        }
        println!("RECOVERY_OK");
    }
    Ok(())
}

async fn sdk_transfer(session: &Connection, simultaneous: bool) -> Result {
    let Some(Event::Pipe(offer)) = session.next_event().await else {
        return Err("expected a test pipe".into());
    };
    if offer.name() != "bt-check-v1" {
        return Err("unexpected test pipe".into());
    }
    let pipe = offer.accept().await?;
    if pipe.carrier() != Carrier::Rfcomm {
        return Err("unexpected pipe carrier".into());
    }
    trial(&mut Stream::Sdk(Box::new(pipe)), simultaneous).await?;
    // Give the client time to consume the confirmed FIN before teardown.
    let since = Instant::now();
    let remote_closed = timeout(Duration::from_secs(5), session.wait_closed())
        .await
        .is_ok();
    println!(
        "TEARDOWN remote_closed={remote_closed} elapsed_ms={}",
        since.elapsed().as_millis()
    );
    Ok(())
}

async fn native(state: &Path, simultaneous: bool) -> Result {
    let listener = WindowsRfcomm::default().listen(SERVICE).await?;
    let address = listener.local_address().ok_or("no Classic radio address")?;
    let _file = private_file(state, "address", address.to_string().as_bytes())?;
    println!("RAW listener=ready");
    let connection = listener.accept().await?;
    trial(&mut Stream::Native(connection), simultaneous).await
}

enum Stream {
    Sdk(Box<Pipe>),
    Native(BoxBluetoothStream),
}

impl Stream {
    async fn exact(&mut self, mut output: &mut [u8]) -> Result {
        match self {
            Self::Sdk(pipe) => {
                while !output.is_empty() {
                    let count = pipe.read_into(output).await?;
                    if count == 0 {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                    }
                    output = &mut output[count..];
                }
            }
            Self::Native(socket) => {
                socket.read_exact(output).await?;
            }
        }
        Ok(())
    }

    async fn write(&mut self, block: &[u8]) -> Result {
        match self {
            Self::Sdk(pipe) => pipe.write_all(block).await?,
            Self::Native(socket) => {
                socket.write_all(block).await?;
                socket.flush().await?;
            }
        }
        Ok(())
    }
}

fn payload(step: u32, bias: u32) -> Vec<u8> {
    (0..TEST_BYTES)
        .map(|i| u8::try_from((i * step + bias) % 251).expect("mod 251"))
        .collect()
}

fn report(direction: &str, elapsed: Duration) {
    let rate = f64::from(TEST_BYTES) * 8.0 / elapsed.as_secs_f64() / 1e6;
    println!(
        "VERIFIED {direction} bytes={TEST_BYTES} elapsed_ms={} goodput_mbps={rate:.3}",
        elapsed.as_millis()
    );
}

async fn together<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut T,
    input: &mut [u8],
    output: &[u8],
) -> io::Result<()> {
    let (mut read, mut write) = tokio::io::split(stream);
    tokio::try_join!(read.read_exact(input), async {
        write.write_all(output).await?;
        write.flush().await
    })?;
    Ok(())
}

async fn trial(stream: &mut Stream, simultaneous: bool) -> Result {
    let up = payload(31, 17);
    let down = payload(13, 53);
    let mut input = vec![0; up.len()];
    let start = Instant::now();
    if simultaneous {
        match stream {
            Stream::Sdk(pipe) => together(pipe, &mut input, &down).await?,
            Stream::Native(socket) => together(socket, &mut input, &down).await?,
        }
    } else {
        stream.exact(&mut input).await?;
    }
    let elapsed = start.elapsed();
    if up != input {
        return Err("Android payload mismatch".into());
    }
    let download = Instant::now();
    if !simultaneous {
        report("android_to_windows", elapsed);
        stream.write(&down).await?;
    }
    let mut reply = [0; 4];
    stream.exact(&mut reply).await?;
    if reply != *b"PASS" {
        return Err("Android verification failed".into());
    }
    if simultaneous {
        let elapsed = start.elapsed();
        let each = f64::from(TEST_BYTES) * 8.0 / elapsed.as_secs_f64() / 1e6;
        println!(
            "VERIFIED simultaneous bytes_each={TEST_BYTES} elapsed_ms={} per_direction_mbps={each:.3} aggregate_mbps={:.3}",
            elapsed.as_millis(),
            each * 2.0
        );
    } else {
        report("windows_to_android", download.elapsed());
    }
    if let Stream::Sdk(pipe) = stream
        && pipe.read_chunk().await?.is_some()
    {
        return Err("unexpected data after PASS".into());
    }
    stream.write(b"DONE").await?;
    if let Stream::Sdk(pipe) = stream {
        pipe.finish().await?;
    }
    println!("COMPLETE");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn native_trial_handles_fragmented_replies() {
        for simultaneous in [false, true] {
            let (server, mut client) = tokio::io::duplex(997);
            let task = tokio::spawn(async move {
                trial(&mut Stream::Native(Box::new(server)), simultaneous)
                    .await
                    .unwrap();
            });
            let mut reply = vec![0; TEST_BYTES as usize];
            if simultaneous {
                together(&mut client, &mut reply, &payload(31, 17))
                    .await
                    .unwrap();
            } else {
                client.write_all(&payload(31, 17)).await.unwrap();
                client.read_exact(&mut reply).await.unwrap();
            }
            assert_eq!(reply, payload(13, 53));
            client.write_all(b"PA").await.unwrap();
            client.write_all(b"SS").await.unwrap();
            let mut done = [0; 4];
            client.read_exact(&mut done).await.unwrap();
            assert_eq!(&done, b"DONE");
            task.await.unwrap();
        }
    }
}
