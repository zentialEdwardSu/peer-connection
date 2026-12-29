//! Exercise the two Classic roles independently of BLE and the native BLE DLL.
use super::{
    Arc, BleRole, Connection, Instant, LINK, Mutex, Path, PeerRuntime, PeerSdk, Result,
    RfcommProvider, RfcommService, SpakeInvitation, WAIT, WindowsKeyProtection, WindowsRfcomm, io,
    private_file, verify,
};
use super::{cut::Probe, radio::Radio};
use peer_platform::bluetooth::{BluetoothPairingMode, RfcommEndpoint};
use peer_runtime::{DiscoverySources, PeerId, SessionPaths};
use std::io::Read;

const SERVICE: RfcommService = 0x194dfb29_3674_4556_a5f8_fe276b76860c_u128.to_be_bytes();
const CLASSIC: DiscoverySources = DiscoverySources {
    udp: false,
    ble: false,
    classic: true,
};

fn invitation() -> Result<SpakeInvitation> {
    // The harness forwards this from the Android test app's private file over
    // stdin, never via arguments or the environment.
    let mut digits = [0u8; 6];
    let input = io::stdin().read_exact(&mut digits);
    let result = input.and_then(|()| {
        let pin = std::str::from_utf8(&digits).map_err(io::Error::other)?;
        SpakeInvitation::new(pin, WAIT).map_err(io::Error::other)
    });
    digits.fill(0);
    Ok(result?)
}

pub(super) async fn run(directory: &Path, listen: bool) -> Result {
    let mut expected = None;
    for round in 1..=2 {
        println!("ROUND {round}/2");
        let runtime = PeerRuntime::open_protected(directory, &WindowsKeyProtection)?;
        let peers = runtime.paired_peers();
        if !peers.iter().map(|p| p.0).eq(expected) {
            return Err("use a new private state directory for each Classic test".into());
        }
        let radio = Arc::new(WindowsRfcomm::default());
        let paths = SessionPaths::default().with_bluetooth(radio.clone(), SERVICE, None);
        let sdk = PeerSdk::bluetooth(runtime.with_session_paths(paths), radio.clone());
        let started = Instant::now();
        let connection = if listen {
            let host = sdk.publish_classic().await?;
            let _secret = if expected.is_none() {
                let code = host.open_invitation()?;
                Some(private_file(directory, "invite", code.code().as_bytes())?)
            } else {
                None
            };
            println!("CLASSIC listener=ready");
            sdk.accept_classic(host).await?
        } else {
            dial(sdk, &radio, expected).await?
        };
        let peer = connection.peer_id();
        verify(connection, expected, started, None, false).await?;
        expected = Some(peer);
    }
    Ok(())
}

/// A caller-selected Classic address isolates RFCOMM interoperability from
/// OS discoverability. The address is never accepted as an application pin.
pub(super) async fn application(directory: &Path, mode: &str) -> Result {
    let radio = Radio::open(directory, BluetoothPairingMode::Application)?;
    let service = radio.provider.pairing_mode().default_service();
    let endpoint = RfcommEndpoint {
        address: radio.phone.ok_or("missing test peer")?,
        service,
    };
    let listen = mode == "app-classic-host";
    let mut expected = None;
    for round in 1..=2 {
        println!("ROUND {round}/2");
        radio.check("before").await?;
        let runtime = PeerRuntime::open_protected(directory, &WindowsKeyProtection)?;
        if !runtime.paired_peers().iter().map(|p| p.0).eq(expected) {
            return Err("expected a fresh test identity or the first round's pin".into());
        }
        let probe = (mode == "app-classic-recover").then(|| Probe::new(radio.provider, round == 2));
        let provider: Arc<dyn RfcommProvider> = match probe.as_ref() {
            Some(p) => Arc::new(p.clone()),
            None => Arc::new(radio.provider),
        };
        let paths = SessionPaths::default().bluetooth_only().with_bluetooth(
            provider.clone(),
            service,
            (!listen).then_some(endpoint),
        );
        let runtime = runtime.with_session_paths(paths);
        let started = Instant::now();
        let session = if listen {
            let sdk = PeerSdk::bluetooth(runtime, provider);
            let host = sdk.publish_classic().await?;
            let _secret = if expected.is_none() {
                let code = host.open_invitation()?;
                Some(private_file(directory, "invite", code.code().as_bytes())?)
            } else {
                None
            };
            println!("CLASSIC listener=ready");
            sdk.accept_classic(host).await?
        } else {
            println!("CLASSIC explicit_target=true resume={}", expected.is_some());
            let client = runtime.client();
            let peer = if let Some(pin) = expected {
                client.connect_bluetooth(&*provider, endpoint, pin).await?
            } else {
                let code = invitation()?;
                client
                    .pair_bluetooth(&*provider, endpoint, std::str::from_utf8(code.code()?)?)
                    .await?
            };
            println!("CLASSIC authenticated_ms={}", started.elapsed().as_millis());
            runtime.start_session(peer, None).await?
        };
        radio.check("connected").await?;
        let pin = session.peer_id();
        verify(
            session,
            expected,
            started,
            probe,
            mode == "app-classic-duplex",
        )
        .await?;
        radio.check("transferred").await?;
        expected = Some(pin);
        if round == 1 && !listen {
            // The Android test closes and reopens its SDK and SDP service between rounds.
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    }
    Ok(())
}

async fn dial(
    mut sdk: PeerSdk,
    radio: &WindowsRfcomm,
    expected: Option<PeerId>,
) -> Result<Connection> {
    if expected.is_none() {
        let secret = Mutex::new(Some(invitation()?));
        sdk = sdk.with_pairing(move |role, _, _| {
            if role != BleRole::Central {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            secret
                .lock()
                .map_err(|_| io::Error::other("test invitation"))?
                .take()
                .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
        });
    }
    let start = Instant::now();
    let mut discovery = sdk.discover_with_sources(CLASSIC).await?;
    println!("CLASSIC inquiry=started");
    loop {
        let row = discovery.next().await?;
        let Some(endpoint) = row.classic_endpoint() else {
            continue;
        };
        if endpoint.service != SERVICE || !radio.is_bonded(endpoint.address).await? {
            continue;
        }
        println!("CLASSIC service_found_ms={}", start.elapsed().as_millis());
        let connection = match expected {
            Some(peer) => sdk.connect_classic_pinned(row, peer).await?,
            None => sdk.connect_via(row, LINK).await?,
        };
        return Ok(connection);
    }
}
