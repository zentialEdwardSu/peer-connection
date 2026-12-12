//! Native Wi-Fi Direct first contact. The OS resolves the peer IP on the group link.
use crate::{App, Failure};
use peer_ipc::Command;
use std::sync::Arc;

#[cfg(windows)]
use peer_platform::{AttemptScope, ConnectionPolicy, WifiRole, WirelessPlan};
#[cfg(windows)]
use peer_platform_windows::{WindowsPlatform, WindowsWireless, WirelessPolicy};
#[cfg(windows)]
use std::{
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};

#[cfg(windows)]
pub(crate) struct ClientRadio {
    driver: Arc<WindowsWireless>,
    attempts: AttemptScope,
    // Keep the initialized bridge alive while accepting sessions.
    _platform: WindowsPlatform,
}

#[cfg(windows)]
struct SelectedGroup(WifiRole);
#[cfg(windows)]
impl WirelessPolicy for SelectedGroup {
    fn allow_uplink_change(&self, plan: &WirelessPlan) -> bool {
        plan.role == self.0
    }
    fn use_system_pairing(&self) -> bool {
        true
    }
}

#[cfg(windows)]
pub(crate) fn configured_radio() -> io::Result<Option<ClientRadio>> {
    if std::env::var("PEER_WFD_VERIFIED_ROLE").as_deref() != Ok("gc") {
        return Ok(None);
    }
    load_radio(WifiRole::P2pClient).map(Some)
}

#[cfg(windows)]
fn load_radio(role: WifiRole) -> io::Result<ClientRadio> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Wi-Fi Direct requires PEER_WFD_DLL and PEER_WFD_ADAPTER",
        )
    };
    let path = std::path::PathBuf::from(std::env::var_os("PEER_WFD_DLL").ok_or_else(invalid)?);
    if !path.is_absolute() {
        return Err(invalid());
    }
    let guid = std::env::var("PEER_WFD_ADAPTER")
        .map_err(|_| invalid())?
        .replace('-', "");
    if guid.len() != 32 || !guid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut adapter = [0; 16];
    for (i, b) in adapter.iter_mut().enumerate() {
        *b = u8::from_str_radix(&guid[2 * i..2 * i + 2], 16).map_err(|_| invalid())?;
    }
    let platform = WindowsPlatform::load(path)?;
    let driver = platform.wireless(adapter, [role], Arc::new(SelectedGroup(role)))?;
    Ok(ClientRadio {
        driver: Arc::new(driver),
        attempts: AttemptScope::default(),
        _platform: platform,
    })
}

#[cfg(windows)]
pub(crate) struct GroupOwner {
    credential_file: std::path::PathBuf,
    _radio: ClientRadio,
    runtime: peer_runtime::PeerRuntime,
}

#[cfg(windows)]
impl Drop for GroupOwner {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.credential_file);
        if let Some(lease) = self.runtime.wireless_lease() {
            let _ = lease.close();
        }
    }
}

#[cfg(windows)]
pub(crate) async fn group_owner(
    runtime: peer_runtime::PeerRuntime,
    options: &mut crate::Options,
) -> Result<(peer_runtime::PeerRuntime, Option<GroupOwner>), &'static str> {
    if std::env::var("PEER_WFD_VERIFIED_ROLE").as_deref() != Ok("go") {
        return Ok((runtime, None));
    }
    if options.interface.is_some()
        || !options.tcp.ip().is_loopback()
        || !options.discovery.ip().is_loopback()
    {
        return Err("the Windows group owner selects its own listener interface");
    }
    let radio =
        load_radio(WifiRole::P2pGo).map_err(|_| "cannot open the selected Windows GO adapter")?;
    let attempt = radio
        .attempts
        .begin(1, Instant::now() + Duration::from_secs(30))
        .map_err(|_| "cannot reserve Wi-Fi Direct adapter")?;
    let runtime = runtime
        .prepare_wireless(
            radio.driver.clone(),
            vec![WirelessPlan::new(WifiRole::P2pGo)],
            ConnectionPolicy {
                allow_uplink_change: false,
                allowed_roles: vec![WifiRole::P2pGo],
            },
            attempt,
        )
        .await
        .inspect_err(|error| eprintln!("Windows Wi-Fi Direct group preparation failed: {error}"))
        .map_err(|_| "cannot start Windows Wi-Fi Direct group")?;
    let lease = runtime.wireless_lease().ok_or("group lease unavailable")?;
    let credentials = lease.credentials().ok_or("group credentials unavailable")?;
    let credential_file = options.state_dir.join("group.wifi");
    let mut contents = zeroize::Zeroizing::new(Vec::new());
    contents.extend_from_slice(&credentials.ssid);
    contents.push(b'\n');
    contents.extend_from_slice(&credentials.passphrase);
    contents.push(b'\n');
    peer_ipc::write_private_new(&credential_file, &contents)
        .map_err(|_| "cannot create private group.wifi handoff")?;
    let source = lease.local_addr();
    options.interface = Some(source);
    options.tcp.set_ip(source);
    options.discovery.set_ip(source);
    Ok((
        runtime.clone(),
        Some(GroupOwner {
            credential_file,
            _radio: radio,
            runtime,
        }),
    ))
}

#[cfg(windows)]
pub(crate) async fn command(
    app: &Arc<App>,
    command: Command,
    body: &[u8],
) -> Result<Vec<u8>, Failure> {
    use peer_connectiond::{P2pAuth, P2pJoin, PeerId, valid_code};
    let radio = app.gc.as_ref().ok_or(Failure::Unsupported)?;
    let _guard = app.mutations.try_lock().map_err(|_| Failure::Capacity)?;
    let duration = if command == Command::P2pList { 12 } else { 75 };
    let attempt = radio
        .attempts
        .begin(1, Instant::now() + Duration::from_secs(duration))
        .map_err(|_| Failure::Capacity)?;
    if command == Command::P2pList {
        crate::no_body(body)?;
        let driver = radio.driver.clone();
        let devices = tokio::task::spawn_blocking(move || driver.discover_p2p(&attempt))
            .await
            .map_err(|_| Failure::Transport)?
            .map_err(|_| Failure::Transport)?;
        let views: Vec<_> = devices
            .into_iter()
            .map(|d| serde_json::json!({"name":d.name,"endpoint_id":d.endpoint}))
            .collect();
        return crate::response(&views);
    }
    let input: P2pJoin = crate::parse(body)?;
    if input.endpoint_id.is_empty()
        || input.endpoint_id.len() > 1024
        || input.endpoint_id.contains('\0')
    {
        return Err(Failure::InvalidRequest);
    }
    match &input.auth {
        P2pAuth::Pair(code) if !valid_code(code) => return Err(Failure::InvalidRequest),
        P2pAuth::Connect(id) if !app.runtime.is_pinned(id.0) => return Err(Failure::UnknownPeer),
        _ => {}
    }
    let mut plan = WirelessPlan::new(WifiRole::P2pClient);
    plan.target = Some(input.endpoint_id);
    let runtime = app
        .runtime
        .prepare_wireless(
            radio.driver.clone(),
            vec![plan],
            ConnectionPolicy {
                allow_uplink_change: false,
                allowed_roles: vec![WifiRole::P2pClient],
            },
            attempt,
        )
        .await
        .inspect_err(|error| {
            if let peer_runtime::Error::Io(error) = error {
                if let Some(status) = WindowsWireless::failure_status(error) {
                    if let Some((domain, value)) = status.native {
                        eprintln!(
                            "Windows Wi-Fi Direct join failed with status {}, native domain {domain}, value {value:#x}",
                            status.code
                        );
                    } else {
                        eprintln!("Windows Wi-Fi Direct join failed with status {}", status.code);
                    }
                } else if let Some(code) = error.raw_os_error() {
                    eprintln!("Windows Wi-Fi Direct join failed with OS error {code}");
                }
            }
        })?;
    let lease = runtime.wireless_lease().ok_or(Failure::Disconnected)?;
    let remote = lease.remote_addr().ok_or(Failure::UnknownEndpoint)?;
    let address = SocketAddr::new(remote, input.port.get());
    let client = runtime.client();
    let peer = match &input.auth {
        P2pAuth::Pair(code) => client.pair(address, code).await?,
        P2pAuth::Connect(id) => {
            client
                .connect_with_policy(address, id.0, crate::policy(app))
                .await?
        }
    };
    let id = PeerId(peer.peer_id());
    let session = app.start_session(peer, true, &runtime, Some(address), None)?;
    crate::response(
        &serde_json::json!({"peer_id":id,"path":session.peer.path_kind().as_str(),"interface_index":lease.interface_index(),"source":lease.local_addr(),"remote":address,"carrier":if session.peer.control_route().carrier == peer_runtime::Carrier::Quic { "quic" } else { "tcp" }}),
    )
}

#[cfg(not(windows))]
pub(crate) fn command(
    _: &Arc<App>,
    _: Command,
    _: &[u8],
) -> impl Future<Output = Result<Vec<u8>, Failure>> {
    std::future::ready(Err(Failure::Unsupported))
}
