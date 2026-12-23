//! Native Wi-Fi Direct first contact. The OS resolves the peer IP on the group link.
use crate::{App, Failure};
use peer_ipc::Command;
use std::sync::Arc;

#[cfg(any(windows, test))]
use peer_connectiond::PeerId;
#[cfg(any(windows, test))]
use peer_platform::{AttemptScope, WirelessAttempt};
#[cfg(windows)]
use peer_platform::{ConnectionPolicy, WifiRole, WirelessPlan};
#[cfg(windows)]
use peer_platform_windows::{WindowsPlatform, WindowsWireless, WirelessPolicy};
#[cfg(windows)]
use std::net::SocketAddr;
#[cfg(any(windows, test))]
use std::{
    io,
    sync::{Mutex, Weak},
    time::{Duration, Instant},
};
#[cfg(any(windows, test))]
use tokio::sync::watch;

#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
enum RequestKind {
    List,
    Join(Option<PeerId>),
}

#[cfg(any(windows, test))]
struct RadioRequest {
    kind: RequestKind,
    attempt: WirelessAttempt,
    cancelled: watch::Sender<bool>,
}

#[cfg(any(windows, test))]
#[derive(Default)]
struct RadioSlot {
    attempts: AttemptScope,
    active: Weak<RadioRequest>,
    closed: bool,
}

#[cfg(any(windows, test))]
#[derive(Default)]
struct RadioRequests(Mutex<RadioSlot>);

#[cfg(any(windows, test))]
impl RadioRequests {
    fn begin(&self, kind: RequestKind, duration: Duration) -> Result<Arc<RadioRequest>, Failure> {
        let mut slot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.closed {
            return Err(Failure::Disconnected);
        }
        if slot.active.upgrade().is_some() {
            return Err(Failure::Capacity);
        }
        let attempt = slot
            .attempts
            .begin(1, Instant::now() + duration)
            .map_err(|_| Failure::Capacity)?;
        let request = Arc::new(RadioRequest {
            kind,
            attempt,
            cancelled: watch::channel(false).0,
        });
        slot.active = Arc::downgrade(&request);
        Ok(request)
    }

    fn interrupt(&self, peer: Option<PeerId>) -> bool {
        let mut slot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if peer.is_none() {
            slot.closed = true;
        }
        let Some(request) = slot.active.upgrade() else {
            return false;
        };
        // A pairing request has no authenticated target until its handshake
        // completes, so a peer mutation also invalidates that pending join.
        let matches = match (request.kind, peer) {
            (_, None) | (RequestKind::Join(None), Some(_)) => true,
            (RequestKind::Join(Some(target)), Some(peer)) => target == peer,
            (RequestKind::List, Some(_)) => false,
        };
        matches
            && request.cancelled.send_if_modified(|cancelled| {
                let first = !*cancelled;
                request.attempt.cancel();
                *cancelled = true;
                first
            })
    }

    fn check(&self, request: &RadioRequest) -> Result<(), Failure> {
        let slot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = slot
            .active
            .upgrade()
            .is_some_and(|active| active.attempt.generation() == request.attempt.generation());
        if slot.closed || !current || *request.cancelled.borrow() {
            return Err(Failure::Disconnected);
        }
        request.attempt.check().map_err(|error| {
            if error.kind() == io::ErrorKind::TimedOut {
                Failure::Timeout
            } else {
                Failure::Disconnected
            }
        })
    }

    fn prepared<T>(
        &self,
        request: &RadioRequest,
        result: Result<T, peer_runtime::Error>,
    ) -> Result<T, Failure> {
        // The runtime cancels its attempt guard on a preparation failure.
        // The daemon's cancellation signal is independent of that cleanup.
        if *request.cancelled.borrow() {
            return Err(Failure::Disconnected);
        }
        let prepared = result?;
        self.check(request)?;
        Ok(prepared)
    }
}

pub(crate) fn interrupt(app: &App, peer: Option<peer_connectiond::PeerId>) -> bool {
    #[cfg(windows)]
    {
        app.gc
            .as_ref()
            .is_some_and(|radio| radio.requests.interrupt(peer))
    }
    #[cfg(not(windows))]
    {
        let _ = (app, peer);
        false
    }
}

#[cfg(windows)]
pub(crate) struct ClientRadio {
    driver: Arc<WindowsWireless>,
    requests: RadioRequests,
    // Keep the initialized bridge alive while accepting sessions.
    _platform: Arc<WindowsPlatform>,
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
pub(crate) fn configured_radio(
    platform: &crate::platform::Platform,
) -> io::Result<Option<ClientRadio>> {
    if std::env::var("PEER_WFD_VERIFIED_ROLE").as_deref() != Ok("gc") {
        return Ok(None);
    }
    load_radio(platform, WifiRole::P2pClient).map(Some)
}

#[cfg(windows)]
fn load_radio(platform: &crate::platform::Platform, role: WifiRole) -> io::Result<ClientRadio> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Wi-Fi Direct requires PEER_WFD_DLL and PEER_WFD_ADAPTER",
        )
    };
    let guid = std::env::var("PEER_WFD_ADAPTER").map_err(|_| invalid())?;
    let platform = platform.windows.as_ref().ok_or_else(invalid)?.clone();
    let driver = wireless_driver(&platform, &guid, role)?;
    Ok(ClientRadio {
        driver: Arc::new(driver),
        requests: RadioRequests::default(),
        _platform: platform,
    })
}

#[cfg(windows)]
pub(crate) fn wireless_driver(
    platform: &WindowsPlatform,
    guid: &str,
    role: WifiRole,
) -> io::Result<WindowsWireless> {
    platform.wireless(adapter_guid(guid)?, [role], Arc::new(SelectedGroup(role)))
}

#[cfg(windows)]
pub(crate) fn adapter_guid(guid: &str) -> io::Result<[u8; 16]> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Wi-Fi Direct adapter GUID",
        )
    };
    let guid = guid.trim_matches(['{', '}']).replace('-', "");
    if guid.len() != 32 || !guid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut adapter = [0; 16];
    for (i, b) in adapter.iter_mut().enumerate() {
        *b = u8::from_str_radix(&guid[2 * i..2 * i + 2], 16).map_err(|_| invalid())?;
    }
    Ok(adapter)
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
    platform: &crate::platform::Platform,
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
    let radio = load_radio(platform, WifiRole::P2pGo)
        .map_err(|_| "cannot open the selected Windows GO adapter")?;
    let attempt = AttemptScope::default()
        .begin(1, Instant::now() + Duration::from_secs(30))
        .map_err(|_| "cannot reserve Wi-Fi Direct adapter")?;
    let runtime = peer_runtime::bootstrap::production::prepare_group_owner(
        &runtime,
        radio.driver.clone(),
        attempt,
        None,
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
    let radio = app.gc.as_ref().ok_or(Failure::Unsupported)?;
    if command == Command::P2pList {
        crate::no_body(body)?;
        list(radio).await
    } else {
        join(app, radio, crate::parse(body)?).await
    }
}

#[cfg(windows)]
async fn list(radio: &ClientRadio) -> Result<Vec<u8>, Failure> {
    let request = radio
        .requests
        .begin(RequestKind::List, Duration::from_secs(12))?;
    let work = request.clone();
    let driver = radio.driver.clone();
    let devices = tokio::task::spawn_blocking(move || driver.discover_p2p(&work.attempt))
        .await
        .map_err(|_| Failure::Transport)?;
    radio.requests.check(&request)?;
    let devices = devices.map_err(|_| Failure::Transport)?;
    let views: Vec<_> = devices
        .into_iter()
        .map(|d| serde_json::json!({"name":d.name,"endpoint_id":d.endpoint}))
        .collect();
    crate::response(&views)
}

#[cfg(windows)]
async fn begin_join(
    app: &App,
    radio: &ClientRadio,
    input: &peer_connectiond::P2pJoin,
) -> Result<Arc<RadioRequest>, Failure> {
    use peer_connectiond::{P2pAuth, valid_code};
    if input.endpoint_id.is_empty()
        || input.endpoint_id.len() > 1024
        || input.endpoint_id.contains('\0')
    {
        return Err(Failure::InvalidRequest);
    }
    {
        let _publication = match &input.auth {
            P2pAuth::Connect(id) => Some(app.mutation(*id).await),
            P2pAuth::Pair(_) => None,
        };
        let target = match &input.auth {
            P2pAuth::Pair(code) if valid_code(code) => None,
            P2pAuth::Pair(_) => return Err(Failure::InvalidRequest),
            P2pAuth::Connect(id) if app.runtime.is_pinned(id.0) => Some(*id),
            P2pAuth::Connect(_) => return Err(Failure::UnknownPeer),
        };
        radio
            .requests
            .begin(RequestKind::Join(target), Duration::from_secs(75))
    }
}

#[cfg(windows)]
async fn join(
    app: &Arc<App>,
    radio: &ClientRadio,
    input: peer_connectiond::P2pJoin,
) -> Result<Vec<u8>, Failure> {
    use peer_connectiond::P2pAuth;
    let request = begin_join(app, radio, &input).await?;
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
            request.attempt.clone(),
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
        });
    let runtime = radio.requests.prepared(&request, runtime)?;
    let lease = runtime.wireless_lease().ok_or(Failure::Disconnected)?;
    let remote = lease.remote_addr().ok_or(Failure::UnknownEndpoint)?;
    let address = SocketAddr::new(remote, input.port.get());
    let client = runtime.client();
    let mut cancelled = request.cancelled.subscribe();
    let peer = tokio::select! {
        biased;
        _ = cancelled.wait_for(|cancelled| *cancelled) => return Err(Failure::Disconnected),
        result = tokio::time::timeout_at(request.attempt.deadline().into(), async {
            match &input.auth {
                P2pAuth::Pair(code) => client.pair(address, code).await,
                P2pAuth::Connect(id) => client
                    .connect_with_policy(address, id.0, crate::policy(app))
                    .await,
            }
        }) => result.map_err(|_| Failure::Timeout)??,
    };
    let id = PeerId(peer.peer_id());
    let _publication = app.mutation(id).await;
    let valid = radio.requests.check(&request).and_then(|()| {
        if matches!(input.auth, P2pAuth::Connect(expected) if expected != id)
            || !app.runtime.is_pinned(id.0)
        {
            return Err(Failure::UnknownPeer);
        }
        if !peer.is_live()
            || lease.is_lost()
            || !runtime.matches_route(&peer)
            || lease.remote_addr() != Some(remote)
        {
            return Err(Failure::Disconnected);
        }
        Ok(())
    });
    let session = match valid
        .and_then(|()| app.start_session(peer.clone(), true, &runtime, Some(address), None))
    {
        Ok(session) => session,
        Err(failure) => {
            peer.request_close();
            if matches!(input.auth, P2pAuth::Pair(_)) {
                runtime.rollback_pairing(&peer).await?;
            }
            return Err(failure);
        }
    };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn peer_mutation_cancels_an_unpublished_join_and_keeps_radio_reserved() {
        let slot = RadioRequests::default();
        let id = PeerId([1; 32]);
        let window = Duration::from_secs(30);
        let request = slot.begin(RequestKind::Join(Some(id)), window).unwrap();
        let mut cancelled = request.cancelled.subscribe();
        assert!(!slot.interrupt(Some(PeerId([2; 32]))));
        assert!(slot.check(&request).is_ok());
        let waiter = tokio::spawn(async move {
            cancelled.wait_for(|value| *value).await.unwrap();
        });
        assert!(slot.interrupt(Some(id)));
        waiter.await.unwrap();
        assert!(request.attempt.check().is_err());
        assert!(matches!(slot.check(&request), Err(Failure::Disconnected)));
        assert!(matches!(
            slot.begin(RequestKind::List, window),
            Err(Failure::Capacity)
        ));
        let old_attempt = request.attempt.clone();
        drop(request);
        let scan = slot.begin(RequestKind::List, window).unwrap();
        assert!(scan.attempt.generation() > old_attempt.generation());
        assert!(!slot.interrupt(Some(id)));
        assert!(slot.check(&scan).is_ok());
        assert!(slot.interrupt(None));
        assert!(matches!(slot.check(&scan), Err(Failure::Disconnected)));
        drop(scan);
        assert!(matches!(
            slot.begin(RequestKind::List, window),
            Err(Failure::Disconnected)
        ));
    }

    #[test]
    fn peer_mutation_invalidates_a_join_with_unauthenticated_identity() {
        let slot = RadioRequests::default();
        let request = slot
            .begin(RequestKind::Join(None), Duration::from_secs(30))
            .unwrap();
        assert!(slot.interrupt(Some(PeerId([3; 32]))));
        assert!(matches!(slot.check(&request), Err(Failure::Disconnected)));
    }

    #[test]
    fn preparation_cleanup_preserves_driver_failure_unless_join_was_interrupted() {
        let slot = RadioRequests::default();
        let id = PeerId([4; 32]);
        let request = slot
            .begin(RequestKind::Join(Some(id)), Duration::from_secs(30))
            .unwrap();
        request.attempt.cancel();
        let failed = || Err::<(), _>(peer_runtime::Error::Io(io::Error::other("driver failed")));
        assert!(matches!(
            slot.prepared(&request, failed()),
            Err(Failure::Transport)
        ));
        assert!(matches!(
            slot.prepared(&request, Err::<(), _>(peer_runtime::Error::Timeout)),
            Err(Failure::Timeout)
        ));
        assert!(slot.interrupt(Some(id)));
        assert!(matches!(
            slot.prepared(&request, failed()),
            Err(Failure::Disconnected)
        ));
    }
}
