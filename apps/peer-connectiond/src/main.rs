//! Local owner of authenticated peer sessions and persistent trust.

#[cfg(windows)]
mod ble_bootstrap;
#[cfg(any(windows, target_os = "linux"))]
mod ble_diagnostic_options;
#[cfg(windows)]
mod ble_echo;
#[cfg(any(windows, target_os = "linux"))]
mod ble_handoff;
#[cfg(target_os = "linux")]
mod ble_kindle;
mod hotspot;
#[cfg(target_os = "linux")]
mod kindle_lease;
mod local;
mod p2p;
mod platform;
mod session;
mod state;
mod tuning;

use std::{
    env,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use peer_connectiond::{
    DISCOVERY_PORT, DiscoverRequest, Invitation, PairRequest, PeerId, valid_code,
};
use peer_ipc::{Command, Request, Response, Server, ensure_private_dir};
use peer_runtime::{Error, Host, InvitationIssuer, PeerRuntime, TransportPolicy};
use serde::{Serialize, de::DeserializeOwned};
use tokio::{sync::watch, task::JoinSet, time::timeout};

use state::{App, Operation, Outcome, valid_endpoint, wait_closed};

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum Failure {
    InvalidRequest,
    Unsupported,
    UnknownPeer,
    UnknownEndpoint,
    Disconnected,
    Capacity,
    Storage,
    Timeout,
    Transport,
    Rejected,
    Authentication,
    InvitationUnavailable,
    GatewayUnavailable,
    GatewayPeerUnavailable,
    #[cfg(windows)]
    HotspotSettings,
    #[cfg(windows)]
    HotspotBind,
}

impl Failure {
    fn code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::Unsupported => "unsupported",
            Self::UnknownPeer => "unknown_peer",
            Self::UnknownEndpoint => "unknown_endpoint",
            Self::Disconnected => "disconnected",
            Self::Capacity => "capacity",
            Self::Storage => "storage",
            Self::Timeout => "timeout",
            Self::Transport => "transport",
            Self::Rejected => "rejected",
            Self::Authentication => "authentication",
            Self::InvitationUnavailable => "invitation_unavailable",
            Self::GatewayUnavailable => "gateway_unavailable",
            Self::GatewayPeerUnavailable => "gateway_peer_unavailable",
            #[cfg(windows)]
            Self::HotspotSettings => "hotspot_settings",
            #[cfg(windows)]
            Self::HotspotBind => "hotspot_bind",
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        match error {
            Error::Timeout => Self::Timeout,
            Error::InvitationUnavailable => Self::InvitationUnavailable,
            Error::UntrustedPeer => Self::UnknownPeer,
            Error::Disconnected => Self::Disconnected,
            Error::Rejected { .. } => Self::Rejected,
            Error::Security(_) => Self::Authentication,
            _ => Self::Transport,
        }
    }
}

fn outcome<T>(result: &Result<T, Failure>) -> Outcome {
    match result {
        Ok(_) => Outcome::Ok,
        Err(error) => Outcome::Error(*error),
    }
}

struct Options {
    profile: platform::Profile,
    state_dir: PathBuf,
    tcp: SocketAddr,
    discovery: SocketAddr,
    tcp_only: bool,
    interface: Option<IpAddr>,
    #[cfg(target_os = "linux")]
    kindle_group: Option<kindle_lease::GroupOptions>,
}

const USAGE: &str = "usage: peer-connectiond [--profile default|kindle] [--state-dir DIR] [--interface SOURCE_IP] [--tcp-listen IP:PORT] [--discovery-listen IP:PORT] [--tcp-only]";

impl Options {
    fn parse(mut args: impl Iterator<Item = std::ffi::OsString>) -> Result<Self, &'static str> {
        let mut profile = platform::Profile::Default;
        let mut state_dir = None;
        let mut tcp: Option<SocketAddr> = None;
        let mut interface: Option<IpAddr> = None;
        let mut discovery = None;
        let mut tcp_only = false;
        #[cfg(target_os = "linux")]
        let mut group = kindle_lease::GroupFlags::default();
        while let Some(flag) = args.next() {
            match flag.to_str() {
                Some("--profile") => {
                    profile = match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
                        Some("kindle") => platform::Profile::Kindle,
                        Some("default") => platform::Profile::Default,
                        _ => return Err(USAGE),
                    }
                }
                Some("--state-dir") => state_dir = Some(args.next().ok_or(USAGE)?.into()),
                Some("--tcp-listen") => {
                    tcp = Some(
                        args.next()
                            .and_then(|value| value.to_str()?.parse().ok())
                            .ok_or(USAGE)?,
                    );
                }
                Some("--interface") => {
                    interface = Some(
                        args.next()
                            .and_then(|v| v.to_str()?.parse().ok())
                            .ok_or(USAGE)?,
                    );
                }
                Some("--discovery-listen") => {
                    discovery = Some(
                        args.next()
                            .and_then(|value| value.to_str()?.parse().ok())
                            .ok_or(USAGE)?,
                    );
                }
                Some("--tcp-only") => tcp_only = true,
                #[cfg(target_os = "linux")]
                Some(
                    flag @ ("--kindle-group-owner"
                    | "--kindle-group-frequency"
                    | "--kindle-group-heartbeat"),
                ) => group.read_flag(flag, &mut args)?,
                _ => return Err(USAGE),
            }
        }
        #[cfg(target_os = "linux")]
        let kindle_group = group.finish(profile.compact() && interface.is_none())?;
        #[cfg(target_os = "linux")]
        let group_selected = kindle_group.is_some();
        #[cfg(not(target_os = "linux"))]
        let group_selected = false;
        let default_ip = if group_selected {
            Ipv4Addr::UNSPECIFIED
        } else {
            Ipv4Addr::LOCALHOST
        };
        let tcp = tcp.unwrap_or_else(|| SocketAddr::new(interface.unwrap_or(default_ip.into()), 0));
        if !(valid_endpoint(SocketAddr::new(tcp.ip(), 1))
            || group_selected && tcp.ip().is_unspecified())
            || interface.is_some_and(|ip| ip != tcp.ip())
            || group_selected
                && (!tcp.is_ipv4() || discovery.is_some_and(|addr: SocketAddr| !addr.is_ipv4()))
        {
            return Err("TCP listen address must be a specific unicast address");
        }
        Ok(Self {
            profile,
            interface,
            #[cfg(target_os = "linux")]
            kindle_group,
            state_dir: state_dir
                .or_else(|| {
                    (cfg!(target_os = "linux") && profile.compact())
                        .then(|| peer_connectiond::KINDLE_STATE_DIR.into())
                })
                .ok_or(USAGE)?,
            tcp,
            discovery: discovery.unwrap_or_else(|| {
                if interface.is_none() && tcp.is_ipv4() && !tcp.ip().is_loopback() {
                    SocketAddr::from((Ipv4Addr::UNSPECIFIED, DISCOVERY_PORT))
                } else {
                    let mut listener = tcp;
                    listener.set_port(DISCOVERY_PORT);
                    listener
                }
            }),
            tcp_only,
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn kindle_profile_uses_persistent_state_unless_overridden() {
    let options = Options::parse(["--profile", "kindle"].into_iter().map(Into::into)).unwrap();
    assert_eq!(options.state_dir, PathBuf::from("/pdata/peer-connection"));

    let options = Options::parse(
        ["--profile", "kindle", "--state-dir", "/tmp/custom-state"]
            .into_iter()
            .map(Into::into),
    )
    .unwrap();
    assert_eq!(options.state_dir, PathBuf::from("/tmp/custom-state"));
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, Failure> {
    serde_json::from_slice(body).map_err(|_| Failure::InvalidRequest)
}

fn response<T: Serialize>(data: &T) -> Result<Vec<u8>, Failure> {
    serde_json::to_vec(data).map_err(|_| Failure::Storage)
}

#[derive(Serialize)]
struct Probe {
    platform: serde_json::Value,
    tcp: bool,
    quic: bool,
    #[cfg(windows)]
    p2p_client: &'static str,
    local_interfaces: Option<Vec<local::Interface>>,
}

#[derive(Serialize)]
struct IdentityResponse {
    peer_id: PeerId,
}

#[derive(Serialize)]
struct DirectResponse {
    peer_id: PeerId,
    carrier: &'static str,
}

#[derive(Serialize)]
struct Status {
    platform: serde_json::Value,
    peer_id: PeerId,
    tcp: SocketAddr,
    discovery: SocketAddr,
    quic: Option<SocketAddr>,
    sessions: Vec<state::SessionStatus>,
    known_peers: Vec<state::KnownPeer>,
    local_interfaces: Option<Vec<local::Interface>>,
}

#[derive(Serialize)]
struct Candidate {
    endpoint: SocketAddr,
}

#[derive(Serialize)]
struct DiscoveryResponse {
    candidates: Vec<Candidate>,
}

#[derive(Serialize)]
struct Diagnostics {
    platform: serde_json::Value,
    events: Vec<state::Diagnostic>,
}

#[derive(Serialize)]
struct Changed {
    changed: bool,
}

fn no_body(body: &[u8]) -> Result<(), Failure> {
    if body.is_empty() {
        Ok(())
    } else {
        Err(Failure::InvalidRequest)
    }
}

fn operation(command: Command) -> Operation {
    match command {
        Command::Probe => Operation::Probe,
        Command::Status => Operation::Status,
        Command::Discover => Operation::Discover,
        Command::Invite => Operation::Invite,
        Command::Pair => Operation::Pair,
        Command::Connect => Operation::Connect,
        Command::Direct => Operation::Direct,
        Command::Pipe => Operation::Pipe,
        Command::Disconnect => Operation::Disconnect,
        Command::Unpair => Operation::Unpair,
        Command::Diagnostics => Operation::Diagnostics,
        Command::Shutdown => Operation::Shutdown,
        Command::HotspotStart | Command::HotspotStop | Command::HotspotStatus => Operation::Hotspot,
        Command::P2pList | Command::P2pJoin => Operation::P2p,
    }
}

async fn pair(app: &Arc<App>, body: &[u8]) -> Result<Vec<u8>, Failure> {
    let request: PairRequest = parse(body)?;
    if !valid_code(&request.code)
        || request
            .endpoint
            .is_some_and(|endpoint| !valid_endpoint(endpoint))
    {
        return Err(Failure::InvalidRequest);
    }
    let _mutation = app.mutations.try_lock().map_err(|_| Failure::Capacity)?;
    let (runtime, endpoint) = match request.endpoint {
        Some(endpoint) => (local::outbound(app, endpoint).await?, endpoint),
        None => local::gateway_host(app).await?,
    };
    let peer = runtime.client().pair(endpoint, &request.code).await?;
    let id = PeerId(peer.peer_id());
    let listener = app.runtime.matches_route(&peer).then_some(app.tcp);
    app.start_session(peer, true, &runtime, Some(endpoint), listener)?;
    app.remember(id, endpoint, None).await?;
    response(&IdentityResponse { peer_id: id })
}

fn policy(app: &App) -> TransportPolicy {
    if app.quic.is_some() {
        TransportPolicy::Auto
    } else {
        TransportPolicy::TcpOnly
    }
}

async fn connect_to(
    app: &Arc<App>,
    id: PeerId,
    gateway: bool,
    desired: TransportPolicy,
) -> Result<state::Session, Failure> {
    if !app.runtime.is_pinned(id.0) {
        return Err(Failure::UnknownPeer);
    }
    let signal = app.dial_signal(id)?;
    let mut cancel = signal.cancel.subscribe();
    tokio::select! {
        biased;
        _ = cancel.wait_for(|cancelled| *cancelled) => Err(Failure::Disconnected),
        session = async {
            let _active = signal.active.lock().await;
            connect_on_route(app, id, gateway, desired, &signal.cancel).await
        } => session,
    }
}

async fn connect_on_route(
    app: &Arc<App>,
    id: PeerId,
    gateway: bool,
    desired: TransportPolicy,
    cancel: &watch::Sender<bool>,
) -> Result<state::Session, Failure> {
    let eligible = |s: &state::Session| s.runtime.can_reuse(&s.peer, id.0, desired);
    let (runtime, endpoint) = if gateway {
        local::gateway_host(app).await?
    } else {
        let remembered = app.endpoint(id);
        let gateway_scope = match remembered {
            Ok(endpoint) => local::cached_route(app, endpoint).await?,
            Err(_) => None,
        };
        let required = gateway_scope
            .as_ref()
            .or(app.interface.map(|_| &app.runtime));
        let matches_scope = |session: &state::Session| {
            session.runtime.matches_route(&session.peer)
                && required.is_none_or(|scope| scope.matches_route(&session.peer))
        };
        if let Some(session) = app.matching_session(id, |s| eligible(s) && matches_scope(s)) {
            return Ok(session);
        }
        if let Some((scope, address)) = app
            .matching_session(id, matches_scope)
            .and_then(|s| s.dial_endpoint.map(|a| (s.runtime, a)))
        {
            (scope, address)
        } else {
            (
                gateway_scope.unwrap_or_else(|| app.runtime.clone()),
                remembered?,
            )
        }
    };
    if let Some(session) =
        app.matching_session(id, |s| runtime.matches_route(&s.peer) && eligible(s))
    {
        return Ok(session);
    }
    let peer = runtime
        .client()
        .connect_with_policy(endpoint, id.0, desired)
        .await?;
    let _publication = app.mutations.lock().await;
    if *cancel.borrow() {
        return Err(Failure::Disconnected);
    }
    if gateway {
        app.remember(id, endpoint, None).await?;
    }
    let listener = app.runtime.matches_route(&peer).then_some(app.tcp);
    app.start_session(peer, true, &runtime, Some(endpoint), listener)
}

async fn direct(app: &Arc<App>, body: &[u8]) -> Result<Vec<u8>, Failure> {
    let id: PeerId = parse(body)?;
    if app.quic.is_none() {
        return Err(Failure::Unsupported);
    }
    connect_to(app, id, false, TransportPolicy::QuicOnly).await?;
    response(&DirectResponse {
        peer_id: id,
        carrier: "quic",
    })
}

async fn discover(app: &Arc<App>, body: &[u8]) -> Result<Vec<u8>, Failure> {
    let data = if body.is_empty() {
        DiscoverRequest {
            target: None,
            gateway: false,
        }
    } else {
        parse(body)?
    };
    if data.gateway && data.target.is_some() {
        return Err(Failure::InvalidRequest);
    }
    let target = data.target.unwrap_or_else(|| {
        if app.discovery.is_ipv4() && !app.discovery.ip().is_loopback() {
            SocketAddr::from((Ipv4Addr::BROADCAST, app.discovery.port()))
        } else {
            app.discovery
        }
    });
    if target.port() == 0 || target.ip().is_multicast() || target.ip().is_unspecified() {
        return Err(Failure::InvalidRequest);
    }
    let found = if data.gateway {
        local::gateway_discovery(app).await?.1
    } else {
        app.runtime
            .client()
            .discover(target, Duration::from_millis(350))
            .await?
    };
    response(&DiscoveryResponse {
        candidates: found
            .into_iter()
            .map(|candidate| Candidate {
                endpoint: candidate.endpoint,
            })
            .collect(),
    })
}

async fn connect(app: &Arc<App>, body: &[u8]) -> Result<Vec<u8>, Failure> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Target {
        Known(PeerId),
        Gateway { gateway_peer: PeerId },
    }
    let (id, gateway) = match parse(body)? {
        Target::Known(id) => (id, false),
        Target::Gateway { gateway_peer } => (gateway_peer, true),
    };
    connect_to(app, id, gateway, policy(app)).await?;
    response(&IdentityResponse { peer_id: id })
}

async fn dispatch(
    app: &Arc<App>,
    command: Command,
    body: &[u8],
    issuer: Option<InvitationIssuer>,
) -> Result<Vec<u8>, Failure> {
    match command {
        Command::Probe => {
            no_body(body)?;
            response(&Probe {
                platform: app.platform.report().await,
                tcp: true,
                quic: app.quic.is_some(),
                #[cfg(windows)]
                p2p_client: if app.gc.is_some() {
                    "configured"
                } else {
                    "disabled"
                },
                local_interfaces: local::inventory().await.ok(),
            })
        }
        Command::Status => {
            no_body(body)?;
            response(&Status {
                platform: app.platform.report().await,
                peer_id: PeerId(app.runtime.peer_id()),
                tcp: app.tcp,
                discovery: app.discovery,
                quic: app.quic,
                sessions: app.session_status(),
                known_peers: app.known_peers(),
                local_interfaces: local::inventory().await.ok(),
            })
        }
        Command::Discover => discover(app, body).await,
        Command::Invite => {
            no_body(body)?;
            let (issuer, tcp) = app
                .hotspot
                .invitation()
                .await
                .or_else(|| issuer.map(|issuer| (issuer, app.tcp)))
                .ok_or(Failure::InvitationUnavailable)?;
            let invite = issuer.open_invitation()?;
            response(&Invitation {
                peer_id: PeerId(app.runtime.peer_id()),
                tcp,
                code: invite.code().to_owned(),
            })
        }
        Command::Pair => pair(app, body).await,
        Command::Connect => connect(app, body).await,
        Command::Direct => direct(app, body).await,
        Command::P2pList | Command::P2pJoin => p2p::command(app, command, body).await,
        Command::HotspotStart | Command::HotspotStop | Command::HotspotStatus => {
            no_body(body)?;
            app.hotspot.command(app, command).await
        }
        Command::Pipe => app.transact(body).await,
        Command::Disconnect => {
            let id: PeerId = parse(body)?;
            let (peers, cancelled) = {
                let _mutation = app.mutations.try_lock().map_err(|_| Failure::Capacity)?;
                app.disconnect(id)
            };
            wait_closed(&peers).await;
            response(&Changed {
                changed: cancelled || !peers.is_empty(),
            })
        }
        Command::Unpair => {
            let id: PeerId = parse(body)?;
            let (changed, peers) = {
                let _mutation = app.mutations.try_lock().map_err(|_| Failure::Capacity)?;
                p2p::interrupt(app, Some(id));
                let changed = app.runtime.revoke(id.0).await?;
                let (peers, _) = app.disconnect(id);
                app.forget(id).await?;
                (changed, peers)
            };
            wait_closed(&peers).await;
            response(&Changed { changed })
        }
        Command::Diagnostics => {
            no_body(body)?;
            response(&Diagnostics {
                platform: app.platform.report().await,
                events: app.diagnostics(),
            })
        }
        Command::Shutdown => {
            no_body(body)?;
            app.begin_shutdown();
            response(&Changed { changed: true })
        }
    }
}

async fn bind_host(runtime: &PeerRuntime, options: &Options) -> Result<Host, &'static str> {
    if !options.tcp_only {
        #[cfg(feature = "quic")]
        return runtime
            .host_quic(options.tcp)
            .await
            .map_err(|_| "unable to bind TCP and QUIC listeners");
    }
    runtime
        .host(options.tcp)
        .await
        .map_err(|_| "unable to bind TCP listener")
}

enum Work {
    Handle(Request),
    ListenerFailed,
    Finished,
}

/// Resolve after the operating system requests a graceful exit.
async fn stop_signal() {
    #[cfg(unix)]
    if let Ok(mut terminate) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn submit_request(
    host: &Host,
    app: Arc<App>,
    stop: watch::Sender<bool>,
    mut request: Request,
    requests: &mut JoinSet<()>,
) {
    let command = request.command;
    let issuer = matches!(command, Command::Invite).then(|| host.invitation_issuer());
    requests.spawn(async move {
        let body = zeroize::Zeroizing::new(std::mem::take(&mut request.body));
        let result = dispatch(&app, command, &body, issuer).await;
        let shutdown = matches!(command, Command::Shutdown) && result.is_ok();
        app.note(operation(command), outcome(&result));
        let reply = match result {
            Ok(bytes) => Response::Ok(bytes),
            Err(error) => Response::Error(error.code().into()),
        };
        let _ = request.reply(reply).await;
        if shutdown {
            stop.send_replace(true);
        }
    });
}

fn open_runtime(options: &Options) -> Result<(PeerRuntime, std::path::PathBuf), &'static str> {
    let directory = options.state_dir.join("runtime");
    ensure_private_dir(&directory).map_err(|_| "cannot secure runtime directory")?;
    let runtime = if options.profile.compact() {
        PeerRuntime::open_compact(&directory)
    } else {
        PeerRuntime::open(&directory)
    }
    .map_err(|_| "cannot open peer identity and pins")?;
    let runtime = tuning::configure(runtime, options.profile.compact())?;
    let runtime = if let Some(source) = options.interface {
        let lease = local::lease(source).map_err(|_| "unable to select local interface address")?;
        runtime
            .on_local_interface(lease)
            .map_err(|_| "local interface lost")?
    } else {
        runtime
    };
    Ok((runtime, directory))
}

fn bind_ipc(options: &Options) -> Result<Server, &'static str> {
    ensure_private_dir(&options.state_dir).map_err(|_| "cannot secure state directory")?;
    if options.profile.compact() {
        Server::bind_compact(&options.state_dir)
    } else {
        Server::bind(&options.state_dir)
    }
    .map_err(|_| "cannot bind private IPC socket")
}

async fn run(options: Options) -> Result<(), &'static str> {
    #[cfg(target_os = "linux")]
    let mut options = options;
    let server = bind_ipc(&options)?;
    let (runtime, directory) = open_runtime(&options)?;
    let platform = platform::Platform::for_daemon(options.profile)
        .inspect_err(|error| eprintln!("Windows bridge configuration failed: {error}"))
        .map_err(|_| "cannot open the selected Windows bridge")?;
    #[cfg(windows)]
    let (runtime, options, _group_owner) = {
        let mut options = options;
        let (runtime, owner) = p2p::group_owner(runtime, &mut options, &platform).await?;
        (runtime, options, owner)
    };
    #[cfg(target_os = "linux")]
    let (runtime, group_lease) = kindle_lease::scope_runtime(runtime, &mut options).await?;
    let mut host = bind_host(&runtime, &options).await?;
    let discovery = bind_discovery(&mut host, options.discovery).await?;
    let mut app = App::new(
        runtime,
        host.local_addr(),
        discovery,
        #[cfg(feature = "quic")]
        host.quic_addr(),
        #[cfg(not(feature = "quic"))]
        None,
        &directory,
        platform,
    )
    .map_err(|_| "cannot open daemon state")?;
    app.interface = options.interface;
    let app = Arc::new(app);
    let (stop, mut stopping) = watch::channel(false);
    let mut clients = JoinSet::new();
    let mut requests = JoinSet::new();
    // Completed tasks retain their result until joined. Bound both sets even
    // while the IPC listener has a continuous backlog of ready clients.
    let task_limit = if options.profile.compact() {
        4
    } else {
        peer_ipc::MAX_ACTIVE
    };
    let mut signal = std::pin::pin!(stop_signal());
    let result = loop {
        let work = tokio::select! {
            biased;
            () = &mut signal => break Ok(()),
            _ = stopping.changed() => break Ok(()),
            job = clients.join_next(), if !clients.is_empty() && requests.len() < task_limit => match job {
                Some(Ok(Ok(request))) => Work::Handle(request),
                _ => Work::Finished,
            },
            _ = requests.join_next(), if !requests.is_empty() => Work::Finished,
            accepted = host.accept() => {
                let Some(peer) = accepted else { break Err("peer listener closed"); };
                let result = app.start_session(peer, false, &app.runtime, None, Some(app.tcp));
                app.note(Operation::Accept, outcome(&result));
                Work::Finished
            }
            pending = server.accept(), if clients.len() < task_limit => match pending {
                Ok(pending) => {
                    clients.spawn(async move { pending.request().await });
                    Work::Finished
                }
                Err(_) => Work::ListenerFailed,
            },
        };
        match work {
            Work::Finished => {}
            Work::ListenerFailed => break Err("private IPC listener closed"),
            Work::Handle(request) => {
                submit_request(
                    &host,
                    Arc::clone(&app),
                    stop.clone(),
                    request,
                    &mut requests,
                );
            }
        }
    };
    drop(server);
    drop(host);
    app.shutdown().await;
    clients.shutdown().await;
    let _ = timeout(Duration::from_secs(2), async {
        while requests.join_next().await.is_some() {}
    })
    .await;
    requests.shutdown().await;
    app.hotspot.shutdown().await;
    #[cfg(target_os = "linux")]
    {
        kindle_lease::finish_group(group_lease, result).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        result
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "kindle-lease-test")
    {
        return kindle_lease::command(env::args_os().skip(2));
    }
    #[cfg(any(windows, target_os = "linux"))]
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("ble-handoff")) {
        return ble_handoff::command(env::args_os().skip(2));
    }
    #[cfg(target_os = "linux")]
    if env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "ble-kindle-test")
    {
        return ble_kindle::command(env::args_os().skip(2));
    }
    #[cfg(windows)]
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("ble-bootstrap")) {
        return ble_bootstrap::command(env::args_os().skip(2));
    }
    #[cfg(windows)]
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("ble-echo")) {
        return ble_echo::command(env::args_os().skip(2));
    }
    #[cfg(target_os = "linux")]
    if env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "kindle-group")
    {
        return kindle_lease::legacy_command();
    }
    if env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--help" || arg == "-h")
    {
        println!("{USAGE}");
        #[cfg(any(windows, target_os = "linux"))]
        println!("{}", ble_handoff::USAGE);
        #[cfg(windows)]
        println!("{}", ble_echo::USAGE);
        #[cfg(windows)]
        println!("{}", ble_bootstrap::USAGE);
        #[cfg(target_os = "linux")]
        println!("{}", ble_kindle::USAGE);
        #[cfg(target_os = "linux")]
        println!("{}", kindle_lease::USAGE);
        #[cfg(target_os = "linux")]
        println!(
            "       peer-connectiond --profile kindle --kindle-group-owner IPv4 [--kindle-group-frequency same|auto|MHZ] [--kindle-group-heartbeat]"
        );
        #[cfg(target_os = "linux")]
        println!(
            "       peer-connectiond kindle-group OWNER_IPV4 [auto|same|GROUP_MHZ] [--heartbeat]"
        );
        return std::process::ExitCode::SUCCESS;
    }
    let result = match Options::parse(env::args_os().skip(1)) {
        Ok(options) => {
            let mut builder = tokio::runtime::Builder::new_multi_thread();
            builder.enable_all();
            if options.profile.compact() {
                builder.worker_threads(2).max_blocking_threads(4);
            }
            builder
                .build()
                .map_err(|_| "cannot start Tokio runtime")
                .and_then(|runtime| runtime.block_on(run(options)))
        }
        Err(error) => Err(error),
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("peer-connectiond: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn bind_discovery(host: &mut Host, address: SocketAddr) -> Result<SocketAddr, &'static str> {
    let bound = host
        .enable_discovery(address)
        .await
        .map_err(|_| "unable to bind discovery listener")?;
    if bound.ip().is_unspecified() {
        let mut public = host.local_addr();
        public.set_port(bound.port());
        Ok(public)
    } else {
        Ok(bound)
    }
}
