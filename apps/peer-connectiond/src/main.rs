//! Local owner of authenticated peer sessions and persistent trust.

mod platform;
mod session;
mod state;
mod wifi;

use std::{
    env,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use peer_connectiond::{
    DISCOVERY_PORT, DiscoverRequest, Invitation, PairRequest, PeerId, valid_code,
};
use peer_ipc::{Command, Request, Response, Server, ensure_private_dir};
use peer_runtime::{Carrier, Error, Host, PeerRuntime};
use serde::{Serialize, de::DeserializeOwned};
use tokio::{sync::watch, task::JoinSet, time::timeout};

use state::{App, Operation, Outcome, valid_endpoint, wait_closed};

#[derive(Clone, Copy, Serialize)]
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
}

const USAGE: &str = "usage: peer-connectiond [--profile default|kindle] [--state-dir DIR] [--tcp-listen IP:PORT] [--discovery-listen IP:PORT] [--tcp-only]";

impl Options {
    fn parse(mut args: impl Iterator<Item = std::ffi::OsString>) -> Result<Self, &'static str> {
        let mut profile = platform::Profile::Default;
        let mut state_dir = None;
        let mut tcp: SocketAddr = "127.0.0.1:0".parse().expect("default TCP address");
        let mut discovery = None;
        let mut tcp_only = false;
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
                    tcp = args
                        .next()
                        .and_then(|value| value.to_str()?.parse().ok())
                        .ok_or(USAGE)?;
                }
                Some("--discovery-listen") => {
                    discovery = Some(
                        args.next()
                            .and_then(|value| value.to_str()?.parse().ok())
                            .ok_or(USAGE)?,
                    );
                }
                Some("--tcp-only") => tcp_only = true,
                _ => return Err(USAGE),
            }
        }
        if !valid_endpoint(SocketAddr::new(tcp.ip(), 1)) {
            return Err("TCP listen address must be a specific unicast address");
        }
        Ok(Self {
            profile,
            state_dir: state_dir
                .or_else(|| {
                    (cfg!(target_os = "linux") && profile.compact())
                        .then(|| peer_connectiond::KINDLE_STATE_DIR.into())
                })
                .ok_or(USAGE)?,
            tcp,
            discovery: discovery.unwrap_or_else(|| {
                if tcp.is_ipv4() && !tcp.ip().is_loopback() {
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
    wireless_direct: bool,
}

#[derive(Serialize)]
struct IdentityResponse {
    peer_id: PeerId,
}

#[derive(Serialize)]
struct DirectResponse {
    peer_id: PeerId,
    carrier: &'static str,
    wireless_direct: &'static str,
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
    }
}

async fn pair(app: &Arc<App>, body: &[u8]) -> Result<Vec<u8>, Failure> {
    let request: PairRequest = parse(body)?;
    if !valid_code(&request.code) || !valid_endpoint(request.endpoint) {
        return Err(Failure::InvalidRequest);
    }
    let _mutation = app.mutations.try_lock().map_err(|_| Failure::Capacity)?;
    let peer = app
        .runtime
        .client()
        .pair(request.endpoint, &request.code)
        .await?;
    let id = PeerId(peer.peer_id());
    app.start_session(peer.clone(), true, false)?;
    app.remember(id, request.endpoint)?;
    app.announce(&peer).await;
    response(&IdentityResponse { peer_id: id })
}

async fn connect_to(app: &Arc<App>, id: PeerId) -> Result<state::Session, Failure> {
    let endpoint = app.endpoint(id)?;
    let peer = app.runtime.client().connect(endpoint, id.0).await?;
    let session = app.start_session(peer, true, false)?;
    app.announce(&session.peer).await;
    Ok(session)
}

async fn direct(app: &Arc<App>, body: &[u8]) -> Result<Vec<u8>, Failure> {
    let request: peer_connectiond::DirectRequest = parse(body)?;
    let id = request.peer_id;
    if request.wifi {
        if !app.wifi.supported() {
            return Err(Failure::Unsupported);
        }
        // Keep the mutation lock available so disconnect/unpair can cancel the
        // wireless handshake while an OS network transition is pending.
        let session = app.session(id).ok_or(Failure::Disconnected)?;
        wifi::direct(app, &session.peer).await?;
        let installed = app.session(id).ok_or(Failure::Disconnected)?;
        let carrier = match installed.peer.control_route().carrier {
            Carrier::Quic => "quic",
            Carrier::Tcp => "tcp",
            Carrier::Gatt => return Err(Failure::Transport),
        };
        return response(&DirectResponse {
            peer_id: id,
            carrier,
            wireless_direct: "active",
        });
    }
    #[cfg(not(feature = "quic"))]
    {
        Err(Failure::Unsupported)
    }
    #[cfg(feature = "quic")]
    {
        if app.quic.is_none() {
            return Err(Failure::Unsupported);
        }
        let _mutation = app.mutations.try_lock().map_err(|_| Failure::Capacity)?;
        let session = match app.session(id) {
            Some(session) if session.outbound || session.peer.has_quic_path() => session,
            _ => connect_to(app, id).await?,
        };
        if !session.peer.has_quic_path() {
            session
                .peer
                .attach_quic()
                .await
                .map_err(|error| match error {
                    Error::Protocol("peer did not offer QUIC attachment") => Failure::Unsupported,
                    other => other.into(),
                })?;
        }
        response(&DirectResponse {
            peer_id: id,
            carrier: "quic",
            wireless_direct: if app.wifi.supported() {
                "available"
            } else {
                "unsupported"
            },
        })
    }
}

async fn dispatch(
    app: &Arc<App>,
    command: Command,
    body: &[u8],
    invite: Option<Result<Invitation, Failure>>,
) -> Result<Vec<u8>, Failure> {
    match command {
        Command::Probe => {
            no_body(body)?;
            response(&Probe {
                platform: app.platform.report().await,
                tcp: true,
                quic: app.quic.is_some(),
                wireless_direct: app.wifi.available().await,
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
            })
        }
        Command::Discover => {
            let data = if body.is_empty() {
                DiscoverRequest { target: None }
            } else {
                parse(body)?
            };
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
            let found = app
                .runtime
                .client()
                .discover(target, Duration::from_millis(350))
                .await?;
            response(&DiscoveryResponse {
                candidates: found
                    .into_iter()
                    .map(|candidate| Candidate {
                        endpoint: candidate.endpoint,
                    })
                    .collect(),
            })
        }
        Command::Invite => {
            no_body(body)?;
            response(&invite.ok_or(Failure::InvitationUnavailable)??)
        }
        Command::Pair => pair(app, body).await,
        Command::Connect => {
            let id = parse(body)?;
            let _mutation = app.mutations.try_lock().map_err(|_| Failure::Capacity)?;
            connect_to(app, id).await?;
            response(&IdentityResponse { peer_id: id })
        }
        Command::Direct => direct(app, body).await,
        Command::Pipe => app.transact(body).await,
        Command::Disconnect => {
            let id: PeerId = parse(body)?;
            let _mutation = app.mutations.try_lock().map_err(|_| Failure::Capacity)?;
            app.wifi.cancel(id.0);
            let peers = app.disconnect(id);
            wait_closed(&peers).await;
            response(&Changed {
                changed: !peers.is_empty(),
            })
        }
        Command::Unpair => {
            let id: PeerId = parse(body)?;
            let _mutation = app.mutations.try_lock().map_err(|_| Failure::Capacity)?;
            app.wifi.cancel(id.0);
            let changed = app.runtime.revoke(id.0).await?;
            let peers = app.disconnect(id);
            wait_closed(&peers).await;
            app.forget(id)?;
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
    let invite = if matches!(command, Command::Invite) && request.body.is_empty() {
        Some(
            host.open_invitation()
                .map(|invitation| Invitation {
                    peer_id: PeerId(app.runtime.peer_id()),
                    tcp: app.tcp,
                    code: invitation.code().to_owned(),
                })
                .map_err(Failure::from),
        )
    } else {
        None
    };
    requests.spawn(async move {
        let body = zeroize::Zeroizing::new(std::mem::take(&mut request.body));
        let result = dispatch(&app, command, &body, invite).await;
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

async fn run(options: Options) -> Result<(), &'static str> {
    ensure_private_dir(&options.state_dir).map_err(|_| "cannot secure state directory")?;
    let server = if options.profile.compact() {
        Server::bind_compact(&options.state_dir)
    } else {
        Server::bind(&options.state_dir)
    }
    .map_err(|_| "cannot bind private IPC socket")?;
    let directory = options.state_dir.join("runtime");
    ensure_private_dir(&directory).map_err(|_| "cannot secure runtime directory")?;
    let runtime = if options.profile.compact() {
        PeerRuntime::open_compact(&directory)
    } else {
        PeerRuntime::open(&directory)
    }
    .map_err(|_| "cannot open peer identity and pins")?;
    let mut host = bind_host(&runtime, &options).await?;
    let discovery = bind_discovery(&mut host, options.discovery).await?;
    #[cfg(feature = "quic")]
    let quic = host.quic_addr();
    #[cfg(not(feature = "quic"))]
    let quic = None;
    let wifi = wifi::State::from_env(&options.state_dir)
        .map_err(|_| "cannot open wireless configuration")?;
    let app = Arc::new(
        App::new(
            runtime,
            host.local_addr(),
            discovery,
            quic,
            &directory,
            wifi,
            platform::Platform::start(options.profile),
        )
        .map_err(|_| "cannot open daemon state")?,
    );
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
    let signal = stop_signal();
    tokio::pin!(signal);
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
                let result = app.start_session(peer, false, false);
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
    clients.shutdown().await;
    app.wifi.cancel_all();
    app.shutdown().await;
    let _ = timeout(Duration::from_secs(2), async {
        while requests.join_next().await.is_some() {}
    })
    .await;
    requests.shutdown().await;
    result
}

fn main() -> std::process::ExitCode {
    if env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--help" || arg == "-h")
    {
        println!("{USAGE}");
        return std::process::ExitCode::SUCCESS;
    }
    let result = match Options::parse(env::args_os().skip(1)) {
        Ok(options) => {
            let mut builder = tokio::runtime::Builder::new_current_thread();
            builder.enable_all();
            if options.profile.compact() {
                builder.max_blocking_threads(4);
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
