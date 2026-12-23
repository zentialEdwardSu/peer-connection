//! Command-line client for an existing local peer daemon.
use std::{
    env,
    fs::File,
    io::{self, BufRead, Read, Write},
    net::SocketAddr,
    path::PathBuf,
};

use peer_connectiond::{DiscoverRequest, Invitation, PIPE_LIMIT, PairRequest, PeerId, valid_code};
use peer_ipc::{Client, Command, Response, write_private_new};
use serde_json::json;
use zeroize::Zeroizing;

const USAGE: &str = "usage: peerctl (--state-dir DIR | --profile kindle) COMMAND
  probe | status | discover [IP:PORT | --gateway] | shutdown
  hotspot start | hotspot stop | hotspot status
  p2p list | p2p pair AEP PORT | p2p connect AEP PORT PEER_ID
  invite --output NEW_FILE
  pair IP:PORT | pair --gateway | pair --invite FILE    (reads the short code from stdin)
  connect PEER_ID [--gateway] | direct PEER_ID | disconnect PEER_ID | unpair PEER_ID
  pipe PEER_ID NAME                     (reads bytes from stdin, writes bytes to stdout)";

fn encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, &'static str> {
    serde_json::to_vec(value).map_err(|_| "cannot encode command")
}

fn read_limited(
    input: impl Read,
    limit: usize,
    error: &'static str,
) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    input
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| error)?;
    if bytes.len() > limit {
        return Err(error);
    }
    Ok(bytes)
}

struct Invocation {
    state_dir: PathBuf,
    command: Command,
    body: Zeroizing<Vec<u8>>,
    invitation: Option<PathBuf>,
}

fn state_directory(
    args: &mut impl Iterator<Item = std::ffi::OsString>,
) -> Result<PathBuf, &'static str> {
    Ok(
        match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
            Some("--state-dir") => args.next().ok_or(USAGE)?.into(),
            Some("--profile")
                if cfg!(target_os = "linux")
                    && args.next().as_deref() == Some("kindle".as_ref()) =>
            {
                PathBuf::from(peer_connectiond::KINDLE_STATE_DIR)
            }
            _ => return Err(USAGE),
        },
    )
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn kindle_profile_uses_persistent_state_and_accepts_explicit_paths() {
    let mut profile = ["--profile", "kindle", "probe"].into_iter().map(Into::into);
    assert_eq!(
        state_directory(&mut profile).unwrap(),
        PathBuf::from("/pdata/peer-connection")
    );
    assert_eq!(profile.next().unwrap(), "probe");

    let mut explicit = ["--state-dir", "/tmp/custom-state", "probe"]
        .into_iter()
        .map(Into::into);
    assert_eq!(
        state_directory(&mut explicit).unwrap(),
        PathBuf::from("/tmp/custom-state")
    );
    assert_eq!(explicit.next().unwrap(), "probe");
}

fn pipe_body(peer: &std::ffi::OsStr, name: &std::ffi::OsStr) -> Result<Vec<u8>, &'static str> {
    let peer = parse_peer(peer)?;
    let name = name
        .to_str()
        .filter(|s| !s.is_empty())
        .ok_or("invalid pipe name")?;
    let name_len = u8::try_from(name.len()).map_err(|_| "invalid pipe name")?;
    let data = Zeroizing::new(read_limited(
        io::stdin().lock(),
        PIPE_LIMIT,
        "pipe input exceeds quota or cannot be read",
    )?);
    let mut body = Vec::with_capacity(33 + name.len() + data.len());
    body.extend_from_slice(&peer.0);
    body.push(name_len);
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(&data);
    Ok(body)
}

fn p2p_command(args: &[std::ffi::OsString]) -> Result<(Command, Vec<u8>), &'static str> {
    Ok(match args {
        [action] if action == "list" => (Command::P2pList, Vec::new()),
        [action, aep, port] if action == "pair" => {
            let auth = peer_connectiond::P2pAuth::Pair(read_code()?);
            (Command::P2pJoin, join_body(aep, port, auth)?)
        }
        [action, aep, port, id] if action == "connect" => {
            let auth = peer_connectiond::P2pAuth::Connect(parse_peer(id)?);
            (Command::P2pJoin, join_body(aep, port, auth)?)
        }
        _ => return Err(USAGE),
    })
}

#[cfg(test)]
#[test]
fn p2p_selects_local_endpoint_and_requires_pinned_id_on_reconnect() {
    use peer_connectiond::{P2pAuth, P2pJoin};
    let id = "a5".repeat(32);
    let args = ["connect", "WiFiDirect#selected", "49152", id.as_str()].map(Into::into);
    let (command, body) = p2p_command(&args).unwrap();
    assert_eq!(command, Command::P2pJoin);
    assert_eq!(command.role(), peer_ipc::Role::Manage);
    let join: P2pJoin = serde_json::from_slice(&body).unwrap();
    assert_eq!(join.endpoint_id, "WiFiDirect#selected");
    assert_eq!(join.port.get(), 49152);
    assert!(matches!(&join.auth, P2pAuth::Connect(id) if id.0 == [0xa5; 32]));
}

impl Invocation {
    fn parse() -> Result<Self, &'static str> {
        let mut args = env::args_os().skip(1);
        let state_dir = state_directory(&mut args)?;
        let subcommand = args.next().ok_or(USAGE)?;
        let rest: Vec<_> = args.collect();
        let mut invitation = None;
        let (command, body) = match (subcommand.to_str(), rest.as_slice()) {
            (Some("probe"), []) => (Command::Probe, Vec::new()),
            (Some("status"), []) => (Command::Status, Vec::new()),
            (Some("p2p"), args) => p2p_command(args)?,
            (Some("hotspot"), [action]) => (
                match action.to_str() {
                    Some("start") => Command::HotspotStart,
                    Some("stop") => Command::HotspotStop,
                    Some("status") => Command::HotspotStatus,
                    _ => return Err(USAGE),
                },
                Vec::new(),
            ),
            (Some("discover"), []) => (Command::Discover, Vec::new()),
            (Some("discover"), [flag]) if flag == "--gateway" => (
                Command::Discover,
                encode(&DiscoverRequest {
                    target: None,
                    gateway: true,
                })?,
            ),
            (Some("discover"), [target]) => (
                Command::Discover,
                encode(&DiscoverRequest {
                    gateway: false,
                    target: Some(
                        target
                            .to_str()
                            .and_then(|s| s.parse().ok())
                            .ok_or("invalid discovery address")?,
                    ),
                })?,
            ),
            (Some("invite"), [flag, path]) if flag == "--output" => {
                let path = PathBuf::from(path);
                peer_ipc::check_private_output(&path)
                    .map_err(|_| "invitation output must be a new file in a writable directory")?;
                invitation = Some(path);
                (Command::Invite, Vec::new())
            }
            (Some("pair"), [flag]) if flag == "--gateway" => (Command::Pair, pair_body(None)?),
            (Some("pair"), [endpoint]) => (
                Command::Pair,
                pair_body(Some(
                    endpoint
                        .to_str()
                        .and_then(|s| s.parse().ok())
                        .ok_or("invalid TCP address")?,
                ))?,
            ),
            (Some("pair"), [flag, path]) if flag == "--invite" => {
                let file = File::open(path).map_err(|_| "cannot open invitation")?;
                let bytes = Zeroizing::new(read_limited(file, 4096, "cannot read invitation")?);
                let invite: Invitation =
                    serde_json::from_slice(&bytes).map_err(|_| "invalid invitation")?;
                (Command::Pair, pair_body(Some(invite.tcp))?)
            }
            (Some("connect"), [peer]) => (Command::Connect, encode(&parse_peer(peer)?)?),
            (Some("connect"), [peer, flag]) if flag == "--gateway" => (
                Command::Connect,
                encode(&json!({"gateway_peer": parse_peer(peer)?}))?,
            ),
            (Some("direct"), [peer]) => (Command::Direct, encode(&parse_peer(peer)?)?),
            (Some("pipe"), [peer, name]) => (Command::Pipe, pipe_body(peer, name)?),
            (Some("disconnect"), [peer]) => (Command::Disconnect, encode(&parse_peer(peer)?)?),
            (Some("unpair"), [peer]) => (Command::Unpair, encode(&parse_peer(peer)?)?),
            (Some("shutdown"), []) => (Command::Shutdown, Vec::new()),
            _ => return Err(USAGE),
        };
        Ok(Self {
            state_dir,
            command,
            body: Zeroizing::new(body),
            invitation,
        })
    }

    async fn run(self) -> Result<(), &'static str> {
        let client = Client::from_state_dir(&self.state_dir, self.command.role())
            .inspect_err(|error| eprintln!("IPC credentials {:?} ({error})", error.kind()))
            .map_err(|_| "cannot load daemon credentials")?;
        let reply = client
            .call(self.command, &self.body)
            .await
            .map_err(|error| {
                eprintln!("IPC {:?} ({error})", error.kind());
                "daemon IPC request failed"
            })?;
        let response = match reply {
            Response::Ok(bytes) => Zeroizing::new(bytes),
            Response::Error(error) => return Err(daemon_failure(&error)),
        };
        let mut stdout = io::stdout().lock();
        if let Some(path) = self.invitation {
            let invite: Invitation =
                serde_json::from_slice(&response).map_err(|_| "invalid daemon invitation")?;
            write_private_new(&path, &response)
                .map_err(|_| "cannot write a private invitation file")?;
            writeln!(
                stdout,
                "{}",
                json!({"peer_id": invite.peer_id, "tcp": invite.tcp})
            )
            .map_err(|_| "cannot write output")?;
        } else {
            stdout
                .write_all(&response)
                .map_err(|_| "cannot write output")?;
            if !matches!(self.command, Command::Pipe) {
                stdout.write_all(b"\n").map_err(|_| "cannot write output")?;
            }
        }
        stdout.flush().map_err(|_| "cannot write output")
    }
}

fn parse_peer(value: &std::ffi::OsStr) -> Result<PeerId, &'static str> {
    value.to_str().ok_or("invalid peer ID")?.parse()
}

fn join_body(
    aep: &std::ffi::OsStr,
    port: &std::ffi::OsStr,
    auth: peer_connectiond::P2pAuth,
) -> Result<Vec<u8>, &'static str> {
    encode(&peer_connectiond::P2pJoin {
        endpoint_id: aep
            .to_str()
            .ok_or("invalid association endpoint")?
            .to_owned(),
        port: port
            .to_str()
            .and_then(|s| s.parse().ok())
            .ok_or("invalid group host port")?,
        auth,
    })
}

fn read_code() -> Result<String, &'static str> {
    use std::io::IsTerminal;
    if io::stdin().is_terminal() {
        eprintln!("Enter the six-digit pairing code");
    }
    let mut input = Zeroizing::new(Vec::new());
    io::stdin()
        .lock()
        .take(9)
        .read_until(b'\n', &mut input)
        .map_err(|_| "cannot read six-digit pairing code from stdin")?;
    if input.len() > 8 {
        return Err("invalid pairing code");
    }
    let code = std::str::from_utf8(&input)
        .map_err(|_| "invalid pairing code")?
        .trim_end_matches(['\r', '\n']);
    if !valid_code(code) {
        return Err("invalid pairing code");
    }
    Ok(code.to_owned())
}

fn pair_body(endpoint: Option<SocketAddr>) -> Result<Vec<u8>, &'static str> {
    let request = PairRequest {
        endpoint,
        code: read_code()?,
    };
    encode(&request)
}

fn daemon_failure(error: &str) -> &'static str {
    match error {
        "invalid_request" => "invalid request",
        "unsupported" => "operation unsupported",
        "hotspot_settings" => {
            "Open Settings > Network & internet > Mobile hotspot (ms-settings:network-mobilehotspot), turn it on, then run hotspot start again."
        }
        "hotspot_bind" => {
            "Cannot bind V5 on the hotspot private interface. Check the adapter and UDP port 44195."
        }
        "gateway_unavailable" => "No active IPv4 gateway for the selected interface.",
        "gateway_peer_unavailable" => {
            "No single V5 host answered on the gateway. Start the peer hotspot listener and check UDP port 44195."
        }
        "unknown_peer" => "peer is not pinned",
        "unknown_endpoint" => "peer has no authenticated endpoint on record",
        "disconnected" => "peer is disconnected",
        "capacity" => "daemon quota exceeded",
        "storage" => "daemon storage failed",
        "timeout" => "operation timed out",
        "transport" => "peer transport failed",
        "rejected" => "peer rejected the operation",
        "authentication" => "peer authentication failed",
        "invitation_unavailable" => "invitation unavailable",
        _ => "daemon rejected the request",
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    if env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--help" || arg == "-h")
    {
        println!("{USAGE}");
        return std::process::ExitCode::SUCCESS;
    }
    let result = match Invocation::parse() {
        Ok(invocation) => invocation.run().await,
        Err(error) => Err(error),
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("peerctl: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
