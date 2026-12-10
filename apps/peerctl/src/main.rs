//! Command-line client for an existing local peer daemon.
use std::{
    env,
    fs::File,
    io::{self, BufRead, Read, Write},
    net::SocketAddr,
    path::PathBuf,
};

use peer_connectiond::{
    DirectRequest, DiscoverRequest, Invitation, PIPE_LIMIT, PairRequest, PeerId, valid_code,
};
use peer_ipc::{Client, Command, Response, write_private_new};
use serde_json::json;
use zeroize::Zeroizing;

const USAGE: &str = "usage: peerctl (--state-dir DIR | --profile kindle) COMMAND
  probe | status | discover [IP:PORT] | diagnostics | shutdown
  invite --output NEW_FILE
  pair IP:PORT | pair --invite FILE    (reads the short code from stdin)
  connect PEER_ID | direct PEER_ID [--wifi] | disconnect PEER_ID | unpair PEER_ID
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
            (Some("discover"), []) => (
                Command::Discover,
                encode(&DiscoverRequest { target: None })?,
            ),
            (Some("discover"), [target]) => (
                Command::Discover,
                encode(&DiscoverRequest {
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
                if path.exists() {
                    return Err("invitation output must be a new file");
                }
                invitation = Some(path);
                (Command::Invite, Vec::new())
            }
            (Some("pair"), [endpoint]) => (
                Command::Pair,
                pair_body(
                    endpoint
                        .to_str()
                        .and_then(|s| s.parse().ok())
                        .ok_or("invalid TCP address")?,
                )?,
            ),
            (Some("pair"), [flag, path]) if flag == "--invite" => {
                let file = File::open(path).map_err(|_| "cannot open invitation")?;
                let bytes = Zeroizing::new(read_limited(file, 4096, "cannot read invitation")?);
                let invite: Invitation =
                    serde_json::from_slice(&bytes).map_err(|_| "invalid invitation")?;
                (Command::Pair, pair_body(invite.tcp)?)
            }
            (Some("connect"), [peer]) => (Command::Connect, encode(&parse_peer(peer)?)?),
            (Some("direct"), [peer]) => (
                Command::Direct,
                encode(&DirectRequest {
                    peer_id: parse_peer(peer)?,
                    wifi: false,
                })?,
            ),
            (Some("direct"), [peer, flag]) if flag == "--wifi" => (
                Command::Direct,
                encode(&DirectRequest {
                    peer_id: parse_peer(peer)?,
                    wifi: true,
                })?,
            ),
            (Some("pipe"), [peer, name]) => {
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
                (Command::Pipe, body)
            }
            (Some("disconnect"), [peer]) => (Command::Disconnect, encode(&parse_peer(peer)?)?),
            (Some("unpair"), [peer]) => (Command::Unpair, encode(&parse_peer(peer)?)?),
            (Some("diagnostics"), []) => (Command::Diagnostics, Vec::new()),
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
            .map_err(|_| "cannot load daemon credentials")?;
        let reply = client
            .call(self.command, &self.body)
            .await
            .map_err(|_| "daemon IPC request failed")?;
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

fn pair_body(endpoint: SocketAddr) -> Result<Vec<u8>, &'static str> {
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
    let request = PairRequest {
        endpoint,
        code: code.to_owned(),
    };
    encode(&request)
}

fn daemon_failure(error: &str) -> &'static str {
    match error {
        "invalid_request" => "invalid request",
        "unsupported" => "operation unsupported",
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
