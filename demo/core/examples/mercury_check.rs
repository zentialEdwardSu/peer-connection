use demo_core::{Command, Config, Session, Update};
use peer_runtime::{Carrier, ConnectedPeer, Event, PeerRuntime, TransportPolicy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env,
    error::Error,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, Read, Write},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::time::timeout;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const PDF: &[u8] = include_bytes!("../../protocol/book-v1/pdf.bin");
const WAIT: Duration = Duration::from_secs(180);
const TRANSFER: Duration = Duration::from_secs(600);
const MIB: u64 = 1_048_576;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Role {
    Host,
    Client,
}

fn check(condition: bool, reason: &str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::other(reason).into())
    }
}

fn private_dir(path: &Path) -> Result<()> {
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    // Never reuse any existing directory, identities, or previously saved files.
    builder.create(path)?;
    Ok(())
}

struct Fixture {
    path: PathBuf,
    size: u64,
    sha256: String,
}
impl Fixture {
    fn open(path: PathBuf) -> Result<Self> {
        let (size, sha256) = hash(&path)?;
        Ok(Self { path, size, sha256 })
    }
    fn name(&self) -> &str {
        self.path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap()
    }
}

fn hash(path: &Path) -> Result<(u64, String)> {
    let mut reader = File::open(path)?;
    let mut digest = Sha256::new();
    let mut length = 0u64;
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
        length += n as u64;
    }
    Ok((length, hex::encode(digest.finalize())))
}

fn fixtures(root: &Path, large: bool) -> Result<Vec<Fixture>> {
    let txt = root.join("mercury-check.txt");
    fs::write(
        &txt,
        "Mercury cross-platform verification.\n你好，Mercury。\n".as_bytes(),
    )?;
    let pdf = root.join("mercury-check.pdf");
    fs::write(&pdf, PDF)?;
    let mut files = vec![Fixture::open(txt)?, Fixture::open(pdf)?];
    if large {
        let path = root.join("mercury-check-150mib.pdf");
        let insert = PDF
            .windows(b"startxref".len())
            .position(|w| w == b"startxref")
            .unwrap();
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        // PDF permits whitespace between its trailer and startxref. Padding
        // there leaves the original object and xref offsets intact.
        out.write_all(&PDF[..insert])?;
        let mut remaining = 150 * MIB - PDF.len() as u64;
        let block = vec![b'\n'; 256 * 1024];
        while remaining > 0 {
            let count = remaining.min(block.len() as u64) as usize;
            out.write_all(&block[..count])?;
            remaining -= count as u64;
        }
        out.write_all(&PDF[insert..])?;
        out.sync_all()?;
        files.push(Fixture::open(path)?);
    }
    Ok(files)
}

async fn terminal(session: &mut Session) -> Result<Update> {
    // A progress event may be omitted; terminal correctness is independent
    // of notification rate. The deadline covers the whole test operation.
    timeout(TRANSFER, async {
        loop {
            let event = session
                .next()
                .await
                .ok_or_else(|| io::Error::other("session closed"))?;
            if !matches!(event, Update::Progress { .. }) {
                return Ok(event);
            }
        }
    })
    .await?
}

async fn emit_barrier(
    peer: &ConnectedPeer,
    role: Role,
    label: &str,
    offer_id: Option<&str>,
) -> Result<String> {
    // A separate mutually authenticated SDK control connection is used only
    // to synchronize the test harness after both file ledgers are terminal.
    // The Mercury connection itself carries only the real application protocol.
    let own = format!("{label}:{}", offer_id.unwrap_or(""));
    let other = if role == Role::Client {
        timeout(WAIT, peer.call(own.into_bytes())).await??
    } else {
        let event = timeout(WAIT, peer.next_event())
            .await?
            .ok_or_else(|| io::Error::other("control disconnected"))?;
        let Event::Call(call) = event else {
            return Err(io::Error::other("unexpected control event").into());
        };
        let bytes = call.payload().to_vec();
        timeout(WAIT, call.reply(own.into_bytes())).await??;
        bytes
    };
    let other = String::from_utf8(other)?;
    let (stage, id) = other
        .split_once(':')
        .ok_or_else(|| io::Error::other("bad control reply"))?;
    check(stage == label, "test stages differ")?;
    check(
        id.is_empty() || (id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())),
        "bad transfer id",
    )?;
    Ok(id.to_owned())
}

async fn receive(
    session: &mut Session,
    fixture: &Fixture,
    inbox: &Path,
    reject: bool,
) -> Result<(String, Option<PathBuf>)> {
    let before = directory_entries(inbox)?;
    let event = terminal(session).await?;
    let Update::Offer(offer) = event else {
        return Err(io::Error::other(format!("expected offer, got {event:?}")).into());
    };
    check(offer.name == fixture.name(), "offer file name mismatch")?;
    check(
        offer.size == fixture.size && offer.sha256 == fixture.sha256,
        "offer size or hash mismatch",
    )?;
    check(
        offer.kind
            == if fixture.name().ends_with(".pdf") {
                "pdf"
            } else {
                "txt"
            },
        "offer kind mismatch",
    )?;
    let id = offer.id;
    if reject {
        session.command(Command::Reject(id.clone()))?;
        let event = terminal(session).await?;
        check(
            matches!(event, Update::TransferError(ref reason) if reason == "rejected"),
            "receiver did not report rejection",
        )?;
        check(
            directory_entries(inbox)? == before,
            "rejected transfer created a file",
        )?;
        return Ok((id, None));
    }
    session.command(Command::Accept(id.clone()))?;
    let event = terminal(session).await?;
    let Update::Saved(saved) = event else {
        return Err(io::Error::other(format!("expected saved, got {event:?}")).into());
    };
    let (size, sha256) = hash(&saved)?;
    check(
        saved.parent() == Some(inbox),
        "saved file escaped its test inbox",
    )?;
    check(
        size == fixture.size && sha256 == fixture.sha256,
        "saved content did not match source",
    )?;
    check(
        directory_entries(inbox)? == before + 1,
        "receive did not publish exactly one file",
    )?;
    Ok((id, Some(saved)))
}

fn directory_entries(path: &Path) -> Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir(path)? {
        entry?;
        count += 1;
    }
    Ok(count)
}

async fn send(session: &mut Session, path: &Path, fixture: &Fixture, reject: bool) -> Result<()> {
    session.command(Command::File(path.to_owned()))?;
    let event = terminal(session).await?;
    if reject {
        check(
            matches!(event, Update::TransferError(ref reason) if reason == "rejected"),
            "sender did not report rejection",
        )?;
    } else {
        check(
            matches!(event, Update::Sent(ref name) if name == fixture.name()),
            "sender did not report matching save receipt",
        )?;
    }
    Ok(())
}

async fn verify_receipt(
    peer: &ConnectedPeer,
    id: &str,
    fixture: &Fixture,
    reject: bool,
) -> Result<()> {
    check(!id.is_empty(), "missing receiver transfer id")?;
    let request = json!({"v":2,"op":"file.status","id":id}).to_string();
    let reply = timeout(WAIT, peer.call(request.into_bytes())).await??;
    let value: Value = serde_json::from_slice(&reply)?;
    check(
        value["v"] == 2 && value["ok"] == true && value["id"] == id,
        "invalid receipt envelope",
    )?;
    if reject {
        check(
            value["state"] == "failed" && value["error"] == "rejected",
            "rejection receipt mismatch",
        )?;
    } else {
        check(
            value["state"] == "saved"
                && value["size"] == fixture.size
                && value["sha256"] == fixture.sha256,
            "saved receipt digest or length mismatch",
        )?;
    }
    Ok(())
}

struct Run<'a> {
    role: Role,
    control: &'a ConnectedPeer,
    peer: &'a ConnectedPeer,
    session: &'a mut Session,
    inbox: &'a Path,
    stage: usize,
}
impl Run<'_> {
    async fn transfer(
        &mut self,
        sender: Role,
        fixture: &Fixture,
        source: &Path,
        reject: bool,
    ) -> Result<Option<PathBuf>> {
        self.stage += 1;
        let stage = format!("transfer-{}", self.stage);
        let (id, saved) = if self.role == sender {
            send(self.session, source, fixture, reject).await?;
            (None, None)
        } else {
            let (id, saved) = receive(self.session, fixture, self.inbox, reject).await?;
            (Some(id), saved)
        };
        let remote = emit_barrier(self.control, self.role, &stage, id.as_deref()).await?;
        if self.role == sender {
            verify_receipt(self.peer, &remote, fixture, reject).await?;
        } else {
            check(remote.is_empty(), "unexpected sender transfer id")?;
        }
        // The second barrier ensures the peer completed the explicit receipt
        // query before either participant starts its next file or shuts down.
        let done = format!("{stage}-verified");
        check(
            emit_barrier(self.control, self.role, &done, None)
                .await?
                .is_empty(),
            "unexpected barrier transfer id",
        )?;
        Ok(saved)
    }
}

async fn scenario(role: Role, port: u16, root: PathBuf, large: bool) -> Result<()> {
    private_dir(&root)?;
    let source_dir = root.join("source");
    let inbox = root.join("inbox");
    private_dir(&source_dir)?;
    private_dir(&inbox)?;
    let files = fixtures(&source_dir, large)?;
    let runtime = PeerRuntime::open(root.join("identity"))?;
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let (control, peer, _host) = if role == Role::Host {
        let mut host = runtime.host(address).await?;
        let invitation = host.open_invitation()?;
        // Keep this one-time code out of diagnostics and command-line arguments.
        println!("{}", invitation.code());
        io::stdout().flush()?;
        drop(invitation);
        let paired = timeout(WAIT, host.accept())
            .await?
            .ok_or_else(|| io::Error::other("pairing was not accepted"))?;
        let id = paired.peer_id();
        emit_barrier(&paired, role, "paired", None).await?;
        paired.close();
        timeout(WAIT, paired.wait_closed()).await?;
        let control = timeout(WAIT, host.accept())
            .await?
            .ok_or_else(|| io::Error::other("control reconnect failed"))?;
        check(control.peer_id() == id, "reconnected identity differs")?;
        emit_barrier(&control, role, "control", None).await?;
        let peer = timeout(WAIT, host.accept())
            .await?
            .ok_or_else(|| io::Error::other("Mercury reconnect failed"))?;
        check(
            peer.peer_id() == id,
            "Mercury identity differs after reconnect",
        )?;
        (control, peer, Some(host))
    } else {
        let mut code = String::new();
        io::stdin().lock().read_line(&mut code)?;
        let code = code.trim();
        check(
            code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()),
            "expected a six-digit code on stdin",
        )?;
        let client = runtime.client();
        let paired = timeout(WAIT, client.pair(address, code)).await??;
        let id = paired.peer_id();
        emit_barrier(&paired, role, "paired", None).await?;
        paired.close();
        timeout(WAIT, paired.wait_closed()).await?;
        let control = timeout(
            WAIT,
            client.connect_with_policy(address, id, TransportPolicy::TcpOnly),
        )
        .await??;
        check(control.peer_id() == id, "reconnected identity differs")?;
        emit_barrier(&control, role, "control", None).await?;
        let peer = timeout(
            WAIT,
            client.connect_with_policy(address, id, TransportPolicy::TcpOnly),
        )
        .await??;
        check(
            peer.peer_id() == id,
            "Mercury identity differs after reconnect",
        )?;
        (control, peer, None)
    };
    check(
        peer.control_route().carrier == Carrier::Tcp
            && control.control_route().carrier == Carrier::Tcp,
        "a non-TCP carrier was negotiated",
    )?;
    let central = role == Role::Client;
    let config = Config {
        platform: if central { "kindle" } else { "windows" }.into(),
        network: "lan".into(),
        central,
        nonce: [1, 2, 3, 4],
        remote: central.then(|| "windows".into()),
        inbox: inbox.clone(),
        kindle: central,
        disrupted: false,
    };
    let mut session = Session::start(peer.clone(), config).await?;
    check(
        session.remote() == if central { "windows" } else { "kindle" },
        "Mercury v2 remote platform mismatch",
    )?;
    let mode = if large { "large-150mib" } else { "small" };
    emit_barrier(&control, role, mode, None).await?;
    let mut run = Run {
        role,
        control: &control,
        peer: &peer,
        session: &mut session,
        inbox: &inbox,
        stage: 0,
    };
    for fixture in &files {
        let saved = run
            .transfer(Role::Client, fixture, &fixture.path, false)
            .await?;
        let echo = saved.as_deref().unwrap_or(&fixture.path);
        run.transfer(Role::Host, fixture, echo, false).await?;
    }
    for sender in [Role::Client, Role::Host] {
        run.transfer(sender, &files[0], &files[0].path, true)
            .await?;
    }
    let transfers = run.stage;
    check(
        directory_entries(&inbox)? == files.len(),
        "unexpected final inbox count",
    )?;
    session.shutdown().await;
    emit_barrier(&control, role, "shutdown", None).await?;
    peer.close();
    control.close();
    timeout(WAIT, peer.wait_closed()).await?;
    timeout(WAIT, control.wait_closed()).await?;
    println!(
        "PASS: pairing + TCP authenticated reconnect + Mercury v2 hello; {} saved transfers, 2 rejected transfers; {} stages verified",
        transfers - 2,
        transfers
    );
    Ok(())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let result = async {
        let args: Vec<_> = env::args().collect();
        check(
            args.len() == 4,
            "Usage: mercury_check host|client PORT TMPDIR (new directory)",
        )?;
        let role = match args[1].as_str() {
            "host" => Role::Host,
            "client" => Role::Client,
            _ => return Err(io::Error::other("role must be host or client").into()),
        };
        let port: u16 = args[2].parse()?;
        check(port != 0, "port must be nonzero")?;
        let large = match env::var("LARGE_MIB") {
            Err(env::VarError::NotPresent) => false,
            Ok(value) if value == "150" => true,
            _ => {
                return Err(
                    io::Error::other("LARGE_MIB must be 150 or unset on both endpoints").into(),
                );
            }
        };
        let path = std::path::absolute(&args[3])?;
        scenario(role, port, path, large).await
    }
    .await;
    if let Err(error) = result {
        eprintln!("FAIL: {error}");
        std::process::exit(1);
    }
}
