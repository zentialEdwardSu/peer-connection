use crate::{
    Offer, book,
    storage::{self, Commit},
    wire::{self, Result},
};
use peer_runtime::{ConnectedPeer, Event, IncomingCall, IncomingPipe};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    fs::File,
    io,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout},
};

mod transfer;
const PIPE: &str = "mercury.file.v2/";
const SECOND: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub struct Config {
    pub platform: String,
    pub network: String,
    pub central: bool,
    pub nonce: [u8; 4],
    pub remote: Option<String>,
    pub inbox: PathBuf,
    pub kindle: bool,
    pub disrupted: bool,
}
pub enum Command {
    File(PathBuf),
    Handle(String, File),
    Accept(String),
    Reject(String),
    Cancel,
}
#[derive(Debug)]
pub enum Update {
    Offer(Offer),
    Progress { id: String, bytes: u64, size: u64 },
    Saved(PathBuf),
    Sent(String),
    Error(String),
    TransferError(String),
    Closed,
}
pub struct Session {
    remote: String,
    commands: mpsc::Sender<Command>,
    updates: mpsc::Receiver<Update>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}
impl Config {
    pub fn kindle_route(&self) -> bool {
        self.kindle || self.platform == "kindle" || self.remote.as_deref() == Some("kindle")
    }
}
impl Session {
    pub async fn start(peer: ConnectedPeer, config: Config) -> io::Result<Self> {
        let remote = timeout(5 * SECOND, hello(&peer, &config))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)?
            .map_err(io::Error::other)?;
        let (commands, rx) = mpsc::channel(32);
        let (tx, updates) = mpsc::channel(32);
        let (stop, stopping) = watch::channel(false);
        let mut config = config;
        config.remote = Some(remote.clone());
        let app = Arc::new(App {
            peer,
            c: config,
            tx,
            ledger: Mutex::default(),
        });
        let task = tokio::spawn(app.run(rx, stopping));
        Ok(Self {
            remote,
            commands,
            updates,
            stop,
            task: Some(task),
        })
    }
    pub fn remote(&self) -> &str {
        &self.remote
    }
    pub fn command(&self, command: Command) -> io::Result<()> {
        self.commands
            .try_send(command)
            .map_err(|_| io::Error::other("busy"))
    }
    pub async fn next(&mut self) -> Option<Update> {
        self.updates.recv().await
    }
    pub async fn shutdown(mut self) {
        self.stop.send_replace(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.stop.send_replace(true);
    }
}

async fn rpc(peer: &ConnectedPeer, req: Value, seconds: u32) -> Result<Value> {
    let data = wire::bytes(&req)?;
    let raw = timeout(seconds * SECOND, peer.call(data))
        .await
        .map_err(|_| "expired")?
        .map_err(|_| "io")?;
    wire::response(&raw, &req)
}
async fn reply(call: IncomingCall, v: Value) {
    let _ = timeout(5 * SECOND, call.reply(v.to_string().into_bytes())).await;
}
fn roles(c: &Config, remote: &str) -> bool {
    let (a, b) = if c.central {
        (c.platform.as_str(), remote)
    } else {
        (remote, c.platform.as_str())
    };
    matches!(
        (a, b, c.network.as_str()),
        ("kindle", "android" | "windows", "lan" | "p2p")
            | ("windows", "windows", "lan" | "p2p")
            | ("android", "windows", "lan")
            | ("windows", "android", "p2p")
    )
}
// SDK nearby authenticates the discovery-round binding before this exchange.
// Both peers issue a call and service the reciprocal call concurrently. Neither
// app needs the transport role, the initial carrier or a fabricated BLE nonce.
async fn nearby_hello(peer: &ConnectedPeer, c: &Config) -> Result<String> {
    let claims = |v: &Value| -> Result<String> {
        let platform = wire::field(v, "platform")?;
        if v["network"] != "auto"
            || c.remote
                .as_deref()
                .is_some_and(|expected| platform != expected)
            || (c.platform == "kindle" && platform == "kindle")
        {
            return Err("mismatch");
        }
        Ok(platform.to_owned())
    };
    let request = json!({"v":2,"op":"mercury.hello","platform":c.platform,"network":"auto"});
    let incoming = async {
        let Some(Event::Call(call)) = peer.next_event().await else {
            return Err("bad_request");
        };
        let advertised = wire::parse(call.payload()).and_then(|v| {
            wire::request(&v)?;
            if v["op"] != "mercury.hello" {
                return Err("mismatch");
            }
            claims(&v)
        });
        let reply_data = match &advertised {
            Ok(_) => json!({"v":2,"ok":true,"platform":c.platform,"network":"auto"}),
            Err(reason) => wire::fail("", reason),
        };
        call.reply(wire::bytes(&reply_data)?)
            .await
            .map_err(|_| "io")?;
        advertised
    };
    let (answer, remote) = tokio::try_join!(rpc(peer, request, 5), incoming)?;
    if claims(&answer)? != remote {
        return Err("mismatch");
    }
    Ok(remote)
}

async fn hello(peer: &ConnectedPeer, c: &Config) -> Result<String> {
    if c.network == "auto" {
        return nearby_hello(peer, c).await;
    }
    let nonce = hex::encode(c.nonce);
    if c.central {
        let v = rpc(
            peer,
            json!({"v":2,"op":"mercury.hello","platform":c.platform,"network":c.network,"seen":nonce}),
            5,
        )
        .await?;
        let remote = wire::field(&v, "platform")?;
        if v["network"] != c.network || Some(remote) != c.remote.as_deref() || !roles(c, remote) {
            return Err("mismatch");
        }
        Ok(remote.into())
    } else {
        let Some(Event::Call(call)) = peer.next_event().await else {
            return Err("bad_request");
        };
        let remote = wire::parse(call.payload()).and_then(|v| {
            wire::request(&v)?;
            let r = wire::field(&v, "platform")?;
            if v["op"] != "mercury.hello"
                || v["network"] != c.network
                || v["seen"] != nonce
                || !roles(c, r)
            {
                return Err("mismatch");
            }
            Ok(r.to_string())
        });
        reply(
            call,
            match remote.as_ref() {
                Ok(_) => json!({"v":2,"ok":true,"platform":c.platform,"network":c.network}),
                Err(e) => wire::fail("", e),
            },
        )
        .await;
        remote
    }
}

struct Record {
    id: String,
    status: Value,
    when: Instant,
}
struct Slot {
    id: String,
    offer: Option<Offer>, // None for a local sender
    decision: Option<oneshot::Sender<bool>>,
    pipe: Option<oneshot::Sender<IncomingPipe>>,
    cancel: watch::Sender<bool>,
    commit: Commit,
    bytes: u64,
    size: u64,
    verifying: bool,
}
#[derive(Default)]
struct Ledger {
    active: Option<Slot>,
    history: VecDeque<Record>,
}
fn terminal(o: &Offer, result: Result<()>) -> Value {
    match result {
        Ok(()) => {
            json!({"v":2,"ok":true,"id":o.id,"state":"saved","size":o.size,"sha256":o.sha256})
        }
        Err("cancelled") => json!({"v":2,"ok":true,"id":o.id,"state":"cancelled"}),
        Err(e) => json!({"v":2,"ok":true,"id":o.id,"state":"failed","error":e}),
    }
}
impl Ledger {
    fn record(&mut self, id: &str, status: Value) {
        self.history.push_back(Record {
            id: id.into(),
            status,
            when: Instant::now(),
        });
        if self.history.len() > 128 {
            self.history.pop_front();
        }
    }
    fn find(&mut self, id: &str) -> Option<&Record> {
        while self
            .history
            .front()
            .is_some_and(|r| r.when.elapsed() > 600 * SECOND)
        {
            self.history.pop_front();
        }
        self.history.iter().find(|r| r.id == id)
    }
    fn reserve(
        &mut self,
        id: &str,
        offer: Option<Offer>,
        decision: Option<oneshot::Sender<bool>>,
    ) -> Result<(watch::Receiver<bool>, Commit)> {
        if self.active.is_some() {
            return Err("busy");
        }
        if self.find(id).is_some() {
            return Err("conflict");
        }
        let (cancel, rx) = watch::channel(false);
        let commit = Commit::default();
        self.active = Some(Slot {
            id: id.into(),
            offer,
            decision,
            pipe: None,
            cancel,
            commit: commit.clone(),
            bytes: 0,
            size: 0,
            verifying: false,
        });
        Ok((rx, commit))
    }
    fn status(&mut self, id: &str, cancel: bool) -> Value {
        if let Some(slot) = self.active.as_ref().filter(|s| s.id == id) {
            let cancelled = *slot.cancel.borrow();
            if cancel || cancelled {
                let saved = slot.commit.cancel();
                slot.cancel.send_replace(true);
                if saved.is_some()
                    && let Some(o) = &slot.offer
                {
                    return terminal(o, Ok(()));
                }
                return json!({"v":2,"ok":true,"id":id,"state":"cancelled"});
            }
            if slot.offer.is_some() {
                let state = if slot.verifying {
                    "verifying"
                } else {
                    "receiving"
                };
                return json!({"v":2,"ok":true,"id":id,"state":state});
            }
        }
        self.find(id)
            .filter(|r| r.status.get("state").is_some())
            .map(|r| r.status.clone())
            .unwrap_or_else(|| wire::fail(id, "unknown_id"))
    }
}
struct App {
    peer: ConnectedPeer,
    c: Config,
    tx: mpsc::Sender<Update>,
    ledger: Mutex<Ledger>,
}
impl App {
    fn ledger(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap()
    }
    fn update(&self, u: Update) {
        if self.tx.try_send(u).is_err() {
            self.peer.close();
        }
    }
    fn error(&self, e: &str) {
        self.update(Update::Error(e.into()))
    }
    async fn run(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<Command>,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut jobs = JoinSet::new();
        let mut clock = tokio::time::interval(SECOND);
        let mut activity = Instant::now();
        let mut keep = activity;
        let mut violations = 0;

        loop {
            tokio::select! {
                _ = stop.changed() => break,
                Some(result) = jobs.join_next(), if !jobs.is_empty() => {
                    match result {
                        Ok(_) => {},
                        Err(_) => break,
                    }
                }
                _ = clock.tick() => {
                    if self.ledger().active.is_some() {
                        activity = Instant::now();
                    }
                    let limit = if self.c.disrupted { 120 } else { 300 };
                    if (!self.c.kindle_route() || self.c.disrupted) && activity.elapsed() >= SECOND * limit {
                        self.error("idle_timeout");
                        break;
                    }
                    if (self.c.central || self.c.network == "auto") && keep.elapsed() >= 10 * SECOND {
                        keep = Instant::now();
                        let p = self.peer.clone();
                        jobs.spawn(async move {
                            let idle = br#"{"v":2,"op":"idle"}"#.to_vec();
                            let _ = timeout(5 * SECOND, p.notify(idle)).await;
                            false
                        });
                    }
                }
                cmd = rx.recv() => {
                    let Some(cmd) = cmd else { break };
                    activity = Instant::now();
                    let file_command = matches!(cmd, Command::Accept(_) | Command::File(_) | Command::Handle(..));
                    if let Err(e) = self.command(cmd, &mut jobs) {
                        if file_command && self.ledger().active.is_none() {
                            self.update(Update::TransferError(e.into()));
                        } else {
                            self.error(e);
                        }
                    }
                }
                event = self.peer.next_event() => {
                    let Some(event) = event else { break };
                    if jobs.len() > 32 { break }
                    match event {
                        Event::Call(call) => {
                            activity = Instant::now();
                            self.dispatch(call, &mut jobs, &mut violations);
                        }
                        Event::Pipe(pipe) => {
                            let slot = self.ledger().active.as_mut()
                                .filter(|s| pipe.name().strip_prefix(PIPE) == Some(s.id.as_str()))
                                .and_then(|s| s.pipe.take());
                            if let Some(slot) = slot {
                                let _ = slot.send(pipe);
                            } else {
                                jobs.spawn(async move {
                                    let _ = pipe.reject(1, "unknown_id".into()).await;
                                    false
                                });
                            }
                        }
                        Event::Notification(b) => {
                            if self.notice(&b).is_err() { violations += 1 }
                        }
                    }
                    if violations >= 3 { break }
                }
            }
        }
        if let Some(s) = self.ledger().active.as_ref() {
            s.commit.cancel();
            s.cancel.send_replace(true);
        }
        self.peer.close();
        while jobs.join_next().await.is_some() {}
        let _ = self.tx.try_send(Update::Closed);
    }

    fn dispatch(
        self: &Arc<Self>,
        call: IncomingCall,
        jobs: &mut JoinSet<bool>,
        violations: &mut u8,
    ) {
        let raw = wire::parse(call.payload());
        let id = raw
            .as_ref()
            .ok()
            .and_then(|v| v["id"].as_str())
            .unwrap_or_default()
            .to_owned();
        let request = raw.and_then(|v| {
            wire::request(&v)?;
            Ok(v)
        });
        let result = match request {
            Ok(v) => self.incoming(v, &id, jobs, violations),
            Err(e) => {
                *violations += 1;
                Ok(wire::fail(&id, e))
            }
        };
        jobs.spawn(async move {
            let response = match result {
                Ok(value) => value,
                Err(offer) => offer.await.unwrap_or_else(|_| wire::fail(&id, "cancelled")),
            };
            reply(call, response).await;
            false
        });
    }

    fn notice(&self, raw: &[u8]) -> Result<()> {
        let v = wire::parse(raw)?;
        wire::request(&v)?;
        match wire::field(&v, "op")? {
            "idle" if !self.c.central || self.c.network == "auto" => Ok(()),
            "file.progress" => {
                let mut state = self.ledger();
                if let Some(s) = state
                    .active
                    .as_mut()
                    .filter(|s| s.offer.is_none() && v["id"] == s.id)
                {
                    let bytes = v["bytes"].as_u64().unwrap();
                    if bytes < s.bytes || bytes > s.size {
                        return Err("length");
                    }
                    s.bytes = bytes;
                    let _ = self.tx.try_send(Update::Progress {
                        id: s.id.clone(),
                        bytes,
                        size: s.size,
                    });
                }
                Ok(())
            }
            _ => Err("bad_request"),
        }
    }
}
