mod aliases;
mod annotations;
mod connection;
mod discovery;
mod export;
mod overlay;
mod store;
mod tasks;

use std::{
    future::pending,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use demo_core::{Command, Update};
use peer_platform::D1Authentication;
use peer_platform_kindle::{KindleBleDriver, KindlePowerManager, KindleTransferGuard};
use peer_runtime::{Carrier, DiscoveryEvent, Error, PeerRuntime};
use serde_json::{Value, json};
use tokio::{
    runtime::Runtime,
    signal::unix::{SignalKind, signal},
};

use crate::{
    documents::Browser,
    ipc::{Network, Op, Request, Server},
};
use aliases::Aliases;
use connection::{ConnectEvent, Connecting, Context, Link, runtime_error};
use discovery::Scan;

const DOCUMENTS: &str = "/mnt/us/documents";
const INBOX: &str = "/mnt/us/documents/Mercury";
#[cfg(test)]
const HOME: &str = ".";
#[cfg(not(test))]
const HOME: &str = "/pdata/peer-transfer-demo";
const HELPER: &str = "/pdata/.peer-transfer-demo/peer-kindle-ble-helper";
const TICK: Duration = Duration::from_millis(150);
const TRANSFER_BUDGET: Duration = Duration::from_secs(16 * 60);

pub fn run() -> io::Result<()> {
    let executor = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .enable_all()
            .build()?,
    );
    executor.block_on(async {
        if std::env::args_os().skip(1).collect::<Vec<_>>() != ["--service"] {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        unsafe {
            libc::umask(0o077);
        }
        let home = Path::new(HOME);
        let ipc = Server::start(home)?;
        store::init()?;
        let mut app = App::open(ipc, executor.clone(), 0)?;
        let pid_path = home.join("service.pid");
        {
            use std::io::Write;
            let mut pid = tempfile::NamedTempFile::new_in(home)?;
            writeln!(pid, "{}", std::process::id())?;
            pid.persist(&pid_path).map_err(|e| e.error)?;
        }
        let loop_result = app.drive().await;
        app.overlay.stop().await;
        let _ = std::fs::remove_file(pid_path);
        let _ = std::fs::remove_file(home.join("mercury.sock"));
        app.tasks.cancel_worker();
        let cleanup = app.cleanup().await;
        if cleanup.is_err() {
            let _ = app
                .event("error", json!({"message":"请检查无线网络是否恢复"}))
                .await;
        }
        let _ = app.event("closed", json!({})).await;
        loop_result
            .or_else(|error| {
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
                ) {
                    Ok(())
                } else {
                    Err(error)
                }
            })
            .and(cleanup)
    })
}

struct App {
    ipc: Server,
    executor: Arc<Runtime>,
    runtime: PeerRuntime,
    ble: Arc<KindleBleDriver>,
    power: Arc<KindlePowerManager>,
    documents: Browser,
    aliases_path: PathBuf,
    aliases: Aliases,
    generation: u64,
    last_request: u64,
    scan: Option<Scan>,
    scan_cleanup_failed: bool,
    connecting: Option<Connecting>,
    live: Option<Link>,
    transfer: Option<KindleTransferGuard>,
    pending_offer: Option<String>,
    last_progress: Option<Instant>,
    tasks: tasks::Tasks,
    overlay: overlay::Overlay,
    automatic: std::collections::BTreeSet<String>,
}

enum Input {
    Request(io::Result<Request>),
    Connecting(Option<ConnectEvent>),
    Connected(Option<Update>),
    Discovery(Result<DiscoveryEvent, Error>),
    Export(Result<export::Product, &'static str>),
    Tick,
    Overlay(bool),
    Signal,
}

impl App {
    fn open(ipc: Server, executor: Arc<Runtime>, last_request: u64) -> io::Result<Self> {
        let aliases_path = Path::new(HOME).join("aliases.json");
        let aliases = Aliases::load(&aliases_path)?;
        let runtime =
            PeerRuntime::open_compact(Path::new(HOME).join("runtime")).map_err(runtime_error)?;
        Ok(Self {
            ipc,
            executor,
            runtime,
            aliases_path,
            aliases,
            ble: Arc::new(KindleBleDriver::new(HELPER.into())?),
            power: Arc::new(KindlePowerManager::start()?),
            documents: Browser::open(Path::new(DOCUMENTS))?,
            last_request,
            generation: 0,
            scan: None,
            scan_cleanup_failed: false,
            connecting: None,
            live: None,
            transfer: None,
            pending_offer: None,
            last_progress: None,
            tasks: tasks::Tasks::default(),
            overlay: overlay::Overlay::default(),
            automatic: store::automatic()?,
        })
    }

    async fn drive(&mut self) -> io::Result<()> {
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let input = tokio::select! {
                biased;
                _ = terminate.recv() => Input::Signal,
                _ = interrupt.recv() => Input::Signal,
                ready = self.overlay.next() => Input::Overlay(ready),
                request = self.ipc.recv() => Input::Request(request),
                update = async {
                    if let Some(connection) = &mut self.connecting { connection.events.recv().await }
                    else { pending().await }
                } => Input::Connecting(update),
                update = async {
                    if let Some(link) = &mut self.live { link.session.next().await }
                    else { pending().await }
                } => Input::Connected(update),
                finished=async {
                    if let Some(worker)=&mut self.tasks.worker { worker.await.unwrap_or(Err("导出中断")) }
                    else {pending().await}
                }=>Input::Export(finished),
                event = async {
                    if let Some(scan)=&mut self.scan { scan.events.next_event().await }
                    else {pending().await}
                } => Input::Discovery(event),
                _ = tick.tick(), if self.scan.is_some() || self.live.is_some() || self.ipc.ready => Input::Tick,
            };
            match input {
                Input::Signal => return Ok(()),
                Input::Overlay(ready) => self.overlay_transition(ready).await?,
                Input::Request(result) => match result {
                    Ok(hello)
                        if !self.ipc.ready
                            && hello.generation == 0
                            && matches!(hello.op, Op::Hello {}) =>
                    {
                        self.last_request = hello.id;
                        self.ipc.ready = true;
                        self.snapshot().await?;
                        self.configure_overlay(None).await?;
                    }
                    Ok(req)
                        if self.ipc.ready
                            && req.id > self.last_request
                            && !matches!(req.op, Op::Hello {}) =>
                    {
                        if !self.request(req).await? {
                            return Ok(());
                        }
                    }
                    _ => {
                        self.ipc.detach();
                        self.tasks.detach();
                        if let Some(connector) = &self.connecting {
                            connector.cancel();
                        }
                        self.close_scan().await?;
                    }
                },
                Input::Export(result) => self.finish_export(result).await?,
                Input::Connecting(update) => self.connection(update).await?,
                Input::Connected(update) => self.update(update).await?,
                Input::Discovery(event) => self.discovery(event).await?,
                Input::Tick => self.tick().await?,
            }
        }
    }

    async fn event(&self, name: &str, fields: Value) -> io::Result<()> {
        self.ipc.event(self.generation, name, fields).await
    }

    async fn error(&self, cause: &io::Error) -> io::Result<()> {
        let message = match cause.kind() {
            io::ErrorKind::TimedOut => "操作超时",
            io::ErrorKind::Interrupted => "操作已取消",
            io::ErrorKind::PermissionDenied => "请检查设备配对和无线权限",
            io::ErrorKind::NotConnected | io::ErrorKind::AddrNotAvailable => "网络不可用",
            io::ErrorKind::NotFound => "请刷新后重新选择",
            io::ErrorKind::InvalidInput => "请检查输入",
            io::ErrorKind::AlreadyExists => "请先完成当前操作",
            io::ErrorKind::Unsupported => "设备暂不支持此操作",
            _ => "操作失败，请重试",
        };
        self.event("error", json!({"message":message})).await
    }

    async fn request(&mut self, request: Request) -> io::Result<bool> {
        if request.id <= self.last_request || matches!(request.op, Op::Hello {}) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.last_request = request.id;
        if request.generation != self.generation && !matches!(request.op, Op::Shutdown {}) {
            self.error(&io::ErrorKind::NotFound.into()).await?;
            return Ok(true);
        }
        self.event("ack", json!({"id":request.id})).await?;
        if matches!(request.op, Op::Shutdown {}) {
            return Ok(false);
        }
        if let Err(error) = self.perform(request.op).await {
            self.error(&error).await?;
        }
        Ok(true)
    }

    async fn perform(&mut self, op: Op) -> io::Result<()> {
        match op {
            Op::Discover {} => self.start_scan().await,
            Op::Overlay { enabled } => self.configure_overlay(Some(enabled)).await,
            Op::Select { row } => {
                self.select(row)?;
                self.event("stage", json!({"name":"connecting"})).await
            }
            Op::Pin { code } => self
                .connecting
                .as_mut()
                .ok_or(io::ErrorKind::NotConnected)?
                .code(code),
            Op::History { page } => self.history(page).await,
            Op::ClearHistory {} => {
                store::clear()?;
                self.tasks.recent_dirty = true;
                self.history(0).await
            }
            Op::AutoReceive { peer, enabled } => {
                let id = aliases::parse(&peer)
                    .filter(|id| self.runtime.is_pinned(*id))
                    .ok_or(io::ErrorKind::InvalidInput)?;
                let peer = aliases::format(id);
                store::set_auto(&peer, enabled)?;
                if enabled {
                    self.automatic.insert(peer);
                } else {
                    self.automatic.remove(&peer);
                }
                self.paired(0).await
            }
            Op::SendExport { mode } => self.convert(mode).await,
            Op::ConfirmExport { allow } => self.confirm(allow).await,
            Op::Browse { page } => self.files(page).await,
            Op::OpenDir { row } => {
                self.documents.enter(row)?;
                self.files(0).await
            }
            Op::Up {} => {
                self.documents.up();
                self.files(0).await
            }
            Op::SendBook { row } => {
                if self.pending_offer.is_some() {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                let (name, file) = self.documents.book(row)?;
                self.send_file(name, file)
            }
            Op::Accept { transfer } => self.reply_offer(transfer, true),
            Op::Reject { transfer } => self.reply_offer(transfer, false),
            Op::Cancel {} => self.cancel().await,
            Op::Disconnect {} => self.disconnect().await,
            Op::Paired { page } => self.paired(page).await,
            Op::Rename { peer, name } => {
                let id = aliases::parse(&peer)
                    .filter(|peer| self.runtime.is_pinned(*peer))
                    .ok_or(io::ErrorKind::NotFound)?;
                self.aliases.update(&self.aliases_path, id, Some(name))?;
                self.paired(0).await
            }
            Op::Forget { peer } => self.forget(&peer).await,
            Op::Hello {} | Op::Shutdown {} => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    async fn start_scan(&mut self) -> io::Result<()> {
        if self.scan_cleanup_failed {
            return Err(io::Error::other(
                "previous scan cleanup could not be confirmed",
            ));
        }
        if self.connecting.is_some() || self.live.is_some() || !self.ipc.ready {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(io::ErrorKind::InvalidData)?;
        self.close_scan().await?;
        let scan = Scan::start(self.ble.clone(), self.runtime.clone()).await;
        match scan {
            Ok(s) => self.scan = Some(s),
            Err(error) => {
                self.event("idle", json!({})).await?;
                return Err(error);
            }
        }
        self.generation = generation;
        let discovery_only = self.scan.as_ref().is_some_and(|s| s.lan.is_none());
        self.event("scanning", json!({"discovery_only":discovery_only}))
            .await
    }

    async fn close_scan(&mut self) -> io::Result<()> {
        if let Some(scan) = self.scan.take() {
            let closed = scan.close().await;
            self.scan_cleanup_failed |= closed.is_err();
            closed?;
        }
        Ok(())
    }

    async fn discovery(&mut self, event: Result<DiscoveryEvent, Error>) -> io::Result<()> {
        match event {
            Ok(update) => {
                let Some(scan) = self.scan.as_mut() else {
                    return Ok(());
                };
                for change in scan.apply(update) {
                    match change {
                        discovery::Change::Upsert(choice) => self.candidate(choice).await?,
                        discovery::Change::Removed(id) => {
                            self.event("candidate_lost", json!({"row":id})).await?
                        }
                    }
                }
                Ok(())
            }
            Err(Error::Timeout) if self.ipc.ready => {
                if let Err(error) = self.start_scan().await {
                    self.error(&error).await?;
                }
                Ok(())
            }
            Err(error) => {
                self.close_scan().await?;
                self.event("idle", json!({})).await?;
                self.error(&runtime_error(error)).await
            }
        }
    }

    fn select(&mut self, id: u64) -> io::Result<()> {
        let row = self
            .scan
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?
            .select(id)?;
        let context = Context {
            executor: self.executor.clone(),
            power: self.power.clone(),
            inbox: INBOX.into(),
        };
        let scan = self.scan.take().expect("selected scan");
        self.connecting = Some(Connecting::start(context, scan, row)?);
        Ok(())
    }

    async fn connection(&mut self, update: Option<ConnectEvent>) -> io::Result<()> {
        match update {
            Some(ConnectEvent::Pin(seconds)) => {
                self.connecting
                    .as_mut()
                    .expect("handoff worker")
                    .request_code();
                self.event("pin", json!({"seconds":seconds})).await
            }
            Some(ConnectEvent::DisplayPin(digits, seconds)) => {
                let code = std::str::from_utf8(&digits[..]).map_err(io::Error::other)?;
                self.event("display_pin", json!({"seconds":seconds,"code":code}))
                    .await
            }
            Some(ConnectEvent::Complete(result)) => {
                let connecting = self.connecting.take().expect("handoff worker");
                let cancelled = connecting.is_cancelled();
                connecting.close().await?;
                if let Ok(link) = result {
                    if cancelled {
                        link.close().await?;
                        return self.event("idle", json!({})).await;
                    }
                    let info = *link.live.info();
                    let carrier = match info.carrier {
                        Carrier::Tcp => "tcp",
                        Carrier::Quic => "quic",
                        Carrier::Gatt => "gatt",
                        Carrier::Rfcomm => "rfcomm",
                    };
                    let network = link.network.name();
                    if self
                        .aliases
                        .remember_platform(&self.aliases_path, info.peer_id, link.display_platform)
                        .is_err()
                    {
                        eprintln!("Mercury could not persist the device name");
                    }
                    self.live = Some(*link);
                    let peer = aliases::format(info.peer_id);
                    self.event(
                        "session",
                        json!({"peer":peer,"name":self.aliases.name(info.peer_id),
                        "network":network,"carrier":carrier,"frequency":info.frequency_mhz,
                        "peer_uplink_mhz":info.peer_uplink_mhz}),
                    )
                    .await
                } else {
                    self.event("idle", json!({})).await?;
                    if let Err(error) = result
                        && !cancelled
                    {
                        self.error(&runtime_error(error)).await?;
                    }
                    Ok(())
                }
            }
            None => {
                if let Some(connecting) = self.connecting.take() {
                    connecting.close().await?;
                }
                self.error(&io::Error::other("handoff worker exited"))
                    .await?;
                self.event("idle", json!({})).await
            }
        }
    }

    async fn tick(&mut self) -> io::Result<()> {
        if self.ipc.ready && self.tasks.recent_dirty {
            self.recent().await?;
        }
        if self.ipc.ready && self.tasks.share_check.elapsed() >= Duration::from_secs(2) {
            self.tasks.share_check = Instant::now();
            if Path::new(HOME).join("share.json").exists() {
                self.handoff().await?;
            }
        }
        if self.transfer.is_some()
            && self.tasks.lease_started.elapsed() >= Duration::from_secs(10 * 60)
            && let Ok(lease) = self.power.acquire_transfer(TRANSFER_BUDGET)
        {
            self.transfer = Some(lease);
            self.tasks.lease_started = Instant::now();
        }
        if let Some(link) = &self.live {
            let power = self.power.snapshot();
            if !link.refresh_lan()
                || !link.live.peer().is_live()
                || self.transfer.is_some()
                    && (power.suspend_deferral_failed || power.active_transfers == 0)
            {
                self.error(&io::ErrorKind::NotConnected.into()).await?;
                self.disconnect().await?;
            }
            return Ok(());
        }
        Ok(())
    }

    async fn candidate(&self, choice: discovery::Choice) -> io::Result<()> {
        let row = choice.device;
        let mark = row
            .short_code()
            .map(|s| format!("{s:04X}"))
            .unwrap_or_default();
        let id = match row.authentication() {
            D1Authentication::Resume(id) if self.runtime.is_pinned(id) => Some(id),
            _ => None,
        };
        let name = id
            .map(|peer| self.aliases.name(peer))
            .unwrap_or_else(|| format!("设备 {mark}"));
        self.event(
            "candidate",
            json!({"row":choice.id,"name":name,"mark":mark,"route":choice.label(),
            "peer":id.map(aliases::format),"paired":id.is_some(),"incoming":row.incoming(),
            "enabled":choice.enabled(),"rssi":row.signal()}),
        )
        .await
    }

    async fn files(&mut self, page: usize) -> io::Result<()> {
        if self.live.is_none() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let current = self.documents.page(page)?;
        let generation = self.generation;
        self.ipc
            .event(
                generation,
                "files",
                json!({"name":current.name,"page":page,"more":current.more}),
            )
            .await?;
        for row in current.rows {
            self.ipc
                .event(
                    generation,
                    "file_row",
                    json!({"row":row.id,"name":row.name,"directory":row.directory}),
                )
                .await?;
        }
        Ok(())
    }

    async fn paired(&self, page: usize) -> io::Result<()> {
        let mut peers = self.runtime.paired_peers();
        peers.sort_unstable();
        let offset = page.checked_mul(12).ok_or(io::ErrorKind::InvalidInput)?;
        self.event(
            "peers",
            json!({"page":page,"more":peers.len().saturating_sub(offset)>12}),
        )
        .await?;
        for (peer, resume) in peers.into_iter().skip(offset).take(12) {
            self.event("peer", json!({"peer":aliases::format(peer),"name":self.aliases.name(peer),"resume":resume,"auto":self.automatic.contains(&aliases::format(peer))})).await?;
        }
        Ok(())
    }

    async fn forget(&mut self, peer: &str) -> io::Result<()> {
        let id = aliases::parse(peer).ok_or(io::ErrorKind::InvalidInput)?;
        if self.live.is_some() || self.connecting.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        store::set_auto(&aliases::format(id), false)?;
        self.automatic.remove(&aliases::format(id));
        let scanning = self.scan.is_some();
        self.close_scan().await?;
        self.runtime.revoke(id).await.map_err(runtime_error)?;
        if scanning && self.ipc.ready {
            self.start_scan().await?;
        }
        self.aliases.update(&self.aliases_path, id, None)?;
        self.paired(0).await
    }

    fn command(&self, command: Command) -> io::Result<()> {
        self.live
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?
            .session
            .command(command)
    }

    fn file_command(&mut self, command: Command) -> io::Result<()> {
        if self.transfer.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let guard = self.power.acquire_transfer(TRANSFER_BUDGET)?;
        self.command(command)?;
        self.last_progress = None;
        self.transfer = Some(guard);
        self.tasks.lease_started = Instant::now();
        Ok(())
    }

    fn reply_offer(&mut self, id: String, accept: bool) -> io::Result<()> {
        if self.pending_offer.as_ref() != Some(&id) {
            return Err(io::ErrorKind::NotFound.into());
        }
        if accept {
            self.file_command(Command::Accept(id))?;
        } else {
            self.command(Command::Reject(id))?;
        }
        self.pending_offer = None;
        Ok(())
    }

    async fn update(&mut self, update: Option<Update>) -> io::Result<()> {
        match update {
            Some(Update::Offer(offer)) => {
                if self.tasks.worker.is_some() || self.tasks.warning.is_some() {
                    let (_, peer) = self.identity()?;
                    self.command(Command::Reject(offer.id))?;
                    self.tasks.busy_offer = Some(store::Transfer {
                        name: offer.name,
                        peer,
                        size: offer.size,
                        received: true,
                    });
                    return Ok(());
                }
                // Core gives its single file slot to this offer. A locally queued send
                // may hold a power guard while its busy response is still pending.
                self.transfer = None;
                self.record("failed");
                let (id, peer) = self.identity()?;
                self.tasks.active = Some(store::Transfer {
                    name: offer.name.clone(),
                    peer,
                    size: offer.size,
                    received: true,
                });
                self.pending_offer = Some(offer.id.clone());
                if self.automatic.contains(&id) && self.reply_offer(offer.id.clone(), true).is_ok()
                {
                    return Ok(());
                }
                if !self.ipc.ready {
                    tasks::show_window();
                }
                self.event(
                    "file_offer",
                    json!({"transfer":offer.id,"name":offer.name,"size":offer.size}),
                )
                .await
            }
            Some(Update::Progress { id, bytes, size }) => {
                self.tasks.progress = bytes;
                if bytes == size
                    || self
                        .last_progress
                        .is_none_or(|at| at.elapsed() >= Duration::from_millis(250))
                {
                    self.last_progress = Some(Instant::now());
                    let name = self.tasks.active.as_ref().map(|t| t.name.as_str());
                    self.event(
                        "file_progress",
                        json!({"transfer":id,"bytes":bytes,"size":size,"name":name}),
                    )
                    .await?;
                }
                Ok(())
            }
            Some(Update::Saved(path)) => {
                self.transfer = None;
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("book");
                if let Some(t) = &mut self.tasks.active {
                    t.name = name.into();
                }
                self.record("saved");
                self.event("file_saved", json!({"name":name})).await
            }
            Some(Update::Sent(name)) => {
                self.transfer = None;
                self.record("sent");
                self.event("file_sent", json!({"name":name})).await
            }
            Some(Update::TransferError(message)) => {
                if let Some(rejected) = self.tasks.busy_offer.take() {
                    self.tasks.recent_dirty = true;
                    let _ = store::append(
                        rejected,
                        if message == "rejected" {
                            "rejected"
                        } else {
                            "failed"
                        },
                    );
                    if self.tasks.confirmed {
                        self.confirm(true).await?;
                    }
                    return Ok(());
                }
                self.record(match message.as_str() {
                    "cancelled" => "cancelled",
                    "rejected" => "rejected",
                    "outcome_unknown" | "saved_with_teardown_error" => "outcome_unknown",
                    _ => "failed",
                });
                if self.transfer.take().is_none() {
                    self.pending_offer = None;
                }
                self.event("file_error", json!({"message":message})).await
            }
            Some(Update::Error(message)) => self.event("error", json!({"message":message})).await,
            Some(Update::Closed) | None => self.disconnect().await,
        }
    }

    async fn cancel(&mut self) -> io::Result<()> {
        if self.tasks.worker.is_some() {
            self.tasks.cancel_worker();
            return Ok(());
        }
        if let Some(connecting) = &self.connecting {
            connecting.cancel();
            return self.event("stage", json!({"name":"cleaning_up"})).await;
        }
        if self.live.is_some() {
            return self.command(Command::Cancel);
        }
        self.disconnect().await
    }

    async fn disconnect(&mut self) -> io::Result<()> {
        let direct = self
            .live
            .as_ref()
            .is_some_and(|link| link.network == Network::P2p);
        if let Err(error) = self.close_radio().await {
            // The supervisor reports NotConnected even after a clean teardown
            // caused by loss of the original WLAN. Keep the UI alive only if
            // neither the secondary interface nor its ownership record remains.
            if !direct
                || error.kind() != io::ErrorKind::NotConnected
                || !group_released(
                    Path::new("/sys/class/net/p2p0"),
                    Path::new("/var/run/peer-connection-kindle-group"),
                )
            {
                return Err(error);
            }
            self.error(&error).await?;
        }
        self.event("idle", json!({})).await
    }

    async fn close_radio(&mut self) -> io::Result<()> {
        self.record("outcome_unknown");
        self.tasks.cancel_worker();
        if let Some(t) = self.tasks.busy_offer.take() {
            self.tasks.recent_dirty = true;
            let _ = store::append(t, "outcome_unknown");
        }
        if self.tasks.warning.take().is_some() {
            self.tasks.confirmed = false;
            self.tasks.detach();
            self.event(
                "export_error",
                json!({"reset":true,"message":"连接已断开，请重新分享"}),
            )
            .await?;
        }
        let connector = self.connecting.take();
        if let Some(connector) = &connector {
            connector.cancel();
        }
        let stopped = self.close_scan().await;
        let connecting = if let Some(connector) = connector {
            connector.close().await
        } else {
            Ok(())
        };
        let live = if let Some(link) = self.live.take() {
            link.close().await
        } else {
            Ok(())
        };
        self.transfer = None;
        self.pending_offer = None;
        stopped.and(connecting).and(live)
    }

    async fn cleanup(&mut self) -> io::Result<()> {
        let radio = self.close_radio().await;
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            let status = self.power.snapshot();
            if status.active_transfers == 0 && !status.cleanup_pending {
                return radio;
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            tokio::time::sleep(TICK).await;
        }
    }
}

fn group_released(interface: &Path, lease: &Path) -> bool {
    [interface, lease].iter().all(|path| {
        std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real on-device service and SQLite, with a fresh identity under a
    /// private temporary directory. No radio discovery, enrollment or UI.
    #[test]
    #[ignore]
    fn device_idle_service() {
        use rustix::net;
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        use std::thread;
        let cwd = std::env::current_dir().unwrap();
        assert!(
            cwd.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("mercury-test.")
        );
        assert_eq!(HOME, ".");
        std::fs::write("mock-overlay","#!/bin/sh\n[ \"$1\" = --managed ] || exit 1\necho started >> watch.log\nprintf 1\nexec sleep 60\n").unwrap();
        std::fs::set_permissions("mock-overlay", std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create("runtime")
            .unwrap();
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap(),
        );
        rt.block_on(async {
            let server = Server::start(Path::new(HOME)).unwrap();
            store::init().unwrap();
            store::set_overlay(false).unwrap();
            assert!(!store::overlay_enabled().unwrap());
            let mut app = App::open(server, rt.clone(), 0).unwrap();
            let ui = tokio::task::spawn_blocking(move || {
                let addr = net::SocketAddrUnix::new(cwd.join("mercury.sock")).unwrap();
                for lap in 0..2 {
                    // This test client shares the service process. Match the GTK
                    // client's CLOEXEC so the spawned watcher cannot keep it open.
                    let fd = net::socket_with(
                        net::AddressFamily::UNIX,
                        net::SocketType::SEQPACKET,
                        net::SocketFlags::CLOEXEC,
                        None,
                    )
                    .unwrap();
                    net::connect(&fd, &addr).unwrap();
                    let request = |id, op| {
                        let req = json!({"v":1,"gen":0,"id":id,"op":op}).to_string();
                        net::send(&fd, req.as_bytes(), net::SendFlags::empty()).unwrap();
                    };
                    let expect = |what: &str| {
                        let began = Instant::now();
                        let mut buf = [0u8; 512];
                        loop {
                            match net::recv(&fd, &mut buf[..], net::RecvFlags::DONTWAIT) {
                                Ok((n, _)) => {
                                    let packet =
                                        serde_json::from_slice::<Value>(&buf[..n]).unwrap();
                                    assert_eq!(packet["event"], what);
                                    break packet;
                                }
                                Err(rustix::io::Errno::AGAIN)
                                    if began.elapsed() < Duration::from_secs(3) =>
                                {
                                    thread::sleep(Duration::from_millis(10))
                                }
                                other => panic!("missing {what}: {other:?}"),
                            }
                        }
                    };
                    request(1, "hello");
                    expect("hello");
                    expect("idle");
                    assert_eq!(expect("overlay")["enabled"], lap == 1);
                    expect("recent");
                    let toggle =
                        json!({"v":1,"gen":0,"id":2,"op":"overlay","enabled":lap==0}).to_string();
                    net::send(&fd, toggle.as_bytes(), net::SendFlags::empty()).unwrap();
                    expect("ack");
                    if lap == 1 {
                        let button = expect("overlay");
                        assert_eq!(button["enabled"], false);
                        assert_eq!(button["starting"], false);
                        assert_eq!(
                            std::fs::read_to_string("watch.log")
                                .unwrap()
                                .lines()
                                .count(),
                            1
                        );
                        request(3, "shutdown");
                        expect("ack");
                    } else {
                        assert_eq!(expect("overlay")["starting"], true);
                        assert_eq!(expect("overlay")["enabled"], true);
                        drop(fd);
                        thread::sleep(Duration::from_secs(2));
                        for line in std::fs::read_to_string("/proc/self/status")
                            .unwrap()
                            .lines()
                            .filter(|s| s.starts_with("VmRSS:"))
                        {
                            println!("detached test process {line}");
                        }
                    }
                }
            });
            tokio::time::timeout(Duration::from_secs(13), app.drive())
                .await
                .unwrap()
                .unwrap();
            ui.await.unwrap();
            assert!(app.scan.is_none() && app.transfer.is_none());
            assert!(!store::overlay_enabled().unwrap());
            app.cleanup().await.unwrap();
        });
    }

    #[test]
    fn lost_group_requires_confirmed_cleanup_before_returning_to_idle() {
        let dir = tempfile::tempdir().unwrap();
        let interface = dir.path().join("p2p0");
        let lease = dir.path().join("lease");
        assert!(group_released(&interface, &lease));
        std::fs::create_dir(&lease).unwrap();
        assert!(!group_released(&interface, &lease));
        std::fs::remove_dir(&lease).unwrap();
        std::os::unix::fs::symlink("missing", &interface).unwrap();
        assert!(!group_released(&interface, &lease));
    }
}
