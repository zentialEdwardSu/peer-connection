mod aliases;
mod connection;
mod discovery;

use std::{
    future::pending,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use demo_core::{Command, Update};
use peer_platform::BleEvent;
use peer_platform_kindle::{KindleBleDriver, KindlePowerManager, KindleTransferGuard};
use peer_runtime::{Carrier, PeerRuntime};
use serde_json::{Value, json};
use tokio::{
    runtime::Runtime,
    signal::unix::{SignalKind, signal},
};

use crate::{
    documents::Browser,
    ipc::{Ipc, Network, Op, Request},
};
use aliases::Aliases;
use connection::{ConnectEvent, Connecting, Context, Link, runtime_error};
use discovery::{Auth, Row, Scan};

const DOCUMENTS: &str = "/mnt/us/documents";
const INBOX: &str = "/mnt/us/documents/PeerDemo";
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
        let ipc = Ipc::inherited()?;
        let hello = ipc.recv().await?;
        if hello.generation != 0 || !matches!(hello.op, Op::Hello {}) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut app = match App::open(ipc, executor.clone(), hello.id) {
            Ok(app) => app,
            Err(error) => return Err(error),
        };
        let result = app.event("hello", json!({})).await;
        let loop_result = match result {
            Ok(()) => app.drive().await,
            Err(error) => Err(error),
        };
        let cleanup = app.cleanup().await;
        if cleanup.is_err() {
            let _ = app
                .event(
                    "error",
                    json!({"message":"Kindle cleanup could not be confirmed"}),
                )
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
    ipc: Ipc,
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
}

enum Input {
    Request(io::Result<Request>),
    Connecting(Option<ConnectEvent>),
    Connected(Option<Update>),
    Tick,
    Signal,
}

impl App {
    fn open(ipc: Ipc, executor: Arc<Runtime>, last_request: u64) -> io::Result<Self> {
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
                request = self.ipc.recv() => Input::Request(request),
                update = async {
                    if let Some(connection) = &mut self.connecting { connection.events.recv().await }
                    else { pending().await }
                } => Input::Connecting(update),
                update = async {
                    if let Some(link) = &mut self.live { link.session.next().await }
                    else { pending().await }
                } => Input::Connected(update),
                _ = tick.tick() => Input::Tick,
            };
            match input {
                Input::Signal => return Ok(()),
                Input::Request(request) => {
                    if !self.request(request?).await? {
                        return Ok(());
                    }
                }
                Input::Connecting(update) => self.connection(update).await?,
                Input::Connected(update) => self.update(update).await?,
                Input::Tick => self.tick().await?,
            }
        }
    }

    async fn event(&self, name: &str, fields: Value) -> io::Result<()> {
        self.ipc.event(self.generation, name, fields).await
    }

    async fn error(&self, cause: &io::Error) -> io::Result<()> {
        let message = match cause.kind() {
            io::ErrorKind::TimedOut => "Connection or operation timed out",
            io::ErrorKind::Interrupted => "Operation cancelled",
            io::ErrorKind::PermissionDenied => {
                "Authentication or radio policy rejected the request"
            }
            io::ErrorKind::NotConnected | io::ErrorKind::AddrNotAvailable => {
                "The selected network is unavailable"
            }
            io::ErrorKind::NotFound => "The selection is unavailable. Refresh and try again",
            io::ErrorKind::InvalidInput => "Invalid input for the current screen",
            io::ErrorKind::AlreadyExists => "A file or connection operation is already active",
            io::ErrorKind::Unsupported => "This operation is unavailable on the device",
            _ => "The local operation failed",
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
            Op::Discover { network } => self.start_scan(network).await,
            Op::Select { row } => {
                self.select(row)?;
                self.event("stage", json!({"name":"connecting"})).await
            }
            Op::Pin { code } => self
                .connecting
                .as_mut()
                .ok_or(io::ErrorKind::NotConnected)?
                .code(code),
            Op::Text { text } => self.command(Command::Text(text)),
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
                self.file_command(Command::Handle(name, file))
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

    async fn start_scan(&mut self, network: Network) -> io::Result<()> {
        self.start_scan_with_history(network, Vec::new()).await
    }

    async fn start_scan_with_history(
        &mut self,
        network: Network,
        previous_scan: Vec<Row>,
    ) -> io::Result<()> {
        if self.scan_cleanup_failed {
            return Err(io::Error::other(
                "previous scan cleanup could not be confirmed",
            ));
        }
        if self.connecting.is_some() || self.live.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(io::ErrorKind::InvalidData)?;
        let ble = self.ble.clone();
        let scan = async {
            self.close_scan().await?;
            tokio::task::spawn_blocking(move || Scan::start(ble, generation, network, previous_scan))
                .await
                .map_err(io::Error::other)?
        }
        .await;
        let scan = match scan {
            Ok(scan) => scan,
            Err(error) => {
                self.event("idle", json!({})).await?;
                return Err(error);
            }
        };
        let address = scan.address;
        self.scan = Some(scan);
        self.generation = generation;
        self.event(
            "scanning",
            json!({"network":network.name(),"address":address.source,"prefix":address.prefix}),
        )
        .await
    }

    async fn close_scan(&mut self) -> io::Result<()> {
        if let Some(scan) = self.scan.take() {
            let closed = tokio::task::spawn_blocking(move || scan.close())
                .await
                .map_err(io::Error::other)
                .and_then(|result| result);
            if closed.is_err() {
                self.scan_cleanup_failed = true;
            }
            closed?;
        }
        Ok(())
    }

    fn select(&mut self, id: u64) -> io::Result<()> {
        let (row, auth) = self
            .scan
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?
            .select(id)?;
        let context = Context {
            executor: self.executor.clone(),
            runtime: self.runtime.clone(),
            power: self.power.clone(),
            inbox: INBOX.into(),
        };
        let scan = self.scan.take().expect("selected scan");
        self.connecting = Some(Connecting::start(context, scan, row, auth)?);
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
            Some(ConnectEvent::Stage(stage)) => {
                use peer_runtime::bootstrap::production::HandoffStage;
                let stage = match stage {
                    HandoffStage::AdvertisingReady => "advertising_ready",
                    HandoffStage::BleStopped => "ble_stopped",
                    HandoffStage::WirelessReady => "wireless_ready",
                    HandoffStage::SessionReady => "associating",
                };
                self.event("stage", json!({"name":stage})).await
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
                    };
                    let network = link.network.name();
                    self.live = Some(*link);
                    let peer = aliases::format(info.peer_id);
                    self.event(
                        "session",
                        json!({"peer":peer,"name":self.aliases.name(info.peer_id),
                        "network":network,"carrier":carrier,"frequency":info.frequency_mhz}),
                    )
                    .await
                } else {
                    if let Err(error) = result
                        && !cancelled
                    {
                        self.error(&runtime_error(error)).await?;
                    }
                    self.event("idle", json!({})).await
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
        let Some(mut scan) = self.scan.take() else {
            return Ok(());
        };
        let (mut scan, ble) = tokio::task::spawn_blocking(move || {
            let result = scan.poll();
            (scan, result)
        })
        .await
        .map_err(io::Error::other)?;
        let network = scan.network;
        let restart = matches!(ble, Ok(Some(BleEvent::Stopped { .. })))
            || scan.round_expired() && ble.is_ok();
        if restart {
            let history = scan.take_match_history();
            self.scan = Some(scan);
            if let Err(error) = self.start_scan_with_history(network, history).await {
                self.error(&error).await?;
            }
            return Ok(());
        }
        self.scan = Some(scan);
        match ble {
            Ok(Some(BleEvent::CandidateFound { candidate, .. })) => {
                let scan = self.scan.as_mut().expect("active scan");
                let id = candidate.id;
                let previous = scan.rows.iter().any(|row| row.id == id);
                if let Some(row) = scan.found(&self.runtime, candidate)? {
                    let colliding = scan
                        .rows
                        .iter()
                        .copied()
                        .filter(|other| other.short_mark() == row.short_mark())
                        .collect::<Vec<_>>();
                    for row in colliding {
                        self.candidate(row).await?;
                    }
                } else if previous {
                    self.event("candidate_lost", json!({"row":id.0})).await?;
                }
            }
            Ok(Some(BleEvent::Failed { .. })) | Err(_) => {
                self.close_scan().await.ok();
                self.error(&io::ErrorKind::NotConnected.into()).await?;
                self.event("idle", json!({})).await?;
                return Ok(());
            }
            _ => {}
        }
        let (changed, removed) = self.scan.as_mut().expect("active scan").expire();
        for row in changed {
            self.candidate(row).await?;
        }
        for id in removed {
            self.event("candidate_lost", json!({"row":id.0})).await?;
        }
        Ok(())
    }

    async fn candidate(&self, row: Row) -> io::Result<()> {
        let [a, b, c, d] = row.nonce();
        let collision = self.scan.as_ref().is_some_and(|scan| {
            scan.rows
                .iter()
                .any(|other| other.id != row.id && other.short_mark() == row.short_mark())
        });
        let mark = if collision {
            format!("{a:02X}{b:02X}{c:02X}{d:02X}")
        } else {
            format!("{c:02X}{d:02X}")
        };
        let name = match row.auth {
            Some(Auth::Resume(peer)) => self.aliases.name(peer),
            _ => row.platform().to_owned(),
        };
        self.event("candidate", json!({"row":row.id.0,"platform":row.platform(),"mark":mark,"name":name,
            "paired":matches!(row.auth, Some(Auth::Resume(_))),"enabled":row.enabled(),"rssi":row.rssi})).await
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
            self.event("peer", json!({"peer":aliases::format(peer),"name":self.aliases.name(peer),"resume":resume})).await?;
        }
        Ok(())
    }

    async fn forget(&mut self, peer: &str) -> io::Result<()> {
        let id = aliases::parse(peer).ok_or(io::ErrorKind::InvalidInput)?;
        if self.live.is_some() || self.connecting.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        self.runtime.revoke(id).await.map_err(runtime_error)?;
        if let Some(scan) = &mut self.scan {
            scan.clear_match_history();
            for row in std::mem::take(&mut scan.rows) {
                self.ipc
                    .event(self.generation, "candidate_lost", json!({"row":row.id.0}))
                    .await?;
            }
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
            Some(Update::Text(text)) => self.event("text", json!({"text":text})).await,
            Some(Update::Offer(offer)) => {
                // Core gives its single file slot to this offer. A locally queued send
                // may hold a power guard while its busy response is still pending.
                self.transfer = None;
                self.pending_offer = Some(offer.id.clone());
                self.event(
                    "file_offer",
                    json!({"transfer":offer.id,"name":offer.name,"size":offer.size}),
                )
                .await
            }
            Some(Update::Progress { id, bytes, size }) => {
                if bytes == size
                    || self
                        .last_progress
                        .is_none_or(|at| at.elapsed() >= Duration::from_millis(250))
                {
                    self.last_progress = Some(Instant::now());
                    self.event(
                        "file_progress",
                        json!({"transfer":id,"bytes":bytes,"size":size}),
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
                self.event("file_saved", json!({"name":name})).await
            }
            Some(Update::Sent(name)) => {
                self.transfer = None;
                self.event("file_sent", json!({"name":name})).await
            }
            Some(Update::TransferError(message)) => {
                if self.transfer.take().is_none() {
                    self.pending_offer = None;
                }
                self.event("file_error", json!({"message":message})).await
            }
            Some(Update::Error(message)) => self.event("error", json!({"message":message})).await,
            Some(Update::Closed) | None => self.disconnect().await,
            Some(Update::Delivered(text)) => self.event("text_sent", json!({"text":text})).await,
        }
    }

    async fn cancel(&mut self) -> io::Result<()> {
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
        self.close_radio().await?;
        self.event("idle", json!({})).await
    }

    async fn close_radio(&mut self) -> io::Result<()> {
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
