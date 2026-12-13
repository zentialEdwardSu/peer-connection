use crate::{
    args::{self, Command, Connect, Network, Peers, guid_string, hex},
    console::{self, Console, Interrupt},
    discovery::{Action, Discovery, Numbers, Selection},
    network::{self, Route, Station},
    presentation::plain,
    shell,
    state::{self, Book, PeerEntry, State},
};
use peer_platform::{BleDriver, BleRole, WifiRole};
use peer_platform_windows::WindowsPlatform;
use peer_runtime::{
    Error, PeerRuntime,
    bootstrap::production::{
        HandoffAuthentication, HandoffBle, HandoffRequest, HandoffSession, HandoffStage,
        Invitation, P2p, P2pClientMode, SpakeInvitation, establish_lan, establish_p2p,
    },
};
use std::{
    io,
    path::Path,
    process::ExitCode,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub type Result<T> = std::result::Result<T, Failure>;
type Terminal = Arc<Mutex<Console>>;

pub struct Failure {
    code: u8,
    message: String,
}

impl Failure {
    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    pub fn cancelled() -> Self {
        Self::new(130, "Cancelled.")
    }
    pub fn interface(_: io::Error) -> Self {
        Self::new(
            3,
            "The required Windows interface or permission is unavailable.",
        )
    }
    pub fn input(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::Interrupted | io::ErrorKind::UnexpectedEof => Self::cancelled(),
            io::ErrorKind::TimedOut => Self::new(5, "The operation timed out."),
            _ => Self::new(
                3,
                "The Windows operation or terminal input could not be completed.",
            ),
        }
    }
    pub fn authentication_io(_: io::Error) -> Self {
        Self::new(
            4,
            "The current discovery trust information could not be read.",
        )
    }
    pub fn recovery(adapter: [u8; 16]) -> Self {
        Self::new(
            7,
            format!(
                "WLAN cleanup could not be confirmed. Run peer-demo recover --adapter {}.",
                guid_string(adapter)
            ),
        )
    }
    pub fn discovery_cleanup(_: &io::Error) -> Self {
        Self::new(7, "BLE discovery stop could not be confirmed.")
    }
    fn runtime(error: Error) -> Self {
        match error {
            Error::Timeout | Error::Disconnected => {
                Self::new(5, "The connection timed out or was lost.")
            }
            Error::Io(error) => Self::input(error),
            _ => Self::new(
                4,
                "Authentication or trust verification failed. Review peer-demo peers before pairing again.",
            ),
        }
    }
}

pub fn run() -> ExitCode {
    let args = match args::parse(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("{error}\n{}", args::USAGE);
            return ExitCode::from(2);
        }
    };
    let result = execute(args);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", error.message);
            ExitCode::from(error.code)
        }
    }
}

fn execute(args: args::Args) -> Result<()> {
    match args.command {
        Command::Help => {
            println!("{}", args::USAGE);
            return Ok(());
        }
        Command::Devices => return network::devices(),
        _ => {}
    }
    let _interrupt = Interrupt::install().map_err(Failure::input)?;
    let state = State::open(args.state_dir).map_err(|_| {
        Failure::new(3, "Could not open private application state. Use a private account-owned directory and close other demo processes.")
    })?;
    let path = state::dll_path().map_err(|_| {
        Failure::new(
            3,
            "Place the matching notelink_windows.dll next to peer-demo.exe.",
        )
    })?;
    let platform = if matches!(args.command, Command::Connect(_)) {
        WindowsPlatform::load_for_ble_handoff(path)
    } else {
        WindowsPlatform::load(path)
    }
    .map_err(|_| Failure::new(3, "The native Windows bridge could not be loaded."))?;
    let executor = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(Failure::input)?;
    if let Command::Recover(guid) = args.command {
        let outcome = network::recover(
            &platform,
            &state,
            &executor,
            guid,
            Instant::now() + Duration::from_secs(120),
        )?;
        println!("WLAN {outcome} · {}", guid_string(guid));
        return Ok(());
    }
    let runtime = PeerRuntime::open_protected(state.runtime(), &platform).map_err(|_| {
        Failure::new(
            4,
            "The protected local identity or trust store could not be opened.",
        )
    })?;
    let mut book = state.book(&platform).map_err(Failure::authentication_io)?;
    match args.command {
        Command::Peers(command) => {
            peers(command, &executor, &runtime, &state, &platform, &mut book)
        }
        Command::Connect(options) => {
            connect(options, &executor, &runtime, &state, &platform, &mut book)
        }
        _ => unreachable!(),
    }
}

fn peers(
    command: Peers,
    executor: &tokio::runtime::Runtime,
    runtime: &PeerRuntime,
    state: &State,
    platform: &WindowsPlatform,
    book: &mut Book,
) -> Result<()> {
    let all = runtime.paired_peers();
    match command {
        Peers::List => {
            println!("Local public ID {}", hex(&runtime.peer_id()));
            if all.is_empty() {
                println!("No paired peers.");
            }
            for (id, resumable) in &all {
                print_peer(book, id, *resumable);
            }
            Ok(())
        }
        Peers::Show(id) => {
            let (_, resumable) = all
                .iter()
                .find(|(peer, _)| *peer == id)
                .ok_or_else(|| Failure::new(4, "That public ID is not pinned on this account."))?;
            print_peer(book, &id, *resumable);
            Ok(())
        }
        Peers::Forget(id) => {
            if !runtime.is_pinned(id) {
                return Err(Failure::new(
                    4,
                    "That public ID is not pinned on this account.",
                ));
            }
            let mut terminal = Console::open().map_err(Failure::input)?;
            terminal.status(&format!(
                "Forget {} from this account? The remote device keeps its own record. [y/N]",
                hex(&id)
            ));
            require_yes(&mut terminal, Instant::now() + Duration::from_secs(60))?;
            executor
                .block_on(runtime.revoke(id))
                .map_err(Failure::runtime)?;
            if runtime.is_pinned(id) {
                return Err(Failure::new(4, "The trust record could not be removed."));
            }
            book.remove(&hex(&id));
            state
                .save_book(platform, book)
                .map_err(Failure::authentication_io)?;
            terminal.status("Peer forgotten on this account.");
            Ok(())
        }
    }
}

fn print_peer(book: &Book, id: &[u8; 32], resumable: bool) {
    let id = hex(id);
    if let Some(peer) = book.get(&id) {
        let alias = peer
            .alias
            .as_deref()
            .map_or_else(|| "paired device".to_owned(), plain);
        println!(
            "{id} · {alias} · {} · {} · last_success_unix={} · BLE resume {}",
            plain(&peer.platform),
            plain(&peer.network),
            peer.last_success,
            if resumable { "ready" } else { "unavailable" }
        );
    } else {
        println!(
            "{id} · paired, pending app verification · BLE resume {}",
            if resumable { "ready" } else { "unavailable" }
        );
    }
}

fn require_yes(terminal: &mut Console, deadline: Instant) -> Result<()> {
    let answer = terminal
        .ask("confirm> ", false, deadline, &console::cancelled)
        .map_err(Failure::input)?;
    if answer.trim().eq_ignore_ascii_case("y") {
        Ok(())
    } else {
        Err(Failure::cancelled())
    }
}

struct Monitor(Option<tokio::task::JoinHandle<()>>);

impl Drop for Monitor {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

fn connect(
    options: Connect,
    executor: &tokio::runtime::Runtime,
    runtime: &PeerRuntime,
    state: &State,
    platform: &WindowsPlatform,
    book: &mut Book,
) -> Result<()> {
    let inbox = state::downloads()
        .map_err(|_| Failure::new(6, "The Downloads\\PeerDemo folder is unavailable."))?;
    let mut console = Console::open().map_err(Failure::input)?;
    if options.network == Network::P2p
        && let Some(pending) = state.pending(platform).map_err(Failure::interface)?
    {
        console.status(&format!(
            "A prior WLAN attempt on {} needs a recovery check before discovery. Continue? [y/N]",
            guid_string(pending)
        ));
        require_yes(&mut console, Instant::now() + Duration::from_secs(60))?;
        let outcome = network::recover(
            platform,
            state,
            executor,
            pending,
            Instant::now() + options.timeout,
        )?;
        console.status(&format!("WLAN {outcome}"));
    }
    let route = Route::choose(&options, runtime, &mut console)?;
    let monitor = if let Route::Lan(lan) = &route {
        let lease = lan.lease.clone();
        Some(executor.spawn(async move {
            loop {
                let interface = lease.clone();
                if tokio::task::spawn_blocking(move || interface.refresh_loss())
                    .await
                    .is_err()
                    || lease.loss().is_lost()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }))
    } else {
        None
    };
    let _monitor = Monitor(monitor);
    let terminal = Arc::new(Mutex::new(console));
    let ble = platform.ble().map_err(Failure::interface)?;
    if !ble.supports_dual_discovery() || !ble.supports_confirmed_stop() {
        return Err(Failure::new(
            3,
            "This Windows configuration cannot run the required versioned concurrent BLE discovery.",
        ));
    }
    let mut numbers = Numbers::default();
    let mut station = None;
    let selection = loop {
        let mut discovery = Discovery {
            network: options.network,
            runtime,
            book,
            terminal: &terminal,
            numbers: &mut numbers,
            driver: ble.clone(),
            station_ready: station.is_some(),
            lan: match &route {
                Route::Lan(lan) => Some(&*lan.lease),
                Route::P2p(_) => None,
            },
        };
        match discovery.run()? {
            Action::Exit => return Ok(()),
            Action::Selected(selection) => break selection,
            Action::PrepareStation => {
                let Route::P2p(adapter) = &route else {
                    unreachable!()
                };
                let deadline = Instant::now() + options.timeout;
                terminal
                    .lock()
                    .unwrap()
                    .status("Discovery paused while Windows checks the selected station adapter.");
                let outcome = network::recover(platform, state, executor, adapter.guid, deadline)?;
                terminal.lock().unwrap().status(&format!("WLAN {outcome}"));
                station = Some(Station::prepare(
                    platform,
                    executor,
                    &mut terminal.lock().unwrap(),
                    adapter,
                    options.allow_uplink_change,
                    deadline,
                )?);
                terminal
                    .lock()
                    .unwrap()
                    .status("Station verified. Select the device again from the refreshed list.");
            }
        }
    };
    handoff(
        options, executor, runtime, state, platform, book, &terminal, &route, station, selection,
        &inbox,
    )
}

fn deferred(terminal: &Terminal, side: BleRole) -> Invitation<'static> {
    let terminal = terminal.clone();
    Invitation::Deferred(Box::new(move |deadline, is_cancelled| {
        if side == BleRole::Peripheral {
            let invitation =
                SpakeInvitation::generate(deadline.saturating_duration_since(Instant::now()))
                    .map_err(io::Error::other)?;
            terminal
                .lock()
                .unwrap()
                .reveal(invitation.code().map_err(io::Error::other)?)?;
            return Ok(invitation);
        }
        let mut console = terminal.lock().unwrap();
        console.status("Enter the six-digit code displayed on the other device.");
        loop {
            let value = console.ask("PIN> ", true, deadline, is_cancelled)?;
            if value.len() == 6 && value.bytes().all(|byte| byte.is_ascii_digit()) {
                return SpakeInvitation::new(
                    &value,
                    deadline.saturating_duration_since(Instant::now()),
                )
                .map_err(io::Error::other);
            }
            console.status("Enter exactly six digits.");
        }
    }))
}

fn discard_selection(selection: &Selection) -> Result<()> {
    selection
        .ble
        .stop(selection.ble.generation())
        .map_err(|error| Failure::discovery_cleanup(&error))
}

#[allow(clippy::too_many_arguments)]
fn handoff(
    options: Connect,
    executor: &tokio::runtime::Runtime,
    runtime: &PeerRuntime,
    state: &State,
    platform: &WindowsPlatform,
    book: &mut Book,
    terminal: &Terminal,
    route: &Route,
    station: Option<Station>,
    selection: Selection,
    inbox: &Path,
) -> Result<()> {
    let role = selection.ble.role();
    let station = if role == BleRole::Central {
        station
    } else {
        None
    };
    let port = (role == BleRole::Peripheral).then_some(options.port);
    if let Some(station) = &station
        && state.pending_begin(platform, station.adapter).is_err()
    {
        discard_selection(&selection)?;
        return Err(Failure::recovery(station.adapter));
    }
    let wireless = match route {
        Route::Lan(_) => None,
        Route::P2p(adapter) => {
            let (driver, client_mode) = match (&station, role) {
                (Some(station), BleRole::Central) => (
                    station.driver.clone(),
                    Some(P2pClientMode::LegacySta {
                        allow_uplink_change: station.consent,
                    }),
                ),
                (_, BleRole::Peripheral) => {
                    match network::driver(platform, adapter.guid, WifiRole::P2pGo, false) {
                        Ok(driver) => (Arc::new(driver), None),
                        Err(error) => {
                            discard_selection(&selection)?;
                            return Err(error);
                        }
                    }
                }
                _ => {
                    discard_selection(&selection)?;
                    return Err(Failure::new(
                        3,
                        "Station consent and recovery verification are required.",
                    ));
                }
            };
            Some(P2p {
                driver,
                port,
                client_mode,
                preferred_frequency_mhz: None,
                udp_unavailable: false,
                wrong_credentials: false,
            })
        }
    };
    let authentication = match (selection.peer, role) {
        (Some(peer), _) => HandoffAuthentication::Resume(peer),
        (None, BleRole::Central) => HandoffAuthentication::Pair(deferred(terminal, role)),
        (None, BleRole::Peripheral) => HandoffAuthentication::Incoming {
            invitation: Some(deferred(terminal, role)),
        },
    };
    let nonce = selection.ble.hint().bytes()[2..6]
        .try_into()
        .expect("four-byte D1 nonce");
    let request = HandoffRequest {
        ble: HandoffBle::Selected(selection.ble),
        authentication,
        deadline: Instant::now() + options.timeout,
        cancelled: Arc::new(console::cancelled),
    };
    status(terminal, "Authenticating the selected connection.");
    let mut on_stage = |stage| {
        let mut console = terminal.lock().unwrap();
        console.clear_secret();
        let message = match stage {
            HandoffStage::AdvertisingReady => "BLE advertising ready.",
            HandoffStage::BleStopped => "BLE stopped.",
            HandoffStage::WirelessReady => "Wireless route verified.",
            HandoffStage::SessionReady => {
                "Authenticated session established. Checking application compatibility."
            }
        };
        console.status(message);
        Ok(())
    };
    let established = match (route, wireless.as_ref()) {
        (Route::Lan(lan), _) => establish_lan(executor, &lan.scope, request, port, &mut on_stage),
        (_, Some(wireless)) => establish_p2p(executor, runtime, request, wireless, &mut on_stage),
        _ => unreachable!(),
    };
    terminal.lock().unwrap().clear_secret();
    let established = match established {
        Ok(session) => session,
        Err(error) => {
            let original = if console::cancelled() {
                Failure::cancelled()
            } else {
                Failure::runtime(error)
            };
            if let Some(station) = &station {
                let outcome = station
                    .finish(platform, state, false, true)
                    .inspect_err(|_| {
                        status(terminal, &format!("Earlier error · {}", original.message));
                    })?;
                status(terminal, &format!("WLAN {outcome}"));
            }
            return Err(original);
        }
    };
    let disrupted = station
        .as_ref()
        .is_some_and(|station| station.driver.legacy_sta_status().uplink_changed == Some(true));
    let config = demo_core::Config {
        platform: "windows".into(),
        network: options.network.as_str().into(),
        central: role == BleRole::Central,
        nonce,
        remote: selection.remote.map(str::to_owned),
        inbox: inbox.to_owned(),
        kindle: false,
        disrupted,
    };
    let info = *established.info();
    let application = executor.block_on(async {
        let mut session = start_session(&established, config).await?;
        let id = hex(&info.peer_id);
        let alias = book.get(&id).and_then(|previous| previous.alias.clone());
        book.insert(
            id,
            PeerEntry {
                alias,
                platform: session.remote().to_owned(),
                network: options.network.as_str().into(),
                last_success: state::now(),
            },
        );
        if state.save_book(platform, book).is_err() {
            status(
                terminal,
                "The session is active. The private device book could not be updated.",
            );
        }
        let result = shell::run(
            &mut session,
            &info,
            terminal,
            inbox,
            platform,
            state,
            disrupted,
        )
        .await;
        session.shutdown().await;
        result
    });
    status(
        terminal,
        "Closing the connection and checking wireless cleanup.",
    );
    let shutdown = executor.block_on(established.shutdown());
    if let Some(station) = &station {
        let outcome = station
            .finish(platform, state, true, shutdown.is_ok())
            .inspect_err(|_| {
                if let Err(original) = &application {
                    status(terminal, &format!("Earlier error · {}", original.message));
                }
            })?;
        status(terminal, &format!("WLAN {outcome}"));
    }
    if shutdown.is_err() {
        if let Err(original) = &application {
            status(terminal, &format!("Earlier error · {}", original.message));
        }
        return Err(Failure::new(7, "Wireless cleanup could not be confirmed."));
    }
    if let Route::Lan(lan) = route {
        let lost = lan.lease.loss().is_lost();
        lan.lease
            .close()
            .map_err(|_| Failure::new(7, "The local interface lease did not close cleanly."))?;
        if lost && !console::cancelled() {
            return Err(Failure::new(5, "The selected LAN interface was lost."));
        }
    }
    application
}

async fn start_session(
    handoff: &HandoffSession,
    config: demo_core::Config,
) -> Result<demo_core::Session> {
    tokio::select! {
        connected = demo_core::Session::start(handoff.peer().clone(), config) => connected.map_err(|_| {
            Failure::new(4, "Application compatibility could not be confirmed. An authenticated pin may already be present." )
        }),
        () = async { while !console::cancelled() { tokio::time::sleep(Duration::from_millis(40)).await; } } => Err(Failure::cancelled()),
    }
}

fn status(terminal: &Terminal, message: &str) {
    terminal.lock().unwrap().status(message);
}
