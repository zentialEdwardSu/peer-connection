use crate::{
    args::{self, Command, Connect, Network, Peers, guid_string, hex},
    console::{self, Console, Interrupt},
    discovery::{Action, Discovery, Numbers, Selection},
    network::{self, Route, Station},
    shell,
    state::{self, State},
};
use peer_platform::{BleDriver, BleRole};
use peer_platform_windows::WindowsPlatform;
use peer_runtime::{
    Error, PeerRuntime,
    bootstrap::{
        ConnectOptions, ConnectionRoute, HandoffSession, HandoffStage, PairingInvitation,
        SpakeInvitation,
    },
};
use std::{
    io,
    process::ExitCode,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub type Result<T> = std::result::Result<T, Failure>;
struct App {
    executor: tokio::runtime::Runtime,
    runtime: PeerRuntime,
    state: State,
    platform: WindowsPlatform,
}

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
    pub fn authentication_io(_: io::Error) -> Self {
        Self::new(4, "Cannot read pairing information.")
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
    pub fn discovery_cleanup(_: io::Error) -> Self {
        Self::new(7, "BLE discovery stop could not be confirmed.")
    }
    fn runtime(error: Error) -> Self {
        match error {
            Error::Timeout | Error::Disconnected => {
                Self::new(5, "The connection timed out or was lost.")
            }
            Error::Io(error) => Self::from(error),
            _ => Self::new(4, "Authentication failed. Check peer-demo peers."),
        }
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::Interrupted | io::ErrorKind::UnexpectedEof => Self::cancelled(),
            io::ErrorKind::TimedOut => Self::new(5, "The operation timed out."),
            _ => Self::new(3, "Windows or console operation failed."),
        }
    }
}

pub fn run() -> ExitCode {
    let args = args::parse(std::env::args().skip(1))
        .map_err(|error| Failure::new(2, format!("{error}\n{}", args::USAGE)));
    match args.and_then(execute) {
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
    let _interrupt = Interrupt::install()?;
    let state = State::open(args.state_dir)
        .map_err(|_| Failure::new(3, "Private state unavailable or already in use."))?;
    let path = state::dll_path()
        .map_err(|_| Failure::new(3, "Missing notelink_windows.dll next to peer-demo.exe."))?;
    let platform = if matches!(args.command, Command::Connect(_)) {
        WindowsPlatform::load_for_ble_handoff(path)
    } else {
        WindowsPlatform::load(path)
    }
    .map_err(|_| Failure::new(3, "The native Windows bridge could not be loaded."))?;
    if let Command::Recover(guid) = args.command {
        let outcome = network::recover(
            &platform,
            &state,
            guid,
            Instant::now() + Duration::from_secs(120),
        )?;
        println!("WLAN {outcome} · {}", guid_string(guid));
        return Ok(());
    }
    let executor = tokio::runtime::Runtime::new()?;
    let runtime = PeerRuntime::open_protected(state.runtime(), &platform)
        .map_err(|_| Failure::new(4, "Cannot open protected identity or trust store."))?;
    let app = App {
        executor,
        runtime,
        state,
        platform,
    };
    match args.command {
        Command::Peers(command) => app.peers(command),
        Command::Connect(options) => app.connect(options),
        _ => unreachable!(),
    }
}

impl App {
    fn peers(&self, command: Peers) -> Result<()> {
        let peers = self.runtime.paired_peers();
        let show = |id, resume: bool| {
            let status = if resume { "ready" } else { "unavailable" };
            println!("{} · BLE resume {status}", hex(id));
        };
        let id = match command {
            Peers::List => {
                println!("Local public ID {}", hex(self.runtime.peer_id()));
                if peers.is_empty() {
                    println!("No paired peers.");
                }
                for (id, resume) in peers {
                    show(id, resume);
                }
                return Ok(());
            }
            Peers::Show(id) | Peers::Forget(id) => id,
        };
        let (_, resume) = peers
            .into_iter()
            .find(|(peer, _)| *peer == id)
            .ok_or_else(|| Failure::new(4, "Unknown peer ID."))?;
        if matches!(command, Peers::Forget(_)) {
            let mut console = Console::open()?;
            console.status(&format!("Forget {} on this account? [y/N]", hex(id)));
            require_yes(&mut console, Instant::now() + Duration::from_secs(60))?;
            self.executor
                .block_on(self.runtime.revoke(id))
                .map_err(Failure::runtime)?;
            console.status("Peer forgotten on this account.");
        } else {
            show(id, resume);
        }
        Ok(())
    }

    fn connect(&self, options: Connect) -> Result<()> {
        let inbox = state::downloads()
            .map_err(|_| Failure::new(6, "The Downloads\\PeerDemo folder is unavailable."))?;
        let mut console = Console::open()?;
        if options.network == Network::P2p
            && let Some(pending) = self.state.pending(&self.platform)?
        {
            console.status(&format!(
                "Check interrupted WLAN attempt on {} before discovery? [y/N]",
                guid_string(pending)
            ));
            require_yes(&mut console, Instant::now() + Duration::from_secs(60))?;
            let outcome = network::recover(
                &self.platform,
                &self.state,
                pending,
                Instant::now() + options.timeout,
            )?;
            console.status(&format!("WLAN {outcome}"));
        }
        let route = Route::choose(&options, &mut console)?;
        let _monitor = route.monitor(&self.executor);
        let ble = self.platform.ble()?;
        let mut station = None;
        let mut discovery = Discovery {
            network: options.network,
            runtime: &self.runtime,
            terminal: &mut console,
            numbers: Numbers::default(),
            driver: ble,
            station_ready: false,
            lan: match &route {
                Route::Lan(lan) => Some(&*lan.lease),
                Route::P2p(_) => None,
            },
        };
        let selection = loop {
            match discovery.run()? {
                Action::Exit => return Ok(()),
                Action::Selected(selection) => break selection,
                Action::PrepareStation => {
                    let Route::P2p(adapter) = &route else {
                        unreachable!()
                    };
                    let deadline = Instant::now() + options.timeout;
                    let outcome =
                        network::recover(&self.platform, &self.state, adapter.guid, deadline)?;
                    discovery.terminal.status(&format!("WLAN {outcome}"));
                    station = Some(Station::prepare(
                        &self.platform,
                        discovery.terminal,
                        adapter,
                        options.allow_uplink_change,
                        deadline,
                    )?);
                    discovery.station_ready = true;
                    discovery.terminal.status(
                        "Station verified. Select the device again from the refreshed list.",
                    );
                }
            }
        };

        let role = selection.ble.role();
        let station = station.filter(|_| role == BleRole::Central);
        let authorized = match route.authorize(&self.platform, &self.state, role, station.as_ref())
        {
            Ok(route) => route,
            Err(error) => {
                selection
                    .ble
                    .stop(selection.ble.generation())
                    .map_err(Failure::discovery_cleanup)?;
                return Err(error);
            }
        };
        let mut config = demo_core::Config {
            platform: "windows".into(),
            network: options.network.as_str().into(),
            central: role == BleRole::Central,
            nonce: selection.ble.hint().nonce(),
            remote: selection.remote.map(str::to_owned),
            inbox,
            kindle: false,
            disrupted: false,
        };
        let opened = self.open(&mut console, &options, selection, authorized);
        let established = opened.is_ok();
        let (session, closed) = match opened {
            Ok(link) => {
                config.disrupted = station.as_ref().is_some_and(Station::disrupted);
                let result = self.executor.block_on(chat(&mut console, &link, config));
                console.status("Closing the connection and checking wireless cleanup.");
                (result, self.executor.block_on(link.shutdown()).is_ok())
            }
            Err(error) => (Err(error), true),
        };
        let cleanup = if let Some(station) = station {
            station
                .finish(&self.platform, &self.state, established, closed)
                .map(|outcome| console.status(&format!("WLAN {outcome}")))
        } else {
            Ok(())
        };
        if cleanup.is_err() || !closed {
            if let Err(original) = &session {
                console.status(&format!("Earlier error · {}", original.message));
            }
            cleanup?;
            return Err(Failure::new(7, "Wireless cleanup could not be confirmed."));
        }
        if let Route::Lan(lan) = route {
            let lost = lan.lease.is_lost();
            lan.lease
                .close()
                .map_err(|_| Failure::new(7, "The local interface lease did not close cleanly."))?;
            if established && lost && !console::cancelled() {
                return Err(Failure::new(5, "The selected LAN interface was lost."));
            }
        }
        session
    }

    fn open(
        &self,
        console: &mut Console,
        options: &Connect,
        selected: Selection,
        route: ConnectionRoute,
    ) -> Result<HandoffSession> {
        console.status("Authenticating the selected connection.");
        let terminal = Mutex::new(console);
        let mut connection = ConnectOptions::new(route, Instant::now() + options.timeout);
        connection.peer = selected.peer;
        connection.invitation = selected
            .peer
            .is_none()
            .then(|| deferred(&terminal, selected.ble.role()));
        connection.listen_port = options.port;
        connection.cancelled = Arc::new(console::cancelled);
        connection.on_stage = Some(Box::new(|stage| {
            let mut console = terminal.lock().unwrap();
            console.clear_secret();
            if matches!(stage, HandoffStage::BleStopped) {
                console.status("BLE stopped.");
            }
            Ok(())
        }));
        let result = self
            .runtime
            .connect_selected(&self.executor, selected.ble, connection);
        terminal.into_inner().unwrap().clear_secret();
        result.map_err(|error| {
            if console::cancelled() {
                Failure::cancelled()
            } else {
                Failure::runtime(error)
            }
        })
    }
}

async fn chat(
    console: &mut Console,
    link: &HandoffSession,
    config: demo_core::Config,
) -> Result<()> {
    let mut session = demo_core::Session::start(link.peer().clone(), config)
        .await
        .map_err(|_| Failure::new(4, "Application handshake failed."))?;
    let result = shell::run(&mut session, link.info(), console).await;
    session.shutdown().await;
    result
}

pub fn require_yes(terminal: &mut Console, deadline: Instant) -> Result<()> {
    let answer = terminal.ask("confirm> ", false, deadline, &console::cancelled)?;
    if answer.trim().eq_ignore_ascii_case("y") {
        Ok(())
    } else {
        Err(Failure::cancelled())
    }
}

fn deferred<'a>(terminal: &'a Mutex<&mut Console>, side: BleRole) -> PairingInvitation<'a> {
    PairingInvitation::Deferred(Box::new(move |deadline, cancelled| {
        let mut console = terminal.lock().unwrap();
        let remaining = || deadline.saturating_duration_since(Instant::now());
        if side == BleRole::Peripheral {
            let code = SpakeInvitation::generate(remaining()).map_err(io::Error::other)?;
            console.reveal(code.code().map_err(io::Error::other)?)?;
            Ok(code)
        } else {
            let pin = console.ask("PIN> ", true, deadline, cancelled)?;
            SpakeInvitation::new(&pin, remaining()).map_err(io::Error::other)
        }
    }))
}
