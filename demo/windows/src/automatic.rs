use crate::{
    app::{Failure, Result, chat, require_yes},
    args::Picker,
    console::{self, Console},
    gui::Event,
    network::{self, Route, SelectedLan, Station},
    presentation::{DiscoveryCommand, discovery_command},
    settings::Devices,
    state::State,
};
use peer_platform::{BleRole, bluetooth::BluetoothPairingMode};
use peer_platform_windows::{WindowsPairingDialog, WindowsPlatform, WindowsRfcomm};
use peer_runtime::{
    Carrier, ConnectedPeer, Device, DiscoveryEvent, DiscoverySources, Error, LinkSelection,
    PathKind, PeerRuntime, PeerSdk, SessionPaths,
    bootstrap::{ConnectionRoute, SpakeInvitation, WifiDirectOptions},
};
use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{runtime::Runtime, time::timeout};

type Terminal = Arc<Mutex<Console>>;
type StationSlot = Arc<Mutex<Option<Station>>>;
type PickerDisplay = (Vec<(u64, String, bool)>, Vec<(u64, String)>);

pub(crate) fn medium_name(path: PathKind) -> &'static str {
    match path {
        PathKind::Bluetooth => "蓝牙",
        PathKind::Lan => "局域网",
        PathKind::DirectWifi => "Wi-Fi 直连",
        PathKind::Hotspot => "热点",
        PathKind::Usb => "USB",
    }
}

pub(crate) fn route(value: &str) -> Option<LinkSelection> {
    Some(LinkSelection::new(match value {
        "lan" => PathKind::Lan,
        "p2p" | "direct_wifi" => PathKind::DirectWifi,
        "hotspot" => PathKind::Hotspot,
        "usb" => PathKind::Usb,
        "bluetooth" => PathKind::Bluetooth,
        _ => return None,
    }))
}

pub(crate) fn protocol(value: &str) -> Option<Carrier> {
    match value {
        "tcp" => Some(Carrier::Tcp),
        "quic" => Some(Carrier::Quic),
        "rfcomm" => Some(Carrier::Rfcomm),
        _ => None,
    }
}

fn exact_choice(line: &str) -> Option<(u64, bool, Carrier)> {
    let mut words = line.split_whitespace();
    let incoming = match words.next()? {
        "select" => false,
        "accept" => true,
        _ => return None,
    };
    let id = crate::args::decimal(words.next()?)?;
    let carrier = protocol(words.next()?)?;
    words.next().is_none().then_some((id, incoming, carrier))
}

fn sdk_error(error: Failure) -> Error {
    if console::cancelled() || error.message == "Cancelled." {
        Error::Cancelled
    } else {
        Error::Io(io::Error::other(error.message))
    }
}

fn authorize_direct(
    platform: &WindowsPlatform,
    state: &State,
    terminal: &Terminal,
    station: &StationSlot,
    role: BleRole,
    deadline: Instant,
) -> Result<WifiDirectOptions> {
    if console::cancelled() || Instant::now() >= deadline {
        return Err(Failure::cancelled());
    }
    let Some(adapter) = network::automatic_adapter() else {
        return Err(Failure::new(3, "No usable connection."));
    };
    let mut console = terminal.lock().unwrap();
    // An interrupted previous WLAN operation requires the user's approval
    // before restoring any profile, even if the next connection is automatic.
    if let Some(pending) = state.pending(platform)? {
        console.status("Check interrupted WLAN attempt before discovery? [y/N]");
        require_yes(&mut console, deadline)?;
        network::recover(platform, state, pending, deadline)?;
    }
    if role == BleRole::Peripheral {
        return network::automatic_go(platform, &adapter);
    }
    network::recover(platform, state, adapter.guid, deadline)?;
    let prepared = Station::prepare(platform, &mut console, &adapter, None, deadline)?;
    if console::cancelled() || Instant::now() >= deadline {
        return Err(Failure::cancelled());
    }
    let mut slot = station.lock().unwrap();
    if slot.is_some() {
        return Err(Failure::new(7, "Wireless cleanup could not be confirmed."));
    }
    // Record only the adapter for which the user consented. The adapter
    // driver independently refuses unexpected changes to the current WLAN.
    state.pending_begin(platform, prepared.adapter)?;
    let options = prepared.options();
    *slot = Some(prepared);
    Ok(options)
}

fn pairing(
    terminal: &Terminal,
    role: BleRole,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> io::Result<SpakeInvitation> {
    let mut console = terminal.lock().unwrap();
    let remaining = || deadline.saturating_duration_since(Instant::now());
    if console::cancelled() || cancelled() || remaining().is_zero() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    if role == BleRole::Peripheral {
        let code = SpakeInvitation::generate(remaining()).map_err(io::Error::other)?;
        console.reveal(code.code().map_err(io::Error::other)?)?;
        Ok(code)
    } else {
        let stop = || console::cancelled() || cancelled();
        let pin = console.ask("PIN> ", true, deadline, &stop)?;
        SpakeInvitation::new(&pin, remaining()).map_err(io::Error::other)
    }
}

type Observation = (u64, Device, Option<PathKind>);
type RowKey = ((u64, u64), &'static str);

struct PickerRows {
    observed: BTreeMap<RowKey, Observation>,
    next_id: u64,
    offline: Vec<([u8; 32], String)>,
    displayed: Option<PickerDisplay>,
}

impl PickerRows {
    fn new(runtime: &PeerRuntime, settings: &Devices, next_id: u64) -> Self {
        let offline = runtime
            .paired_peers()
            .into_iter()
            .map(|(identity, _)| {
                let key = hex::encode(identity);
                let name = settings.0.get(&key).cloned().unwrap_or_default().name(&key);
                (identity, name)
            })
            .collect();
        Self {
            observed: BTreeMap::new(),
            next_id,
            offline,
            displayed: None,
        }
    }

    fn update(&mut self, event: DiscoveryEvent) {
        match event {
            DiscoveryEvent::Upsert(device) => {
                let key = device.id();
                let mut paths = Vec::new();
                for link in if device.incoming() {
                    device.incoming_links()
                } else {
                    device.links()
                } {
                    if !paths.contains(&Some(link.path)) {
                        paths.push(Some(link.path));
                    }
                }
                if paths.is_empty() {
                    paths.push(None);
                }
                self.observed
                    .retain(|(id, _), (_, _, path)| *id != key || paths.contains(path));
                for path in paths {
                    let entry = (key, path.map_or("none", PathKind::as_str));
                    let item = self.observed.entry(entry).or_insert_with(|| {
                        self.next_id += 1;
                        (self.next_id, device, path)
                    });
                    item.1 = device;
                }
            }
            DiscoveryEvent::Removed(key) | DiscoveryEvent::Merged { from: key, .. } => {
                self.observed.retain(|(id, _), _| *id != key);
            }
        }
    }

    fn selected(&self, number: u64, incoming: bool) -> Option<(Device, LinkSelection)> {
        self.observed.values().find_map(|(id, device, path)| {
            if *id == number && device.incoming() == incoming {
                path.map(|path| (*device, LinkSelection::new(path)))
            } else {
                None
            }
        })
    }

    fn display(&self) -> PickerDisplay {
        let mut rows = Vec::new();
        let mut incoming = Vec::new();
        for (number, device, path) in self.observed.values() {
            let ready = path.is_some();
            let peer = device.possible_peer();
            let name = peer
                .and_then(|identity| self.offline.iter().find(|(id, _)| *id == identity))
                .map(|(identity, name)| {
                    if self
                        .offline
                        .iter()
                        .filter(|(_, label)| label == name)
                        .count()
                        > 1
                    {
                        format!("{name} · {}", &hex::encode(identity)[..8])
                    } else {
                        name.clone()
                    }
                })
                .unwrap_or_else(|| {
                    if let Some(label) = device.display_name() {
                        crate::presentation::plain(label)
                    } else if let Some(mark) = device.short_code() {
                        format!("附近设备 {mark:04X}")
                    } else {
                        format!("附近设备 {}", number)
                    }
                });
            let status = if !ready
                && device.bluetooth_status() == peer_runtime::BluetoothStatus::NoLocalProvider
            {
                "本机没有可用的 RFCOMM 适配器"
            } else if !ready {
                "正在识别"
            } else if peer.is_some() {
                "在线"
            } else {
                "配对"
            };
            let route = path.map_or("暂无可用链路", medium_name);
            if ready && device.incoming() {
                incoming.push((*number, format!("{name} · {route}")));
            } else {
                rows.push((*number, format!("{name} · {route} · {status}"), ready));
            }
        }
        // Saved identities which do not appear in the current authenticated
        // discovery round remain visible but cannot be selected for transfer.
        for (index, (identity, name)) in self.offline.iter().enumerate() {
            if self
                .observed
                .values()
                .any(|(_, device, _)| device.possible_peer() == Some(*identity))
            {
                continue;
            }
            let label = if self
                .offline
                .iter()
                .filter(|(_, label)| label == name)
                .count()
                > 1
            {
                format!("{name} · {}", &hex::encode(identity)[..8])
            } else {
                name.clone()
            };
            rows.push((u64::MAX - index as u64, format!("{label} · 离线"), false));
        }
        (rows, incoming)
    }

    fn publish(&mut self, terminal: &Terminal) {
        let display = self.display();
        if self.displayed.as_ref() == Some(&display) {
            return;
        }
        self.displayed = Some(display.clone());
        let (rows, incoming) = display;
        let console = terminal.lock().unwrap();
        if console.is_gui() {
            console.event(Event::Devices(rows, incoming));
        } else {
            for (id, name, ready) in rows {
                if ready {
                    console.status(&format!("  {id}  {name}"));
                } else {
                    console.status(&format!("  {name}"));
                }
            }
            for (id, name) in incoming {
                console.status(&format!(
                    "Incoming connection #{id} · {name} · accept {id} [tcp|quic|rfcomm] or reject {id}"
                ));
            }
        }
    }
}

pub async fn listen_classic(
    runtime: PeerRuntime,
    state: &State,
    pairing: BluetoothPairingMode,
) -> Result<()> {
    let mut console = Console::open()?;
    let inbox = state.inbox()?;
    let deadline = Duration::from_secs(90);
    let sdk = PeerSdk::bluetooth(
        runtime,
        Arc::new(WindowsRfcomm::default().with_pairing_mode(pairing)),
    )
    .with_timeout(deadline);
    let host = sdk.publish_classic().await.map_err(Failure::runtime)?;
    let invite = host.open_invitation().map_err(Failure::runtime)?;
    let dialog = if pairing == BluetoothPairingMode::System {
        console.status("Classic RFCOMM ready. For a new device, open Windows Bluetooth settings and compare the system codes on both devices.");
        Some(WindowsPairingDialog::register(None, deadline)?)
    } else {
        console.status("Classic RFCOMM ready for application pairing. Select application pairing on both devices. Cancel any system pairing prompt.");
        None
    };
    console.reveal(
        invite
            .code()
            .as_bytes()
            .try_into()
            .map_err(|_| Failure::new(4, "Invalid invitation."))?,
    )?;
    let opened = tokio::select! {
        result = sdk.accept_classic(host) => result,
        () = async {
            while !console::cancelled() {
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
        } => Err(Error::Cancelled),
    };
    drop(dialog);
    console.clear_secret();
    let link = opened.map_err(Failure::runtime)?;
    let config = demo_core::Config {
        platform: "windows".into(),
        network: "auto".into(),
        central: false,
        nonce: [0; 4],
        remote: None,
        inbox,
        kindle: false,
        disrupted: false,
    };
    let transfer = chat(&mut console, &link, config, state.root()).await;
    link.shutdown().await.map_err(Failure::runtime)?;
    transfer
}

// Only the mixed picker authorizes monitoring the local LAN. Register the
// refreshed lease with the active session and leave the route choice to the UI.
async fn watch_lan(peer: ConnectedPeer, base: SessionPaths, mut lan: Option<SelectedLan>) {
    while peer.is_live() {
        if let Some(active) = &lan {
            let lease = active.lease.clone();
            if tokio::task::spawn_blocking(move || lease.refresh_loss())
                .await
                .is_err()
            {
                break;
            }
            if !active.lease.is_lost() {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
            lan = None;
            if peer.update_session_paths(base.clone()).await.is_err() {
                break;
            }
        }
        if let Ok(Some(next)) = tokio::task::spawn_blocking(network::automatic_lan).await {
            let updated = base
                .clone()
                .with_picker_lan(next.lease.clone(), next.prefix);
            if peer.update_session_paths(updated).await.is_ok() {
                lan = Some(next);
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

pub fn run(
    executor: Runtime,
    runtime: PeerRuntime,
    state: State,
    platform: Option<WindowsPlatform>,
    options: &Picker,
) -> Result<()> {
    let bluetooth_pairing = options.pairing.into();
    let rfcomm = Arc::new(WindowsRfcomm::default().with_pairing_mode(bluetooth_pairing));
    let fallback = options
        .fallback
        .iter()
        .filter_map(|value| route(value))
        .collect();
    let paths = SessionPaths::default()
        .with_fallbacks(fallback)
        .with_bluetooth(rfcomm.clone(), bluetooth_pairing.default_service(), None);
    let runtime = runtime.with_session_paths(paths.clone());
    let inbox = state.inbox()?;
    let state = Arc::new(state);
    let platform = platform.map(Arc::new);
    let terminal = Arc::new(Mutex::new(Console::open()?));
    terminal.lock().unwrap().event(Event::Inbox(inbox.clone()));
    let mut sequence = 0;
    loop {
        if console::cancelled() {
            return Ok(());
        }
        terminal.lock().unwrap().event(Event::Searching);
        let enabled = |source: &str| options.discovery.iter().any(|v| v == source);
        let lan = (!options.bluetooth_only)
            .then(network::automatic_lan)
            .flatten();
        let direct = if !options.bluetooth_only && enabled("ble") {
            platform.as_ref().and_then(|platform| {
                network::automatic_adapter()
                    .and_then(|adapter| network::automatic_go(platform, &adapter).ok())
            })
        } else {
            None
        };
        let ble = platform
            .as_ref()
            .filter(|_| enabled("ble"))
            .and_then(|platform| platform.ble().ok());
        let udp = enabled("udp") && lan.is_some();
        let ble_available = ble.is_some();
        let bluetooth = || {
            if options.bluetooth_only {
                PeerSdk::bluetooth(runtime.clone(), rfcomm.clone())
            } else {
                PeerSdk::bluetooth_first(runtime.clone(), rfcomm.clone())
            }
        };
        let mut sdk = match (&lan, direct.as_ref(), ble) {
            (Some(lan), Some(direct), Some(ble)) => PeerSdk::automatic(
                runtime.clone(),
                ble,
                lan.lease.clone(),
                lan.prefix,
                direct.clone(),
            ),
            (Some(lan), _, Some(ble)) => PeerSdk::new(
                runtime.clone(),
                ble,
                ConnectionRoute::Lan {
                    interface: lan.lease.clone(),
                    prefix: lan.prefix,
                },
            ),
            (Some(lan), _, None) => PeerSdk::lan(runtime.clone(), lan.lease.clone(), lan.prefix),
            (None, Some(direct), Some(ble)) => PeerSdk::new(
                runtime.clone(),
                ble,
                ConnectionRoute::WifiDirect(direct.clone()),
            ),
            (None, None, Some(ble)) => bluetooth().with_ble_factory(move || Ok(ble.clone())),
            (None, None, None) if enabled("classic") => bluetooth(),
            _ => return Err(Failure::new(3, "No usable connection.")),
        };
        sdk = sdk.with_rfcomm(rfcomm.clone());
        let monitor = lan.as_ref().map(|lan| {
            Route::Lan(SelectedLan {
                lease: lan.lease.clone(),
                prefix: lan.prefix,
            })
            .monitor(&executor)
        });
        let station: StationSlot = Arc::default();
        if direct.is_some()
            && ble_available
            && let Some(platform) = &platform
        {
            let platform = platform.clone();
            let state = state.clone();
            let terminal = terminal.clone();
            let station = station.clone();
            sdk = sdk.with_wifi_direct_authorizer(move |_, role, deadline| {
                let platform = platform.clone();
                let state = state.clone();
                let terminal = terminal.clone();
                let station = station.clone();
                async move {
                    // The existing Windows station preflight and consent flow
                    // is synchronous but individually deadline-bounded. Do not
                    // detach it as a task which can outlive an SDK timeout.
                    authorize_direct(&platform, &state, &terminal, &station, role, deadline)
                        .map_err(sdk_error)
                }
            });
        }
        let pairing_terminal = terminal.clone();
        sdk =
            sdk.with_timeout(Duration::from_secs(75))
                .with_pairing(move |role, deadline, stop| {
                    pairing(&pairing_terminal, role, deadline, stop)
                });
        let round = (|| -> Result<bool> {
            let settings = Devices::load(state.root())?;
            let mut rows = PickerRows::new(&runtime, &settings, sequence);
            let mut picker = executor
                .block_on(sdk.discover_with_sources(DiscoverySources {
                    udp,
                    ble: ble_available,
                    classic: enabled("classic"),
                }))
                .map_err(Failure::runtime)?;
            rows.publish(&terminal);
            let marker = executor
                .block_on(picker.local_short_code())
                .map_err(Failure::runtime)?;
            if !terminal.lock().unwrap().is_gui() {
                terminal.lock().unwrap().status(&format!(
                    "Local marker {marker:04X} · select <number> [tcp|quic|rfcomm], list, quit"
                ));
            }
            let mut chosen = None;
            let mut restart = true;
            loop {
                if console::cancelled() {
                    restart = false;
                    break;
                }
                match executor.block_on(async {
                    timeout(Duration::from_millis(100), picker.next_event()).await
                }) {
                    Ok(Ok(event)) => {
                        rows.update(event);
                        rows.publish(&terminal);
                    }
                    Ok(Err(Error::Timeout)) => break,
                    Ok(Err(error)) => {
                        executor.block_on(picker.stop()).map_err(Failure::runtime)?;
                        return Err(Failure::runtime(error));
                    }
                    Err(_) => {}
                }
                let input = terminal.lock().unwrap().poll(Duration::ZERO);
                let line = match input {
                    Ok(Some(line)) => line,
                    Ok(None) => continue,
                    Err(_) if console::cancelled() => {
                        restart = false;
                        break;
                    }
                    Err(error) => {
                        executor.block_on(picker.stop()).map_err(Failure::runtime)?;
                        return Err(error.into());
                    }
                };
                if let Some((id, incoming, carrier)) = exact_choice(&line) {
                    if let Some((device, mut choice)) = rows.selected(id, incoming) {
                        choice.carrier = Some(carrier);
                        let links = if incoming {
                            device.incoming_links()
                        } else {
                            device.links()
                        };
                        if links.contains(&choice) {
                            chosen = Some((device, choice));
                            break;
                        }
                    }
                    terminal
                        .lock()
                        .unwrap()
                        .status("That carrier is unavailable for the selected route.");
                    continue;
                }
                match discovery_command(&line) {
                    Some(DiscoveryCommand::Select(number)) => {
                        chosen = rows.selected(number, false);
                        if chosen.is_some() {
                            break;
                        }
                    }
                    Some(DiscoveryCommand::Accept(number)) => {
                        chosen = rows.selected(number, true);
                        if chosen.is_some() {
                            break;
                        }
                    }
                    Some(DiscoveryCommand::Reject(number))
                        if rows.selected(number, true).is_some() =>
                    {
                        // The SDK currently has no per-request dismissal API.
                        // Stopping the picker closes pending unaccepted requests.
                        break;
                    }
                    Some(DiscoveryCommand::List) => {
                        rows.displayed = None;
                        rows.publish(&terminal);
                    }
                    Some(DiscoveryCommand::Back | DiscoveryCommand::Quit) => {
                        restart = false;
                        break;
                    }
                    _ => {}
                }
            }
            sequence = rows.next_id;
            let result = if let Some((device, selected)) = chosen {
                terminal
                    .lock()
                    .unwrap()
                    .status("Authenticating the selected connection.");
                let dialog = (bluetooth_pairing == BluetoothPairingMode::System
                    && selected.path == PathKind::Bluetooth
                    && device.possible_peer().is_none()
                    && options.peer.is_none()
                    && (device.incoming() || device.has_classic()))
                .then(|| {
                    WindowsPairingDialog::register(
                        device.classic_endpoint().map(|e| e.address),
                        Duration::from_secs(75),
                    )
                })
                .transpose()?;
                let opened = executor
                    .block_on(async {
                        if let Some(pin) = options.peer {
                            sdk.connect_classic_pinned(device, pin).await
                        } else {
                            picker.connect_via(device, selected).await
                        }
                    })
                    .map_err(Failure::runtime);
                drop(dialog);
                terminal.lock().unwrap().clear_secret();
                match opened {
                    Ok(link) => {
                        let mut watchers = tokio::task::JoinSet::new();
                        if !options.bluetooth_only && link.subscribe_candidates().is_some() {
                            let initial = lan.as_ref().map(|lan| SelectedLan {
                                lease: lan.lease.clone(),
                                prefix: lan.prefix,
                            });
                            watchers.spawn_on(
                                watch_lan(link.peer().clone(), paths.clone(), initial),
                                executor.handle(),
                            );
                        }
                        let config = demo_core::Config {
                            platform: "windows".into(),
                            network: "auto".into(),
                            central: link.info().role == BleRole::Central,
                            nonce: [0; 4],
                            remote: None,
                            inbox: inbox.clone(),
                            kindle: false,
                            disrupted: station
                                .lock()
                                .unwrap()
                                .as_ref()
                                .is_some_and(Station::disrupted),
                        };
                        let transfer = if console::cancelled() {
                            Ok(())
                        } else {
                            let mut console = terminal.lock().unwrap();
                            executor.block_on(chat(&mut console, &link, config, state.root()))
                        };
                        executor.block_on(watchers.shutdown());
                        let closed = executor.block_on(link.shutdown()).is_ok();
                        if let Some(station) = station.lock().unwrap().take() {
                            station.finish(
                                platform.as_ref().expect("station requires platform"),
                                &state,
                                true,
                                closed,
                            )?;
                        }
                        if !closed {
                            return Err(Failure::new(
                                7,
                                "Wireless cleanup could not be confirmed.",
                            ));
                        }
                        transfer
                    }
                    Err(error) => {
                        if let Some(station) = station.lock().unwrap().take() {
                            station.finish(
                                platform.as_ref().expect("station requires platform"),
                                &state,
                                false,
                                true,
                            )?;
                        }
                        // Never start another connection automatically after an
                        // authenticated selection fails, including pairing denial.
                        Err(error)
                    }
                }
            } else {
                executor.block_on(picker.stop()).map_err(Failure::runtime)
            };
            result?;
            Ok(restart && !console::cancelled())
        })();
        let stopped = executor
            .block_on(sdk.stop_discovery())
            .map_err(Failure::runtime);
        drop(sdk);
        drop(monitor);
        if let Some(lan) = lan
            && lan.lease.close().is_err()
        {
            return Err(Failure::new(
                7,
                "The local interface lease did not close cleanly.",
            ));
        }
        stopped?;
        if !round? || console::cancelled() {
            return Ok(());
        }
    }
}
