use crate::{
    app::{Failure, Result, chat, require_yes},
    console::{self, Console},
    gui::Event,
    network::{self, Route, SelectedLan, Station},
    presentation::{DiscoveryCommand, discovery_command},
    settings::Devices,
    state::State,
};
use peer_platform::{BleRole, D1Authentication};
use peer_platform_windows::WindowsPlatform;
use peer_runtime::{
    Device, DiscoveryEvent, DiscoveryOptions, Error, PeerRuntime, PeerSdk,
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

struct PickerRows {
    observed: BTreeMap<(u64, u64), (u64, Device)>,
    next_id: u64,
    offline: Vec<([u8; 32], String)>,
    lan: bool,
    direct: bool,
    displayed: Option<(Vec<(u64, String, bool)>, Option<u64>)>,
}

impl PickerRows {
    fn new(
        runtime: &PeerRuntime,
        settings: &Devices,
        next_id: u64,
        lan: bool,
        direct: bool,
    ) -> Self {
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
            lan,
            direct,
            displayed: None,
        }
    }

    fn update(&mut self, event: DiscoveryEvent) {
        match event {
            DiscoveryEvent::Upsert(device) => {
                let key = device.id();
                if let Some(row) = self.observed.get_mut(&key) {
                    row.1 = device;
                } else {
                    self.next_id += 1;
                    self.observed.insert(key, (self.next_id, device));
                }
            }
            DiscoveryEvent::Removed(key) => {
                self.observed.remove(&key);
            }
            DiscoveryEvent::Merged { from, into } => {
                if let Some((id, device)) = self.observed.remove(&from) {
                    self.observed.entry(into).or_insert((id, device));
                }
            }
        }
    }

    fn can_select(&self, device: &Device) -> bool {
        let ready = matches!(
            device.authentication(),
            D1Authentication::Resume(_) | D1Authentication::Pair
        );
        ready
            && ((self.lan && device.has_lan())
                || (self.direct && device.is_wifi_direct())
                || (self.lan && device.has_ble() && !device.is_wifi_direct()))
    }
    fn selected(&self, number: u64, incoming: bool) -> Option<Device> {
        self.observed
            .values()
            .find(|(id, device)| {
                *id == number && device.incoming() == incoming && self.can_select(device)
            })
            .map(|(_, device)| *device)
    }

    fn display(&self) -> (Vec<(u64, String, bool)>, Option<u64>) {
        let mut rows = Vec::new();
        let mut incoming = None;
        for (number, device) in self.observed.values() {
            let ready = self.can_select(device);
            if ready && device.incoming() {
                incoming.get_or_insert(*number);
                continue;
            }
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
                    if let Some(mark) = device.short_code() {
                        format!("附近设备 {mark:04X}")
                    } else {
                        format!("附近设备 {}", number)
                    }
                });
            let status = if !ready {
                "正在识别"
            } else if peer.is_some() {
                "在线"
            } else {
                "配对"
            };
            rows.push((*number, format!("{name} · {status}"), ready));
        }
        // Saved identities which do not appear in the current authenticated
        // discovery round remain visible but cannot be selected for transfer.
        for (index, (identity, name)) in self.offline.iter().enumerate() {
            if self
                .observed
                .values()
                .any(|(_, device)| device.possible_peer() == Some(*identity))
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
            if let Some(id) = incoming {
                console.status(&format!(
                    "Incoming connection #{id} · accept {id} or reject {id}"
                ));
            }
        }
    }
}

pub fn run(
    executor: Runtime,
    runtime: PeerRuntime,
    state: State,
    platform: WindowsPlatform,
) -> Result<()> {
    let inbox = state.inbox()?;
    let state = Arc::new(state);
    let platform = Arc::new(platform);
    let terminal = Arc::new(Mutex::new(Console::open()?));
    terminal.lock().unwrap().event(Event::Inbox(inbox.clone()));
    let mut sequence = 0;
    loop {
        if console::cancelled() {
            return Ok(());
        }
        terminal.lock().unwrap().event(Event::Searching);
        let lan = network::automatic_lan();
        let direct = network::automatic_adapter()
            .and_then(|adapter| network::automatic_go(&platform, &adapter).ok());
        let ble = platform.ble().ok();
        let udp = lan.is_some();
        let ble_available = ble.is_some();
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
            _ => return Err(Failure::new(3, "No usable connection.")),
        };
        let monitor = lan.as_ref().map(|lan| {
            Route::Lan(SelectedLan {
                lease: lan.lease.clone(),
                prefix: lan.prefix,
            })
            .monitor(&executor)
        });
        let station: StationSlot = Arc::default();
        if direct.is_some() && ble_available {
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
            let mut rows = PickerRows::new(
                &runtime,
                &settings,
                sequence,
                udp,
                direct.is_some() && ble_available,
            );
            let mut picker = executor
                .block_on(sdk.discover_with_options(DiscoveryOptions {
                    udp,
                    ble: ble_available,
                }))
                .map_err(Failure::runtime)?;
            rows.publish(&terminal);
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
            let result = if let Some(device) = chosen {
                terminal
                    .lock()
                    .unwrap()
                    .status("Authenticating the selected connection.");
                let opened = executor
                    .block_on(picker.connect(device))
                    .map_err(Failure::runtime);
                terminal.lock().unwrap().clear_secret();
                match opened {
                    Ok(link) => {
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
                        let closed = executor.block_on(link.shutdown()).is_ok();
                        if let Some(station) = station.lock().unwrap().take() {
                            station.finish(&platform, &state, true, closed)?;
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
                            station.finish(&platform, &state, false, true)?;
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
        if let Some(lan) = lan {
            if lan.lease.close().is_err() {
                return Err(Failure::new(
                    7,
                    "The local interface lease did not close cleanly.",
                ));
            }
        }
        stopped?;
        if !round? || console::cancelled() {
            return Ok(());
        }
    }
}
