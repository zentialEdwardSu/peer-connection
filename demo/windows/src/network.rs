use crate::{
    app::{Failure, Result, require_yes},
    args::{Connect, Network, guid_string},
    console::{self, Console},
    presentation::plain,
    state::State,
};
use peer_platform::{
    BleRole, LocalInterfaceLease, PathKind, WifiRole, WirelessAttempt, WirelessPlan,
};
use peer_platform_windows::{
    LegacyStaOutcome, WindowsLocalInterface, WindowsPhysicalAdapter, WindowsPlatform,
    WindowsWireless, WindowsWlanState, WirelessPolicy, windows_ipv4_gateways,
    windows_local_interfaces, windows_physical_adapters, windows_ready_wlan_interfaces,
};
use peer_runtime::bootstrap::{ConnectionRoute, P2pClientMode, WifiDirectOptions};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

pub struct SelectedLan {
    pub lease: Arc<dyn LocalInterfaceLease>,
    pub prefix: u8,
}

pub enum Route {
    Lan(SelectedLan),
    P2p(WindowsPhysicalAdapter),
}

impl Route {
    pub fn choose(options: &Connect, console: &mut Console) -> Result<Self> {
        match options.network {
            Network::Lan => {
                let matches = lan_interfaces()?.filter(|i| {
                    options
                        .interface
                        .is_none_or(|v| v == (i.address, i.prefix_len()))
                });
                let interface = choose(console, "LAN", matches, describe_lan)?;
                let lease = interface.open()?;
                Ok(Self::Lan(SelectedLan {
                    lease,
                    prefix: interface.prefix_len(),
                }))
            }
            Network::P2p => {
                let wlan = windows_ready_wlan_interfaces()?;
                let matches = windows_physical_adapters()?.into_iter().filter(|a| {
                    a.is_wifi
                        && wlan.contains_key(&a.guid)
                        && options.adapter.is_none_or(|id| id == a.guid)
                });
                choose(console, "P2P", matches, describe_adapter).map(Self::P2p)
            }
        }
    }

    pub fn monitor(&self, executor: &tokio::runtime::Runtime) -> tokio::task::JoinSet<()> {
        let mut tasks = tokio::task::JoinSet::new();
        if let Self::Lan(lan) = self {
            let lease = lan.lease.clone();
            tasks.spawn_on(
                async move {
                    while !lease.is_lost() {
                        let interface = lease.clone();
                        if tokio::task::spawn_blocking(move || interface.refresh_loss())
                            .await
                            .is_err()
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                },
                executor.handle(),
            );
        }
        tasks
    }

    pub fn authorize(
        &self,
        platform: &WindowsPlatform,
        state: &State,
        role: BleRole,
        station: Option<&Station>,
    ) -> Result<ConnectionRoute> {
        let wireless = match self {
            Self::Lan(lan) => {
                return Ok(ConnectionRoute::Lan {
                    interface: lan.lease.clone(),
                    prefix: lan.prefix,
                });
            }
            Self::P2p(adapter) if role == BleRole::Peripheral => WifiDirectOptions::new(Arc::new(
                driver(platform, adapter.guid, WifiRole::P2pGo, false)?,
            )),
            Self::P2p(_) => {
                let station = station.ok_or_else(|| {
                    Failure::new(3, "Station consent and recovery verification are required.")
                })?;
                state
                    .pending_begin(platform, station.adapter)
                    .map_err(|_| Failure::recovery(station.adapter))?;
                let mut options = WifiDirectOptions::new(station.driver.clone());
                options.client_mode = Some(P2pClientMode::LegacySta {
                    allow_uplink_change: station.consent,
                });
                options
            }
        };
        Ok(ConnectionRoute::WifiDirect(wireless))
    }
}

fn choose<T>(
    console: &mut Console,
    kind: &str,
    values: impl Iterator<Item = T>,
    describe: fn(&T) -> String,
) -> Result<T> {
    let values: Vec<_> = values.collect();
    if values.is_empty() {
        return Err(Failure::new(
            3,
            "No matching interface. Run peer-demo devices.",
        ));
    }
    let index = if values.len() == 1 {
        0
    } else if console.is_gui() {
        let options = values
            .iter()
            .enumerate()
            .map(|(i, value)| format!("{}: {}", i + 1, describe(value)))
            .collect::<Vec<_>>();
        console.status(&options.join("\n"));
        let answer = console.ask(
            "Choose interface number",
            false,
            Instant::now() + Duration::from_secs(60),
            &console::cancelled,
        )?;
        let index = answer
            .parse::<usize>()
            .ok()
            .and_then(|i| i.checked_sub(1))
            .filter(|i| *i < values.len())
            .ok_or_else(|| Failure::new(3, "Invalid interface"))?;
        index
    } else {
        return Err(Failure::new(
            3,
            "Multiple interfaces. Run peer-demo devices and specify --interface or --adapter.",
        ));
    };
    let item = values.into_iter().nth(index).unwrap();
    console.status(&format!("{kind} · {}", describe(&item)));
    Ok(item)
}

fn lan_interfaces() -> Result<impl Iterator<Item = WindowsLocalInterface>> {
    Ok(windows_local_interfaces()?.into_iter().filter(|i| {
        i.kind == PathKind::Lan && (1..=32).contains(&i.prefix_len()) && !i.address.is_link_local()
    }))
}

fn describe_lan(i: &WindowsLocalInterface) -> String {
    format!("{} {}/{}", plain(&i.name), i.address, i.prefix_len())
}

fn describe_adapter(a: &WindowsPhysicalAdapter) -> String {
    format!("{} {}", plain(&a.name), guid_string(a.guid))
}

pub fn devices() -> Result<()> {
    for interface in lan_interfaces()? {
        println!("LAN {}", describe_lan(&interface));
    }
    for adapter in windows_physical_adapters()? {
        let kind = if adapter.is_wifi { "Wi-Fi" } else { "Adapter" };
        println!("{kind} {}", describe_adapter(&adapter));
        if adapter.is_wifi
            && let Ok(Some(mhz)) = peer_platform_windows::windows_uplink_mhz(adapter.guid)
        {
            println!("  WLAN {mhz} MHz");
        }
    }
    Ok(())
}

struct Policy {
    role: WifiRole,
    consent: bool,
}

impl WirelessPolicy for Policy {
    fn allow_uplink_change(&self, plan: &WirelessPlan) -> bool {
        plan.role == self.role && (self.role == WifiRole::P2pGo || self.consent)
    }
}

fn driver(
    platform: &WindowsPlatform,
    adapter: [u8; 16],
    role: WifiRole,
    consent: bool,
) -> Result<WindowsWireless> {
    let driver = platform.wireless(adapter, [role], Arc::new(Policy { role, consent }))?;
    Ok(if role == WifiRole::LegacySta {
        driver.with_legacy_sta_handoff(consent)
    } else {
        driver
    })
}

pub fn recover(
    platform: &WindowsPlatform,
    state: &State,
    adapter: [u8; 16],
    deadline: Instant,
) -> Result<&'static str> {
    let station = Station::new(platform, adapter, false)?;
    let attempt = WirelessAttempt::new(1, 1, deadline);
    let confirmed = station
        .driver
        .recover_legacy_sta_with_cancel(&attempt, console::cancelled)
        .is_ok();
    station.finish(platform, state, false, confirmed)
}

pub struct Station {
    driver: Arc<WindowsWireless>,
    consent: bool,
    pub(crate) adapter: [u8; 16],
}

impl Station {
    fn new(platform: &WindowsPlatform, adapter: [u8; 16], consent: bool) -> Result<Self> {
        let driver = driver(platform, adapter, WifiRole::LegacySta, consent)?;
        Ok(Self {
            driver: Arc::new(driver),
            consent,
            adapter,
        })
    }

    pub fn prepare(
        platform: &WindowsPlatform,
        console: &mut Console,
        adapter: &WindowsPhysicalAdapter,
        permission: Option<bool>,
        deadline: Instant,
    ) -> Result<Self> {
        let interfaces = windows_ready_wlan_interfaces()?;
        let state = interfaces
            .get(&adapter.guid)
            .ok_or_else(|| Failure::new(3, "Selected Wi-Fi adapter is busy or unavailable."))?;
        let associated = *state == WindowsWlanState::Connected;
        if associated && permission == Some(false) {
            return Err(Failure::new(
                3,
                "The selected adapter is connected and uplink changes are disabled.",
            ));
        }
        if associated || permission == Some(true) {
            console.status(&format!("{} may temporarily disconnect Wi-Fi. Restore the original profile when possible. Continue? [y/N]", plain(&adapter.name)));
            require_yes(console, deadline)?;
        }
        // The SDK rechecks the actual association before joining. An idle
        // adapter never receives permission to interrupt a future uplink.
        Self::new(platform, adapter.guid, associated)
    }

    pub(crate) fn options(&self) -> WifiDirectOptions {
        let mut options = WifiDirectOptions::new(self.driver.clone());
        options.client_mode = Some(P2pClientMode::LegacySta {
            allow_uplink_change: self.consent,
        });
        options
    }
    pub fn disrupted(&self) -> bool {
        self.driver.legacy_sta_status().uplink_changed == Some(true)
    }

    pub fn finish(
        &self,
        platform: &WindowsPlatform,
        state: &State,
        established: bool,
        cleanup_ok: bool,
    ) -> Result<&'static str> {
        let adapter = self.adapter;
        let status = self.driver.legacy_sta_status();
        let result = match status.cleanup_outcome(cleanup_ok, established) {
            LegacyStaOutcome::Restored => Ok("restored"),
            LegacyStaOutcome::PreviouslyDisconnected => Ok("previously_disconnected"),
            LegacyStaOutcome::JournalAbsent => Ok("journal_absent"),
            LegacyStaOutcome::UserOverride => Err(Failure::new(
                8,
                "WLAN user_override. Windows kept your newer network connection.",
            )),
            LegacyStaOutcome::Unconfirmed => return Err(Failure::recovery(adapter)),
        };
        state
            .pending_clear(platform, adapter)
            .map_err(|_| Failure::recovery(adapter))?;
        result
    }
}

/// Select an existing hardware LAN using Windows' route cost, or the first
/// reachable physical interface when no default gateway is configured.
pub fn automatic_lan() -> Option<SelectedLan> {
    let physical = windows_physical_adapters().ok()?;
    let eligible = |i: &WindowsLocalInterface| {
        i.kind == PathKind::Lan
            && !i.address.is_link_local()
            && (1..=32).contains(&i.prefix_len())
            && physical.iter().any(|a| a.index == i.index)
    };
    let gateways = windows_ipv4_gateways()
        .unwrap_or_default()
        .into_iter()
        .map(|g| g.interface);
    let other = lan_interfaces().ok()?.collect::<Vec<_>>();
    gateways
        .chain(other)
        .filter(eligible)
        .find_map(|interface| {
            let prefix = interface.prefix_len();
            interface
                .open()
                .ok()
                .map(|lease| SelectedLan { lease, prefix })
        })
}
/// Prefer an idle hardware Wi-Fi adapter, avoiding a WLAN interruption when possible.
pub fn automatic_adapter() -> Option<WindowsPhysicalAdapter> {
    let states = windows_ready_wlan_interfaces().ok()?;
    let mut devices: Vec<_> = windows_physical_adapters()
        .ok()?
        .into_iter()
        .filter(|adapter| adapter.is_wifi && states.contains_key(&adapter.guid))
        .collect();
    devices.sort_by_key(|adapter| {
        (
            states[&adapter.guid] == WindowsWlanState::Connected,
            adapter.index,
        )
    });
    devices.into_iter().next()
}
pub fn automatic_go(
    platform: &WindowsPlatform,
    adapter: &WindowsPhysicalAdapter,
) -> Result<WifiDirectOptions> {
    Ok(WifiDirectOptions::new(Arc::new(driver(
        platform,
        adapter.guid,
        WifiRole::P2pGo,
        false,
    )?)))
}
