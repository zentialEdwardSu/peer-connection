use crate::{
    app::{Failure, Result},
    args::{Connect, Network, decimal, guid_string},
    console::{self, Console},
    presentation::plain,
    state::State,
};
use peer_platform::{LocalInterfaceLease, PathKind, WifiRole, WirelessAttempt, WirelessPlan};
use peer_platform_windows::{
    LegacyStaAssociation, LegacyStaOutcome, LegacyStaStatus, WindowsLocalInterface,
    WindowsPhysicalAdapter, WindowsPlatform, WindowsWireless, WindowsWlanState, WirelessPolicy,
    windows_local_interfaces, windows_physical_adapters, windows_ready_wlan_interfaces,
};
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
                let matches: Vec<_> = lan_interfaces()?
                    .into_iter()
                    .filter(|i| {
                        options
                            .interface
                            .is_none_or(|requested| requested == (i.address, i.prefix_len()))
                    })
                    .collect();
                let interface = choose(console, matches, |i| {
                    format!("{} {}/{}", plain(&i.name), i.address, i.prefix_len())
                })?;
                console.status(&format!(
                    "LAN · {} {}/{}",
                    plain(&interface.name),
                    interface.address,
                    interface.prefix_len()
                ));
                let lease = interface.open().map_err(Failure::interface)?;
                Ok(Self::Lan(SelectedLan {
                    lease,
                    prefix: interface.prefix_len(),
                }))
            }
            Network::P2p => {
                let wlan = windows_ready_wlan_interfaces().map_err(Failure::interface)?;
                let matches: Vec<_> = windows_physical_adapters()
                    .map_err(Failure::interface)?
                    .into_iter()
                    .filter(|a| {
                        a.is_wifi
                            && wlan.contains_key(&a.guid)
                            && options.adapter.is_none_or(|requested| requested == a.guid)
                    })
                    .collect();
                let adapter = choose(console, matches, |a| {
                    format!("{} {}", plain(&a.name), guid_string(a.guid))
                })?;
                console.status(&format!(
                    "P2P · {} {}",
                    plain(&adapter.name),
                    guid_string(adapter.guid)
                ));
                Ok(Self::P2p(adapter))
            }
        }
    }
}

fn choose<T>(
    console: &mut Console,
    mut values: Vec<T>,
    describe: impl Fn(&T) -> String,
) -> Result<T> {
    if values.len() == 1 {
        return Ok(values.pop().expect("one interface"));
    }
    if values.is_empty() {
        return Err(Failure::new(
            3,
            "No usable interface matches this selection. Run peer-demo devices.",
        ));
    }
    console.status("Choose a local interface.");
    for (index, value) in values.iter().enumerate() {
        console.status(&format!("  {}  {}", index + 1, describe(value)));
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let answer = console
            .ask("interface> ", false, deadline, &console::cancelled)
            .map_err(Failure::input)?;
        if matches!(answer.trim(), "quit" | "back") {
            return Err(Failure::cancelled());
        }
        if let Some(index) = decimal::<usize>(answer.trim())
            .and_then(|n| n.checked_sub(1))
            .filter(|n| *n < values.len())
        {
            return Ok(values.swap_remove(index));
        }
        console.status("Enter one of the listed numbers, or back.");
    }
}

fn lan_interfaces() -> Result<Vec<WindowsLocalInterface>> {
    Ok(windows_local_interfaces()
        .map_err(Failure::interface)?
        .into_iter()
        .filter(|i| {
            i.kind == PathKind::Lan
                && (1..=32).contains(&i.prefix_len())
                && !i.address.is_link_local()
        })
        .collect())
}

pub fn devices() -> Result<()> {
    for interface in lan_interfaces()? {
        println!(
            "LAN {} {}/{}",
            plain(&interface.name),
            interface.address,
            interface.prefix_len()
        );
    }
    for adapter in windows_physical_adapters().map_err(Failure::interface)? {
        println!(
            "{} {} {}",
            if adapter.is_wifi { "Wi-Fi" } else { "Adapter" },
            plain(&adapter.name),
            guid_string(adapter.guid)
        );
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

pub fn driver(
    platform: &WindowsPlatform,
    adapter: [u8; 16],
    role: WifiRole,
    consent: bool,
) -> Result<WindowsWireless> {
    let driver = platform
        .wireless(adapter, [role], Arc::new(Policy { role, consent }))
        .map_err(Failure::interface)?;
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
    let radio = driver(platform, adapter, WifiRole::LegacySta, false)?;
    let attempt = WirelessAttempt::new(1, 1, deadline);
    let confirmed = radio
        .recover_legacy_sta_with_cancel(&attempt, console::cancelled)
        .is_ok();
    finish_recovery(
        platform,
        state,
        adapter,
        radio.legacy_sta_status(),
        confirmed,
        false,
    )
}

pub struct Station {
    pub driver: Arc<WindowsWireless>,
    pub consent: bool,
    pub adapter: [u8; 16],
}

impl Station {
    pub fn prepare(
        platform: &WindowsPlatform,
        console: &mut Console,
        adapter: &WindowsPhysicalAdapter,
        permission: Option<bool>,
        deadline: Instant,
    ) -> Result<Self> {
        let interfaces = windows_ready_wlan_interfaces().map_err(Failure::interface)?;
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
        let consent = if associated || permission == Some(true) {
            console.status(&format!("{} may temporarily disconnect Wi-Fi. The original profile will be restored when possible. Continue? [y/N]", plain(&adapter.name)));
            let answer = console
                .ask("confirm> ", false, deadline, &console::cancelled)
                .map_err(Failure::input)?;
            if !answer.trim().eq_ignore_ascii_case("y") {
                return Err(Failure::cancelled());
            }
            associated
        } else {
            false
        };
        let driver = Arc::new(driver(
            platform,
            adapter.guid,
            WifiRole::LegacySta,
            consent,
        )?);
        let attempt = WirelessAttempt::new(1, 1, deadline);
        let status = driver
            .legacy_sta_preflight_with_cancel(&attempt, console::cancelled)
            .map_err(Failure::input)?;
        let expected = if associated {
            LegacyStaAssociation::AssociatedRecoverable
        } else {
            LegacyStaAssociation::Idle
        };
        if status.association != Some(expected) {
            return Err(Failure::new(
                3,
                "Wi-Fi association changed before handoff. Start discovery again.",
            ));
        }
        Ok(Self {
            driver,
            consent,
            adapter: adapter.guid,
        })
    }

    pub fn finish(
        &self,
        platform: &WindowsPlatform,
        state: &State,
        established: bool,
        cleanup_ok: bool,
    ) -> Result<&'static str> {
        finish_recovery(
            platform,
            state,
            self.adapter,
            self.driver.legacy_sta_status(),
            cleanup_ok,
            established,
        )
    }
}

fn finish_recovery(
    platform: &WindowsPlatform,
    state: &State,
    adapter: [u8; 16],
    status: LegacyStaStatus,
    confirmed: bool,
    established: bool,
) -> Result<&'static str> {
    let result = match status.cleanup_outcome(confirmed, established) {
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
