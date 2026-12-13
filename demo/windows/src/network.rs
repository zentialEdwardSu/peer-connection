use crate::{
    app::{Failure, Result},
    args::{Connect, Network, decimal, guid_string},
    console::{self, Console},
    presentation::plain,
    state::State,
};
use peer_platform::{LocalInterfaceLease, PathKind, WifiRole, WirelessAttempt, WirelessPlan};
use peer_platform_windows::{
    LegacyStaAssociation, LegacyStaRecovery, LegacyStaStatus, WindowsLocalInterface,
    WindowsPhysicalAdapter, WindowsPlatform, WindowsWireless, WirelessPolicy,
    windows_local_interfaces, windows_physical_adapters,
};
use peer_runtime::{PeerRuntime, bootstrap::handoff::LanScope};
use std::{
    io,
    ptr::{null, null_mut},
    sync::Arc,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::WiFi::{
        WLAN_INTERFACE_INFO_LIST, WLAN_INTERFACE_STATE, WlanCloseHandle, WlanEnumInterfaces,
        WlanFreeMemory, WlanOpenHandle, wlan_interface_state_connected,
        wlan_interface_state_disconnected,
    },
};

pub struct SelectedLan {
    pub scope: LanScope,
    pub lease: Arc<dyn LocalInterfaceLease>,
}

pub enum Route {
    Lan(SelectedLan),
    P2p(WindowsPhysicalAdapter),
}

impl Route {
    pub fn choose(options: &Connect, runtime: &PeerRuntime, console: &mut Console) -> Result<Self> {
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
                let bound = runtime
                    .on_local_interface(lease.clone())
                    .map_err(Failure::interface)?;
                let scope = LanScope::new(bound, interface.prefix_len()).map_err(|_| {
                    Failure::new(3, "The selected LAN prefix or interface is unavailable.")
                })?;
                Ok(Self::Lan(SelectedLan { scope, lease }))
            }
            Network::P2p => {
                let wlan = interfaces().map_err(Failure::interface)?;
                let matches: Vec<_> = windows_physical_adapters()
                    .map_err(Failure::interface)?
                    .into_iter()
                    .filter(|a| {
                        a.is_wifi
                            && wlan
                                .iter()
                                .any(|(guid, state)| *guid == a.guid && usable_wlan(*state))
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

struct Wlan(HANDLE);
impl Drop for Wlan {
    fn drop(&mut self) {
        // SAFETY: this is the unique live handle returned by WlanOpenHandle.
        unsafe { WlanCloseHandle(self.0, null()) };
    }
}

struct WlanList(*mut WLAN_INTERFACE_INFO_LIST);
impl Drop for WlanList {
    fn drop(&mut self) {
        // SAFETY: this owns the WLAN interface list allocated by WlanEnumInterfaces.
        unsafe { WlanFreeMemory(self.0.cast()) };
    }
}

fn interfaces() -> io::Result<Vec<([u8; 16], WLAN_INTERFACE_STATE)>> {
    let mut handle = null_mut();
    let mut version = 0;
    // SAFETY: both output locations are writable and reserved is null.
    let error = unsafe { WlanOpenHandle(2, null(), &raw mut version, &raw mut handle) };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error.cast_signed()));
    }
    let handle = Wlan(handle);
    let mut list = null_mut();
    // SAFETY: handle remains open, and list is writable out storage.
    let error = unsafe { WlanEnumInterfaces(handle.0, null(), &raw mut list) };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error.cast_signed()));
    }
    if list.is_null() {
        return Ok(Vec::new());
    }
    let list = WlanList(list);
    // SAFETY: the successful API output is a variable-length array of dwNumberOfItems SDK records.
    let rows = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*list.0).InterfaceInfo).cast(),
            (*list.0).dwNumberOfItems as usize,
        )
    };
    Ok(rows
        .iter()
        .map(
            |row: &windows_sys::Win32::NetworkManagement::WiFi::WLAN_INTERFACE_INFO| {
                let id = row.InterfaceGuid;
                let mut bytes = [0; 16];
                bytes[..4].copy_from_slice(&id.data1.to_be_bytes());
                bytes[4..6].copy_from_slice(&id.data2.to_be_bytes());
                bytes[6..8].copy_from_slice(&id.data3.to_be_bytes());
                bytes[8..].copy_from_slice(&id.data4);
                (bytes, row.isState)
            },
        )
        .collect())
}

fn usable_wlan(state: WLAN_INTERFACE_STATE) -> bool {
    state == wlan_interface_state_connected || state == wlan_interface_state_disconnected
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

fn station_control<T>(
    executor: &tokio::runtime::Runtime,
    deadline: Instant,
    operation: impl FnOnce(&WirelessAttempt) -> io::Result<T>,
) -> io::Result<T> {
    let attempt = WirelessAttempt::new(1, 1, deadline);
    let watched = attempt.clone();
    let cancel = executor.spawn(async move {
        while !console::cancelled() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        watched.cancel();
    });
    let result = attempt.check().and_then(|()| operation(&attempt));
    cancel.abort();
    result
}

pub fn recover(
    platform: &WindowsPlatform,
    state: &State,
    executor: &tokio::runtime::Runtime,
    adapter: [u8; 16],
    deadline: Instant,
) -> Result<&'static str> {
    let radio = driver(platform, adapter, WifiRole::LegacySta, false)?;
    let result = station_control(executor, deadline, |attempt| {
        radio.recover_legacy_sta(attempt)
    });
    let status = radio.legacy_sta_status();
    let outcome = station_recovery(status, result.is_ok(), false);
    match outcome {
        Recovery::Clean(message) => {
            state
                .pending_clear(platform, adapter)
                .map_err(|_| Failure::recovery(adapter))?;
            Ok(message)
        }
        Recovery::Override => {
            state
                .pending_clear(platform, adapter)
                .map_err(|_| Failure::recovery(adapter))?;
            Err(Failure::new(
                8,
                "WLAN user_override. Windows kept your newer network connection.",
            ))
        }
        Recovery::Unconfirmed => Err(Failure::recovery(adapter)),
    }
}

pub struct Station {
    pub driver: Arc<WindowsWireless>,
    pub consent: bool,
    pub adapter: [u8; 16],
}

impl Station {
    pub fn prepare(
        platform: &WindowsPlatform,
        executor: &tokio::runtime::Runtime,
        console: &mut Console,
        adapter: &WindowsPhysicalAdapter,
        permission: Option<bool>,
        deadline: Instant,
    ) -> Result<Self> {
        let state = interfaces()
            .map_err(Failure::interface)?
            .into_iter()
            .find(|(id, _)| *id == adapter.guid)
            .map(|(_, state)| state)
            .filter(|state| usable_wlan(*state))
            .ok_or_else(|| Failure::new(3, "Selected Wi-Fi adapter is busy or unavailable."))?;
        let associated = state == wlan_interface_state_connected;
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
        let status = station_control(executor, deadline, |attempt| {
            driver.legacy_sta_preflight(attempt)
        })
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
        match station_recovery(self.driver.legacy_sta_status(), cleanup_ok, established) {
            Recovery::Clean(message) => {
                state
                    .pending_clear(platform, self.adapter)
                    .map_err(|_| Failure::recovery(self.adapter))?;
                Ok(message)
            }
            Recovery::Override => {
                state
                    .pending_clear(platform, self.adapter)
                    .map_err(|_| Failure::recovery(self.adapter))?;
                Err(Failure::new(
                    8,
                    "WLAN user_override. Windows kept your newer network connection.",
                ))
            }
            Recovery::Unconfirmed => Err(Failure::recovery(self.adapter)),
        }
    }
}

enum Recovery {
    Clean(&'static str),
    Override,
    Unconfirmed,
}

fn station_recovery(status: LegacyStaStatus, confirmed: bool, established: bool) -> Recovery {
    match (status.uplink_changed, status.recovery) {
        (_, Some(LegacyStaRecovery::UserOverride)) => Recovery::Override,
        (Some(true), Some(LegacyStaRecovery::Restored)) if confirmed => Recovery::Clean("restored"),
        (Some(false), Some(LegacyStaRecovery::PreviouslyDisconnected)) if confirmed => {
            Recovery::Clean("previously_disconnected")
        }
        (Some(false), Some(LegacyStaRecovery::Restored)) if confirmed && !established => {
            Recovery::Clean("restored")
        }
        (None, None) if confirmed && !established => Recovery::Clean("journal_absent"),
        _ => Recovery::Unconfirmed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restoration_requires_evidence_and_keeps_user_override_distinct() {
        use LegacyStaRecovery::{PreviouslyDisconnected, Restored, UserOverride};
        let evidence = |changed, recovery| LegacyStaStatus {
            association: None,
            uplink_changed: changed,
            recovery,
        };
        assert!(matches!(
            station_recovery(evidence(None, None), true, true),
            Recovery::Unconfirmed
        ));
        assert!(matches!(
            station_recovery(
                evidence(Some(true), Some(PreviouslyDisconnected)),
                true,
                true
            ),
            Recovery::Unconfirmed
        ));
        assert!(matches!(
            station_recovery(evidence(Some(true), Some(Restored)), true, true),
            Recovery::Clean("restored")
        ));
        assert!(matches!(
            station_recovery(evidence(None, Some(UserOverride)), false, true),
            Recovery::Override
        ));
    }
}
