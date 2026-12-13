use crate::net_ffi::{canonical, win32};
use std::{
    collections::BTreeMap,
    io,
    ptr::{NonNull, null, null_mut},
};
use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::WiFi::{
        WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST, WlanCloseHandle, WlanEnumInterfaces,
        WlanFreeMemory, WlanOpenHandle, wlan_interface_state_connected as WLAN_STATE_CONNECTED,
        wlan_interface_state_disconnected as WLAN_STATE_DISCONNECTED,
    },
};

/// Connection state of an available Windows WLAN interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowsWlanState {
    /// WLAN reports an active association.
    Connected,
    /// WLAN reports no active association.
    Disconnected,
}

struct WlanHandle(HANDLE);

impl Drop for WlanHandle {
    fn drop(&mut self) {
        // SAFETY: this is the unique live handle returned by WlanOpenHandle.
        unsafe { WlanCloseHandle(self.0, null()) };
    }
}

struct WlanList(NonNull<WLAN_INTERFACE_INFO_LIST>);

impl WlanList {
    fn rows(&self) -> &[WLAN_INTERFACE_INFO] {
        // SAFETY: the successful API output contains dwNumberOfItems SDK records.
        unsafe {
            let list = self.0.as_ptr();
            std::slice::from_raw_parts(
                (&raw const (*list).InterfaceInfo).cast(),
                (*list).dwNumberOfItems as usize,
            )
        }
    }
}

impl Drop for WlanList {
    fn drop(&mut self) {
        // SAFETY: this owns the WLAN interface list allocated by WlanEnumInterfaces.
        unsafe { WlanFreeMemory(self.0.as_ptr().cast()) };
    }
}

/// Lists connected and disconnected Windows WLAN interfaces by RFC 4122 adapter GUID.
///
/// Interfaces in a transient or unavailable state are omitted. A driver preflight still
/// has to verify that the selected interface can be used for the requested handoff.
///
/// # Errors
/// Fails when Windows cannot open the WLAN service or enumerate its interfaces.
pub fn windows_ready_wlan_interfaces() -> io::Result<BTreeMap<[u8; 16], WindowsWlanState>> {
    let mut handle = null_mut();
    let mut version = 0;
    // SAFETY: both output locations are writable and reserved is null.
    win32(unsafe { WlanOpenHandle(2, null(), &raw mut version, &raw mut handle) })?;
    let handle = WlanHandle(handle);
    let mut list = null_mut();
    // SAFETY: handle remains open, and list is writable out storage.
    win32(unsafe { WlanEnumInterfaces(handle.0, null(), &raw mut list) })?;
    let Some(list) = NonNull::new(list).map(WlanList) else {
        return Ok(BTreeMap::new());
    };
    Ok(list
        .rows()
        .iter()
        .filter_map(|row| {
            let state = match row.isState {
                WLAN_STATE_CONNECTED => WindowsWlanState::Connected,
                WLAN_STATE_DISCONNECTED => WindowsWlanState::Disconnected,
                _ => return None,
            };
            Some((canonical(row.InterfaceGuid), state))
        })
        .collect())
}
