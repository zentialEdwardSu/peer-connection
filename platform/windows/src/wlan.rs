use crate::net_ffi::{canonical, win32};
use std::{
    collections::BTreeMap,
    io,
    mem::size_of,
    ptr::{NonNull, null, null_mut},
};
use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::WiFi::{
        WLAN_ASSOCIATION_ATTRIBUTES, WLAN_BSS_ENTRY, WLAN_BSS_LIST, WLAN_CONNECTION_ATTRIBUTES,
        WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST, WlanCloseHandle, WlanEnumInterfaces,
        WlanFreeMemory, WlanGetNetworkBssList, WlanOpenHandle, WlanQueryInterface,
        dot11_BSS_type_any, wlan_interface_state_connected as WLAN_STATE_CONNECTED,
        wlan_interface_state_disconnected as WLAN_STATE_DISCONNECTED,
        wlan_intf_opcode_current_connection,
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

impl WlanHandle {
    fn open() -> io::Result<Self> {
        let mut handle = null_mut();
        let mut version = 0;
        // SAFETY: both output locations are writable and reserved is null.
        win32(unsafe { WlanOpenHandle(2, null(), &raw mut version, &raw mut handle) })?;
        Ok(Self(handle))
    }

    fn interfaces(&self) -> io::Result<Option<WlanData<WLAN_INTERFACE_INFO_LIST>>> {
        let mut list = null_mut();
        // SAFETY: the handle remains open and list is writable out storage.
        win32(unsafe { WlanEnumInterfaces(self.0, null(), &raw mut list) })?;
        Ok(NonNull::new(list).map(WlanData))
    }

    fn association(&self, interface: &WLAN_INTERFACE_INFO) -> Option<WLAN_ASSOCIATION_ATTRIBUTES> {
        let mut size = 0;
        let mut data = null_mut();
        // SAFETY: the handle and interface GUID are live, output locations are writable,
        // and the opcode selects a WLAN_CONNECTION_ATTRIBUTES result.
        win32(unsafe {
            WlanQueryInterface(
                self.0,
                &raw const interface.InterfaceGuid,
                wlan_intf_opcode_current_connection,
                null(),
                &raw mut size,
                &raw mut data,
                null_mut(),
            )
        })
        .ok()?;
        let data = WlanData(NonNull::new(data)?.cast::<WLAN_CONNECTION_ATTRIBUTES>());
        if (size as usize) < size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
            return None;
        }
        // SAFETY: the queried allocation is large enough for the documented output type.
        Some(unsafe { data.0.as_ref() }.wlanAssociationAttributes)
    }

    fn ssid(&self, interface: &WLAN_INTERFACE_INFO) -> Option<Vec<u8>> {
        let ssid = self.association(interface)?.dot11Ssid;
        let bytes = ssid.ucSSID.get(..ssid.uSSIDLength as usize)?;
        (!bytes.is_empty()).then(|| bytes.to_vec())
    }
}

/// Current station frequency on the specified adapter, independent of Internet access.
/// No scan is initiated. A disconnected adapter or missing/ambiguous BSS data has no hint.
///
/// # Errors
/// Returns the WLAN service error if interface enumeration or reading the BSS cache fails.
pub fn windows_uplink_mhz(adapter: [u8; 16]) -> io::Result<Option<u32>> {
    let handle = WlanHandle::open()?;
    let Some(list) = handle.interfaces()? else {
        return Ok(None);
    };
    let Some(row) = list
        .rows()
        .iter()
        .find(|r| canonical(r.InterfaceGuid) == adapter && r.isState == WLAN_STATE_CONNECTED)
    else {
        return Ok(None);
    };
    let Some(current) = handle.association(row) else {
        return Ok(None);
    };
    let mut raw = null_mut();
    // SAFETY: valid handle, GUID and writable output. A null SSID queries the full cache.
    win32(unsafe {
        WlanGetNetworkBssList(
            handle.0,
            &raw const row.InterfaceGuid,
            null(),
            dot11_BSS_type_any,
            0,
            null(),
            &raw mut raw,
        )
    })?;
    let Some(ptr) = NonNull::new(raw) else {
        return Ok(None);
    };
    let data = WlanData(ptr);
    // SAFETY: the API supplies a header even for an empty list. Only read its two scalars.
    let (size, count) = unsafe {
        let p = data.0.as_ptr();
        ((*p).dwTotalSize as usize, (*p).dwNumberOfItems as usize)
    };
    let header = std::mem::offset_of!(WLAN_BSS_LIST, wlanBssEntries);
    if count > size.saturating_sub(header) / size_of::<WLAN_BSS_ENTRY>() || count == 0 {
        return Ok(None);
    }
    // SAFETY: the entry count fits the checked allocation, held live by data.
    let entries = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*data.0.as_ptr()).wlanBssEntries).cast::<WLAN_BSS_ENTRY>(),
            count,
        )
    };
    let mut matches = entries
        .iter()
        .filter(|e| e.dot11Bssid == current.dot11Bssid)
        .map(|e| e.ulChCenterFrequency);
    let Some(khz) = matches.next() else {
        return Ok(None);
    };
    if khz == 0
        || khz % 1000 != 0
        || matches.any(|n| n != khz)
        || handle
            .association(row)
            .is_none_or(|now| now.dot11Bssid != current.dot11Bssid)
    {
        return Ok(None);
    }
    Ok(Some(khz / 1000))
}

impl Drop for WlanHandle {
    fn drop(&mut self) {
        // SAFETY: this is the unique live handle returned by WlanOpenHandle.
        unsafe { WlanCloseHandle(self.0, null()) };
    }
}

struct WlanData<T>(NonNull<T>);

impl WlanData<WLAN_INTERFACE_INFO_LIST> {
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

impl<T> Drop for WlanData<T> {
    fn drop(&mut self) {
        // SAFETY: this owns an allocation returned by WLAN API.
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
    let Some(list) = WlanHandle::open()?.interfaces()? else {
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

pub(crate) fn connected_ssid() -> Vec<u8> {
    let read = || {
        let handle = WlanHandle::open().ok()?;
        handle
            .interfaces()
            .ok()??
            .rows()
            .iter()
            .filter(|row| row.isState == WLAN_STATE_CONNECTED)
            .find_map(|row| handle.ssid(row))
    };
    read().unwrap_or_default()
}
