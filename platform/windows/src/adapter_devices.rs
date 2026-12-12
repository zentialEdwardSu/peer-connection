use std::{collections::HashMap, io, mem::size_of, ptr::null};
use windows_sys::{
    Win32::{
        Devices::DeviceAndDriverInstallation::{
            DICS_FLAG_GLOBAL, DIGCF_PRESENT, DIREG_DRV, SP_DEVINFO_DATA, SPDRP_COMPATIBLEIDS,
            SPDRP_SERVICE, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo,
            SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW, SetupDiGetDeviceRegistryPropertyW,
            SetupDiOpenDevRegKey,
        },
        Foundation::{ERROR_NO_MORE_ITEMS, GetLastError, INVALID_HANDLE_VALUE},
        System::{
            Com::CLSIDFromString,
            Registry::{KEY_QUERY_VALUE, RRF_RT_REG_SZ, RegCloseKey, RegGetValueW},
        },
    },
    core::GUID,
};

const NETWORK_CLASS: GUID = GUID::from_u128(0x4d36e972_e325_11ce_bfc1_08002be10318);

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum AdapterKind {
    Usb,
    WifiDirect,
}

struct DeviceInfo(isize);

impl Drop for DeviceInfo {
    fn drop(&mut self) {
        // SAFETY: this is the non-invalid device info list uniquely owned by the guard.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

pub(crate) fn adapters() -> io::Result<HashMap<[u8; 16], AdapterKind>> {
    // SAFETY: networking setup class GUID is static, optional arguments are null.
    let devices = unsafe {
        SetupDiGetClassDevsW(&NETWORK_CLASS, null(), std::ptr::null_mut(), DIGCF_PRESENT)
    };
    if devices == INVALID_HANDLE_VALUE as isize {
        return Err(io::Error::last_os_error());
    }
    let devices = DeviceInfo(devices);
    let mut adapters = HashMap::new();
    for index in 0.. {
        let mut device = SP_DEVINFO_DATA {
            cbSize: u32::try_from(size_of::<SP_DEVINFO_DATA>()).unwrap(),
            ..Default::default()
        };
        // SAFETY: the device list is live and device is writable initialized SDK storage.
        if unsafe { SetupDiEnumDeviceInfo(devices.0, index, &raw mut device) } == 0 {
            // SAFETY: this reads the calling thread's failure code.
            if unsafe { GetLastError() } == ERROR_NO_MORE_ITEMS {
                break;
            }
            return Err(io::Error::last_os_error());
        }
        if let Some(kind) = identify(&devices, &device)
            && let Some(guid) = interface_guid(&devices, &device)
        {
            adapters.insert(guid, kind);
        }
    }
    Ok(adapters)
}

fn identify(devices: &DeviceInfo, device: &SP_DEVINFO_DATA) -> Option<AdapterKind> {
    let mut id = [0u16; 1024];
    // SAFETY: id points to a buffer with the stated UTF-16 element capacity.
    if unsafe {
        SetupDiGetDeviceInstanceIdW(
            devices.0,
            device,
            id.as_mut_ptr(),
            1024,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return None;
    }
    let id = wide(&id).to_ascii_uppercase();
    classify(
        &id,
        || properties(devices, device, SPDRP_SERVICE),
        || properties(devices, device, SPDRP_COMPATIBLEIDS),
    )
}

fn classify(
    id: &str,
    service: impl FnOnce() -> String,
    compatible: impl FnOnce() -> String,
) -> Option<AdapterKind> {
    if id.starts_with("{5D624F94-8850-40C3-A3FA-A4FD2080BAF3}\\VWIFIMP_WFD\\") {
        return Some(AdapterKind::WifiDirect);
    }
    if !id.starts_with("USB\\") {
        return None;
    }
    let service = service().to_ascii_uppercase();
    let compatible = compatible().to_ascii_uppercase();
    (matches!(
        service.as_str(),
        "RNDISMP" | "RNDISMP6" | "USB8023" | "USB80236" | "USBECM" | "USBNCM"
    ) || compatible.split('\0').any(|id| {
        id == "USB\\MS_COMP_RNDIS"
            || id.starts_with("USB\\CLASS_E0&SUBCLASS_01&PROT_03")
            || id.starts_with("USB\\CLASS_02&SUBCLASS_06")
            || id.starts_with("USB\\CLASS_02&SUBCLASS_0D")
    }))
    .then_some(AdapterKind::Usb)
}

fn properties(devices: &DeviceInfo, device: &SP_DEVINFO_DATA, property: u32) -> String {
    let mut data = [0u16; 2048];
    let mut written = 0;
    // SAFETY: the byte capacity matches the allocated UTF-16 buffer.
    let ok = unsafe {
        SetupDiGetDeviceRegistryPropertyW(
            devices.0,
            device,
            property,
            std::ptr::null_mut(),
            data.as_mut_ptr().cast(),
            4096,
            &raw mut written,
        )
    };
    if ok == 0 {
        return String::new();
    }
    let len = usize::try_from(written / 2).unwrap().min(data.len());
    String::from_utf16_lossy(&data[..len])
        .trim_end_matches('\0')
        .to_owned()
}

fn interface_guid(devices: &DeviceInfo, device: &SP_DEVINFO_DATA) -> Option<[u8; 16]> {
    // SAFETY: query-only access to the present network device's driver key.
    let key = unsafe {
        SetupDiOpenDevRegKey(
            devices.0,
            device,
            DICS_FLAG_GLOBAL,
            0,
            DIREG_DRV,
            KEY_QUERY_VALUE,
        )
    };
    if key == INVALID_HANDLE_VALUE {
        return None;
    }
    let name: Vec<u16> = "NetCfgInstanceId\0".encode_utf16().collect();
    let mut value = [0u16; 48];
    let mut length = 96;
    // SAFETY: key is a live HKEY, name is NUL-terminated, and value is writable.
    let status = unsafe {
        let status = RegGetValueW(
            key,
            null(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            value.as_mut_ptr().cast(),
            &raw mut length,
        );
        RegCloseKey(key);
        status
    };
    if status != 0 {
        return None;
    }
    let mut guid = GUID::default();
    // SAFETY: RegGetValueW ensures NUL termination for a successful REG_SZ query.
    (unsafe { CLSIDFromString(value.as_ptr(), &raw mut guid) } == 0)
        .then(|| crate::net_ffi::canonical(guid))
}

fn wide(data: &[u16]) -> String {
    let end = data.iter().position(|&c| c == 0).unwrap_or(data.len());
    String::from_utf16_lossy(&data[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_usb_network_device_ids_without_using_display_names() {
        assert!(
            classify("USB\\VID_0001", || "rndismp6".into(), String::new) == Some(AdapterKind::Usb)
        );
        assert!(
            classify("USB\\VID_0002", String::new, || {
                "USB\\Class_02&SubClass_06\0other".into()
            }) == Some(AdapterKind::Usb)
        );
        assert!(
            classify("USB\\VID_0003", || "UsbNcm".into(), String::new) == Some(AdapterKind::Usb)
        );
        assert!(classify("USB\\VID_0004", || "usbvideo".into(), String::new).is_none());
        assert!(classify("PCI\\VEN_0001", || "rndismp6".into(), String::new).is_none());
        assert!(
            classify(
                "{5D624F94-8850-40C3-A3FA-A4FD2080BAF3}\\VWIFIMP_WFD\\4&1",
                String::new,
                String::new
            ) == Some(AdapterKind::WifiDirect)
        );
    }
}
