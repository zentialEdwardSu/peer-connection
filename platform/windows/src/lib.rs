//! Windows Classic Bluetooth, BLE, Wi-Fi Direct, LAN and key protection.

#[cfg(windows)]
#[allow(unsafe_code)]
mod adapter_devices;
#[cfg(any(windows, test))]
mod ble;
#[cfg(windows)]
#[allow(unsafe_code)]
mod dpapi;
#[cfg(any(windows, test))]
mod driver;
#[cfg(windows)]
pub use dpapi::WindowsKeyProtection;
#[cfg(windows)]
#[allow(unsafe_code)]
mod ffi;
#[cfg(windows)]
#[allow(unsafe_code)]
mod hotspot;
#[cfg(windows)]
#[allow(unsafe_code)]
mod ics;
#[cfg(any(windows, test))]
mod legacy_sta;
#[cfg(windows)]
mod local;
#[cfg(windows)]
#[allow(unsafe_code)]
mod net_ffi;
#[cfg(windows)]
pub use hotspot::MobileHotspot;
#[cfg(windows)]
pub use local::{
    WindowsIpv4Gateway, WindowsLocalInterface, WindowsPhysicalAdapter, windows_ipv4_gateways,
    windows_lan_info, windows_local_interfaces, windows_physical_adapters,
};
#[cfg(any(windows, test))]
mod network;
#[cfg(windows)]
#[allow(unsafe_code)]
mod rfcomm;
#[cfg(windows)]
pub use rfcomm::WindowsRfcomm;
#[cfg(windows)]
#[allow(unsafe_code)]
mod pairing;
#[cfg(windows)]
pub use pairing::WindowsPairingDialog;
#[cfg(any(windows, test))]
mod wfd;
#[cfg(windows)]
#[allow(unsafe_code)]
mod wlan;

#[cfg(windows)]
pub use ble::WindowsBle;
#[cfg(windows)]
pub use driver::{
    DiscoveredP2pDevice, PairingKind, PairingPrompt, PairingResponse, WfdFailureStatus,
    WindowsWireless, WirelessPolicy,
};
#[cfg(windows)]
pub use legacy_sta::{LegacyStaAssociation, LegacyStaOutcome, LegacyStaRecovery, LegacyStaStatus};
#[cfg(windows)]
pub use wlan::{WindowsWlanState, windows_ready_wlan_interfaces, windows_uplink_mhz};

#[cfg(any(windows, test))]
use std::{fmt, io};
#[cfg(windows)]
use std::{
    net::Ipv4Addr,
    path::Path,
    sync::{Arc, Mutex},
};

/// LAN addresses and the active Wi-Fi SSID.
#[cfg(windows)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LanInfo {
    /// Reachable IPv4 addresses, with Wi-Fi before Ethernet.
    pub addresses: Vec<Ipv4Addr>,
    /// Raw SSID bytes, empty when the system is using Ethernet.
    pub ssid: Vec<u8>,
}

/// Process-owned handle to the Windows native BLE and Wi-Fi Direct bridge.
#[cfg(windows)]
pub struct WindowsPlatform {
    dll: Arc<ffi::Dll>,
    peripheral: Mutex<std::sync::Weak<()>>,
}

#[cfg(windows)]
impl WindowsPlatform {
    /// Loads the DLL at an explicit path and checks its ABI and exported symbols.
    ///
    /// # Errors
    /// Returns the native error if the DLL cannot load or initialize.
    pub fn load(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::load_with_ble_stop(path.as_ref(), false)
    }

    /// Loads the bridge that can confirm the GATT provider has stopped for a LAN handoff.
    ///
    /// # Errors
    /// Returns an error if loading fails or the confirmed stop export is unavailable.
    pub fn load_for_ble_handoff(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::load_with_ble_stop(path.as_ref(), true)
    }

    fn load_with_ble_stop(path: &Path, require_confirmation: bool) -> io::Result<Self> {
        let dll = Arc::new(ffi::Dll::load(path, require_confirmation)?);
        dll.initialize()?;
        Ok(Self {
            dll,
            peripheral: Mutex::default(),
        })
    }

    /// Constructs the process's BLE driver for supported Central and Peripheral roles.
    ///
    /// # Errors
    /// Returns an error when a BLE driver is already configured.
    pub fn ble(&self) -> io::Result<Arc<WindowsBle>> {
        let mut peripheral = self
            .peripheral
            .lock()
            .map_err(|_| io::Error::other("Windows BLE configuration unavailable"))?;
        if peripheral.upgrade().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Windows BLE already configured",
            ));
        }
        let permit = Arc::new(());
        let driver = Arc::new(WindowsBle::new(
            self.dll.clone(),
            self.dll.ble_supported(),
            permit.clone(),
        ));
        *peripheral = Arc::downgrade(&permit);
        Ok(driver)
    }

    /// Constructs a wireless driver for the supplied host-verified modes.
    ///
    /// The adapter GUID is in RFC 4122 byte order.
    ///
    /// # Errors
    /// Returns an error for an invalid adapter GUID or unsupported verified role.
    pub fn wireless(
        &self,
        adapter_guid: [u8; 16],
        verified_modes: impl IntoIterator<Item = peer_platform::WifiRole>,
        policy: Arc<dyn WirelessPolicy>,
    ) -> io::Result<WindowsWireless> {
        WindowsWireless::new(
            self.dll.wfd(),
            Arc::new(net_ffi::WindowsNetwork),
            adapter_guid,
            verified_modes,
            policy,
        )
    }

    /// Reads the current LAN address list and SSID.
    ///
    /// # Errors
    /// Returns the native error if Windows cannot supply the LAN addresses.
    pub fn lan_info(&self) -> io::Result<LanInfo> {
        local::windows_lan_info()
    }
}

#[cfg(windows)]
impl peer_platform::KeyProtection for WindowsPlatform {
    fn protect(&self, input: &[u8]) -> io::Result<Vec<u8>> {
        WindowsKeyProtection.protect(input)
    }

    fn unprotect(&self, input: &[u8]) -> io::Result<Vec<u8>> {
        WindowsKeyProtection.unprotect(input)
    }
}

#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
enum Error {
    Io {
        kind: io::ErrorKind,
        code: Option<i32>,
        detail: String,
    },
    Native {
        operation: &'static str,
        detail: String,
    },
    Status {
        operation: &'static str,
        code: u32,
        native: Option<(u64, u64)>,
    },
}

#[cfg(any(windows, test))]
impl Error {
    const fn status(operation: &'static str, code: u32) -> Self {
        Self::Status {
            operation,
            code,
            native: None,
        }
    }
}

#[cfg(any(windows, test))]
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { detail, .. } => f.write_str(detail),
            Self::Native { operation, detail } => write!(f, "{operation}: {detail}"),
            Self::Status {
                operation,
                code,
                native,
            } => {
                write!(f, "{operation}: native WFD status {code}")?;
                if let Some((domain, value)) = native {
                    write!(f, " (domain {domain}, value {value:#x})")?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(any(windows, test))]
impl std::error::Error for Error {}

#[cfg(any(windows, test))]
impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io {
            kind: error.kind(),
            code: error.raw_os_error(),
            detail: error.to_string(),
        }
    }
}

#[cfg(any(windows, test))]
impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Io {
                code: Some(code), ..
            } => Self::from_raw_os_error(code),
            Error::Io { kind, .. } => Self::new(kind, error),
            Error::Status { code, .. } => {
                use io::ErrorKind::{
                    AddrNotAvailable, ConnectionAborted, Interrupted, InvalidData,
                    NetworkUnreachable, Other, PermissionDenied, TimedOut, Unsupported, WouldBlock,
                };
                let kind = match code {
                    1 | 2 => Unsupported,
                    3 | 5 | 14 | 18 => InvalidData,
                    6 => TimedOut,
                    7 | 9 | 24 => PermissionDenied,
                    8 => NetworkUnreachable,
                    11 => Interrupted,
                    12 | 21 => WouldBlock,
                    20 => ConnectionAborted,
                    26 => AddrNotAvailable,
                    _ => Other,
                };
                Self::new(kind, error)
            }
            Error::Native { .. } => Self::other(error),
        }
    }
}

#[cfg(any(windows, test))]
fn wipe(bytes: &mut [u8]) {
    use zeroize::Zeroize;
    bytes.zeroize();
}

#[cfg(test)]
mod tests;
