//! Kindle hardware probes and bounded Bluetooth and power management.

#[cfg(target_os = "linux")]
mod ble;
#[cfg(target_os = "linux")]
pub use ble::KindleBleDriver;
#[cfg(target_os = "linux")]
mod group;
#[cfg(target_os = "linux")]
mod lipc;
#[cfg(target_os = "linux")]
mod uplink;
#[cfg(target_os = "linux")]
pub use group::{GroupChannel, KindleGroupDriver, group_command};
#[cfg(target_os = "linux")]
pub use uplink::{KindleWlanAddress, SupervisedKindleGroupDriver};
mod power;

pub use power::{KindlePowerManager, KindlePowerSnapshot, KindleTransferGuard};
use serde::Serialize;

/// Redacted Kindle capability observations.
#[derive(Debug, Default, Serialize)]
pub struct KindleProbe {
    /// The kernel hardware identity or firmware version identifies a Kindle.
    pub detected: bool,
    /// Read-only Wi-Fi observations.
    pub wifi: KindleWifiProbe,
    /// Read-only Bluetooth observations.
    pub bluetooth: KindleBluetoothProbe,
    /// The firmware power service answered a read-only request.
    pub powerd_reachable: bool,
}

/// Wi-Fi observations about the stock station interface.
#[derive(Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)] // Independent read-only facts in the probe response.
pub struct KindleWifiProbe {
    /// The stock interface exists.
    pub wlan0_present: bool,
    /// The stock interface is up.
    pub wlan0_up: bool,
    /// The application prohibits mutation of the stock interface.
    pub wlan0_protected: bool,
    /// The firmware Wi-Fi service answered a read-only request.
    pub wifid_reachable: bool,
    /// The firmware Wi-Fi service reports a connection.
    pub wifid_connected: bool,
    /// The supplicant responded to the read-only status probe.
    pub supplicant_reachable: bool,
    /// The supplicant reports a completed station connection when status is available.
    pub supplicant_connected: Option<bool>,
    /// The supplicant advertises P2P support in its read-only capabilities.
    pub supplicant_p2p_commands: Option<bool>,
}

impl Default for KindleWifiProbe {
    fn default() -> Self {
        Self {
            wlan0_present: false,
            wlan0_up: false,
            wlan0_protected: true,
            wifid_reachable: false,
            wifid_connected: false,
            supplicant_reachable: false,
            supplicant_connected: None,
            supplicant_p2p_commands: None,
        }
    }
}

/// Stock Bluetooth observations and independent SDK capabilities.
#[derive(Debug, Default, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct KindleBluetoothProbe {
    /// The stock ACE Bluetooth shared library is readable.
    pub ace_library_present: bool,
    /// The stock Bluetooth service answered a read-only request.
    pub btfd_reachable: bool,
    /// The stock Bluetooth service reports whether its `BTch` component is running.
    pub btfd_btch_running: Option<bool>,
    /// This SDK build implements an application-accessible Classic socket dialer.
    /// Independent of the stock `BTch` service and firmware HAL symbols.
    pub sdk_rfcomm_dial: bool,
    /// This SDK build can register and accept an application RFCOMM service.
    pub sdk_rfcomm_listen: bool,
}

/// Collects bounded, read-only platform evidence without returning device identifiers.
#[must_use]
pub fn probe() -> KindleProbe {
    #[cfg(target_os = "linux")]
    {
        lipc::probe()
    }
    #[cfg(not(target_os = "linux"))]
    KindleProbe::default()
}
