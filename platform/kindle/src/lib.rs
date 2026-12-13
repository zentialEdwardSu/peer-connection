//! Kindle hardware probes and bounded Bluetooth and power management.

#[cfg(any(target_os = "linux", test))]
mod ace;
#[cfg(target_os = "linux")]
mod ble;
#[cfg(target_os = "linux")]
pub use ble::{
    KindleBleDriver, KindleBleFailure, KindleBleFailureDetails, KindleBleFailureStage,
    KindleBleTiming,
};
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

use peer_platform::{BleDriver, BleEvent, BleGeneration, BleLinkId, BleRole, CandidateId};
pub use power::{KindlePowerManager, KindlePowerSnapshot, KindleTransferGuard};
use serde::Serialize;
use std::{io, path::PathBuf, time::Duration};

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
    /// Wi-Fi Direct operation has been verified on the running firmware.
    pub p2p_verified: bool,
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
            p2p_verified: false,
        }
    }
}

/// Evidence about Amazon's Bluetooth stack. GATT operation requires on-device verification.
#[derive(Debug, Default, Serialize)]
pub struct KindleBluetoothProbe {
    /// The stock ACE Bluetooth shared library is readable.
    pub ace_library_present: bool,
    /// Content identity of the first readable stock ACE library.
    pub ace_library_identity: Option<KindleAceIdentity>,
    /// Whether static inspection found the expected scan functions.
    pub ace_scan_exports: Option<bool>,
    /// Whether static inspection found every expected GATT client function export.
    /// `None` indicates that the library could not be inspected by this probe.
    pub ace_gatt_client_exports: Option<bool>,
    /// Whether static inspection found the expected GATT server functions.
    pub ace_gatt_server_exports: Option<bool>,
    /// Whether static inspection found the expected beacon functions.
    pub ace_beacon_exports: Option<bool>,
    /// The stock Bluetooth service answered a read-only request.
    pub btfd_reachable: bool,
    /// The stock Bluetooth service reports whether its `BTch` component is running.
    pub btfd_btch_running: Option<bool>,
    /// End-to-end BLE/GATT operation has been verified.
    pub verified: bool,
}

/// Content identity of the inspected firmware library.
#[derive(Debug, Serialize)]
pub struct KindleAceIdentity {
    /// Canonical path of the inspected library, when it could be resolved.
    pub canonical_path: Option<PathBuf>,
    /// Whether both stock library names resolve to the same canonical path.
    pub stock_names_share_target: Option<bool>,
    /// Lowercase SHA-256 hex digest of the entire library.
    pub sha256: String,
    /// Lowercase GNU ELF build ID, when present.
    pub build_id: Option<String>,
}

impl BleDriver for KindleBluetoothProbe {
    fn roles(&self) -> Vec<BleRole> {
        Vec::new()
    }

    fn start_scan(&self, _generation: BleGeneration) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn start_advertising(
        &self,
        _generation: BleGeneration,
        _hint: Option<&[u8]>,
    ) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn connect(&self, _generation: BleGeneration, _candidate: CandidateId) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn send(&self, _generation: BleGeneration, _link: BleLinkId, _bytes: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn disconnect(&self, _generation: BleGeneration, _link: BleLinkId) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn stop(&self, _generation: BleGeneration) -> io::Result<()> {
        Ok(())
    }

    fn next_event(&self, _timeout: Duration) -> io::Result<Option<BleEvent>> {
        Err(io::ErrorKind::Unsupported.into())
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bluetooth_evidence_does_not_grant_gatt_roles() {
        let observed = KindleBluetoothProbe {
            ace_library_present: true,
            ace_scan_exports: Some(true),
            ace_gatt_client_exports: Some(true),
            ace_gatt_server_exports: Some(true),
            ace_beacon_exports: Some(true),
            btfd_reachable: true,
            btfd_btch_running: Some(true),
            verified: false,
            ..KindleBluetoothProbe::default()
        };
        let driver: &dyn BleDriver = &observed;
        let generation = BleGeneration(1);
        assert_eq!(driver.roles(), []);
        assert_eq!(
            driver.start_scan(generation).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            driver
                .send(generation, BleLinkId(1), b"test")
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            driver.next_event(Duration::ZERO).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        driver.stop(generation).unwrap();
        driver.stop(generation).unwrap();
    }
}
