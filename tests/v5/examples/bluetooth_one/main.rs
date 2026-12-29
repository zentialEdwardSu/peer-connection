//! Windows side of the Android Bluetooth smoke test.
//!
//! `bluetooth_one sdk STATE DLL [ROUNDS]` advertises PC-BT-TEST and accepts
//! an explicit Bluetooth-only GATT handoff. `bluetooth_one native STATE`
//! registers a separate, short-lived raw RFCOMM benchmark service. Compare
//! runs with the same phones, radio conditions and direction of transfer.
//! `recover STATE DLL [ROUNDS]` drops the first RFCOMM socket during
//! upload on odd rounds and download on even rounds. The peer must finish
//! using the very same application pipe. Exclude these timings from benchmarks.
//! `classic-host STATE` and `classic-dial STATE` test SDP without BLE using
//! a separate test UUID. The dialer reads the six invitation bytes from stdin.
//! `duplex` and `native-duplex` use simultaneous bidirectional traffic.
//! Both divide verified bytes by the same end-to-end interval through PASS.
//! Use an empty, private STATE directory for this test only. The one-use
//! invitation and optional local address are in temporary files, not logs.
//! Prefix sdk, recover or duplex with `app-` to exercise application-only
//! pairing. Supply the test phone's Classic address in STATE/phone-address.
//! The harness consumes this file only for OS bond checks. Forward the returned
//! address file to the test app for its reciprocal checks, never for dialing.
//! For `app-classic-dial`, `app-classic-recover`, or `app-classic-duplex`
//! the supplied phone address is also the explicitly selected SDP target.
//! `app-classic-host` reverses those roles. No BLE DLL is used for Classic.

#[cfg(windows)]
mod windows;

#[cfg(windows)]
#[tokio::main(worker_threads = 2)]
async fn main() -> windows::Result {
    windows::run().await
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("bluetooth_one requires the Windows Bluetooth provider");
    std::process::ExitCode::FAILURE
}
