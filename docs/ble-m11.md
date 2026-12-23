# BLE bootstrap diagnostic

> Historical procedure for `e8135d6`. The diagnostic tools used here have been retired. See the [transfer demo](../demo/README.md) for the current workflow.

Set the [archived diagnostic names](#archived-diagnostic-names) in PowerShell before running these commands.

The Android central scans for bootstrap service `b6e4f100-77b7-4d35-9f52-3b4be45c3010`. Windows advertises that service and exposes Control characteristic `b6e4f110-77b7-4d35-9f52-3b4be45c3010` for writes and notifications. The link becomes ready after the central subscribes to Control via its CCCD. Each start uses a strictly increasing generation on its driver. Candidate and link handles belong to one generation. Each round opens a fresh link, and each receiver discards its reassembly state when that link closes.

Android sends a 196-byte random challenge. Windows returns the same sequence and bytes as an echo. Android compares the bytes and sends an empty acknowledgement before disconnecting. Windows counts the round after the acknowledgement and link closure. The command and debug activity report round counts and timing without logging the challenge.

The exchange tests GATT transport using synthetic data. It carries no credentials and grants no authorization. Activate the diagnostic explicitly using the Windows `ble-echo` command and the Android debug activity.

## Record format

A GATT value begins with six bytes in this order.

| Bytes | Meaning |
| --- | --- |
| 0 | Version 1 in the high nibble and zero flags in the low nibble, encoded as `0x10` |
| 1 | Kind, with challenge `1`, echo `2`, and acknowledgement `3` |
| 2–3 | Big-endian logical sequence, starting at 1 in each direction |
| 4 | Zero-based fragment index |
| 5 | Total fragment count |

The stream after the fragment headers begins with a big-endian 16-bit payload length followed by up to 1,024 payload bytes. Each GATT value fits within `min(ATT_MTU - 3, 512)`. Non-final fragments use the stride announced by the first fragment's size. The receiver rejects out-of-order fragments, sequence gaps, malformed lengths, and conflicting copies of a fragment. Exact fragment retries and completed sequences yield no additional record. One partial record per direction can be buffered per link, below the 8 KiB cap, and it expires from the first fragment's arrival.

## Run a 30-round diagnostic

Build the native Windows DLL and daemon from the workspace root.

```powershell
./native/windows/build-native.ps1 -OutputDirectory "$PWD/target/ble-m11/native" -BuildDirectory "$PWD/target/ble-m11/native-build"
cargo build --offline --locked -p peer-connectiond
$dll = (Resolve-Path "target/ble-m11/native/win32-x86-64/$diagnosticDll").Path
./target/debug/peer-connectiond.exe ble-echo --dll $dll --mtu 23 --rounds 30
```

With JDK 17, Android SDK 37 and NDK r30 configured in `JAVA_HOME`, `ANDROID_HOME` and `ANDROID_NDK_HOME`, build and install the Android debug APK. Enable Bluetooth on both devices. On Android API 31 and later, grant Nearby devices access for scanning and connecting. On API 29–30, grant precise location and enable Location if the device requires it for BLE scanning.

```powershell
./bindings/android/gradlew.bat --offline -p bindings/android :wifi-direct-demo:assembleDebug '-Ppeer.android.abis=arm64-v8a'
adb install -r bindings/android/wifi-direct-demo/build/outputs/apk/debug/wifi-direct-demo-debug.apk
adb shell am start -n "$diagnosticId/.BleEchoDiagnosticActivity" --ei rounds 30 --ez force_mtu_23 true
adb logcat -s PeerBleEcho
```

Tap **Run 30 BLE echo rounds** in the Android activity and grant the requested permissions. Android stops on the first failed round and reports the completed and remaining counts. Use Ctrl+C to stop the Windows responder if Android ends the run early.

Repeat with `--mtu negotiated` on Windows and `--ez force_mtu_23 false` on Android. Force-23 mode caps values at 20 bytes in software on both ends and uses 15 fragments for the challenge and 15 for the echo. An effective MTU of 185 takes two fragments in each direction, and 517 takes one. The acknowledgement fits in one fragment in all three cases. Android requests MTU 517 and negotiated mode uses the MTU reported for the active GATT link. Record the result, reported MTU, fragment counts, round times, and cleanup outcome for each run.

## Verify the shared codec and Kindle probe

```powershell
cargo test --offline --locked -p peer-proto -p peer-platform -p peer-platform-kindle
cargo check --offline --locked --target armv7-unknown-linux-musleabihf -p peer-platform-kindle --all-targets
```

The Kindle probe opens the first readable stock library at `/usr/lib/libace_bt.so.1` or `/usr/lib/libace_bt.so.1.0`. It reports the canonical path, whether both names resolve to the same path when both can be resolved, the file's SHA-256, and the GNU ELF build ID when present. The four export observations require these exact suffixes after `aceBT_` or `aceBt_`. A valid export is a defined global or weak function with default or protected visibility.

| Observation | Required suffixes |
| --- | --- |
| Scan | `RegisterBeaconClient`, `startBeaconScan` or `startBeaconScanWithDefaultParams`, `stopBeaconScan` |
| GATT client | `bleRegisterGattClient`, `bleConnect`, `bleDiscoverPrimaryServicesByUuid`, `bleReadCharacteristics`, `bleWriteCharacteristics`, `bleSetNotification` |
| GATT server | `bleRegisterGattServer`, `bleCreateGattService`, `bleAddGattService`, `bleGattSendResponse`, `bleGattNotifyCharacteristicsChanged` |
| Beacon | `initBeaconData`, `appendServiceUUIDs`, `startBeacon` or `startBeaconWithScanResponse`, `stopBeacon` |

An unreadable or uninspectable dynamic export table leaves these observations unknown. Kindle's operational BLE role list stays empty until runtime support is verified.

## Archived diagnostic names

To reproduce the archived run, set these variables in PowerShell at the repository root. The original diagnostic APK and DLL have different names from the current demo.

~~~powershell
$diagnosticDll = ((git show e8135d6:native/windows/CMakeLists.txt | Select-String 'OUTPUT_NAME').Line -split '"')[1] + '.dll'
$diagnosticId = ((git show e8135d6:bindings/android/wifi-direct-demo/build.gradle.kts | Select-String '^\s*applicationId\s*=').Line -split '"')[1]
~~~
