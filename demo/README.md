# Mercury 1.0.1 preview

Transfer files between Windows, Android and Kindle using the peer-connection SDK. Windows and Android can use authenticated Classic RFCOMM without an IP network. The Bluetooth-only action uses legacy BLE discovery and GATT setup. The mixed picker also offers authorized IP links. The current Kindle adapter requires IP for file data. All participating applications need [Mercury v2](protocol/README.md).

## First transfer

1. Extract `Mercury-Windows-x64-Bluetooth.zip` and open `Mercury.exe` with both DLLs beside it. Open the device list. The bundled PowerShell installer is optional.
2. Install `Mercury-Android-Bluetooth-debug.apk` on a compatible Android device and allow the requested nearby-device permissions. For Bluetooth alone, choose **仅用蓝牙查找** on both devices. Select the PC on the phone. Check the device, approve the connection on the host, and enter its six digits on the joining device. Previously verified peers can resume without a code.
   System pairing is the default. To try application pairing, select **蓝牙 · 系统配对 → 应用独立配对（双方需选择）** in Windows before starting discovery. On Android select **设备与设置 → 仅用蓝牙查找（应用配对）**. The Windows CLI accepts `connect --network bluetooth --pairing application` and `--pairing system`. For mixed discovery with application pairing, use **自动发现（蓝牙应用配对）** on Android and choose the application policy before opening the normal Windows picker. Android remembers the last selection. Both sides must opt in. If a system pairing prompt appears while testing independent pairing, cancel it.
3. Select a file, confirm the recipient, and accept on the other end. Wait for the saved receipt. On Android look under Downloads/Mercury. The Windows inbox action opens the destination. Repeat in the opposite direction.
4. For Kindle, install the [single Mercury KPM package](kindle/README.md). Select the Windows or Android device from the reader. The file browser starts at `/mnt/us/documents` and received files appear in `Mercury/` beneath it. The built-in share button hands whole notebooks and marked documents to the same UI.

## Connection roles

Mercury opens one [SDK device picker](../docs/multi-medium.md). A device can acquire several paths during one scan. Choose the device and the desired medium. New candidate links are displayed for a manual switch, including after a fallback. An authorization denial, cancelled operation or authentication error ends that attempt. The apps expose the device, the pairing request and its availability. A discovery match is a hint. Only the authenticated identity can authorize automatic receipt.

Choose a device on one side and approve the request on the other. Pairing shows the six digits on one screen and requests them on the other. Already paired devices can resume. Allow required system permissions. Windows must request consent if joining a group would replace the active WLAN. Kindle can scan without a WLAN and needs an authorized IP route for transfers. It protects an existing connection while using a secondary interface. On Kindle, select the phone or PC on the reader when using Bluetooth discovery.

All three graphical clients use the reciprocal automatic hello. Either side can send once connected. The Windows CLI retains explicit LAN and P2P modes to diagnose matching explicit-mode endpoints. Use the mixed picker or choose Bluetooth only on both Windows and Android. See [Bluetooth setup and measurements](../docs/high-speed-bluetooth.zh-CN.md).

## Windows CLI

```powershell
.\Mercury.exe devices
.\Mercury.exe peers
.\Mercury.exe peers show --peer <64-hex-id>
.\Mercury.exe peers forget --peer <64-hex-id>
.\Mercury.exe connect --network auto
.\Mercury.exe connect --network auto --discovery ble,udp,classic --fallback bluetooth,lan
.\Mercury.exe connect --network bluetooth
.\Mercury.exe connect --network bluetooth --mode listen
.\Mercury.exe connect --network bluetooth --discovery classic
.\Mercury.exe connect --network bluetooth --discovery classic --peer <64-hex-id>
.\Mercury.exe connect --network lan --interface <IPv4/prefix> --port 0
.\Mercury.exe connect --network p2p --adapter <GUID> --timeout-ms 60000
.\Mercury.exe connect --network p2p --adapter <GUID> --discovery d1
.\Mercury.exe recover --adapter <GUID>
.\Mercury.exe connect --network p2p --mode recover --adapter <GUID>
```

Replace angle-bracket placeholders. When several interfaces match, run `devices` and pass `--interface` for LAN or `--adapter` for P2P. The timeout range is 5,000–120,000 ms. Joining Android as a legacy station may interrupt your existing WLAN. The CLI requests confirmation before switching an active adapter. `--allow-uplink-change false` forbids switching and `true` still requests confirmation. If cleanup cannot be confirmed, run recovery as the same Windows user with the original adapter GUID and state directory. A network you changed yourself takes precedence.

| Where | Commands |
| --- | --- |
| Discovery | `list`, `select N [tcp|quic|rfcomm]`, `accept N [tcp|quic|rfcomm]`, `reject N`, `back`, `quit` |
| Session | `file "<path>"`, `accept N`, `reject N`, `status`, `links`, `upgrade <medium> [tcp|quic|rfcomm]`, `cancel`, `quit` |

Use `status` for the current route and `links` for exact switch commands. The SDK never starts an upgrade on a healthy connection. Both sides must authorize additional fallback media. The Classic listener and inquiry-only commands do not require the native BLE DLL. The peers commands read the SDK’s paired IDs and resume status directly. The demo no longer reads or updates `peers.bin`.

Use Ctrl+C for orderly interruption. Exit codes include 0 success, 2 arguments, 3 interface or permissions, 4 trust, 5 timeout or lost connection, 6 transfer failure, 7 cleanup unconfirmed, 8 user network change and 130 interruption. The default private directory is `%LOCALAPPDATA%\PeerConnectionDemo\runtime\`. Keep its DPAPI-protected state with the same account. The `peers` commands use DPAPI directly and can run without the DLL. Keep the DLL next to the executable for `connect` and `recover`. `--state-dir` selects an alternate private directory.

## Android

The existing application ID `io.peerconnection.transferdemo` is preserved. In-place updates require a matching signing certificate. The preview is debug-signed. The app uses the system document picker, share intents, a connected-device foreground service, and a private history database. Discover devices in the foreground. Allow the discovery permissions requested by the system, including location on systems where the Wi-Fi stack requires it.

## Kindle Scribe 2024

Target firmware 5.20.3 with Véra and KPM v2. The GTK window reconnects to the background service via [local IPC](kindle/agent/IPC.md). Close the window to stop public discovery. An established session can still receive offers. Fresh background discovery and resume across deep sleep require further hardware testing.

## File limits and trust

There is one active file per session. General transfers support arbitrary content subject to safe basenames, platform capabilities and available storage. Kindle routes require a supported stock document type and 1 through 1,073,741,824 bytes. EPUB can be transferred between Windows and Android. See the [wire protocol](protocol/README.md) and [container checks](protocol/book-v1/README.md). Only accept files from trusted devices.

## Build and check

Run from the SDK repository root with the pinned Rust toolchain and cached dependencies. The independent demo workspace has its own lockfile.

```powershell
cargo test --manifest-path demo/Cargo.toml --locked --offline -p demo-core -p peer-demo
cargo test --manifest-path demo/Cargo.toml --release --offline -p demo-core --test loopback kindle_size_boundaries -- --ignored
cargo build --manifest-path demo/Cargo.toml --release --offline -p peer-demo
powershell -NoProfile -ExecutionPolicy Bypass -File demo/windows/build-release.ps1 -PackageName Mercury-Windows-x64-Bluetooth -RebuildNative
```

The large loopback test needs several GiB of temporary disk space. The Windows app expects the matching native SDK DLL. See the [Kindle build instructions](kindle/README.md) for the ARM binaries. For Android use JDK 17, Gradle 9.7.1, SDK 37, Build Tools 36 and the release SDK at `bindings/android/build/outputs/aar/peer-android-release.aar`. The following paths match the local layout used for this preview.

```powershell
$env:ANDROID_HOME=(Resolve-Path target/p2p-android-sdk).Path
$env:ANDROID_SDK_ROOT=$env:ANDROID_HOME
$cache=(Resolve-Path bindings/android/build/gradle-user-home).Path
gradle -p demo/android --offline -g $cache '-Pkotlin.incremental=false' :app:assembleDebug :app:testDebugUnitTest
Copy-Item demo/android/app/build/outputs/apk/debug/app-debug.apk demo/target/Mercury-Android-Bluetooth-debug.apk
```

For the Bluetooth preview, add `--out demo/target/mercury-bluetooth` to the [Kindle build](kindle/README.md). Run `python demo/verify-stage.py --bluetooth` to compare all three staged clients with the native Windows DLL, dual-ABI Android AAR, KPM scripts and payloads. The default verifier still targets the original release filenames. See the [hardware report](../docs/high-speed-bluetooth.zh-CN.md) for the tested combinations and remaining hardware checks.
