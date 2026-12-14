# 近传 · Peer Transfer Demo 0.2.0

Send text and books between two nearby devices. Start both clients, choose **LAN** on a shared network or **P2P** for Wi-Fi Direct, and pick the peer from the live list. Enable Bluetooth and Wi-Fi on both devices. BLE carries discovery and handoff. File bytes travel over the authenticated IP session.

## First transfer

1. On Windows 11 keep `peer-demo.exe` and `notelink_windows.dll` from the same build together. Update both files when moving to Wi-Fi Direct ABI v2. In PowerShell run `.\peer-demo.exe connect --network lan` from the staged Windows directory.
2. On Android install the signed debug APK, open **近传** and allow the requested nearby device permissions. Select LAN and pick the computer. In the Windows console accept the incoming number. Check the devices in front of you and enter the six digits shown by the host, including leading zeros. Previously paired devices can reconnect without a code.
3. In the console send `text Hello`, then `file "C:\Books\Example.pdf"` with a real file path. Accept on Android within 60 seconds. Wait for a saved confirmation and check **Downloads → PeerDemo**. Use the Android document picker to send a book back. Check the Windows Downloads known folder under `PeerDemo\`.
4. Try `cancel` during another transfer, then send text to check the session remains usable. End with `quit`. Wait for the network cleanup result before closing the console.
5. To use the Kindle, install the staged KPM v2 package, launch **近传** from the library and choose the same network as the other device. Select the other device on the Kindle, accept there on the host and enter its code on the Kindle. The book browser starts at `/mnt/us/documents`. Received books go into its `PeerDemo/` subdirectory.

## Connection roles

The SDK reads platform and mode from the dynamic D1 UUID. A device name or hint is not proof of identity. Devices select roles automatically. The central initiates the authenticated session. Either party can send once connected.

| Pair | LAN central → host | P2P client → group owner |
| --- | --- | --- |
| Windows and Android | Android → Windows | Windows station → Android |
| Kindle and Windows | Kindle → Windows | Kindle → Windows |
| Kindle and Android | Kindle → Android | Kindle → Android |

Kindle scans only. Windows and Android can also issue directed invitations when the selected device needs to initiate. Use the current list after a refresh. If the Windows station recovery and consent check restarts discovery, select the current phone row again.

## Windows CLI

```powershell
.\peer-demo.exe devices
.\peer-demo.exe peers
.\peer-demo.exe peers show --peer <64-hex-id>
.\peer-demo.exe peers forget --peer <64-hex-id>
.\peer-demo.exe connect --network lan --interface <IPv4/prefix> --port 0
.\peer-demo.exe connect --network p2p --adapter <GUID> --timeout-ms 60000
.\peer-demo.exe recover --adapter <GUID>
.\peer-demo.exe connect --network p2p --mode recover --adapter <GUID>
```

Replace angle-bracket placeholders. When several interfaces match, run `devices` and pass `--interface` for LAN or `--adapter` for P2P. The timeout range is 5,000–120,000 ms. Joining Android as a legacy station may interrupt your existing WLAN. The CLI requests confirmation before switching an active adapter. `--allow-uplink-change false` forbids switching and `true` still requests confirmation. If cleanup cannot be confirmed, run recovery as the same Windows user with the original adapter GUID and state directory. A network you changed yourself takes precedence.

| Where | Commands |
| --- | --- |
| Discovery | `list`, `select N`, `accept N`, `reject N`, `back`, `quit` |
| Session | `text <message>`, `file "<path>"`, `accept N`, `reject N`, `status`, `cancel`, `quit` |

Use `text` for a single line and `status` for the current connection. The peers commands read the SDK’s paired IDs and resume status directly. The demo no longer reads or updates `peers.bin`.

Use Ctrl+C for orderly interruption. Exit codes include 0 success, 2 arguments, 3 interface or permissions, 4 trust, 5 timeout or lost connection, 6 transfer failure, 7 cleanup unconfirmed, 8 user network change and 130 interruption. The default private directory is `%LOCALAPPDATA%\PeerConnectionDemo\runtime\`. Keep its DPAPI-protected state with the same account. The `peers` commands use DPAPI directly and can run without the DLL. Keep the DLL next to the executable for `connect` and `recover`. `--state-dir` selects an alternate private directory.

## Android

The app ID is `com.betterhv.peer.transferdemo`. Use the debug APK for hardware tests. The release APK needs signing before installation. The app requests BLE scan, advertise and connect rights, Wi-Fi and location access for P2P and notification access as appropriate. Keep location services enabled where required by the Wi-Fi stack. The P2P advanced group label is optional and accepts 1–13 letters, digits, underscores or hyphens.

The verification screen protects the PIN from screen capture. Use the paired devices dialog to inspect a full ID, rename a local entry or forget it. A connected-device foreground service owns the session. Its partial wake lock is scoped to active book transfers. Pick a document through the system picker. Accepted books are verified before clearing MediaStore's pending flag in `Download/PeerDemo/`. Use the export action to save another copy.

## Kindle Scribe 2024

Use firmware 5.20.3 with Véra and KPM v2 already set up. Install `peer-transfer-demo_0.2.0_kindlehf.kpkg` through KPM. The installer creates the library scriptlet `近传.sh`. Launching a second time requests focus for the existing window. No SSH session is required. Compose attempts the system keyboard and provides an in-page ASCII keyboard. Exit from the UI before uninstalling. Pairing data and books are retained. See [Kindle build and lifecycle](kindle/README.md) and [local IPC](kindle/agent/IPC.md).

When P2P would use a different channel, the original Wi-Fi gateway must answer the agent's bound ICMP checks. A missing or stale heartbeat ends the attempt. Keep the original network available throughout testing.

## File limits and trust

Each session accepts one book at a time plus interleaved text of up to 8192 UTF-8 bytes per message. Only PDF, EPUB, standalone MOBI v6 and standalone AZW3/KF8 v8 qualify, from 1 byte through 100 MiB. Validation can reject files a reader would open. Use trusted books and review the filename and size before accepting. See the [wire protocol](protocol/README.md) and [container limits](protocol/book-v1/README.md).

## Build and check offline

Run from the repository root with the pinned Rust toolchain, cached crates, the Phase 1 production SDK outputs and installed platform toolchains. The independent workspace uses its own lockfile. Run these checks on both Windows and Linux.

```text
cargo fmt --manifest-path demo/Cargo.toml --all -- --check
cargo clippy --manifest-path demo/Cargo.toml --locked --offline --workspace --all-targets -- -D warnings
cargo test --manifest-path demo/Cargo.toml --locked --offline --workspace
```

Windows x64 with MSVC, JDK 17 or compatible, Android SDK 37 and the cached Gradle wrapper and dependencies are required for the following PowerShell commands. The Android project uses the production AAR at `bindings/android/build/outputs/aar/peer-android-release.aar`. The Gradle wrapper is shared with the binding. Its build is separate.

```powershell
$env:CARGO_TARGET_DIR = "$PWD\target\demo-phase234\win-build"
cargo build --manifest-path demo/Cargo.toml --locked --offline --release -p peer-demo
New-Item -ItemType Directory -Force target/demo/windows, target/demo/android
Copy-Item "$env:CARGO_TARGET_DIR\release\peer-demo.exe" target/demo/windows/
Copy-Item target/native/win32-x86-64/notelink_windows.dll target/demo/windows/
.\bindings\android\gradlew.bat -p demo/android --offline :app:testDebugUnitTest :app:testReleaseUnitTest :app:assembleDebug :app:assembleRelease
Copy-Item demo/android/app/build/outputs/apk/debug/app-debug.apk target/demo/android/peer-transfer-demo-debug.apk
Copy-Item demo/android/app/build/outputs/apk/release/app-release-unsigned.apk target/demo/android/peer-transfer-demo-release-unsigned.apk
```

Build all three Kindle executables and the archive per the [Linux instructions](kindle/README.md). Then run `python demo/verify-stage.py` to check the eight staged files and print their SHA-256 values. Hardware checks must still exercise actual radio handoff, network recovery, Android permissions, GTK symbols, keyboard, focus and physical file publication.
