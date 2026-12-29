# Peer Connection V5

Peer Connection is a Rust 2024 SDK for authenticated calls, notifications, and duplex byte streams between two devices. Applications choose LAN discovery, legacy BLE or Classic Bluetooth inquiry independently of the data transport. [Multi-medium sessions](docs/multi-medium.md) can keep the same calls and streams open across TCP, QUIC and authorized Bluetooth Classic RFCOMM paths.

[Compatibility](#compatibility) · [Connection methods](#connection-methods) · [Measurements](#hardware-measurements) · [Rust SDK](#rust-sdk) · [Build and test](#build-and-test) · [Wire protocol](docs/protocol-v5.md)

[高速蓝牙接入与实测](docs/high-speed-bluetooth.zh-CN.md) · [Manual route changes and recovery](docs/session-mobility.md) · [SDK 审查整改记录与升级说明](docs/sdk-review-fixes.zh-CN.md)

## Compatibility

Windows and Android support two caller-selected RFCOMM policies. System pairing remains the default. To pair independently, select `BluetoothPairingMode::Application` or `AndroidBluetoothPairingMode.APPLICATION` on both sides. On a Windows 11 PC and an Android 17 phone with no system bond, both listener roles passed first contact, pinned reconnection, simultaneous transfer and recovery of the original pipe after an interrupted upload or download. The OS can still negotiate a temporary Bluetooth link key. See [setup and hardware results](docs/high-speed-bluetooth.zh-CN.md) for the tested conditions and platform limits. Kindle Scribe has verified BLE bootstrap and IP data support. Classic sockets are unavailable through the current Scribe adapter.

The M1.2-C4 hardware run at `8822295` passed **36 of 36 applicable cases**. The devices were Windows 11 with one Realtek 8922AE Wi-Fi adapter, a Xiaomi 2407FRK8EC running Android 16 with HyperOS, and a Kindle Scribe 2024 running firmware 5.20.3. The optional Android group label was added after this run.

| Pair | Direct LAN | BLE discovery | First pair | Code-free resume | Direct Wi-Fi group owner → client | Original WLAN during direct Wi-Fi |
| --- | --- | --- | --- | --- | --- | --- |
| Windows ↔ Android | Pass | Pass | Pass | Pass | Android → Windows temporary station, ch 44 | Android stayed connected. Windows switched with consent and restored its profile. |
| Kindle ↔ Android | Pass | Pass | Pass | Pass | Android → Kindle `p2p0`, ch 44 | Both stayed connected on ch 44. |
| Kindle ↔ Windows | Pass | Pass | Pass | Pass | Windows → Kindle `p2p0`, ch 149 | Both stayed connected to their original WLANs on ch 44. |

Android and Kindle retained their original WLANs in every applicable run. The independent Kindle ping lost 0% of packets. The Windows ↔ Android path recorded **zero phone Wi-Fi confirmation dialogs** (`dialogs=0`) and matching pre- and post-run WLAN state on normal restoration. Initial OS permission grants and the private first-pair invitation still apply. The Android result covers the tested Xiaomi model and software. WA-09, using an idle second Windows Wi-Fi adapter, remains untested.

## Connection methods

### Bluetooth Classic without IP

Use `PeerSdk::bluetooth(runtime, provider)` or [AndroidPeerSdk.openBluetoothOnly](bindings/android/README.md). For first contact configure a private invitation and either a legacy BLE driver for authenticated GATT bootstrap or a Classic SDP listener and inquiry. OS pairing and SDK trust are separate. Use `LinkSelection::exact(PathKind::Bluetooth, Carrier::Rfcomm)` to select data over Classic. There are no BLE application streams, data broadcasts or IP fallbacks in this mode.

For an application that may later join a LAN, use `PeerSdk::bluetooth_first` or a LAN picker with `with_rfcomm`. Keep the returned connection alive, publish permitted interfaces through `update_session_paths`, observe `subscribe_candidates()` and call `upgrade` after the caller selects a new route.

### IP first pair and code-free resume

Use the [transfer demo](demo/README.md) on Windows, Android and Kindle. Choose the same network mode on both devices. Discovery selects the roles for the pair.

1. For `pair`, enter the six digits shown by the host on the connecting device. SPAKE2 authenticates the BLE exchange. The encrypted offer supplies the endpoint and first-pair identity. The Central waits for confirmed BLE shutdown before associating with a new group or dialing V5.
2. The first V5 session uses the `PCV5\x02` TCP preface and mutual TLS. The TLS exporter proof (RFC 8446 §7.5) binds the session to the handoff. Each peer atomically stores its local pin and PSK after verification. If setup is interrupted, check the paired devices on both sides before retrying.
3. For `resume`, reuse each device's private state and specify the other device's peer ID. Noise PSK authenticates BLE without an invitation. V5 prefers QUIC and can fall back to TCP within the deadline if UDP is unavailable. Authentication failures and revoked pins terminate the attempt.

### Shared IPv4 LAN

Keep both devices on their current network. Bind the V5 listeners and outbound sockets to the selected LAN interface. For Windows ↔ Android, Windows advertises and Android scans. With Kindle, Windows or Android advertises and Kindle scans.

### Direct Wi-Fi

The Peripheral hosts the group and provides fresh credentials inside the authenticated BLE offer. Once BLE shutdown is confirmed, the Central joins using the offered channel and address. TCP and UDP stay on the verified interface. Lease loss ends that path. A logical session can recover on another negotiated path.

On Windows and Android, Android hosts and Windows joins as a temporary station. The Windows demo asks for confirmation before switching an active adapter. Wait for the original WLAN to be restored. If cleanup fails, use `peer-demo.exe recover --adapter <GUID>` with the original user and adapter. See the [CLI instructions](demo/README.md#windows-cli).

With Kindle, Android or Windows hosts and Kindle joins over a supervised `p2p0` interface. Keep `wlan0` available for SSH.

### Optional Android group name

A group label is public and accepts 1–13 ASCII letters, digits, underscores, or hyphens. Keep private data out of it.

In Kotlin, set the label when opening the SDK. Supply the group owner role only on verified hardware and pass your application's approval handler. Opening the SDK alone does not create a group.

```kotlin
import io.peerconnection.android.AndroidPeerSdk
import io.peerconnection.android.AndroidWifiRole

val sdk = AndroidPeerSdk.open(
    context,
    verifiedWifiRoles = setOf(AndroidWifiRole.GROUP_OWNER),
    goNetworkNameLabel = "PeerConnect",
    consent = ::approveWirelessRequest,
)
```

| Setting | Generated SSID |
| --- | --- |
| Omitted | `DIRECT-PC-<16hex>` |
| Label supplied | `DIRECT-<2hex>-<label>-<8hex>` |

The label leaves room for fresh random characters within 32 bytes. Both formats use an independently generated passphrase. The Android BLE handoff supplies the authenticated frequency, owner address, and uplink policy for `GROUP_CLIENT`. The general `AndroidPeerSdk.prepareWireless` API cannot currently prepare that role.

## Hardware measurements

### Direct Wi-Fi

One full-duplex QUIC Pipe transferred **100 MiB in each direction**. Both peers verified SHA-256 and FIN. Aggregate throughput divides 200 MiB by the transfer time. The figures exclude discovery and association.

| Pair | 5 GHz channel | Transfer time | Aggregate throughput |
| --- | --- | ---: | ---: |
| Windows ↔ Android | 44 · 5220 MHz | 6.055 s | 33.03 MiB/s |
| Windows ↔ Android, best repeat | 44 · 5220 MHz | 3.387 s | 59.05 MiB/s |
| Kindle ↔ Android | 44 · 5220 MHz | 32.095 s | 6.23 MiB/s |
| Kindle ↔ Windows | 149 · 5745 MHz | 76.021 s | 2.63 MiB/s |

Kindle BLE cold-start medians ranged from 1.10 to 1.32 s against a 2 s limit. A Windows ↔ Android 8 MiB resume recorded a V5 connection time of 22 ms and Pipe times of 589–1154 ms. These clocks measure different stages.

### Infrastructure LAN

The [V5 performance audit](docs/v5-protocol-performance-audit.zh-CN.md#4-分平台收益尺度与实验设计) records Windows ↔ Kindle duplex QUIC at **43.71 Mbit/s** in one run and **5.62 Mbit/s** in a later comparison. Those historical results use megabits per second. The audit's raw TCP and iperf3 controls measure the underlying network separately. It gives no comparable V5 LAN throughput for the two Android pairs.


## Rust SDK

Android apps with their own Rust library can [embed the Android platform](platform/android/README.md) to open a protected runtime and obtain SDK-managed LAN, BLE and Wi-Fi Direct adapters. Kotlin-only clients can continue using `AndroidPeerSdk.open`.

For a mixed nearby picker, configure the authorized network and available radio once.
`PeerSdk::lan` works on a PC without Bluetooth. Add `with_ble_factory` for lazy
radio startup or use `PeerSdk::automatic` with a driver, LAN and Wi-Fi Direct.
`discover()` starts both sources independently by default. Use
`discover_with_options(DiscoveryOptions { udp: true, ble: false })` for a LAN-only
round. Use `discover_with_sources` for Classic inquiry or concurrent sources. D2/D4 BLE and PCD6 UDP share a per-round identifier. A failed pairing never silently
changes the network or retries under a different identity.

A connection is bidirectional. To let a device host a Wi-Fi Direct group even
when it initiates GATT, use `prefer_wifi_direct_owner()` with a capable static
driver. The other device opts in through `with_wifi_direct_role_authorizer`
and receives `DirectRole::GroupOwner` or `DirectRole::Client` for local consent.
Android's nearby adapter already enables the preference. See
[caller-hosted groups](docs/multi-medium.md#caller-hosted-wi-fi-direct)
for compatibility and cleanup. No file metadata or transfer direction enters
this decision.

With a configured SDK, a picker can pass its selection directly to the connection call.

```rust
let mut picker = sdk.discover().await?;
let device = picker.next().await?;
// A real UI chooses a device and one of device.links().
let target = peer_runtime::LinkSelection::new(peer_runtime::PathKind::Lan);
let connection = sdk.connect_via(device, target).await?;
// Keep consuming inbound events while waiting for a reply.
let response = tokio::select! {
    reply = connection.call(b"hello".to_vec()) => reply?,
    _ = async { while let Some(event) = connection.next_event().await { handle(event).await; } } => {
        return Err(peer_runtime::Error::Disconnected);
    }
};
connection.close().await?;
```

On a listening device, use `sdk.accept().await?`. Install a `with_pairing`
callback to enable new pairings. Without it, only existing pins can resume.
Check the device and obtain permission in the UI before connecting. An observed
hint never authenticates a device. Keep polling discovery while displaying the
picker, or release it with `stop_discovery().await`. `next()` returns each visible
device once. For a live picker, apply `next_event()` updates by `Device::id()`.
A discovery handle owns its stream and can move into a task. Multiple readers
compete for updates. Stop explicitly on leaving the foreground. Anyone who
knows the public peer ID can correlate D2 and PCD6 broadcasts across networks,
including after revocation. A discovery round expires after 120 seconds.
See [discovery and recovery](docs/multi-medium.md) for the threat model.

For mixed rows use `connect_via` to select a medium, optionally with a required carrier.
Initial errors go back to the caller. A healthy session changes paths only on request.
The default recovery policy retries the failed path. Both sides must authorize
other paths with `SessionPaths::with_fallbacks`. A return to the former route
also requires an explicit request while the new path remains healthy.

See the [session migration tests](crates/peer-runtime/tests/mobile.rs) for the
complete stream pattern. A `Pipe` implements Tokio `AsyncRead` and `AsyncWrite`.
Use `tokio::io::copy` to transfer bytes and `finish()` to half-close. A saved
file receipt, a file name, and a decision to accept belong to the application.
Explicit `abort()` stops both directions. Dropping an unfinished writer can
reset a stream. Flush buffered writes or finish before expecting the peer to read them.

Drain `next_event()` concurrently with other work. A backlog of calls, pipe offers or notifications
backpressures subsequent control frames. `call_with_timeout` includes admission
and reply time. Dropping a call cannot retract a request already on the wire.
Its slot remains reserved until a reply or disconnection. After `wait_closed()`,
inspect `close_reason()` for the terminal condition. Awaiting `Connection::close`
also waits for owned listener and Wi-Fi cleanup.

Use `ConnectedPeer::request_close()` to initiate direct-session closure and
`wait_closed().await` to observe completion. On a handoff use `shutdown().await`.
From Tokio, pass an owned selection and options to `PeerRuntime::connect_selected_async`.
Apps with their own picker can also pass a validated selection to
`PeerRuntime::connect_selected` on a blocking thread, as the Windows, Android and
Kindle clients do. Use `ConnectOptions` with a LAN or Wi-Fi Direct route in
place of the former `establish_lan` and `establish_p2p` entry points. For direct IP connections, the lower-level APIs remain available.

Open a `PeerRuntime` per device identity directory. The host opens a TCP listener with `host` or a TCP and UDP listener on the same port with `host_quic`. Share the host's single-use invitation code out of band. Use `client().pair` for the first connection and `client().connect` with the expected peer ID for subsequent connections. The host receives sessions through `accept`. Both peers can call, notify, and open or accept duplex pipes. QUIC is a default feature of `peer-runtime`.

Applications can pass an OS key protector to `PeerRuntime::open_protected`. On Windows, pass `&WindowsKeyProtection` to use DPAPI without loading the radio DLL. The Android SDK wraps its Ed25519 identity with an Android Keystore AES-GCM key. The identity directory also contains the pin database and must be private to the user or application.

### Components

| Location | Responsibility |
| --- | --- |
| `crates/peer-proto`, `crates/peer-core` | Wire codecs and deterministic session state |
| `crates/peer-security`, `crates/peer-quic`, `crates/peer-runtime` | Pairing, pinning, TLS, native QUIC streams, and the Tokio SDK |
| `crates/peer-platform` | Wi-Fi capabilities and policy, request authorization, lease-bound TCP and UDP sockets, BLE events, and key protection |
| `native/windows`, `platform/windows` | Rust bindings for LAN, DPAPI, Mobile Hotspot and Internet Connection Sharing. The MSVC bridge handles BLE, Wi-Fi Direct and WLAN recovery |
| `platform/android`, `bindings/android` | Rust JNI bridge and standalone Android library for Wi-Fi preparation, network-bound sockets, BLE, Keystore, and the Kotlin SDK |
| `platform/linux`, `platform/kindle` | Scoped Linux sockets, supplicant control, restore journal, Kindle LIPC, power and ACE probes |
| `bindings/c` | Rust shared library, public C header, and compiled consumer test |
| `crates/peer-ipc`, `apps/peer-connectiond`, `apps/peerctl` | Authenticated local IPC, single-owner daemon, and CLI. |
| `tests/v5` | Software E2E, fault injection, resumable transfer, and multi-process daemon/CLI harnesses |

Pass ordered wireless proposals to `PeerRuntime::prepare_wireless`. A driver checks feasibility before the runtime applies policy. The driver authorizes the selected OS action once for the live request and generation. A returned scoped runtime uses the leased interface for discovery, TCP, and QUIC. Lease loss ends the affected hosts and sessions. Use `on_lease` for an externally owned lease. On Windows the application supplies verified Wi-Fi roles for the chosen adapter.

The C API uses runtime-scoped handles and caller-assigned request IDs. Poll for completions, dispose event buffers, and release handles according to the ownership contract in [peer_connection.h](bindings/c/include/peer_connection.h).

## Linux and Kindle

The Kindle profile uses `/pdata/peer-connection` with mode 0700. On the tested Scribe, `/pdata` is a root-owned persistent ext3 mount. Run the daemon and CLI as the same device user (root on the stock mount). A custom `--state-dir DIR` overrides that path. The following commands use the default loopback listener. To serve a LAN peer, specify the device's current unicast address with `--tcp-listen IP:PORT`.

```sh
peer-connectiond --profile kindle
# In a second shell
peerctl --profile kindle probe
peerctl --profile kindle status
```

The probe and status reports include interface and platform capabilities. Power protection is requested for active data exchange and expires on a suspend-aware clock. A present ACE library alone does not establish GATT support.

The compact daemon runs two Tokio workers and allows four blocking threads, two incoming handshakes per carrier, two remote peer identities and four business Pipe operations. Compact QUIC admits four Pipes per connection. Both profiles request a 1 MiB stream window and use independent 2 MiB connection receive and send windows. The default effective QUIC stream receive credit is 864 KiB, leaving 320 KiB of connection credit after two unread streams fill their windows. A 4 MiB connection receive window allows the full 1 MiB per stream. Per UDP socket, the effective receive buffer target is 2 MiB on Linux and Android and 1 MiB elsewhere. The send buffer target is 1 MiB on all platforms. The native Quinn UDP backend is tried first. A supported capability failure causes a fresh bind through the same lease before selecting the plain backend.

Run controlled transport comparisons with the [standalone benchmark](tests/v5/examples/direct_one/main.rs). The SDK uses Quinn's built-in connection statistics. The benchmark owns the timing, read counters and reporting. Historical procedures for the removed BLE test commands, Android experiment app and packet counters apply to revision `e8135d6`.

The `direct_one` benchmark accepts `PEER_BENCH_READ_MODE=chunk|into64|into128` and defaults to `into64`. Its output includes the selected mode, payload reads and requested and effective QUIC windows. See the audit for earlier device results and the same-channel retest procedure. [Performance audit](docs/v5-protocol-performance-audit.zh-CN.md#p0--p1-实施后的实机复测入口)

The daemon uses existing interfaces, Windows hotspot or native Wi-Fi Direct, and the Kindle group supervisor. On the Scribe, keep `wlan0` with the stock network service and SSH. The mode-0 trials used a separate supplicant on `p2p0` and a route scoped to the group owner.

See the [Scribe hardware and Wi-Fi results](docs/kindle-wifi.md), [Kindle installation, lifecycle and removal](packaging/kindle/), and [ARMv7 build instructions](docs/kindle-build.md).

## Build and test

From the repository root with the toolchain selected by `rust-toolchain.toml`:

```sh
cargo fetch --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --no-default-features --locked
cargo build --locked -p peer-connectiond -p peerctl
python tests/v5/processes.py --bin-dir target/debug
cargo build --locked --no-default-features -p peer-connectiond -p peerctl
python tests/v5/processes.py --bin-dir target/debug --tcp-only
```

Build the Windows x64 DLL and run its CTest suite in PowerShell with MSVC and CMake installed:

```powershell
./native/windows/build-native.ps1 -RunTests
```

Build the Windows clients and `peer_connection_windows.dll` from the same revision.
Before upgrading, close older clients and use their matching recovery command
to finish any pending Wi-Fi restoration. The new adapter mutex and recovery
directory (`%LOCALAPPDATA%\peer-connection-wireless`) are separate from earlier
builds. Do not run both versions on the same adapter at once. The new bridge
uses `peer-connection-` for temporary station profiles. Windows and Android
use `DIRECT-PC-` for the default group name.

The internal [Wi-Fi Direct ABI v3](native/windows/pt_wfd.h) exposes direct calls
for discovery, joining a group, starting an access point and restoring Wi-Fi.
Windows requires the same thread to acquire and release the adapter mutex.
Rust keeps the adapter on that thread through cleanup. Discovery, pairing and
cancellation callbacks run synchronously on it. The loader rejects older DLLs.
The peer protocol is unchanged.

To compile and run a standalone C consumer, build the shared library and point CMake at its profile directory. Run these commands from the repository root:

```sh
cargo build -p peer-connection-c --locked
cmake -S bindings/c/tests -B target/c-consumer -DPEER_CARGO_OUTPUT="$PWD/target/debug"
cmake --build target/c-consumer --config Debug
ctest --test-dir target/c-consumer -C Debug --output-on-failure
```

The Android SDK uses the `io.peerconnection.android` package. When updating an existing integration, update Kotlin and Java imports and replace the entire AAR so the bundled JNI exports match the classes. The consuming app can keep its own application ID.

The Android build starts in `bindings/android`. Install the configured Android SDK platform, an Android NDK, Cargo NDK, and the Rust targets `aarch64-linux-android` and `x86_64-linux-android`. Run `bash gradlew assembleRelease` or `.\gradlew.bat assembleRelease` in PowerShell. The AAR packages the Rust libraries for arm64-v8a and x86_64.
The GATT Central uses Nordic BLE. Apps consuming a local AAR must declare
`runtimeOnly("no.nordicsemi.android:ble:2.11.0")` alongside the existing
coroutines dependency, as in [the demo](demo/android/app/build.gradle.kts).
Gradle needs to cache those dependencies before the first offline build.

To run JVM tests on an SDK-only host, use the command below in PowerShell. In Bash, replace `.\gradlew.bat` with `bash gradlew`. This check skips native libraries. Build with native libraries enabled for device testing.

```powershell
.\gradlew.bat '-Ppeer.android.skipNative' testDebugUnitTest testReleaseUnitTest
```

The AAR declares `android.permission.ACCESS_LOCAL_NETWORK`. Apps targeting Android 17 (API 37) or higher should check `TransportPermissions.missingLocalNetworkPermissions(context)` and request missing permissions before using LAN sockets. For a lower target SDK, remove that declaration from the merged manifest with `tools:node="remove"` and do not request it at runtime. See [Android local network permissions](https://developer.android.com/privacy-and-security/local-network-permission)

The `hostJniSmoke` Gradle task runs the compiled Kotlin bridge against the desktop Rust shared library under `-Xcheck:jni`. Its test adapter exercises pairing, reconnect, calls, and pipes without an Android device.
