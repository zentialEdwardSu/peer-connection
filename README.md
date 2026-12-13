# Peer Connection V5

Peer Connection is a Rust 2024 SDK for authenticated calls, notifications, and duplex byte streams between two devices. Use the existing IPv4 LAN when both devices can reach each other. Otherwise, use BLE to exchange a short-lived offer for a direct Wi-Fi group. Application data travels over TCP or QUIC.

[Compatibility](#compatibility) · [Connection methods](#connection-methods) · [Measurements](#hardware-measurements) · [Rust SDK](#rust-sdk) · [Build and test](#build-and-test) · [Wire protocol](docs/protocol-v5.md)

## Compatibility

The M1.2-C4 hardware run at `8822295` passed **36 of 36 applicable cases**. The devices were Windows 11 with one Realtek 8922AE Wi-Fi adapter, a Xiaomi 2407FRK8EC running Android 16 with HyperOS, and a Kindle Scribe 2024 running firmware 5.20.3. The optional Android group label was added after this run.

| Pair | Direct LAN | BLE discovery | First pair | Code-free resume | Direct Wi-Fi group owner → client | Original WLAN during direct Wi-Fi |
| --- | --- | --- | --- | --- | --- | --- |
| Windows ↔ Android | Pass | Pass | Pass | Pass | Android → Windows temporary station, ch 44 | Android stayed connected. Windows switched with consent and restored its profile. |
| Kindle ↔ Android | Pass | Pass | Pass | Pass | Android → Kindle `p2p0`, ch 44 | Both stayed connected on ch 44. |
| Kindle ↔ Windows | Pass | Pass | Pass | Pass | Windows → Kindle `p2p0`, ch 149 | Both stayed connected to their original WLANs on ch 44. |

Android and Kindle retained their original WLANs in every applicable run. The independent Kindle ping lost 0% of packets. The Windows ↔ Android path recorded **zero phone Wi-Fi confirmation dialogs** (`dialogs=0`) and matching pre- and post-run WLAN state on normal restoration. Initial OS permission grants and the private first-pair invitation still apply. The Android result covers the tested Xiaomi model and software. WA-09, using an idle second Windows Wi-Fi adapter, remains untested.

## Connection methods

### First pair and code-free resume

Start the BLE Peripheral first. Once it reports `advertising=Ready`, start the Central. Use `peer-connectiond ble-handoff` on Windows and Kindle, and the [debug-only BLE activity](bindings/android/wifi-direct-demo/README.md) on Android.

1. For `pair`, enter the same fresh six-digit invitation privately on both devices. SPAKE2 authenticates the BLE exchange. The encrypted offer supplies the endpoint and first-pair identity. The Central waits for confirmed BLE shutdown before associating with a new group or dialing V5.
2. The first V5 session uses the `PCV5\x02` TCP preface and mutual TLS. The TLS exporter proof (RFC 8446 §7.5) binds the session to the handoff. Each peer atomically stores its local pin and PSK after verification. Wait for both success reports and save the public peer IDs. See [interrupted pairing](docs/ble-c4a-acceptance.md#recovering-an-interrupted-pair) if only one side finishes.
3. For `resume`, reuse each device's private state and specify the other device's peer ID. Noise PSK authenticates BLE without an invitation. V5 prefers QUIC and can fall back to TCP within the deadline if UDP is unavailable. Authentication failures and revoked pins terminate the attempt.

### Shared IPv4 LAN

Keep both devices on their current network. Bind the V5 listeners and outbound sockets to the selected LAN interface. For Windows ↔ Android, Windows advertises and Android scans. With Kindle, Windows or Android advertises and Kindle scans. The [LAN walkthrough](docs/ble-c4a-acceptance.md) includes private invitation staging, addresses, and resume commands.

### Direct Wi-Fi

The Peripheral hosts the group and provides fresh credentials inside the authenticated BLE offer. Once BLE shutdown is confirmed, the Central joins using the offered channel and address. TCP and UDP stay on the verified interface. Loss of the lease ends the transfer.

**Windows ↔ Android (Candidate B).** Android runs `UpgradeGo` as the Peripheral. Windows is the Central and calls `joinSta` with an in-memory temporary profile. It does not save a persistent `DIRECT-*` profile. Choose the physical adapter by GUID. An associated adapter requires a verifiable original profile and explicit `--allow-uplink-change true`. The default is `false`. Use USB ADB or another independent control path when switching the only Wi-Fi adapter.

Load the [PowerShell helpers and path variables](docs/ble-c4-p2p-handoff.md#c4-b-fix3-链路-2--candidate-b) first. Use separate terminals and wait for Android advertising readiness before each Windows command.

```powershell
# First pair
Start-AndroidPair -Role peripheral -TimeoutMs 120000
Start-WAWindows -Mode pair -AllowUplinkChange

# A later connection, using the peer IDs from the first run
Start-AndroidResume -Role peripheral -PeerId $WindowsId -TimeoutMs 120000
Start-WAWindows -Mode resume -PeerId $AndroidId -AllowUplinkChange
```

Windows restores the original WLAN on release, including when the Android group disappears first. A manual switch to another network takes precedence. After a process kill, the next legacy station launch checks the journal before starting BLE. To recover explicitly, run the following under the same account with the same adapter.

```powershell
& $Daemon ble-handoff --mode recover --network p2p --role central --adapter $Adapter --dll $Dll
```

Treat `recovery_pending` and `restore_failed` as incomplete cleanup. A bare disconnect without a new association event can look like group loss. See the [recovery and override checks](docs/ble-c4-p2p-handoff.md#统一真机验收-wa-01-至-wa-13). For native group client diagnostics, BLE handoff accepts `--client-mode native_gc`. The [standalone demo procedure](docs/windows-android-wifi-direct.md) uses `peerctl p2p` and the OS picker.

**Kindle ↔ Android.** Android hosts on its original WLAN frequency. The tested Kindle joined on channel 44 over a supervised `p2p0` interface. **Kindle ↔ Windows.** Windows hosted on channel 149 (5745 MHz) while the Kindle kept `wlan0` on channel 44. Keep the original SSH connection and heartbeat running. The [three-pair command table](docs/ble-c4-p2p-handoff.md#三条主链路) links each Peripheral to its Central command.

### Optional Android group name

In the demo, append `--es network_name NoteLink` to a P2P Peripheral `pair` or `resume` activity launch. The label is public and accepts 1–13 ASCII letters, digits, underscores, or hyphens. Keep private data out of it.

In Kotlin, set the label when opening the SDK. Supply the group owner role only on verified hardware and pass your application's approval handler. Opening the SDK alone does not create a group.

```kotlin
val sdk = AndroidPeerSdk.open(
    context,
    verifiedWifiRoles = setOf(AndroidWifiRole.GROUP_OWNER),
    goNetworkNameLabel = "NoteLink",
    consent = ::approveWirelessRequest,
)
```

| Setting | Generated SSID |
| --- | --- |
| Omitted | `DIRECT-BH-<16hex>` |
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

For nearby devices, configure the radio and authorized network once. `PeerSdk::new`
uses one LAN or Wi-Fi Direct route. `PeerSdk::automatic` can join either offered
route when both are configured. It advertises LAN while that lease is live.
The D1 advertisement identifies a single route. A failed pairing never silently
changes the network or retries under a different identity.

With a configured SDK, a picker can pass its selection directly to the connection call.

```rust
let device = sdk.discover().await?.next().await?;
let connection = sdk.connect(device).await?;
let response = connection.call(b"hello".to_vec()).await?;
connection.close().await?;
```

On a listening device, use `sdk.accept().await?`. Install a `with_pairing`
callback to enable new pairings. Without it, only existing pins can resume.
Check the device and obtain permission in the UI before connecting. An observed
hint never authenticates a device. Keep polling discovery while displaying the
picker, or release it with `stop_discovery().await`.

Use [the compiled nearby example](crates/peer-runtime/src/nearby.rs) for the
complete stream pattern. A `Pipe` implements Tokio `AsyncRead` and `AsyncWrite`.
Use `tokio::io::copy` to transfer bytes and `finish()` to half-close. A saved
file receipt, a file name, and a decision to accept belong to the application.
Explicit `abort()` stops both directions. Dropping an unfinished writer can
reset a stream. Flush buffered writes or finish before expecting the peer to read them.

Drain `next_event()` concurrently with other work. A burst of unread notifications
backpressures subsequent control frames. `call_with_timeout` includes admission
and reply time. Dropping a call cannot retract a request already on the wire.
Its slot remains reserved until a reply or disconnection. After `wait_closed()`,
inspect `close_reason()` for the terminal condition. Awaiting `Connection::close`
also waits for owned listener and Wi-Fi cleanup.

Apps with their own picker can pass a validated selection to
`PeerRuntime::connect_selected` on a blocking thread, as the Windows and Kindle
clients do. For direct IP connections, the lower-level APIs remain available.

Open a `PeerRuntime` per device identity directory. The host opens a TCP listener with `host` or a TCP and UDP listener on the same port with `host_quic`. Share the host's single-use invitation code out of band. Use `client().pair` for the first connection and `client().connect` with the expected peer ID for subsequent connections. The host receives sessions through `accept`. Both peers can call, notify, and open or accept duplex pipes. QUIC is a default feature of `peer-runtime`.

Applications can pass an OS key protector to `PeerRuntime::open_protected`. Windows provides DPAPI. The Android SDK wraps its Ed25519 identity with an Android Keystore AES-GCM key. The identity directory also contains the pin database and must be private to the user or application.

### Components

| Location | Responsibility |
| --- | --- |
| `crates/peer-proto`, `crates/peer-core` | Wire codecs and deterministic session state |
| `crates/peer-security`, `crates/peer-quic`, `crates/peer-runtime` | Pairing, pinning, TLS, native QUIC streams, and the Tokio SDK |
| `crates/peer-platform` | Wi-Fi capabilities and policy, request authorization, lease-bound TCP and UDP sockets, BLE events, and key protection |
| `native/windows`, `platform/windows` | MSVC DLL and Rust driver for Wi-Fi Direct, temporary WLAN association and recovery, BLE Central and Peripheral, interface binding, and DPAPI |
| `platform/android`, `bindings/android` | Rust JNI bridge and standalone Android library for Wi-Fi preparation, network-bound sockets, BLE, Keystore, and the Kotlin SDK |
| `platform/linux`, `platform/kindle` | Scoped Linux sockets, supplicant control, restore journal, Kindle LIPC, power and ACE probes |
| `bindings/c` | Rust shared library, public C header, and compiled consumer test |
| `crates/peer-ipc`, `apps/peer-connectiond`, `apps/peerctl` | Authenticated local IPC, single-owner daemon, and CLI. The daemon also provides `ble-handoff` on Windows and Linux, plus `ble-bootstrap` and `ble-echo` on Windows. |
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
peerctl --profile kindle diagnostics
```

All three reports include interface indices and scoped addresses on Linux, current and peak RSS in KiB, and Kindle observations. Since a firmware service can be absent or busy, the report distinguishes detected hardware, successful probes, and verified operations. Power protection is requested for active data exchange and expires on a suspend-aware clock. A present ACE library alone does not establish GATT support.

The compact daemon runs two Tokio workers and allows four blocking threads, two incoming handshakes per carrier, two remote peer identities, four business Pipe operations, and 16 diagnostic events. Compact QUIC admits four Pipes per connection. Both profiles request a 1 MiB stream window and use independent 2 MiB connection receive and send windows. The default effective QUIC stream receive credit is 864 KiB, leaving 320 KiB of connection credit after two unread streams fill their windows. A 4 MiB connection receive window allows the full 1 MiB per stream. Per UDP socket, the effective receive buffer target is 2 MiB on Linux and Android and 1 MiB elsewhere. The send buffer target is 1 MiB on all platforms. The native Quinn UDP backend is tried first. A supported capability failure causes a fresh bind through the same lease before selecting the plain backend.

For device comparisons, set daemon environment variables before startup. `PEER_QUIC_UDP` accepts `auto`, `native` or `plain`. Each of `PEER_UDP_RECV_BUFFER_KIB` and `PEER_UDP_SEND_BUFFER_KIB` accepts 0 (keep the OS buffer), 1024 or 2048. Each direction takes its own value first, then the legacy `PEER_UDP_BUFFER_KIB` value, then the profile default. `PEER_QUIC_STREAM_KIB` accepts 128, 256, 512 or 1024. `PEER_QUIC_RECV_KIB` and `PEER_QUIC_SEND_KIB` independently accept 1024, 2048 or 4096. `PEER_TLS_ORDER` selects `architecture` or `baseline`. Inspect `peerctl status` during a transfer for the actual backend, socket buffer readback, fallback errno, path MTU, congestion window, RTT, Quinn I/O counters and endpoint UDP receive batches. Quinn's per-connection `rx_ios` counts QUIC packet handling. The endpoint counters cover the shared socket.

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

To compile and run a standalone C consumer, build the shared library and point CMake at its profile directory. Run these commands from the repository root:

```sh
cargo build -p peer-connection-c --locked
cmake -S bindings/c/tests -B target/c-consumer -DPEER_CARGO_OUTPUT="$PWD/target/debug"
cmake --build target/c-consumer --config Debug
ctest --test-dir target/c-consumer -C Debug --output-on-failure
```

The Android build starts in `bindings/android`. Install the configured Android SDK platform, an Android NDK, Cargo NDK, and the Rust targets `aarch64-linux-android` and `x86_64-linux-android`. Run `bash gradlew assembleRelease` or `.\gradlew.bat assembleRelease` in PowerShell. The AAR packages the Rust libraries for arm64-v8a and x86_64.

To run JVM tests and compile the demo on an SDK-only host, use the command below in PowerShell. In Bash, replace `.\gradlew.bat` with `bash gradlew`. This check skips native libraries. Build with native libraries enabled for device testing.

```powershell
.\gradlew.bat '-Ppeer.android.skipNative' testDebugUnitTest :wifi-direct-demo:compileDebugKotlin
```

A host app targeting Android 17 (API 37) or above must declare `android.permission.ACCESS_LOCAL_NETWORK` in its own manifest for raw LAN sockets. Use `TransportPermissions.missingLocalNetworkPermissions(context)` to decide when to request it. [Android local network permissions](https://developer.android.com/privacy-and-security/local-network-permission)

The `hostJniSmoke` Gradle task runs the compiled Kotlin bridge against the desktop Rust shared library under `-Xcheck:jni`. Its test adapter exercises pairing, reconnect, calls, and pipes without an Android device.
