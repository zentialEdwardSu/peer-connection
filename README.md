# Peer Connection V5

A Rust 2024 SDK for pairing two devices, exchanging calls and notifications, and streaming data over authenticated TCP or QUIC. The wire format, discovery records, and QUIC stream prefixes are specified in [protocol-v5.md](docs/protocol-v5.md).

## Rust SDK

Open a `PeerRuntime` per device identity directory. The host opens a TCP listener with `host` or a TCP and UDP listener on the same port with `host_quic`. Share the host's single-use invitation code out of band. Use `client().pair` for the first connection and `client().connect` with the expected peer ID for subsequent connections. The host receives sessions through `accept`. Both peers can call, notify, and open or accept duplex pipes. QUIC is a default feature of `peer-runtime`.

Applications can pass an OS key protector to `PeerRuntime::open_protected`. Windows provides DPAPI. The Android SDK wraps its Ed25519 identity with an Android Keystore AES-GCM key. The identity directory also contains the pin database and must be private to the user or application.

## Platform integration

### Nearby Wi-Fi with the original WLAN in use

| Peers | Group owner and client | Hardware result |
| --- | --- | --- |
| Windows ↔ Android | Android creates the group. Windows selects its Wi-Fi Direct endpoint and joins as a native group client. | TCP and QUIC each passed a 4 KiB echo over the group interface. Pinned reconnect passed after recreating the group. Both original WLAN connections stayed live. [Pair and reconnect](docs/windows-android-wifi-direct.md) |
| Android ↔ Kindle Scribe 2024 | Android owns the group. On firmware 5.20.3, the Kindle joins on a separate `p2p0` while its original WLAN stays on 44. | One QUIC Pipe carried 8 MiB each way on group channel 44 (21.88 Mbit/s aggregate) and channel 6 (6.82 Mbit/s). Both SHA-256 digests matched in each run and the original Wi-Fi SSH stayed live. [Hardware results](docs/kindle-wifi-driver-investigation.md#android-group-on-channel-6) |
| Windows ↔ Kindle Scribe 2024 | Windows Realtek 8922AE GO on 149, original WLANs on 44. The supervised Scribe 5.20.3 path uses short passive scans on its group interface. | TCP and QUIC passed. One Pipe carried 8 MiB each way with matching SHA-256 and a continuous original SSH heartbeat. The runner automatically found channel 149. With the updated SDK, two duplex runs reached 12.86 and 13.58 Mbit/s aggregate. [Cross-channel and LAN results](docs/kindle-wifi-driver-investigation.md#automatic-group-frequency-and-windows-throughput) |

The Windows ↔ Android procedure is available through the demo and `peerctl p2p`. On Scribe 5.20.3 the Kindle runner searches the uplink channel first, then searches eligible frequencies for the credentialed group. Supply `--group-mhz` to pin a particular frequency. The original SSH connection supervises either search. The site had one infrastructure WLAN. Testing with two different original WLANs remains open. [Connect a Kindle to a group](docs/kindle-wifi.md#connect-a-kindle-to-a-group)

| Location | Responsibility |
| --- | --- |
| `crates/peer-proto`, `crates/peer-core` | Wire codecs and deterministic session state |
| `crates/peer-security`, `crates/peer-quic`, `crates/peer-runtime` | Pairing, pinning, TLS, native QUIC streams, and the Tokio SDK |
| `crates/peer-platform` | Wi-Fi capabilities and policy, request authorization, lease-bound TCP and UDP sockets, BLE events, and key protection |
| `native/windows`, `platform/windows` | MSVC DLL and Rust driver for Windows Wi-Fi Direct, BLE peripheral, interface binding, and DPAPI |
| `platform/android`, `bindings/android` | Rust JNI bridge and standalone Android library for Wi-Fi preparation, network-bound sockets, BLE, Keystore, and the Kotlin SDK |
| `platform/linux`, `platform/kindle` | Scoped Linux sockets, supplicant control, restore journal, Kindle LIPC, power and ACE probes |
| `bindings/c` | Rust shared library, public C header, and compiled consumer test |
| `crates/peer-ipc`, `apps/peer-connectiond`, `apps/peerctl` | Authenticated local IPC, single-owner local daemon, and CLI/diagnostics (`probe`, `status`, `discover`, `invite`, `pair`, `connect`, `direct`, `pipe`, `disconnect`, `unpair`, `diagnostics`) |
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

The Android build starts in `bindings/android`. Install the configured Android SDK platform, an Android NDK, Cargo NDK, and the Rust targets `aarch64-linux-android` and `x86_64-linux-android`. Run `bash gradlew assembleRelease` (Windows: `gradlew.bat assembleRelease`). The AAR packages the Rust libraries for arm64-v8a and x86_64. For Kotlin compilation and JVM tests on an SDK-only host, use `gradlew -Ppeer.android.skipNative testDebugUnitTest assembleDebug`; this verification build omits the native libraries.

A host app targeting Android 17 (API 37) or above must declare `android.permission.ACCESS_LOCAL_NETWORK` in its own manifest for raw LAN sockets. Use `TransportPermissions.missingLocalNetworkPermissions(context)` to decide when to request it. [Android local network permissions](https://developer.android.com/privacy-and-security/local-network-permission)

The `hostJniSmoke` Gradle task runs the compiled Kotlin bridge against the desktop Rust shared library under `-Xcheck:jni`. Its test adapter exercises pairing, reconnect, calls, and pipes without an Android device.
