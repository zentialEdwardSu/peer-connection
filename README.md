# Peer Connection V5

A Rust 2024 SDK for pairing two devices, exchanging calls and notifications, and streaming data over authenticated TCP or QUIC. The wire format, discovery records, and QUIC stream prefixes are specified in [protocol-v5.md](docs/protocol-v5.md).

## Rust SDK

Open a `PeerRuntime` per device identity directory. The host opens a TCP listener with `host` or a TCP and UDP listener on the same port with `host_quic`. Share the host's single-use invitation code out of band. Use `client().pair` for the first connection and `client().connect` with the expected peer ID for subsequent connections. The host receives sessions through `accept`. Both peers can call, notify, and open or accept duplex pipes. QUIC is a default feature of `peer-runtime`.

Applications can pass an OS key protector to `PeerRuntime::open_protected`. Windows provides DPAPI. The Android SDK wraps its Ed25519 identity with an Android Keystore AES-GCM key. The identity directory also contains the pin database and must be private to the user or application.

## Platform integration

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

The compact profile uses one Tokio event-loop thread, at most four Tokio blocking threads, two incoming handshakes per carrier, two remote peer identities, four concurrent business pipe operations, and a 16-entry diagnostic history. Its IPC listener admits four handshakes and four active requests. QUIC uses four pipes per connection and 16 KiB stream windows. On Linux kernels older than 4.18, or in the compact profile, Quinn uses single UDP datagrams without GSO or ECN socket options. On Scribe firmware 5.20.3 the PM measured 3.48 MiB idle RSS and a 4.66 MiB process high-water mark after 40 QUIC exchanges.

The Linux station adapter is opt-in. Configure `PEER_LINUX_WIFI_INTERFACE`, `PEER_LINUX_WIFI_CONTROL` (absolute per-interface socket path), and `PEER_LINUX_WIFI_ALLOW_PEER` (pinned peer ID) together for a dedicated secondary radio. It requires an isolated supplicant with configuration persistence and key logging disabled, and an external source of static or DHCP addresses. Its private recovery journal lives at `<state-dir>/wireless`. To use the existing LAN without changing Wi-Fi configuration, open a `peer_platform_linux::BoundInterface` for the assigned source address and interface. Stock Kindle `wlan0` is reserved for the existing network and SSH. The verified cross-device route uses the existing 5 GHz WLAN. The stock driver rejected both secondary P2P-client and AP interface requests.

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
