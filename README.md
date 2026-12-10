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
| `bindings/c` | Rust shared library, public C header, and compiled consumer test |
| `crates/peer-ipc`, `apps/peer-connectiond`, `apps/peerctl` | Authenticated local IPC, single-owner local daemon, and CLI/diagnostics (`probe`, `status`, `discover`, `invite`, `pair`, `connect`, `direct`, `pipe`, `disconnect`, `unpair`, `diagnostics`) |
| `tests/v5` | Software E2E, fault injection, resumable transfer, and multi-process daemon/CLI harnesses |

Pass ordered wireless proposals to `PeerRuntime::prepare_wireless`. A driver checks feasibility before the runtime applies policy. The driver authorizes the selected OS action once for the live request and generation. A returned scoped runtime uses the leased interface for discovery, TCP, and QUIC. Lease loss ends the affected hosts and sessions. Use `on_lease` for an externally owned lease. On Windows the application supplies verified Wi-Fi roles for the chosen adapter. Kindle-specific drivers are deferred.

The C API uses runtime-scoped handles and caller-assigned request IDs. Poll for completions, dispose event buffers, and release handles according to the ownership contract in [peer_connection.h](bindings/c/include/peer_connection.h).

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
