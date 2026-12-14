# Kindle BLE helper

The Kindle application uses this helper for Bluetooth discovery and GATT Central connections. The helper pins the stock ACE library at `/usr/lib/libace_bt.so.1` by SHA-256, validates its ownership and permissions, and checks the required symbols before opening an LE session.

## Parent socket IPC

The parent creates an anonymous `AF_UNIX` socketpair and passes one connected endpoint to `--mode ipc --ipc-fd FD`. FD 0 is supported. Production IPC uses the stock pinned ACE library. The socket carries raw ATT values, leaving the bootstrap protocol and its state to the parent. Library and helper diagnostics go to stderr.

Each frame has a 26-byte header followed by its body. Encode all integers in big-endian order. A `SOCK_SEQPACKET` packet contains exactly one frame. On `SOCK_STREAM`, prefix each frame with a `u32` byte count covering its header and body.

| Field | Type | Rule |
| --- | --- | --- |
| Version | `u8` | `1` |
| Type | `u8` | Command or event from the tables below |
| Flags | `u16` | `0` |
| Request | `u32` | Strictly increasing and nonzero for commands. Events repeat the corresponding request or use zero for unsolicited events. |
| Generation | `u64` | Nonzero and fixed by the first scan command |
| Object | `u64` | Session-scoped candidate ID, link ID, or zero |
| Body length | `u16` | Equal to the bytes following the header. Commands carry at most 512 bytes. |

| Command | Type | Object | Body |
| --- | --- | --- | --- |
| StartScan | `0x01` | Zero | Empty |
| Connect | `0x02` | Candidate ID | Empty for StartScan, or the 10-byte candidate hint for StartDiscovery |
| Send | `0x03` | Link ID | 1 to 512 raw ATT bytes, within MTU minus 3 |
| Disconnect | `0x04` | Link ID | Empty |
| Stop | `0x05` | Zero | Empty |
| StartDiscovery | `0x06` | Zero | Empty |

| Event | Type | Request | Object | Body |
| --- | --- | --- | --- | --- |
| Started | `0x81` | Scan command | Zero | Empty |
| CandidateFound | `0x82` | Scan command | Candidate ID | `i16` RSSI, then bootstrap Service Data when present for StartScan or the 10-byte candidate hint for StartDiscovery |
| LinkReady | `0x83` | Connect | Link ID | `u16` ATT MTU |
| MtuChanged | `0x84` | Zero | Link ID | `u16` ATT MTU |
| RecordReceived | `0x85` | Zero | Link ID | Raw ATT notification value |
| LinkClosed | `0x86` | Disconnect or zero | Link ID | Empty |
| Stopped | `0x87` | Stop | Zero | Empty |
| Failed | `0x88` | Failed command or zero | Zero | `u8` reason |
| Sent | `0x89` | Send | Link ID | Empty |
| RoundEnded | `0x8a` | StartDiscovery | Zero | Empty |

The failure codes are 1 for unsupported operations, 2 for permission errors, 3 for unavailable hardware or services, 4 for overflow, and 5 for platform failure.

The scan commands open the ACE session and wait for the start callback. StartScan finds the fixed bootstrap service. StartDiscovery finds rotating service UUIDs and reports each candidate’s current hint. The parent includes that hint in Connect so the helper can reject stale selections. Scans expire after 30 seconds. StartDiscovery emits RoundEnded if the parent has not selected a candidate.

The helper keeps Bluetooth addresses local and confirms scan stop before connecting. It opens one link per process and allows up to three attempts on retryable pre-link callback failures. LinkReady follows the connection priority request, service discovery, MTU negotiation, and subscription. The helper requests MTU 247. A Send waits for the ACE write callback before Sent. Notifications can arrive before Sent. The parent can issue Stop while another request is outstanding.

The raw callback queue holds up to 64 events and 8 KiB of data. Scan callback storage, candidate storage, and IPC frames also have fixed limits. Socket output is nonblocking. Overflow, malformed input, parent EOF, and SIGINT or SIGTERM end operations and trigger cleanup. Stop allows the parent to shut down its write side immediately after the command. The helper attempts unsubscribe and disconnect when applicable, stops scanning if needed, deregisters clients, and closes the session before Stopped. A cleanup failure is reported as Failed when the socket is still writable.

## Offline build and verification

From the repository root on Linux or WSL, run the host tests with a C11 compiler, Bash, and Python 3. The IPC tests use synthetic ACE libraries with test-specific hashes. Run the tests with an output directory on a Linux filesystem if the workspace is on a WSL Windows mount. Build the Kindle executable with Zig 0.15.2. Set `ZIG` to the path of your Zig executable if it is outside `PATH`.

```sh
mkdir -p target/ble-m2ax
scratch=$(mktemp -d)
sh native/kindle/test-host.sh "$scratch" >target/ble-m2ax/host-tests.log 2>&1
sh native/kindle/build-helper.sh >target/ble-m2ax/arm-build.log 2>&1
cargo test --offline --workspace --locked >target/ble-m2ax/cargo-test.log 2>&1
```

The default output directory is `target/ble-m2ax`. The build targets ARMv7 Cortex-A7 with the GNU hard-float ABI and a glibc 2.35 ceiling. It compiles `beacon.o` and the Thumb-2 call-site probes in `abi_stubs.o` as separate objects. The release executable links the pinned loader, ACE runtime, advertisement parser, GATT client, and socket IPC.

On Windows, use the LLVM tools from Android NDK r30 to inspect the build output. Set `$llvm` to the NDK's LLVM bin directory.

```powershell
$llvm = "target/android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/bin"
./native/kindle/verify-arm.ps1 -LlvmBin $llvm -OutputDirectory target/ble-m2ax |
    Tee-Object -FilePath target/ble-m2ax/arm-verification.log
```

This saves the ELF reports, disassemblies, and `peer-kindle-ble-helper.sha256` in the output directory. Inspect the call sites in `abi-stubs-disassembly.log` against the following register and stack layout. Stack offsets are relative to the stack pointer at the call. Aggregate sizes include padding.

| Probe | ABI arguments to check |
| --- | --- |
| `abi_probe_discover_uuid`, `abi_probe_get_service` | The connection is in `r0`. The UUID starts in `r1`–`r3`, with its remaining 8 bytes at `sp`. |
| `abi_probe_set_notification` | The characteristic starts in `r2`–`r3`, with its remaining 84 bytes at `sp`. The enable argument is at `sp+84`. |
| `abi_probe_write_characteristics` | The characteristic pointer is in `r2`. The request argument is in `r3`. |
| `abi_probe_notify_char` | The notification's aggregate starts in `r1`–`r3`, with its remaining 80 bytes at `sp`. The callback takes two arguments. |
| `abi_probe_read_char`, `abi_probe_write_char`, `abi_probe_read_desc`, `abi_probe_write_desc` | The completion's aggregate starts in `r1`–`r3`, with its remaining 80 bytes at `sp`. The status argument is at `sp+80`. |
| `abi_probe_open_session` | LE-only type `0` is in `r0`, the callback table pointer is in `r1`, and the output handle pointer is in `r2`. |
| `abi_probe_close_session`, `abi_probe_ble_deregister`, `abi_probe_beacon_deregister`, `abi_probe_gatt_deregister` | The session handle is in `r0`. |
| `abi_probe_get_radio_state` | The radio-state output pointer is in `r0`. |
| `abi_probe_ble_register`, `abi_probe_beacon_register`, `abi_probe_gatt_register` | The session handle is in `r0` and the respective callback table pointer is in `r1`. |
| `abi_probe_start_scan`, `abi_probe_stop_scan` | Start takes session, mode, and output handle pointer in `r0`–`r2`. Stop takes the scan handle in `r0`. |
| `abi_probe_connect`, `abi_probe_disconnect` | Connect takes session, address pointer, connection parameter, and role in `r0`–`r3`, then auto-connect and priority at `sp` and `sp+4`. Disconnect takes the connection handle in `r0`. |
| `abi_probe_request_mtu`, `abi_probe_get_mtu` | Request takes connection and MTU in `r0` and `r1`. Get takes session, connection, and output MTU pointer in `r0`–`r2`. |
| `abi_probe_clone_service`, `abi_probe_cleanup_service` | Clone takes output pointer, input array, and count in `r0`–`r2`. Cleanup takes the clone and count in `r0` and `r1`. |
| `abi_probe_session_state` | The callback is loaded from offset `4`. The session handle is in `r0` and the state word is in `r1`. |
| `abi_probe_adapter_state`, `abi_probe_ble_registered`, `abi_probe_connection`, `abi_probe_mtu_updated` | BLE slots are at offsets `8`, `20`, `24`, and `28`. Connection receives state, status, handle, and address pointer in `r0`–`r3`. MTU receives status, connection, and MTU in `r0`–`r2`. |
| `abi_probe_scan_state`, `abi_probe_scan_result`, `abi_probe_beacon_registered` | Beacon slots are at offsets `8`, `12`, and `16`. Scan state receives handle, state, interval, and window in `r0`–`r3`. Scan result receives handle and record pointer in `r0` and `r1`. |
| `abi_probe_gatt_registered`, `abi_probe_service_discovered`, `abi_probe_get_gatt_db`, `abi_probe_execute_write` | GATT slots are at offsets `4`, `8`, `32`, and `36`. The database callback receives connection, array pointer, and count in `r0`–`r2`. |

Verify the generated manifest from WSL or Linux.

```sh
cd target/ble-m2ax
sha256sum -c peer-kindle-ble-helper.sha256
```
