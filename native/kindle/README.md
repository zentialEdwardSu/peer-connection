# Kindle BLE helper

M2-A0 provides provisional ACE ABI declarations and a parser for passive beacon data. The M2-A1 mode, `--mode load-check [--lib PATH]`, verifies a pinned file, opens it with `RTLD_NOW | RTLD_LOCAL`, resolves the required symbols from that library, samples its own memory usage, and calls `dlclose`. It calls zero ACE entry points and creates no ACE session, registrations, scans, or GATT operations. Opening and closing a shared library can execute its and its dependencies' constructors and destructors.

The M2-A2 mode, `--mode session-check [--hold-ms N] [--lib PATH]`, uses the same pinned loader and symbol checks. It opens one LE-only session, queries the raw radio state, optionally holds the session, and attempts a single close. The hold accepts 0 through 5,000 milliseconds and defaults to zero. Open succeeds synchronously with status zero and a non-null handle. The session state callback records server state events. The session probe invokes only open, radio query, and close. The stock session library stays loaded until process exit.

The A3–A6 modes use the same library validation and LE-only session. They require an enabled radio before registering and query its state again after cleanup, unless ACE reports server-down. The helper keeps the current process identity and leaves radio control to the stock system. It attempts applicable cleanup in reverse order and closes the session once. SIGINT, SIGTERM, and session events stop new operations and trigger cleanup. An external watchdog is required if a synchronous vendor call hangs.

| Mode | Options and behavior |
| --- | --- |
| `ble-register-check` (A3) | `--hold-ms N` defaults to 0 and accepts 0–5,000. Registration requires status 0 and exactly one successful callback within 5,000 ms, including callbacks delivered before the call returns. Status 0 acquires the resource and triggers deregistration even if the callback fails or is missing. |
| `scan` (A4–A5) | `--duration-ms N` defaults to 5,000 and accepts 100–30,000. `--target-uuid UUID` takes a dashed UUID, and is required with `--stop-on-match`. The stock scan call takes mode 2. The helper waits for state 2 before timed collection, then requests stop and waits for state 4. Each state has a 5,000 ms confirmation interval. A target-free scan window sets `matched_target` to false when the scan and cleanup otherwise succeed. |
| `gatt-echo` (A6) | `--rounds N` defaults to 1 and accepts 1–30. `--scan-timeout-ms N` defaults to 10,000 and accepts 1–30,000. `--round-timeout-ms N` defaults to 15,000 and accepts 1–120,000. `--round-delay-ms N` defaults to 1,500 and accepts 0–5,000. The interruptible delay runs after a successful round when another round is planned and is outside the round deadlines. Each round scans for the bootstrap service and confirms scan stop before connecting. Use `--target-bdaddr XX:XX:XX:XX:XX:XX` to restrict the match or to provide the required address for `--skip-scan`. The first failure ends the planned rounds. |

Diagnostic modes accept `--lib PATH`. Active diagnostics emit one JSON record on stdout and direct library output to stderr. Scan JSON includes callback, malformed-record, duplicate, ignored-handle, and overflow counts. It holds up to 64 candidates deduplicated by address and address type, retaining matches in preference to nonmatches. A target UUID restricts the reported candidates. UUID lists and 16-, 32-, and 128-bit Service Data contribute UUIDs. The candidate reports the last RSSI observed, its first sighting relative to scan start, and the selected Service Data bytes with the UUID prefix removed. Callbacks copy records into fixed-capacity storage for the main thread to parse. Queue overflow fails the run. Scan state callbacks have separate storage so advertising traffic cannot use those slots.

GATT echo uses the record format from the [BLE bootstrap diagnostic](../../docs/ble-m11.md). The helper connects, discovers the Control characteristic, configures the MTU, and subscribes. The database callback copies the relevant fields and descriptor data while they are valid. The main thread invokes the stock clone function with its owned data, then uses the cloned Control characteristic for subscription and writes. It sends a fresh 196-byte random challenge, verifies the returned bytes, and acknowledges the echo. Before disconnecting, it makes a best-effort attempt to unsubscribe and waits up to 1,000 ms for the unsubscribe callback when the request is accepted. Round JSON reports elapsed times, fragment counts, MTU, and cleanup results. The top-level `round_delay_ms` field records the configured delay.

Each round allows up to three connection attempts. The helper retries only when ACE accepts the connect call synchronously and then reports an explicit failure callback before a link is established. It waits 200 ms before retrying, and cancellation can interrupt that wait. The attempts and waits share the round deadline. A retry requires at least 200 ms for the callback after the wait. Synchronous connect errors, timeouts, cancellation, and failures after link establishment end the round. The round's `connect_ms` includes all connection attempts and intervening retry waits.

Round JSON reports the number of connect calls in `connect_attempts` and the number beyond the first in `connect_retry_count`. The raw `connect_callback_status` and `connect_callback_state` refer to the last attempt and are null when no callback result is recorded for it. The raw `first_connect_error_status` and `first_connect_error_state` record the first failed connection callback and are null if there was none. ACE supplies no connection-attempt identifier.

`--conn-param fast|balanced|off` selects the connection priority request after connect in `gatt-echo`. Both `gatt-echo` and `ipc` default to `balanced` (priority 1). The best-effort callback wait ends 20 ms after the request starts, or at the round deadline if earlier. The round reports synchronous and callback status and proceeds with discovery if possible. `cold_start_ms` covers scan through completed subscription, including connect, priority, discovery, and MTU setup. `--skip-discover` probes the existing database cache for the Control characteristic and stops before MTU configuration, subscription, or echo. Use it in place of `--discover uuid|all`. Both `gatt-echo` and `ipc` verify that `aceBt_bleSetConnParam` is a function defined in the pinned library. The load-check contract covers the original 21 symbols.

`--mtu 23` caps the helper's values at 20 bytes in software. `--mtu negotiated` is the default and uses the negotiated ATT MTU with a request of 247 by default. `--request-mtu N` accepts 23–517. The helper waits up to 5,000 ms for an accepted MTU request, capped by the round deadline. If the callback fails to arrive in that interval, the round fails. A completed request with an error still allows MTU fallback. `--write-type resp` is the default and `--write-type no-resp` uses writes without response. Configure the Windows responder to use the same MTU mode.

## Parent socket IPC

The parent creates an anonymous `AF_UNIX` socketpair and passes one connected endpoint to `--mode ipc --ipc-fd FD`. FD 0 is supported. Production IPC uses the stock pinned ACE library. The socket carries raw ATT values, leaving the bootstrap protocol and its state to the parent. Library and helper diagnostics go to stderr.

Each frame has a 26-byte header followed by its body. Encode all integers in big-endian order. A `SOCK_SEQPACKET` packet contains exactly one frame. On `SOCK_STREAM`, prefix each frame with a `u32` byte count covering its header and body.

| Field | Type | Rule |
| --- | --- | --- |
| Version | `u8` | `1` |
| Type | `u8` | Command or event from the tables below |
| Flags | `u16` | `0` |
| Request | `u32` | Strictly increasing and nonzero for commands. Events repeat the corresponding request or use zero for unsolicited events. |
| Generation | `u64` | Nonzero and fixed by StartScan for the life of the helper |
| Object | `u64` | Session-scoped candidate ID, link ID, or zero |
| Body length | `u16` | At most 1,024 bytes and equal to the bytes following the header |

| Command | Type | Object | Body |
| --- | --- | --- | --- |
| StartScan | `0x01` | Zero | Empty |
| Connect | `0x02` | Candidate ID | Empty |
| Send | `0x03` | Link ID | 1 to 512 raw ATT bytes, within MTU minus 3 |
| Disconnect | `0x04` | Link ID | Empty |
| Stop | `0x05` | Zero | Empty |

| Event | Type | Request | Object | Body |
| --- | --- | --- | --- | --- |
| Started | `0x81` | StartScan | Zero | Empty |
| CandidateFound | `0x82` | StartScan | Candidate ID | `i16` RSSI, followed by the bootstrap Service Data bytes when present |
| LinkReady | `0x83` | Connect | Link ID | `u16` ATT MTU, optionally followed by six `u32` elapsed times in ms for scan, connect, priority, discovery, MTU, and subscription |
| MtuChanged | `0x84` | Zero | Link ID | `u16` ATT MTU |
| RecordReceived | `0x85` | Zero | Link ID | Raw ATT notification value |
| LinkClosed | `0x86` | Disconnect or zero | Link ID | Empty |
| Stopped | `0x87` | Stop | Zero | Empty |
| Failed | `0x88` | Failed command or zero | Zero | `u8` reason, optionally followed by a ten-byte failure detail |
| Sent | `0x89` | Send | Link ID | Empty |

Failed reasons are `1` unsupported, `2` permission, `3` unavailable, `4` overflow, and `5` platform failure. The optional detail is a `u8` phase, a raw ACE `i32` status, a raw ACE `u32` connection state, and a `u8` count of connect calls. The phase values are `1` synchronous connect, `2` connect callback, `3` connect callback timeout, `4` post-connect setup, and `5` session or transport. Status `-2147483648` and state `4294967295` indicate an unavailable value. The count can be zero for a failure before the first connect call.

StartScan opens the session and announces scan readiness after the ACE start callback. Only advertisements matching the bootstrap service UUID produce candidates. Candidate IDs are opaque, and the helper keeps addresses local. The scan runs for up to 30 seconds and confirms scan stop before connecting. Each helper accepts one link. Connect uses the GATT echo retry policy and reports terminal failures with the Connect request ID. LinkReady follows the balanced priority request, UUID discovery, MTU setup, and subscription. The helper requests MTU 247. A Send waits for the ACE write callback before Sent. Notifications received during the write are retained and can arrive before Sent. The parent waits for the response before issuing another command, with Stop allowed during outstanding work.

The raw callback queue holds up to 64 events and 8 KiB of data. Scan callback storage, candidate storage, and IPC frames also have fixed limits. Socket output is nonblocking. Overflow, malformed input, parent EOF, and SIGINT or SIGTERM end operations and trigger cleanup. Stop allows the parent to shut down its write side immediately after the command. The helper attempts unsubscribe and disconnect when applicable, stops scanning if needed, deregisters clients, and closes the session before Stopped. A cleanup failure is reported as Failed when the socket is still writable.

## Offline build and verification

From the repository root on Linux or WSL, run the host tests with a C11 compiler, Bash, and Python 3. The loader tests build and load synthetic libraries with a test-specific hash. Run the tests with an output directory on a Linux filesystem if the workspace is on a WSL Windows mount. Build the Kindle executable with Zig 0.15.2. Set `ZIG` to the path of your Zig executable if it is outside `PATH`.

```sh
mkdir -p target/ble-m2ax
scratch=$(mktemp -d)
sh native/kindle/test-host.sh "$scratch" >target/ble-m2ax/host-tests.log 2>&1
sh native/kindle/build-helper.sh >target/ble-m2ax/arm-build.log 2>&1
cargo test --offline --workspace --locked >target/ble-m2ax/cargo-test.log 2>&1
```

The default output directory is `target/ble-m2ax`. The build targets ARMv7 Cortex-A7 with the GNU hard-float ABI and a glibc 2.35 ceiling. It compiles `beacon.o` and the Thumb-2 call-site probes in `abi_stubs.o` as separate objects. The release executable links the loader, ACE runtime, advertisement parser, GATT echo, socket IPC, framing, and SHA-256 implementation from this directory.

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

## Manual Kindle gate

Run this gate only on an authorized device. The default library pathname is `/usr/lib/libace_bt.so.1`. An explicit `--lib PATH` must resolve to the same approved library bytes, with SHA-256 `65e75206d9dc9e062ab7abba686df4851f1d86155bee47a9c7b86f040e8e43ca`. The helper requires the canonical library to be a regular file and every canonical path component to be root-owned and free of group and world write permission. Leave the stock libraries in place.

From a root shell, use `ls -ld / /var` to verify both directories are root-owned and free of group and world write permission. Create a fresh staging directory with `mkdir -m 0700 /var/peer-kindle-ble-check`. Stage only the production `peer-kindle-ble-helper` and its verified hash manifest there. Avoid `/var/local`, `/var/tmp`, and other shared staging directories. Run the following using BusyBox-compatible commands if the installed `timeout` supports `-k SECONDS SECONDS COMMAND`.

### Loader check

```sh
set -eu
umask 077
cd /var/peer-kindle-ble-check
chmod 0700 ./peer-kindle-ble-helper
sha256sum -c ./peer-kindle-ble-helper.sha256
mkdir -m 0700 results
run=1
while [ "$run" -le 10 ]; do
    if ! env -i PATH=/usr/bin:/bin LC_ALL=C \
        timeout -k 5 30 ./peer-kindle-ble-helper --mode load-check \
        >"results/$run.json" 2>"results/$run.stderr"; then
        printf 'Load check failed or timed out on run %s\n' "$run" >&2
        exit 1
    fi
    run=$((run + 1))
done
```

If the installed `timeout` lacks that syntax, use the same staging and verification commands through `mkdir`. Then run `env -i PATH=/usr/bin:/bin LC_ALL=C ./peer-kindle-ble-helper --mode load-check >results/1.json 2>results/1.stderr` in the foreground. Repeat once per remaining run, changing both file numbers to match. Stop the gate on the first nonzero exit or if a process hangs. In the latter case interrupt it from the terminal and verify it has exited before further device work.

Each iteration launches a fresh helper process and saves its JSON separately. For the gate to pass, capture ten successful runs with the approved library path and hash, all required symbols resolved, populated `vmrss_kib`, `vmhwm_kib` and `elapsed_ms`, and `dlclose_rc` equal to zero. Preserve the JSON records and stderr files with the helper hash. The gate establishes loader compatibility and observations of its process resource use. Active Bluetooth behavior requires separate validation.

### Session check

Use the same staging and manifest verification. Keep the existing shell identity, record it with `id`, and avoid forced UID changes. From a separate connection, monitor ACE service health and existing Bluetooth and Wi-Fi behavior before, during, and after the runs. Save those observations with the helper hash, JSON, and stderr records.

First run one probe with a 1,000 ms hold and inspect its result.

```sh
set -eu
umask 077
cd /var/peer-kindle-ble-check
chmod 0700 ./peer-kindle-ble-helper
sha256sum -c ./peer-kindle-ble-helper.sha256
mkdir -m 0700 session-results
id >session-results/identity.txt
timeout -k 5 30 env -i PATH=/usr/bin:/bin LC_ALL=C \
    ./peer-kindle-ble-helper --mode session-check --hold-ms 1000 \
    >session-results/1.json 2>session-results/1.stderr
cat session-results/1.json
```

Proceed after a successful exit and review of the JSON and external observations. Then run nine fresh processes with an explicit zero hold.

```sh
set -eu
umask 077
cd /var/peer-kindle-ble-check
run=2
while [ "$run" -le 10 ]; do
    timeout -k 5 30 env -i PATH=/usr/bin:/bin LC_ALL=C \
        ./peer-kindle-ble-helper --mode session-check --hold-ms 0 \
        >"session-results/$run.json" 2>"session-results/$run.stderr"
    run=$((run + 1))
done
```

Use an external watchdog with the same 30-second deadline and 5-second kill grace if the device's `timeout` lacks this syntax. Signal handling can attempt cleanup after a vendor call returns. A call that hangs can require the watchdog to kill the process before cleanup runs.

Stop on the first timeout, nonzero exit, nonzero ACE call status, callback, or external behavior change. A close result of `-7` is a failed run and ends the gate. Check that each passing record has `status` set to `ok`, the approved library path and hash, and all required symbols resolved. Expect `session_opened`, `close_attempted`, and `dlclose_skipped` to be true, `cancelled` to be false, and `open_status`, `radio_status`, `close_status`, and `callback_count` to be zero. Expect `radio_state_raw` and the process measurements to be populated. Server-down, server-up, and all other callback states fail the gate. This offline deliverable leaves the device gate unrun.

### Registration, scan, and GATT echo checks

Use the verified staging directory and service monitoring from the session check. After each step, review the saved JSON and system observations before continuing. Use a single registration check before scanning. Then scan once without a target and once with the Windows responder advertising the bootstrap service. Build the responder as described in the BLE bootstrap diagnostic.

```powershell
$dll = (Resolve-Path target/ble-m11/native/win32-x86-64/notelink_windows.dll).Path
./target/debug/peer-connectiond.exe ble-echo --dll $dll --mtu 23 --rounds 1
```

```sh
set -eu
cd /var/peer-kindle-ble-check
mkdir -m 0700 active-results
run_probe() {
    name=$1
    limit=$2
    shift 2
    timeout -k 5 "$limit" env -i PATH=/usr/bin:/bin LC_ALL=C \
        ./peer-kindle-ble-helper "$@" \
        >"active-results/$name.json" 2>"active-results/$name.stderr"
}
run_probe register 30 --mode ble-register-check --hold-ms 1000
run_probe scan 35 --mode scan --duration-ms 5000
run_probe target 35 --mode scan --duration-ms 5000 \
    --target-uuid b6e4f100-77b7-4d35-9f52-3b4be45c3010 --stop-on-match
```

Review `register_confirmed`, `deregister_status`, radio state, and session close status after registration. Both scan runs require successful start and stop confirmations and deregistration. The targeted run also requires `matched_target: true` and the expected responder address among the candidates.

Restart the Windows responder in the matching MTU mode for each echo check. Use `--mtu negotiated` in the Windows command for the second check. Begin with one round before increasing the count. Size the watchdog for registration, all requested round deadlines, the planned delay between each pair of rounds, and cleanup.

```sh
run_probe echo-23 45 --mode gatt-echo --mtu 23 --rounds 1
run_probe echo-negotiated 45 --mode gatt-echo --mtu negotiated --rounds 1
```

Require both endpoints to report a completed round. The Kindle record should report one successful round, an acknowledgement fragment, and successful cleanup. Forced MTU 23 uses 15 challenge fragments and 15 echo fragments. Negotiated fragment counts depend on the effective MTU. An otherwise successful round can report a diagnostic in `unsubscribe_error`. In multi-round checks, review this field for every round and verify that the Windows responder's ACK count equals the requested round count. Save the Kindle JSON, stderr, and Windows responder results with the helper hash.
