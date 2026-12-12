# Kindle BLE ABI, loader, and session checks

M2-A0 provides provisional ACE ABI declarations and a parser for passive beacon data. The M2-A1 mode, `--mode load-check [--lib PATH]`, verifies a pinned file, opens it with `RTLD_NOW | RTLD_LOCAL`, resolves the required symbols from that library, samples its own memory usage, and calls `dlclose`. It calls zero ACE entry points and creates no ACE session, registrations, scans, or GATT operations. Opening and closing a shared library can execute its and its dependencies' constructors and destructors.

The M2-A2 mode, `--mode session-check [--hold-ms N] [--lib PATH]`, uses the same pinned loader and symbol checks. It opens one LE-only session, queries the raw radio state, optionally holds the session, and attempts a single close. The hold accepts 0 through 5,000 milliseconds and defaults to zero. Open succeeds synchronously with status zero and a non-null handle. The session state callback records server state events. The session probe invokes only open, radio query, and close. The stock session library stays loaded until process exit.

## Offline build and verification

From the repository root on Linux or WSL, run the host tests with a C11 compiler, Bash, and Python 3. The loader tests build and load synthetic libraries with a test-specific hash. Run the tests with an output directory on a Linux filesystem if the workspace is on a WSL Windows mount. Build the Kindle executable with Zig 0.15.2. Set `ZIG` to the path of your Zig executable if it is outside `PATH`.

```sh
mkdir -p target/ble-m2a2
scratch=$(mktemp -d)
sh native/kindle/test-host.sh "$scratch" >target/ble-m2a2/host-tests.log 2>&1
sh native/kindle/build-helper.sh >target/ble-m2a2/arm-build.log 2>&1
cargo test --offline --workspace --locked >target/ble-m2a2/cargo-test.log 2>&1
```

The default output directory is `target/ble-m2a2`. The build targets ARMv7 Cortex-A7 with the GNU hard-float ABI and a glibc 2.35 ceiling. It compiles `beacon.o` and the Thumb-2 call-site probes in `abi_stubs.o` as separate objects. The release executable links the loader, session check, and SHA-256 implementation from this directory.

On Windows, use the LLVM tools from Android NDK r30 to inspect the build output. Set `$llvm` to the NDK's LLVM bin directory.

```powershell
$llvm = "target/android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/bin"
./native/kindle/verify-arm.ps1 -LlvmBin $llvm |
    Tee-Object -FilePath target/ble-m2a2/arm-verification.log
```

This saves the ELF reports, disassemblies, and `peer-kindle-ble-helper.sha256` in the output directory. Inspect the call sites in `abi-stubs-disassembly.log` against the following register and stack layout. Stack offsets are relative to the stack pointer at the call. Aggregate sizes include padding.

| Probe | ABI arguments to check |
| --- | --- |
| `abi_probe_discover_uuid` | The UUID starts in `r1`–`r3`, with its remaining 8 bytes at `sp`. |
| `abi_probe_set_notification` | The characteristic starts in `r2`–`r3`, with its remaining 84 bytes at `sp`. The enable argument is at `sp+84`. |
| `abi_probe_write_characteristics` | The characteristic pointer is in `r2`. The request argument is in `r3`. |
| `abi_probe_notify_char` | The notification's aggregate starts in `r1`–`r3`, with its remaining 80 bytes at `sp`. The callback takes two arguments. |
| `abi_probe_write_char`, `abi_probe_write_desc` | The completion's aggregate starts in `r1`–`r3`, with its remaining 80 bytes at `sp`. The status argument is at `sp+80`. |
| `abi_probe_open_session` | LE-only type `0` is in `r0`, the callback table pointer is in `r1`, and the output handle pointer is in `r2`. |
| `abi_probe_close_session`, `abi_probe_ble_deregister` | The session handle is in `r0`. |
| `abi_probe_get_radio_state` | The radio-state output pointer is in `r0`. |
| `abi_probe_ble_register` | The session handle is in `r0` and the BLE callback table pointer is in `r1`. |
| `abi_probe_session_state` | The callback is loaded from offset `4`. The session handle is in `r0` and the state word is in `r1`. |

Verify the generated manifest from WSL or Linux.

```sh
cd target/ble-m2a2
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
