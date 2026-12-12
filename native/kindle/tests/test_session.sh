#!/usr/bin/env bash
set -euo pipefail

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
build_dir=${1:-${TMPDIR:-/tmp}}
mkdir -p -- "$build_dir"
test_dir=$(mktemp -d -- "$build_dir/run.XXXXXXXX")
trap 'rm -rf -- "$test_dir"' EXIT

cc=${CC:-cc}
command -v python3 >/dev/null || { echo "Session tests require python3" >&2; exit 1; }
command -v timeout >/dev/null || { echo "Session tests require timeout" >&2; exit 1; }
flags=(-std=c11 -Wall -Wextra -Werror)

build_helper() {
    local output=$1
    shift
    "$cc" "${flags[@]}" "$@" "$source_dir/helper.c" "$source_dir/sha256.c" \
        "$source_dir/beacon.c" "$source_dir/ace_runtime.c" "$source_dir/ace_modes.c" \
        "$source_dir/framing.c" "$source_dir/gatt.c" "$source_dir/ipc.c" \
        -ldl -o "$output"
}

build_mock() {
    local name=$1
    shift
    local library="$test_dir/$name.so" digest
    "$cc" "${flags[@]}" -shared -fPIC -pthread -DMOCK_ACE_SESSION -DMOCK_ACE_NOISE \
        "$source_dir/tests/mock_ace.c" "$source_dir/tests/mock_session.c" \
        "$@" -o "$library"
    digest=$(sha256sum < "$library")
    digest=${digest%% *}
    build_helper "$test_dir/$name" "-DACE_LOAD_CHECK_TEST_SHA256=\"$digest\""
}

build_helper "$test_dir/production"
build_mock good
build_mock missing -DMOCK_ACE_WITHOUT_WRITE
build_mock data -DMOCK_ACE_WRITE_DATA_SYMBOL
"$cc" "${flags[@]}" -shared -fPIC "$source_dir/tests/mock_ace_dependency.c" \
    -o "$test_dir/libmock_ace_dependency.so"
build_mock dependency -DMOCK_ACE_WITHOUT_CONNECT -DMOCK_ACE_DEPENDENCY \
    -L"$test_dir" -lmock_ace_dependency '-Wl,-rpath,$ORIGIN'
ln -s -- good.so "$test_dir/link.so"
cp -- "$test_dir/good.so" "$test_dir/tampered.so"
printf '\0' >> "$test_dir/tampered.so"
mkfifo -- "$test_dir/pipe.so"

python3 - "$test_dir" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time

root = Path(sys.argv[1]).resolve()
trace = root / "events"
mock = root / "good.so"
good_hash = hashlib.sha256(mock.read_bytes()).hexdigest()
session_keys = {
    "mode", "status", "library_path", "sha256", "resolved_symbols",
    "required_symbols", "session_type", "open_status", "session_opened",
    "open_ms", "radio_status", "radio_state_raw", "radio_ms", "hold_ms",
    "callback_count", "last_callback_state", "callback_handle_mismatch",
    "server_down_seen", "server_up_seen", "cancelled", "close_attempted",
    "close_status", "close_ms", "dlclose_skipped", "vmrss_kib", "vmhwm_kib",
    "elapsed_ms", "error",
}


def command(binary="good", path=mock, args=()):
    return [root / binary, "--mode", "session-check", "--lib", path, *args]


def read_trace():
    return trace.read_text().splitlines() if trace.exists() else []


def environment(scenario="normal", state=1, mismatch=False, **extra):
    trace.unlink(missing_ok=True)
    env = {
        key: value for key, value in os.environ.items()
        if not key.startswith("MOCK_ACE_")
    }
    env.update(MOCK_ACE_MARKER=str(trace), MOCK_ACE_SCENARIO=scenario,
               MOCK_ACE_SESSION_STATE=str(state), **extra)
    if mismatch:
        env["MOCK_ACE_WRONG_HANDLE"] = "1"
    return env


def validate_json(stdout, rc, error):
    assert len(stdout.splitlines()) == 1, (rc, stdout)
    result = json.loads(stdout)
    assert set(result) == session_keys, result
    assert result["mode"] == "session-check" and result["session_type"] == "LE_ONLY", result
    assert result["required_symbols"] == 21 and result["elapsed_ms"] >= 0, result
    assert rc == (0 if error is None else 1), (rc, result)
    assert result["status"] == ("ok" if error is None else "error"), result
    if error is None:
        assert result["error"] is None, result
    else:
        assert result["error"].startswith(error), result
    return result


def check_session(result, *, opened=False, open_status=None, radio_status=None,
                  close_status=None, hold=False, callback=None, mismatch=False,
                  cancelled=False, dlclose_skipped=True, resolved_symbols=21):
    assert result["resolved_symbols"] == resolved_symbols, result
    assert result["dlclose_skipped"] is dlclose_skipped, result
    assert result["session_opened"] is opened and result["open_status"] == open_status, result
    assert result["radio_status"] == radio_status, result
    assert result["radio_state_raw"] == (42 if radio_status == 0 else None), result
    assert result["close_attempted"] is (close_status is not None), result
    assert result["close_status"] == close_status, result
    assert result["callback_count"] == (0 if callback is None else 1), result
    assert result["last_callback_state"] == callback, result
    assert result["callback_handle_mismatch"] is mismatch, result
    assert result["server_down_seen"] is (callback == 1), result
    assert result["server_up_seen"] is (callback == 2), result
    assert result["cancelled"] is cancelled, result
    for field, attempted in (
        ("open_ms", open_status is not None),
        ("radio_ms", radio_status is not None),
        ("close_ms", close_status is not None),
        ("hold_ms", hold),
    ):
        if attempted:
            assert result[field] >= 0, result
        else:
            assert result[field] is None, result
    if resolved_symbols == 21:
        assert result["vmhwm_kib"] >= result["vmrss_kib"] > 0, result


def assert_trace(stderr, events):
    assert read_trace() == events, (events, read_trace())
    noise = {
        "loaded": "constructor noise",
        "open": "open noise",
        "radio": "radio noise",
        "close": "close noise",
        "unloaded": "destructor noise",
    }
    assert stderr.splitlines() == [noise[event] for event in events if event in noise], stderr


def run(events, error=None, *, binary="good", path=mock, args=(), env=None):
    proc = subprocess.run(command(binary, path, args), env=env or environment(),
                          capture_output=True, text=True, timeout=10)
    result = validate_json(proc.stdout, proc.returncode, error)
    assert_trace(proc.stderr, events)
    return result


full_session = ["loaded", "open", "radio", "close", "unloaded"]
result = run(full_session, path=root / "link.so")
check_session(result, opened=True, open_status=0, radio_status=0, close_status=0, hold=True)
assert result["library_path"] == str(mock) and result["sha256"] == good_hash, result
assert result["hold_ms"] == 0, result

# Both option orders work, and JSON must reach stdout before process-exit unload.
release = root / "release-destructor"
env = environment(MOCK_ACE_RELEASE_DESTRUCTOR=str(release))
with subprocess.Popen([root / "good", "--mode", "session-check", "--hold-ms", "75",
                       "--lib", mock], env=env,
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
    try:
        assert select.select([proc.stdout], [], [], 5)[0], read_trace()
        line = proc.stdout.readline()
        assert line.endswith("\n"), line
        release.touch()
        stdout, stderr = proc.communicate(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
result = validate_json(line + stdout, proc.returncode, None)
assert_trace(stderr, full_session)
check_session(result, opened=True, open_status=0, radio_status=0, close_status=0, hold=True)
assert result["hold_ms"] >= 74, result

result = run(["loaded", "open", "unloaded"], "aceBT_openSession failed",
             env=environment("open-failure"))
check_session(result, open_status=-11)
result = run(["loaded", "open", "unloaded"], "aceBT_openSession returned a null handle",
             env=environment("null-handle"))
check_session(result, open_status=0)

result = run(full_session, "aceBT_getRadioState failed", env=environment("radio-failure"))
check_session(result, opened=True, open_status=0, radio_status=-3, close_status=0)
result = run(full_session, "aceBT_closeSession failed", env=environment("close-failure"))
check_session(result, opened=True, open_status=0, radio_status=0, close_status=-7, hold=True)

result = run(["loaded", "open", "callback", "close", "unloaded"],
             "session state callback received", env=environment("callback-in-open"))
check_session(result, opened=True, open_status=0, close_status=0, callback=1)
for state, mismatch in ((1, False), (2, True), (4294967295, False)):
    result = run(["loaded", "open", "radio", "callback", "close", "unloaded"],
                 "session state callback received", args=["--hold-ms", "1500"],
                 env=environment("callback-in-hold", state=state, mismatch=mismatch))
    check_session(result, opened=True, open_status=0, radio_status=0, close_status=0,
                  hold=True, callback=state, mismatch=mismatch)
    assert result["hold_ms"] < 1500, result

result = run(["loaded", "open", "close", "unloaded"], "session cancelled",
             env=environment("signal-in-open"))
check_session(result, opened=True, open_status=0, close_status=0, cancelled=True)

with subprocess.Popen(command(args=["--hold-ms", "5000"]), env=environment(),
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
    try:
        deadline = time.monotonic() + 5
        while "radio" not in read_trace() and time.monotonic() < deadline:
            assert proc.poll() is None, (proc.returncode, read_trace())
            time.sleep(0.01)
        assert "radio" in read_trace(), read_trace()
        time.sleep(0.05)
        proc.send_signal(signal.SIGTERM)
        stdout, stderr = proc.communicate(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
result = validate_json(stdout, proc.returncode, "session cancelled")
assert_trace(stderr, full_session)
check_session(result, opened=True, open_status=0, radio_status=0,
              hold=True, close_status=0, cancelled=True)
assert result["hold_ms"] < 5000, result

proc = subprocess.run(["timeout", "-k", "0.2s", "1s", *command()],
                      env=environment("hang-open"), capture_output=True, text=True, timeout=5)
assert proc.returncode == -signal.SIGKILL or proc.returncode == 128 + signal.SIGKILL, proc
assert proc.stdout == "" and read_trace() == ["loaded", "open"], (proc, read_trace())

for name, resolved, error in (
    ("missing", 20, "missing symbol aceBT_bleWriteCharacteristics"),
    ("data", 20, "symbol aceBT_bleWriteCharacteristics is not an ELF function"),
    ("dependency", 11, "symbol aceBt_bleConnect does not belong to selected library"),
):
    result = run(["loaded", "unloaded"], error, binary=name, path=root / (name + ".so"))
    check_session(result, resolved_symbols=resolved)

result = run([], "SHA-256 is outside whitelist", path=root / "tampered.so")
check_session(result, resolved_symbols=0, dlclose_skipped=False)
assert result["sha256"] is not None and result["sha256"] != good_hash, result

for path, error in (
    (root / "nonexistent.so", "realpath: "),
    (root, "cannot open trusted regular library: "),
    (root / "pipe.so", "cannot open trusted regular library: "),
):
    result = run([], error, path=path)
    check_session(result, resolved_symbols=0, dlclose_skipped=False)
    assert result["sha256"] is None, result

proc = subprocess.run(command("production"),
                      env=environment(ACE_LOAD_CHECK_TEST_SHA256=good_hash,
                                      ACE_LOAD_CHECK_SHA256=good_hash),
                      capture_output=True, text=True, timeout=10)
result = validate_json(proc.stdout, proc.returncode, "")
assert result["error"].startswith(("SHA-256 is outside whitelist",
                                   "cannot open trusted regular library: ")), result
assert_trace(proc.stderr, [])
check_session(result, resolved_symbols=0, dlclose_skipped=False)

if not Path("/usr/lib/libace_bt.so.1").exists():
    proc = subprocess.run([root / "good", "--mode", "session-check"], env=environment(),
                          capture_output=True, text=True, timeout=10)
    result = validate_json(proc.stdout, proc.returncode, "realpath: ")
    assert_trace(proc.stderr, [])
    check_session(result, resolved_symbols=0, dlclose_skipped=False)

invalid_options = [
    ["--hold-ms"], ["--lib"], ["--extra"], ["--hold-ms=1"], ["--hold-ms", "0", "--hold-ms", "1"],
    ["--lib", str(mock)], ["--sha256", good_hash],
]
invalid_options.extend(["--hold-ms", value] for value in (
    "", "-1", "+1", " 1", "1 ", "1\n", "1.0", "0x1", "1ms", "5001",
    "18446744073709551616", "１２",
))
for options in invalid_options:
    proc = subprocess.run(command(args=options), env=environment(),
                          capture_output=True, text=True, timeout=10)
    assert proc.returncode == 1 and proc.stdout == "", proc
    assert proc.stderr.startswith("Usage: ") and read_trace() == [], proc

print("Session tests passed (guard, ABI calls, callbacks, cancellation, watchdog and JSON)")
PY
