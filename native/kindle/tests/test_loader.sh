#!/usr/bin/env bash
set -euo pipefail

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
repo_dir=$(cd -- "$source_dir/../.." && pwd)
build_dir=${1:-"$repo_dir/target/ble-m2a1/loader-tests"}
if [[ $# == 0 && $build_dir == /mnt/[a-z]/* ]]; then
    build_dir=${TMPDIR:-/tmp}
fi
mkdir -p -- "$build_dir"
build_dir=$(cd -- "$build_dir" && pwd)
test_dir=$(mktemp -d -- "$build_dir/run.XXXXXXXX")
trap 'rm -rf -- "$test_dir"' EXIT

cc=${CC:-cc}
command -v python3 >/dev/null || { echo "Loader tests require python3" >&2; exit 1; }
flags=(-std=c11 -Wall -Wextra -Werror)
mock_dir="$test_dir/"$'mock "library"\\\nfiles \xc3\xa9 \xf0\x9f\x93\x9a'
mkdir -- "$mock_dir"
mock="$mock_dir/valid.so"
"$cc" "${flags[@]}" -shared -fPIC "$source_dir/tests/mock_ace.c" -o "$mock"
"$cc" "${flags[@]}" -shared -fPIC -DMOCK_ACE_WITHOUT_CONNECT \
    "$source_dir/tests/mock_ace.c" -o "$mock_dir/missing.so"
"$cc" "${flags[@]}" -shared -fPIC -DMOCK_ACE_DATA_SYMBOL \
    "$source_dir/tests/mock_ace.c" -o "$mock_dir/data.so"
"$cc" "${flags[@]}" -shared -fPIC -DMOCK_ACE_NOISE \
    "$source_dir/tests/mock_ace.c" -o "$mock_dir/noisy.so"
"$cc" "${flags[@]}" -shared -fPIC "$source_dir/tests/mock_ace_dependency.c" \
    -o "$mock_dir/libmock_ace_dependency.so"
"$cc" "${flags[@]}" -shared -fPIC -DMOCK_ACE_WITHOUT_CONNECT -DMOCK_ACE_DEPENDENCY \
    "$source_dir/tests/mock_ace.c" -L"$mock_dir" -lmock_ace_dependency \
    '-Wl,-rpath,$ORIGIN' -o "$mock_dir/dependency.so"
ln -s -- "$mock" "$test_dir/link.so"
cp -- "$mock" "$test_dir/tampered.so"
printf '\0' >> "$test_dir/tampered.so"
mkfifo -- "$test_dir/pipe.so"
: > "$test_dir/empty.so"
printf abc > "$test_dir/abc.so"
printf abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq > "$test_dir/long.so"
head -c 1000000 /dev/zero | tr '\0' a > "$test_dir/million.so"

build_helper() {
    local output=$1
    shift
    "$cc" "${flags[@]}" "$@" "$source_dir/helper.c" "$source_dir/sha256.c" \
        "$source_dir/beacon.c" "$source_dir/ace_runtime.c" "$source_dir/ace_modes.c" \
        "$source_dir/framing.c" "$source_dir/gatt.c" "$source_dir/ipc.c" \
        -ldl -o "$output"
}
build_for_file() {
    local file=$1
    local output=$2
    local digest
    digest=$(sha256sum < "$file")
    digest=${digest%% *}
    build_helper "$output" "-DACE_LOAD_CHECK_TEST_SHA256=\"$digest\""
}

build_helper "$test_dir/production"
build_for_file "$mock" "$test_dir/helper"
build_for_file "$mock_dir/missing.so" "$test_dir/missing"
build_for_file "$mock_dir/data.so" "$test_dir/data"
build_for_file "$mock_dir/noisy.so" "$test_dir/noisy"
build_for_file "$mock_dir/dependency.so" "$test_dir/dependency"
build_for_file "$test_dir/abc.so" "$test_dir/malformed"

python3 - "$test_dir" "$mock_dir" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1])
mocks = Path(sys.argv[2])
marker = root / "events"
env = dict(os.environ, MOCK_ACE_MARKER=str(marker))
helper = root / "helper"
good_digest = hashlib.sha256((mocks / "valid.so").read_bytes()).hexdigest()


def run(binary, path, success=False, args=None, stderr=""):
    marker.unlink(missing_ok=True)
    if args is None:
        args = ["--mode", "load-check", "--lib", path]
    proc = subprocess.run(
        [binary, *args], env=env, capture_output=True, text=True, timeout=10
    )
    assert proc.returncode == (0 if success else 1), proc
    assert proc.stderr == stderr, proc
    assert len(proc.stdout.splitlines()) == 1, proc
    result = json.loads(proc.stdout)
    assert set(result) == {
        "mode", "status", "library_path", "sha256", "resolved_symbols",
        "required_symbols", "vmrss_kib", "vmhwm_kib", "elapsed_ms", "dlclose_rc",
        "error",
    }, result
    assert result["status"] == ("ok" if success else "error"), result
    assert result["mode"] == "load-check", result
    assert result["required_symbols"] == 21, result
    assert result["elapsed_ms"] >= 0, result
    return result


result = run(helper, root / "link.so", success=True)
assert result["library_path"] == str((mocks / "valid.so").resolve()), result
assert result["sha256"] == good_digest, result
assert result["resolved_symbols"] == 21, result
assert result["vmhwm_kib"] >= result["vmrss_kib"] > 0, result
assert result["dlclose_rc"] == 0 and result["error"] is None, result
assert marker.read_text() == "loaded\nunloaded\n"

for name, error in (
    ("missing", "missing symbol aceBt_bleConnect"),
    ("data", "symbol aceBt_bleConnect is not an ELF function"),
    ("dependency", "symbol aceBt_bleConnect does not belong to selected library"),
):
    result = run(root / name, mocks / (name + ".so"))
    assert result["resolved_symbols"] == 11 and result["error"] == error, result
    assert result["dlclose_rc"] == 0 and result["vmrss_kib"] > 0, result
    assert marker.read_text() == "loaded\nunloaded\n"

run(root / "noisy", mocks / "noisy.so", success=True,
    stderr="constructor noise\ndestructor noise\n")
assert marker.read_text() == "loaded\nunloaded\n"

vectors = {
    "empty": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "abc": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "long": "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    "million": "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
}
for filename, digest in vectors.items():
    result = run(helper, root / (filename + ".so"))
    assert result["sha256"] == digest, result
    assert result["dlclose_rc"] is None and not marker.exists(), result

result = run(root / "malformed", root / "abc.so")
assert result["error"].startswith("dlopen: "), result
assert result["sha256"] == vectors["abc"] and not marker.exists(), result

result = run(helper, root / "tampered.so")
assert result["sha256"] != good_digest, result
assert result["error"] == "SHA-256 is outside whitelist" and not marker.exists(), result

env["ACE_LOAD_CHECK_TEST_SHA256"] = good_digest
env["ACE_LOAD_CHECK_SHA256"] = good_digest
result = run(root / "production", mocks / "valid.so")
assert result["resolved_symbols"] == 0 and not marker.exists(), result

for path in (root / "pipe.so", root, root / "nonexistent.so"):
    result = run(helper, path)
    assert result["sha256"] is None and result["dlclose_rc"] is None, result
    assert not marker.exists(), result

default = Path("/usr/lib/libace_bt.so.1")
if not default.exists():
    result = run(helper, None, args=["--mode", "load-check"])
    assert result["error"].startswith("realpath: "), result
else:
    print(f"Default-path failure check skipped on host with {default}")

for args in (
    [],
    ["--mode"],
    ["--lib", "x"],
    ["--mode", "unknown"],
    ["--mode", "LOAD-CHECK"],
    ["--mode", "load-check", "--lib"],
    ["--mode", "load-check", "--lib", "x", "--unsafe"],
    ["--mode", "load-check", "--sha256", good_digest],
    ["--mode", "load-check", "--hold-ms", "0"],
):
    proc = subprocess.run([helper, *args], env=env, capture_output=True, text=True)
    assert proc.returncode == 1 and proc.stdout == "", proc
    assert proc.stderr.startswith("Usage: "), proc

assert not marker.exists()
print("Loader and SHA-256 tests passed")
PY
