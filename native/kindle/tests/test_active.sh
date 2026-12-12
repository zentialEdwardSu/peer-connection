#!/usr/bin/env bash
set -euo pipefail

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
build_dir=${1:-${TMPDIR:-/tmp}}
mkdir -p -- "$build_dir"
test_dir=$(mktemp -d -- "$build_dir/run.XXXXXXXX")
trap 'rm -rf -- "$test_dir"' EXIT

cc=${CC:-cc}
flags=(-std=c11 -Wall -Wextra -Werror)
sources=("$source_dir/helper.c" "$source_dir/sha256.c" "$source_dir/beacon.c"
         "$source_dir/ace_runtime.c" "$source_dir/ace_modes.c"
         "$source_dir/framing.c" "$source_dir/gatt.c" "$source_dir/ipc.c")
build_variant() {
    local name=$1 digest
    shift
    "$cc" "${flags[@]}" -DMOCK_ACE_ACTIVE -shared -fPIC -pthread \
        "$source_dir/tests/mock_ace.c" "$source_dir/tests/mock_active.c" "$@" -o "$test_dir/$name.so"
    digest=$(sha256sum < "$test_dir/$name.so")
    digest=${digest%% *}
    "$cc" "${flags[@]}" "-DACE_LOAD_CHECK_TEST_SHA256=\"$digest\"" "${sources[@]}" \
        -ldl -o "$test_dir/$name"
}

build_variant mock
build_variant missing -DMOCK_ACE_NO_DISCOVER_ALL
build_variant data -DMOCK_ACE_DISCOVER_ALL_DATA
build_variant priority-missing -DMOCK_ACE_NO_CONN_PARAM
build_variant priority-data -DMOCK_ACE_CONN_PARAM_DATA
"$cc" "${flags[@]}" -shared -fPIC "$source_dir/tests/mock_ace_dependency.c" \
    -o "$test_dir/dependency-provider.so"
build_variant dependency -DMOCK_ACE_NO_DISCOVER_ALL -DMOCK_ACE_DEPENDENCY \
    -L"$test_dir" -l:dependency-provider.so '-Wl,-rpath,$ORIGIN'
"$cc" "${flags[@]}" "${sources[@]}" -ldl -o "$test_dir/production"

python3 "$source_dir/tests/active_test.py" "$test_dir"
python3 "$source_dir/tests/ipc_test.py" "$test_dir"
