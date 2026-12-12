#!/bin/sh
set -eu

source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_dir=$(CDPATH= cd -- "$source_dir/../.." && pwd)
output_dir=${1:-"$repo_dir/target/ble-m2ax/host"}
cc=${CC:-cc}

mkdir -p -- "$output_dir"
"$cc" -std=c11 -Wall -Wextra -Werror \
    "$source_dir/beacon.c" "$source_dir/tests/abi_test.c" \
    -o "$output_dir/abi_test"
"$output_dir/abi_test"
bash "$source_dir/tests/test_loader.sh" "$output_dir/loader"
bash "$source_dir/tests/test_session.sh" "$output_dir/session"

"$cc" -std=c11 -Wall -Wextra -Werror \
    "$source_dir/framing.c" "$source_dir/tests/framing_test.c" \
    -I"$source_dir" -o "$output_dir/framing_test"
"$output_dir/framing_test"
bash "$source_dir/tests/test_active.sh" "$output_dir/active"
