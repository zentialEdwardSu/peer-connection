#!/bin/sh
set -eu

source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_dir=$(CDPATH= cd -- "$source_dir/../.." && pwd)
output_dir=${1:-"$repo_dir/target/ble-m2ax"}
zig=${ZIG:-zig}

mkdir -p -- "$output_dir"
"$zig" version
target=arm-linux-gnueabihf.2.35
thumb_target=thumb-linux-gnueabihf.2.35
"$zig" build-obj "$source_dir/library_hash.zig" -target "$thumb_target" -mcpu cortex_a7 \
    -lc -O ReleaseSmall -fPIC -femit-bin="$output_dir/library_hash.o"
"$zig" cc -target "$target" -mcpu=cortex_a7 \
    -std=c11 -Wall -Wextra -Werror -O2 -g0 -Wl,--strip-debug,-z,relro,-z,now \
    "$source_dir/helper.c" "$source_dir/beacon.c" "$output_dir/library_hash.o" \
    "$source_dir/ace_runtime.c" "$source_dir/gatt.c" "$source_dir/ipc.c" -ldl \
    -o "$output_dir/peer-kindle-ble-helper"
"$zig" cc -target "$thumb_target" -mcpu=cortex_a7 \
    -std=c11 -Wall -Wextra -Werror -O2 \
    -lc -c "$source_dir/tests/abi_stubs.c" -o "$output_dir/abi_stubs.o"
"$zig" cc -target "$target" -mcpu=cortex_a7 \
    -std=c11 -Wall -Wextra -Werror -O2 \
    -lc -c "$source_dir/beacon.c" -o "$output_dir/beacon.o"
