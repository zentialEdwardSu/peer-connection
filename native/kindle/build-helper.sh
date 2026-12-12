#!/bin/sh
set -eu

source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_dir=$(CDPATH= cd -- "$source_dir/../.." && pwd)
output_dir=${1:-"$repo_dir/target/ble-m2a1"}
zig=${ZIG:-zig}

mkdir -p -- "$output_dir"
"$zig" version
"$zig" cc -target arm-linux-gnueabihf.2.35 -mcpu=cortex_a7 \
    -std=c11 -Wall -Wextra -Werror -O2 -g0 -Wl,--strip-debug,-z,relro,-z,now \
    "$source_dir/helper.c" "$source_dir/sha256.c" -ldl \
    -o "$output_dir/peer-kindle-ble-helper"
"$zig" cc -target thumb-linux-gnueabihf.2.35 -mcpu=cortex_a7 \
    -std=c11 -Wall -Wextra -Werror -O2 -ffreestanding \
    -c "$source_dir/tests/abi_stubs.c" -o "$output_dir/abi_stubs.o"
"$zig" cc -target arm-linux-gnueabihf.2.35 -mcpu=cortex_a7 \
    -std=c11 -Wall -Wextra -Werror -O2 \
    -c "$source_dir/beacon.c" -o "$output_dir/beacon.o"
