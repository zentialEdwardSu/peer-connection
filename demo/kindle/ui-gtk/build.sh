#!/bin/sh
set -eu
src=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
cd "$src/../../.."
out=target/demo/kindle
work=target/demo-phase234/gtk
mkdir -p "$work" "$out"
flags="-std=c11 -Wall -Wextra -Werror -O2"
gcc $flags "$src/main.c" -ldl -o "$work/host-ui"
gcc $flags "$src/mock.c" -ldl -o "$work/mock"
"$work/mock"
export ZIG_LOCAL_CACHE_DIR="$PWD/$work/cache"
export ZIG_GLOBAL_CACHE_DIR="$PWD/$work/global"
export TMPDIR="$PWD/$work/tmp"
mkdir -p "$ZIG_LOCAL_CACHE_DIR" "$ZIG_GLOBAL_CACHE_DIR" "$TMPDIR"
ui="$out/peer-demo-kindle-ui"
"$ZIG" cc -target arm-linux-gnueabihf.2.35 -mcpu=cortex_a7 $flags -g0 \
    -Wl,--strip-debug,-z,relro,-z,now "$src/main.c" -ldl -o "$ui"
readelf -h -A -W -l -d -V "$ui" > "$work/elf.txt"
grep -q 'hard-float ABI' "$work/elf.txt"
grep -q 'Tag_CPU_arch: v7' "$work/elf.txt"
grep -q /lib/ld-linux-armhf.so.3 "$work/elf.txt"
if grep -E 'RPATH|RUNPATH' "$work/elf.txt"; then exit 1; fi
python3 - "$work/elf.txt" "$src/gtk_abi.h" "$ui" <<'PY'
import re, sys
from pathlib import Path
elf, header, binary = map(Path,sys.argv[1:])
versions = [tuple(map(int,x.split('.'))) for x in re.findall(r'GLIBC_([\d.]+)',elf.read_text())]
assert versions and max(versions) <= (2,34)
symbols = re.findall(r'^\s*X\([^,]+,\s*(\w+),',header.read_text(),re.M)
assert len(symbols)==52
extras = ["g_object_set","gtk_entry_get_text","gtk_widget_grab_focus","gtk_window_present"]
data = binary.read_bytes()
assert all(s.encode()+b'\0' in data for s in symbols + extras)
probe = Path("target/demo-phase0/ks_phase0_probe")
if probe.exists():
    original = probe.read_bytes()
    assert all(s.encode()+b'\0' in original for s in symbols if s not in {"gtk_widget_show", "gtk_widget_hide", "gtk_widget_add_events", "gtk_widget_set_name", "gtk_rc_parse_string", "gdk_event_get_coords", "gdk_cairo_create", "gtk_drawing_area_new", "gtk_widget_get_window", "gtk_widget_get_allocation"})
print('PASS GTK symbol names and 4 extra accessors present, max glibc',max(versions))
PY
sha256sum "$ui"
