#!/bin/sh
# Shared KPM layout and ownership checks. Sourced by each lifecycle entry point.
app=/pdata/.peer-transfer-demo
state=/pdata/peer-transfer-demo
documents=/mnt/us/documents
shortcut=$documents/近传.sh
marker=peer-transfer-demo/kindlehf
payload='peer-demo-kindle peer-demo-kindle-ui peer-kindle-ble-helper'
lock=$app/.launch-lock

fail() { printf '%s\n' "peer-transfer-demo: $*" >&2; exit 1; }

plain_dir() { [ -d "$1" ] && [ ! -L "$1" ]; }
plain_file() { [ -f "$1" ] && [ ! -L "$1" ]; }

owned() {
    plain_dir "$app" && plain_file "$app/.owner" && [ "$(cat "$app/.owner")" = "$marker" ]
}

launcher() {
    printf '%s\n' '#!/bin/sh' '# Name: 近传' '# DontUseFBInk' \
        'exec /var/local/kmc/bin/kpm launch peer-transfer-demo'
}

own_shortcut() { plain_file "$shortcut" && launcher | cmp -s - "$shortcut"; }

ui_pid() {
    plain_dir "$lock" && plain_file "$lock/pid" || return 1
    pid=$(cat "$lock/pid")
    case "$pid" in ''|*[!0-9]*|0|1) return 1;; esac
    [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$app/peer-demo-kindle-ui" ] || return 1
    printf '%s\n' "$pid"
}
sort_files() { LC_ALL=C ls -A -- "$app" | LC_ALL=C sort; }
