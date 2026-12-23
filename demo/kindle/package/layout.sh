#!/bin/sh
# Shared KPM layout and ownership checks. Sourced by each lifecycle entry point.
app=/pdata/.peer-transfer-demo
state=/pdata/peer-transfer-demo
documents=/mnt/us/documents
shortcut=$documents/Mercury.sh
old_shortcut=$documents/近传.sh
marker=peer-transfer-demo/kindlehf
legacy_payload='peer-demo-kindle peer-demo-kindle-ui peer-kindle-ble-helper'
previous_binaries="$legacy_payload mercury-kfx mercury-jxr"
binaries="$previous_binaries ks-share"
resources="mercury.png LICENSE.jxrlib LICENSE.musl LICENSE.zig"
payload="$binaries $resources"
lock=$app/.launch-lock
service_record=$state/service.pid
service_socket=$state/mercury.sock

fail() { printf '%s\n' "peer-transfer-demo: $*" >&2; exit 1; }

plain_dir() { [ -d "$1" ] && [ ! -L "$1" ]; }
plain_file() { [ -f "$1" ] && [ ! -L "$1" ]; }

owned() {
    plain_dir "$app" && plain_file "$app/.owner" && [ "$(cat "$app/.owner")" = "$marker" ]
}

launcher() {
    printf '%s\n' '#!/bin/sh' '# Name: Mercury' '# DontUseFBInk' \
        'exec /var/local/kmc/bin/kpm launch peer-transfer-demo'
}

own_shortcut() { plain_file "$shortcut" && launcher | cmp -s - "$shortcut"; }
own_legacy_shortcut() {
    plain_file "$old_shortcut" &&
        printf '%s\n' '#!/bin/sh' '# Name: 近传' '# DontUseFBInk' \
            'exec /var/local/kmc/bin/kpm launch peer-transfer-demo' | cmp -s - "$old_shortcut"
}

safe_pid() {
    case "$1" in ''|*[!0-9]*|0|1) return 1;; esac
}

service_pid() {
    plain_file "$service_record" || return 1
    pid=$(cat "$service_record")
    safe_pid "$pid" || return 1
    [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$app/peer-demo-kindle" ] || return 1
    tr '\000' '\n' <"/proc/$pid/cmdline" | grep -Fx -- --service >/dev/null || return 1
    printf '%s\n' "$pid"
}

stop_service() {
    if [ ! -e "$service_record" ] && [ ! -L "$service_record" ]; then return; fi
    plain_file "$service_record" || fail 'service PID path is invalid'
    old=$(cat "$service_record")
    safe_pid "$old" || fail 'service PID record is invalid'
    if pid=$(service_pid); then
        kill -TERM "$pid" || fail 'could not stop Mercury service'
        for attempt in 1 2 3 4 5 6 7 8 9 10; do
            [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" != "$app/peer-demo-kindle" ] && break
            sleep 1
        done
        [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" != "$app/peer-demo-kindle" ] ||
            fail 'Mercury service shutdown was not confirmed'
    elif [ -e "/proc/$old" ]; then
        fail 'service PID ownership could not be verified'
    fi
    if plain_file "$service_record" && [ "$(cat "$service_record")" = "$old" ]; then
        rm -- "$service_record"
    fi
}

stop_ui() {
    if [ -e "$lock" ] || [ -L "$lock" ]; then
        pid=$(ui_pid) || fail 'existing launch lock could not be verified'
        kill -TERM "$pid"
        for attempt in 1 2 3 4 5 6 7 8 9 10; do
            [ -e "$lock" ] || break
            sleep 1
        done
        [ ! -e "$lock" ] || fail 'application shutdown could not be confirmed'
    fi
}

installed_payload() {
    [ "$(sort_files)" = "$(printf '%s\n' .owner $payload | LC_ALL=C sort)" ] &&
        { printf '%s\n' "$payload"; return; }
    [ "$(sort_files)" = "$(printf '%s\n' .owner $previous_binaries $resources | LC_ALL=C sort)" ] &&
        { printf '%s\n' "$previous_binaries $resources"; return; }
    [ "$(sort_files)" = "$(printf '%s\n' .owner $legacy_payload | LC_ALL=C sort)" ] &&
        { printf '%s\n' "$legacy_payload"; return; }
    return 1
}

ui_pid() {
    plain_dir "$lock" && plain_file "$lock/pid" || return 1
    pid=$(cat "$lock/pid")
    case "$pid" in ''|*[!0-9]*|0|1) return 1;; esac
    [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$app/peer-demo-kindle-ui" ] || return 1
    printf '%s\n' "$pid"
}
sort_files() {
    if ui_pid >/dev/null; then
        LC_ALL=C ls -A -- "$app" | grep -Fxv -- '.launch-lock' | LC_ALL=C sort
    else
        LC_ALL=C ls -A -- "$app" | LC_ALL=C sort
    fi
}
