#!/bin/sh
set -eu
umask 077
source_dir=$(CDPATH='' cd -P -- "$(dirname -- "$0")" && pwd -P)
. "$source_dir/layout.sh"
owned && plain_file "$app/peer-demo-kindle-ui" && plain_file "$app/peer-demo-kindle" || fail 'installation is unavailable'
plain_dir "$state" && plain_dir "$state/runtime" || fail 'private runtime is unavailable'
[ ! -e /pdata/.peer-transfer-demo.install-lock ] || fail 'another lifecycle operation is active'

if ! mkdir -m 700 "$lock" 2>/dev/null; then
    plain_dir "$lock" || fail 'launch lock path is invalid'
    # The first launcher may be between mkdir and recording the child.
    for attempt in 1 2; do
        if pid=$(ui_pid); then
            kill -USR1 "$pid"
            exit 0
        fi
        [ -e "$lock/pid" ] && break
        sleep 1
    done
    plain_file "$lock/pid" || fail 'previous launch has uncertain ownership'
    old=$(cat "$lock/pid")
    case "$old" in ''|*[!0-9]*|0|1) fail 'previous launch record is invalid';; esac
    [ ! -e "/proc/$old" ] || fail 'previous launch is still active or could not be verified'
    rm -- "$lock/pid"
    rmdir -- "$lock"
    mkdir -m 700 "$lock"
fi
cleanup() { rm -f -- "$lock/pid"; rmdir -- "$lock"; }
trap cleanup EXIT
[ ! -e /pdata/.peer-transfer-demo.install-lock ] || fail 'another lifecycle operation is active'

export DISPLAY=:0
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin
unset LD_PRELOAD LD_LIBRARY_PATH
cd -- "$app"
if ! service_pid >/dev/null; then
    if [ -e "$service_record" ] || [ -L "$service_record" ]; then
        plain_file "$service_record" || fail 'service PID path is invalid'
        old=$(cat "$service_record")
        safe_pid "$old" || fail 'service PID record is invalid'
        [ ! -e "/proc/$old" ] || fail 'service PID ownership could not be verified'
    fi
    if [ -e "$service_socket" ] || [ -L "$service_socket" ]; then
        [ ! -L "$service_socket" ] && [ -S "$service_socket" ] ||
            fail 'service socket path is invalid'
    fi
    nohup setsid "$app/peer-demo-kindle" --service </dev/null >/dev/null 2>&1 &
fi
ready=0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if service_pid >/dev/null && [ ! -L "$service_socket" ] && [ -S "$service_socket" ]; then
        ready=1; break
    fi
    sleep 1
done
[ "$ready" = 1 ] || fail 'Mercury service did not become ready'
"$app/peer-demo-kindle-ui" &
child=$!
printf '%s\n' "$child" > "$lock/pid"
on_signal() {
    if [ "$(ui_pid 2>/dev/null || :)" = "$child" ]; then
        kill -TERM "$child" 2>/dev/null || :
    fi
    wait "$child" || :
}
trap 'on_signal; exit 0' HUP INT TERM
wait "$child"
