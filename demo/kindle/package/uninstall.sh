#!/bin/sh
set -eu
umask 077
source_dir=$(CDPATH='' cd -P -- "$(dirname -- "$0")" && pwd -P)
. "$source_dir/layout.sh"
plain_dir /pdata || fail 'Kindle state partition is unavailable'
install_lock=/pdata/.peer-transfer-demo.install-lock
mkdir -m 700 "$install_lock" || fail 'another lifecycle operation is active'
trap 'rmdir -- "$install_lock"' EXIT
trap 'exit 1' HUP INT TERM

if [ -e "$app" ] || [ -L "$app" ]; then
    owned || fail 'installation directory has unknown ownership'
    if [ -e "$lock" ] || [ -L "$lock" ]; then
        pid=$(ui_pid) || fail 'existing launch lock could not be verified'
        kill -TERM "$pid"
        for attempt in 1 2 3 4 5 6 7 8 9 10; do
            [ -e "$lock" ] || break
            sleep 1
        done
        [ ! -e "$lock" ] || fail 'application shutdown could not be confirmed'
    fi
    for name in $payload .owner; do
        plain_file "$app/$name" || fail 'installed payload has uncertain ownership'
    done
    [ "$(sort_files)" = "$(printf '%s\n' .owner $payload | LC_ALL=C sort)" ] || \
        fail 'installation contains unrelated files'
    for name in $payload .owner; do rm -- "$app/$name"; done
    rmdir -- "$app"
fi
if own_shortcut; then rm -- "$shortcut"; fi
printf '%s\n' 'Removed Peer Transfer Demo executables. Private pairing state and books were retained.'
