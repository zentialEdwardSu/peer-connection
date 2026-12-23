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
    stop_ui
    current_payload=$(installed_payload) || fail 'installation contains unrelated files'
    for name in $current_payload .owner; do
        plain_file "$app/$name" || fail 'installed payload has uncertain ownership'
    done
    stop_service
    for name in $current_payload .owner; do rm -- "$app/$name"; done
    rmdir -- "$app"
fi
if own_shortcut; then rm -- "$shortcut"; fi
if own_legacy_shortcut; then rm -- "$old_shortcut"; fi
printf '%s\n' 'Removed Mercury executables. Private pairing state and books were retained.'
