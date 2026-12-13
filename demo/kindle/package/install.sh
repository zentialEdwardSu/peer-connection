#!/bin/sh
set -eu
umask 077
source_dir=$(CDPATH='' cd -P -- "$(dirname -- "$0")" && pwd -P)
. "$source_dir/layout.sh"
plain_dir /pdata && plain_dir "$documents" || fail 'Kindle storage is unavailable'

install_lock=/pdata/.peer-transfer-demo.install-lock
mkdir -m 700 "$install_lock" || fail 'another lifecycle operation is active'
stage=
cleanup() {
    if [ -n "$stage" ]; then
        for name in $payload .owner; do rm -f -- "$stage/$name"; done
        rmdir -- "$stage" 2>/dev/null || :
    fi
    rmdir -- "$install_lock"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [ -e "$shortcut" ] || [ -L "$shortcut" ]; then
    own_shortcut || fail 'library entry is already owned by another file'
fi
if [ -e "$state" ] || [ -L "$state" ]; then
    plain_dir "$state" || fail 'private state path is invalid'
else
    mkdir -m 700 "$state"
fi
if [ -e "$state/runtime" ] || [ -L "$state/runtime" ]; then
    plain_dir "$state/runtime" || fail 'private runtime path is invalid'
else
    mkdir -m 700 "$state/runtime"
fi
chmod 700 "$state" "$state/runtime"

if [ -e "$app" ] || [ -L "$app" ]; then
    owned || fail 'installation directory has unknown ownership'
    for name in $payload; do
        plain_file "$app/$name" && cmp -s "$source_dir/$name" "$app/$name" || \
            fail 'uninstall the previous executable package before installing a different build'
    done
else
    stage=$(mktemp -d /pdata/.peer-transfer-demo.stage.XXXXXX)
    for name in $payload; do
        plain_file "$source_dir/$name" || fail 'package payload is incomplete'
        cp -- "$source_dir/$name" "$stage/$name"
        chmod 755 "$stage/$name"
    done
    printf '%s\n' "$marker" > "$stage/.owner"
    mv -- "$stage" "$app"
    stage=
fi
if [ ! -e "$shortcut" ]; then
    (umask 022; set -C; launcher > "$shortcut") || fail 'cannot create library entry'
fi
chmod 755 "$shortcut"
