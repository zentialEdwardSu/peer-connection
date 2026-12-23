#!/bin/sh
set -eu
umask 077
source_dir=$(CDPATH='' cd -P -- "$(dirname -- "$0")" && pwd -P)
. "$source_dir/layout.sh"
plain_dir /pdata && plain_dir "$documents" || fail 'Kindle storage is unavailable'

install_lock=/pdata/.peer-transfer-demo.install-lock
mkdir -m 700 "$install_lock" || fail 'another lifecycle operation is active'
stage=
backup=
cleanup() {
    if [ -n "$stage" ]; then
        for name in $payload .owner; do rm -f -- "$stage/$name"; done
        rmdir -- "$stage" 2>/dev/null || :
    fi
    if [ -n "$backup" ] && [ ! -e "$app" ] && [ ! -L "$app" ]; then
        mv -- "$backup" "$app" 2>/dev/null || :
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

replace=1
if [ -e "$app" ] || [ -L "$app" ]; then
    owned || fail 'installation directory has unknown ownership'
    old_payload=$(installed_payload) || fail 'installation contains unrelated files'
    for name in $old_payload; do
        plain_file "$app/$name" || fail 'installed payload has uncertain ownership'
    done
    replace=0
    for name in $payload; do
        if ! plain_file "$app/$name" || ! cmp -s "$source_dir/$name" "$app/$name"; then replace=1; fi
    done
fi
# Older releases had a second KPM id or a standalone copy. Leave its
# package files intact for the original uninstaller. Do not run foreign code.
legacy_app=/pdata/.ks-share
legacy_entry=$documents/近传悬浮.sh
legacy_owned=0
prepare_legacy_overlay() {
    if ! plain_dir "$legacy_app" || ! plain_file "$legacy_app/.owner" ||
       [ "$(cat "$legacy_app/.owner")" != 'ks-share/kindlehf' ]; then
        return 0
    fi
    plain_file "$legacy_app/ks-share" || fail 'check the old ks-share installation first'
    legacy_owned=1
    if [ -e "$legacy_app/.lock" ] || [ -L "$legacy_app/.lock" ]; then
        plain_file "$legacy_app/.lock" || fail 'invalid legacy overlay lock'
    fi
    exec 8>>"$legacy_app/.lock"
    flock -n 8 || fail 'legacy share button is changing state'
    record=/tmp/ks-share-$(stat -c %i "$legacy_app").pid
    if [ ! -e "$record" ] && [ ! -L "$record" ]; then return 0; fi
    plain_file "$record" || fail 'invalid legacy overlay PID file'
    old=$(cat "$record")
    safe_pid "$old" || fail 'invalid legacy overlay PID'
    if [ "/proc/$old/exe" -ef "$legacy_app/ks-share" ]; then
        kill -TERM "$old" || fail 'could not stop legacy share button'
        for attempt in 1 2 3 4 5; do
            [ "/proc/$old/exe" -ef "$legacy_app/ks-share" ] || return 0
            sleep 1
        done
        fail 'legacy share button is still running'
    fi
}

own_overlay_entry() {
    [ "$legacy_owned" = 1 ] && plain_file "$legacy_entry" || return 1
    for label in 'Mercury 悬浮' '近传悬浮'; do
        if printf '%s\n' '#!/bin/sh' "# Name: $label" '# DontUseFBInk' \
            'exec /pdata/.ks-share/launch.sh' | cmp -s - "$legacy_entry"; then return 0; fi
    done
    return 1
}

if [ "$replace" = 1 ]; then
    stage=$(mktemp -d /pdata/.peer-transfer-demo.stage.XXXXXX)
    for name in $payload; do
        plain_file "$source_dir/$name" || fail 'package payload is incomplete'
        cp -- "$source_dir/$name" "$stage/$name"
        case "$name" in *.png|LICENSE.*) chmod 644 "$stage/$name";; *) chmod 755 "$stage/$name";; esac
    done
    printf '%s\n' "$marker" > "$stage/.owner"
    prepare_legacy_overlay
    if [ -d "$app" ]; then
        stop_ui
        stop_service
        backup=$(mktemp -d /pdata/.peer-transfer-demo.previous.XXXXXX)
        rmdir -- "$backup"
        mv -- "$app" "$backup"
    fi
    mv -- "$stage" "$app"
    stage=
else
    prepare_legacy_overlay
fi
if [ ! -e "$shortcut" ]; then
    (umask 022; set -C; launcher > "$shortcut") || fail 'cannot create library entry'
fi
chmod 755 "$shortcut"
if own_legacy_shortcut; then rm -- "$old_shortcut"; fi
if own_overlay_entry; then rm -- "$legacy_entry"; fi
if [ "$legacy_owned" = 1 ]; then
    printf '%s\n' 'Mercury now includes the share button. The old ks-share package can be uninstalled separately.'
fi
if [ -n "$backup" ]; then printf '%s\n' "Previous executables retained in $backup"; fi
