#!/bin/sh
set -eu
source_dir=$(CDPATH='' cd -P -- "$(dirname -- "$0")" && pwd -P)
. "$source_dir/layout.sh"
owned || fail 'installation directory has unknown ownership'
plain_dir "$state" && plain_dir "$state/runtime" || fail 'private state is unavailable'
for name in $binaries; do
    plain_file "$app/$name" && [ -x "$app/$name" ] || fail "missing executable $name"
done
for name in $resources; do
    plain_file "$app/$name" && [ -s "$app/$name" ] || fail "missing asset $name"
done
own_shortcut || fail 'library entry is missing or changed'
printf '%s\n' 'Verified Mercury, integrated share button, private runtime and library entry.'
