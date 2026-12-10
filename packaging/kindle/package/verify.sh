#!/bin/sh
set -eu
case "$0" in */*) package_dir=${0%/*} ;; *) package_dir=. ;; esac
package_dir=$(CDPATH='' cd -P -- "$package_dir" && pwd -P)
/bin/sh "$package_dir/install.sh"

install_dir=/pdata/.peer-connection-package
service=$install_dir/peer-service.sh
result=$(/bin/sh "$service" start)
printf '%s\n' "$result"
if [ "$result" = 'Peer Connection started.' ]; then
    finish() {
        result=$?
        /bin/sh "$service" stop || result=1
        exit "$result"
    }
    trap finish 0
    trap 'exit 1' HUP INT TERM
fi
/bin/sh "$service" status
if command -v timeout >/dev/null 2>&1; then
    timeout 3 "$install_dir/peerctl" --profile kindle probe
else
    busybox timeout 3 "$install_dir/peerctl" --profile kindle probe
fi
