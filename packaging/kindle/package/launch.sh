#!/bin/sh
set -eu
case "$0" in */*) package_dir=${0%/*} ;; *) package_dir=. ;; esac
package_dir=$(CDPATH='' cd -P -- "$package_dir" && pwd -P)
exec /bin/sh "$package_dir/peer-service.sh" start "$@"
