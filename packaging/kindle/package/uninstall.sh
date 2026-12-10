#!/bin/sh
set -eu
case "$0" in */*) package_dir=${0%/*} ;; *) package_dir=. ;; esac
package_dir=$(CDPATH='' cd -P -- "$package_dir" && pwd -P)
case "${1-}:$#" in
    :0|upgrade:1) exec /bin/sh "$package_dir/peer-service.sh" uninstall ;;
    --purge:1) exec /bin/sh "$package_dir/peer-service.sh" uninstall --purge ;;
    *) printf '%s\n' 'Usage: uninstall.sh [upgrade|--purge]' >&2; exit 2 ;;
esac
