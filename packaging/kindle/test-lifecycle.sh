#!/bin/sh
# Run on a Linux build host as root. No Kindle or host /pdata is used.
set -eu

if [ "${1-}" != --isolated ]; then
    [ "$#" -eq 3 ] || {
        echo 'Usage: test-lifecycle.sh BUSYBOX NATIVE_BIN_DIR KPKG' >&2
        exit 2
    }
    exec unshare --mount --propagation private --net --pid --fork --kill-child -- /bin/sh "$0" --isolated "$@"
fi
shift
busybox=$1
native=$2
archive=$3
work=$(mktemp -d /tmp/peer-kindle-package.XXXXXX)
root=$work/root

cleanup() {
    result=$?
    if [ "$result" -ne 0 ] && [ -f "$work/pdata/.peer-connection-package/daemon.log" ]; then
        cat "$work/pdata/.peer-connection-package/daemon.log" >&2
    fi
    umount -l "$root/proc" 2>/dev/null || :
    umount -l "$root/pdata" 2>/dev/null || :
    # The outer PID namespace tears down processes when this runner exits.
    case "$work" in /tmp/peer-kindle-package.??????)
        if ! mountpoint -q "$root/proc" && ! mountpoint -q "$root/pdata"; then
            rm -rf -- "$work"
        fi
        ;;
    esac
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

copy_executable() {
    cp -L "$1" "$root/$2"
    # Static binaries may have no ldd output. Copy only absolute dependency paths.
    ldd "$1" 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i ~ /^\//) print $i}' |
    while IFS= read -r dependency; do
        mkdir -p "$root${dependency%/*}"
        cp -L "$dependency" "$root$dependency"
    done
}

inside() {
    chroot "$root" "$@"
}

must_fail() {
    if "$@"; then
        echo "Unexpected success: $*" >&2
        exit 1
    fi
}

mkdir -p "$root/bin" "$root/dev" "$root/proc" "$root/pdata" "$root/package" "$work/pdata"
chmod 755 "$work/pdata" "$root/pdata"
mknod "$root/dev/null" c 1 3
chmod 666 "$root/dev/null"
copy_executable "$busybox" bin/busybox
ln -s busybox "$root/bin/sh"
for applet in awk chmod cmp cp id mkdir mv readlink rm rmdir sleep stat timeout; do
    if [ "$("$busybox" "$applet" --help 2>&1 | head -n 1)" = "$applet: applet not found" ]; then
        copy_executable "$(command -v "$applet")" "bin/$applet"
    else
        ln -s busybox "$root/bin/$applet"
    fi
done
mount -t proc proc "$root/proc"
tar -xf "$archive" -C "$root/package"
copy_executable "$native/peer-connectiond" package/peer-connectiond
copy_executable "$native/peerctl" package/peerctl
control=/.peer-connection-package/peer-service.sh
client=/pdata/.peer-connection-package/peerctl
state=$work/pdata/peer-connection

ip link set lo up
must_fail inside /bin/sh /package/install.sh
[ -z "$(ls -A "$root/pdata")" ]
mount --bind "$work/pdata" "$root/pdata"

ln -s /package "$work/pdata/.peer-connection-package"
must_fail inside /bin/sh /package/install.sh
rm "$work/pdata/.peer-connection-package"
ln -s /package "$state"
must_fail inside /bin/sh /package/install.sh
rm "$state"

inside /bin/sh /package/install.sh
inside /bin/sh /package/install.sh
must_fail inside /bin/sh "/pdata$control" start --tcp-listen invalid
inside /bin/sh /package/launch.sh
inside "$client" --profile kindle probe | grep -q '"profile":"kindle"'
inside /bin/sh "/pdata$control" stop
[ ! -e "$work/pdata/.peer-connection-package/process" ]
(umask 077; printf 'PC-PINS\001%s' '12345678901234567890123456789012' > "$state/runtime/pins")
cp "$state/runtime/pins" "$work/pins"
inside /bin/sh /package/launch.sh
inside /bin/sh /package/launch.sh | grep -q 'Peer Connection is already running.'
[ -f "$work/pdata/.peer-connection-package/process" ]
inside /bin/sh "/pdata$control" start
inside /bin/sh "/pdata$control" status > /dev/null
inside "$client" --profile kindle probe > /dev/null
cp "$state/runtime/identity" "$work/identity"
printf '# changed input\n' >> "$root/package/peer-service.sh"
must_fail inside /bin/sh /package/install.sh
inside /bin/sh "/pdata$control" status > /dev/null
inside /bin/sh /package/uninstall.sh upgrade
[ ! -e "$work/pdata/.peer-connection-package" ]
cmp "$work/identity" "$state/runtime/identity"
cmp "$work/pins" "$state/runtime/pins"

inside /bin/sh /package/install.sh
inside /bin/sh "/pdata$control" start --tcp-listen 127.0.0.1:0
inside "$client" --profile kindle probe > /dev/null
cmp "$work/identity" "$state/runtime/identity"
cmp "$work/pins" "$state/runtime/pins"
inside /bin/sh "/pdata$control" stop
inside /bin/sh "/pdata$control" status

# Run the extracted daemon directly to check it is outside package ownership.
inside /package/peer-connectiond --profile kindle </dev/null >"$work/unmanaged.log" 2>&1 &
unmanaged=$!
for retry in 1 2 3 4 5; do
    inside /bin/timeout 2 "$client" --profile kindle status >/dev/null 2>&1 && break
    sleep 1
done
inside /bin/timeout 2 "$client" --profile kindle status >/dev/null
must_fail inside /bin/sh "/pdata$control" start
must_fail inside /bin/sh "/pdata$control" status
must_fail inside /bin/sh "/pdata$control" stop
must_fail inside /bin/sh /package/uninstall.sh --purge
inside /bin/timeout 2 "$client" --profile kindle shutdown > /dev/null
wait "$unmanaged"

touch "$state/user-file"
must_fail inside /bin/sh /package/uninstall.sh --purge
cmp "$work/identity" "$state/runtime/identity"
cmp "$work/pins" "$state/runtime/pins"
rm "$state/user-file"
touch "$work/outside"
ln -s /package/manifest.json "$state/user-link"
must_fail inside /bin/sh /package/uninstall.sh --purge
[ -f "$root/package/manifest.json" ]
rm "$state/user-link"
inside /bin/sh /package/uninstall.sh --purge
[ ! -e "$state" ] && [ -f "$work/outside" ]
inside /bin/sh /package/uninstall.sh
echo 'BusyBox isolated Kindle package lifecycle passed.'
