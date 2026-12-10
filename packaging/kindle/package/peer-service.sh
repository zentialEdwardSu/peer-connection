#!/bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077

pdata=/pdata
state=$pdata/peer-connection
installed=$pdata/.peer-connection-package
lock=$pdata/.peer-connection-package.lock
stage=$lock/stage
record=$installed/process
log=$installed/daemon.log
socket=$state/.peer-ipc/socket
payload='peer-service.sh peer-connectiond peerctl'

fail() {
    printf 'peer-connection: %s\n' "$*" >&2
    exit 1
}

exists() {
    [ -e "$1" ] || [ -L "$1" ]
}

private_dir() {
    [ ! -L "$1" ] && [ -d "$1" ] &&
        [ "$(stat -c '%u:%a' "$1")" = 0:700 ]
}

regular_file() {
    [ ! -L "$1" ] && [ -f "$1" ] &&
        [ "$(stat -c '%u:%h' "$1")" = 0:1 ]
}

cleanup() {
    if [ -d "$stage" ]; then
        for file in $payload; do rm -f "$stage/$file"; done
        rm -f "$stage/daemon.log"
        rmdir "$stage"
    fi
    rm -f "$lock/process" "$lock/go"
    rmdir "$lock"
}

validate_installation() {
    private_dir "$installed" || fail "unrecognized installation directory $installed"
    assert_no_mounts "$installed"
    for file in $payload; do
        regular_file "$installed/$file" && [ -x "$installed/$file" ] &&
            [ "$(stat -c '%a' "$installed/$file")" = 700 ] ||
            fail "invalid installed file $installed/$file"
    done
}

process_start() {
    IFS= read -r stat_line < "/proc/$1/stat" || return 1
    # The comm field may itself contain spaces and right parentheses.
    stat_line=${stat_line##*) }
    set -- $stat_line
    [ "$#" -ge 20 ] && [ "$1" != Z ] && [ "$1" != X ] || return 1
    printf '%s\n' "${20}"
}

tracked() {
    exists "$record" || return 1
    regular_file "$record" || fail "invalid process record $record"
    IFS=' ' read -r pid start boot extra < "$record" || fail "invalid process record $record"
    case "$pid" in ''|0*|*[!0-9]*) fail "invalid recorded PID" ;; esac
    case "$start" in ''|*[!0-9]*) fail "invalid recorded start time" ;; esac
    [ -z "$extra" ] || fail "invalid process record $record"
    [ "$boot" = "$boot_id" ] &&
        [ "$(process_start "$pid" 2>/dev/null)" = "$start" ]
}

listener_inode() {
    awk -v path="$socket" '$4 == "00010000" && $5 == "0001" && $8 == path {print $7}' /proc/net/unix
}

owns_listener() {
    tracked || return 1
    [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$installed/peer-connectiond" ] ||
        return 1
    inode=$(listener_inode) || return 1
    case "$inode" in ''|*[!0-9]*) return 1 ;; esac
    for fd in /proc/"$pid"/fd/*; do
        if [ "$(readlink "$fd" 2>/dev/null)" = "socket:[$inode]" ]; then
            tracked
            return
        fi
    done
    return 1
}

assert_no_listener() {
    inode=$(listener_inode) || fail "cannot inspect local IPC listeners"
    [ -z "$inode" ] || fail "a daemon still owns $socket"
}

assert_no_mounts() {
    awk -v path="$1" '$5 == path || index($5, path "/") == 1 {found=1}
        END {exit found ? 1 : 0}' /proc/self/mountinfo ||
        fail "mount found at or under $1"
}

assert_no_installed_process() {
    for exe in /proc/[0-9]*/exe; do
        link=$(readlink "$exe" 2>/dev/null) || continue
        case "$link" in
            "$installed/peer-connectiond"|"$installed/peer-connectiond (deleted)")
                fail "an unmanaged daemon is using the installed executable"
                ;;
        esac
    done
}

request() {
    # Limit requests even if a process owns the socket but is unresponsive.
    if command -v timeout >/dev/null 2>&1; then
        timeout 3 "$installed/peerctl" --profile kindle "$1"
    else
        busybox timeout 3 "$installed/peerctl" --profile kindle "$1"
    fi
}

stop_daemon() {
    if ! tracked; then
        assert_no_listener
        rm -f "$record"
        printf '%s\n' 'Peer Connection is stopped.'
        return
    fi
    owns_listener || fail "tracked daemon has no verified IPC listener; see $log"
    request shutdown >/dev/null || fail "graceful shutdown request failed; see $log"
    tries=0
    while tracked; do
        [ "$tries" -lt 10 ] ||
            fail "daemon did not exit within 10 seconds; see $log"
        sleep 1
        tries=$((tries + 1))
    done
    rm -f "$record"
    printf '%s\n' 'Peer Connection stopped.'
}

validate_state() {
    if exists "$state"; then
        private_dir "$state" || fail "insecure state directory $state"
    fi
    if exists "$state/.peer-ipc"; then
        private_dir "$state/.peer-ipc" || fail "insecure IPC directory $state/.peer-ipc"
    fi
    if exists "$socket"; then
        [ ! -L "$socket" ] && [ -S "$socket" ] || fail "invalid IPC socket $socket"
    fi
}

purge_state() {
    exists "$state" || return 0
    assert_no_listener
    assert_no_mounts "$state"
    # Validate the full list before deleting anything. Never recurse or follow links.
    for dir in "$state" "$state/.peer-ipc" "$state/runtime" "$state/wireless"; do
        exists "$dir" || continue
        private_dir "$dir" || fail "insecure state directory $dir"
        for entry in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
            exists "$entry" || continue
            case "$entry" in
                "$state/.peer-ipc"|"$state/runtime"|"$state/wireless") continue ;;
                "$socket") continue ;;
                "$state/.peer-ipc/instance.lock"|"$state/.peer-ipc/read.credential"|\
                "$state/.peer-ipc/manage.credential"|"$state/.peer-ipc/data.credential"|\
                "$state/runtime/identity"|"$state/runtime/pins"|"$state/runtime/pins.lock"|\
                "$state/runtime/endpoints.json")
                    regular_file "$entry" || fail "unexpected state file $entry"
                    ;;
                *) fail "unexpected state entry $entry; inspect before purging" ;;
            esac
        done
    done
    for dir in "$state/.peer-ipc" "$state/runtime" "$state/wireless"; do
        exists "$dir" || continue
        for entry in "$dir"/*; do
            exists "$entry" || continue
            rm -f "$entry"
        done
        rmdir "$dir"
    done
    rmdir "$state"
}

usage='usage: peer-service.sh install|start [--tcp-listen IP:PORT]|status|stop|uninstall [--purge]'
[ "$#" -ge 1 ] || fail "$usage"
action=$1
case "$action:${2-}:$#" in
    install::1|status::1|stop::1|uninstall::1|uninstall:--purge:2|start::1) ;;
    start:--tcp-listen:3) ;;
    *) fail "$usage" ;;
esac

[ "$(id -u)" = 0 ] || fail 'run as root'
[ ! -L "$pdata" ] && [ -d "$pdata" ] &&
    [ "$(CDPATH='' cd -P -- "$pdata" && pwd -P)" = "$pdata" ] &&
    [ "$(stat -c '%u:%a' "$pdata")" = 0:755 ] ||
    fail "expected a root-owned 0755 persistent $pdata mount"
awk -v path="$pdata" '$5 == path {mounted = ($6 ~ /^rw(,|$)/)}
    END {exit mounted ? 0 : 1}' /proc/self/mountinfo ||
    fail "$pdata is not mounted read-write"
IFS= read -r boot_id < /proc/sys/kernel/random/boot_id || fail 'cannot read Linux boot ID'
mkdir "$lock" 2>/dev/null || fail "another operation is active or left $lock"
trap cleanup 0
trap 'exit 1' HUP INT TERM
validate_state

if exists "$installed"; then
    validate_installation
elif [ "$action" != install ]; then
    case "$action" in
        uninstall)
            if [ "${2-}" = --purge ]; then purge_state; fi
            printf '%s\n' 'Peer Connection is uninstalled.'
            ;;
        status|stop)
            assert_no_listener
            printf '%s\n' 'Peer Connection is uninstalled.'
            ;;
        start) fail 'install Peer Connection first' ;;
    esac
    exit 0
fi

case "$action" in
    install)
        case "$0" in */*) source_dir=${0%/*} ;; *) source_dir=. ;; esac
        source_dir=$(CDPATH='' cd -P -- "$source_dir" && pwd -P)
        if exists "$installed"; then
            for file in $payload; do
                [ -f "$source_dir/$file" ] && [ ! -L "$source_dir/$file" ] &&
                    cmp -s "$source_dir/$file" "$installed/$file" ||
                    fail 'an installation already exists; stop and uninstall it before replacing it'
            done
            printf '%s\n' 'Peer Connection is already installed.'
            exit 0
        fi
        mkdir "$stage"
        for file in $payload; do
            [ -f "$source_dir/$file" ] && [ ! -L "$source_dir/$file" ] ||
                fail "missing or invalid package input $file"
            cp "$source_dir/$file" "$stage/$file"
            chmod 700 "$stage/$file"
        done
        mv "$stage" "$installed"
        printf '%s\n' "Peer Connection installed. Use $installed/peer-service.sh start to run it."
        ;;
    start)
        if tracked; then
            [ "$#" -eq 1 ] || fail 'stop the running daemon before changing its listener'
            owns_listener && request status >/dev/null 2>&1 ||
                fail "tracked daemon is unresponsive; see $log"
            printf '%s\n' 'Peer Connection is already running.'
            exit 0
        fi
        assert_no_listener
        assert_no_installed_process
        if ! command -v timeout >/dev/null 2>&1; then
            busybox timeout 1 /bin/sh -c : || fail 'BusyBox timeout is required'
        fi
        if exists "$log"; then
            regular_file "$log" || fail "invalid log file $log"
            rm -f "$log"
        fi
        rm -f "$record"
        # Leave no daemon behind if interrupted before publishing its identity.
        (
            trap '' HUP
            IFS=' ' read -r self_pid rest < /proc/self/stat || exit 1
            tries=0
            while ! { IFS= read -r allowed_pid 2>/dev/null < "$lock/go" &&
                [ "$allowed_pid" = "$self_pid" ]; }; do
                [ "$tries" -lt 3 ] || exit 1
                sleep 1
                tries=$((tries + 1))
            done
            shift
            exec "$installed/peer-connectiond" --profile kindle "$@"
        ) < /dev/null > "$log" 2>&1 &
        child=$!
        start=$(process_start "$child" 2>/dev/null) || fail "daemon launch failed; see $log"
        printf '%s %s %s\n' "$child" "$start" "$boot_id" > "$lock/process"
        mv "$lock/process" "$record"
        printf '%s\n' "$child" > "$lock/go"
        tries=0
        while [ "$tries" -lt 5 ]; do
            if ! tracked; then
                rm -f "$record"
                fail "daemon exited during startup; see $log"
            fi
            if owns_listener && request status >/dev/null 2>&1; then
                printf '%s\n' 'Peer Connection started.'
                exit 0
            fi
            sleep 1
            tries=$((tries + 1))
        done
        fail "daemon failed to become ready; see $log"
        ;;
    status)
        if tracked; then
            owns_listener && request status || fail "tracked daemon is unresponsive; see $log"
        else
            assert_no_listener
            printf '%s\n' 'Peer Connection is stopped.'
        fi
        ;;
    stop)
        stop_daemon
        ;;
    uninstall)
        stop_daemon
        assert_no_listener
        assert_no_installed_process
        if exists "$log"; then
            regular_file "$log" || fail "invalid log file $log"
        fi
        for entry in "$installed"/* "$installed"/.[!.]* "$installed"/..?*; do
            exists "$entry" || continue
            case "${entry##*/}" in
                peer-service.sh|peer-connectiond|peerctl|daemon.log) ;;
                *) fail "unexpected installation entry $entry" ;;
            esac
        done
        if [ "${2-}" = --purge ]; then purge_state; fi
        mv "$installed" "$stage"
        printf '%s\n' 'Peer Connection uninstalled.'
        ;;
esac
