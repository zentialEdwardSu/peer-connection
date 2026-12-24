# Scribe 2024 group supervisor. The daemon uses lease-only; the legacy CLI starts a service.
set +x
set +a
set -eu
set -f
umask 077
export LC_ALL=C
daemon=$1 owner=$2 mhz=$3 control=$4 generation=${5:-0}
mode=legacy
case "$daemon" in --lease-only) mode=lease;; --preflight) mode=preflight;; esac
fail() { echo "kindle-group: $*" >&2; exit 1; }
link() { timeout 2 iw dev "$1" link; }
frequency() { awk '/^[[:space:]]*freq:/{print $2}'; }
station() {
    status=$(link wlan0) || return 1
    if test "$control" = standalone; then
        test "$status" = 'Not connected.' && test "$(cat /sys/class/net/wlan0/carrier)" = 0 || return 1
    fi
    printf '%s\n' "$status" | awk '/^Connected to /{print $3} /^[[:space:]]*(SSID|freq):/{print}'
    cat /sys/class/net/wlan0/ifindex /sys/class/net/wlan0/phy80211/index /sys/class/net/wlan0/carrier || return 1
    addresses=$(timeout 2 ip -4 addr show dev wlan0) || return 1
    printf '%s\n' "$addresses" | awk '/inet /{print $2}'
    timeout 2 ip -4 route show default
}
test "$(cat /sys/module/wlan_drv_gen4m/srcversion)" = 533BB7E5866E52F63B9ACCB &&
    test "$(cat /sys/module/wmt_chrdev_wifi/srcversion)" = ED7CC50C45AD8ACC036F7E3 &&
    grep -q 'com.lab126.eink.pisco.os' /etc/version.txt &&
    grep -q '5\.20\.3\([^0-9.]\|$\)' /etc/prettyversion.txt || fail "unverified Scribe firmware"
base=$(station) || fail "cannot confirm original WLAN state"
uplink_mhz=$(printf '%s\n' "$base" | frequency)
if test "$control" = standalone; then
    test "$mode" != legacy && test "$mhz" != same || fail "standalone requires a group channel"
else
    test -n "$uplink_mhz" || fail "original WLAN frequency unavailable"
    test "$(cat /sys/class/net/wlan0/carrier)" = 1 || fail "original WLAN unavailable"
fi
if test "$mhz" = same; then mhz=$uplink_mhz; fi
phy=$(cat /sys/class/net/wlan0/phy80211/index) || fail "original WLAN PHY unavailable"
channels=$(timeout 3 iw phy "phy$phy" info) || fail "cannot read WLAN channel table"
# p2p0 joins a beaconing GO as a station. No-IR alone does not bar a client join.
eligible=$(printf '%s\n' "$channels" | awk '
    $1 == "*" && $3 == "MHz" &&
        (($2 >= 2412 && $2 <= 2472) || ($2 >= 5000 && $2 < 5925)) &&
        tolower($0) !~ /disabled|radar|passive scan/ { print $2 }' | xargs)
allows() { case " $eligible " in *" $1 "*) return 0;; *) return 1;; esac; }
test -n "$eligible" || fail "no eligible group frequency on phy$phy"
if test "$mhz" = auto; then
    frequencies=$eligible
    scan=$eligible
    if test -n "$uplink_mhz" && allows "$uplink_mhz"; then scan=$uplink_mhz; fi
else
    allows "$mhz" || fail "group frequency $mhz MHz unavailable or restricted on phy$phy"
    frequencies=$mhz
    scan=$mhz
fi
if test -n "$uplink_mhz" && test "$mhz" != "$uplink_mhz" && test "$control" != heartbeat; then
    fail "cross-channel operation requires a heartbeat on the original WLAN connection"
fi
original_wlan_ifindex=$(cat /sys/class/net/wlan0/ifindex)
# Only admit addresses outside every existing connected/subnet or host route.
# A default via a router is expected before the group has its own host route.
available_ip() {
    address=$1
    printf '%s\n' "$address" | awk -F. '
      NF == 4 {
          for (i=1; i<=4; i++)
              if ($i !~ /^(0|[1-9][0-9]*)$/ || $i > 255) exit 1
          valid=($1==10 || ($1==172 && $2>=16 && $2<=31) || ($1==192 && $2==168))
      }
      END { if (!valid) exit 1 }' || return 1
    routes=$(timeout 2 ip -4 route show table all match "$address/32") || return 1
    if printf '%s\n' "$routes" | awk 'NF && $1 != "default" { found=1 } END { exit !found }'; then
        return 1
    fi
    defaults=$(timeout 2 ip -4 route show default) || return 1
    if printf '%s\n' "$defaults" | awk -v address="$address" '
        { for (i=1; i<NF; i++) if ($i=="via" && $(i+1)==address) found=1 }
        END { exit !found }'; then
        return 1
    fi
    # With no uplink there may be no route at all. The all-tables check
    # above still excludes every non-default route, including local hosts.
    if test "$control" = standalone && test -z "$defaults" && test -z "$routes"; then
        return 0
    fi
    lookup=$(timeout 2 ip -4 route get "$address") || return 1
    case "$(printf '%s\n' "$lookup" | head -1)" in *" via "*) ;; *) return 1;; esac
}
no_secondary() {
    test ! -e /sys/class/net/p2p0 &&
        test "$(timeout 2 iw dev | awk '$1=="Interface"{print $2}')" = wlan0
}
private_run_directory=/var/run/peer-connection-kindle-group
# Check recovery prerequisites even on the first preflight with no directory.
command -v flock >/dev/null || fail "flock unavailable"
stat -Lc '%d:%i' "/proc/$$/cwd" >/dev/null || fail "stat -Lc unavailable"
# Parse data only. A live owner or a different interface always wins.
start_tick() { sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null | awk '{print $20}'; }
record_child() {
    stamp=$(start_tick "$1")
    if test -n "$stamp"; then printf '%s %s\n' "$1" "$stamp" >> "$private_run_directory/children"; fi
}
owner_tick=$(start_tick "$$")
test -n "$owner_tick" || fail "cannot identify supervisor"
lease_phase=reserved
save_lease() {
    printf '%s %s %s %s %s %s %s %s\n' "$$" "$original_wlan_ifindex" "$phy" "$owner" \
        "${created_p2p_ifindex:-0}" "${assigned_ipv4:--}" "$owner_tick" "$lease_phase" > "$private_run_directory/lease.tmp"
    mv "$private_run_directory/lease.tmp" "$private_run_directory/lease"
}
lock_group() {
    dir=$private_run_directory
    flock -n 9 || fail "group recovery in progress"
    test ! -L "$dir" && test "$(stat -c '%u:%a' "$dir")" = "$(id -u):700" || fail "unsafe group directory"
    held=$(stat -Lc '%d:%i' "/proc/$$/fd/9") || fail "group descriptor unavailable"
    test "$held" = "$(stat -c '%d:%i' "$dir")" || fail "group directory changed"
}
initialize_group() {
    lock_group
    test ! -e "$dir/lease" || fail "group already initialized"
    save_lease
}
recover_group() {
    lock_group
    # An interrupted initial write cannot have touched the radio yet.
    if test ! -e "$dir/lease" && test ! -L "$dir/lease"; then
        test ! -e /sys/class/net/p2p0 || fail "group ownership unknown"
        rm -f "$dir/lease.tmp"
        rmdir "$dir" || fail "unknown group resources"
        return
    fi
    test -f "$dir/lease" && test ! -L "$dir/lease" || fail "group ownership unknown"
    read -r pid primary saved_phy saved_owner secondary lease stamp phase < "$dir/lease" || fail "invalid lease"
    case "$pid" in ''|0|*[!0-9]*) fail "invalid owner";; esac
    if test -d "/proc/$pid"; then
        live_tick=$(start_tick "$pid")
        # Old six-field ledgers have no start tick. Never retire a possibly live owner.
        test -n "$stamp" && test -n "$live_tick" && test "$stamp" != "$live_tick" || fail "another group owns the radio"
    fi
    if test -e /sys/class/net/p2p0; then
        test "$primary" = "$original_wlan_ifindex" && test "$saved_phy" = "$phy" ||
            fail "primary interface ownership changed"
        observed=$(cat /sys/class/net/p2p0/ifindex) || fail "secondary index unavailable"
        if test "$phase" = creating && test "$secondary" = 0 && test "$lease" = -; then
            test "$observed" != "$primary" && test "$(cat /sys/class/net/p2p0/phy80211/index)" = "$saved_phy" ||
                fail "foreign secondary radio"
            secondary=$observed
        fi
        test "$secondary" != 0 && test "$secondary" = "$observed" || fail "secondary interface ownership changed"
    fi
    if test -f "$dir/children"; then
        while read -r child stamp; do
            case "$child" in ''|0|1|*[!0-9]*) fail "invalid lease child";; esac
            if test -n "$stamp" && test "$(start_tick "$child")" = "$stamp"; then
                kill "$child" 2>/dev/null || :
                usleep 50000
                if test "$(start_tick "$child")" = "$stamp"; then kill -KILL "$child" 2>/dev/null || :; fi
            fi
        done < "$dir/children"
    fi
    if test -e /sys/class/net/p2p0; then
        if test "$lease" != -; then
            timeout 2 ip route del "$saved_owner/32" dev p2p0 src "$lease" >/dev/null 2>&1 || :
            timeout 2 ip addr del "$lease/32" dev p2p0 >/dev/null 2>&1 || :
        fi
        addresses=$(timeout 2 ip -4 addr show dev p2p0) || fail "cannot check group addresses"
        routes=$(timeout 2 ip -4 route show dev p2p0) || fail "cannot check group routes"
        test -z "$routes" && test -z "$(printf '%s\n' "$addresses" | awk '/inet /')" &&
            test "$secondary" = "$(cat /sys/class/net/p2p0/ifindex)" || fail "secondary interface in use"
        timeout 3 iwpriv wlan0 set_p2p_mode 0 0 >/dev/null || fail "cannot retire stale group"
        test ! -e /sys/class/net/p2p0 || fail "secondary interface remains"
    fi
    for item in ctrl/p2p0 conf offer offer.tmp dhcp.sh events changed stop-radio control children lease.tmp; do
        rm -f "$dir/$item"
    done
    if test -d "$dir/ctrl"; then rmdir "$dir/ctrl"; fi
    rm -f "$dir/lease"
    rmdir "$dir"
}
if test -d "$private_run_directory"; then recover_group 9< "$private_run_directory"; fi
available_ip "$owner" || fail "group owner address overlaps an existing local route"
no_secondary || fail "secondary radio already in use"
if test "$mode" = preflight; then exit 0; fi
# The calling application supplies two lines through a pipe or private file.
test ! -t 0 || fail "provide SSID and password on private stdin"
unset ssid password psk
IFS= read -r ssid && IFS= read -r password || fail "expected group SSID and password"
case "$ssid" in DIRECT-*) ;; *) fail "expected a Wi-Fi Direct group SSID";; esac
test "${#ssid}" -le 32 || fail "invalid SSID length"
case "$ssid" in *[![:print:]]*) fail "unsupported SSID characters";; esac
case "$password" in *[![:print:]]*|*'"'*|*'\'*) fail "unsupported group password characters";; esac
if test "${#password}" = 64; then
    case "$password" in *[!0-9a-fA-F]*) fail "invalid hex PSK";; esac
    psk="$password"
else
    test "${#password}" -ge 8 && test "${#password}" -le 63 || fail "invalid group password length"
    psk=\"$password\"
fi
unset password
ssid_hex=$(printf '%s' "$ssid" | od -An -tx1 | tr -d ' \n')
mkdir -m 700 "$private_run_directory" || fail "another group owns the radio or its recovery directory"
initialize_group 9< "$private_run_directory"
# The lease ledger holds this generation's interface indices, assigned address,
# host route, child shell jobs, and exclusively created private run directory.
# The dedicated ioctl creates a secondary role through the stock driver.
created_p2p_ifindex= assigned_ipv4= installed_host_route= stopping=0 published=0
supp= dhcp= service= watchdog= events= reader= radio=
same_role() {
    test -n "$created_p2p_ifindex" &&
        test "$(cat /sys/class/net/p2p0/ifindex 2>/dev/null)" = "$created_p2p_ifindex"
}
same_primary() {
    test "$(cat /sys/class/net/wlan0/ifindex 2>/dev/null)" = "$original_wlan_ifindex" &&
        test "$(cat /sys/class/net/wlan0/phy80211/index 2>/dev/null)" = "$phy"
}
child_is_running() {
    # A pipeline runs jobs in a subshell with an empty job table on BusyBox ash.
    for job in $(jobs -p); do
        if test "$job" = "$1"; then return 0; fi
    done
    return 1
}
stop_child() {
    pid=$1
    test -n "$pid" || return 0
    if child_is_running "$pid"; then
        kill "$pid" 2>/dev/null || :
        for tick in 1 2 3 4; do
            child_is_running "$pid" || break
            usleep 50000
        done
        if child_is_running "$pid"; then kill -KILL "$pid" 2>/dev/null || :; fi
    fi
    wait "$pid" 2>/dev/null || :
}
cleanup() {
    set +e
    failed=0
    if test -n "$radio"; then touch "$private_run_directory/stop-radio"; wait "$radio"; fi
    for child in "$watchdog" "$events" "$reader" "$service" "$dhcp"; do stop_child "$child"; done
    if same_role; then
        if test -n "$installed_host_route"; then
            timeout 2 ip route del "$owner/32" dev p2p0 src "$assigned_ipv4" || failed=1
        fi
        if test -n "$assigned_ipv4"; then
            timeout 2 ip addr del "$assigned_ipv4/32" dev p2p0 || failed=1
        fi
    fi
    stop_child "$supp"
    if same_role; then
        if test -z "$(timeout 2 ip -4 addr show dev p2p0 | awk '/inet /')" &&
           test -z "$(timeout 2 ip -4 route show dev p2p0)"; then
            if same_primary; then
                timeout 3 iwpriv wlan0 set_p2p_mode 0 0 >/dev/null || failed=1
            else
                timeout 3 iw dev p2p0 del >/dev/null || failed=1
            fi
        fi
        same_role && failed=1
    fi
    rm -f "$private_run_directory/ctrl/p2p0" "$private_run_directory/conf" "$private_run_directory/offer" "$private_run_directory/offer.tmp" "$private_run_directory/dhcp.sh" "$private_run_directory/events" \
        "$private_run_directory/changed" "$private_run_directory/stop-radio" "$private_run_directory/control"
    if test -d "$private_run_directory/ctrl"; then rmdir "$private_run_directory/ctrl" || failed=1; fi
    if ! same_role; then
        rm -f "$private_run_directory/lease" "$private_run_directory/lease.tmp" "$private_run_directory/children"
        rmdir "$private_run_directory" || failed=1
    fi
    test "$failed" = 0
}
finish() {
    status=$?
    if test "$published" = 1; then printf 'lost\n' || :; fi
    cleanup || status=1
    if test "$status" = 0 && test "$(station)" != "$base"; then status=1; fi
    exit "$status"
}
trap finish EXIT
trap 'stopping=1' HUP INT TERM PIPE
mkfifo "$private_run_directory/events"
iw event > "$private_run_directory/events" 2>/dev/null & events=$!
record_child "$events"
(
    while IFS= read -r event; do
        case "$event" in
            wlan0\ *disconnected*|wlan0\ *deauth*|wlan0\ *disassoc*|wlan0\ *roam*|wlan0\ *": connected to "*)
                touch "$private_run_directory/changed"; break;;
        esac
    done
) < "$private_run_directory/events" >/dev/null 2>&1 & reader=$!
record_child "$reader"
if test "$control" = heartbeat || test "$mode" = lease; then
    # A private startup and control pipe is also the parent-death detector.
    # Lease-only does not acknowledge internal pulses on stdout.
    IFS= read -r -t 3 pulse && test "$pulse" = beat || fail "initial heartbeat missing"
    if test "$mode" = legacy; then echo beat; fi
    exec 3<&0
    exec 4>&1
    if test "$mode" = lease; then exec 4>/dev/null; fi
    (
        while IFS= read -r -t 3 pulse; do
            case "$pulse" in
                beat) if test "$mode" = legacy; then echo beat >&4 || break; fi;;
                close) if test "$mode" = lease; then echo close > "$private_run_directory/control"; exit; fi; break;;
                *) break;;
            esac
        done
        echo lost > "$private_run_directory/control"
    ) <&3 >/dev/null &
    watchdog=$!
    record_child "$watchdog"
    exec 3<&-
    exec 4>&-
fi
exec </dev/null
check_control() {
    if test -s "$private_run_directory/control"; then
        case "$(cat "$private_run_directory/control")" in close) exit 0;; *) fail "original WLAN heartbeat ended";; esac
    fi
}
guard() {
    test "$stopping" = 0 || fail "supervisor interrupted"
    check_control
    test ! -e "$private_run_directory/changed" && kill -0 "$events" "$reader" 2>/dev/null &&
        test "$(station)" = "$base" || fail "original WLAN changed or its monitor stopped"
    if test -n "$watchdog" && ! kill -0 "$watchdog" 2>/dev/null; then
        check_control
        fail "heartbeat monitor stopped"
    fi
    if test -n "$radio"; then kill -0 "$radio" 2>/dev/null || fail "group-channel worker stopped"; fi
}
guard
no_secondary || fail "secondary radio already in use"
lease_phase=creating
save_lease
timeout 3 iwpriv wlan0 set_p2p_mode 1 0 >/dev/null || fail "mode 0 unavailable"
for step in 1 2 3; do
    if test -r /sys/class/net/p2p0/ifindex; then break; fi
    sleep 1
done
created=$(cat /sys/class/net/p2p0/ifindex) || fail "no separate group interface"
test "$created" != "$original_wlan_ifindex" || fail "no separate group interface"
created_p2p_ifindex=$created
lease_phase=owned
save_lease
guard
mkdir "$private_run_directory/ctrl"
{
    printf 'ctrl_interface=%s/ctrl\nupdate_config=0\nfreq_list=%s\nnetwork={\n' "$private_run_directory" "$frequencies"
    printf 'ssid=%s\npsk=%s\nkey_mgmt=WPA-PSK\nscan_freq=%s\nfreq_list=%s\n}\n' "$ssid_hex" "$psk" "$scan" "$frequencies"
} > "$private_run_directory/conf"
unset psk
wpa_supplicant -D nl80211 -i p2p0 -c "$private_run_directory/conf" </dev/null >/dev/null 2>&1 & supp=$!
record_child "$supp"
associated() {
    test -S "$private_run_directory/ctrl/p2p0" || return 1
    # The control socket appears after the dedicated supplicant loads its file.
    if test -e "$private_run_directory/conf"; then rm -f "$private_run_directory/conf" || return 1; fi
    group_status=$(timeout 2 wpa_cli -p "$private_run_directory/ctrl" -i p2p0 status) || return 1
    printf '%s\n' "$group_status" | grep -qx 'wpa_state=COMPLETED' &&
        test "$(printf '%s\n' "$group_status" | sed -n 's/^ssid=//p')" = "$ssid" &&
        observed=$(link p2p0 | frequency) && test -n "$observed" && allows "$observed" &&
        { test "$mhz" = auto || test "$observed" = "$mhz"; }
}
remaining=180
while ! associated; do
    guard; same_role && kill -0 "$supp" && test "$remaining" -gt 0 || fail "group unavailable on $mhz MHz"
    if test "$mhz" = auto && test "$scan" != "$frequencies" && test "$remaining" -le 164 && test -S "$private_run_directory/ctrl/p2p0"; then
        # Network 0 is the only network in this private, nonpersistent supplicant.
        scan=$frequencies
        timeout 2 wpa_cli -p "$private_run_directory/ctrl" -i p2p0 set_network 0 scan_freq "$scan" | grep -qx OK &&
            timeout 2 wpa_cli -p "$private_run_directory/ctrl" -i p2p0 reassociate | grep -qx OK || fail "group frequency search failed"
    fi
    remaining=$((remaining-1)); usleep 250000
done
mhz=$observed
if test -n "$uplink_mhz" && test "$mhz" != "$uplink_mhz"; then
    # This firmware stops delivering group traffic after joining across channels.
    # A passive scan confined to the group's channel gives p2p0 airtime during
    # this explicit foreground lease. The same-channel path needs no scans.
    (
        last_rx=
        while test ! -e "$private_run_directory/stop-radio" && test ! -e "$private_run_directory/changed" && same_role; do
            rx=$(cat /sys/class/net/p2p0/statistics/rx_bytes) || exit 1
            if test -z "$last_rx" || test "$rx" = "$last_rx"; then
                timeout 2 iw dev p2p0 scan freq "$mhz" passive >/dev/null || exit 1
            fi
            last_rx=$rx
            usleep 250000
        done
    ) </dev/null >/dev/null 2>&1 & radio=$!
    record_child "$radio"
fi
cat > "$private_run_directory/dhcp.sh" <<'HOOK'
#!/bin/sh
case "$1" in bound|renew) ;; *) exit 0;; esac
test "$interface" = p2p0 || exit 1
printf '%s\n' "$ip" > "$GROUP_DIR/offer.tmp" && mv "$GROUP_DIR/offer.tmp" "$GROUP_DIR/offer"
HOOK
chmod 700 "$private_run_directory/dhcp.sh"
GROUP_DIR="$private_run_directory" udhcpc -f -q -n -i p2p0 -t 3 -T 2 -s "$private_run_directory/dhcp.sh" </dev/null >/dev/null 2>&1 & dhcp=$!
record_child "$dhcp"
remaining=60
while test ! -f "$private_run_directory/offer"; do
    guard; associated && test "$remaining" -gt 0 || fail "group DHCP unavailable"
    if ! kill -0 "$dhcp" 2>/dev/null; then
        test -f "$private_run_directory/offer" || fail "group DHCP exited without an address"
        break
    fi
    remaining=$((remaining-1)); usleep 250000
done
wait "$dhcp"; dhcp=
lease=$(cat "$private_run_directory/offer")
guard; associated || fail "group lost before binding"
test "$lease" != "$owner" || fail "DHCP returned the owner address"
available_ip "$lease" && available_ip "$owner" || fail "group address overlaps an existing local route"
assigned_ipv4=$lease
save_lease
timeout 2 ip addr add "$lease/32" dev p2p0
timeout 2 ip route add "$owner/32" dev p2p0 src "$assigned_ipv4"
installed_host_route=1
guard
if test "$mode" = lease; then
    published=1
    printf 'ready %s %s %s %s %s\n' "$generation" "$original_wlan_ifindex" "$created_p2p_ifindex" "$assigned_ipv4" "$mhz"
    while :; do
        guard
        same_role && kill -0 "$supp" 2>/dev/null && associated || fail "group interface or association changed"
        test "$observed" = "$mhz" || fail "group frequency changed"
        assigned=$(timeout 2 ip -4 addr show dev p2p0) || fail "group address unavailable"
        printf '%s\n' "$assigned" | awk -v expected="$assigned_ipv4/32" '$1 == "inet" && $2 == expected { found=1 } END { exit !found }' ||
            fail "group address changed"
        bound=$(timeout 2 ip -4 route get "$owner" from "$assigned_ipv4") || fail "group route unavailable"
        case "$(printf '%s\n' "$bound" | head -1)" in *" dev p2p0 "*) ;; *) fail "group route changed";; esac
        usleep 250000
    done
fi
echo "kindle-group: p2p0 ifindex=$created_p2p_ifindex source=$assigned_ipv4 owner=$owner frequency=$mhz" >&2
"$daemon" --profile kindle --interface "$assigned_ipv4" </dev/null & service=$!
record_child "$service"
while kill -0 "$service" 2>/dev/null; do
    guard; same_role && associated || fail "group interface or association changed"
    sleep 1
done
wait "$service"; service=
