# Invoked by peer-connectiond kindle-group on the Scribe 2024.
set -eu
set -f
umask 077
export LC_ALL=C
daemon=$1 owner=$2 mhz=$3
fail() { echo "kindle-group: $*" >&2; exit 1; }
link() { timeout 2 iw dev "$1" link; }
frequency() { awk '/^[[:space:]]*freq:/{print $2}'; }
station() {
    link wlan0 | awk '/^Connected to /{print $3} /^[[:space:]]*(SSID|freq):/{print}'
    cat /sys/class/net/wlan0/ifindex /sys/class/net/wlan0/carrier
    ip -4 addr show dev wlan0 | awk '/inet /{print $2}'
    ip -4 route show default
}
test "$(cat /sys/module/wlan_drv_gen4m/srcversion)" = 533BB7E5866E52F63B9ACCB &&
    test "$(cat /sys/module/wmt_chrdev_wifi/srcversion)" = ED7CC50C45AD8ACC036F7E3 &&
    grep -q 'com.lab126.eink.pisco.os' /etc/version.txt &&
    grep -q '5\.20\.3\([^0-9.]\|$\)' /etc/prettyversion.txt || fail "unverified Scribe firmware"
base=$(station)
uplink_mhz=$(printf '%s\n' "$base" | frequency)
test -n "$uplink_mhz" || fail "original WLAN frequency unavailable"
if test "$mhz" = same; then mhz=$uplink_mhz; fi
phy=$(cat /sys/class/net/wlan0/phy80211/index) || fail "original WLAN PHY unavailable"
channels=$(timeout 3 iw phy "phy$phy" info) || fail "cannot read WLAN channel table"
eligible=$(printf '%s\n' "$channels" | awk '
    $1 == "*" && $3 == "MHz" &&
        (($2 >= 2412 && $2 <= 2472) || ($2 >= 5000 && $2 < 5925)) &&
        tolower($0) !~ /disabled|no ir|radar|passive scan/ { print $2 }' | xargs)
allows() { case " $eligible " in *" $1 "*) return 0;; *) return 1;; esac; }
test -n "$eligible" || fail "no eligible group frequency on phy$phy"
if test "$mhz" = auto; then
    frequencies=$eligible
    scan=$eligible
    if allows "$uplink_mhz"; then scan=$uplink_mhz; fi
else
    allows "$mhz" || fail "group frequency $mhz MHz unavailable or restricted on phy$phy"
    frequencies=$mhz
    scan=$mhz
fi
if test "$mhz" != "$uplink_mhz" && test "$4" != heartbeat; then
    fail "cross-channel operation requires a heartbeat on the original SSH connection"
fi
test "$(cat /sys/class/net/wlan0/carrier)" = 1 || fail "original WLAN unavailable"
primary_index=$(cat /sys/class/net/wlan0/ifindex)
case "$(ip -4 route get "$owner" | head -1)" in
    *" via "*) ;;
    *) fail "group owner address overlaps an existing local route";;
esac
# The calling application supplies two lines through a pipe or private file.
test ! -t 0 || fail "provide SSID and password on private stdin"
IFS= read -r ssid && IFS= read -r password || fail "expected group SSID and password"
case "$ssid" in DIRECT-*) ;; *) fail "expected a Wi-Fi Direct group SSID";; esac
test "${#ssid}" -le 32 || fail "invalid SSID length"
case "$password" in *[!A-Za-z0-9_-]*) fail "unsupported group password characters";; esac
test "${#password}" -ge 8 && test "${#password}" -le 63 || fail "invalid group password length"
ssid_hex=$(printf '%s' "$ssid" | od -An -tx1 | tr -d ' \n')
d=/var/run/peer-connection-kindle-group
mkdir "$d" || fail "another group owns the radio or its recovery directory"
idx= supp= dhcp= service= addr= route= watchdog= events= reader= radio=
same_role() {
    test -n "$idx" && test "$(cat /sys/class/net/p2p0/ifindex 2>/dev/null)" = "$idx" &&
        test "$(cat /sys/class/net/wlan0/ifindex)" = "$primary_index"
}
cleanup() {
    set +e
    # Let the bounded scan finish before releasing its interface.
    if test -n "$radio"; then touch "$d/stop-radio"; wait "$radio"; fi
    for pid in "$watchdog" "$reader" "$events" "$service" "$dhcp"; do
        if test -n "$pid"; then kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; fi
    done
    if same_role; then
        if test -n "$route"; then ip route del "$owner/32" dev p2p0 src "$addr"; fi
        if test -n "$addr"; then ip addr del "$addr/32" dev p2p0; fi
    fi
    if test -n "$supp"; then kill "$supp" 2>/dev/null; wait "$supp" 2>/dev/null; fi
    if same_role; then
        if test -z "$(ip -4 addr show dev p2p0 | awk '/inet /')" &&
           test -z "$(ip -4 route show dev p2p0)"; then
            timeout 3 iwpriv wlan0 set_p2p_mode 0 0 >/dev/null
        fi
    fi
    rm -f "$d/ctrl/p2p0" "$d/conf" "$d/offer" "$d/offer.tmp" "$d/dhcp.sh" "$d/events" "$d/changed" "$d/stop-radio"
    if test -d "$d/ctrl"; then rmdir "$d/ctrl"; fi
    rmdir "$d"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkfifo "$d/events"
iw event > "$d/events" 2>/dev/null & events=$!
(
    while IFS= read -r event; do
        case "$event" in
            wlan0\ *disconnected*|wlan0\ *deauth*|wlan0\ *disassoc*|wlan0\ *roam*|wlan0\ *": connected to "*)
                touch "$d/changed"; break;;
        esac
    done
) < "$d/events" & reader=$!
if test "$4" = heartbeat; then
    # The caller sends one pulse on the original SSH connection and waits for
    # its acknowledgement before sending another. BusyBox ash supports read -t.
    IFS= read -r -t 3 pulse && test "$pulse" = beat || fail "initial SSH heartbeat missing"
    echo beat
    supervisor=$$
    exec 3<&0
    (
        while IFS= read -r -t 3 pulse && test "$pulse" = beat; do echo beat || break; done
        kill -TERM "$supervisor"
    ) <&3 &
    watchdog=$!
    exec 3<&-
fi
guard() {
    test ! -e "$d/changed" && kill -0 "$events" "$reader" 2>/dev/null &&
        test "$(station)" = "$base" || fail "original WLAN changed or its monitor stopped"
    if test -n "$watchdog"; then kill -0 "$watchdog" 2>/dev/null || fail "SSH heartbeat ended"; fi
    if test -n "$radio"; then kill -0 "$radio" 2>/dev/null || fail "group-channel worker stopped"; fi
}
guard
test "$(iw dev | awk '$1=="Interface"{print $2}')" = wlan0 || fail "secondary radio already in use"
timeout 3 iwpriv wlan0 set_p2p_mode 1 0 >/dev/null || fail "mode 0 unavailable"
for step in 1 2 3; do
    if test -r /sys/class/net/p2p0/ifindex; then break; fi
    guard; sleep 1
done
idx=$(cat /sys/class/net/p2p0/ifindex)
test "$idx" != "$primary_index" || fail "no separate group interface"
guard
mkdir "$d/ctrl"
{
    printf 'ctrl_interface=%s/ctrl\nupdate_config=0\nfreq_list=%s\nnetwork={\n' "$d" "$frequencies"
    printf 'ssid=%s\npsk="%s"\nkey_mgmt=WPA-PSK\nscan_freq=%s\nfreq_list=%s\n}\n' "$ssid_hex" "$password" "$scan" "$frequencies"
} > "$d/conf"
unset password
wpa_supplicant -D nl80211 -i p2p0 -c "$d/conf" </dev/null >/dev/null 2>&1 & supp=$!
associated() {
    test -S "$d/ctrl/p2p0" || return 1
    group_status=$(timeout 2 wpa_cli -p "$d/ctrl" -i p2p0 status) || return 1
    printf '%s\n' "$group_status" | grep -qx 'wpa_state=COMPLETED' &&
        test "$(printf '%s\n' "$group_status" | sed -n 's/^ssid=//p')" = "$ssid" &&
        observed=$(link p2p0 | frequency) && test -n "$observed" && allows "$observed" &&
        { test "$mhz" = auto || test "$observed" = "$mhz"; }
}
remaining=45
while ! associated; do
    guard; same_role && kill -0 "$supp" && test "$remaining" -gt 0 || fail "group unavailable on $mhz MHz"
    if test "$mhz" = auto && test "$scan" != "$frequencies" && test "$remaining" -le 41 && test -S "$d/ctrl/p2p0"; then
        # Network 0 is the only network in this private, nonpersistent supplicant.
        scan=$frequencies
        timeout 2 wpa_cli -p "$d/ctrl" -i p2p0 set_network 0 scan_freq "$scan" | grep -qx OK &&
            timeout 2 wpa_cli -p "$d/ctrl" -i p2p0 reassociate | grep -qx OK || fail "group frequency search failed"
    fi
    remaining=$((remaining-1)); sleep 1
done
mhz=$observed
if test "$mhz" != "$uplink_mhz"; then
    # This firmware stops delivering group traffic after joining across channels.
    # A passive scan confined to the group's channel gives p2p0 airtime during
    # this explicit foreground lease. The same-channel path needs no scans.
    (
        last_rx=
        while test ! -e "$d/stop-radio" && test ! -e "$d/changed" && same_role; do
            rx=$(cat /sys/class/net/p2p0/statistics/rx_bytes) || exit 1
            if test -z "$last_rx" || test "$rx" = "$last_rx"; then
                timeout 2 iw dev p2p0 scan freq "$mhz" passive >/dev/null || exit 1
            fi
            last_rx=$rx
            usleep 250000
        done
    ) </dev/null & radio=$!
fi
cat > "$d/dhcp.sh" <<'HOOK'
#!/bin/sh
case "$1" in bound|renew) ;; *) exit 0;; esac
test "$interface" = p2p0 || exit 1
printf '%s\n' "$ip" > "$GROUP_DIR/offer.tmp" && mv "$GROUP_DIR/offer.tmp" "$GROUP_DIR/offer"
HOOK
chmod 700 "$d/dhcp.sh"
GROUP_DIR="$d" udhcpc -f -q -n -i p2p0 -t 3 -T 2 -s "$d/dhcp.sh" </dev/null >/dev/null 2>&1 & dhcp=$!
remaining=15
while test ! -f "$d/offer"; do
    guard; associated && test "$remaining" -gt 0 || fail "group DHCP unavailable"
    if ! kill -0 "$dhcp" 2>/dev/null; then
        test -f "$d/offer" || fail "group DHCP exited without an address"
        break
    fi
    remaining=$((remaining-1)); sleep 1
done
wait "$dhcp"; dhcp=
lease=$(cat "$d/offer")
guard; associated || fail "group lost before binding"
test "$lease" != "$owner" || fail "DHCP returned the owner address"
case "$(ip -4 route get "$lease" | head -1)" in
    *" via "*) ;;
    *) fail "DHCP address overlaps an existing local route";;
esac
ip addr add "$lease/32" dev p2p0
addr=$lease
ip route add "$owner/32" dev p2p0 src "$addr"
route=1
echo "kindle-group: p2p0 ifindex=$idx source=$addr owner=$owner frequency=$mhz" >&2
"$daemon" --profile kindle --interface "$addr" </dev/null & service=$!
while kill -0 "$service" 2>/dev/null; do
    guard; same_role && associated || fail "group interface or association changed"
    sleep 1
done
wait "$service"; service=
