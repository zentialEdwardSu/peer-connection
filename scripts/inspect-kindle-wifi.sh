#!/bin/sh
# Run from a root shell on the Kindle or pipe into sh -s over SSH.

printf '\n## Firmware and kernel\n'
uname -r
readlink /proc/1/exe 2>/dev/null
for version in /etc/version.txt /etc/prettyversion.txt; do
    if [ -r "$version" ]; then
        printf '%s\n' "$version"
        head -n 4 "$version"
    fi
done

printf '\n## Loaded modules and files\n'
[ ! -r /proc/modules ] ||
    awk '$1 ~ /^(wmt_chrdev_wifi|wlan_drv_gen4m|wmt_drv|cfg80211)$/ { print $1, $2, $3, $4, $5 }' /proc/modules
for module in wmt_chrdev_wifi wlan_drv_gen4m; do
    for field in version srcversion initstate; do
        attribute="/sys/module/$module/$field"
        if [ -r "$attribute" ]; then
            printf '%s ' "$attribute"
            cat "$attribute"
        fi
    done
    if command -v modinfo >/dev/null 2>&1; then
        modinfo "$module" 2>/dev/null |
            awk '/^(filename|name|version|srcversion|vermagic|depends):/'
    fi
done
for directory in /lib/modules /usr/lib/modules; do
    if [ -d "$directory" ]; then
        find "$directory" -type f \( -name 'wmt_chrdev_wifi.ko*' -o -name 'wlan_drv_gen4m.ko*' \) \
            -exec sha256sum '{}' \;
    fi
done

printf '\n## Driver symbols\n'
if [ -r /proc/kallsyms ]; then
    awk '$4 ~ /^\[(wmt_chrdev_wifi|wlan_drv_gen4m)\]$/ &&
        $3 ~ /(register_set_p2p_mode_handler|[Pp]2[Pp].*[Mm]ode|[Pp]2[Pp].*[Rr]egister|[Aa]dd[Vv]irtual[Ii]ntf|wlanRegisterP2P)/ {
        print $2, $3, $4
    }' /proc/kallsyms
fi

printf '\n## Net devices and control sockets\n'
[ ! -d /sys/class/net ] || ls /sys/class/net
if command -v iw >/dev/null 2>&1; then
    iw dev | awk '$1 ~ /^(Interface|type)$/ { print }'
fi
if command -v wpa_supplicant >/dev/null 2>&1; then
    wpa_supplicant -v 2>/dev/null | awk 'NR == 1 { print }'
fi
if [ -c /dev/wmtWifi ]; then
    ls -l /dev/wmtWifi
fi
[ ! -r /proc/net/unix ] ||
    awk 'NF >= 8 && $8 ~ /\/(wpa_supplicant|hostapd|wifid)(\/|$)/ { print $8 }' /proc/net/unix

printf '\n## Wi-Fi service definitions\n'
for directory in /etc/init /etc/upstart /etc/init.d /etc/systemd/system /lib/systemd/system; do
    if [ -d "$directory" ]; then
        find "$directory" \( -iname '*wmt*' -o -iname '*wlan*' -o -iname '*wifi*' -o -iname '*supplicant*' \) -print
    fi
done
