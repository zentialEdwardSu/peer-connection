# M1.2-C4-A device acceptance

> Historical procedure for `e8135d6`. The diagnostic tools used here have been retired. See the [transfer demo](../demo/README.md) for the current workflow.

> Set the [archived diagnostic names](ble-m11.md#archived-diagnostic-names) in PowerShell before running these commands.

Use devices on the same IPv4 LAN for first BLE pairing. Windows advertises as Peripheral. Kindle scans as Central. Android supports either role through its debug Activity. Use a separate acceptance state on desktop or Kindle, or stop the ordinary daemon before opening its existing state. On Android stop any demo host using the same app-private state.

Pair accepts one six-digit invitation on each endpoint. Enter the same fresh invitation privately on the intended devices. Start the Peripheral first and wait for `advertising=Ready mode=pair network=lan`. The Central gets the TCP endpoint and remote identity from the encrypted BLE offer. Both endpoints should report `pair=complete exporter_proof=true pins_confirmed=true` and `result=pass`. Check the TCP carrier, confirmed BLE stop, bidirectional RPC, Pipe SHA-256 and FIN, and matching handoff and transcript prefixes. Use the public PeerIds from the result for the subsequent `resume` run. Resume uses the new stored PSK and takes no invitation or provisioning step.

## Windows Peripheral and Android Central

Run these commands in PowerShell 7 and set the public paths and addresses for your setup.

```powershell
$root = (Resolve-Path '.\target\ble-c4a').Path
$win = Join-Path $root 'peer-connectiond.exe'
$dll = Join-Path $root $diagnosticDll
$state = 'C:\path\to\acceptance-state'
$winIp = '192.168.1.10'
$androidIp = '192.168.1.20'
$serial = '<Android ADB serial>'
$pkg = $diagnosticId
$activity = "$pkg/.BleEchoDiagnosticActivity"
$common = @('--network','lan','--role','peripheral','--state-dir',$state,'--interface',$winIp,'--prefix','24','--port','18080','--dll',$dll,'--mib','8')

# Install the Debug APK for the device acceptance run.
adb -s $serial install -r "$root\wifi-direct-demo-debug.apk"

# Windows, first. Pipe the invitation privately into the daemon.
$code = Read-Host -MaskInput 'First BLE invitation'
try { $code | & $win ble-handoff --mode pair @common } finally { Remove-Variable code }

# Android, in a separate terminal after Windows starts advertising.
$code = Read-Host -MaskInput 'Same first BLE invitation'
try {
    $code | adb -s $serial shell -T "run-as $pkg sh -c 'umask 077; mkdir -p no_backup && test ! -e no_backup/c4_pair_code.tmp && test ! -L no_backup/c4_pair_code.tmp && cat > no_backup/c4_pair_code.tmp'"
} finally { Remove-Variable code }
adb -s $serial shell am start -S -n $activity --es protocol ble-handoff --es handoff_mode pair --es role central --es interface $androidIp --ei mib 8 --ez auto_start true
```

The Android Activity requires `android.permission.DUMP` and the authorized ADB shell. Grant the requested BLE permissions for the selected role. The Activity consumes and removes `no_backup/c4_pair_code.tmp` as part of its operation. The stage and result lines are available in the Activity and through `adb -s $serial logcat -s PeerBleEcho:I`.

After both Pair runs pass, set `$winId` and `$androidId` to the public PeerIds from their results. Run Windows first and start Android after advertising readiness.

```powershell
& $win ble-handoff --mode resume @common --peer $androidId
adb -s $serial shell am start -S -n $activity --es protocol ble-handoff --es handoff_mode resume --es role central --es peer_id $winId --es interface $androidIp --ei mib 8 --ez auto_start true
```

## Android Peripheral and Kindle Central

Use the Android staging command above with the same invitation you will provide on the Kindle. Launch Android as Peripheral.

```powershell
adb -s $serial shell am start -S -n $activity --es protocol ble-handoff --es handoff_mode pair --es role peripheral --es interface $androidIp --ei port 18080 --ei mib 8 --ez auto_start true
```

In a private shell on the Kindle, substitute the daemon and the existing confirmed-stop BLE helper paths. Use a private process pipe and wait for Android advertising readiness before starting Pair.

```sh
DAEMON=/mnt/us/peer-connection/peer-connectiond
HELPER=/mnt/us/peer-connection/peer-kindle-ble-helper
STATE=/pdata/peer-connection-c4a
KINDLE_IP=192.168.1.30

stty -echo
IFS= read -r invite
stty echo
printf '\n'
printf '%s\n' "$invite" | "$DAEMON" ble-handoff --mode pair --network lan --role central \
  --state-dir "$STATE" --interface "$KINDLE_IP" --prefix 24 --helper "$HELPER" --mib 8
unset invite
```

For the next run, launch the Android command with `--es handoff_mode resume --es peer_id KINDLE_PUBLIC_PEER_ID` in place of `--es handoff_mode pair`. On the Kindle run the following with Android's public PeerId.

```sh
"$DAEMON" ble-handoff --mode resume --network lan --role central \
  --state-dir "$STATE" --interface "$KINDLE_IP" --prefix 24 --helper "$HELPER" \
  --peer "$ANDROID_PUBLIC_PEER_ID" --mib 8
```

## Recovering an interrupted Pair

Treat `pair=incomplete`, an error, or a disconnect before both success lines as an interrupted run. Each local database writes its pin and wrapped PSK atomically. The two databases have independent commit points, so either device can retain its local pin after the session fails. Keep both state directories and identify the intended public PeerIds before making changes. Explicitly remove any pins from the interrupted operation on their respective devices. Use `peerctl --state-dir STATE unpair PEER_ID` against the daemon on Windows or Kindle. Use the Android debug Activity with `--es handoff_mode revoke --es role central --es peer_id PEER_ID --es interface IPV4`. Close the daemon or demo host again and retry Pair with a fresh invitation after both stores are clear for those peers.

## Cleaning up a staged Android invitation

For an explicit `pair` launch, the debug Activity discards its staged `no_backup/c4_pair_code.tmp` if options are invalid or permission is denied. The older `lan_pair` mode uses its own `c3_pair_code.tmp`. A process kill, an unrecognized mode, or a file error can still leave an invitation behind.

Before removing a leftover C4 file, confirm that the attempt has ended, that no other Pair attempt is active on the same device and app, and that no one has staged an invitation for a later run. If you cannot confirm all three conditions, leave the file in place. With those conditions met, remove only that file using the same ADB serial and debug package used to stage the invitation.

```powershell
adb -s $serial shell run-as $pkg rm -f no_backup/c4_pair_code.tmp
```

Stage a fresh invitation only after the command succeeds.

## Kindle supervised lease against a prepared GO

Use a Kindle Scribe 2024 with the supported 5.20.3 firmware and an associated original WLAN. Prepare the GO independently and optionally run a TCP listener on the GO address for the probe. The example uses Bash on the operator workstation and the existing WLAN SSH connection. Enter the SSID and passphrase or 64-digit hexadecimal PSK at the prompts.

```bash
read -r -p 'GO SSID: ' group_ssid
read -r -s -p 'GO passphrase or hex PSK: ' group_psk
printf '\n'
printf '%s\n' "$group_ssid" "$group_psk" |
  ssh -T "$KINDLE_WLAN_SSH" '/mnt/us/peer-connection/peer-connectiond kindle-lease-test 192.168.49.1 --frequency same --probe-port 18080'
unset group_ssid group_psk
```

Omit `--probe-port` for acquisition and close only. Expect `source_ip=… frequency_mhz=… wlan0_preserved=true` after the verification and two idempotent close calls. Confirm that the original WLAN and SSH session stay up and that the owned `p2p0` and the GO host route disappear.

For a cross-channel run, select the GO's observed frequency and add `--heartbeat`. Keep the private stdin pipe open. Write `beat\n` after the two credential lines and keep exchanging one pulse and one `beat` acknowledgement at a time over the original WLAN SSH connection until the result. Losing the pipe or heartbeat terminates the lease. The daemon can also host on the supervised lease in its own process using `--profile kindle --kindle-group-owner 192.168.49.1` and the same stdin contract. Use `--kindle-group-frequency MHZ --kindle-group-heartbeat` for a cross-channel daemon run.
