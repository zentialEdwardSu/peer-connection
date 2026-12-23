# M1.2-C3 LAN handoff

> Historical procedure for `e8135d6`. The diagnostic tools used here have been retired. See the [transfer demo](../demo/README.md) for the current workflow.

> Set the [archived diagnostic names](ble-m11.md#archived-diagnostic-names) in PowerShell before running these commands.

Use two devices with existing reciprocal V5 pins and IPv4 addresses on the same LAN. Stop the ordinary daemon or demo host before opening its state with C3. Use each device's existing paired store. Android uses the Wi-Fi Direct demo's app-private `no_backup/peer-v5-wifi-direct-demo` store and the SDK's Android Keystore alias.

`provision` arms a one-shot pinned TCP TLS exchange that derives the BLE PSK from the TLS exporter. Start the Peripheral first, wait for `provision=armed listening=…`, then start the Central against that address. Both ends should print `provision=complete`. On `provision=incomplete`, repeat provisioning on both ends.

`resume` uses the BLE PSK to authenticate the existing LAN listener. Start the Peripheral first. In the cold case wait for `advertising=Ready mode=resume` before starting the Central. For prewarm, start the Central as soon as the Peripheral prints `listening=…` so the two ends can establish the live session. Each endpoint finishes its local BLE stop before dialing or taking the V5 session into the handoff exchange. C3 arguments carry only public PeerIds and operational settings.

The debug Activity requires Android's `DUMP` permission. Launch it as the authorized ADB shell with `adb -s SERIAL shell am start -n "$diagnosticId/.BleEchoDiagnosticActivity" …`.

## Windows Peripheral and Android Central

Run from the repository in PowerShell. Replace the addresses, subnet prefix, paired state directory and public PeerIds. Use the same variable definitions in both PowerShell sessions.

```powershell
$win = '.\target\debug\peer-connectiond.exe'
$dll = (Resolve-Path ".\target\ble-c3\native\win32-x86-64\$diagnosticDll").Path
$state = 'C:\path\to\paired-state'
$winIp = '192.168.1.10'
$androidIp = '192.168.1.20'
$winId = '<Windows public PeerId, 64 hex digits>'
$androidId = '<Android public PeerId, 64 hex digits>'
$androidSerial = '<adb serial>'
$activity = "$diagnosticId/.BleEchoDiagnosticActivity"
$common = @('--network','lan','--role','peripheral','--state-dir',$state,'--interface',$winIp,'--prefix','24','--peer',$androidId,'--port','18080')

adb -s $androidSerial install -r .\bindings\android\wifi-direct-demo\build\outputs\apk\debug\wifi-direct-demo-debug.apk

# Windows, first
& $win ble-handoff --mode provision @common
# Android, in another terminal after provision=armed
adb -s $androidSerial shell am start -S -n $activity --es protocol ble-handoff --es handoff_mode provision --es role central --es peer_id $winId --es interface $androidIp --es host "${winIp}:18080" --ez auto_start true

# Windows, first
& $win ble-handoff --mode resume @common --dll $dll --mtu 247 --mib 8
# Android, in another terminal after advertising readiness
adb -s $androidSerial shell am start -S -n $activity --es protocol ble-handoff --es handoff_mode resume --es role central --es peer_id $winId --es interface $androidIp --ei mtu 247 --ei mib 8 --ez auto_start true
adb -s $androidSerial logcat -s PeerBleEcho:I
```

Windows resume uses the C3 DLL with the confirmed GATT stop export. Windows has the BLE Peripheral role. Either provisioning role is available without loading the DLL.

## Android Peripheral and Kindle Central

Deploy the ARMv7 daemon and the existing helper to executable paths on the Kindle. On the ADB host, set `$kindleId` to the Kindle's already-pinned public PeerId. Use the Android variables from the previous example.

```powershell
# Android, first
adb -s $androidSerial shell am start -S -n $activity --es protocol ble-handoff --es handoff_mode provision --es role peripheral --es peer_id $kindleId --es interface $androidIp --ei port 18080 --ez auto_start true

# Start this after both devices have finished provision and you are ready to resume
adb -s $androidSerial shell am start -S -n $activity --es protocol ble-handoff --es handoff_mode resume --es role peripheral --es peer_id $kindleId --es interface $androidIp --ei port 18080 --ei mtu 247 --ei mib 8 --ez auto_start true
```

On the Kindle shell, set `$ANDROID_PEER_ID` to the paired Android public PeerId. Adapt the interface and the two executable paths to the Kindle.

```sh
DAEMON=/mnt/us/peer-connection/peer-connectiond
HELPER=/mnt/us/peer-connection/peer-kindle-ble-helper
KINDLE_IP=192.168.1.30
ANDROID_IP=192.168.1.20
STATE=/pdata/peer-connection

# Run after Android reports provision=armed
"$DAEMON" ble-handoff --mode provision --network lan --role central \
  --state-dir "$STATE" --interface "$KINDLE_IP" --prefix 24 --peer "$ANDROID_PEER_ID" --host "$ANDROID_IP:18080"

# Run as a separate invocation after Android reports advertising readiness
"$DAEMON" ble-handoff --mode resume --network lan --role central \
  --state-dir "$STATE" --interface "$KINDLE_IP" --prefix 24 --peer "$ANDROID_PEER_ID" \
  --helper "$HELPER" --mtu 247 --mib 8
```

Kindle has the BLE Central role. Either provisioning role is available without starting the helper. For Android-to-Android verification, use the Android Peripheral and Central commands with different serials, each device's own Wi-Fi IPv4 and the other device's public PeerId.

## Scenario switches

| Scenario | Windows or Kindle flags | Android extras |
| --- | --- | --- |
| 100 MiB in each direction | `--mib 100` on both ends | `--ei mib 100` on both ends |
| Live V5 reuse | `--prewarm true` on both ends and `--host PERIPHERAL_IP:18080` on Central | `--ez prewarm true` on both ends and `--es host PERIPHERAL_IP:18080` on Central |
| Bounded TCP fallback | `--udp-unavailable true` on Peripheral | `--ez udp_unavailable true` on Peripheral |
| MTU | `--mtu 23|247|negotiated` | `--ei mtu 23|247|0` |
| Provision or BLE setup timeout | `--timeout-ms 100..120000` | `--ei timeout_ms 100..120000` |

Use a fixed Peripheral port for prewarm. The cold Central takes the port from the authenticated offer. Android provisions without BLE permissions. For resume, grant the requested Nearby devices permissions on Android 12 or later, or location for Central scanning on Android 10–11.

The two final `result=pass` lines should agree on the handoff and transcript prefixes. Check `ble_stopped=true`, `rpc_bidi_verified=true`, `sha256_verified=true` and `fin_verified=true`. Expect `session_reused=true` in the prewarm scenario, `carrier=Quic` for working UDP, and `carrier=Tcp` when the Peripheral leaves UDP unavailable.
