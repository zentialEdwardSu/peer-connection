# Windows group client and Android group owner

> Historical procedure for `e8135d6`. The diagnostic tools used here have been retired. See the [transfer demo](../demo/README.md) for the current workflow.

Use Android as group owner and Windows as native group client. On the tested API 36 phone and Realtek Windows adapter, both 4 KiB echoes passed over the group interface, first on TCP and then on QUIC. Windows reconnected with the existing V5 pin after the Android group was recreated. The original wireless ADB session delivered 493 consecutive heartbeats. A separate Windows TCP connection bound to the original WLAN received 521 responses over 26 minutes. Both devices started on the same infrastructure WLAN.

Android now requests its associated station frequency when creating a group and checks the frequency reported for the formed group before publishing its listener. Windows discovers the Android association endpoint (AEP), joins using OS pairing, and resolves the group socket addresses through WinRT. The Android device name identifies the AEP in the local picker. The V5 invitation establishes first trust and the pinned peer ID authenticates reconnects.

## Start the endpoints

Connect each device to its usual Wi-Fi and keep the original connections open during the run. Use the displayed group frequency and the source address and interface index returned by Windows to identify the data path.

Build and start the Android host from that revision. It displays its discovery name, bound TCP endpoint and invitation. Use the TCP port shown by the running listener.

From the repository root on Windows, build and start a separate interactive daemon for the selected physical WLAN adapter:

```powershell
./native/windows/build-native.ps1 -RunTests
cargo build --locked -p peerctl -p peer-connectiond
Get-NetAdapter -Physical | Format-Table Name, PhysicalMediaType, Status, InterfaceGuid
$env:PEER_WFD_ADAPTER = (Get-NetAdapter -Name 'WLAN').InterfaceGuid.ToString().Trim('{}')
$env:PEER_WFD_DLL = (Resolve-Path './target/native/win32-x86-64/peer_connection_windows.dll').Path
$env:PEER_WFD_VERIFIED_ROLE = 'gc'
$state = Join-Path $env:LOCALAPPDATA 'peer-wifi-direct-test'
./target/debug/peer-connectiond --state-dir $state
```

Replace `WLAN` with the chosen adapter's name. The role setting opts this adapter into the experiment. Build the daemon and native DLL together using internal WFD ABI 1.2. Windows location permissions for desktop applications may be needed to query the current WLAN association.

## Pair, transfer and reconnect

In a second PowerShell window:

```powershell
$state = Join-Path $env:LOCALAPPDATA 'peer-wifi-direct-test'
function peer { & ./target/debug/peerctl --state-dir $state @args }
peer p2p list
$aep = Read-Host 'Exact endpoint_id of the Android host'
$port = Read-Host 'Android V5 TCP port'
Read-Host 'Android V5 invitation' | peer p2p pair $aep $port
```

Complete any system Wi-Fi Direct pairing prompts on the two devices. Compare the returned V5 peer ID with the phone's display and the reported source, remote address and interface index with the group interface. The following commands exercise duplex echo on TCP, upgrade the session and repeat the echo on QUIC:

```powershell
$peerId = Read-Host 'Confirmed Android peer_id'
'tcp-echo' | peer pipe $peerId echo
peer direct $peerId
'quic-echo' | peer pipe $peerId echo
peer status
peer disconnect $peerId
```

Stop and start the Android host to form a fresh group. Read the new port, run `peer p2p list` again and select the current endpoint. Run `peer p2p connect $aep $port $peerId`, then repeat the echo. Windows reuses the system association when present. The new V5 session verifies the existing pin. Finish with `peer disconnect $peerId`, stop the Android host and run `peer shutdown`.

Acceptance requires matching echoed bytes after both connections, the group source address on Windows, the expected carrier, and uninterrupted original links. The Kindle driver findings and the limited scope of its hardware verification are recorded [separately](kindle-wifi-driver-investigation.md).

## Hardware observations

An Android API 36 handset formed a group on 5220 MHz while associated to its primary Wi-Fi. Group metadata appeared before its owner address was usable. The Android host waits for the OS-reported owner address to appear on the group's actual interface before binding. In this run TCP and QUIC listened on the same port on `192.168.49.1`, and UDP discovery bound port 44195. The app verified that the original Wi-Fi association and default network were still present with the group running. Windows and Android started on the same original IP subnet for this run.

The Windows WLAN adapter discovered the Android AEP. Basic WinRT pairing returned `DevicePairingResultStatus::Failed` (19) with both the default and invitation procedures. The selected-device custom push-button procedure reached Android's join authorization and produced an `AP_STA_CONNECTED` event. The original wireless ADB connection continued across group creation and this association. Establishing the Windows socket lease is a separate step following OS pairing.

The Realtek driver exposed the group client and primary station as two NDIS ports on the same physical PnP device, with no interface-stack edge between them. Windows resolved the WinRT endpoint to its group port (index 5 in this run). The daemon's established TCP socket used that port's source address. V5 authenticated with the single-use invitation, exchanged a 4096-byte binary echo on TCP, attached QUIC and exchanged another 4096-byte echo. Both SHA-256 comparisons passed. Android counted both completed echoes and reported QUIC from the second accepted pipe.

Windows then disconnected and Android restarted its V5 listener on the same group. The port changed. Pinned reconnect and a 4096-byte echo passed. Android subsequently released the group, observed it disappear, and created a fresh one. Windows rediscovered the target. The first native reconnect returned `Unreachable` before Android observed a provisioning event. Rediscovery and a second pinned connect succeeded, followed by another matching 4096-byte echo. Both reconnects retained the Windows system pairing and the V5 identity.

One original wireless ADB TCP session delivered 493 consecutive numbered heartbeats from before group formation through final cleanup. Android reported the original Wi-Fi association and default network after shutdown, with the group gone and its three listener sockets closed. A separate Windows TCP connection bound to the original WLAN received 521 responses over 26 minutes with zero failures. Its final WLAN association matched baseline. Testing on two different original Wi-Fi networks requires a second WLAN.

Following the hardware run, the client gained one bounded retry when WinRT returns a null device for an already-paired endpoint. It refreshes that selected endpoint without starting another pairing ceremony. After the device transfer test, the final daemon and DLL passed software tests and a live read-only scan on the same Windows adapter.
