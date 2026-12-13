# Android Wi-Fi Direct V5 host

From `bindings/android`, build the sample with an Android SDK containing API 37, an Android NDK, `cargo-ndk`, and the Rust targets for your chosen ABIs. The Gradle build packages the real Rust JNI library.

```powershell
.\gradlew.bat :wifi-direct-demo:assembleDebug '-Ppeer.android.abis=arm64-v8a'
adb install -r wifi-direct-demo/build/outputs/apk/debug/wifi-direct-demo-debug.apk
adb shell am start -n com.betterhv.peer.android.demo/.WifiDirectDemoActivity
```

On an Android device already using Wi-Fi as its default network, enable Location, tap **Start Wi-Fi Direct host**, and grant the requested permissions. Keep the app open. It displays the Android-reported Wi-Fi Direct discovery name, actual V5 TCP address and port, QUIC endpoint, UDP discovery endpoint, V5 peer ID, and a single-attempt invitation that expires after two minutes. If the invitation expires or is used, tap **New V5 invitation**. A system Wi-Fi Direct consent prompt may also appear when Windows joins.

Select the device by its discovery name in the Windows daemon's Wi-Fi Direct list and pair with the displayed TCP port and invitation. Send `ping` through the authenticated V5 pipe named `echo` and verify the exact returned bytes and the Android **Completed echoes** counter. Check **Last echo carrier** for TCP or QUIC as reported by the V5 pipe. Tap **Restart V5 listener**, then reconnect with the same V5 peer ID and the TCP port currently shown. Repeat the echo and confirm both counters advanced. Pinned reconnects prefer direct QUIC and use TCP when UDP cannot reach the listener. This restarts V5 on the same Wi-Fi Direct group. To exercise a complete group teardown and rejoin, tap **Stop host**, then **Start Wi-Fi Direct host** again. Pairing pins persist between runs.

On a normal stop, the app waits for the group it created to disappear and checks the original Android Wi-Fi association and default network again. The probe samples them during a run and releases its scoped group if either changes. Coexistence depends on the Android device and firmware.

Applications can use the same flow via `AndroidWifiDirectExperiment.run(context, consent = { … }) { … }`. Its `status` flow exposes the displayed fields. The scope supplies `restartListener()` and `refreshInvitation()`, and returning or cancelling releases its listener and group.

For a Kindle Scribe 2024 on 5.20.3, use **Show Kindle group credentials** to read the SSID and WPA passphrase for the secondary station. The display also gives the actual group frequency. The verified pairing uses 5220 MHz on both original Wi-Fi and the group. V5 first contact still uses the separate V5 invitation. SDK hosts can request the same local handoff with `withGroupCredentials`. [Kindle connection procedure](../../../docs/kindle-wifi.md#connect-a-kindle-to-a-group)

SDK clients can explicitly select `AndroidTransportPolicy.TCP_ONLY` or `AndroidTransportPolicy.QUIC_ONLY`. For repeated pipe transfers, `AndroidPipe.readInto` and ranged `write` reuse the same caller buffer.

## Authenticated BLE handoff

The debug APK's BLE diagnostic activity also supports first pairing and pinned resume over an existing IPv4 LAN or a newly created Wi-Fi Direct group. The LAN procedure covers Windows and Kindle with Android. The P2P procedure includes Candidate B, where Android hosts the group and Windows uses a temporary Wi-Fi station connection. With permissions already granted, Candidate B expects zero Wi-Fi join confirmation prompts on Android. [C4-A LAN acceptance](../../../docs/ble-c4a-acceptance.md) · [C4-B P2P acceptance](../../../docs/ble-c4-p2p-handoff.md#c4-b-fix3-链路-2--candidate-b)

If a Pair attempt ends before the activity consumes its staged invitation, follow the cleanup conditions before staging the next invitation. [Cleaning up a staged Android invitation](../../../docs/ble-c4a-acceptance.md#cleaning-up-a-staged-android-invitation)

## BLE echo diagnostic

The debug APK also has a **Peer BLE Echo** activity. Start the Windows peripheral as described in the [BLE interoperability procedure](../../../docs/ble-m11.md), then open the Android activity.

```powershell
adb shell am start -n com.betterhv.peer.android.demo/.BleEchoDiagnosticActivity --ei rounds 30 --ez force_mtu_23 true
adb logcat -s PeerBleEcho
```

Tap **Run 30 BLE echo rounds** and grant the Bluetooth permissions. On Android 10 and 11, grant fine location for discovery and enable Location if the device requires it. Select the same fragmentation mode on both peers. The Android activity reports each scan, connect and subscription, echo, and disconnect duration, along with the negotiated MTU and fragment counts. It pauses between scan starts to stay below Android's scan throttling threshold. It stops on the first failed round so both hosts' results can be matched by round.
