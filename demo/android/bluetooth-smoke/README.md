# Bluetooth SDK smoke test

From `bindings/android`, run `./gradlew assembleRelease` to build the SDK AAR for ARM64 and x86-64. Then run `../../bindings/android/gradlew :bluetooth-smoke:assembleDebug` from `demo/android`. The Smoke build uses that release AAR and the existing debug signing configuration. Use the Gradle property `peer.demo.aar` to select a different local AAR from the same checkout. The application ID is `io.peerconnection.bluetoothsmoke`. The test app requests Bluetooth and legacy scan permissions and has no IP networking permissions.

Run the Windows test host first. Select its `PC-BT-TEST` entry and enter the host's six-digit application pairing code when asked. Android may ask for separate system Bluetooth pairing. The test opens `bt-check-v1`, sends and receives one MiB of deterministic binary data, checks the exchange with PASS then DONE, and verifies both write halves close in order. It then closes and reopens the SDK in the same app-private directory and repeats against the stored peer identity. Each new run uses a fresh SDK identity.

For a debug build, launch `io.peerconnection.bluetoothsmoke/.SmokeActivity` with the Boolean intent extra `autoRun=true` to select the matching entry automatically. An optional String extra `targetShort` is the four-digit hexadecimal BLE hint shown by the Windows host. The hint helps with discovery when the advertised name is unavailable. The second round verifies the identity from the first round.

For automation, supply the one-time application code to the debug app via stdin into `files/pair-code` using `run-as` with this package. The file must contain six ASCII digits with an optional final newline. The Activity reads and deletes it at the start of an automatic run. If the file is absent, the application uses its local code prompt. The `PCBT_SMOKE` log tag reports discovery, connection, transfer times and outcomes.

## Application pairing without a system bond

On Windows, build the repository's `bluetooth_one` example and create an empty private `STATE` directory for each two-round run. Put the test phone's exact Classic address in `STATE/phone-address`. It is consumed when the application test starts. The GATT tests use this value only for a system bond check. The explicit direct-dial tests also use it as the SDP target. The Windows temporary address file identifies the PC's Classic adapter. Do not log either address or the one-time code.

| Windows command | Android intent extras in addition to `--ez applicationPairing true` |
| --- | --- |
| `bluetooth_one app-sdk STATE DLL 2` | `--ez autoRun true --es targetShort HEX4` |
| `bluetooth_one app-recover STATE DLL 2` | Same as app-sdk, with Windows interrupting the test socket once per round |
| `bluetooth_one app-duplex STATE DLL 2` | Same as app-sdk plus `--ez simultaneous true` |
| `bluetooth_one app-classic-dial STATE` | `--ez autoHost true` |
| `bluetooth_one app-classic-recover STATE` | `--ez autoHost true`, with Windows interrupting the test socket once per round |
| `bluetooth_one app-classic-duplex STATE` | `--ez autoHost true --ez simultaneous true` |
| `bluetooth_one app-classic-host STATE` | `--ez autoClassic true` |

Start the listener first. For direct Windows dialing, obtain the PC adapter's Classic address separately for Android's read-only check. Feed the Android host's six invitation bytes from its private `files/host-code` to Windows standard input after `HOST_CODE_READY`. In the other direction pass the invitation from the Windows temporary file to Android. The only in-band discovery path in the GATT test is legacy BLE and GATT. With Bluetooth enabled and its connection permission granted, place the 17-character Windows Classic address with an optional final newline in the debug app's private `files/check-address` using `run-as` and stdin. The app consumes and deletes the file. It uses the address only to observe Android's exact matching bond record. The Windows test host must independently verify its own bond record.

```sh
adb shell am start -n io.peerconnection.bluetoothsmoke/.SmokeActivity --ez checkBond true
adb shell am start -n io.peerconnection.bluetoothsmoke/.SmokeActivity --ez autoRun true --ez applicationPairing true --es targetShort HEX4
```

Supply `files/check-address` separately before each command. Use the Windows BLE hint for `HEX4` and provide the first-round app invitation through `files/pair-code` or the app's prompt. Discovery still uses BLE and GATT. The transfer uses the application-pairing RFCOMM service and the second round verifies the stored peer identity.

`SYSTEM_BOND stage=check state=unbonded` reports an independent snapshot. The transfer records `before`, `pair_connected`, `pair_transferred`, `resume_connected`, and `resume_transferred`. System transitions are reported as `stage=transition`. A transient `bonding` state can settle before a snapshot is checked. A pairing request or a completed bond for the exact observed device fails the run. Success also reports `SDK_OK rounds=2 mode=gatt pairing=application`. The log omits the address, the invitation, and the peer identity.

The application-pairing service also supports the two Classic test roles. Before each run, privately supply `files/check-address`. For the outgoing Classic role also provide `files/classic-address` with the explicitly selected Windows Classic address. The app consumes both files. The second file lets it select the exact address from Inquiry and SDP, and the second round still requires the peer identity from the first round.

```sh
adb shell am start -n io.peerconnection.bluetoothsmoke/.SmokeActivity --ez autoHost true --ez applicationPairing true
adb shell am start -n io.peerconnection.bluetoothsmoke/.SmokeActivity --ez autoClassic true --ez applicationPairing true
```

In the listener test, Windows dials Android's application-pairing RFCOMM service `c3a52106-0991-40d1-9e4c-0c049e7c7d35` using Android's known Classic address. Use the first invitation after `HOST_CODE_READY`. For recovery, break the Windows transport during the first transfer and have Windows recover using the same service and application identity while leaving the Android test running. The Android host immediately reopens the SDK for the next round. The Windows dial test waits two seconds before reconnecting with the saved pin. Check for `HOST_LISTENING phase=resume` when diagnosing a delayed listener. Add `--ez simultaneous true` to run the matching concurrent Windows exchange.

If Android debug logging is available, the `PeerRfcomm` tag has fixed application-mode markers for listener readiness, client creation, socket connect, and completed socket connect. `APP_CONNECT_STARTED path=gatt` in `PCBT_SMOKE` marks selection before the GATT bootstrap. Once `APPLICATION_RFCOMM_CONNECT` appears, Android has reached the socket connect call, which includes SDP.

## Classic-only role tests

Use only one automatic mode per run. Both Classic SDK modes use the dedicated SDP service `194dfb29-3674-4556-a5f8-fe276b76860c`. Start with Android and Windows already bonded in the operating system. The app leaves Android discoverability under the system's existing settings.

```sh
adb shell am start -n io.peerconnection.bluetoothsmoke/.SmokeActivity --ez autoClassic true
adb shell am start -n io.peerconnection.bluetoothsmoke/.SmokeActivity --ez autoHost true
```

- `--ez autoClassic true` uses Inquiry and SDP to find the Windows test service. It checks bonded devices through SDP as well as devices observed during Inquiry. The first run uses `files/pair-code` or the local code prompt. The second run reopens the SDK and uses the explicit peer pin obtained from the first connection.
- `--ez autoHost true` publishes the test service on Android. After `HOST_CODE_READY`, read `files/host-code` privately through `run-as` and give it to the Windows process. The app removes the file when the host accepts, fails or is cancelled. After the first transfer, the app publishes again with the same SDK identity and waits for the pinned Windows peer without creating another code.

Android initiates `bt-check-v1` for both Classic SDK modes, including when it listens on RFCOMM. The logs report phase, whether the link and data checks passed, and timings.

If Classic discovery cannot start, the Classic source status reports platform failure, permissions denial, or an unavailable adapter. The tests do not enable Bluetooth, alter the device's discoverability, or modify system permission settings.

For an outgoing connection, `HOST_DISCOVERED` starts at picker startup. Both `CONNECTED` and `PIPE_READY` start at selection and include authentication. The latter also measures admission of the first application pipe. In listener mode both times include waiting for the caller. The send measurement reports bytes accepted by the local SDK. The [hardware report](../../../docs/high-speed-bluetooth.zh-CN.md) uses the Windows exact read and the remote PASS response for end-to-end throughput.

To measure the native baseline separately, use **Native RFCOMM baseline** and enter the bonded Windows device's Classic Bluetooth address. The Windows native test listener must publish service UUID `f071acfa-53db-4c64-86fe-848743cd7b19`. This test uses the same binary data and PASS/DONE exchange directly on the Android Bluetooth socket. It reads exactly the known byte counts instead of waiting for stream half-close.

For a debug-only automatic baseline, write the 17-character Classic address with an optional final newline into the app's private `files/native-address` using `run-as` and stdin. Launch the Activity with the Boolean intent extra `autoNative=true`. The file is deleted when consumed. The device must already be bonded and the app must already have the Bluetooth connection permission.

Add `--ez simultaneous true` to `autoRun` or `autoNative` to run the corresponding Windows duplex test. The same Android pipe or socket sends and receives the two one-MiB payloads concurrently, verifies both patterns, then runs the ordinary PASS/DONE exchange and SDK half-close checks. Each direction is reported separately with `concurrency=simultaneous`. Without this extra the tests transfer in sequence.
