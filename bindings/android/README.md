# Android SDK

Build the standalone AAR from this directory with `./gradlew assembleRelease`. The AAR includes the Kotlin API, Android manifest and Rust JNI library. For an app with its own Rust library, see [Embedding the Android platform in a Rust app](../../platform/android/README.md).

## Nearby discovery and explicit first link

Nearby discovery has three independent sources. BLE uses legacy advertisements and GATT for discovery and connection setup. Classic Inquiry and SDP find devices publishing the configured RFCOMM service. UDP finds devices on a selected local network. An observation identifies a candidate. The SDK authenticates the peer when connecting.

Use `AndroidPeerSdk.openBluetoothOnly(context, directory)` for a Bluetooth-only app. This entry point leaves LAN and Wi-Fi Direct adapters unopened. On Android 12 and newer, `bleDiscoveryRuntimePermissions()` requests only the Bluetooth permissions, and the SDK manifest declares Bluetooth scanning with `neverForLocation`. Android 11 and older still require location permission for discovery. [Android Bluetooth permissions](https://developer.android.com/develop/connectivity/bluetooth/bt-permissions)

An SDK directory has one live owner. Opening it while another SDK owns it throws `AndroidPeerException.StoreInUse`. When reopening immediately after a local SDK closes, Android waits briefly only for that instance's remaining cleanup to release the store.

```kotlin
import io.peerconnection.android.AndroidDiscoveryOptions
import io.peerconnection.android.AndroidLinkSelection
import io.peerconnection.android.AndroidNearbyDevice
import io.peerconnection.android.AndroidNearbyEvent
import io.peerconnection.android.AndroidNearbyPairing
import io.peerconnection.android.AndroidPeer
import io.peerconnection.android.AndroidPeerSdk
import io.peerconnection.android.AndroidSessionOptions

suspend fun connectOverBluetooth(
  sdk: AndroidPeerSdk,
  pairing: AndroidNearbyPairing,
  pick: suspend (AndroidNearbyDevice) -> AndroidLinkSelection?,
): AndroidPeer {
  val picker = sdk.startNearbyDiscovery(
    session = AndroidSessionOptions(bluetoothOnly = true),
    options = AndroidDiscoveryOptions(ble = true, udp = false, classic = true),
    pairing = pairing,
  )
  try {
    while (true) {
      val event = picker.nextEvent() as? AndroidNearbyEvent.Upsert ?: continue
      val link = pick(event.device) ?: continue
      return picker.connect(event.device, link)
    }
  } finally {
    picker.close()
  }
}
```

The example passes each updated device to the caller's selector. A full list UI handles removal and merge events using the supplied row IDs. Pass an exact entry from `device.links` to enforce its protocol. To let the SDK negotiate within one medium, pass `AndroidLinkSelection(chosenLink.medium)`. A first-link failure returns to the caller. Start a fresh discovery round before retrying with another link. Use `picker.reconnectClassic(device, storedPeerId)` when an SDP-only device must match an explicitly selected stored identity.

Use `picker.setSources(options)` to change sources while retaining the active round and unaffected rows. An empty source set pauses all discovery. Use `picker.sourceStatuses()` for each source's availability and failure reason. Enable only the sources and permissions required for the application. `TransportPermissions.classicDiscoveryRuntimePermissions()` covers classic Inquiry and SDP. A Bluetooth-only picker skips LAN setup and requires UDP to be off.

## Offer a Classic Bluetooth connection

An application can publish RFCOMM independently of the picker. If the other device needs to find this Android device by Inquiry, the Activity can request Android's discoverable mode with `BluetoothAdapter.ACTION_REQUEST_DISCOVERABLE`. The user controls this permission. Request `TransportPermissions.classicHostRuntimePermissions(discoverable = true)` before prompting.

```kotlin
val host = sdk.publishClassic()
try {
  val invitation = host.openInvitation()
  try {
    showPrivateCode(invitation) // Display the ASCII digits to the intended peer.
    val peer = host.accept()
    try {
      runSession(peer)
    } finally {
      peer.close()
    }
  } finally {
    invitation.fill(0)
  }
} finally {
  host.close()
}
```

Android normally withholds its local Classic hardware address. A Bluetooth-only picker can still discover and dial a peer that offers an RFCOMM endpoint through GATT. To advertise an Android RFCOMM endpoint through GATT, configure `AndroidNearbyBluetooth` only with an independently verified Classic address. Classic Inquiry and SDP can find a discoverable listening device without configuring its address in the app. A BLE scan address cannot be used as a Classic address.

The picker prioritizes paired devices with the requested service in their cached UUIDs and checks services one device at a time. It gives a matching device a short window to connect before starting further queries. API 37 and later support BR/EDR-specific service queries and bond checks. For automatic recovery on older releases, this SDK only accepts a positive bond on a Classic-only device. A dual-mode peer can still be selected explicitly, or the other endpoint can initiate recovery if eligible.

### Choose application pairing

System pairing remains the default. When both peers explicitly choose application pairing, use `AndroidNearbyBluetooth(AndroidBluetoothPairingMode.APPLICATION)` as the `bluetooth` argument to `startNearbyDiscovery` or `publishClassic`. This selects the dedicated RFCOMM service `c3a52106-0991-40d1-9e4c-0c049e7c7d35`. A custom System service cannot use that UUID. All service UUIDs must be nonzero, and a configured remote endpoint must use the same service as the local configuration. There is no automatic change between pairing modes.

Application pairing uses Android's public unauthenticated RFCOMM socket APIs, which support communication with an unbonded peer. The Bluetooth hop has no guaranteed encryption or peer authentication in this mode. The SDK applies invitation authentication, TLS, and the stored peer identity independently of Android bonding. The app leaves any system pairing prompt under system and user control. [Android RFCOMM client API](https://developer.android.com/reference/android/bluetooth/BluetoothDevice#createInsecureRfcommSocketToServiceRecord(java.util.UUID)) · [Android RFCOMM listener API](https://developer.android.com/reference/android/bluetooth/BluetoothAdapter#listenUsingInsecureRfcommWithServiceRecord(java.lang.String,java.util.UUID))

`AndroidNearbyDevice.bluetoothStatus` distinguishes a GATT offer awaiting bootstrap, an SDP service, and a missing local provider. `incomingLinks` lists the business links requested by a live incoming connection. Use `AndroidNearbyDiscovery.shutdown()` when the caller needs to wait for discovery to release the radio before opening another picker.

## Session paths and timeouts

Set `AndroidSessionOptions.fallbacks` to authorize extra links for automatic recovery. The current link must fail before a fallback is attempted. A Bluetooth-only session accepts only RFCOMM business links and recovery paths. With both endpoints supporting link changes, collect `peer.linkCandidates()` to update the caller's options and invoke `peer.upgrade(link)` only when the caller selects a new link. Candidate updates work while nearby discovery is stopped. `peer.currentLink()` and `pipe.carrier` report the active transport after a switch.

Use `AndroidSessionTiming` to set the idle heartbeat interval, record stall timeout and recovery timeout in milliseconds. Defaults are 2,000, 15,000 and 30,000 ms. During recovery, time pauses for default business calls, pipe opens, reads, writes and finish. A caller-supplied time limit still counts wall time even when it equals the default, and coroutine cancellation remains effective. Cancelling or timing out a pipe write or finish closes that pipe. Nearby polling and event polling keep their ordinary wait limits.

Run `./gradlew testDebugUnitTest hostJniSmoke -Ppeer.android.skipNative=true` for the Kotlin tests and the desktop JVM smoke test against the real Rust library.
