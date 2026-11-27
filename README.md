# Peer Transport

A standalone Gradle composite build with three modules. Consumers can use
`includeBuild("submodules/peer-transport")` and depend on one of
`com.betterhv.peertransport:transport-core:0.1.0`,
`com.betterhv.peertransport:transport-android:0.1.0`, or
`com.betterhv.peertransport:transport-windows:0.1.0`.

## Core API

`TransportHost<F>` provides the device identity, pairing storage, capabilities, and command
registry. `TransportServer<F>` serves control links and handles TCP attachment and UDP discovery.
A `TransportClient<F>` pairs over a control link, then opens a fresh link for the authenticated
handshake. The returned `ConnectedPeer<F>` exposes commands, notifications, and the ranked links.

Use `DefaultBinaryWireCodec` with `BinaryFrame` for a new application. Tags 1 through 3 are
reserved for transport ping, error, and reset. For example, a string echo command can be
registered on the host and called by either peer.

```kotlin
val echo = unaryCommand(
  100, { value: String -> BinaryFrame(100, value.encodeToByteArray()) },
  { it.payload.decodeToString() }, { value: String -> BinaryFrame(101, value.encodeToByteArray()) },
  { it.payload.decodeToString() },
)
registry.register(echo) { _, message -> message }
```

`sendStream` and `receiveStream` use the application's `StreamFrameAdapter<F>` for data and
completion frames. A command can send its own opening frame when its protocol requires one.

## Matching an existing wire format

Supply the same `TransportConfig` and a matching `WireCodec<F>` to both sides. The codec owns
the encrypted frame and bare hello bodies, the clear pairing envelope, ticket bodies, and
discovery bodies. For SRP, pass the serialized inner init and challenge through
`PairingMessage.rawTranscriptBytes` or `WireCodec.pairingTranscript`. The PSK derives from
those two byte arrays in order. Preserve request, response, and extension bytes through the
opaque fields in the wire models.

## Platform integration

Android provides configurable BLE profiles, raw advertisements, Wi-Fi Direct,
`AndroidPairingStore`, and `PeerConnectionManager<F>`. Pass historical store names through
`PairingStoreConfig` when moving an existing application to the standalone store. Supply an
advertisement matcher and, when needed, a command that obtains Wi-Fi Direct group credentials.

Windows provides the existing DLL ABI, optional BLE profile configuration, raw advertisements,
and `WindowsBleEventPump`. The loader uses the bundled `win32-x86-64/notelink_windows.dll` or
the `notelink.windows.library.path` system property.

Run `gradlew.bat test detekt lint --stacktrace` from this directory on Windows.
