# Multi-medium connections

Use this extension when both devices should keep calls, notifications and duplex pipes alive across a path change. A caller selects a device and an initial transport, then keeps the returned `Connection`. See [Bluetooth hardware results](high-speed-bluetooth.zh-CN.md) and [compiled mobility examples](session-mobility.md). The runtime owns the transport handshake, recovery buffer and path listeners. The payload is opaque. There are no application checkpoints, file fields or requirements to rewind a source.

## Configure a picker

```rust
// runtime, interface, prefix and create_ble_driver come from the platform integration.
let mut sdk = PeerSdk::lan(runtime, interface, prefix)
    .with_ble_factory(create_ble_driver)
    .with_pairing(prompt_for_private_invitation);

let mut discovery = sdk.discover().await?;
let selected = discovery.next().await?; // minimal example, select a row in a real picker
let target = LinkSelection::new(PathKind::Lan); // use the choice made by the caller
let connection = sdk.connect_via(selected, target).await?;
let response = connection.call(b"ping".to_vec()).await?;
connection.close().await?;
```

On the other device use `sdk.accept().await?` or select an incoming row explicitly. The pairing callback runs on a blocking worker and receives the role, deadline and cancellation predicate. Show the six digits on the accepting side and have the initiator enter them privately. Omit the callback for pinned peers only.

* A LAN picker starts BLE and IPv4 UDP independently by default. `PeerSdk::bluetooth` defaults to BLE discovery and prohibits IP for the lifetime of the session. `PeerSdk::bluetooth_first` starts without IP and permits later authorized updates. A slow or unavailable adapter does not gate the other source. Omit the factory on a computer without a radio. Pass an authorized LAN interface for UDP. A Wi-Fi Direct-only configuration has no LAN broadcast scope.
* `discover_with_options(DiscoveryOptions { ble: false, udp: true })` skips BLE initialization. The inverse disables UDP discovery. Disabling both is an error. These switches apply to discovery only. A caller constructing a driver eagerly has already initialized it.
* `discover_with_sources(DiscoverySources { ble: true, udp: false, classic: true })` starts legacy BLE and Classic Inquiry/SDP. Call `set_discovery_sources` on the SDK or `set_sources` on the picker to withdraw one source, or pause all sources in a running round. Active connections own their listeners independently. Classic SDP rows have no authenticated identity and stay separate until proven. Classic inquiry does not change the system discoverability setting.
* `discovery.next()` returns a visible row once per round. It skips updates to that row. For a live picker use `next_event()` throughout. Replace a row by `Device::id()` on `Upsert`, redirect selections from `from` to `into` on `Merged` and discard rows on `Removed`. A single-medium snapshot keeps that medium when the row changes. A stale selection can fail. Call `stop_discovery()` before starting a fresh round. Never persist picker IDs as identities.
* The owned `Discovery` may move to a task. All handles for the same round share one queue. For a single medium use `sdk.connect(device)` or `sdk.connect_id(device.device_id())`. A mixed row needs `sdk.connect_via(device, target)` or `sdk.connect_by_id_via(device.id(), target)`. Check `device.authentication()` before selection. The public four-hex-digit `short_code()` may collide. Never use it as the private invitation.
* Use `with_wifi_direct_authorizer` to ask for permission and obtain a driver once a Wi-Fi Direct row has been selected. The callback receives the device key, BLE role and deadline. Release provisional resources if its future is dropped. Returning `Error::Cancelled` prevents radio selection and pairing.
* Show `device.links()` for outgoing choices and `device.incoming_links()` for requested routes. Choose `LinkSelection::new(path)` to negotiate a protocol on that medium or `LinkSelection::exact(path, carrier)` to require one. IP first pairing requires TCP. RFCOMM is the only Bluetooth data carrier. A failed selection returns to the caller even if a fallback is authorized. A chosen Bluetooth path does not wait for LAN probes. Continue draining `next_event()` on the resulting connection.

### Privacy and interrupted pairing

Only start discovery or accept while the user has a foreground picker open. Stop on dismissal or backgrounding. A round lasts at most 120 seconds. Reopening starts a fresh round after expiry. The SDK cannot determine whether your UI is visible. The D2/D4 and PCD6 hints use public peer IDs. An observer with a previously seen peer ID, including a revoked peer, can recognize future advertisements across rounds and networks. Changing addresses and rotating salts do not prevent this.

A selected transport consumes the current round even if establishment fails. Start discovery again to retry. An interrupted first pairing can leave a pin on just one device. Check both identities with the user using a trusted channel. After explicit approval, call `sdk.revoke(peer_id).await?` on each side holding the old pin. This stops its picker and removes trust. Start a new round and use a fresh private invitation. Never auto-repair an authentication failure by deleting trust.

## Configure additional paths

Durable nearby sessions negotiate capabilities and recovery. Only a confirmed failure permits recovery. The default retry scope is the current medium and carrier. Configure both peers with `SessionPaths::with_fallbacks` for other media. With no overrides, a Windows or Android radio adapter supplies RFCOMM when available. The default service UUID is `88b1e85f-4636-4d45-8bf1-148827e9440e`. The System policy checks the current Classic bond before an automatic dial. Application pairing uses its own service and permits automatic redial only to an endpoint authenticated on RFCOMM in the same session. `SessionPaths::without_bluetooth()` disables this data path independently of scanning. A lazy BLE factory can supply its provider once it starts. A missing or slow driver never blocks LAN discovery.

To add an interface or override Bluetooth settings, configure the runtime before constructing the SDK.

```rust
let paths = SessionPaths::default()
    .with_interface(extra_interface, allowed_remote_ipv4)?
    .with_bluetooth(provider, service_uuid_bytes, None)
    .with_fallbacks(vec![LinkSelection::new(PathKind::Bluetooth)])
    .with_recovery_timeout(std::time::Duration::from_secs(30));
let runtime = runtime.with_session_paths(paths);
```

All builder calls are optional. An additional interface is a live `Arc<dyn LocalInterfaceLease>`. The IP address is the permitted peer address on that interface. The listener advertises its local address and allocated port inside the authenticated session. The dialer checks its own authorization. When `PeerSdk::automatic` establishes Wi-Fi Direct, it also retains its authorized LAN lease if live. Such an automatic LAN path only accepts peer addresses in the original subnet. Explicit interface restrictions take precedence. Up to eight extra IPv4 leases are supported.

Both modes use Classic BR/EDR RFCOMM. Select the same policy at both ends. In Application mode call `with_pairing_mode(BluetoothPairingMode::Application)` on the provider. The corresponding service is `c3a52106-0991-40d1-9e4c-0c049e7c7d35`. Explicit picker and session policies must agree. A mismatched service is rejected before dialing and cannot switch the local policy. A previously authenticated RFCOMM endpoint is required for automatic Application recovery. See [session mobility](session-mobility.md#choose-the-bluetooth-pairing-mode).

In System mode, use `Arc::new(WindowsRfcomm::default())` on Windows or construct `AndroidRfcomm` from an Android context. The service UUID is 16 bytes in network order. With `None`, the dialer requires the peer's authenticated service and address plus a positive local Classic bond check before each dial. With `Some(RfcommEndpoint { address, service })`, the caller explicitly authorizes the endpoint, including any OS pairing UI. An advertised address must agree with it. Some devices hide their local Classic address. Android API 37+ checks the BR/EDR bond directly. Earlier releases require both DEVICE_TYPE_CLASSIC and BOND_BONDED. Dual-mode devices on these releases need explicit approval. An explicitly approved endpoint can be selected manually. Automatic redials still require a confirmed Classic bond. An OS bond alone never authorizes a V5 peer.

| Entry point | Behavior |
| --- | --- |
| PCD6 LAN pair or resume through `PeerSdk` | Automatic logical session. First pairing atomically installs the local pin and a wrapped Noise PSK for future BLE resume. |
| BLE handoff to LAN or Wi-Fi Direct | Automatic logical session, including the `connect_selected` entry point. A platform RFCOMM provider is used when available. |
| Low-level IP transport | Direct V5 connections provide the individual paths. To assemble a logical session manually, use `start_session(peer, Some(remote))` on the dialer and `accept_session(peer, Some(host), None)` on the listener. |
| Known Bluetooth endpoint without IP | Use `host_bluetooth`, `pair_bluetooth` or `connect_bluetooth`. To upgrade to IP, configure additional paths on both sides and call `start_session(peer, None)` and `accept_session(peer, None, Some(bt_host))`. |

To connect without IP, use `PeerSdk::bluetooth` with a BLE factory and pairing callback for D4, or use `publish_classic`, `BluetoothHost::open_invitation` and `accept_classic` for a Classic-only listener. On the Classic initiator, search by the same application service, select RFCOMM and enter the invitation once. For a subsequent connection use `connect_classic_pinned` with the stored peer ID. Never match trust by name or SDP address.

Direct promotion transfers ownership of the physical connection and dedicated listeners to the runtime. Do not continue reading from a clone. For Bluetooth redial configure the dialer's Bluetooth provider as well. A BLE scan by itself cannot discover a Classic-only endpoint. Kindle still uses BLE bootstrap and IP data. Windows and Android have exchanged verified payloads in both listener roles.

## Android picker

Call the new overload on the main `AndroidPeerSdk`. The original overload taking an IP target remains available.

```kotlin
val discovery = sdk.discover(
    options = AndroidDiscoveryOptions(ble = true, udp = true),
    lanSource = authorizedWifiAddress,
    pairing = invitationCallbacks,
    // Optional override for a custom service or a trusted endpoint.
    bluetooth = AndroidNearbyBluetooth(service = applicationUuid)
)
```

`AndroidPeerSdk.open` and `openForHandoff` share initialization. The default identity directory is `peer-v5`, falling back to `peer-demo-v1` only when the current directory is absent. Select the directory explicitly if both exist. Use a single collector for `AndroidPeer.events()`. Supply the negotiated frequency in MHz to `prepareWireless` for the group client.

Use `discovery.nextEvent()` to maintain the list. A poll timeout returns null. Pass a selected `AndroidNearbyDevice` and `AndroidLinkSelection` to `discovery.connect(device, target)` even while a poll is pending. See [Android setup](../bindings/android/README.md) for Bluetooth-only operation. This consumes the round and returns an `AndroidPeer`. Close the discovery handle when abandoning a picker. If another SDK operation owns the BLE radio, requesting BLE reports a conflict. Set `ble = false` for UDP-only discovery.

The Bluetooth argument is optional. Use `localAddress` to provide the listener's own Classic address when the OS hides it and `remote = AndroidRfcommEndpoint(approvedAddress, applicationUuid)` to allow a specific remote. Supply a LAN address when multiple routes are available. The pairing callbacks run on the main thread.

For the lower-level BLE API, use one collector for `AndroidDiscoverySession.events()`. The flow completes after emitting `Incoming` or `Failed`. Select or close the incoming link before continuing. Alternatively, call the cancellable `nextEvent(timeoutMillis)` directly. It honors timeouts longer than one second.

## Wire extension

All multi-byte integers are big-endian. [PCD6 codec](../crates/peer-proto/src/discovery.rs) and [picker state](../crates/peer-runtime/src/nearby/rows.rs) define the discovery format and row lifecycle.

1. The LAN task probes the selected IPv4 subnet on UDP 44195 by default. PCD6 echoes a 16-byte challenge. A 48-byte announcement carries a port, the shared 8-byte discovery ID, a 16-byte rotating pin hint and a pairing flag. The IP comes from the datagram source. The picker ignores PCD5 and D1 packets.
2. The BLE service UUID contains the six-byte prefix `d3 6f 7a 91 94 52`, version `d2`, one capability byte and that same discovery ID. The ID is a random nonzero four-byte salt followed by the first four bytes of HMAC-SHA256 over `peer-connection/discovery/d2` and the salt, keyed by the public peer ID. It is visible to observers and reproducible by anyone who knows that identity. It has no authentication value. After subscription the default initiator sends a single 20-byte GATT value `PCR2 || initiator_id || advertiser_id`. The peripheral checks the target and associates the initiator with the correct live link before publishing an incoming request.
   A D4 UUID includes the same discovery ID and a capability byte. The version byte `0xd4` advertises RFCOMM. In the capability byte, bit 4 (`0x10`) means `can_accept`, bit 6 excludes IP offers from that advertisement and bit 7 is reserved. A 20-byte `PCB4 || initiator_id || advertiser_id` selects the Classic handoff. GATT authenticates the Classic address, SDP UUID, expiration and peer binding. Its endpoint comes from the listener, never the BLE scan address. Both sides stop GATT before establishing the selected RFCOMM channel and completing V5 authentication.
3. Matching D2/D4 and PCD6 IDs merge incoming and outgoing observations across addresses and scan handles. Known peers may also match by the same unambiguous pin across a round restart. Conflicting tag or pin evidence remains isolated. A path expires after 15 seconds without a refresh. Limits are 256 rows and 32 paths per row. PCD6 Connect and Ready carry both round IDs. Simultaneous LAN selections resolve by pin or round ID. An incoming request can satisfy only a matching medium. Both sides check discovery hints against the authenticated identity before committing trust.
4. On the initial authenticated V5 connection, the initiator opens the internal Pipe `peer.session/1`. Each side sends a 117-byte `PCM1` hello with the SHA-256 digest of the discovery binding, role, TCP/QUIC/RFCOMM flags, service UUID, count and eight fixed IPv4/port/flags slots, then the Classic address. The discovery binding is the ordered client/server round pair for PCD6, the handoff binding for BLE, or empty for explicit promotion. The peers exchange HMAC-SHA256 over both hellos in local-first order using the 32-byte TLS exporter `EXPORTER-peer-path-v1`.
5. New peers signal `PCR2` session capabilities, including heartbeat, stall timeout and Bluetooth-only policy, then open the authenticated `peer.routes/2` control pipe. The capability notification and BLE request preface are on different channels. Each side publishes route snapshots and withdrawals. Either side can propose a replacement using `PCJ2`. The original logical client arbitrates concurrent attempts. An authenticated join is bound to the session, selected target, generation and fresh exporter. A ready probe uses `PCS1` before offset synchronization. A failed probe leaves the old path available. Legacy negotiation keeps its initial routes and `PCJ1` joins, without dynamic upgrade commands.
6. The [continuity stream](../crates/peer-runtime/src/continuity/wire.rs) carries the original framed session. SYNC and ACK carry received and consumed offsets plus FIN state. DATA carries a byte offset and up to 8 KiB. FIN carries the final offset. CLOSE terminates the session. Each side limits replay and receive windows to 512 KiB each. Retransmission starts from the acknowledged receive offset. Repeated bytes are discarded, and credit follows consumption. A slow peer eventually backpressures writes. The writer batches up to four DATA records. It coalesces ACKs at 32 KiB or 8 ms and sends FIN acknowledgements promptly. These are local scheduling choices and leave the record layout unchanged.

## Caller-hosted Wi-Fi Direct

On D2, bit `0x20` means that a connectable direct advertiser can join a caller-hosted group. It requires `0x12` and the usual pairing or resume bit. The legacy BLE-role callback does not advertise this extension. Set `with_wifi_direct_role_authorizer` to request consent for the actual local operation. This callback runs before authentication. It should only obtain permission and return driver options. Denial ends the attempt.

For a static driver with `P2pGo` and uplink preservation, `prefer_wifi_direct_owner()` selects `PCO2 || initiator_id || advertiser_id` when the peer advertises this bit. The Android nearby adapter sets that preference. The 20-byte preface fits the minimum ATT payload. The selected request is checked against both rounds. An unadvertised PCO2 request is invalid. This metadata cannot authorize a network change. Normal pairing or pin verification still precedes radio setup. PCR2 retains advertiser ownership. The caller chooses LAN or direct Wi-Fi. D3 uses its own flag definitions.

| Responsibility | PCR2 | PCO2 |
| --- | --- | --- |
| GATT central, final disconnect | Caller | Caller |
| Group owner, authenticated offer, listener | Advertiser | Caller |
| Group client, secure request, transport dial and recovery | Caller | Advertiser |
| Endpoint that may initiate an application request or stream | Either | Either |

The pairing callback and `HandoffInfo.role` report the original GATT role. File selection, acceptance and direction are application decisions. The Windows station driver signals a lost group independently of cleanup. A confirmed release plus consistent evidence of restoration can complete cleanup even if the group disappeared before close.

Update all scanners before enabling advertising in mixed deployments. Older decoders that reject reserved D2 bits will ignore the extended advertisement. New clients can still connect to a plain D2 advertiser. The SDK does not change roles mid-handshake.

## Optional BLE channel planning

The Windows P2P demo advertises D3 by default. The Kindle agent sends a D3 preface to a selected D3 owner and retains its D1 path for legacy owners. Both Rust peers can opt in before opening a static `ConnectionRoute::WifiDirect` picker or a `PeerSdk::automatic` picker with a static Wi-Fi Direct fallback with `sdk.with_channel_planning(Some(5220), &[5220, 5745])?`. The first argument is the current WLAN frequency in MHz, or `None` when unknown. The second is the list of precise GO frequencies this adapter can request under local policy. Use `&[]` for a system-managed GO or a client-only adapter. Refresh these inputs when WLAN or permissions change. The driver must support uplink preservation. LAN-only routes and late-bound wireless authorization do not support this option.

The optional D3 service UUID keeps D2's prefix and round ID. Its flags require bits `0x80`, `0x10` and `0x02`, plus pairing or resume. Bit `0x20` means the GO can request a frequency. Bit `0x40` means the advertiser is also scanning and can join a group. A scanner already advertising a selectable GO waits for a peer advertising a system-managed GO to dial if that peer can join. Equal capabilities retain manual selection. Only GO-capable peripherals advertise. A client-only device scans. D2-only peers cannot discover D3 owners. A scanner with planning enabled can still dial a D2 owner using PCR2.

On a selected D3 link, the initiator sends 20 bytes, `P3 || u16be(flags_and_mhz) || initiator_id || advertiser_id`. The low 15 bits carry the current station frequency, with zero for unknown or unassociated. Bit 15 requests a one-time reply on the selected link, `R3 || u16be(owner_uplink_mhz) || advertiser_id || initiator_id`. Both round IDs must match. Without that bit the owner sends no reply. These optional hints precede authentication and disclose station frequencies to the selected peer. Neither hint authorizes a lease or guarantees the group frequency. The GO keeps an explicit application preference, otherwise it tries the peer frequency, then its own, each only from its local list. With no match, selection is left to the system. The authenticated offer always carries the observed frequency. Changing the requested frequency does not move either original WLAN. See the [Windows and Kindle BLE test](d3-windows-kindle-2026-12-17.zh-CN.md) and the [channel comparison](wlan-channel-2026-12-17.zh-CN.md).

## Operational limits

All media use manual upgrades. Neither a candidate update nor a former path's return causes a switch. The default idle heartbeat interval, stall timeout and recovery deadline are 2, 15 and 30 seconds. All three are configurable. A definitive disconnect starts recovery immediately. Only SDK default business timers pause during recovery. Explicit deadlines, cancellation and the recovery deadline keep running. Revocation, local shutdown and authentication failures end the attempt. See [session mobility](session-mobility.md) for policy and compatibility.

Recovery retries negotiated endpoints. It does not acquire replacement leases, run a fresh discovery round or create a new wireless group. Migratable calls and pipes share an ordered stream, including over QUIC. Independent native QUIC streams remain available on direct sessions. Read `control_route()`, `path_kind()` and `Pipe::carrier()` for live diagnostics. Handoff metadata records the initial route.

See [nearby integration tests](../crates/peer-runtime/tests/nearby.rs), [migration tests](../crates/peer-runtime/tests/mobile.rs) and [seeded fault tests](../crates/peer-runtime/src/continuity/tests.rs). They use loopback sockets, simulated adapters and injected faults. They do not establish real RFCOMM throughput, device compatibility or a maximum handover time.
