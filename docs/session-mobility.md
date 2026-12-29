# Session mobility in peer-runtime

Keep the returned `Connection` alive while the application uses its `ConnectedPeer` and `Pipe` handles. A logical session can replace its physical connection while retaining calls, notifications, open pipes, flow-control credits and acknowledged byte offsets. A successful switch can pause reads and writes briefly. A terminal disconnect ends those handles. Resuming after process exit needs separate application state.

## Choose the first route

The application chooses a device and an entry from `Device::links()` in the current discovery round. `LinkSelection::new(path)` lets the SDK negotiate a carrier within that medium. `LinkSelection::exact(path, carrier)` requires the named carrier. A first connection failure returns to the caller for another selection. Fallback permissions apply only to established logical sessions.

```rust,no_run
use peer_runtime::{Carrier, Connection, Device, Error, LinkSelection, PathKind, PeerSdk};

async fn connect_selected(sdk: &mut PeerSdk, device: Device) -> Result<Connection, Error> {
    let classic = LinkSelection::exact(PathKind::Bluetooth, Carrier::Rfcomm);
    sdk.connect_via(device, classic).await
}
```

For a Bluetooth-only picker, construct `PeerSdk::bluetooth(runtime, provider)`. Configure a BLE factory for legacy advertising, scanning and GATT bootstrap, or enable Classic inquiry on a supported provider. Configure pairing for first contact. Device discovery, operating-system pairing and application trust are separate checks. A BLE observation alone cannot establish an RFCOMM address. BLE carries discovery and bootstrap traffic only.

A mixed picker can select RFCOMM first and later use LAN. In Bluetooth-only mode either endpoint can prohibit IP for the whole logical session. The SDK then excludes IP listeners and advertisements from session negotiation, rejects IP upgrades and limits recovery to Classic Bluetooth. This policy survives interface updates. It does not control unrelated networking performed by the host application.

## Choose the Bluetooth pairing mode

The default `BluetoothPairingMode::System` uses an OS-authenticated socket. Independent application pairing requires both applications to select a provider in `BluetoothPairingMode::Application` and a platform that supports RFCOMM between unbonded devices. This mode has a dedicated `APPLICATION_SERVICE` UUID. System mode retains `DEFAULT_SERVICE` and other non-reserved custom services. A session keeps its selected service even if the application temporarily withdraws Bluetooth and later re-enables it.

Both modes authenticate first contact with SPAKE2 and mutual TLS. Subsequent connections check the pinned application identity. Every replacement path must also prove it belongs to the existing session. Application mode treats the radio link as untrusted. Its direct socket preface rejects stale channel mappings to a System listener, and its service UUID is bound to the TLS exporter used for session authentication. A failed application-mode attempt never retries in System mode.

```rust,no_run
use std::sync::Arc;
use peer_platform::bluetooth::{RfcommProvider, APPLICATION_SERVICE};
use peer_runtime::{PeerRuntime, PeerSdk, SessionPaths};

fn application_picker(rt: PeerRuntime, provider: Arc<dyn RfcommProvider>) -> std::io::Result<PeerSdk> {
    provider.pairing_mode().validate_service(APPLICATION_SERVICE)?;
    let paths = SessionPaths::default().with_bluetooth(provider.clone(), APPLICATION_SERVICE, None);
    Ok(PeerSdk::bluetooth(rt.with_session_paths(paths), provider))
}
```

Pass a provider explicitly configured for `BluetoothPairingMode::Application` to this function. Configure discovery and the invitation prompt as for System mode. The provider explicitly supplied to `PeerSdk::with_rfcomm` takes precedence over the BLE driver's default. Explicit `SessionPaths` keep their service and endpoint restrictions. Conflicting explicit pairing policies disable the Bluetooth route, as does `without_bluetooth()`.

## Authorize recovery

Configure both runtimes before connection. The default permits redial of the current medium and carrier. Add any other permitted recovery targets in preference order. This example allows recovery over a bonded Classic service after losing an IP route.

```rust,no_run
use std::{sync::Arc, time::Duration};
use peer_platform::bluetooth::{DEFAULT_SERVICE, RfcommProvider};
use peer_runtime::{Carrier, LinkSelection, PathKind, PeerRuntime, SessionPaths};

fn mixed_runtime(rt: PeerRuntime, provider: Arc<dyn RfcommProvider>) -> PeerRuntime {
    let classic = LinkSelection::exact(PathKind::Bluetooth, Carrier::Rfcomm);
    let paths = SessionPaths::default()
        .with_bluetooth(provider, DEFAULT_SERVICE, None)
        .with_fallbacks(vec![classic])
        .with_heartbeat_interval(Duration::from_secs(2))
        .with_stall_timeout(Duration::from_secs(15))
        .with_recovery_timeout(Duration::from_secs(30));
    rt.with_session_paths(paths)
}
```

The SDK checks both peers' fallback permissions. System mode additionally checks the current system bond before each automatic Classic dial. An adapter that cannot confirm a bond cannot initiate that dial. A verified remote address can be supplied through `with_bluetooth` when a listener cannot disclose its own address. Replacing the path settings with the same service and no new address retains that endpoint. Use `without_bluetooth()` to withdraw the service.

Application mode permits automatic dialing only to the address and service this endpoint previously authenticated over RFCOMM in the same session. A listener that cannot disclose its address can still receive a redial from the original caller. For a session that started on LAN, a radio advertisement or a supplied address alone cannot authorize automatic recovery. Manually switch to that application service once before relying on it as a fallback. A subsequent interface update cannot redirect the authenticated endpoint.

Either endpoint can initiate recovery if it can reach an authorized listener. The original logical client arbitrates simultaneous authenticated proposals. A join is bound to the session secret, the new connection and the current generation. Stale attempts cannot replace a newer generation. The continuity layer exchanges acknowledged offsets and replays unacknowledged data. Losing all paths starts one recovery deadline. Further failed attempts do not restart it.

Recovery first tries the failed route. Each round divides the remaining dial time among the untried endpoints, in order, with a ten-second ceiling per attempt. A blocked radio therefore leaves time for an authorized IP alternative. The session deadline still applies across all rounds. Each endpoint limits its continuity buffers to 512 KiB of unacknowledged outgoing bytes and 512 KiB of unread incoming bytes. Writers wait for credit when a window fills. These limits exclude application queues and the underlying transport buffers.

## Update candidates and switch manually

Pass a complete, current set of authorized auxiliary paths to `update_session_paths` when the platform grants or changes interfaces. Keep a copy of the base settings so that each refresh preserves radio permissions and fallback preferences. Both endpoints must authorize their own interfaces. The SDK publishes the resulting updates over the existing authenticated session and withdraws lost leases. Nearby discovery can remain stopped. The original listener and the timing negotiated at setup remain in effect.

```rust,no_run
use std::{net::Ipv4Addr, sync::Arc};
use peer_runtime::{Carrier, ConnectedPeer, Error, LinkSelection, LocalInterfaceLease,
                   PathKind, SessionPaths};

async fn authorize_lan(
    peer: &ConnectedPeer,
    base: SessionPaths,
    lease: Arc<dyn LocalInterfaceLease>,
    remote: Ipv4Addr,
) -> Result<(), Error> {
    peer.update_session_paths(base.with_interface(lease, remote)?).await
}

async fn wait_for_tcp(peer: &ConnectedPeer) -> Result<(), Error> {
    let tcp = LinkSelection::exact(PathKind::Lan, Carrier::Tcp);
    let mut candidates = peer.subscribe_candidates()
        .ok_or(Error::Protocol("peer lacks route updates"))?;
    candidates.wait_for(|links| links.contains(&tcp)).await
        .map_err(|_| Error::Disconnected)?;
    Ok(())
}

async fn on_user_approval(peer: &ConnectedPeer) -> Result<(), Error> {
    peer.upgrade(LinkSelection::exact(PathKind::Lan, Carrier::Tcp)).await
}
```

The watch receiver provides the latest snapshot. Intermediate updates can coalesce, including while connectivity is suspended. The peer can learn changed addresses only after a path is available again. A listing describes a possible route, including a reverse dial where only the other endpoint can connect. A manual request can retry multiple authorized interfaces within its chosen medium and carrier under one ten-second dial budget. Check `path_kind()` and `control_route()` for the active path. `Pipe::route_observer()` can track a migrating pipe after splitting it.

A faster candidate never initiates a switch by itself, including when a failed LAN becomes available again. Requests for QUIC require the `quic` feature and an advertised QUIC endpoint. A failed exact QUIC upgrade leaves a healthy current path in use. The caller can request TCP separately. Canceling a reverse request withdraws its authorization for a late proposal. A committed switch cannot be undone by dropping a future.

## Timeouts and termination

| Setting | Default | Meaning |
| --- | --- | --- |
| Heartbeat | 2 seconds | Idle time before sending a continuity acknowledgement |
| Stall | 15 seconds | Maximum wait for a continuity record read or write |
| Recovery | 30 seconds | Elapsed time allowed after confirmed path loss |

Each builder clamps its duration to 1 millisecond through 5 minutes. Each heartbeat must be shorter than the other endpoint's stall timeout. An explicit transport disconnect starts recovery immediately. Reduced throughput alone leaves the active route unchanged.

```rust,no_run
use std::time::Duration;
use peer_runtime::{ConnectedPeer, Error};

async fn default_budget(peer: &ConnectedPeer) -> Result<Vec<u8>, Error> {
    peer.with_default_timeout(Duration::from_secs(30), peer.call(vec![1]))
        .await.map_err(|_| Error::Timeout)?
}

async fn caller_deadline(peer: &ConnectedPeer) -> Result<Vec<u8>, Error> {
    peer.call_with_timeout(vec![2], Duration::from_secs(30)).await
}
```

The first operation pauses its budget during recovery and resumes with the remaining time. The second uses elapsed time throughout. Cancellation still takes effect during recovery. Timing out a request cannot recall work already sent to the remote application. `end_on_disconnect()` permanently disables recovery for the connection and leaves a healthy pipe usable. Explicit close and trust revocation terminate the session.

## Compatibility and evidence

Direct authenticated connections require explicit promotion on both sides through `PeerRuntime::start_session` and `accept_session` before application traffic. Nearby connections handle this internally. Temporary physical sessions have no migration channel.

The dedicated physical session exchanges a capability notification. The original PCM1 handshake remains unchanged. Peers supporting PCR2 reserve a private logical pipe for snapshots and upgrade requests and use PCJ2 to authenticate replacements. Without negotiated updates, the SDK uses the initial PCM1 endpoints and accepts legacy PCJ1 joins only during recovery. Such sessions expose no candidate watch or manual upgrade API at runtime.

The [mobile integration tests](../crates/peer-runtime/tests/mobile.rs) exercise loopback IP and simulated RFCOMM. The [continuity tests](../crates/peer-runtime/src/continuity/tests.rs) exercise acknowledgement replay and injected failures. The [Windows and Android device tests](high-speed-bluetooth.zh-CN.md) cover real RFCOMM, throughput and in-place recovery after a socket interruption. Switching between IP and Bluetooth on physical devices remains a separate hardware test.
