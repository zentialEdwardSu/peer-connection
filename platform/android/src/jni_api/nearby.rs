use std::{
    io,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Instant,
};

use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JByteArray, JClass, JObject, JValue},
    sys::{jboolean, jint, jlong, jobject},
};
use peer_platform::bluetooth::{
    BluetoothAddress, DEFAULT_SERVICE, RfcommEndpoint, RfcommService, validate_service,
};
use peer_platform::{BleRole, LeaseLoss, LocalInterfaceLease, WirelessDriver};
use peer_runtime::{
    ConnectedPeer, Connection, DiscoveryEvent, DiscoveryOptions, PeerRuntime, PeerSdk,
    SessionPaths,
    bootstrap::{ConnectionRoute, SpakeInvitation, WifiDirectOptions},
};
use tokio::sync::{Mutex as AsyncMutex, watch};
use zeroize::Zeroizing;

use super::{
    Handle, JResult, Resource, Scope, as_u64, bytes, discovery::RadioAdmission, duration, entry,
    executor, invalid, live_handoff::LanLease, lock, lookup, message, optional_array,
    run_operation, scope, store,
};
use crate::rfcomm::with_env;

struct Callback {
    vm: JavaVM,
    java: GlobalRef,
}

impl Callback {
    fn new(env: &mut JNIEnv<'_>, java: &JObject<'_>) -> jni::errors::Result<Option<Arc<Self>>> {
        if java.is_null() {
            return Ok(None);
        }
        Ok(Some(Arc::new(Self {
            vm: env.get_java_vm()?,
            java: env.new_global_ref(java)?,
        })))
    }

    fn close(&self) {
        let _ = with_env(&self.vm, "close nearby callback", |env| {
            env.call_method(self.java.as_obj(), "close", "()V", &[])?
                .v()
        });
    }

    fn exchange(
        &self,
        role: BleRole,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<SpakeInvitation> {
        let remaining = || deadline.saturating_duration_since(Instant::now());
        if cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let invitation = (role == BleRole::Peripheral)
            .then(|| SpakeInvitation::generate(remaining()))
            .transpose()
            .map_err(message)?;
        let display_code = invitation
            .as_ref()
            .map(SpakeInvitation::code)
            .transpose()
            .map_err(message)?;
        let timeout = i64::try_from(remaining().as_millis()).map_err(io::Error::other)?;
        let response = with_env(&self.vm, "request nearby invitation", |env| {
            let code = match display_code {
                Some(display_code) => JObject::from(env.byte_array_from_slice(display_code)?),
                None => JObject::null(),
            };
            let reply = env
                .call_method(
                    self.java.as_obj(),
                    "exchange",
                    "([BJ)[B",
                    &[JValue::Object(&code), JValue::Long(timeout)],
                )?
                .l()?;
            if reply.is_null() {
                return Ok(None);
            }
            let reply = JByteArray::from(reply);
            if env.get_array_length(&reply)? != if invitation.is_some() { 0 } else { 6 } {
                return Ok(None);
            }
            let data = Zeroizing::new(env.convert_byte_array(&reply)?);
            if !data.is_empty() {
                env.set_byte_array_region(&reply, 0, &[0; 6])?;
            }
            Ok(Some(data))
        })?;
        if cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let response = response.ok_or_else(|| {
            io::Error::new(io::ErrorKind::PermissionDenied, "nearby pairing declined")
        })?;
        if let Some(invitation) = invitation {
            return Ok(invitation);
        }
        let code = std::str::from_utf8(&response).map_err(io::Error::other)?;
        SpakeInvitation::new(code, remaining()).map_err(message)
    }
}

impl Drop for Callback {
    fn drop(&mut self) {
        self.close();
    }
}

pub(super) struct NearbyRoute {
    pub(super) lease: Arc<LanLease>,
    monitor: Arc<Callback>,
    token: jlong,
}

type Monitors = std::collections::HashMap<jlong, std::sync::Weak<LanLease>>;
static MONITORS: std::sync::LazyLock<Mutex<Monitors>> = std::sync::LazyLock::new(Mutex::default);
static NEXT_MONITOR: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);

impl NearbyRoute {
    fn watch(
        monitor: Arc<Callback>,
        source: Ipv4Addr,
        index: u32,
        network: u64,
    ) -> io::Result<Arc<Self>> {
        let route = Arc::new(Self {
            lease: Arc::new(LanLease::new(source, index, network, LeaseLoss::default())),
            monitor,
            token: NEXT_MONITOR.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        });
        route.start()?;
        Ok(route)
    }

    pub(super) fn current(
        platform: &crate::AndroidPlatform,
    ) -> io::Result<Option<(Arc<Self>, u8)>> {
        let monitor = platform.java(|env, adapter| {
            let watcher = env
                .call_method(
                    adapter,
                    "nearbyLan",
                    "()Lio/peerconnection/android/NativeNearbyLan;",
                    &[],
                )?
                .l()?;
            Callback::new(env, &watcher)
        })?;
        let Some(monitor) = monitor else {
            return Ok(None);
        };
        let (source, prefix, index, network) =
            with_env(&monitor.vm, "read nearby network", |env| {
                let watcher = monitor.java.as_obj();
                let source =
                    JByteArray::from(env.call_method(watcher, "source", "()[B", &[])?.l()?);
                Ok((
                    env.convert_byte_array(&source)?,
                    env.call_method(watcher, "prefix", "()I", &[])?.i()?,
                    env.call_method(watcher, "index", "()I", &[])?.i()?,
                    env.call_method(watcher, "network", "()J", &[])?.j()?,
                ))
            })?;
        let source: [u8; 4] = source
            .try_into()
            .map_err(|_| invalid("nearby LAN requires IPv4"))?;
        if !(1..=32).contains(&prefix) || index <= 0 || network == 0 {
            return Err(invalid("invalid Android LAN route"));
        }
        let route = Self::watch(
            monitor,
            source.into(),
            u32::try_from(index).map_err(message)?,
            as_u64(network),
        )?;
        Ok(Some((route, u8::try_from(prefix).map_err(message)?)))
    }

    fn start(&self) -> io::Result<()> {
        lock(&MONITORS).insert(self.token, Arc::downgrade(&self.lease));
        let available = with_env(&self.monitor.vm, "bind nearby network", |env| {
            env.call_method(
                self.monitor.java.as_obj(),
                "bind",
                "(J)Z",
                &[JValue::Long(self.token)],
            )?
            .z()
        })?;
        if !available {
            self.lease.loss().mark_lost();
        }
        Ok(())
    }
}

impl Drop for NearbyRoute {
    fn drop(&mut self) {
        lock(&MONITORS).remove(&self.token);
    }
}

jni!(
    Java_io_peerconnection_android_NativeBridge_nearbyLanLost(token: jlong) -> (),
    (),
    |_env| {
        let lease = lock(&MONITORS)
            .get(&token)
            .and_then(std::sync::Weak::upgrade);
        if let Some(lease) = lease {
            lease.loss().mark_lost();
        }
        Ok(())
    }
);

pub(super) struct NearbyDiscovery {
    sdk: AsyncMutex<PeerSdk>,
    picker: AsyncMutex<peer_runtime::Discovery>,
    stopped: watch::Sender<bool>,
    route: Option<Arc<NearbyRoute>>,
    pairing: Option<Arc<Callback>>,
    _radio: Option<RadioAdmission>,
}

impl NearbyDiscovery {
    pub(super) fn close(self: Arc<Self>) {
        self.stopped.send_replace(true);
        if let Some(pairing) = self.pairing.as_ref() {
            pairing.close();
        }
        if let Ok(executor) = executor() {
            executor.spawn(async move {
                let _ = self.sdk.lock().await.stop_discovery().await;
            });
        }
    }

    async fn run<T>(&self, work: impl Future<Output = JResult<T>>) -> JResult<T> {
        let mut stopped = self.stopped.subscribe();
        tokio::select! {
            biased;
            _ = stopped.wait_for(|stopped| *stopped) => Err(peer_runtime::Error::Disconnected.into()),
            result = work => result,
        }
    }
}

pub(super) struct ManagedPeer {
    pub(super) peer: ConnectedPeer,
    session: Mutex<Option<Connection>>,
    route: Option<Arc<NearbyRoute>>,
}

impl ManagedPeer {
    pub(super) fn close(&self) {
        self.peer.close();
        if let Some(session) = lock(&self.session).take()
            && let Ok(executor) = executor()
        {
            let route = self.route.clone();
            executor.spawn(async move {
                let _ = session.shutdown().await;
                drop(route);
            });
        }
    }
}

fn discovery(handle: Handle) -> io::Result<(Handle, Arc<NearbyDiscovery>)> {
    match lookup(handle)? {
        (owner, Resource::NearbyDiscovery(state)) => Ok((owner, state)),
        _ => Err(invalid("invalid nearby discovery handle")),
    }
}

pub(super) struct BluetoothConfig {
    service: RfcommService,
    local: Option<BluetoothAddress>,
    remote: Option<RfcommEndpoint>,
}

impl Default for BluetoothConfig {
    fn default() -> Self {
        Self {
            service: DEFAULT_SERVICE,
            local: None,
            remote: None,
        }
    }
}

impl BluetoothConfig {
    fn parse(encoded: &[u8]) -> io::Result<Self> {
        let malformed = || invalid("invalid nearby RFCOMM configuration");
        let (&flags, payload) = encoded.split_first().ok_or_else(malformed)?;
        let (&service, remaining) = payload.split_first_chunk::<16>().ok_or_else(malformed)?;
        validate_service(service)?;
        let (local, remaining) = if flags & 1 != 0 {
            let (&address, remaining) = remaining.split_first_chunk::<6>().ok_or_else(malformed)?;
            (Some(BluetoothAddress::new(address)?), remaining)
        } else {
            (None, remaining)
        };
        let (remote, remaining) = if flags & 2 != 0 {
            let (&address, remaining) = remaining.split_first_chunk::<6>().ok_or_else(malformed)?;
            let (&service, remaining) =
                remaining.split_first_chunk::<16>().ok_or_else(malformed)?;
            validate_service(service)?;
            (
                Some(RfcommEndpoint {
                    address: BluetoothAddress::new(address)?,
                    service,
                }),
                remaining,
            )
        } else {
            (None, remaining)
        };
        if flags & !3 != 0 || !remaining.is_empty() {
            return Err(malformed());
        }
        Ok(Self {
            service,
            local,
            remote,
        })
    }

    pub(super) fn runtime(&self, scope: &Scope) -> PeerRuntime {
        let Ok(mut provider) = scope.app.platform.rfcomm() else {
            // Keep the session extension available when Classic is unavailable.
            return scope.runtime.with_session_paths(SessionPaths::default());
        };
        if let Some(address) = self.local {
            provider = provider.with_local_address(address);
        }
        scope
            .runtime
            .with_session_paths(SessionPaths::default().with_bluetooth(
                Arc::new(provider),
                self.service,
                self.remote,
            ))
    }
}

jni!(
    Java_io_peerconnection_android_NativeBridge_startNearby(
        handle: jlong,
        ble: jboolean,
        udp: jboolean,
        source: JByteArray<'_>,
        prefix: jint,
        index: jint,
        network: jlong,
        watcher: JObject<'_>,
        pairing: JObject<'_>,
        bluetooth: JByteArray<'_>,
        timeout: jlong,
    ) -> jlong,
    0,
    |env| {
        start_nearby(
            env, handle, ble, udp, &source, prefix, index, network, &watcher, &pairing, &bluetooth,
            timeout, None, true,
        )
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_startNearbyConfigured(
        handle: jlong,
        ble: jboolean,
        udp: jboolean,
        source: JByteArray<'_>,
        prefix: jint,
        index: jint,
        network: jlong,
        watcher: JObject<'_>,
        pairing: JObject<'_>,
        bluetooth: JByteArray<'_>,
        timeout: jlong,
        device_name: JByteArray<'_>,
        foreground: jboolean,
    ) -> jlong,
    0,
    |env| {
        let name = if device_name.is_null() {
            None
        } else {
            Some(
                String::from_utf8(bytes(env, &device_name, PeerSdk::MAX_DEVICE_NAME_BYTES)?)
                    .map_err(|_| invalid("invalid UTF-8 device name"))?,
            )
        };
        start_nearby(
            env,
            handle,
            ble,
            udp,
            &source,
            prefix,
            index,
            network,
            &watcher,
            &pairing,
            &bluetooth,
            timeout,
            name.as_deref(),
            foreground != 0,
        )
    }
);

#[allow(clippy::too_many_arguments)]
fn start_nearby(
    env: &mut JNIEnv<'_>,
    handle: jlong,
    ble: jboolean,
    udp: jboolean,
    source: &JByteArray<'_>,
    prefix: jint,
    index: jint,
    network: jlong,
    watcher: &JObject<'_>,
    pairing: &JObject<'_>,
    bluetooth: &JByteArray<'_>,
    timeout: jlong,
    device_name: Option<&str>,
    foreground: bool,
) -> JResult<jlong> {
    let (owner, scope) = scope(handle)?;
    if owner != handle {
        return Err(invalid("nearby discovery requires the main Android SDK handle").into());
    }
    let options = DiscoveryOptions {
        ble: ble != 0,
        udp: udp != 0,
    };
    if !options.ble && !options.udp {
        return Err(invalid("enable BLE, UDP, or both").into());
    }
    let timeout = duration(timeout)?;
    let bluetooth = if bluetooth.is_null() {
        BluetoothConfig::default()
    } else {
        BluetoothConfig::parse(&bytes(env, bluetooth, 45)?)?
    };
    let runtime = bluetooth.runtime(&scope);
    let pairing = Callback::new(env, pairing)?;
    let route = if source.is_null() {
        None
    } else {
        let source: [u8; 4] = bytes(env, source, 4)?
            .try_into()
            .map_err(|_| invalid("nearby LAN requires IPv4"))?;
        let monitor =
            Callback::new(env, watcher)?.ok_or_else(|| invalid("nearby LAN watcher required"))?;
        if !(1..=32).contains(&prefix) {
            return Err(invalid("invalid nearby IPv4 prefix length").into());
        }
        Some(NearbyRoute::watch(
            monitor,
            source.into(),
            u32::try_from(index)?,
            as_u64(network),
        )?)
    };
    let platform = &scope.app.platform;
    let admission = if options.ble {
        Some(RadioAdmission::acquire(&scope.app)?)
    } else {
        None
    };
    let wifi = Arc::new(platform.wireless());
    let has_direct = !wifi.capabilities().roles.is_empty();
    let mut sdk = match (route.as_ref(), admission.is_some(), has_direct) {
        (Some(route), true, true) => PeerSdk::automatic(
            runtime,
            platform.clone(),
            route.lease.clone(),
            u8::try_from(prefix)?,
            WifiDirectOptions::new(wifi),
        ),
        (Some(route), true, false) => PeerSdk::new(
            runtime,
            platform.clone(),
            ConnectionRoute::Lan {
                interface: route.lease.clone(),
                prefix: u8::try_from(prefix)?,
            },
        ),
        (Some(route), false, _) => {
            PeerSdk::lan(runtime, route.lease.clone(), u8::try_from(prefix)?)
        }
        (None, true, _) => PeerSdk::new(
            runtime,
            platform.clone(),
            ConnectionRoute::WifiDirect(WifiDirectOptions::new(wifi)),
        ),
        (None, false, _) => PeerSdk::with_optional_ble(
            runtime,
            ConnectionRoute::WifiDirect(WifiDirectOptions::new(wifi)),
        ),
    }
    .with_timeout(timeout)
    .with_foreground(foreground)
    .prefer_wifi_direct_owner();
    if let Some(name) = device_name {
        sdk = sdk.with_device_name(name)?;
    }
    if let Some(callback) = pairing.clone() {
        sdk = sdk.with_pairing(move |role, deadline, cancelled| {
            callback.exchange(role, deadline, cancelled)
        });
    }
    let picker = executor()?.block_on(sdk.discover_with_options(options))?;
    Ok(store(
        owner,
        Resource::NearbyDiscovery(Arc::new(NearbyDiscovery {
            sdk: AsyncMutex::new(sdk),
            picker: AsyncMutex::new(picker),
            stopped: watch::channel(false).0,
            route,
            pairing,
            _radio: admission,
        })),
    )?)
}

fn encode_event(env: &mut JNIEnv<'_>, event: DiscoveryEvent) -> JResult<jobject> {
    let mut peer = None;
    let mut name = None;
    let mut rssi = i32::MIN;
    let (mut incoming, mut lan, mut ble) = (false, false, false);
    let (kind, id, target) = match event {
        DiscoveryEvent::Upsert(device) => {
            peer = device.possible_peer();
            rssi = device.signal().map_or(i32::MIN, i32::from);
            incoming = device.incoming();
            lan = device.has_lan();
            ble = device.has_ble();
            name = device.display_name().map(|name| name.as_bytes().to_vec());
            (0, device.id(), (0, 0))
        }
        DiscoveryEvent::Removed(id) => (1, id, (0, 0)),
        DiscoveryEvent::Merged { from, into } => (2, from, into),
    };
    let peer = optional_array(env, peer.as_ref().map(|peer| &peer[..]))?;
    let name = optional_array(env, name.as_deref())?;
    Ok(env
        .new_object(
            "io/peerconnection/android/NativeNearbyEvent",
            "(IJJJJ[BIZZZ[B)V",
            &[
                JValue::Int(kind),
                JValue::Long(super::as_jlong(id.0)),
                JValue::Long(super::as_jlong(id.1)),
                JValue::Long(super::as_jlong(target.0)),
                JValue::Long(super::as_jlong(target.1)),
                JValue::Object(&peer),
                JValue::Int(rssi),
                JValue::Bool(u8::from(incoming)),
                JValue::Bool(u8::from(lan)),
                JValue::Bool(u8::from(ble)),
                JValue::Object(&name),
            ],
        )?
        .into_raw())
}

jni!(
    Java_io_peerconnection_android_NativeBridge_pollNearby(
        handle: jlong,
        timeout: jlong,
        operation: jlong,
    ) -> jobject,
    std::ptr::null_mut(),
    |env| {
        let (_, nearby) = discovery(handle)?;
        let timeout = duration(timeout)?;
        let event = executor()?.block_on(run_operation(
            handle,
            operation,
            nearby.run(async {
                // Polling must never occupy the SDK lock needed by selection or shutdown.
                let work = async { nearby.picker.lock().await.next_event().await };
                match tokio::time::timeout(timeout, work).await {
                    Ok(event) => Ok(Some(event?)),
                    Err(_) => Ok(None),
                }
            }),
        ))?;
        event.map_or(Ok(std::ptr::null_mut()), |event| encode_event(env, event))
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_connectNearby(
        handle: jlong,
        round: jlong,
        row: jlong,
        operation: jlong,
    ) -> jlong,
    0,
    |_env| {
        let (owner, nearby) = discovery(handle)?;
        let session = executor()?.block_on(run_operation(
            handle,
            operation,
            nearby.run(async {
                let session = nearby
                    .sdk
                    .lock()
                    .await
                    .connect_by_id((as_u64(round), as_u64(row)))
                    .await?;
                nearby.stopped.send_replace(true);
                Ok(session)
            }),
        ))?;
        let peer = Arc::new(ManagedPeer {
            peer: session.peer().clone(),
            session: Mutex::new(Some(session)),
            route: nearby.route.clone(),
        });
        match store(owner, Resource::NearbyPeer(peer.clone())) {
            Ok(handle) => Ok(handle),
            Err(error) => {
                peer.close();
                Err(error.into())
            }
        }
    }
);
