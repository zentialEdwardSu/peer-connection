use std::{
    collections::BTreeMap,
    io,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Instant,
};

use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JByteArray, JClass, JIntArray, JObject, JValue},
    sys::{jboolean, jbyteArray, jint, jlong, jobject, jobjectArray},
};
use peer_platform::bluetooth::{
    BluetoothAddress, BluetoothPairingMode, DEFAULT_SERVICE, RfcommEndpoint, RfcommProvider,
    RfcommService,
};
use peer_platform::{BleRole, LeaseLoss, LocalInterfaceLease, WirelessDriver};
use peer_runtime::{
    BluetoothHost, BluetoothStatus, ConnectedPeer, Connection, DiscoveryEvent, DiscoverySources,
    LinkSelection, PeerRuntime, PeerSdk, SessionPaths,
    bootstrap::{ConnectionRoute, SpakeInvitation, WifiDirectOptions},
};
use tokio::sync::{Mutex as AsyncMutex, watch};
use zeroize::Zeroizing;

use super::{
    Handle, JResult, Resource, Scope, as_u64, byte_array, bytes,
    discovery::RadioAdmission,
    duration, entry, executor, invalid,
    live_handoff::LanLease,
    lock, lookup, message, optional_array, run_operation, scope,
    session_paths::{Config, decode_link, encode_links},
    store,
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
    cleanup_done: watch::Sender<bool>,
    route: Option<Arc<NearbyRoute>>,
    prefix: u8,
    pairing: Option<Arc<Callback>>,
    radio: AsyncMutex<Option<RadioAdmission>>,
    app: Arc<super::App>,
    config: Config,
    bluetooth: BluetoothConfig,
    provider: Option<Arc<dyn RfcommProvider>>,
    statuses: Arc<Mutex<SourceStatuses>>,
}

type SourceStatuses = BTreeMap<&'static str, (bool, String)>;

static CLEANUPS: Mutex<BTreeMap<Handle, watch::Receiver<bool>>> = Mutex::new(BTreeMap::new());

impl NearbyDiscovery {
    pub(super) fn track_cleanup(&self, handle: Handle) {
        lock(&CLEANUPS).insert(handle, self.cleanup_done.subscribe());
    }

    fn released(&self, handle: Handle) {
        self.cleanup_done.send_replace(true);
        lock(&CLEANUPS).remove(&handle);
    }

    pub(super) fn close(self: Arc<Self>, handle: Handle) {
        self.stopped.send_replace(true);
        if let Some(pairing) = self.pairing.as_ref() {
            pairing.close();
        }
        if let Ok(executor) = executor() {
            executor.spawn(async move {
                let _ = self.sdk.lock().await.stop_discovery().await;
                self.radio.lock().await.take();
                self.released(handle);
            });
        } else {
            // A picker is created only after executor initialization.
            self.released(handle);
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
    monitor: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

pub(super) struct ClassicHost {
    sdk: PeerSdk,
    host: Mutex<Option<BluetoothHost>>,
    stop: watch::Sender<bool>,
    platform: Arc<crate::AndroidPlatform>,
    config: Config,
    bluetooth: BluetoothConfig,
    provider: Arc<dyn RfcommProvider>,
}

impl ClassicHost {
    pub(super) fn close(&self) {
        self.stop.send_replace(true);
        lock(&self.host).take();
    }
}

fn classic_host(handle: Handle) -> io::Result<(Handle, Arc<ClassicHost>)> {
    match lookup(handle)? {
        (owner, Resource::ClassicHost(host)) => Ok((owner, host)),
        _ => Err(invalid("invalid Classic Bluetooth listener handle")),
    }
}

impl ManagedPeer {
    pub(super) fn close(&self) {
        self.peer.close();
        if let Some(monitor) = lock(&self.monitor).take() {
            monitor.abort();
        }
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

#[derive(Clone)]
pub(super) struct BluetoothConfig {
    service: RfcommService,
    pairing: BluetoothPairingMode,
    local: Option<BluetoothAddress>,
    remote: Option<RfcommEndpoint>,
}

impl Default for BluetoothConfig {
    fn default() -> Self {
        Self {
            service: DEFAULT_SERVICE,
            pairing: BluetoothPairingMode::System,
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
        let pairing = if flags & 4 == 0 {
            BluetoothPairingMode::System
        } else {
            BluetoothPairingMode::Application
        };
        pairing.validate_service(service)?;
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
            pairing.validate_service(service)?;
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
        if flags & !7 != 0 || !remaining.is_empty() {
            return Err(malformed());
        }
        Ok(Self {
            service,
            pairing,
            local,
            remote,
        })
    }

    fn provider(&self, platform: &crate::AndroidPlatform) -> io::Result<Arc<dyn RfcommProvider>> {
        let mut provider = platform.rfcomm()?.with_pairing_mode(self.pairing);
        if let Some(address) = self.local {
            provider = provider.with_local_address(address);
        }
        Ok(Arc::new(provider))
    }

    fn paths(&self, config: &Config, provider: Option<Arc<dyn RfcommProvider>>) -> SessionPaths {
        let paths = config.paths();
        if let Some(provider) = provider {
            paths.with_bluetooth(provider, self.service, self.remote)
        } else {
            paths.without_bluetooth()
        }
    }

    pub(super) fn runtime(&self, scope: &Scope) -> PeerRuntime {
        let provider = self.provider(&scope.app.platform).ok();
        scope
            .runtime
            .with_session_paths(self.paths(&Config::default(), provider))
    }
}

#[cfg(test)]
mod bluetooth_config_tests {
    use super::*;
    use peer_platform::bluetooth::APPLICATION_SERVICE;

    #[test]
    fn pairing_flag_and_reserved_service_must_match() {
        let mut config = [0; 17];
        config[1..].copy_from_slice(&DEFAULT_SERVICE);
        assert_eq!(
            BluetoothConfig::parse(&config).unwrap().pairing,
            BluetoothPairingMode::System
        );
        config[0] = 4;
        assert!(BluetoothConfig::parse(&config).is_err());
        config[1..].copy_from_slice(&APPLICATION_SERVICE);
        assert_eq!(
            BluetoothConfig::parse(&config).unwrap().pairing,
            BluetoothPairingMode::Application
        );
        config[0] = 0;
        assert!(BluetoothConfig::parse(&config).is_err());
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
            env,
            handle,
            sources(ble, udp, 0),
            &source,
            prefix,
            index,
            network,
            &watcher,
            &pairing,
            &bluetooth,
            timeout,
            None,
            true,
            Config::default(),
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
            sources(ble, udp, 0),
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
            Config::default(),
        )
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_startNearbyWithPaths(
        handle: jlong,
        ble: jboolean,
        udp: jboolean,
        classic: jboolean,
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
        bluetooth_only: jboolean,
        fallbacks: JIntArray<'_>,
        heartbeat: jlong,
        stall: jlong,
        recovery: jlong,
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
        let config = Config::parse(
            env,
            bluetooth_only != 0,
            &fallbacks,
            heartbeat,
            stall,
            recovery,
        )?;
        start_nearby(
            env,
            handle,
            sources(ble, udp, classic),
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
            config,
        )
    }
);

fn sources(ble: jboolean, udp: jboolean, classic: jboolean) -> DiscoverySources {
    DiscoverySources {
        ble: ble != 0,
        udp: udp != 0,
        classic: classic != 0,
    }
}

jni!(
    Java_io_peerconnection_android_NativeBridge_publishClassic(
        handle: jlong,
        bluetooth: JByteArray<'_>,
        timeout: jlong,
        bluetooth_only: jboolean,
        fallbacks: JIntArray<'_>,
        heartbeat: jlong,
        stall: jlong,
        recovery: jlong,
        operation: jlong,
    ) -> jlong,
    0,
    |env| {
        let (owner, scope) = scope(handle)?;
        if owner != handle {
            return Err(
                invalid("Classic Bluetooth listener requires the main Android SDK handle").into(),
            );
        }
        let platform = scope.app.platform.clone();
        let config = Config::parse(
            env,
            bluetooth_only != 0,
            &fallbacks,
            heartbeat,
            stall,
            recovery,
        )?;
        let bluetooth = if bluetooth.is_null() {
            BluetoothConfig::default()
        } else {
            BluetoothConfig::parse(&bytes(env, &bluetooth, 45)?)?
        };
        let provider = bluetooth.provider(&platform)?;
        let runtime = scope
            .runtime
            .with_session_paths(bluetooth.paths(&config, Some(provider.clone())));
        let sdk = if config.bluetooth_only {
            PeerSdk::bluetooth(runtime, provider.clone())
        } else {
            PeerSdk::with_optional_ble(
                runtime,
                ConnectionRoute::WifiDirect(WifiDirectOptions::new(Arc::new(platform.wireless()))),
            )
            .with_rfcomm(provider.clone())
        }
        .with_timeout(duration(timeout)?);
        let host = executor()?.block_on(run_operation(handle, operation, async {
            Ok(sdk.publish_classic().await?)
        }))?;
        Ok(store(
            owner,
            Resource::ClassicHost(Arc::new(ClassicHost {
                sdk,
                host: Mutex::new(Some(host)),
                stop: watch::channel(false).0,
                platform,
                config,
                bluetooth,
                provider,
            })),
        )?)
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_classicInvitation(handle: jlong) -> jbyteArray,
    std::ptr::null_mut(),
    |env| {
        let (_, host) = classic_host(handle)?;
        let host = lock(&host.host);
        let invitation = host
            .as_ref()
            .ok_or_else(|| invalid("Classic Bluetooth listener already accepted"))?
            .open_invitation()?;
        Ok(byte_array(env, invitation.code().as_bytes())?)
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_acceptClassic(
        handle: jlong,
        operation: jlong,
    ) -> jlong,
    0,
    |_env| {
        let (owner, state) = classic_host(handle)?;
        let host = lock(&state.host)
            .take()
            .ok_or_else(|| invalid("Classic Bluetooth listener already accepted"))?;
        let mut stop = state.stop.subscribe();
        let session = executor()?.block_on(run_operation(handle, operation, async {
            tokio::select! {
                biased;
                _ = stop.wait_for(|closed| *closed) => Err(peer_runtime::Error::Disconnected.into()),
                result = state.sdk.accept_classic(host) => Ok(result?),
            }
        }))?;
        let peer = session.peer().clone();
        let monitor = if !state.config.bluetooth_only && peer.subscribe_candidates().is_some() {
            Some(executor()?.spawn(watch_session_lan(
                peer.clone(),
                state.platform.clone(),
                state.config.clone(),
                state.bluetooth.clone(),
                Some(state.provider.clone()),
                None,
            )))
        } else {
            None
        };
        save_managed_peer(owner, session, None, monitor)
    }
);

#[allow(clippy::too_many_arguments)]
fn start_nearby(
    env: &mut JNIEnv<'_>,
    handle: jlong,
    mut options: DiscoverySources,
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
    config: Config,
) -> JResult<jlong> {
    let (owner, scope) = scope(handle)?;
    if owner != handle {
        return Err(invalid("nearby discovery requires the main Android SDK handle").into());
    }
    if config.bluetooth_only && (options.udp || !source.is_null()) {
        return Err(invalid("Bluetooth-only discovery cannot use UDP or a LAN interface").into());
    }
    let timeout = duration(timeout)?;
    let bluetooth = if bluetooth.is_null() {
        BluetoothConfig::default()
    } else {
        BluetoothConfig::parse(&bytes(env, bluetooth, 45)?)?
    };
    let platform = &scope.app.platform;
    let provider = bluetooth.provider(platform).ok();
    let runtime = scope
        .runtime
        .with_session_paths(bluetooth.paths(&config, provider.clone()));
    let pairing = Callback::new(env, pairing)?;
    let prefix = u8::try_from(prefix)?;
    let route = initial_lan_route(env, source, watcher, prefix, index, network)?;
    let statuses = Arc::new(Mutex::new(SourceStatuses::new()));
    let admission = if options.ble {
        match RadioAdmission::acquire(&scope.app) {
            Ok(admission) => Some(admission),
            Err(error)
                if options.udp && route.is_some() || options.classic && provider.is_some() =>
            {
                options.ble = false;
                lock(&statuses).insert("ble", (false, error.to_string()));
                None
            }
            Err(error) => return Err(error.into()),
        }
    } else {
        None
    };
    let mut sdk = nearby_sdk(
        runtime,
        platform,
        provider.clone(),
        route.as_deref(),
        prefix,
        config.bluetooth_only,
    )?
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
    let on_status = statuses.clone();
    sdk = sdk.with_discovery_status(move |source, ready, detail| {
        lock(&on_status).insert(source, (ready, detail));
    });
    let picker = executor()?.block_on(sdk.discover_with_sources(options))?;
    let state = Arc::new(NearbyDiscovery {
        sdk: AsyncMutex::new(sdk),
        picker: AsyncMutex::new(picker),
        stopped: watch::channel(false).0,
        cleanup_done: watch::channel(false).0,
        route,
        prefix,
        pairing,
        radio: AsyncMutex::new(admission),
        app: scope.app,
        config,
        bluetooth,
        provider,
        statuses,
    });
    match store(owner, Resource::NearbyDiscovery(state.clone())) {
        Ok(handle) => Ok(handle),
        Err(error) => {
            state.close(0);
            Err(error.into())
        }
    }
}

fn initial_lan_route(
    env: &mut JNIEnv<'_>,
    source: &JByteArray<'_>,
    watcher: &JObject<'_>,
    prefix: u8,
    index: jint,
    network: jlong,
) -> JResult<Option<Arc<NearbyRoute>>> {
    if source.is_null() {
        return Ok(None);
    }
    let source: [u8; 4] = bytes(env, source, 4)?
        .try_into()
        .map_err(|_| invalid("nearby LAN requires IPv4"))?;
    let monitor =
        Callback::new(env, watcher)?.ok_or_else(|| invalid("nearby LAN watcher required"))?;
    if !(1..=32).contains(&prefix) {
        return Err(invalid("invalid nearby IPv4 prefix length").into());
    }
    Ok(Some(NearbyRoute::watch(
        monitor,
        source.into(),
        u32::try_from(index)?,
        as_u64(network),
    )?))
}

fn nearby_sdk(
    runtime: PeerRuntime,
    platform: &Arc<crate::AndroidPlatform>,
    provider: Option<Arc<dyn RfcommProvider>>,
    route: Option<&NearbyRoute>,
    prefix: u8,
    bluetooth_only: bool,
) -> JResult<PeerSdk> {
    if bluetooth_only {
        let provider = provider.ok_or_else(|| invalid("Classic Bluetooth adapter unavailable"))?;
        let driver = platform.clone();
        return Ok(
            PeerSdk::bluetooth(runtime, provider).with_ble_factory(move || Ok(driver.clone()))
        );
    }
    let wifi = Arc::new(platform.wireless());
    let has_direct = !wifi.capabilities().roles.is_empty();
    let sdk = match (route, has_direct) {
        (Some(route), true) => PeerSdk::automatic(
            runtime,
            platform.clone(),
            route.lease.clone(),
            prefix,
            WifiDirectOptions::new(wifi),
        ),
        (Some(route), false) => PeerSdk::new(
            runtime,
            platform.clone(),
            ConnectionRoute::Lan {
                interface: route.lease.clone(),
                prefix,
            },
        ),
        (None, _) => PeerSdk::new(
            runtime,
            platform.clone(),
            ConnectionRoute::WifiDirect(WifiDirectOptions::new(wifi)),
        ),
    };
    Ok(if let Some(provider) = provider {
        sdk.with_rfcomm(provider)
    } else {
        sdk
    })
}

fn encode_event(env: &mut JNIEnv<'_>, event: DiscoveryEvent) -> JResult<jobject> {
    let mut peer = None;
    let mut name = None;
    let mut rssi = i32::MIN;
    let mut short_code = -1;
    let (mut incoming, mut lan, mut ble, mut classic) = (false, false, false, false);
    let mut links = Vec::new();
    let mut incoming_links = Vec::new();
    let mut bluetooth_status = 0;
    let mut classic_address = None;
    let (kind, id, target) = match event {
        DiscoveryEvent::Upsert(device) => {
            peer = device.possible_peer();
            rssi = device.signal().map_or(i32::MIN, i32::from);
            short_code = device.short_code().map_or(-1, i32::from);
            incoming = device.incoming();
            lan = device.has_lan();
            ble = device.has_ble();
            classic = device.has_classic();
            links = device.links();
            incoming_links = device.incoming_links();
            bluetooth_status = match device.bluetooth_status() {
                BluetoothStatus::NotOffered => 0,
                BluetoothStatus::NoLocalProvider => 1,
                BluetoothStatus::NeedsBootstrap => 2,
                BluetoothStatus::ServiceDiscovered => 3,
            };
            name = device.display_name().map(|name| name.as_bytes().to_vec());
            classic_address = device
                .classic_endpoint()
                .map(|endpoint| endpoint.address.bytes());
            (0, device.id(), (0, 0))
        }
        DiscoveryEvent::Removed(id) => (1, id, (0, 0)),
        DiscoveryEvent::Merged { from, into } => (2, from, into),
    };
    let peer = optional_array(env, peer.as_ref().map(|peer| &peer[..]))?;
    let name = optional_array(env, name.as_deref())?;
    let classic_address = optional_array(env, classic_address.as_ref().map(|addr| &addr[..]))?;
    let links = JObject::from(encode_links(env, links)?);
    let incoming_links = JObject::from(encode_links(env, incoming_links)?);
    Ok(env
        .new_object(
            "io/peerconnection/android/NativeNearbyEvent",
            "(IJJJJ[BIZZZ[BZ[II[II[B)V",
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
                JValue::Bool(u8::from(classic)),
                JValue::Object(&links),
                JValue::Int(short_code),
                JValue::Object(&incoming_links),
                JValue::Int(bluetooth_status),
                JValue::Object(&classic_address),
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
    Java_io_peerconnection_android_NativeBridge_nearbySourceStatuses(handle: jlong) -> jobjectArray,
    std::ptr::null_mut(),
    |env| {
        let (_, nearby) = discovery(handle)?;
        let snapshot = lock(&nearby.statuses).clone();
        let class = "io/peerconnection/android/NativeDiscoverySourceStatus";
        let array =
            env.new_object_array(jint::try_from(snapshot.len())?, class, JObject::null())?;
        for (index, (source, (ready, detail))) in snapshot.into_iter().enumerate() {
            let name = env.auto_local(JObject::from(env.new_string(source)?));
            let detail = env.auto_local(JObject::from(env.new_string(detail)?));
            let status = env.new_object(
                class,
                "(Ljava/lang/String;ZLjava/lang/String;)V",
                &[
                    JValue::Object(&name),
                    JValue::Bool(u8::from(ready)),
                    JValue::Object(&detail),
                ],
            )?;
            let status = env.auto_local(status);
            env.set_object_array_element(&array, jint::try_from(index)?, &status)?;
        }
        Ok(array.into_raw())
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_setNearbySources(
        handle: jlong,
        ble: jboolean,
        udp: jboolean,
        classic: jboolean,
        operation: jlong,
    ) -> (),
    (),
    |_env| {
        let (_, nearby) = discovery(handle)?;
        let sources = sources(ble, udp, classic);
        if nearby.config.bluetooth_only && sources.udp {
            return Err(invalid("Bluetooth-only discovery cannot use UDP").into());
        }
        executor()?.block_on(run_operation(
            handle,
            operation,
            nearby.run(async {
                let mut radio = nearby.radio.lock().await;
                let admission = if sources.ble && radio.is_none() {
                    Some(RadioAdmission::acquire(&nearby.app)?)
                } else {
                    None
                };
                nearby
                    .sdk
                    .lock()
                    .await
                    .set_discovery_sources(sources)
                    .await?;
                lock(&nearby.statuses).retain(|source, _| match *source {
                    "ble" => sources.ble,
                    "lan" => sources.udp,
                    "classic" => sources.classic,
                    _ => false,
                });
                if let Some(admission) = admission {
                    *radio = Some(admission);
                } else if !sources.ble {
                    *radio = None;
                }
                Ok(())
            }),
        ))
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_shutdownNearby(handle: jlong) -> (),
    (),
    |_env| {
        if discovery(handle).is_ok() {
            super::close(handle);
        }
        let Some(mut cleanup) = lock(&CLEANUPS).get(&handle).cloned() else {
            return Ok(());
        };
        executor()?.block_on(async {
            let _ = cleanup.wait_for(|done| *done).await;
        });
        Ok(())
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
    |_env| { connect_nearby(handle, round, row, operation, None, None) }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_connectNearbyVia(
        handle: jlong,
        round: jlong,
        row: jlong,
        selection: jint,
        operation: jlong,
    ) -> jlong,
    0,
    |_env| {
        connect_nearby(
            handle,
            round,
            row,
            operation,
            Some(decode_link(selection)?),
            None,
        )
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_connectClassicPinned(
        handle: jlong,
        round: jlong,
        row: jlong,
        peer: JByteArray<'_>,
        operation: jlong,
    ) -> jlong,
    0,
    |env| {
        let peer = bytes(env, &peer, 32)?
            .try_into()
            .map_err(|_| invalid("expected a 32-byte peer identity"))?;
        connect_nearby(handle, round, row, operation, None, Some(peer))
    }
);

fn connect_nearby(
    handle: jlong,
    round: jlong,
    row: jlong,
    operation: jlong,
    link: Option<LinkSelection>,
    pin: Option<peer_runtime::PeerId>,
) -> JResult<jlong> {
    let (owner, nearby) = discovery(handle)?;
    let id = (as_u64(round), as_u64(row));
    let session = executor()?.block_on(run_operation(
        handle,
        operation,
        nearby.run(async {
            let mut sdk = nearby.sdk.lock().await;
            let session = if let Some(pin) = pin {
                sdk.connect_classic_pinned_by_id(id, pin).await?
            } else if let Some(link) = link {
                sdk.connect_by_id_via(id, link).await?
            } else {
                sdk.connect_by_id(id).await?
            };
            nearby.stopped.send_replace(true);
            Ok(session)
        }),
    ))?;
    let connected = session.peer().clone();
    let monitor = if !nearby.config.bluetooth_only && connected.subscribe_candidates().is_some() {
        Some(executor()?.spawn(watch_session_lan(
            connected.clone(),
            nearby.app.platform.clone(),
            nearby.config.clone(),
            nearby.bluetooth.clone(),
            nearby.provider.clone(),
            nearby.route.clone().map(|route| (route, nearby.prefix)),
        )))
    } else {
        None
    };
    save_managed_peer(owner, session, nearby.route.clone(), monitor)
}

fn save_managed_peer(
    owner: Handle,
    session: Connection,
    route: Option<Arc<NearbyRoute>>,
    monitor: Option<tokio::task::JoinHandle<()>>,
) -> JResult<jlong> {
    let peer = Arc::new(ManagedPeer {
        peer: session.peer().clone(),
        session: Mutex::new(Some(session)),
        route,
        monitor: Mutex::new(monitor),
    });
    match store(owner, Resource::NearbyPeer(peer.clone())) {
        Ok(handle) => Ok(handle),
        Err(error) => {
            peer.close();
            Err(error.into())
        }
    }
}

async fn watch_session_lan(
    peer: ConnectedPeer,
    platform: Arc<crate::AndroidPlatform>,
    config: Config,
    bluetooth: BluetoothConfig,
    provider: Option<Arc<dyn RfcommProvider>>,
    mut initial: Option<(Arc<NearbyRoute>, u8)>,
) {
    let mut current: Option<(Arc<NearbyRoute>, u8)> = None;
    let mut refresh = tokio::time::interval(std::time::Duration::from_secs(2));
    loop {
        tokio::select! {
            () = peer.wait_closed() => break,
            _ = refresh.tick() => {}
        }
        if current
            .as_ref()
            .is_some_and(|(route, _)| !route.lease.is_lost())
        {
            continue;
        }
        let candidate =
            if let Some(route) = initial.take().filter(|(route, _)| !route.lease.is_lost()) {
                Some(route)
            } else {
                let platform = platform.clone();
                tokio::task::spawn_blocking(move || NearbyRoute::current(&platform).ok().flatten())
                    .await
                    .ok()
                    .flatten()
                    .filter(|(route, _)| !route.lease.is_lost())
            };
        if current.is_none() && candidate.is_none() {
            continue;
        }
        let mut paths = bluetooth.paths(&config, provider.clone());
        if let Some((route, prefix)) = &candidate {
            paths = paths.with_picker_lan(route.lease.clone(), *prefix);
        }
        if peer.update_session_paths(paths).await.is_ok() {
            current = candidate;
        }
    }
}
