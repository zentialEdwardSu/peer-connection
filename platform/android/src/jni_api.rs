use std::{
    collections::HashMap,
    io,
    ops::Range,
    path::Path,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
    time::{Duration, Instant},
};

use jni::{
    JNIEnv,
    objects::{JByteArray, JClass, JObject, JString, JValue},
    sys::{jboolean, jbyte, jbyteArray, jint, jlong, jobject, jobjectArray, jstring},
};
use peer_platform::{
    AttemptScope, BleCandidate, BleDriver, BleEvent, BleFailure, BleGeneration, BleLinkId, BleRole,
    BleStartState, CandidateId, ConnectionPolicy, WifiRole, WirelessAttempt, WirelessPlan,
};
use peer_runtime::bootstrap::diagnostic::{Mode, Mtu};
use peer_runtime::{
    Carrier, ConnectedPeer, Event, Host, IncomingCall, IncomingPipe, InvitationIssuer, PeerRuntime,
    Pipe, PipeReader, PipeWriter, TransportPolicy,
};
use tokio::sync::{Mutex as AsyncMutex, watch};

use crate::android::{
    AndroidPlatform, DUAL_DISCOVERY_FLAG, LeaseInfo, Request, address, as_jlong, as_u64, invalid,
    lock, message,
};

type JResult<T> = Result<T, Box<dyn std::error::Error>>;
type Handle = i64;

struct App {
    platform: Arc<AndroidPlatform>,
    slot: AttemptScope,
    pending: Mutex<Option<ScheduledPreparation>>,
    discovery_active: AtomicBool,
}

struct ScheduledPreparation {
    attempt: WirelessAttempt,
    running: bool,
}

impl App {
    fn begin(&self, request: Request) -> io::Result<WirelessAttempt> {
        let mut pending = lock(&self.pending);
        let pending = pending
            .as_mut()
            .filter(|pending| attempt_key(&pending.attempt) == request)
            .ok_or_else(|| invalid("wireless operation cancelled or unavailable"))?;
        if pending.running {
            return Err(invalid("wireless operation already running"));
        }
        pending.running = true;
        Ok(pending.attempt.clone())
    }

    fn take(&self, request: Request) -> Option<WirelessAttempt> {
        let mut pending = lock(&self.pending);
        if pending
            .as_ref()
            .is_some_and(|pending| attempt_key(&pending.attempt) == request)
        {
            pending.take().map(|entry| entry.attempt)
        } else {
            None
        }
    }
}

fn attempt_key(attempt: &WirelessAttempt) -> Request {
    (attempt.request_id(), attempt.generation())
}

struct PendingPreparation<'a>(&'a App, Request);

impl Drop for PendingPreparation<'_> {
    fn drop(&mut self) {
        self.0.take(self.1);
    }
}

#[derive(Clone)]
struct Scope {
    app: Arc<App>,
    runtime: PeerRuntime,
}

struct HostHandle {
    address: String,
    quic: Option<String>,
    issuer: InvitationIssuer,
    host: AsyncMutex<Host>,
    stop: watch::Sender<bool>,
}

struct PipeHandle {
    carrier: Carrier,
    reader: AsyncMutex<(PipeReader, Vec<u8>)>,
    writer: AsyncMutex<(PipeWriter, Vec<u8>)>,
    stop: watch::Sender<bool>,
}

struct BleHandle {
    platform: Arc<AndroidPlatform>,
    diagnostic: Mutex<()>,
    closed: AtomicBool,
    lan_loss: peer_platform::LeaseLoss,
}

impl PipeHandle {
    async fn run<T, E: From<peer_runtime::Error>>(
        &self,
        operation: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        let mut stop = self.stop.subscribe();
        tokio::select! {
            biased;
            _ = stop.wait_for(|closed| *closed) => Err(peer_runtime::Error::Disconnected.into()),
            result = operation => result,
        }
    }
}

#[derive(Clone)]
enum Resource {
    Scope(Scope),
    Ble(Arc<BleHandle>),
    Host(Arc<HostHandle>),
    Peer(ConnectedPeer),
    Call(Arc<Mutex<Option<IncomingCall>>>),
    IncomingPipe(Arc<Mutex<Option<IncomingPipe>>>),
    Pipe(Arc<PipeHandle>),
    Operation(watch::Sender<bool>),
    Discovery(Arc<discovery::DiscoveryHandle>),
    Selection(Arc<Mutex<Option<discovery::Selection>>>),
    HandoffRequest(Arc<live_handoff::PendingHandoff>),
    Handoff(Arc<Mutex<Option<live_handoff::LiveHandoff>>>),
}

struct Entry {
    owner: Handle,
    resource: Resource,
}

static HANDLES: OnceLock<Mutex<HashMap<Handle, Entry>>> = OnceLock::new();
static NEXT: AtomicI64 = AtomicI64::new(1);
static EXECUTOR: OnceLock<Result<tokio::runtime::Runtime, io::Error>> = OnceLock::new();

fn entries() -> &'static Mutex<HashMap<Handle, Entry>> {
    HANDLES.get_or_init(Mutex::default)
}
fn next() -> io::Result<Handle> {
    NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        value.checked_add(1)
    })
    .map_err(|_| message("JNI handle limit exhausted"))
}
fn executor() -> io::Result<&'static tokio::runtime::Runtime> {
    EXECUTOR
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
        })
        .as_ref()
        .map_err(message)
}
fn lookup(handle: Handle) -> io::Result<(Handle, Resource)> {
    lock(entries())
        .get(&handle)
        .map(|entry| (entry.owner, entry.resource.clone()))
        .ok_or_else(|| invalid("closed or invalid JNI handle"))
}
fn store(owner: Handle, resource: Resource) -> io::Result<Handle> {
    let handle = next()?;
    let mut entries = lock(entries());
    if !entries.contains_key(&owner) {
        return Err(message("Android SDK closed"));
    }
    entries.insert(handle, Entry { owner, resource });
    Ok(handle)
}
fn scope(handle: Handle) -> io::Result<(Handle, Scope)> {
    match lookup(handle)? {
        (owner, Resource::Scope(scope)) => Ok((owner, scope)),
        _ => Err(invalid("invalid SDK handle")),
    }
}
fn app(handle: Handle) -> io::Result<Arc<App>> {
    Ok(scope(handle)?.1.app)
}
fn ble_platform(handle: Handle) -> io::Result<Arc<AndroidPlatform>> {
    match lookup(handle)?.1 {
        Resource::Scope(scope) => Ok(scope.app.platform.clone()),
        Resource::Ble(ble) => Ok(ble.platform.clone()),
        _ => Err(invalid("invalid BLE platform handle")),
    }
}
fn legacy_ble_platform(handle: Handle) -> io::Result<Arc<AndroidPlatform>> {
    let platform = ble_platform(handle)?;
    if platform.supports_dual_discovery() {
        return Err(invalid(
            "Use the discovery session for BLE on this Android SDK",
        ));
    }
    Ok(platform)
}
fn host(handle: Handle) -> io::Result<(Handle, Arc<HostHandle>)> {
    match lookup(handle)? {
        (owner, Resource::Host(host)) => Ok((owner, host)),
        _ => Err(invalid("invalid host handle")),
    }
}
fn peer(handle: Handle) -> io::Result<ConnectedPeer> {
    match lookup(handle)? {
        (_, Resource::Peer(peer)) => Ok(peer),
        _ => Err(invalid("invalid peer handle")),
    }
}
fn pipe(handle: Handle) -> io::Result<Arc<PipeHandle>> {
    match lookup(handle)?.1 {
        Resource::Pipe(pipe) => Ok(pipe),
        _ => Err(invalid("invalid pipe handle")),
    }
}
fn save_pipe(owner: Handle, pipe: Pipe) -> io::Result<Handle> {
    let carrier = pipe.carrier();
    let (reader, writer) = pipe.split();
    store(
        owner,
        Resource::Pipe(Arc::new(PipeHandle {
            carrier,
            reader: AsyncMutex::new((reader, Vec::new())),
            writer: AsyncMutex::new((writer, Vec::new())),
            stop: watch::channel(false).0,
        })),
    )
}
fn close_resource(resource: Resource) {
    match resource {
        Resource::Peer(peer) => peer.close(),
        Resource::Ble(ble) => {
            ble.closed.store(true, Ordering::Release);
            ble.lan_loss.mark_lost();
            ble.platform.close();
        }
        Resource::Pipe(pipe) => {
            pipe.stop.send_replace(true);
        }
        Resource::Host(host) => {
            host.stop.send_replace(true);
        }
        Resource::Operation(stop) => {
            stop.send_replace(true);
        }
        Resource::Scope(scope) => {
            if let Some(lease) = scope.runtime.wireless_lease() {
                let _ = lease.close();
            } else {
                scope.app.platform.close();
            }
        }
        Resource::Discovery(discovery) => cleanup_background(move || drop(discovery)),
        Resource::Selection(selection) => cleanup_background(move || drop(lock(&selection).take())),
        Resource::HandoffRequest(request) => {
            request.cancel();
            cleanup_background(move || request.release_selection());
        }
        Resource::Handoff(session) => cleanup_background(move || drop(lock(&session).take())),
        _ => {}
    }
}

fn cleanup_background(cleanup: impl FnOnce() + Send + 'static) {
    if let Ok(executor) = executor() {
        executor.spawn_blocking(cleanup);
    } else {
        std::thread::spawn(cleanup);
    }
}

fn close(handle: Handle) {
    let removed = {
        let mut entries = lock(entries());
        let Some(entry) = entries.remove(&handle) else {
            return;
        };
        let mut resources = vec![entry.resource];
        let mut parents = vec![handle];
        while let Some(parent) = parents.pop() {
            let children: Vec<_> = entries
                .iter()
                .filter_map(|(&id, child)| (child.owner == parent).then_some(id))
                .collect();
            for id in children {
                if let Some(child) = entries.remove(&id) {
                    parents.push(id);
                    resources.push(child.resource);
                }
            }
        }
        resources
    };
    for resource in removed.into_iter().rev() {
        close_resource(resource);
    }
}
fn string(env: &mut JNIEnv<'_>, value: &JString<'_>) -> io::Result<String> {
    Ok(env.get_string(value).map_err(message)?.into())
}
fn bytes(env: &JNIEnv<'_>, value: &JByteArray<'_>, limit: usize) -> io::Result<Vec<u8>> {
    let len = usize::try_from(env.get_array_length(value).map_err(message)?)
        .map_err(|_| invalid("invalid JNI buffer length"))?;
    if len > limit {
        return Err(invalid("JNI buffer exceeds its limit"));
    }
    env.convert_byte_array(value).map_err(message)
}
fn byte_range(
    env: &JNIEnv<'_>,
    array: &JByteArray<'_>,
    offset: jint,
    length: jint,
) -> io::Result<Range<jint>> {
    let array_len = env.get_array_length(array).map_err(message)?;
    let end = offset
        .checked_add(length)
        .ok_or_else(|| invalid("JNI byte range overflow"))?;
    if offset < 0 || length < 0 || end > array_len {
        return Err(invalid("JNI byte range exceeds its array"));
    }
    Ok(offset..end)
}

#[allow(
    unsafe_code,
    reason = "JNI represents unsigned bytes as signed Java bytes"
)]
fn read_byte_range(
    env: &JNIEnv<'_>,
    input: &JByteArray<'_>,
    offset: jint,
    scratch: &mut [u8],
) -> jni::errors::Result<()> {
    // SAFETY: jbyte is i8. Both integer types share size, alignment and all bit patterns.
    let signed = unsafe {
        std::slice::from_raw_parts_mut(scratch.as_mut_ptr().cast::<jbyte>(), scratch.len())
    };
    env.get_byte_array_region(input, offset, signed)
}

#[allow(
    unsafe_code,
    reason = "JNI represents unsigned bytes as signed Java bytes"
)]
fn write_byte_range(
    env: &JNIEnv<'_>,
    output: &JByteArray<'_>,
    offset: jint,
    scratch: &[u8],
) -> jni::errors::Result<()> {
    // SAFETY: jbyte is i8. Both integer types share size, alignment and all bit patterns.
    let signed =
        unsafe { std::slice::from_raw_parts(scratch.as_ptr().cast::<jbyte>(), scratch.len()) };
    env.set_byte_array_region(output, offset, signed)
}

fn optional_bytes(
    env: &JNIEnv<'_>,
    value: &JByteArray<'_>,
    limit: usize,
) -> io::Result<Option<Vec<u8>>> {
    if value.is_null() {
        Ok(None)
    } else {
        bytes(env, value, limit).map(Some)
    }
}
fn byte_array(env: &JNIEnv<'_>, value: &[u8]) -> jni::errors::Result<jbyteArray> {
    Ok(env.byte_array_from_slice(value)?.into_raw())
}
fn optional_array<'a>(env: &JNIEnv<'a>, value: Option<&[u8]>) -> jni::errors::Result<JObject<'a>> {
    value.map_or_else(
        || Ok(JObject::null()),
        |bytes| env.byte_array_from_slice(bytes).map(Into::into),
    )
}
fn duration(ms: i64) -> io::Result<Duration> {
    let millis = u64::try_from(ms).map_err(|_| invalid("negative Android JNI timeout"))?;
    if millis > 120_000 {
        return Err(invalid("Android JNI timeout exceeds 120 seconds"));
    }
    Ok(Duration::from_millis(millis))
}
fn entry<T: Copy>(
    mut env: JNIEnv<'_>,
    default: T,
    op: impl FnOnce(&mut JNIEnv<'_>) -> JResult<T>,
) -> T {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| op(&mut env)));
    let error = match result {
        Ok(Ok(value)) => return value,
        Ok(Err(error)) => error,
        Err(_) => Box::new(message("Android JNI operation panicked")),
    };
    if !env.exception_check().unwrap_or(true)
        && let Err(error) = throw_error(&mut env, error.as_ref())
        && !env.exception_check().unwrap_or(true)
    {
        let _ = env.throw_new("java/io/IOException", error.to_string());
    }
    default
}

fn throw_error(
    env: &mut JNIEnv<'_>,
    error: &(dyn std::error::Error + 'static),
) -> jni::errors::Result<()> {
    use peer_runtime::Error;
    let mut error_kind = error.downcast_ref::<Error>();
    while let Some(Error::SharedDial(cause)) = error_kind {
        error_kind = Some(cause.as_ref());
    }
    if let Some(Error::Rejected { code, message }) = error_kind {
        let message = env.new_string(message)?;
        let exception = env.new_object(
            "com/betterhv/peer/android/AndroidPeerException$Rejected",
            "(ILjava/lang/String;)V",
            &[JValue::Int(i32::from(*code)), JValue::Object(&message)],
        )?;
        return env.throw(jni::objects::JThrowable::from(exception));
    }
    let class = match error_kind {
        Some(Error::InvitationUnavailable) => {
            "com/betterhv/peer/android/AndroidPeerException$InvitationUnavailable"
        }
        Some(Error::UntrustedPeer) => {
            "com/betterhv/peer/android/AndroidPeerException$UntrustedPeer"
        }
        Some(Error::Disconnected) => "com/betterhv/peer/android/AndroidPeerException$Disconnected",
        Some(Error::Timeout) => "java/net/SocketTimeoutException",
        _ if error.is::<tokio::time::error::Elapsed>() => "java/net/SocketTimeoutException",
        _ => "java/io/IOException",
    };
    env.throw_new(class, error.to_string())
}
const PAYLOAD_LIMIT: usize = 1_048_576;
const PIPE_BATCH: usize = 128 * 1024;

async fn run_operation<T>(
    owner: Handle,
    operation: Handle,
    work: impl Future<Output = JResult<T>>,
) -> JResult<T> {
    if operation == 0 {
        return work.await;
    }
    let (parent, Resource::Operation(stop)) = lookup(operation)? else {
        return Err(invalid("invalid Android operation").into());
    };
    if parent != owner {
        return Err(invalid("operation belongs to another Android handle").into());
    }
    let mut stop = stop.subscribe();
    tokio::select! {
        biased;
        _ = stop.wait_for(|closed| *closed) => Err(peer_runtime::Error::Disconnected.into()),
        result = work => result,
    }
}

#[cfg(not(feature = "quic"))]
fn unsupported_quic() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "Android SDK built without QUIC")
}

macro_rules! jni {
    ($symbol:ident ($($name:ident : $type:ty),* $(,)?) -> $result:ty, $default:expr, |$env:ident| $body:block) => {
        #[allow(unsafe_code)] // Only export naming; JNI argument access uses the jni crate.
        #[unsafe(no_mangle)]
        extern "system" fn $symbol(env: JNIEnv<'_>, _class: JClass<'_>, $($name: $type),*) -> $result {
            entry(env, $default, |$env| $body)
        }
    };
}

jni!(
    Java_com_betterhv_peer_android_NativeBridge_open(
        directory: JString<'_>,
        adapter: JObject<'_>,
        flags: jint,
    ) -> jlong,
    0,
    |env| {
        let directory = string(env, &directory)?;
        let id = next()?;
        let platform = Arc::new(AndroidPlatform::new(
            env.get_java_vm()?,
            env.new_global_ref(adapter)?,
            id,
            flags,
            flags & DUAL_DISCOVERY_FLAG != 0,
        ));
        let runtime = PeerRuntime::open_protected(directory, platform.as_ref())?;
        let app = Arc::new(App {
            platform,
            slot: AttemptScope::default(),
            pending: Mutex::default(),
            discovery_active: AtomicBool::default(),
        });
        lock(entries()).insert(
            id,
            Entry {
                owner: id,
                resource: Resource::Scope(Scope { app, runtime }),
            },
        );
        Ok(id)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_close(handle: jlong) -> (),
    (),
    |_env| {
        close(handle);
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_schedulePreparation(
        handle: jlong,
        request: jlong,
        timeout: jlong,
    ) -> jlong,
    0,
    |_env| {
        let app = app(handle)?;
        let mut pending = lock(&app.pending);
        let attempt = app
            .slot
            .begin(as_u64(request), Instant::now() + duration(timeout)?)?;
        let generation = as_jlong(attempt.generation());
        *pending = Some(ScheduledPreparation {
            attempt,
            running: false,
        });
        Ok(generation)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_prepare(
        handle: jlong,
        request: jlong,
        generation: jlong,
        role: jint,
        remote: JByteArray<'_>,
        ssid: JByteArray<'_>,
        password: JByteArray<'_>,
    ) -> jlong,
    0,
    |env| {
        let (owner, scope) = scope(handle)?;
        let request = (as_u64(request), as_u64(generation));
        let attempt = scope.app.begin(request)?;
        let _pending = PendingPreparation(&scope.app, request);
        let mut plan = WirelessPlan::new(match role {
            0 => WifiRole::P2pGo,
            1 => WifiRole::LegacySta,
            2 => WifiRole::P2pClient,
            _ => return Err(invalid("invalid Android Wi-Fi role").into()),
        });
        plan.remote = optional_bytes(env, &remote, 16)?
            .as_deref()
            .map(address)
            .transpose()?;
        plan.ssid = optional_bytes(env, &ssid, 32)?;
        plan.passphrase = optional_bytes(env, &password, 63)?;
        let driver = Arc::new(
            scope
                .app
                .platform
                .wireless_with_consent(Some(attempt.clone())),
        );
        let policy = ConnectionPolicy {
            allow_uplink_change: true,
            ..ConnectionPolicy::default()
        };
        let runtime = executor()?.block_on(scope.runtime.prepare_wireless(
            driver,
            vec![plan],
            policy,
            attempt,
        ));
        Ok(store(
            owner,
            Resource::Scope(Scope {
                app: Arc::clone(&scope.app),
                runtime: runtime?,
            }),
        )?)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_cancelPreparation(
        handle: jlong,
        request: jlong,
        generation: jlong,
    ) -> (),
    (),
    |_env| {
        if let Ok(app) = app(handle)
            && let Some(attempt) = app.take((as_u64(request), as_u64(generation)))
        {
            attempt.cancel();
        }
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_leaseDetails(handle: jlong) -> jobject,
    std::ptr::null_mut(),
    |env| {
        let (_, scope) = scope(handle)?;
        let lease = scope
            .runtime
            .wireless_lease()
            .ok_or_else(|| invalid("SDK handle has no wireless lease"))?;
        let ip = env.new_string(lease.local_addr().to_string())?;
        let index = i32::try_from(lease.interface_index())?;
        let credentials = lease.credentials();
        let ssid = optional_array(
            env,
            credentials
                .as_ref()
                .map(|credentials| credentials.ssid.as_slice()),
        )?;
        let password = optional_array(
            env,
            credentials
                .as_ref()
                .map(|credentials| credentials.passphrase.as_slice()),
        )?;
        Ok(env
            .new_object(
                "com/betterhv/peer/android/AndroidLeaseDetails",
                "(Ljava/lang/String;I[B[B)V",
                &[
                    JValue::Object(ip.as_ref()),
                    JValue::Int(index),
                    JValue::Object(&ssid),
                    JValue::Object(&password),
                ],
            )?
            .into_raw())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_host(
        handle: jlong,
        endpoint: JString<'_>,
        quic: jboolean,
    ) -> jlong,
    0,
    |env| {
        let (owner, scope) = scope(handle)?;
        let endpoint = string(env, &endpoint)?.parse()?;
        let host = executor()?.block_on(async {
            if quic == 0 {
                return scope.runtime.host(endpoint).await;
            }
            #[cfg(feature = "quic")]
            {
                scope.runtime.host_quic(endpoint).await
            }
            #[cfg(not(feature = "quic"))]
            {
                Err(unsupported_quic().into())
            }
        })?;
        let address = host.local_addr().to_string();
        #[cfg(feature = "quic")]
        let quic = host.quic_addr().map(|addr| addr.to_string());
        #[cfg(not(feature = "quic"))]
        let quic = None;
        Ok(store(
            owner,
            Resource::Host(Arc::new(HostHandle {
                address,
                quic,
                issuer: host.invitation_issuer(),
                host: AsyncMutex::new(host),
                stop: watch::channel(false).0,
            })),
        )?)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_hostAddress(
        handle: jlong,
        quic: jboolean,
    ) -> jstring,
    std::ptr::null_mut(),
    |env| {
        let (_, host) = host(handle)?;
        let value = if quic == 0 {
            Some(host.address.as_str())
        } else {
            host.quic.as_deref()
        };
        Ok(value.map_or(Ok(std::ptr::null_mut()), |value| {
            env.new_string(value).map(JString::into_raw)
        })?)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_invite(handle: jlong) -> jstring,
    std::ptr::null_mut(),
    |env| {
        let (_, host) = host(handle)?;
        let invitation = host.issuer.open_invitation()?;
        Ok(env.new_string(invitation.code())?.into_raw())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_closeInvitation(handle: jlong) -> (),
    (),
    |_env| {
        let (_, host) = host(handle)?;
        host.issuer.close_invitation();
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_enableDiscovery(
        handle: jlong,
        endpoint: JString<'_>,
    ) -> jstring,
    std::ptr::null_mut(),
    |env| {
        let (_, host) = host(handle)?;
        let endpoint = string(env, &endpoint)?.parse()?;
        let address = executor()?
            .block_on(async { host.host.lock().await.enable_discovery(endpoint).await })?;
        Ok(env.new_string(address.to_string())?.into_raw())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_discover(
        handle: jlong,
        endpoint: JString<'_>,
        timeout: jlong,
    ) -> jobjectArray,
    std::ptr::null_mut(),
    |env| {
        let (_, scope) = scope(handle)?;
        let endpoint = string(env, &endpoint)?.parse()?;
        let candidates = executor()?.block_on(
            scope
                .runtime
                .client()
                .discover(endpoint, duration(timeout)?),
        )?;
        let array = env.new_object_array(
            i32::try_from(candidates.len())?,
            "java/lang/String",
            JObject::null(),
        )?;
        for (index, candidate) in candidates.into_iter().enumerate() {
            let value = env.new_string(candidate.endpoint.to_string())?;
            env.set_object_array_element(&array, i32::try_from(index)?, &value)?;
            env.delete_local_ref(value)?;
        }
        Ok(array.into_raw())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_accept(handle: jlong, timeout: jlong) -> jlong,
    0,
    |_env| {
        let (owner, host) = host(handle)?;
        let timeout = duration(timeout)?;
        let peer = executor()?.block_on(async {
        let mut stop = host.stop.subscribe();
        tokio::select! {
            biased;
            _ = stop.wait_for(|ended| *ended) => None,
            accepted = tokio::time::timeout(timeout, async { host.host.lock().await.accept().await }) =>
                accepted.ok().flatten(),
        }
    });
        Ok(peer.map_or(Ok(0), |peer| store(owner, Resource::Peer(peer)))?)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_peerId(
        handle: jlong,
        remote: jboolean,
    ) -> jbyteArray,
    std::ptr::null_mut(),
    |env| {
        let id = if remote == 0 {
            scope(handle)?.1.runtime.peer_id()
        } else {
            peer(handle)?.peer_id()
        };
        Ok(byte_array(env, &id)?)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_pairOperation(
        handle: jlong,
        endpoint: JString<'_>,
        code: JString<'_>,
        operation: jlong,
    ) -> jlong,
    0,
    |env| {
        let (owner, scope) = scope(handle)?;
        let endpoint = string(env, &endpoint)?.parse()?;
        let code = zeroize::Zeroizing::new(string(env, &code)?);
        let client = scope.runtime.client();
        let peer = executor()?.block_on(run_operation(handle, operation, async {
            Ok(client.pair(endpoint, &code).await?)
        }))?;
        Ok(store(owner, Resource::Peer(peer))?)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_connectOperation(
        handle: jlong,
        endpoint: JString<'_>,
        expected: JByteArray<'_>,
        policy: jint,
        operation: jlong,
    ) -> jlong,
    0,
    |env| {
        let (owner, scope) = scope(handle)?;
        let endpoint = string(env, &endpoint)?.parse()?;
        let expected = bytes(env, &expected, 32)?
            .try_into()
            .map_err(|_| invalid("peer ID requires 32 bytes"))?;
        let policy = match policy {
            0 => TransportPolicy::Auto,
            1 => TransportPolicy::TcpOnly,
            2 => TransportPolicy::QuicOnly,
            _ => return Err(invalid("invalid transport policy").into()),
        };
        let client = scope.runtime.client();
        let peer = executor()?.block_on(run_operation(handle, operation, async {
            Ok(client
                .connect_with_policy(endpoint, expected, policy)
                .await?)
        }))?;
        Ok(store(owner, Resource::Peer(peer))?)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_revoke(
        handle: jlong,
        expected: JByteArray<'_>,
    ) -> jboolean,
    0,
    |env| {
        let (_, scope) = scope(handle)?;
        let expected = bytes(env, &expected, 32)?
            .try_into()
            .map_err(|_| invalid("peer ID requires 32 bytes"))?;
        Ok(u8::from(
            executor()?.block_on(scope.runtime.revoke(expected))?,
        ))
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_beginOperation(handle: jlong) -> jlong,
    0,
    |_env| { Ok(store(handle, Resource::Operation(watch::channel(false).0))?) }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_callOperation(
        handle: jlong,
        input: JByteArray<'_>,
        timeout: jlong,
        operation: jlong,
    ) -> jbyteArray,
    std::ptr::null_mut(),
    |env| {
        let peer = peer(handle)?;
        let payload = bytes(env, &input, PAYLOAD_LIMIT)?;
        let timeout = duration(timeout)?;
        let result = executor()?.block_on(run_operation(handle, operation, async {
            Ok(tokio::time::timeout(timeout, peer.call(payload)).await??)
        }))?;
        Ok(byte_array(env, &result)?)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_notifyOperation(
        handle: jlong,
        input: JByteArray<'_>,
        operation: jlong,
    ) -> (),
    (),
    |env| {
        let peer = peer(handle)?;
        let payload = bytes(env, &input, PAYLOAD_LIMIT)?;
        executor()?.block_on(run_operation(handle, operation, async {
            Ok(peer.notify(payload).await?)
        }))?;
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_pollOperation(
        handle: jlong,
        timeout: jlong,
        operation: jlong,
    ) -> jobject,
    std::ptr::null_mut(),
    |env| {
        let peer = peer(handle)?;
        let timeout = duration(timeout)?;
        let item = executor()?.block_on(run_operation(handle, operation, async {
            Ok(tokio::time::timeout(timeout, peer.next_event()).await)
        }))?;
        let (kind, token, payload, name) = match item {
            Err(_) => return Ok(std::ptr::null_mut()),
            Ok(None) => (3, 0, None, None),
            Ok(Some(Event::Notification(payload))) => (0, 0, Some(payload), None),
            Ok(Some(Event::Call(call))) => {
                let payload = call.payload().to_vec();
                let token = store(handle, Resource::Call(Arc::new(Mutex::new(Some(call)))))?;
                (1, token, Some(payload), None)
            }
            Ok(Some(Event::Pipe(pipe))) => {
                let name = pipe.name().to_owned();
                let token = store(
                    handle,
                    Resource::IncomingPipe(Arc::new(Mutex::new(Some(pipe)))),
                )?;
                (2, token, None, Some(name))
            }
        };
        let payload = optional_array(env, payload.as_deref())?;
        let name = name.map_or_else(
            || Ok(JObject::null()),
            |name| env.new_string(name).map(Into::into),
        )?;
        let object = env.new_object(
            "com/betterhv/peer/android/NativePeerEvent",
            "(IJ[BLjava/lang/String;)V",
            &[
                JValue::Int(kind),
                JValue::Long(token),
                JValue::Object(&payload),
                JValue::Object(&name),
            ],
        );
        if object.is_err() && token != 0 {
            close(token);
        }
        Ok(object?.into_raw())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_reply(handle: jlong, input: JByteArray<'_>) -> (),
    (),
    |env| {
        let (_, Resource::Call(call)) = lookup(handle)? else {
            return Err(invalid("invalid call handle").into());
        };
        let payload = bytes(env, &input, PAYLOAD_LIMIT)?;
        let call = lock(&call)
            .take()
            .ok_or_else(|| invalid("call already answered"))?;
        close(handle);
        executor()?.block_on(call.reply(payload))?;
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_openPipeOperation(
        handle: jlong,
        name: JString<'_>,
        timeout: jlong,
        operation: jlong,
    ) -> jlong,
    0,
    |env| {
        let peer = peer(handle)?;
        let name = string(env, &name)?;
        let timeout = duration(timeout)?;
        let pipe = executor()?.block_on(run_operation(handle, operation, async {
            Ok(tokio::time::timeout(timeout, peer.open_pipe(&name)).await??)
        }))?;
        Ok(save_pipe(handle, pipe)?)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_acceptPipe(handle: jlong) -> jlong,
    0,
    |_env| {
        let (owner, Resource::IncomingPipe(incoming)) = lookup(handle)? else {
            return Err(invalid("invalid incoming pipe").into());
        };
        let incoming = lock(&incoming)
            .take()
            .ok_or_else(|| invalid("pipe already answered"))?;
        close(handle);
        let pipe = executor()?.block_on(incoming.accept())?;
        Ok(save_pipe(owner, pipe)?)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_rejectPipe(
        handle: jlong,
        code: jint,
        message: JString<'_>,
    ) -> (),
    (),
    |env| {
        let (_, Resource::IncomingPipe(incoming)) = lookup(handle)? else {
            return Err(invalid("invalid incoming pipe").into());
        };
        let code = u16::try_from(code)?;
        let message = string(env, &message)?;
        let incoming = lock(&incoming)
            .take()
            .ok_or_else(|| invalid("pipe already answered"))?;
        close(handle);
        executor()?.block_on(incoming.reject(code, message))?;
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_pipeCarrier(handle: jlong) -> jint,
    -1,
    |_env| {
        Ok(match pipe(handle)?.carrier {
            Carrier::Gatt => 0,
            Carrier::Tcp => 1,
            Carrier::Quic => 2,
        })
    }
);

fn read_pipe<T>(
    handle: jlong,
    timeout: jlong,
    operation: jlong,
    limit: usize,
    output: impl FnOnce(&[u8]) -> JResult<T>,
) -> JResult<T> {
    let pipe = pipe(handle)?;
    let timeout = duration(timeout)?;
    // The blocking future runs on this JNI thread, including the output callback.
    executor()?.block_on(run_operation(handle, operation, async {
        tokio::time::timeout(
            timeout,
            pipe.run(async {
                let mut read = pipe.reader.lock().await;
                let (reader, scratch) = &mut *read;
                let limit = limit.min(PIPE_BATCH);
                if scratch.len() < limit {
                    scratch.resize(limit, 0);
                }
                let count = reader.read_into(&mut scratch[..limit]).await?;
                output(&scratch[..count])
            }),
        )
        .await?
    }))
}

jni!(
    Java_com_betterhv_peer_android_NativeBridge_readPipeOperation(
        handle: jlong,
        timeout: jlong,
        operation: jlong,
    ) -> jbyteArray,
    std::ptr::null_mut(),
    |env| {
        read_pipe(handle, timeout, operation, PIPE_BATCH, |data| {
            if data.is_empty() {
                Ok(std::ptr::null_mut())
            } else {
                Ok(byte_array(env, data)?)
            }
        })
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_readPipeIntoOperation(
        handle: jlong,
        output: JByteArray<'_>,
        offset: jint,
        length: jint,
        timeout: jlong,
        operation: jlong,
    ) -> jint,
    0,
    |env| {
        let range = byte_range(env, &output, offset, length)?;
        read_pipe(
            handle,
            timeout,
            operation,
            usize::try_from(length)?,
            |data| {
                if !data.is_empty() {
                    write_byte_range(env, &output, range.start, data)?;
                }
                Ok(jint::try_from(data.len())?)
            },
        )
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_writePipe(
        handle: jlong,
        input: JByteArray<'_>,
        offset: jint,
        length: jint,
        timeout: jlong,
    ) -> (),
    (),
    |env| {
        let pipe = pipe(handle)?;
        let range = byte_range(env, &input, offset, length)?;
        let timeout = duration(timeout)?;
        let completed = run_pipe_write(
            handle,
            timeout,
            pipe.run(async {
                let mut write = pipe.writer.lock().await;
                let (writer, scratch) = &mut *write;
                let mut cursor = range.start;
                while cursor < range.end {
                    let count = usize::try_from(range.end - cursor)?.min(PIPE_BATCH);
                    if scratch.len() < count {
                        scratch.resize(count, 0);
                    }
                    let block = &mut scratch[..count];
                    // Copy this range into native storage before waiting for flow control.
                    read_byte_range(env, &input, cursor, block)?;
                    writer.write_all(block).await?;
                    cursor += jint::try_from(count)?;
                    if cursor < range.end {
                        // Give close and the deadline a chance to run even while the carrier
                        // accepts consecutive batches without blocking.
                        tokio::task::yield_now().await;
                    }
                }
                Ok::<(), Box<dyn std::error::Error>>(())
            }),
        )?;
        report_pipe_write_timeout(env, completed)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_finishPipe(handle: jlong, timeout: jlong) -> (),
    (),
    |env| {
        let pipe = pipe(handle)?;
        let completed = run_pipe_write(
            handle,
            duration(timeout)?,
            pipe.run(async {
                pipe.writer.lock().await.0.finish().await?;
                Ok(())
            }),
        )?;
        report_pipe_write_timeout(env, completed)
    }
);

fn run_pipe_write(
    handle: Handle,
    timeout: Duration,
    operation: impl Future<Output = JResult<()>>,
) -> JResult<bool> {
    if timeout.is_zero() {
        close(handle);
        return Ok(false);
    }
    executor()?.block_on(async {
        // Keep the pending operation pinned until after close signals waiters.
        // Its writer lock may still be held when the deadline expires.
        tokio::pin!(operation);
        tokio::select! {
            biased;
            () = tokio::time::sleep(timeout) => {
                close(handle);
                Ok(false)
            }
            result = &mut operation => result.map(|()| true),
        }
    })
}

fn report_pipe_write_timeout(env: &mut JNIEnv<'_>, completed: bool) -> JResult<()> {
    if !completed {
        env.throw_new(
            "java/net/SocketTimeoutException",
            "Android pipe operation timed out and the pipe was closed",
        )?;
    }
    Ok(())
}

jni!(
    Java_com_betterhv_peer_android_NativeBridge_approved(
        handle: jlong,
        id: jlong,
        generation: jlong,
        approved: jboolean,
    ) -> (),
    (),
    |_env| {
        if let Ok(platform) = ble_platform(handle) {
            platform.approved((as_u64(id), as_u64(generation)), approved != 0);
        }
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_authorizeWireless(
        handle: jlong,
        id: jlong,
        generation: jlong,
    ) -> jboolean,
    0,
    |_env| {
        Ok(u8::from(ble_platform(handle).is_ok_and(|platform| {
            platform.authorize((as_u64(id), as_u64(generation)))
        })))
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_wirelessReady(
        handle: jlong,
        id: jlong,
        generation: jlong,
        ip: JByteArray<'_>,
        index: jint,
        network: jlong,
        frequency: jint,
        prefix: jint,
        remote: JByteArray<'_>,
        ssid: JByteArray<'_>,
        password: JByteArray<'_>,
    ) -> jboolean,
    0,
    |env| {
        let Ok(platform) = ble_platform(handle) else {
            return Ok(0);
        };
        let info = (|| {
            let addr = address(&bytes(env, &ip, 16)?)?;
            let interface = u32::try_from(index).map_err(message)?;
            if interface == 0 || addr.is_unspecified() || addr.is_loopback() {
                return Err(invalid("invalid Android lease endpoint"));
            }
            Ok(LeaseInfo {
                addr,
                interface,
                network: as_u64(network),
                frequency_mhz: u32::try_from(frequency).ok().filter(|mhz| *mhz != 0),
                prefix: u8::try_from(prefix).map_err(message)?,
                remote: optional_bytes(env, &remote, 16)?
                    .as_deref()
                    .map(address)
                    .transpose()?,
                ssid: optional_bytes(env, &ssid, 32)?,
                password: optional_bytes(env, &password, 63)?.map(zeroize::Zeroizing::new),
            })
        })();
        Ok(u8::from(
            platform.wireless_ready((as_u64(id), as_u64(generation)), info),
        ))
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_wirelessFailed(
        handle: jlong,
        id: jlong,
        generation: jlong,
        reason: jint,
    ) -> (),
    (),
    |_env| {
        if let Ok(platform) = ble_platform(handle) {
            platform.wireless_failed((as_u64(id), as_u64(generation)), reason);
        }
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_wirelessLost(
        handle: jlong,
        id: jlong,
        generation: jlong,
    ) -> (),
    (),
    |_env| {
        if let Ok(platform) = ble_platform(handle) {
            platform.wireless_lost((as_u64(id), as_u64(generation)));
        }
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_openBleAdapter(
        adapter: JObject<'_>,
        await_radio_stop: jboolean,
    ) -> jlong,
    0,
    |env| { open_ble(env, &adapter, 0, await_radio_stop != 0) }
);

fn open_ble(
    env: &mut JNIEnv<'_>,
    adapter: &JObject<'_>,
    flags: i32,
    await_radio_stop: bool,
) -> JResult<jlong> {
    let id = next()?;
    let platform = Arc::new(AndroidPlatform::new(
        env.get_java_vm()?,
        env.new_global_ref(adapter)?,
        id,
        flags,
        await_radio_stop,
    ));
    lock(entries()).insert(
        id,
        Entry {
            owner: id,
            resource: Resource::Ble(Arc::new(BleHandle {
                platform,
                diagnostic: Mutex::default(),
                closed: AtomicBool::default(),
                lan_loss: peer_platform::LeaseLoss::default(),
            })),
        },
    );
    Ok(id)
}

jni!(
    Java_com_betterhv_peer_android_NativeBridge_bleStart(
        handle: jlong,
        generation: jlong,
        role: jint,
        hint: JByteArray<'_>,
    ) -> (),
    (),
    |env| {
        let generation = BleGeneration(as_u64(generation));
        let platform = legacy_ble_platform(handle)?;
        match role {
            0 => platform.start_scan(generation)?,
            1 => platform
                .start_advertising(generation, optional_bytes(env, &hint, 512)?.as_deref())?,
            _ => return Err(invalid("invalid BLE role").into()),
        }
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_bleStop(handle: jlong, generation: jlong) -> (),
    (),
    |_env| {
        legacy_ble_platform(handle)?.stop(BleGeneration(as_u64(generation)))?;
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_bleConnect(
        handle: jlong,
        generation: jlong,
        candidate: jlong,
    ) -> (),
    (),
    |_env| {
        legacy_ble_platform(handle)?.connect(
            BleGeneration(as_u64(generation)),
            CandidateId(as_u64(candidate)),
        )?;
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_bleWrite(
        handle: jlong,
        generation: jlong,
        link: jlong,
        input: JByteArray<'_>,
    ) -> (),
    (),
    |env| {
        legacy_ble_platform(handle)?.send(
            BleGeneration(as_u64(generation)),
            BleLinkId(as_u64(link)),
            &bytes(env, &input, 512)?,
        )?;
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_bleDisconnect(
        handle: jlong,
        generation: jlong,
        link: jlong,
    ) -> (),
    (),
    |_env| {
        legacy_ble_platform(handle)?
            .disconnect(BleGeneration(as_u64(generation)), BleLinkId(as_u64(link)))?;
        Ok(())
    }
);

fn ble_failure(value: jint) -> BleFailure {
    match value {
        0 => BleFailure::Unsupported,
        1 => BleFailure::PermissionDenied,
        2 => BleFailure::Unavailable,
        3 => BleFailure::Overflow,
        _ => BleFailure::Platform,
    }
}

fn ble_failure_code(failure: BleFailure) -> jint {
    match failure {
        BleFailure::Unsupported => 0,
        BleFailure::PermissionDenied => 1,
        BleFailure::Unavailable => 2,
        BleFailure::Overflow => 3,
        BleFailure::Platform => 4,
    }
}

jni!(
    Java_com_betterhv_peer_android_NativeBridge_bleEvent(
        handle: jlong,
        generation: jlong,
        kind: jint,
        id: jlong,
        input: JByteArray<'_>,
        extra: JByteArray<'_>,
        value: jint,
        flag: jint,
    ) -> jboolean,
    0,
    |env| {
        let Ok(platform) = ble_platform(handle) else {
            return Ok(0);
        };
        let generation = BleGeneration(as_u64(generation));
        let link = BleLinkId(as_u64(id));
        let event = match kind {
            0 => BleEvent::Started {
                generation,
                state: if flag == 1 {
                    BleStartState::ReadyWithoutHint
                } else {
                    BleStartState::Ready
                },
            },
            1 => BleEvent::CandidateFound {
                generation,
                candidate: BleCandidate {
                    id: CandidateId(as_u64(id)),
                    service_data: optional_bytes(env, &input, 512)?,
                    manufacturer_data: optional_bytes(env, &extra, 512)?,
                    rssi: i16::try_from(value).ok(),
                    connectable: match flag {
                        0 => Some(false),
                        1 => Some(true),
                        _ => None,
                    },
                },
            },
            2 => BleEvent::LinkReady {
                generation,
                link,
                mtu: u16::try_from(value)?,
            },
            3 => BleEvent::MtuChanged {
                generation,
                link,
                mtu: u16::try_from(value)?,
            },
            4 => BleEvent::RecordReceived {
                generation,
                link,
                bytes: bytes(env, &input, 512)?,
            },
            5 => BleEvent::LinkClosed { generation, link },
            6 => BleEvent::Failed {
                generation,
                link: (id != 0).then_some(link),
                reason: ble_failure(value),
            },
            _ => return Err(invalid("invalid Android BLE callback type").into()),
        };
        Ok(u8::from(platform.ble_event(generation, event)))
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_pollBle(handle: jlong, timeout: jlong) -> jobject,
    std::ptr::null_mut(),
    |env| {
        let Some(event) = legacy_ble_platform(handle)?.next_event(duration(timeout)?)? else {
            return Ok(std::ptr::null_mut());
        };
        let mut id = 0;
        let mut payload = None;
        let mut extra = None;
        let mut value = 0;
        let mut flag = 0;
        let (kind, generation) = match event {
            BleEvent::Started { generation, state } => {
                flag = i32::from(state == BleStartState::ReadyWithoutHint);
                (0, generation)
            }
            BleEvent::CandidateFound {
                generation,
                candidate,
            } => {
                id = candidate.id.0;
                payload = candidate.service_data;
                extra = candidate.manufacturer_data;
                value = candidate.rssi.map_or(i32::MIN, i32::from);
                flag = candidate.connectable.map_or(-1, i32::from);
                (1, generation)
            }
            BleEvent::LinkReady {
                generation,
                link,
                mtu,
            } => {
                id = link.0;
                value = i32::from(mtu);
                (2, generation)
            }
            BleEvent::MtuChanged {
                generation,
                link,
                mtu,
            } => {
                id = link.0;
                value = i32::from(mtu);
                (3, generation)
            }
            BleEvent::RecordReceived {
                generation,
                link,
                bytes,
            } => {
                id = link.0;
                payload = Some(bytes);
                (4, generation)
            }
            BleEvent::LinkClosed { generation, link } => {
                id = link.0;
                (5, generation)
            }
            BleEvent::Failed {
                generation,
                link,
                reason,
            } => {
                id = link.map_or(0, |link| link.0);
                value = ble_failure_code(reason);
                (6, generation)
            }
            BleEvent::Stopped { generation } => (7, generation),
        };
        let payload = optional_array(env, payload.as_deref())?;
        let extra = optional_array(env, extra.as_deref())?;
        Ok(env
            .new_object(
                "com/betterhv/peer/android/AndroidBleEvent",
                "(IJJ[B[BII)V",
                &[
                    JValue::Int(kind),
                    JValue::Long(as_jlong(generation.0)),
                    JValue::Long(as_jlong(id)),
                    JValue::Object(&payload),
                    JValue::Object(&extra),
                    JValue::Int(value),
                    JValue::Int(flag),
                ],
            )?
            .into_raw())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_bleEchoRound(
        handle: jlong,
        generation: jlong,
        force_mtu_23: jboolean,
        challenge: JByteArray<'_>,
    ) -> jstring,
    std::ptr::null_mut(),
    |env| {
        let platform = legacy_ble_platform(handle)?;
        let challenge = bytes(env, &challenge, crate::ble_diagnostic::CHALLENGE_BYTES)?;
        let result = crate::ble_diagnostic::run(
            &*platform,
            BleGeneration(as_u64(generation)),
            force_mtu_23 != 0,
            &challenge,
        );
        Ok(env.new_string(result)?.into_raw())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_bleEchoPeripheral(
        handle: jlong,
        generation: jlong,
        force_mtu_23: jboolean,
        rounds: jint,
        progress: JObject<'_>,
    ) -> (),
    (),
    |env| {
        let Resource::Ble(ble) = lookup(handle)?.1 else {
            return Err(invalid("peripheral echo requires a BLE-only handle").into());
        };
        let _operation = ble
            .diagnostic
            .try_lock()
            .map_err(|_| message("peripheral echo already running"))?;
        let rounds = u32::try_from(rounds).map_err(message)?;
        if progress.is_null() {
            return Err(invalid("missing BLE echo progress callback").into());
        }

        with_ble_progress(env, &progress, |report| {
            crate::ble_diagnostic::run_peripheral(
                &*ble.platform,
                BleGeneration(as_u64(generation)),
                force_mtu_23 != 0,
                rounds,
                &ble.closed,
                report,
            )
        })
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_bleBootstrapCentral(
        handle: jlong,
        generation: jlong,
        mode: JString<'_>,
        mtu: jint,
        rounds: jint,
        files_directory: JString<'_>,
        progress: JObject<'_>,
    ) -> (),
    (),
    |env| {
        run_ble_bootstrap(
            env,
            handle,
            BleRole::Central,
            &BootstrapArgs {
                generation,
                mode,
                mtu,
                rounds,
                files_directory,
                progress,
            },
        )
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_bleBootstrapPeripheral(
        handle: jlong,
        generation: jlong,
        mode: JString<'_>,
        mtu: jint,
        rounds: jint,
        files_directory: JString<'_>,
        progress: JObject<'_>,
    ) -> (),
    (),
    |env| {
        run_ble_bootstrap(
            env,
            handle,
            BleRole::Peripheral,
            &BootstrapArgs {
                generation,
                mode,
                mtu,
                rounds,
                files_directory,
                progress,
            },
        )
    }
);

struct BootstrapArgs<'local> {
    generation: jlong,
    mode: JString<'local>,
    mtu: jint,
    rounds: jint,
    files_directory: JString<'local>,
    progress: JObject<'local>,
}

fn run_ble_bootstrap(
    env: &mut JNIEnv<'_>,
    handle: jlong,
    role: BleRole,
    args: &BootstrapArgs<'_>,
) -> JResult<()> {
    let Resource::Ble(ble) = lookup(handle)?.1 else {
        let reason = match role {
            BleRole::Central => "bootstrap central requires a BLE-only handle",
            BleRole::Peripheral => "bootstrap peripheral requires a BLE-only handle",
        };
        return Err(invalid(reason).into());
    };
    let _operation = ble
        .diagnostic
        .try_lock()
        .map_err(|_| message("BLE diagnostic already running"))?;
    let mode = match string(env, &args.mode)?.as_str() {
        "pair" => Mode::Pair,
        "resume" => Mode::Resume,
        _ => return Err(invalid("invalid BLE bootstrap mode").into()),
    };
    let mtu = match args.mtu {
        0 => Mtu::Negotiated,
        23 => Mtu::Force23,
        247 => Mtu::Cap247,
        _ => return Err(invalid("invalid BLE bootstrap MTU mode").into()),
    };
    let rounds = u8::try_from(args.rounds)
        .ok()
        .filter(|rounds| (1..=30).contains(rounds))
        .ok_or_else(|| invalid("BLE bootstrap requires 1 through 30 rounds"))?;
    let generation_span = match role {
        BleRole::Central => i64::from(rounds - 1),
        BleRole::Peripheral => 0,
    };
    let generation = args
        .generation
        .checked_add(generation_span)
        .filter(|_| args.generation > 0)
        .map(|_| as_u64(args.generation))
        .ok_or_else(|| invalid("invalid BLE bootstrap generation"))?;
    if args.progress.is_null() {
        return Err(invalid("missing BLE bootstrap progress callback").into());
    }
    let directory = string(env, &args.files_directory)?;
    let session = crate::ble_diagnostic::bootstrap_diagnostic::Session {
        first_generation: BleGeneration(generation),
        role,
        mode,
        mtu,
        rounds,
    };
    with_ble_progress(env, &args.progress, |report| {
        session.run(
            &*ble.platform,
            Path::new(&directory),
            &|| ble.closed.load(Ordering::Acquire),
            report,
        )
    })
}

#[path = "jni_api/handoff.rs"]
mod handoff;

#[path = "jni_api/discovery.rs"]
mod discovery;

#[path = "jni_api/live_handoff.rs"]
mod live_handoff;

fn with_ble_progress(
    env: &mut JNIEnv<'_>,
    progress: &JObject<'_>,
    run: impl FnOnce(&mut dyn FnMut(String) -> io::Result<()>) -> io::Result<()>,
) -> JResult<()> {
    let mut thrown = None;
    let result = run(&mut |line| {
        if thrown.is_some() {
            return Err(message("BLE progress callback failed"));
        }
        let result = (|| {
            let line = env.auto_local(env.new_string(line)?);
            env.call_method(
                progress,
                "accept",
                "(Ljava/lang/Object;)V",
                &[JValue::Object(line.as_ref())],
            )?
            .v()
        })();
        if matches!(result, Err(jni::errors::Error::JavaException)) {
            // Clear the exception while the runner disconnects and stops the generation.
            let exception = env.exception_occurred();
            env.exception_clear().map_err(message)?;
            thrown = Some(exception.map_err(message)?);
        }
        result.map_err(message)
    });
    if let Some(exception) = thrown {
        env.throw(exception)?;
    }
    result?;
    Ok(())
}
