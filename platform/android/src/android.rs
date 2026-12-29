use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, UdpSocket},
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU8, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    time::{Duration, Instant},
};

use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JByteArray, JObject, JValue},
};
use peer_platform::{
    BleDriver, BleEvent, BleFailure, BleGeneration, BleLinkId, BleRole, CandidateId, D1Hint,
    KeyProtection, LeaseLoss, Socket, WifiCapabilities, WifiCredentials, WifiRole, WirelessAttempt,
    WirelessDriver, WirelessImpact, WirelessLease, WirelessPlan,
};

use crate::sockets;

pub(crate) type RustConsent = dyn Fn(&WirelessAttempt, WifiRole) -> bool + Send + Sync;
pub(crate) type Request = (u64, u64);
pub(crate) const DUAL_DISCOVERY_FLAG: i32 = 16;
pub(crate) const LEGACY_BLE_FLAG: i32 = 32;
const POLL: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Eq, PartialEq)]
enum BleAccess {
    Legacy,
    Discovery,
    Both,
}

/// Android implementation of the V5 wireless, BLE and key-protection contracts.
pub struct AndroidPlatform {
    vm: JavaVM,
    java: GlobalRef,
    handle: i64,
    wifi: WifiCapabilities,
    approval: Mutex<HashMap<Request, SyncSender<bool>>>,
    rust_consent: Option<Box<RustConsent>>,
    pending: Mutex<HashMap<Request, Pending>>,
    active: Arc<Mutex<HashMap<Request, LeaseLoss>>>,
    ble: Arc<BleQueue>,
    await_radio_stop: bool,
    ble_access: BleAccess,
    preserve_uplink: bool,
    ble_operations: Mutex<()>,
    closed: AtomicBool,
}

struct Pending {
    attempt: WirelessAttempt,
    result: SyncSender<io::Result<LeaseInfo>>,
    role: WifiRole,
    expected_remote: Option<IpAddr>,
    expected_frequency: Option<u32>,
}

impl Pending {
    fn ready(&self, result: io::Result<LeaseInfo>) -> bool {
        if self.attempt.check().is_err() || !self.attempt.was_authorized() {
            return false;
        }
        let result = result.and_then(|info| self.validate(info));
        self.result.try_send(result).is_ok()
    }

    fn validate(&self, info: LeaseInfo) -> io::Result<LeaseInfo> {
        let unavailable = || {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "invalid Android wireless route",
            )
        };
        if info.interface == 0 || info.addr.is_unspecified() || info.addr.is_loopback() {
            return Err(unavailable());
        }
        if self.role == WifiRole::LegacySta && info.network == 0 {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "Android station has no Network handle",
            ));
        }
        if info.network == 0 && (!info.addr.is_ipv4() || !(1..=32).contains(&info.prefix)) {
            return Err(unavailable());
        }
        if self.role == WifiRole::P2pClient {
            let (IpAddr::V4(local), Some(IpAddr::V4(owner))) = (info.addr, info.remote) else {
                return Err(unavailable());
            };
            if info.remote != self.expected_remote
                || info.frequency_mhz.is_none()
                || info.frequency_mhz != self.expected_frequency
                || !local.is_private()
                || !sockets::is_connected_peer(local, owner, info.prefix)
            {
                return Err(unavailable());
            }
        }
        Ok(info)
    }
}

#[derive(Default)]
struct BleState {
    generation: Option<BleGeneration>,
    native_generation: Option<BleGeneration>,
    active: bool,
    dynamic: bool,
    stopped: bool,
    queued_bytes: usize,
    events: std::collections::VecDeque<BleEvent>,
}

#[derive(Default)]
struct BleActivities {
    legs: [BleState; 2],
    last_legacy_generation: Option<BleGeneration>,
    native_generation: u64,
    next_leg: usize,
}

impl BleActivities {
    fn begin(
        &mut self,
        generation: BleGeneration,
        role: BleRole,
        dynamic: bool,
    ) -> io::Result<BleGeneration> {
        let index = usize::from(role == BleRole::Peripheral);
        if self.legs.iter().enumerate().any(|(other, leg)| {
            let owned = leg.active || (leg.dynamic && leg.generation.is_some() && !leg.stopped);
            owned
                && (other == index
                    || !dynamic
                    || !leg.dynamic
                    || leg.generation == Some(generation))
        }) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Android BLE already started",
            ));
        }
        if !dynamic {
            if self
                .last_legacy_generation
                .is_some_and(|previous| generation.0 <= previous.0)
            {
                return Err(invalid("BLE generations must increase"));
            }
            self.last_legacy_generation = Some(generation);
        }
        self.native_generation = self
            .native_generation
            .checked_add(1)
            .ok_or_else(|| invalid("Android BLE generation limit exceeded"))?;
        let native_generation = BleGeneration(self.native_generation);
        for leg in &mut self.legs {
            if leg.generation == Some(generation) {
                *leg = BleState::default();
            }
        }
        self.legs[index] = BleState {
            generation: Some(generation),
            native_generation: Some(native_generation),
            active: true,
            dynamic,
            ..BleState::default()
        };
        Ok(native_generation)
    }

    fn activity(&mut self, generation: BleGeneration) -> Option<&mut BleState> {
        self.legs
            .iter_mut()
            .find(|leg| leg.generation == Some(generation))
    }

    fn pop(&mut self) -> Option<BleEvent> {
        for index in [self.next_leg, 1 - self.next_leg] {
            if let Some(event) = self.legs[index].pop() {
                self.next_leg = 1 - index;
                return Some(event);
            }
        }
        None
    }
}

#[derive(Default)]
struct BleQueue {
    state: Mutex<BleActivities>,
    changed: Condvar,
}

pub(crate) struct LeaseInfo {
    pub addr: IpAddr,
    pub interface: u32,
    pub network: u64,
    pub frequency_mhz: Option<u32>,
    pub prefix: u8,
    pub remote: Option<IpAddr>,
    pub ssid: Option<Vec<u8>>,
    pub password: Option<zeroize::Zeroizing<Vec<u8>>>,
}

struct AndroidLease {
    platform: Arc<AndroidPlatform>,
    role: WifiRole,
    request: Request,
    info: LeaseInfo,
    remote: Option<IpAddr>,
    credentials: Mutex<Option<WifiCredentials>>,
    loss: LeaseLoss,
    closed: AtomicBool,
    reported_bindings: AtomicU8,
}

pub(crate) fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn message(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

pub(crate) fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what)
}

pub(crate) fn address(bytes: &[u8]) -> io::Result<IpAddr> {
    match bytes.len() {
        4 => Ok(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).expect("length checked")).into()),
        16 => Ok(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).expect("length checked")).into()),
        _ => Err(invalid("IP address must have 4 or 16 bytes")),
    }
}

fn ip_bytes(addr: IpAddr) -> Vec<u8> {
    match addr {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

fn role_id(role: WifiRole) -> io::Result<i32> {
    match role {
        WifiRole::P2pGo => Ok(0),
        WifiRole::LegacySta => Ok(1),
        WifiRole::P2pClient => Ok(2),
        WifiRole::SoftAp => Err(invalid("unsupported Android Wi-Fi role")),
    }
}

fn wait_for<T>(rx: &Receiver<T>, check: impl Fn() -> io::Result<()>) -> io::Result<T> {
    loop {
        check()?;
        match rx.recv_timeout(POLL) {
            Ok(value) => {
                check()?;
                return Ok(value);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(message("Android callback closed"));
            }
        }
    }
}

impl AndroidPlatform {
    /// Loads the Android Classic Bluetooth adapter on demand.
    ///
    /// # Errors
    /// Returns an error if Android cannot supply a Bluetooth adapter.
    pub fn rfcomm(&self) -> io::Result<crate::AndroidRfcomm> {
        crate::AndroidRfcomm::from_platform(&self.vm, &self.java)
    }

    pub(crate) const fn allows_legacy_ble(&self) -> bool {
        !matches!(self.ble_access, BleAccess::Discovery)
    }

    pub(crate) fn legacy_radio_held(&self) -> bool {
        lock(&self.ble.state).legs.iter().any(|leg| {
            !leg.dynamic
                && (leg.active || self.await_radio_stop && leg.generation.is_some() && !leg.stopped)
        })
    }

    pub(crate) fn new(
        vm: JavaVM,
        java: GlobalRef,
        handle: i64,
        flags: i32,
        await_radio_stop: bool,
        rust_consent: Option<Box<RustConsent>>,
    ) -> Self {
        let roles = [
            (1, WifiRole::P2pGo),
            (2, WifiRole::LegacySta),
            (8, WifiRole::P2pClient),
        ]
        .into_iter()
        .filter_map(|(flag, role)| (flags & flag != 0).then_some(role))
        .collect();
        let preserve_uplink = flags & 4 != 0;
        Self {
            vm,
            java,
            handle,
            wifi: WifiCapabilities {
                roles,
                can_keep_uplink: preserve_uplink,
                ..WifiCapabilities::default()
            },
            approval: Mutex::default(),
            rust_consent,
            pending: Mutex::default(),
            active: Arc::default(),
            ble: Arc::default(),
            await_radio_stop,
            ble_access: if flags & DUAL_DISCOVERY_FLAG == 0 {
                BleAccess::Legacy
            } else if flags & LEGACY_BLE_FLAG == 0 {
                BleAccess::Discovery
            } else {
                BleAccess::Both
            },
            preserve_uplink,
            ble_operations: Mutex::default(),
            closed: AtomicBool::default(),
        }
    }

    pub(crate) fn java<T>(
        &self,
        operation: impl FnOnce(&mut JNIEnv<'_>, &JObject<'static>) -> jni::errors::Result<T>,
    ) -> io::Result<T> {
        crate::rfcomm::with_env(&self.vm, "invoke platform callback", |env| {
            operation(env, self.java.as_obj())
        })
    }

    pub(crate) fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        lock(&self.approval).clear();
        for (_, pending) in lock(&self.pending).drain() {
            pending.attempt.cancel();
        }
        for (_, loss) in lock(&self.active).drain() {
            loss.mark_lost();
        }
        let _operations = lock(&self.ble_operations);
        // Capture the generations before invalidating them. Picker cleanup
        // racing parent shutdown will observe the completed stops.
        let generations = lock(&self.ble.state)
            .legs
            .each_ref()
            .map(|leg| leg.generation);
        for generation in generations.into_iter().flatten() {
            let _ = self.stop_ble_locked(generation);
        }
        self.clear_ble();
        let _ = self.java(|env, java| env.call_method(java, "close", "()V", &[])?.v());
    }

    fn open(&self) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            Err(message("Android platform closed"))
        } else {
            Ok(())
        }
    }

    fn check_plan(&self, plan: &WirelessPlan) -> io::Result<()> {
        self.open()?;
        if !self.wifi.roles.contains(&plan.role) || plan.band.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unverified Android Wi-Fi role or band",
            ));
        }
        if plan.role == WifiRole::P2pClient
            && (!self.preserve_uplink
                || !matches!(plan.remote, Some(IpAddr::V4(owner)) if owner.is_private())
                || !plan
                    .frequency_mhz
                    .is_some_and(|mhz| (1..=7_125).contains(&mhz)))
        {
            return Err(invalid(
                "native Android P2P requires an authenticated IPv4 owner and frequency",
            ));
        }
        Ok(())
    }

    pub(crate) fn approved(&self, request: Request, allowed: bool) {
        if let Some(tx) = lock(&self.approval).get(&request) {
            let _ = tx.try_send(allowed);
        }
    }

    pub(crate) fn authorize(&self, request: Request) -> bool {
        lock(&self.pending)
            .get(&request)
            .is_some_and(|item| item.attempt.authorize_side_effect().is_ok())
    }

    pub(crate) fn wireless_ready(&self, request: Request, result: io::Result<LeaseInfo>) -> bool {
        lock(&self.pending)
            .get(&request)
            .is_some_and(|item| item.ready(result))
    }

    pub(crate) fn wireless_failed(&self, request: Request, reason: i32) {
        let kind = match reason {
            0 => io::ErrorKind::WouldBlock,
            1 => io::ErrorKind::ConnectionRefused,
            2 => io::ErrorKind::TimedOut,
            3 => io::ErrorKind::AddrNotAvailable,
            4 => io::ErrorKind::PermissionDenied,
            5 => io::ErrorKind::Unsupported,
            _ => io::ErrorKind::Other,
        };
        if let Some(item) = lock(&self.pending).get(&request) {
            let _ = item
                .result
                .try_send(Err(io::Error::new(kind, "Android Wi-Fi setup failed")));
        }
    }

    pub(crate) fn wireless_lost(&self, request: Request) {
        if let Some(loss) = lock(&self.active).get(&request) {
            loss.mark_lost();
        }
    }

    fn cancel(&self, request: Request) -> io::Result<()> {
        self.java(|env, java| {
            env.call_method(java, "cancelWireless", "(JJ)V", &request_values(request))?
                .v()
        })
    }

    fn prepare_lease(
        self: &Arc<Self>,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
    ) -> io::Result<Arc<AndroidLease>> {
        self.check_plan(plan)?;
        attempt.check()?;
        if matches!(plan.role, WifiRole::LegacySta | WifiRole::P2pClient)
            && (plan.remote.is_none() || plan.ssid.is_none() || plan.passphrase.is_none())
        {
            return Err(invalid(
                "Android station requires remote address, SSID and passphrase",
            ));
        }
        let role = role_id(plan.role)?;
        let request = (attempt.request_id(), attempt.generation());
        let loss = LeaseLoss::default();
        let (result, rx) = mpsc::sync_channel(1);
        {
            let mut pending = lock(&self.pending);
            let mut active = lock(&self.active);
            if active.contains_key(&request) {
                return Err(invalid("duplicate Android wireless request"));
            }
            active.insert(request, loss.clone());
            pending.insert(
                request,
                Pending {
                    attempt: attempt.clone(),
                    result,
                    role: plan.role,
                    expected_remote: plan.remote,
                    expected_frequency: plan.frequency_mhz,
                },
            );
        }
        let begin = self.request_wireless(request, role, attempt.deadline(), plan);
        let result = begin.and_then(|()| {
            wait_for(&rx, || {
                self.open()?;
                attempt.check()
            })?
        });
        lock(&self.pending).remove(&request);
        match result {
            Ok(mut info) if !loss.is_lost() && plan.remote != Some(info.addr) => {
                let credentials =
                    info.ssid
                        .take()
                        .zip(info.password.take())
                        .map(|(ssid, mut passphrase)| WifiCredentials {
                            ssid,
                            passphrase: std::mem::take(&mut *passphrase),
                        });
                let remote = if plan.role == WifiRole::P2pClient {
                    info.remote
                } else {
                    plan.remote
                };
                let lease = Arc::new(AndroidLease {
                    platform: Arc::clone(self),
                    role: plan.role,
                    request,
                    info,
                    remote,
                    credentials: Mutex::new(credentials),
                    loss,
                    closed: AtomicBool::default(),
                    reported_bindings: AtomicU8::default(),
                });
                if plan.role == WifiRole::P2pClient || lease.info.network == 0 {
                    lease.socket(0, sockets::Kind::Stream)?;
                }
                Ok(lease)
            }
            result => {
                lock(&self.active).remove(&request);
                let _ = self.cancel(request);
                result.and(Err(message(
                    "Android wireless lease lost during preparation",
                )))
            }
        }
    }

    fn request_wireless(
        &self,
        request: Request,
        role: i32,
        deadline: Instant,
        plan: &WirelessPlan,
    ) -> io::Result<()> {
        let millis = i64::try_from(
            deadline
                .saturating_duration_since(Instant::now())
                .as_millis(),
        )
        .unwrap_or(i64::MAX);
        let [request_id, generation] = request_values(request);
        self.java(|env, java| {
            let ip = optional_array(env, plan.remote.map(ip_bytes).as_deref())?;
            let ssid = optional_array(env, plan.ssid.as_deref())?;
            let password = optional_array(env, plan.passphrase.as_deref())?;
            env.call_method(
                java,
                "requestWireless",
                "(JJJIJI[B[B[B)V",
                &[
                    JValue::Long(self.handle),
                    request_id,
                    generation,
                    JValue::Int(role),
                    JValue::Long(millis),
                    JValue::Int(
                        plan.frequency_mhz
                            .and_then(|mhz| i32::try_from(mhz).ok())
                            .unwrap_or(0),
                    ),
                    JValue::Object(&ip),
                    JValue::Object(&ssid),
                    JValue::Object(&password),
                ],
            )?
            .v()
        })
    }

    fn approval(&self, plan: &WirelessPlan, attempt: &WirelessAttempt) -> io::Result<bool> {
        if let Some(consent) = &self.rust_consent {
            attempt.check()?;
            if !consent(attempt, plan.role) {
                return Ok(false);
            }
            attempt.check()?;
            self.open()?;
            return self
                .java(|env, java| env.call_method(java, "wirelessPermitted", "()Z", &[])?.z());
        }
        let role = role_id(plan.role)?;
        let request = (attempt.request_id(), attempt.generation());
        let (sender, rx) = mpsc::sync_channel(1);
        {
            let mut approval = lock(&self.approval);
            if approval.contains_key(&request) {
                return Err(invalid("duplicate Android consent request"));
            }
            approval.insert(request, sender);
        }
        let begin = self.java(|env, java| {
            env.call_method(
                java,
                "requestApproval",
                "(JJJI)V",
                &[
                    JValue::Long(self.handle),
                    request_values(request)[0],
                    request_values(request)[1],
                    JValue::Int(role),
                ],
            )?
            .v()
        });
        let result = begin.and_then(|()| {
            wait_for(&rx, || {
                self.open()?;
                attempt.check()
            })
        });
        lock(&self.approval).remove(&request);
        if result.is_err() {
            let _ = self.cancel(request);
        }
        result
    }

    // Caller serializes platform radio operations, including parent close.
    fn stop_ble_locked(&self, generation: BleGeneration) -> io::Result<()> {
        let native = {
            let mut state = lock(&self.ble.state);
            let Some(leg) = state.activity(generation) else {
                return Ok(());
            };
            if leg.stopped {
                return Ok(());
            }
            leg.active = false;
            leg.events.clear();
            leg.queued_bytes = 0;
            self.ble.changed.notify_all();
            leg.native_generation
                .ok_or_else(|| invalid("BLE generation is stale"))?
        };
        self.java(|env, java| {
            env.call_method(java, "bleStop", "(J)V", &[JValue::Long(as_jlong(native.0))])?
                .v()
        })?;
        let mut state = lock(&self.ble.state);
        if let Some(leg) = state.activity(generation) {
            leg.stopped = true;
            leg.events.push_back(BleEvent::Stopped { generation });
        }
        self.ble.changed.notify_all();
        Ok(())
    }

    fn clear_ble(&self) {
        let mut state = lock(&self.ble.state);
        state.legs = Default::default();
        self.ble.changed.notify_all();
    }

    pub(crate) fn ble_event(&self, native: BleGeneration, mut event: BleEvent) -> bool {
        let mut state = lock(&self.ble.state);
        let active = state
            .legs
            .iter_mut()
            .find(|leg| leg.native_generation == Some(native))
            .is_some_and(|leg| {
                let Some(generation) = leg.generation else {
                    return false;
                };
                match &mut event {
                    BleEvent::Started {
                        generation: target, ..
                    }
                    | BleEvent::CandidateFound {
                        generation: target, ..
                    }
                    | BleEvent::LinkReady {
                        generation: target, ..
                    }
                    | BleEvent::MtuChanged {
                        generation: target, ..
                    }
                    | BleEvent::RecordReceived {
                        generation: target, ..
                    }
                    | BleEvent::LinkClosed {
                        generation: target, ..
                    }
                    | BleEvent::Failed {
                        generation: target, ..
                    }
                    | BleEvent::Stopped { generation: target } => *target = generation,
                }
                leg.push(generation, event)
            });
        self.ble.changed.notify_all();
        active
    }

    fn start_ble(
        &self,
        generation: BleGeneration,
        role: BleRole,
        hint: Option<&[u8]>,
        dynamic: bool,
    ) -> io::Result<()> {
        let _operations = lock(&self.ble_operations);
        self.open()?;
        let native = {
            let mut state = lock(&self.ble.state);
            if dynamic && self.ble_access == BleAccess::Legacy {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Android dual discovery is not configured",
                ));
            }
            state.begin(generation, role, dynamic)?
        };
        let result = self.java(|env, java| {
            let hint = optional_array(env, hint)?;
            env.call_method(
                java,
                if dynamic {
                    "bleStartDiscovery"
                } else {
                    "bleStart"
                },
                "(JJI[B)V",
                &[
                    JValue::Long(self.handle),
                    JValue::Long(as_jlong(native.0)),
                    JValue::Int(i32::from(role != BleRole::Central)),
                    JValue::Object(&hint),
                ],
            )?
            .v()
        });
        if result.is_err() {
            let mut state = lock(&self.ble.state);
            if let Some(leg) = state.activity(generation) {
                *leg = BleState::default();
            }
            self.ble.changed.notify_all();
        }
        result
    }

    fn check_ble(&self, generation: BleGeneration) -> io::Result<BleGeneration> {
        self.open()?;
        lock(&self.ble.state)
            .activity(generation)
            .filter(|leg| leg.active)
            .and_then(|leg| leg.native_generation)
            .ok_or_else(|| invalid("BLE generation is stale"))
    }

    fn key_operation(&self, method: &str, bytes: &[u8], clear_result: bool) -> io::Result<Vec<u8>> {
        self.java(|env, java| {
            let array = env.byte_array_from_slice(bytes)?;
            let object = env
                .call_method(java, method, "([B)[B", &[JValue::Object(array.as_ref())])?
                .l()?;
            let output = JByteArray::from(object);
            if !clear_result {
                return env.convert_byte_array(&output);
            }
            let len = env.get_array_length(&output)?;
            let mut result = env.convert_byte_array(&output);
            // Clear the Java plaintext even if copying into Rust failed. JNI
            // disallows array operations while a Java exception is pending.
            let pending = env.exception_occurred()?;
            if !pending.is_null() {
                env.exception_clear()?;
            }
            let wipe =
                env.set_byte_array_region(&output, 0, &vec![0; len.cast_unsigned() as usize]);
            if (wipe.is_err() || !pending.is_null())
                && let Ok(bytes) = &mut result
            {
                zeroize::Zeroize::zeroize(bytes);
            }
            wipe?;
            if !pending.is_null() {
                env.throw(pending)?;
                return Err(jni::errors::Error::JavaException);
            }
            result
        })
    }
}

fn optional_array<'local>(
    env: &JNIEnv<'local>,
    value: Option<&[u8]>,
) -> jni::errors::Result<JObject<'local>> {
    value.map_or_else(
        || Ok(JObject::null()),
        |bytes| env.byte_array_from_slice(bytes).map(Into::into),
    )
}

pub(crate) const fn as_jlong(value: u64) -> i64 {
    i64::from_ne_bytes(value.to_ne_bytes())
}
pub(crate) const fn as_u64(value: i64) -> u64 {
    u64::from_ne_bytes(value.to_ne_bytes())
}

fn request_values(request: Request) -> [JValue<'static, 'static>; 2] {
    [
        JValue::Long(as_jlong(request.0)),
        JValue::Long(as_jlong(request.1)),
    ]
}

/// Wireless driver backed by an Android platform instance.
pub struct AndroidWirelessDriver {
    platform: Arc<AndroidPlatform>,
    bundled_consent: Option<WirelessAttempt>,
    consented_role: Mutex<Option<WifiRole>>,
}

impl AndroidPlatform {
    /// Returns its wireless platform driver.
    #[must_use]
    pub fn wireless(self: &Arc<Self>) -> AndroidWirelessDriver {
        self.wireless_with_consent(None)
    }

    pub(crate) fn wireless_with_consent(
        self: &Arc<Self>,
        bundled_consent: Option<WirelessAttempt>,
    ) -> AndroidWirelessDriver {
        AndroidWirelessDriver {
            platform: Arc::clone(self),
            bundled_consent,
            consented_role: Mutex::default(),
        }
    }
}

impl WirelessDriver for AndroidWirelessDriver {
    fn capabilities(&self) -> WifiCapabilities {
        self.platform.wifi.clone()
    }

    fn preflight(&self, plan: &WirelessPlan) -> io::Result<WirelessImpact> {
        self.platform.check_plan(plan)?;
        let credentials_ready = plan.role == WifiRole::P2pGo
            || (plan.remote.is_some() && plan.ssid.is_some() && plan.passphrase.is_some());
        let authorized = if let Some(attempt) = &self.bundled_consent {
            let authorized = credentials_ready && self.platform.approval(plan, attempt)?;
            *lock(&self.consented_role) = authorized.then_some(plan.role);
            authorized
        } else {
            self.platform
                .java(|env, java| env.call_method(java, "wirelessPermitted", "()Z", &[])?.z())?
        };
        Ok(WirelessImpact {
            may_interrupt_uplink: !self.platform.preserve_uplink,
            credentials_ready,
            authorized,
        })
    }

    fn prepare(
        &self,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
    ) -> io::Result<Arc<dyn WirelessLease>> {
        self.platform.check_plan(plan)?;
        attempt.check()?;
        let authorized = if let Some(bundle) = &self.bundled_consent {
            bundle.request_id() == attempt.request_id()
                && bundle.generation() == attempt.generation()
                && lock(&self.consented_role).take() == Some(plan.role)
        } else {
            self.platform.approval(plan, attempt)?
        };
        if !authorized {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Android Wi-Fi consent denied",
            ));
        }
        Ok(self.platform.prepare_lease(attempt, plan)?)
    }
}

impl AndroidLease {
    fn socket(&self, port: u16, kind: sockets::Kind) -> io::Result<Socket> {
        if self.loss.is_lost() {
            return Err(message("Android wireless lease lost"));
        }
        let (socket, binding) = sockets::bound_wireless(
            self.info.addr,
            self.info.interface,
            self.info.network,
            port,
            kind,
            || {
                self.platform.java(|env, java| {
                    env.call_method(
                        java,
                        "verifyP2pSource",
                        "(JJ)Z",
                        &request_values(self.request),
                    )?
                    .z()
                })
            },
        )?;
        if self.loss.is_lost() {
            return Err(message("Android wireless lease lost"));
        }
        let mask = 1 << binding as u32;
        if self.reported_bindings.fetch_or(mask, Ordering::Relaxed) & mask == 0 {
            let _ = self.platform.java(|env, java| {
                env.call_method(
                    java,
                    "wirelessSocketBinding",
                    "(I)V",
                    &[JValue::Int(binding as i32)],
                )?
                .v()
            });
        }
        Ok(socket)
    }
}

impl WirelessLease for AndroidLease {
    fn credentials(&self) -> Option<WifiCredentials> {
        if self.loss.is_lost() {
            return None;
        }
        lock(&self.credentials)
            .as_ref()
            .map(|value| WifiCredentials {
                ssid: value.ssid.clone(),
                passphrase: value.passphrase.clone(),
            })
    }

    fn path_kind(&self) -> peer_platform::PathKind {
        if self.platform.preserve_uplink
            || matches!(self.role, WifiRole::P2pGo | WifiRole::P2pClient)
        {
            peer_platform::PathKind::DirectWifi
        } else {
            peer_platform::PathKind::Lan
        }
    }
    fn operating_frequency_mhz(&self) -> Option<u32> {
        (!self.loss.is_lost())
            .then_some(self.info.frequency_mhz)
            .flatten()
    }
    fn remote_addr(&self) -> Option<IpAddr> {
        self.remote
    }
    fn role(&self) -> WifiRole {
        self.role
    }
    fn lease_id(&self) -> Option<u64> {
        Some(self.request.0)
    }
    fn local_addr(&self) -> IpAddr {
        self.info.addr
    }
    fn interface_index(&self) -> u32 {
        self.info.interface
    }
    fn loss(&self) -> &LeaseLoss {
        &self.loss
    }
    fn tcp_socket(&self) -> io::Result<Socket> {
        self.socket(0, sockets::Kind::Stream)
    }
    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        let socket = self.socket(port, sockets::Kind::Listener)?;
        socket.listen(128)?;
        Ok(socket.into())
    }
    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        self.socket(port, sockets::Kind::Datagram).map(Into::into)
    }
    fn close(&self) -> io::Result<()> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.loss.mark_lost();
        lock(&self.credentials).take();
        lock(&self.platform.active).remove(&self.request);
        self.platform.cancel(self.request)
    }
}

impl Drop for AndroidLease {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn event_payload(event: &BleEvent) -> usize {
    match event {
        BleEvent::RecordReceived { bytes, .. } => bytes.len(),
        BleEvent::CandidateFound { candidate, .. } => {
            candidate.service_data.as_ref().map_or(0, Vec::len)
                + candidate.manufacturer_data.as_ref().map_or(0, Vec::len)
        }
        _ => 0,
    }
}

impl BleState {
    fn push(&mut self, generation: BleGeneration, event: BleEvent) -> bool {
        const MAX_EVENTS: usize = 64;
        const MAX_PAYLOAD_BYTES: usize = 4096;
        if !self.active || self.generation != Some(generation) {
            return false;
        }
        let payload = event_payload(&event);
        if self.dynamic
            && let BleEvent::CandidateFound { candidate, .. } = &event
        {
            if let Some(existing) = self.events.iter_mut().find(|queued| {
                matches!(queued, BleEvent::CandidateFound { candidate: observed, .. } if observed.id == candidate.id)
            }) {
                self.queued_bytes = self.queued_bytes - event_payload(existing) + payload;
                *existing = event;
                return true;
            }
            if self.events.len() >= MAX_EVENTS || self.queued_bytes + payload > MAX_PAYLOAD_BYTES {
                return true;
            }
        }
        if self.events.len() >= MAX_EVENTS || self.queued_bytes + payload > MAX_PAYLOAD_BYTES {
            self.active = false;
            self.events.clear();
            self.queued_bytes = 0;
            self.events.push_back(BleEvent::Failed {
                generation,
                link: None,
                reason: BleFailure::Overflow,
            });
            return false;
        }
        if matches!(
            event,
            BleEvent::Failed { link: None, .. } | BleEvent::Stopped { .. }
        ) {
            self.active = false;
            self.events.clear();
            self.queued_bytes = 0;
        }
        self.queued_bytes += payload;
        self.events.push_back(event);
        self.active
    }

    fn pop(&mut self) -> Option<BleEvent> {
        let event = self.events.pop_front()?;
        self.queued_bytes -= event_payload(&event);
        Some(event)
    }
}

impl BleDriver for AndroidPlatform {
    fn rfcomm_provider(&self) -> Option<Arc<dyn peer_platform::bluetooth::RfcommProvider>> {
        self.rfcomm()
            .ok()
            .map(|provider| Arc::new(provider) as Arc<dyn peer_platform::bluetooth::RfcommProvider>)
    }

    fn supports_confirmed_stop(&self) -> bool {
        self.await_radio_stop
    }

    fn roles(&self) -> Vec<BleRole> {
        vec![BleRole::Central, BleRole::Peripheral]
    }

    fn supports_dual_discovery(&self) -> bool {
        self.ble_access != BleAccess::Legacy && self.await_radio_stop
    }

    fn start_scan(&self, generation: BleGeneration) -> io::Result<()> {
        self.start_ble(generation, BleRole::Central, None, false)
    }

    fn start_advertising(&self, generation: BleGeneration, hint: Option<&[u8]>) -> io::Result<()> {
        self.start_ble(generation, BleRole::Peripheral, hint, false)
    }

    fn start_discovery_scan(&self, generation: BleGeneration) -> io::Result<()> {
        self.start_ble(generation, BleRole::Central, None, true)
    }

    fn start_discovery_advertising(
        &self,
        generation: BleGeneration,
        hint: [u8; 10],
    ) -> io::Result<()> {
        D1Hint::decode(hint)?;
        self.start_ble(generation, BleRole::Peripheral, Some(&hint), true)
    }

    fn start_named_discovery_advertising(
        &self,
        generation: BleGeneration,
        hint: [u8; 10],
        name: Option<&str>,
    ) -> io::Result<()> {
        D1Hint::decode(hint)?;
        let mut data = hint.to_vec();
        if let Some(name) = name {
            // The legacy scan response has room for thirteen bytes after its UUID.
            let mut end = name.len().min(13);
            while !name.is_char_boundary(end) {
                end -= 1;
            }
            data.extend_from_slice(&name.as_bytes()[..end]);
        } else if hint[0] != 0xd1 {
            // Explicitly clear a previous name when the rotating service is reused.
            data.push(0);
        }
        self.start_ble(generation, BleRole::Peripheral, Some(&data), true)
    }

    fn connect(&self, generation: BleGeneration, candidate: CandidateId) -> io::Result<()> {
        let generation = self.check_ble(generation)?;
        self.java(|env, java| {
            env.call_method(
                java,
                "bleConnect",
                "(JJ)V",
                &request_values((generation.0, candidate.0)),
            )?
            .v()
        })
    }

    fn connect_discovered(
        &self,
        generation: BleGeneration,
        candidate: CandidateId,
        hint: [u8; 10],
    ) -> io::Result<()> {
        D1Hint::decode(hint)?;
        let generation = self.check_ble(generation)?;
        self.java(|env, java| {
            let hint = env.auto_local(env.byte_array_from_slice(&hint)?);
            env.call_method(
                java,
                "bleConnectDiscovered",
                "(JJ[B)V",
                &[
                    JValue::Long(as_jlong(generation.0)),
                    JValue::Long(as_jlong(candidate.0)),
                    JValue::Object(hint.as_ref()),
                ],
            )?
            .v()
        })
    }

    fn send(&self, generation: BleGeneration, link: BleLinkId, bytes: &[u8]) -> io::Result<()> {
        let generation = self.check_ble(generation)?;
        if bytes.is_empty() || bytes.len() > 512 {
            return Err(invalid("invalid GATT value length"));
        }
        self.java(|env, java| {
            let bytes = env.auto_local(env.byte_array_from_slice(bytes)?);
            env.call_method(
                java,
                "bleWrite",
                "(JJ[B)V",
                &[
                    JValue::Long(as_jlong(generation.0)),
                    JValue::Long(as_jlong(link.0)),
                    JValue::Object(bytes.as_ref()),
                ],
            )?
            .v()
        })
    }

    fn disconnect(&self, generation: BleGeneration, link: BleLinkId) -> io::Result<()> {
        let generation = self.check_ble(generation)?;
        self.java(|env, java| {
            env.call_method(
                java,
                "bleDisconnect",
                "(JJ)V",
                &request_values((generation.0, link.0)),
            )?
            .v()
        })
    }

    fn stop(&self, generation: BleGeneration) -> io::Result<()> {
        let _operations = lock(&self.ble_operations);
        self.stop_ble_locked(generation)
    }

    fn next_event(&self, timeout: Duration) -> io::Result<Option<BleEvent>> {
        let state = lock(&self.ble.state);
        let (mut state, _) = self
            .ble
            .changed
            .wait_timeout_while(state, timeout, |state| {
                state.legs.iter().any(|leg| leg.active)
                    && state.legs.iter().all(|leg| leg.events.is_empty())
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(state.pop())
    }
}

impl KeyProtection for AndroidPlatform {
    fn protect(&self, input: &[u8]) -> io::Result<Vec<u8>> {
        self.key_operation("protect", input, false)
    }
    fn unprotect(&self, input: &[u8]) -> io::Result<Vec<u8>> {
        self.key_operation("unprotect", input, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peer_platform::{BleCandidate, BleStartState};

    #[test]
    fn dual_discovery_coalesces_candidate_updates_and_keeps_failures_leg_local() {
        let scan = BleGeneration(1);
        let advertisement = BleGeneration(2);
        let mut state = BleActivities::default();
        state.begin(scan, BleRole::Central, true).unwrap();
        assert!(
            state
                .begin(advertisement, BleRole::Peripheral, false)
                .is_err()
        );
        state
            .begin(advertisement, BleRole::Peripheral, true)
            .unwrap();
        assert!(state.activity(BleGeneration(3)).is_none());
        let started = BleEvent::Started {
            generation: advertisement,
            state: BleStartState::Ready,
        };
        assert!(
            state
                .activity(advertisement)
                .unwrap()
                .push(advertisement, started.clone())
        );
        for rssi in -100..-20 {
            let found = BleEvent::CandidateFound {
                generation: scan,
                candidate: BleCandidate {
                    id: CandidateId(7),
                    service_data: Some(vec![1; 10]),
                    manufacturer_data: None,
                    rssi: Some(rssi),
                    connectable: Some(true),
                },
            };
            assert!(state.activity(scan).unwrap().push(scan, found));
        }
        let Some(BleEvent::CandidateFound { candidate, .. }) = state.pop() else {
            panic!("missing latest observation")
        };
        assert_eq!(candidate.rssi, Some(-21));
        assert_eq!(state.pop(), Some(started));
        assert!(state.pop().is_none());

        let failed = BleEvent::Failed {
            generation: scan,
            link: None,
            reason: BleFailure::Platform,
        };
        assert!(!state.activity(scan).unwrap().push(scan, failed.clone()));
        assert_eq!(state.pop(), Some(failed));
        assert!(state.activity(advertisement).unwrap().active);
        assert!(
            state
                .begin(BleGeneration(3), BleRole::Central, true)
                .is_err()
        );
        state.activity(scan).unwrap().stopped = true;
        state
            .begin(BleGeneration(3), BleRole::Central, true)
            .unwrap();
        assert!(state.activity(scan).is_none());
        assert!(state.activity(advertisement).unwrap().active);
    }

    #[test]
    fn ble_queue_rejects_stale_events_and_surfaces_byte_overflow() {
        let generation = BleGeneration(2);
        let mut state = BleState {
            generation: Some(generation),
            active: true,
            ..BleState::default()
        };
        let record = |generation| BleEvent::RecordReceived {
            generation,
            link: BleLinkId(7),
            bytes: vec![0; 512],
        };
        assert!(!state.push(BleGeneration(1), record(BleGeneration(1))));
        assert!(state.pop().is_none());
        for _ in 0..8 {
            assert!(state.push(generation, record(generation)));
        }
        assert!(!state.push(generation, record(generation)));
        assert_eq!(
            state.pop(),
            Some(BleEvent::Failed {
                generation,
                link: None,
                reason: BleFailure::Overflow,
            })
        );
        assert_eq!(state.queued_bytes, 0);
        assert!(!state.push(generation, record(generation)));
    }

    #[test]
    fn callbacks_require_exact_generation_and_a_live_authorized_attempt() {
        let attempt = WirelessAttempt::new(17, 9, Instant::now() + Duration::from_secs(10));
        let request = (attempt.request_id(), attempt.generation());
        let (result, received) = mpsc::sync_channel(1);
        let pending = HashMap::from([(
            request,
            Pending {
                attempt: attempt.clone(),
                result,
                role: WifiRole::P2pGo,
                expected_remote: None,
                expected_frequency: None,
            },
        )]);
        let info = || {
            Ok(LeaseInfo {
                addr: "192.168.49.1".parse().unwrap(),
                interface: 7,
                network: 0,
                frequency_mhz: None,
                prefix: 24,
                remote: None,
                ssid: None,
                password: None,
            })
        };
        assert!(
            !pending
                .get(&(17, 8))
                .is_some_and(|operation| operation.ready(info()))
        );
        assert!(!pending[&request].ready(info()));
        attempt.authorize_side_effect().unwrap();
        assert!(pending[&request].ready(info()));
        assert_eq!(received.try_recv().unwrap().unwrap().interface, 7);
        attempt.cancel();
        assert!(!pending[&request].ready(info()));
    }

    #[test]
    fn station_requires_a_framework_network_handle() {
        let attempt = WirelessAttempt::new(17, 9, Instant::now() + Duration::from_secs(10));
        attempt.authorize_side_effect().unwrap();
        let (result, received) = mpsc::sync_channel(1);
        let pending = Pending {
            attempt,
            result,
            role: WifiRole::LegacySta,
            expected_remote: None,
            expected_frequency: None,
        };
        assert!(pending.ready(Ok(LeaseInfo {
            addr: "192.168.49.2".parse().unwrap(),
            interface: 7,
            network: 0,
            frequency_mhz: None,
            prefix: 24,
            remote: None,
            ssid: None,
            password: None,
        })));
        assert_eq!(
            received.try_recv().unwrap().err().unwrap().kind(),
            io::ErrorKind::AddrNotAvailable
        );
    }

    #[test]
    fn native_group_client_validates_the_observed_owner_even_without_a_network_handle() {
        let (result, received) = mpsc::sync_channel(1);
        let attempt = WirelessAttempt::new(17, 8, Instant::now() + Duration::from_secs(3));
        attempt.authorize_side_effect().unwrap();
        let remote = "192.168.49.1".parse().unwrap();
        let pending = Pending {
            attempt,
            result,
            role: WifiRole::P2pClient,
            expected_remote: Some(remote),
            expected_frequency: Some(5745),
        };
        let lease = |remote, source: &str, frequency_mhz, prefix| LeaseInfo {
            addr: source.parse().unwrap(),
            interface: 7,
            network: 0,
            frequency_mhz,
            prefix,
            remote,
            ssid: None,
            password: None,
        };
        assert!(pending.ready(Ok(lease(Some(remote), "192.168.49.2", Some(5745), 24))));
        assert_eq!(received.try_recv().unwrap().unwrap().remote, Some(remote));
        for invalid in [
            lease(None, "192.168.49.2", Some(5745), 24),
            lease(
                Some("192.168.49.3".parse().unwrap()),
                "192.168.49.2",
                Some(5745),
                24,
            ),
            lease(Some(remote), "192.168.50.2", Some(5745), 24),
            lease(Some(remote), "192.168.49.2", Some(5220), 24),
            lease(Some(remote), "192.168.49.2", Some(5745), 0),
        ] {
            assert!(pending.ready(Ok(invalid)));
            assert_eq!(
                received.try_recv().unwrap().err().unwrap().kind(),
                io::ErrorKind::AddrNotAvailable
            );
        }
    }
}
