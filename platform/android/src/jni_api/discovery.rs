use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant},
};

use jni::{
    JNIEnv,
    objects::{JByteArray, JClass, JObject, JValue},
    sys::{jboolean, jbyteArray, jint, jlong, jobject, jobjectArray},
};
use peer_platform::{
    BleDiscovery, BleDriver, BleEvent, BleFailure, BleGeneration, BleLinkId, BleRole,
    BleStartState, CandidateId, D1Authentication, D1CandidateMatches, D1Hint, SelectedBle,
    WifiRole, WirelessDriver,
};
use peer_runtime::PeerRuntime;

use super::{
    App, Handle, JResult, Resource, as_jlong, as_u64, ble_failure_code, byte_array, bytes, close,
    duration, entry, invalid, lock, lookup, next, optional_array, optional_bytes, scope, store,
};

#[derive(Clone)]
pub(super) struct RadioAdmission {
    _guard: Arc<AdmissionGuard>,
}

struct AdmissionGuard(Arc<App>);

impl RadioAdmission {
    pub(super) fn acquire(app: &Arc<App>) -> io::Result<Self> {
        let admission = Self::reserve(app)?;
        if app.platform.legacy_radio_held() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "legacy BLE is active",
            ));
        }
        Ok(admission)
    }

    // Legacy startup reserves the same gate until its activity is visible.
    pub(super) fn reserve(app: &Arc<App>) -> io::Result<Self> {
        app.discovery_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Android discovery or handoff already owns BLE",
                )
            })?;
        Ok(Self {
            _guard: Arc::new(AdmissionGuard(app.clone())),
        })
    }
}

impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        self.0.discovery_active.store(false, Ordering::Release);
    }
}

struct DiscoveryState {
    discovery: BleDiscovery,
    admission: RadioAdmission,
    runtime: PeerRuntime,
    flags: u8,
    advertisement: Option<(BleGeneration, D1Hint)>,
    page: usize,
    updated: Instant,
    rotated: Instant,
    scan: BleGeneration,
    matches: HashMap<CandidateId, (D1CandidateMatches, Instant)>,
}

fn remember_candidate(
    entries: &mut HashMap<CandidateId, (D1CandidateMatches, Instant)>,
    id: CandidateId,
    observed: D1CandidateMatches,
    now: Instant,
) {
    if entries.len() >= 64
        && !entries.contains_key(&id)
        && let Some((&oldest, _)) = entries.iter().min_by_key(|(_, (_, seen))| *seen)
    {
        entries.remove(&oldest);
    }
    entries.insert(id, (observed, now));
}

#[cfg(test)]
#[test]
fn match_cache_preserves_refreshes_and_evicts_the_oldest() {
    let hint = D1Hint::decode([0xd1, 0x1e, 1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    let mut entries = HashMap::new();
    let start = Instant::now();
    let observed = D1CandidateMatches::observe(None, hint, &[], start);
    for (tick, id) in (0..64).chain([0, 64]).enumerate() {
        remember_candidate(
            &mut entries,
            CandidateId(id),
            observed,
            start + Duration::from_millis(tick as u64),
        );
    }
    assert_eq!(entries.len(), 64);
    assert!(entries.contains_key(&CandidateId(0)));
    assert!(!entries.contains_key(&CandidateId(1)));
}

impl DiscoveryState {
    fn update_advertising(
        &mut self,
        rotate: bool,
        page: usize,
        target: Option<(u16, Option<[u8; 32]>)>,
    ) -> JResult<D1Hint> {
        let (_, current) = self
            .advertisement
            .ok_or_else(|| invalid("discovery is not advertising"))?;
        let nonce = if rotate { [0; 4] } else { current.nonce() };
        let hint = self
            .runtime
            .discovery_hint(self.flags, nonce, page, target)?;
        let generation = generation()?;
        self.discovery.update_advertising(generation, hint)?;
        self.advertisement = Some((generation, hint));
        self.page = page;
        self.updated = Instant::now();
        if rotate {
            self.rotated = self.updated;
        }
        Ok(hint)
    }
}

pub(super) struct DiscoveryHandle(Mutex<Option<DiscoveryState>>);

pub(super) struct Selection {
    pub selected: SelectedBle,
    pub admission: RadioAdmission,
}

fn discovery(handle: Handle) -> io::Result<(Handle, Arc<DiscoveryHandle>)> {
    match lookup(handle)? {
        (owner, Resource::Discovery(discovery)) => Ok((owner, discovery)),
        _ => Err(invalid("invalid Android discovery handle")),
    }
}

fn generation() -> io::Result<BleGeneration> {
    Ok(BleGeneration(as_u64(next()?)))
}

fn decode_hint(env: &JNIEnv<'_>, value: &JByteArray<'_>) -> io::Result<D1Hint> {
    let hint = D1Hint::decode(
        bytes(env, value, 10)?
            .try_into()
            .map_err(|_| invalid("invalid D1 discovery hint"))?,
    )?;
    if hint.bytes()[0] != 0xd1 {
        return Err(invalid("legacy Android discovery requires a D1 hint"));
    }
    Ok(hint)
}

fn register_selection(
    env: &mut JNIEnv<'_>,
    owner: Handle,
    selection: Selection,
) -> JResult<jobject> {
    let peripheral = selection.selected.role() == BleRole::Peripheral;
    let data = env.byte_array_from_slice(&selection.selected.hint().bytes())?;
    let handle = store(
        owner,
        Resource::Selection(Arc::new(Mutex::new(Some(selection)))),
    )?;
    let result = env.new_object(
        "io/peerconnection/android/NativeDiscoverySelection",
        "(JZ[B)V",
        &[
            JValue::Long(handle),
            JValue::Bool(u8::from(peripheral)),
            JValue::Object(&data),
        ],
    );
    if result.is_err() {
        close(handle);
    }
    Ok(result?.into_raw())
}

jni!(
    Java_io_peerconnection_android_NativeBridge_pairedPeers(handle: jlong) -> jobjectArray,
    std::ptr::null_mut(),
    |env| {
        let (_, scope) = scope(handle)?;
        let peers = scope.runtime.paired_peers();
        let class = env.find_class("io/peerconnection/android/AndroidPairedPeer")?;
        let array = env.new_object_array(i32::try_from(peers.len())?, &class, JObject::null())?;
        for (index, (peer, resume)) in peers.into_iter().enumerate() {
            let peer = env.auto_local(env.byte_array_from_slice(&peer)?);
            let value = env.new_object(
                &class,
                "([BZ)V",
                &[
                    JValue::Object(peer.as_ref()),
                    JValue::Bool(u8::from(resume)),
                ],
            )?;
            let value = env.auto_local(value);
            env.set_object_array_element(&array, i32::try_from(index)?, value.as_ref())?;
        }
        Ok(array.into_raw())
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_startDiscovery(
        handle: jlong,
        p2p: jboolean,
        pair: jboolean,
        resume: jboolean,
    ) -> jobject,
    std::ptr::null_mut(),
    |env| {
        let (owner, scope) = scope(handle)?;
        if owner != handle || !scope.app.platform.supports_dual_discovery() {
            return Err(
                invalid("open AndroidPeerSdk for handoff before starting discovery").into(),
            );
        }
        if pair == 0 && resume == 0 {
            return Err(invalid("discovery requires an authentication method").into());
        }
        let admission = RadioAdmission::acquire(&scope.app)?;
        let can_peripheral = p2p == 0
            || scope
                .app
                .platform
                .wireless()
                .capabilities()
                .roles
                .contains(&WifiRole::P2pGo);
        let flags = 1
            | (u8::from(p2p != 0) << 1)
            | (u8::from(pair != 0) << 2)
            | (u8::from(resume != 0) << 3)
            | (u8::from(can_peripheral) << 4);
        let scan = generation()?;
        let advertisement = can_peripheral
            .then(|| -> io::Result<_> {
                Ok((
                    generation()?,
                    scope.runtime.discovery_hint(flags, [0; 4], 0, None)?,
                ))
            })
            .transpose()?;
        let discovery = BleDiscovery::start(scope.app.platform.clone(), scan, advertisement)?;
        let now = Instant::now();
        let data = optional_array(
            env,
            advertisement
                .map(|(_, hint)| hint.bytes())
                .as_ref()
                .map(|bytes| &bytes[..]),
        )?;
        let handle = store(
            owner,
            Resource::Discovery(Arc::new(DiscoveryHandle(Mutex::new(Some(
                DiscoveryState {
                    discovery,
                    admission,
                    runtime: scope.runtime,
                    flags,
                    advertisement,
                    page: 0,
                    updated: now,
                    rotated: now,
                    scan,
                    matches: HashMap::new(),
                },
            ))))),
        )?;
        let result = env.new_object(
            "io/peerconnection/android/NativeDiscoveryStart",
            "(J[B)V",
            &[JValue::Long(handle), JValue::Object(&data)],
        );
        if result.is_err() {
            close(handle);
        }
        Ok(result?.into_raw())
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_pollDiscoveryOperation(
        handle: jlong,
        timeout: jlong,
        operation: jlong,
    ) -> jobject,
    std::ptr::null_mut(),
    |env| {
        let (_, discovery) = discovery(handle)?;
        let cancelled = if operation == 0 {
            None
        } else {
            let (parent, Resource::Operation(stop)) = lookup(operation)? else {
                return Err(invalid("invalid discovery operation").into());
            };
            if parent != handle {
                return Err(invalid("operation belongs to another discovery").into());
            }
            Some(stop.subscribe())
        };
        let deadline = Instant::now() + duration(timeout)?;
        // The platform poll is synchronous. Release its state lock between bounded
        // waits so advertising updates and cancellation can make progress.
        let (mut state_guard, event) = loop {
            if cancelled.as_ref().is_some_and(|stop| *stop.borrow()) {
                return Err(peer_runtime::Error::Cancelled.into());
            }
            let mut guard = lock(&discovery.0);
            let state = guard
                .as_mut()
                .ok_or_else(|| invalid("discovery was consumed"))?;
            let wait = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(50));
            if let Some(event) = state.discovery.next_event(wait)? {
                break (guard, event);
            }
            drop(guard);
            if Instant::now() >= deadline {
                return Ok(std::ptr::null_mut());
            }
            std::thread::yield_now();
        };
        let state = state_guard
            .as_mut()
            .ok_or_else(|| invalid("discovery was consumed"))?;
        let mut authentication = 0;
        let (kind, token, hint, value, matches) = match event {
            BleEvent::Started {
                generation,
                state: BleStartState::Ready,
            } => (
                i32::from(generation != state.scan),
                generation.0,
                None,
                0,
                Vec::new(),
            ),
            BleEvent::CandidateFound { candidate, .. } => {
                let hint = D1Hint::decode(
                    candidate
                        .service_data
                        .as_deref()
                        .and_then(|value| value.try_into().ok())
                        .ok_or_else(|| invalid("invalid D1 candidate"))?,
                )?;
                if hint.bytes()[0] != 0xd1 || hint.is_p2p() != (state.flags & 2 != 0) {
                    return Ok(std::ptr::null_mut());
                }
                let matches = state.runtime.discovery_matches(hint)?;
                let now = Instant::now();
                state
                    .matches
                    .retain(|_, (_, seen)| now.duration_since(*seen) < Duration::from_secs(15));
                let observed = D1CandidateMatches::observe(
                    state.matches.get(&candidate.id).map(|(entry, _)| *entry),
                    hint,
                    &matches,
                    now,
                );
                remember_candidate(&mut state.matches, candidate.id, observed, now);
                authentication = match observed.authentication(now) {
                    D1Authentication::Wait => 1,
                    D1Authentication::Pair if state.flags & 4 != 0 => 2,
                    D1Authentication::Resume(_) if state.flags & hint.bytes()[1] & 8 != 0 => 3,
                    _ => 0,
                };
                (
                    2,
                    candidate.id.0,
                    Some(hint.bytes()),
                    candidate.rssi.map_or(i32::MIN, i32::from),
                    matches,
                )
            }
            BleEvent::LinkReady { link, mtu, .. } => (3, link.0, None, i32::from(mtu), Vec::new()),
            BleEvent::Failed {
                generation, reason, ..
            } => (4, generation.0, None, ble_failure_code(reason), Vec::new()),
            BleEvent::Started {
                generation,
                state: BleStartState::ReadyWithoutHint,
            }
            | BleEvent::Stopped { generation } => (
                4,
                generation.0,
                None,
                ble_failure_code(BleFailure::Unavailable),
                Vec::new(),
            ),
            _ => return Ok(std::ptr::null_mut()),
        };
        drop(state_guard);
        let hint = optional_array(env, hint.as_ref().map(|bytes| &bytes[..]))?;
        let peers = env.new_object_array(i32::try_from(matches.len())?, "[B", JObject::null())?;
        for (index, peer) in matches.iter().enumerate() {
            let peer = env.auto_local(env.byte_array_from_slice(peer)?);
            let peer_object: &JObject<'_> = peer.as_ref();
            env.set_object_array_element(&peers, i32::try_from(index)?, peer_object)?;
        }
        Ok(env
            .new_object(
                "io/peerconnection/android/NativeDiscoveryEvent",
                "(IJ[BI[[BI)V",
                &[
                    JValue::Int(kind),
                    JValue::Long(as_jlong(token)),
                    JValue::Object(&hint),
                    JValue::Int(value),
                    JValue::Object(&peers),
                    JValue::Int(authentication),
                ],
            )?
            .into_raw())
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_updateDiscovery(
        handle: jlong,
        rotate: jboolean,
        page: jint,
        target: jint,
        pinned: JByteArray<'_>,
    ) -> jbyteArray,
    std::ptr::null_mut(),
    |env| {
        let (_, discovery) = discovery(handle)?;
        let mut state_guard = lock(&discovery.0);
        let state = state_guard
            .as_mut()
            .ok_or_else(|| invalid("discovery was consumed"))?;
        let target = if target == -1 {
            if !pinned.is_null() {
                return Err(invalid("a pinned target requires a target nonce").into());
            }
            None
        } else {
            let pinned = optional_bytes(env, &pinned, 32)?
                .map(TryInto::try_into)
                .transpose()
                .map_err(|_| invalid("invalid paired peer ID"))?;
            Some((u16::try_from(target)?, pinned))
        };
        let hint = state.update_advertising(rotate != 0, usize::try_from(page)?, target)?;
        Ok(byte_array(env, &hint.bytes())?)
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_maintainDiscovery(handle: jlong) -> jbyteArray,
    std::ptr::null_mut(),
    |env| {
        let (_, discovery) = discovery(handle)?;
        let mut guard = lock(&discovery.0);
        let state = guard
            .as_mut()
            .ok_or_else(|| invalid("discovery was consumed"))?;
        let Some((_, hint)) = state.advertisement else {
            return Ok(std::ptr::null_mut());
        };
        let updated = if hint.directed_target().is_some() {
            if state.updated.elapsed() < Duration::from_secs(15) {
                return Ok(std::ptr::null_mut());
            }
            state.update_advertising(false, 0, None)?
        } else if state.rotated.elapsed() >= Duration::from_secs(60) {
            state.update_advertising(true, 0, None)?
        } else if hint.is_paged() && state.updated.elapsed() >= D1Hint::PAGE_INTERVAL {
            let pins = state
                .runtime
                .paired_peers()
                .iter()
                .filter(|(_, resume)| *resume)
                .count();
            let page = (state.page + 1) % D1Hint::resume_page_count(pins);
            state.update_advertising(false, page, None)?
        } else {
            return Ok(std::ptr::null_mut());
        };
        Ok(byte_array(env, &updated.bytes())?)
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_selectDiscovery(
        handle: jlong,
        incoming: jboolean,
        id: jlong,
        hint: JByteArray<'_>,
    ) -> jobject,
    std::ptr::null_mut(),
    |env| {
        let (owner, discovery) = discovery(handle)?;
        let expected = if incoming == 0 {
            Some(decode_hint(env, &hint)?)
        } else {
            None
        };
        let DiscoveryState {
            discovery: radio,
            admission,
            flags,
            scan,
            advertisement,
            ..
        } = lock(&discovery.0)
            .take()
            .ok_or_else(|| invalid("discovery was consumed"))?;
        let selected = if let Some(hint) = expected {
            if hint.is_p2p() != (flags & 2 != 0) {
                return Err(invalid("candidate has a different route").into());
            }
            radio.select_outgoing(scan, CandidateId(as_u64(id)), hint)?
        } else {
            let (generation, _) =
                advertisement.ok_or_else(|| invalid("discovery is not advertising"))?;
            radio.select_incoming(generation, BleLinkId(as_u64(id)))?
        };
        register_selection(
            env,
            owner,
            Selection {
                selected,
                admission,
            },
        )
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_shutdownDiscovery(handle: jlong) -> (),
    (),
    |_env| {
        let (_, discovery) = discovery(handle)?;
        let state = lock(&discovery.0).take();
        if let Some(mut state) = state {
            state.discovery.shutdown()?;
        }
        Ok(())
    }
);
