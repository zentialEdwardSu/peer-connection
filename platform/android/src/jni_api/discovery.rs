use std::{
    io,
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};

use jni::{
    JNIEnv,
    objects::{JByteArray, JClass, JObject, JValue},
    sys::{jboolean, jbyteArray, jint, jlong, jobject, jobjectArray},
};
use peer_platform::{
    BleDiscovery, BleDriver, BleEvent, BleFailure, BleGeneration, BleLinkId, BleRole,
    BleStartState, CandidateId, D1Hint, SelectedBle, WifiRole, WirelessDriver,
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
    fn acquire(app: &Arc<App>) -> io::Result<Self> {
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
    scan: BleGeneration,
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
    D1Hint::decode(
        bytes(env, value, 10)?
            .try_into()
            .map_err(|_| invalid("invalid D1 discovery hint"))?,
    )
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
        "com/betterhv/peer/android/NativeDiscoverySelection",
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
    Java_com_betterhv_peer_android_NativeBridge_pairedPeers(handle: jlong) -> jobjectArray,
    std::ptr::null_mut(),
    |env| {
        let (_, scope) = scope(handle)?;
        let peers = scope.runtime.paired_peers();
        let class = env.find_class("com/betterhv/peer/android/AndroidPairedPeer")?;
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
    Java_com_betterhv_peer_android_NativeBridge_startDiscovery(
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
                    scan,
                },
            ))))),
        )?;
        let result = env.new_object(
            "com/betterhv/peer/android/NativeDiscoveryStart",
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
    Java_com_betterhv_peer_android_NativeBridge_pollDiscovery(
        handle: jlong,
        timeout: jlong,
    ) -> jobject,
    std::ptr::null_mut(),
    |env| {
        let (_, discovery) = discovery(handle)?;
        let mut state_guard = lock(&discovery.0);
        let state = state_guard
            .as_mut()
            .ok_or_else(|| invalid("discovery was consumed"))?;
        let wait = duration(timeout)?.min(Duration::from_millis(1_000));
        let Some(event) = state.discovery.next_event(wait)? else {
            return Ok(std::ptr::null_mut());
        };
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
                if hint.is_p2p() != (state.flags & 2 != 0) {
                    return Ok(std::ptr::null_mut());
                }
                let matches = state.runtime.discovery_matches(hint)?;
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
                "com/betterhv/peer/android/NativeDiscoveryEvent",
                "(IJ[BI[[B)V",
                &[
                    JValue::Int(kind),
                    JValue::Long(as_jlong(token)),
                    JValue::Object(&hint),
                    JValue::Int(value),
                    JValue::Object(&peers),
                ],
            )?
            .into_raw())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_updateDiscovery(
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
        let (_, current) = state
            .advertisement
            .ok_or_else(|| invalid("discovery is not advertising"))?;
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
        let nonce = if rotate != 0 {
            [0; 4]
        } else {
            current.bytes()[2..6].try_into().unwrap()
        };
        let hint =
            state
                .runtime
                .discovery_hint(state.flags, nonce, usize::try_from(page)?, target)?;
        let generation = generation()?;
        state.discovery.update_advertising(generation, hint)?;
        state.advertisement = Some((generation, hint));
        Ok(byte_array(env, &hint.bytes())?)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_selectDiscovery(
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
    Java_com_betterhv_peer_android_NativeBridge_shutdownDiscovery(handle: jlong) -> (),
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
