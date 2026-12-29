use std::time::Duration;

use jni::{
    JNIEnv,
    objects::{JClass, JIntArray},
    sys::{jboolean, jint, jintArray, jlong},
};
use peer_runtime::{Carrier, LinkSelection, PathKind, SessionPaths};

use super::{JResult, duration, entry, executor, invalid, peer, run_operation};

#[derive(Clone, Default)]
pub(super) struct Config {
    pub(super) bluetooth_only: bool,
    paths: SessionPaths,
}

impl Config {
    pub(super) fn parse(
        env: &JNIEnv<'_>,
        bluetooth_only: bool,
        fallbacks: &JIntArray<'_>,
        heartbeat: jlong,
        stall: jlong,
        recovery: jlong,
    ) -> JResult<Self> {
        if !(1..=300_000).contains(&heartbeat)
            || !(1..=300_000).contains(&stall)
            || !(1..=300_000).contains(&recovery)
        {
            return Err(invalid("invalid Android session health timers").into());
        }
        let fallbacks = read_links(env, fallbacks)?;
        if bluetooth_only
            && fallbacks
                .iter()
                .any(|link| link.path != PathKind::Bluetooth)
        {
            return Err(invalid("Bluetooth-only sessions require Bluetooth fallback paths").into());
        }
        let millis = |value| Duration::from_millis(u64::try_from(value).expect("validated timer"));
        let mut paths = SessionPaths::default()
            .with_heartbeat_interval(millis(heartbeat))
            .with_stall_timeout(millis(stall))
            .with_recovery_timeout(millis(recovery))
            .with_fallbacks(fallbacks);
        if bluetooth_only {
            paths = paths.bluetooth_only();
        }
        Ok(Self {
            bluetooth_only,
            paths,
        })
    }

    pub(super) fn paths(&self) -> SessionPaths {
        self.paths.clone()
    }
}

pub(super) fn decode_link(value: jint) -> JResult<LinkSelection> {
    let path = match value / 4 {
        1 => PathKind::Lan,
        2 => PathKind::DirectWifi,
        3 => PathKind::Hotspot,
        4 => PathKind::Usb,
        5 => PathKind::Bluetooth,
        _ => return Err(invalid("unknown Android link medium").into()),
    };
    let carrier = match value % 4 {
        0 => None,
        1 => Some(Carrier::Tcp),
        2 => Some(Carrier::Quic),
        3 => Some(Carrier::Rfcomm),
        _ => return Err(invalid("unknown Android link protocol").into()),
    };
    if carrier.is_some_and(|carrier| (path == PathKind::Bluetooth) != (carrier == Carrier::Rfcomm))
    {
        return Err(invalid("Android protocol does not match link medium").into());
    }
    Ok(LinkSelection { path, carrier })
}

fn encode_link(value: LinkSelection) -> jint {
    let medium = match value.path {
        PathKind::Lan => 1,
        PathKind::DirectWifi => 2,
        PathKind::Hotspot => 3,
        PathKind::Usb => 4,
        PathKind::Bluetooth => 5,
    };
    let carrier = match value.carrier {
        None | Some(Carrier::Gatt) => 0,
        Some(Carrier::Tcp) => 1,
        Some(Carrier::Quic) => 2,
        Some(Carrier::Rfcomm) => 3,
    };
    medium * 4 + carrier
}

fn read_links(env: &JNIEnv<'_>, array: &JIntArray<'_>) -> JResult<Vec<LinkSelection>> {
    let len = env.get_array_length(array)?;
    if !(0..=64).contains(&len) {
        return Err(invalid("too many Android link selections").into());
    }
    let mut encoded = vec![0; usize::try_from(len)?];
    env.get_int_array_region(array, 0, &mut encoded)?;
    encoded.into_iter().map(decode_link).collect()
}

pub(super) fn encode_links<'local>(
    env: &JNIEnv<'local>,
    links: Vec<LinkSelection>,
) -> JResult<JIntArray<'local>> {
    let encoded: Vec<_> = links.into_iter().map(encode_link).collect();
    let array = env.new_int_array(i32::try_from(encoded.len())?)?;
    env.set_int_array_region(&array, 0, &encoded)?;
    Ok(array)
}

jni!(
    Java_io_peerconnection_android_NativeBridge_supportsLinkChanges(handle: jlong) -> jboolean,
    0,
    |_env| { Ok(u8::from(peer(handle)?.subscribe_candidates().is_some())) }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_peerLink(handle: jlong) -> jint,
    0,
    |_env| {
        let peer = peer(handle)?;
        Ok(encode_link(LinkSelection::exact(
            peer.path_kind(),
            peer.control_route().carrier,
        )))
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_peerCandidates(
        handle: jlong,
        previous: JIntArray<'_>,
        timeout: jlong,
        operation: jlong,
    ) -> jintArray,
    std::ptr::null_mut(),
    |env| {
        let peer = peer(handle)?;
        let Some(mut candidates) = peer.subscribe_candidates() else {
            return Err(invalid("link changes are unavailable for this session").into());
        };
        let previous = if previous.is_null() {
            None
        } else {
            Some(read_links(env, &previous)?)
        };
        let timeout = duration(timeout)?;
        let next = executor()?.block_on(run_operation(handle, operation, async {
            match tokio::time::timeout(
                timeout,
                candidates.wait_for(|links| previous.as_ref() != Some(links)),
            )
            .await
            {
                Ok(Ok(next)) => Ok(Some(next.clone())),
                Ok(Err(_)) => Err(peer_runtime::Error::Disconnected.into()),
                Err(_) => Ok(None),
            }
        }))?;
        next.map_or(Ok(std::ptr::null_mut()), |next| {
            Ok(encode_links(env, next)?.into_raw())
        })
    }
);

jni!(
    Java_io_peerconnection_android_NativeBridge_upgradePeer(
        handle: jlong,
        selection: jint,
        operation: jlong,
    ) -> (),
    (),
    |_env| {
        let peer = peer(handle)?;
        let link = decode_link(selection)?;
        executor()?.block_on(run_operation(handle, operation, async {
            Ok(peer.upgrade(link).await?)
        }))
    }
);
