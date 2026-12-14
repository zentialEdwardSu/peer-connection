use std::{
    io,
    net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JByteArray, JClass, JObject, JValue},
    sys::{jboolean, jint, jlong, jobject},
};
use peer_platform::{BleRole, LeaseLoss, LocalInterfaceLease, PathKind, Socket};
use peer_runtime::{
    Carrier, ConnectedPeer,
    bootstrap::{
        handoff::LanScope,
        production::{
            self, HandoffAuthentication, HandoffBle, HandoffRequest, HandoffSession, HandoffStage,
            Invitation, P2p, SpakeInvitation,
        },
    },
};
use zeroize::Zeroizing;

use super::{
    Entry, Handle, JResult, Resource, as_u64, bytes, close,
    discovery::{RadioAdmission, Selection},
    duration, entries, entry, executor, invalid, lock, lookup, message, next, optional_array,
    read_byte_range, scope, store,
};

struct LanLease {
    source: Ipv4Addr,
    index: u32,
    network: u64,
    loss: LeaseLoss,
}

impl LanLease {
    fn socket(&self, port: u16, kind: crate::sockets::Kind) -> io::Result<Socket> {
        if self.loss.is_lost() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let socket =
            crate::sockets::bound(self.local_addr(), self.index, self.network, port, kind)?;
        if self.loss.is_lost() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(socket)
    }
}

impl LocalInterfaceLease for LanLease {
    fn path_kind(&self) -> PathKind {
        PathKind::Lan
    }
    fn local_addr(&self) -> IpAddr {
        self.source.into()
    }
    fn interface_index(&self) -> u32 {
        self.index
    }
    fn lease_id(&self) -> Option<u64> {
        Some(self.network)
    }
    fn loss(&self) -> &LeaseLoss {
        &self.loss
    }
    fn tcp_socket(&self) -> io::Result<Socket> {
        self.socket(0, crate::sockets::Kind::Stream)
    }
    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        let socket = self.socket(port, crate::sockets::Kind::Listener)?;
        socket.listen(128)?;
        Ok(socket.into())
    }
    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        self.socket(port, crate::sockets::Kind::Datagram)
            .map(Into::into)
    }
    fn close(&self) -> io::Result<()> {
        self.loss.mark_lost();
        Ok(())
    }
}

struct InvitationReply {
    allowed: bool,
    code: Option<Zeroizing<[u8; 6]>>,
}

struct InvitationWait {
    display: bool,
    response: Option<InvitationReply>,
}

pub(super) struct PendingHandoff {
    selection: Mutex<Option<Selection>>,
    _admission: RadioAdmission,
    deadline: Instant,
    cancelled: AtomicBool,
    loss: LeaseLoss,
    peer: Mutex<Option<ConnectedPeer>>,
    invitation: Mutex<Option<InvitationWait>>,
    wake: Condvar,
}

impl PendingHandoff {
    fn new(selection: Selection, deadline: Instant) -> Self {
        Self {
            _admission: selection.admission.clone(),
            selection: Mutex::new(Some(selection)),
            deadline,
            cancelled: AtomicBool::default(),
            loss: LeaseLoss::default(),
            peer: Mutex::default(),
            invitation: Mutex::default(),
            wake: Condvar::default(),
        }
    }

    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(super) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.loss.mark_lost();
        if let Some(peer) = lock(&self.peer).as_ref() {
            peer.close();
        }
        lock(&self.invitation).take();
        self.wake.notify_all();
    }

    pub(super) fn release_selection(&self) {
        let selection = lock(&self.selection).take();
        drop(selection);
    }

    fn register_peer(&self, peer: ConnectedPeer) -> io::Result<()> {
        let mut connected = lock(&self.peer);
        if self.cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        *connected = Some(peer);
        Ok(())
    }

    fn respond(&self, reply: InvitationReply) -> bool {
        let mut pending = lock(&self.invitation);
        let Some(waiting) = pending.as_mut() else {
            return false;
        };
        if waiting.response.is_some()
            || self.cancelled()
            || (reply.allowed && waiting.display == reply.code.is_some())
        {
            return false;
        }
        waiting.response = Some(reply);
        self.wake.notify_all();
        true
    }

    fn invitation(
        &self,
        callbacks: &Callbacks,
        display: bool,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<SpakeInvitation> {
        let remaining = || deadline.saturating_duration_since(Instant::now());
        let generated = display
            .then(|| SpakeInvitation::generate(remaining()).map_err(message))
            .transpose()?;
        *lock(&self.invitation) = Some(InvitationWait {
            display,
            response: None,
        });
        let result = (|| {
            if cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let display_code = generated
                .as_ref()
                .map(SpakeInvitation::code)
                .transpose()
                .map_err(message)?;
            callbacks.invitation(display_code, remaining())?;
            let mut waiting = lock(&self.invitation);
            loop {
                if cancelled() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let timeout = remaining();
                if timeout.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                if let Some(reply) = waiting.as_mut().and_then(|waiting| waiting.response.take()) {
                    if !reply.allowed {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    if let Some(invitation) = generated {
                        return Ok(invitation);
                    }
                    let code = reply
                        .code
                        .ok_or_else(|| invalid("missing six-digit invitation"))?;
                    let code = std::str::from_utf8(&code[..])
                        .map_err(|_| invalid("invalid six-digit invitation"))?;
                    return SpakeInvitation::new(code, timeout).map_err(message);
                }
                waiting = self
                    .wake
                    .wait_timeout(waiting, timeout.min(Duration::from_millis(50)))
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0;
            }
        })();
        lock(&self.invitation).take();
        result
    }
}

pub(super) struct LiveHandoff {
    session: HandoffSession,
    _admission: RadioAdmission,
}

struct Callbacks {
    vm: JavaVM,
    java: GlobalRef,
}

impl Callbacks {
    fn invoke<T>(
        &self,
        callback: impl FnOnce(&mut JNIEnv<'_>, &JObject<'_>) -> jni::errors::Result<T>,
    ) -> io::Result<T> {
        let mut env = self.vm.attach_current_thread().map_err(message)?;
        let result = callback(&mut env, self.java.as_obj());
        if matches!(result, Err(jni::errors::Error::JavaException)) {
            let _ = env.exception_clear();
        }
        result.map_err(message)
    }

    fn stage(&self, stage: HandoffStage) -> io::Result<()> {
        let stage = match stage {
            HandoffStage::AdvertisingReady => 0,
            HandoffStage::BleStopped => 1,
            HandoffStage::WirelessReady => 2,
            HandoffStage::SessionReady => 3,
        };
        self.invoke(|env, java| {
            env.call_method(java, "stage", "(I)V", &[JValue::Int(stage)])?
                .v()
        })
    }

    fn invitation(&self, code: Option<&[u8; 6]>, timeout: Duration) -> io::Result<()> {
        let timeout = i64::try_from(timeout.as_millis()).map_err(message)?;
        self.invoke(|env, java| {
            let code = optional_array(env, code.map(|code| &code[..]))?;
            let code = env.auto_local(code);
            env.call_method(
                java,
                "invitation",
                "([BJ)V",
                &[JValue::Object(code.as_ref()), JValue::Long(timeout)],
            )?
            .v()
        })
    }
}

fn request(handle: Handle) -> io::Result<(Handle, Arc<PendingHandoff>)> {
    match lookup(handle)? {
        (owner, Resource::HandoffRequest(request)) => Ok((owner, request)),
        _ => Err(invalid("invalid Android handoff request")),
    }
}

fn register_session(
    env: &mut JNIEnv<'_>,
    owner: Handle,
    pending: &PendingHandoff,
    session: HandoffSession,
    admission: RadioAdmission,
) -> JResult<jobject> {
    let info = *session.info();
    let authenticated = session.peer().clone();
    let peer_id = env.byte_array_from_slice(&info.peer_id)?;
    let peripheral = u8::from(info.role == BleRole::Peripheral);
    let p2p = u8::from(info.path == PathKind::DirectWifi);
    let carrier = match info.carrier {
        Carrier::Tcp => 0,
        Carrier::Quic => 1,
        Carrier::Gatt => return Err(invalid("unexpected GATT handoff data plane").into()),
    };
    let frequency = i32::try_from(info.frequency_mhz.unwrap_or_default())?;
    let session_id = next()?;
    let peer_handle = next()?;
    pending.register_peer(authenticated.clone())?;
    {
        let mut entries = lock(entries());
        if !entries.contains_key(&owner) {
            return Err(message("Android SDK closed").into());
        }
        entries.insert(
            session_id,
            Entry {
                owner,
                resource: Resource::Handoff(Arc::new(Mutex::new(Some(LiveHandoff {
                    session,
                    _admission: admission,
                })))),
            },
        );
        entries.insert(
            peer_handle,
            Entry {
                owner: session_id,
                resource: Resource::Peer(authenticated),
            },
        );
    }
    let result = env.new_object(
        "com/betterhv/peer/android/NativeHandoffResult",
        "(JJ[BZZII)V",
        &[
            JValue::Long(session_id),
            JValue::Long(peer_handle),
            JValue::Object(&peer_id),
            JValue::Bool(peripheral),
            JValue::Bool(p2p),
            JValue::Int(carrier),
            JValue::Int(frequency),
        ],
    );
    if result.is_err() {
        close(session_id);
    }
    Ok(result?.into_raw())
}

jni!(
    Java_com_betterhv_peer_android_NativeBridge_scheduleHandoff(
        handle: jlong,
        selection: jlong,
        timeout: jlong,
    ) -> jlong,
    0,
    |_env| {
        let (owner, _) = scope(handle)?;
        let (selection_owner, Resource::Selection(selection)) = lookup(selection)? else {
            return Err(invalid("invalid selected discovery link").into());
        };
        if owner != handle || selection_owner != owner {
            return Err(invalid("selection belongs to another SDK").into());
        }
        let timeout = duration(timeout)?;
        if timeout > Duration::from_secs(120) {
            return Err(invalid("handoff timeout exceeds 120 seconds").into());
        }
        let selection = lock(&selection)
            .take()
            .ok_or_else(|| invalid("discovery link was consumed"))?;
        store(
            owner,
            Resource::HandoffRequest(Arc::new(PendingHandoff::new(
                selection,
                Instant::now() + timeout,
            ))),
        )
        .map_err(Into::into)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_cancelHandoff(handle: jlong) -> (),
    (),
    |_env| {
        if let Ok((_, pending)) = request(handle) {
            pending.cancel();
        }
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_provideHandoffInvitation(
        handle: jlong,
        allowed: jboolean,
        input: JByteArray<'_>,
    ) -> jboolean,
    0,
    |env| {
        let code = if input.is_null() {
            None
        } else {
            if env.get_array_length(&input)? != 6 {
                return Err(invalid("invalid six-digit invitation").into());
            }
            let mut code = Zeroizing::new([0; 6]);
            let result = read_byte_range(env, &input, 0, &mut code[..]);
            env.set_byte_array_region(&input, 0, &[0; 6])?;
            result?;
            if !code.iter().all(u8::is_ascii_digit) {
                return Err(invalid("invalid six-digit invitation").into());
            }
            Some(code)
        };
        let Ok((_, pending)) = request(handle) else {
            return Ok(0);
        };
        Ok(u8::from(pending.respond(InvitationReply {
            allowed: allowed != 0,
            code,
        })))
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_establishHandoff(
        handle: jlong,
        mode: jint,
        expected: JByteArray<'_>,
        source: JByteArray<'_>,
        prefix: jint,
        index: jint,
        network: jlong,
        port: jint,
        callback: JObject<'_>,
    ) -> jobject,
    std::ptr::null_mut(),
    |env| {
        let (owner, pending) = request(handle)?;
        let (_, scope) = scope(owner)?;
        if pending.cancelled() {
            return Err(io::Error::from(io::ErrorKind::Interrupted).into());
        }
        let Selection {
            selected,
            admission,
        } = lock(&pending.selection)
            .take()
            .ok_or_else(|| invalid("handoff request was consumed"))?;
        let p2p = selected.hint().is_p2p();
        let peripheral = selected.role() == BleRole::Peripheral;
        let flags = selected.hint().bytes()[1];
        let port = if peripheral {
            Some(u16::try_from(port)?)
        } else if port == -1 {
            None
        } else {
            return Err(invalid("only a peripheral may choose a listener port").into());
        };
        let callbacks = Arc::new(Callbacks {
            vm: env.get_java_vm()?,
            java: env.new_global_ref(callback)?,
        });
        let invitation = {
            let callbacks = callbacks.clone();
            let pending = pending.clone();
            Invitation::Deferred(Box::new(move |deadline, cancelled| {
                pending.invitation(&callbacks, peripheral, deadline, cancelled)
            }))
        };
        let authentication = match mode {
            0 if !peripheral && flags & 4 != 0 => HandoffAuthentication::Pair(invitation),
            1 if flags & 8 != 0 => {
                let peer = bytes(env, &expected, 32)?
                    .try_into()
                    .map_err(|_| invalid("invalid paired peer ID"))?;
                HandoffAuthentication::Resume(peer)
            }
            2 if peripheral && flags & 8 != 0 => {
                HandoffAuthentication::Incoming { invitation: None }
            }
            3 if peripheral && flags & 4 != 0 => HandoffAuthentication::Incoming {
                invitation: Some(invitation),
            },
            _ => return Err(invalid("authentication does not match the selected link").into()),
        };
        let state = pending.clone();
        let request = HandoffRequest {
            ble: HandoffBle::Selected(selected),
            authentication,
            deadline: pending.deadline,
            cancelled: Arc::new(move || state.cancelled()),
        };
        let executor = executor()?;
        let mut on_stage = |stage| callbacks.stage(stage);
        let session = if p2p {
            if !source.is_null() {
                return Err(invalid("P2P handoff has no LAN source").into());
            }
            let p2p = P2p {
                driver: Arc::new(scope.app.platform.wireless()),
                port,
                client_mode: None,
                preferred_frequency_mhz: None,
                udp_unavailable: false,
                wrong_credentials: false,
            };
            production::establish_p2p(executor, &scope.runtime, request, &p2p, &mut on_stage)?
        } else {
            let ip: [u8; 4] = bytes(env, &source, 4)?
                .try_into()
                .map_err(|_| invalid("expected LAN IPv4 source"))?;
            if index <= 0 || network == 0 {
                return Err(invalid("invalid Android LAN scope").into());
            }
            let runtime = scope.runtime.on_local_interface(Arc::new(LanLease {
                source: ip.into(),
                index: u32::try_from(index)?,
                network: as_u64(network),
                loss: pending.loss.clone(),
            }))?;
            let lan = LanScope::new(runtime, u8::try_from(prefix)?)?;
            production::establish_lan(executor, &lan, request, port, &mut on_stage)?
        };
        register_session(env, owner, &pending, session, admission)
    }
);

jni!(
    Java_com_betterhv_peer_android_NativeBridge_shutdownHandoff(handle: jlong) -> (),
    (),
    |_env| {
        let (_, Resource::Handoff(session)) = lookup(handle)? else {
            return Err(invalid("invalid live handoff").into());
        };
        let live = lock(&session).take();
        let result = if let Some(live) = live {
            executor()?.block_on(live.session.shutdown())
        } else {
            Ok(())
        };
        close(handle);
        result.map_err(Into::into)
    }
);
