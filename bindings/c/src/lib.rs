//! Versioned V5 C ABI. See `include/peer_connection.h` for the caller contract.

mod context;

use std::{
    net::SocketAddr,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
    time::Duration,
};

use context::{
    BUSY, CLOSED, FAILED, INVALID, Kind, LIMIT, OK, Outcome, PANIC, Resource, Runtime, lock,
};
use peer_proto::MAX_PAYLOAD_LEN;
use peer_runtime::TransportPolicy;
use tokio::sync::Mutex as AsyncMutex;

/// Opaque runtime token for C callers.
pub struct PcV5Runtime(Runtime);

/// A completion and its owned, optional byte span.
#[repr(C)]
pub struct PcV5Event {
    request_id: u64,
    handle: u64,
    status: i32,
    kind: u32,
    detail: u16,
    data: *const u8,
    len: usize,
}

fn boundary(action: impl FnOnce() -> Result<(), i32>) -> i32 {
    match catch_unwind(AssertUnwindSafe(action)) {
        Ok(Ok(())) => OK,
        Ok(Err(status)) => status,
        Err(_) => PANIC,
    }
}

/// The ABI version, independent of the crate release version.
#[unsafe(no_mangle)]
pub extern "C" fn pc_v5_abi_version() -> u32 {
    5
}

macro_rules! entrypoint {
    ($name:ident($($arg:ident: $ty:ty),* $(,)?) $body:block) => {
        #[doc = "See the C header for function semantics."]
        ///
        /// # Safety
        /// The caller must honor the pointer, ownership, and concurrency contract
        /// in `peer_connection.h` for this function.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name($($arg: $ty),*) -> i32 {
            boundary(|| $body)
        }
    };
}

// A C byte span is copied before the operation can escape this call.
fn copy(data: *const u8, len: usize) -> Result<Vec<u8>, i32> {
    if len == 0 {
        return Ok(Vec::new());
    }
    if len > MAX_PAYLOAD_LEN {
        return Err(LIMIT);
    }
    if data.is_null() {
        return Err(INVALID);
    }
    // SAFETY: the entry point requires len readable bytes until it returns.
    Ok(unsafe { slice::from_raw_parts(data, len) }.to_vec())
}

fn string(data: *const u8, len: usize) -> Result<String, i32> {
    String::from_utf8(copy(data, len)?).map_err(|_| INVALID)
}

fn endpoint(data: *const u8, len: usize) -> Result<SocketAddr, i32> {
    string(data, len)?.parse().map_err(|_| INVALID)
}

macro_rules! runtime {
    ($context:ident) => {
        // SAFETY: the entry point requires the runtime to stay live throughout the call.
        &unsafe { $context.as_ref() }.ok_or(INVALID)?.0
    };
}

entrypoint!(pc_v5_runtime_open(path: *const u8, len: usize, out: *mut *mut PcV5Runtime) {
    if out.is_null() {
        return Err(INVALID);
    }
    // SAFETY: the caller provides writable pointer storage.
    unsafe { out.write(ptr::null_mut()) };
    let path = string(path, len)?;
    if path.is_empty() || path.contains('\0') {
        return Err(INVALID);
    }
    let context = Box::new(PcV5Runtime(Runtime::new(&path)?));
    // SAFETY: out remains writable and ownership of the boxed runtime transfers to C.
    unsafe { out.write(Box::into_raw(context)) };
    Ok(())
});

entrypoint!(pc_v5_runtime_shutdown(context: *const PcV5Runtime) {
    runtime!(context).shutdown();
    Ok(())
});

entrypoint!(pc_v5_peer_id(context: *const PcV5Runtime, id: u64) {
    let runtime = runtime!(context);
    let peer = runtime.peer.peer_id();
    runtime.submit(id, async move { Ok(Outcome::bytes(Kind::Done, peer.to_vec())) })
});

entrypoint!(pc_v5_revoke(context: *const PcV5Runtime, id: u64, data: *const u8, len: usize) {
    let peer = copy(data, len)?.try_into().map_err(|_| INVALID)?;
    let runtime = runtime!(context);
    let owner = runtime.peer.clone();
    runtime.submit(id, async move {
        Ok(owner.revoke(peer).await.map_or_else(Outcome::error, |removed| Outcome::bytes(Kind::Done, vec![u8::from(removed)])))
    })
});

entrypoint!(pc_v5_runtime_close(context: *mut PcV5Runtime) {
    if !context.is_null() {
        // SAFETY: the caller exclusively owns this box and no calls can still use it.
        drop(unsafe { Box::from_raw(context) });
    }
    Ok(())
});

entrypoint!(pc_v5_poll(context: *const PcV5Runtime, timeout_ms: u32, out: *mut PcV5Event) {
    if out.is_null() {
        return Err(INVALID);
    }
    let (request_id, event) = runtime!(context).poll(timeout_ms)?;
    let len = event.data.len();
    let data = if len == 0 { ptr::null() } else { Box::into_raw(event.data.into_boxed_slice()).cast::<u8>() };
    // SAFETY: out points to writable event storage whose previous payload has been disposed.
    unsafe { out.write(PcV5Event { request_id, handle: event.handle, status: event.status, kind: event.kind, detail: event.detail, data, len }) };
    Ok(())
});

entrypoint!(pc_v5_event_dispose(event: *mut PcV5Event) {
    // SAFETY: the caller provides an exclusively writable, initialized event.
    let event = unsafe { event.as_mut() }.ok_or(INVALID)?;
    if !event.data.is_null() {
        let data = ptr::slice_from_raw_parts_mut(event.data.cast_mut(), event.len);
        // SAFETY: poll exported this boxed allocation and its unchanged length.
        drop(unsafe { Box::from_raw(data) });
        event.data = ptr::null();
        event.len = 0;
    }
    Ok(())
});

entrypoint!(pc_v5_cancel(context: *const PcV5Runtime, request_id: u64) {
    runtime!(context).cancel(request_id)
});

entrypoint!(pc_v5_release(context: *const PcV5Runtime, handle: u64) {
    runtime!(context).release(handle, false)
});

entrypoint!(pc_v5_peer_close(context: *const PcV5Runtime, handle: u64) {
    runtime!(context).close_peer(handle)
});

entrypoint!(pc_v5_pipe_reset(context: *const PcV5Runtime, pipe: u64) {
    runtime!(context).release(pipe, true)
});

entrypoint!(pc_v5_listen(context: *const PcV5Runtime, id: u64, address: *const u8, len: usize) {
    let address = endpoint(address, len)?;
    let context = runtime!(context);
    let runtime = context.peer.clone();
    context.submit(id, async move {
        #[cfg(feature = "quic")]
        let listener = runtime.host_quic(address).await;
        #[cfg(not(feature = "quic"))]
        let listener = runtime.host(address).await;
        Ok(match listener {
            Ok(host) => {
                let address = host.local_addr().to_string().into_bytes();
                let issuer = host.invitation_issuer();
                Outcome::resource(Kind::Listening, Resource::Host(AsyncMutex::new(host), issuer), address)
            }
            Err(error) => Outcome::error(error),
        })
    })
});

entrypoint!(pc_v5_discover(context: *const PcV5Runtime, id: u64, address: *const u8, len: usize, window_ms: u32) {
    let target = endpoint(address, len)?;
    let context = runtime!(context);
    let client = context.peer.client();
    context.submit(id, async move {
        Ok(client
            .discover(target, Duration::from_millis(window_ms.into()))
            .await
            .map_or_else(Outcome::error, |candidates| {
                let addresses: Vec<_> = candidates
                    .into_iter()
                    .map(|candidate| candidate.endpoint.to_string())
                    .collect();
                Outcome::bytes(Kind::Discovered, addresses.join("\n").into_bytes())
            }))
    })
});

entrypoint!(pc_v5_pair(context: *const PcV5Runtime, id: u64, address: *const u8, len: usize, code: *const u8, code_len: usize) {
    let address = endpoint(address, len)?;
    let code = string(code, code_len)?;
    if code.len() != 6 || !code.bytes().all(|digit| digit.is_ascii_digit()) {
        return Err(INVALID);
    }
    let context = runtime!(context);
    let client = context.peer.client();
    context.submit(id, async move {
        Ok(client.pair(address, &code).await.map_or_else(Outcome::error, Outcome::peer))
    })
});

entrypoint!(pc_v5_connect(context: *const PcV5Runtime, id: u64, address: *const u8, len: usize, peer_id: *const u8, peer_id_len: usize) {
    submit_connect(
        runtime!(context),
        id,
        endpoint(address, len)?,
        copy(peer_id, peer_id_len)?.try_into().map_err(|_| INVALID)?,
        TransportPolicy::Auto,
    )
});

entrypoint!(pc_v5_connect_with_transport(context: *const PcV5Runtime, id: u64, address: *const u8, len: usize, peer_id: *const u8, peer_id_len: usize, transport: u32) {
    let policy = match transport {
        0 => TransportPolicy::Auto,
        1 => TransportPolicy::TcpOnly,
        2 => TransportPolicy::QuicOnly,
        _ => return Err(INVALID),
    };
    submit_connect(
        runtime!(context),
        id,
        endpoint(address, len)?,
        copy(peer_id, peer_id_len)?.try_into().map_err(|_| INVALID)?,
        policy,
    )
});

fn submit_connect(
    context: &Runtime,
    id: u64,
    address: SocketAddr,
    peer_id: peer_runtime::PeerId,
    policy: TransportPolicy,
) -> Result<(), i32> {
    let client = context.peer.client();
    context.submit(id, async move {
        Ok(client
            .connect_with_policy(address, peer_id, policy)
            .await
            .map_or_else(Outcome::error, Outcome::peer))
    })
}

macro_rules! resource_operation {
    ($name:ident, $variant:ident($($part:ident),+)
        $(, $data:ident => $convert:ident)?,
        $body:block) => {
        entrypoint!($name(context: *const PcV5Runtime, id: u64, handle: u64 $(, $data: *const u8, len: usize)?) {
            $(let $data = $convert($data, len)?;)?
            runtime!(context).with_resource(id, handle, |resource| matches!(resource, Resource::$variant(..)), move |entry| async move {
                let Resource::$variant($($part),+) = &entry.resource else { return Err(INVALID); };
                $body
            })
        });
    };
}

resource_operation!(pc_v5_host_accept, Host(host, _issuer), {
    host.lock()
        .await
        .accept()
        .await
        .map(Outcome::peer)
        .ok_or(CLOSED)
});

resource_operation!(pc_v5_close_invitation, Host(_host, issuer), {
    issuer.close_invitation();
    Ok(Outcome::done(()))
});

resource_operation!(pc_v5_invite, Host(_host, issuer), {
    Ok(issuer
        .open_invitation()
        .map_or_else(Outcome::error, |invitation| {
            Outcome::bytes(Kind::Invitation, invitation.code().as_bytes().to_vec())
        }))
});

resource_operation!(pc_v5_enable_discovery, Host(host, _issuer), address => endpoint, {
    let mut host = host.try_lock().map_err(|_| BUSY)?;
    Ok(host
        .enable_discovery(address)
        .await
        .map_or_else(Outcome::error, |bound| {
            Outcome::bytes(Kind::DiscoveryListening, bound.to_string().into_bytes())
        }))
});

resource_operation!(pc_v5_receive, Peer(peer), {
    peer.next_event().await.map(Outcome::event).ok_or(CLOSED)
});

resource_operation!(pc_v5_wait_closed, Peer(peer), {
    peer.wait_closed().await;
    peer.close_reason().map(Outcome::peer_closed).ok_or(FAILED)
});

resource_operation!(pc_v5_call, Peer(peer), bytes => copy, {
    Ok(peer.call(bytes).await.map_or_else(Outcome::error, |reply| Outcome::bytes(Kind::Reply, reply)))
});

resource_operation!(pc_v5_notify, Peer(peer), bytes => copy, {
    Ok(peer.notify(bytes).await.map_or_else(Outcome::error, Outcome::done))
});

resource_operation!(pc_v5_open_pipe, Peer(peer), name => string, {
    if name.is_empty() {
        return Err(INVALID);
    }
    Ok(peer.open_pipe(&name).await.map_or_else(Outcome::error, Outcome::pipe))
});

resource_operation!(pc_v5_reply, Call(call), bytes => copy, {
    let call = lock(call).take().ok_or(INVALID)?;
    Ok(call.reply(bytes).await.map_or_else(Outcome::error, Outcome::done))
});

resource_operation!(pc_v5_accept_pipe, Offer(offer), {
    let offer = lock(offer).take().ok_or(INVALID)?;
    Ok(offer
        .accept()
        .await
        .map_or_else(Outcome::error, Outcome::pipe))
});

entrypoint!(pc_v5_reject_pipe(context: *const PcV5Runtime, id: u64, handle: u64, code: u16, message: *const u8, len: usize) {
    if code == 0 {
        return Err(INVALID);
    }
    if len > 256 {
        return Err(LIMIT);
    }
    let message = string(message, len)?;
    runtime!(context).with_resource(id, handle, |resource| matches!(resource, Resource::Offer(..)), move |entry| async move {
        let Resource::Offer(offer) = &entry.resource else { return Err(INVALID); };
        let offer = lock(offer).take().ok_or(INVALID)?;
        Ok(offer.reject(code, message).await.map_or_else(Outcome::error, Outcome::done))
    })
});

resource_operation!(pc_v5_pipe_read, Pipe(reader, _writer), {
    let mut reader = reader.try_lock().map_err(|_| BUSY)?;
    Ok(reader.read().await)
});

resource_operation!(pc_v5_pipe_write, Pipe(_reader, writer), bytes => copy, {
    let mut writer = writer.try_lock().map_err(|_| BUSY)?;
    Ok(writer.write_all(&bytes).await.map_or_else(Outcome::error, Outcome::done))
});

resource_operation!(pc_v5_pipe_finish, Pipe(_reader, writer), {
    let mut writer = writer.try_lock().map_err(|_| BUSY)?;
    Ok(writer
        .finish()
        .await
        .map_or_else(Outcome::error, Outcome::done))
});
