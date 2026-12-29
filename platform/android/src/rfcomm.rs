use std::{
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::AcqRel},
    },
};

use jni::{
    JNIEnv, JavaVM,
    errors::Result as JniResult,
    objects::{GlobalRef, JByteArray, JObject, JString, JValue},
};
use peer_platform::bluetooth::{
    BlockingRfcommSocket, BluetoothAddress, BluetoothPairingMode, BoxBluetoothStream,
    BufferedRfcommStream, ClassicDevice, ClassicInquiry, RfcommEndpoint, RfcommFuture,
    RfcommListener, RfcommProvider, RfcommService,
};

use crate::{android::lock, jni_api::read_byte_range};

/// Android adapter using public Bluetooth socket APIs and system SDP.
pub struct AndroidRfcomm {
    adapter: JavaObject,
    address: Option<BluetoothAddress>,
    pairing: BluetoothPairingMode,
    platform: Option<GlobalRef>,
}

impl AndroidRfcomm {
    /// Uses a Java `android.content.Context` to obtain the local Bluetooth adapter.
    ///
    /// # Errors
    /// Returns an error if the input is not an Android Context or no adapter is available.
    pub fn from_context(env: &mut JNIEnv<'_>, context: &JObject<'_>) -> io::Result<Self> {
        let vm = Arc::new(env.get_java_vm().map_err(io::Error::other)?);
        let adapter = with_env(&vm, "get Bluetooth adapter", |env| {
            let service = env.new_string("bluetooth")?;
            let manager = env
                .call_method(
                    context,
                    "getSystemService",
                    "(Ljava/lang/String;)Ljava/lang/Object;",
                    &[JValue::Object(&service)],
                )?
                .l()?;
            if manager.is_null() {
                return Ok(None);
            }
            let adapter = env
                .call_method(
                    &manager,
                    "getAdapter",
                    "()Landroid/bluetooth/BluetoothAdapter;",
                    &[],
                )?
                .l()?;
            global_if_present(env, &adapter)
        })?;
        Self::from_adapter(vm, adapter)
    }

    pub(crate) fn from_platform(vm: &JavaVM, peer: &GlobalRef) -> io::Result<Self> {
        let vm = Arc::new(with_env(vm, "get Java VM", |env| env.get_java_vm())?);
        let adapter = with_env(&vm, "get Bluetooth adapter", |env| {
            let adapter = env
                .call_method(
                    peer.as_obj(),
                    "rfcommAdapter",
                    "()Landroid/bluetooth/BluetoothAdapter;",
                    &[],
                )?
                .l()?;
            global_if_present(env, &adapter)
        })?;
        let mut provider = Self::from_adapter(vm, adapter)?;
        provider.platform = Some(peer.clone());
        Ok(provider)
    }

    fn from_adapter(vm: Arc<JavaVM>, adapter: Option<GlobalRef>) -> io::Result<Self> {
        let object = adapter.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "Android Bluetooth adapter unavailable",
            )
        })?;
        Ok(Self {
            adapter: JavaObject { vm, object },
            address: None,
            pairing: BluetoothPairingMode::System,
            platform: None,
        })
    }

    /// Adds an independently verified Classic address to advertise the listener.
    /// Android restricts hardware-address access, so new providers expose no local address by default.
    #[must_use]
    pub const fn with_local_address(mut self, address: BluetoothAddress) -> Self {
        self.address = Some(address);
        self
    }

    /// Select the RFCOMM pairing mode. Application pairing is for SDK-authenticated sessions.
    #[must_use]
    pub const fn with_pairing_mode(mut self, pairing: BluetoothPairingMode) -> Self {
        self.pairing = pairing;
        self
    }

    fn create_listener(
        adapter: &JavaObject,
        service: RfcommService,
        pairing: BluetoothPairingMode,
    ) -> io::Result<Arc<JavaSocket>> {
        adapter.call("register RFCOMM service", |env, object| {
            let uuid = make_uuid(env, service)?;
            let name = env.new_string("Peer Connection")?;
            let socket = env
                .call_method(
                    object,
                    match pairing {
                        BluetoothPairingMode::System => "listenUsingRfcommWithServiceRecord",
                        BluetoothPairingMode::Application => {
                            "listenUsingInsecureRfcommWithServiceRecord"
                        }
                    },
                    "(Ljava/lang/String;Ljava/util/UUID;)Landroid/bluetooth/BluetoothServerSocket;",
                    &[JValue::Object(&name), JValue::Object(&uuid)],
                )?
                .l()?;
            JavaSocket::adopt(env, adapter.vm.clone(), &socket)
        })
    }

    fn create_client(
        adapter: &JavaObject,
        endpoint: RfcommEndpoint,
        pairing: BluetoothPairingMode,
    ) -> io::Result<Arc<JavaSocket>> {
        adapter.call("create RFCOMM client socket", |env, object| {
            let address = env.new_string(endpoint.address.to_string())?;
            let device = env
                .call_method(
                    object,
                    "getRemoteDevice",
                    "(Ljava/lang/String;)Landroid/bluetooth/BluetoothDevice;",
                    &[JValue::Object(&address)],
                )?
                .l()?;
            let uuid = make_uuid(env, endpoint.service)?;
            let socket = env
                .call_method(
                    &device,
                    match pairing {
                        BluetoothPairingMode::System => "createRfcommSocketToServiceRecord",
                        BluetoothPairingMode::Application => {
                            "createInsecureRfcommSocketToServiceRecord"
                        }
                    },
                    "(Ljava/util/UUID;)Landroid/bluetooth/BluetoothSocket;",
                    &[JValue::Object(&uuid)],
                )?
                .l()?;
            JavaSocket::adopt(env, adapter.vm.clone(), &socket)
        })
    }

    fn application_stage(&self, stage: &'static str) {
        if self.pairing != BluetoothPairingMode::Application || self.platform.is_none() {
            return;
        }
        // Fixed-stage diagnostic only. Android's log filter controls its visibility.
        let _ = with_env(&self.adapter.vm, "record RFCOMM stage", |env| {
            let tag = env.new_string("PeerRfcomm")?;
            let stage = env.new_string(stage)?;
            env.call_static_method(
                "android/util/Log",
                "d",
                "(Ljava/lang/String;Ljava/lang/String;)I",
                &[JValue::Object(&tag), JValue::Object(&stage)],
            )?;
            Ok(())
        });
    }
}

impl RfcommProvider for AndroidRfcomm {
    fn pairing_mode(&self) -> BluetoothPairingMode {
        self.pairing
    }

    fn can_offer_endpoint(&self) -> bool {
        self.address.is_some()
    }

    fn inquire(&self, service: RfcommService) -> RfcommFuture<'_, Box<dyn ClassicInquiry>> {
        Box::pin(async move {
            self.pairing.validate_service(service)?;
            let platform = self.platform.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Classic inquiry requires AndroidPlatform",
                )
            })?;
            let vm = self.adapter.vm.clone();
            let object = with_env(&vm, "start Classic Bluetooth inquiry", |env| {
                let uuid = make_uuid(env, service)?;
                let inquiry = env
                    .call_method(
                        platform.as_obj(),
                        "classicInquiry",
                        "(Ljava/util/UUID;)Lio/peerconnection/android/NativeClassicInquiry;",
                        &[JValue::Object(&uuid)],
                    )?
                    .l()?;
                env.new_global_ref(inquiry)
            })?;
            Ok(Box::new(AndroidClassicInquiry {
                java: JavaObject { vm, object },
                service,
            }) as Box<dyn ClassicInquiry>)
        })
    }

    fn is_bonded(&self, address: BluetoothAddress) -> RfcommFuture<'_, bool> {
        Box::pin(async move {
            let adapter = self.adapter.clone();
            tokio::task::spawn_blocking(move || {
                adapter.call("check Bluetooth Classic bond", |env, adapter| {
                    let sdk = env
                        .get_static_field("android/os/Build$VERSION", "SDK_INT", "I")?
                        .i()?;
                    let address = env.new_string(address.to_string())?;
                    let device = env
                        .call_method(
                            adapter,
                            "getRemoteDevice",
                            "(Ljava/lang/String;)Landroid/bluetooth/BluetoothDevice;",
                            &[JValue::Object(&address)],
                        )?
                        .l()?;
                    if sdk < 37 {
                        // A dual-mode device could be bonded only on LE. The legacy
                        // aggregate state is authoritative only for Classic-only peers.
                        let class = "android/bluetooth/BluetoothDevice";
                        let classic = env
                            .get_static_field(class, "DEVICE_TYPE_CLASSIC", "I")?
                            .i()?;
                        let bonded = env.get_static_field(class, "BOND_BONDED", "I")?.i()?;
                        return Ok(env.call_method(&device, "getType", "()I", &[])?.i()?
                            == classic
                            && env.call_method(&device, "getBondState", "()I", &[])?.i()?
                                == bonded);
                    }
                    // getBondStatus(BREDR) returns null when this transport has no bond.
                    let classic = env
                        .get_static_field(
                            "android/bluetooth/BluetoothDevice",
                            "TRANSPORT_BREDR",
                            "I",
                        )?
                        .i()?;
                    let status = env
                        .call_method(
                            &device,
                            "getBondStatus",
                            "(I)Landroid/bluetooth/BondStatus;",
                            &[JValue::Int(classic)],
                        )?
                        .l()?;
                    Ok(!status.is_null())
                })
            })
            .await
            .map_err(io::Error::other)?
        })
    }

    fn listen(&self, service: RfcommService) -> RfcommFuture<'_, Box<dyn RfcommListener>> {
        Box::pin(async move {
            self.pairing.validate_service(service)?;
            let adapter = self.adapter.clone();
            let pairing = self.pairing;
            let socket = tokio::task::spawn_blocking(move || {
                Self::create_listener(&adapter, service, pairing)
            })
            .await
            .map_err(io::Error::other)??;
            self.application_stage("APPLICATION_RFCOMM_LISTENING");
            Ok(Box::new(AndroidListener {
                socket,
                service,
                address: self.address,
                accepting: tokio::sync::Mutex::new(()),
            }) as Box<dyn RfcommListener>)
        })
    }

    fn dial(&self, endpoint: RfcommEndpoint) -> RfcommFuture<'_, BoxBluetoothStream> {
        Box::pin(async move {
            self.pairing.validate_service(endpoint.service)?;
            self.application_stage("APPLICATION_RFCOMM_DIAL");
            let adapter = self.adapter.clone();
            let pairing = self.pairing;
            let socket = tokio::task::spawn_blocking(move || {
                Self::create_client(&adapter, endpoint, pairing)
            })
            .await
            .map_err(io::Error::other)??;
            let mut cancel = CloseOnCancel(Some(socket.clone()));
            let client = socket.clone();
            self.application_stage("APPLICATION_RFCOMM_CONNECT");
            tokio::task::spawn_blocking(move || {
                client.java.call("connect RFCOMM socket", |env, object| {
                    env.call_method(object, "connect", "()V", &[])?.v()
                })
            })
            .await
            .map_err(io::Error::other)??;
            self.application_stage("APPLICATION_RFCOMM_CONNECTED");
            cancel.0 = None;
            Ok(Box::new(BufferedRfcommStream::new(socket)) as BoxBluetoothStream)
        })
    }
}

struct AndroidClassicInquiry {
    java: JavaObject,
    service: RfcommService,
}

impl ClassicInquiry for AndroidClassicInquiry {
    fn next(&mut self) -> RfcommFuture<'_, Option<ClassicDevice>> {
        Box::pin(async move {
            loop {
                let (event, stopped) =
                    self.java
                        .call("poll Classic Bluetooth inquiry", |env, inquiry| {
                            let device = env
                                .call_method(
                                    inquiry,
                                    "poll",
                                    "()Lio/peerconnection/android/NativeClassicDevice;",
                                    &[],
                                )?
                                .l()?;
                            if device.is_null() {
                                return Ok((
                                    None,
                                    env.call_method(inquiry, "stopped", "()Z", &[])?.z()?,
                                ));
                            }
                            let bytes = JByteArray::from(
                                env.call_method(&device, "getAddress", "()[B", &[])?.l()?,
                            );
                            let bytes = env.convert_byte_array(&bytes)?;
                            let name = env
                                .call_method(&device, "getName", "()Ljava/lang/String;", &[])?
                                .l()?;
                            let name = if name.is_null() {
                                None
                            } else {
                                Some(env.get_string(&JString::from(name))?.into())
                            };
                            Ok((Some((bytes, name)), false))
                        })?;
                if let Some((bytes, name)) = event {
                    let address: [u8; 6] = bytes.try_into().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid Classic Bluetooth address",
                        )
                    })?;
                    return Ok(Some(ClassicDevice {
                        endpoint: RfcommEndpoint {
                            address: BluetoothAddress::new(address)?,
                            service: self.service,
                        },
                        name,
                    }));
                }
                if stopped {
                    return Ok(None);
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
    }
}

impl Drop for AndroidClassicInquiry {
    fn drop(&mut self) {
        let _ = self
            .java
            .call("stop Classic Bluetooth inquiry", |env, inquiry| {
                env.call_method(inquiry, "close", "()V", &[])?.v()
            });
    }
}

struct AndroidListener {
    socket: Arc<JavaSocket>,
    service: RfcommService,
    address: Option<BluetoothAddress>,
    accepting: tokio::sync::Mutex<()>,
}

impl RfcommListener for AndroidListener {
    fn local_address(&self) -> Option<BluetoothAddress> {
        self.address
    }

    fn service(&self) -> RfcommService {
        self.service
    }

    fn accept(&self) -> RfcommFuture<'_, BoxBluetoothStream> {
        Box::pin(async move {
            let _accepting = self.accepting.lock().await;
            let server = self.socket.clone();
            let mut cancel = CloseOnCancel(Some(server.clone()));
            let result = tokio::task::spawn_blocking(move || {
                server.java.call("accept RFCOMM connection", |env, object| {
                    let socket = env
                        .call_method(
                            object,
                            "accept",
                            "()Landroid/bluetooth/BluetoothSocket;",
                            &[],
                        )?
                        .l()?;
                    JavaSocket::adopt(env, server.java.vm.clone(), &socket)
                })
            })
            .await
            .map_err(io::Error::other)?;
            cancel.0 = None;
            Ok(Box::new(BufferedRfcommStream::new(result?)) as BoxBluetoothStream)
        })
    }
}

struct CloseOnCancel(Option<Arc<JavaSocket>>);

impl Drop for CloseOnCancel {
    fn drop(&mut self) {
        if let Some(socket) = self.0.take() {
            socket.close();
        }
    }
}

struct JavaSocket {
    java: JavaObject,
    closed: AtomicBool,
    // Only reads hold this lock. Closing the socket must be able to interrupt a blocked read.
    read_buffer: Mutex<Option<JavaReadBuffer>>,
}

struct JavaReadBuffer {
    array: GlobalRef,
    capacity: i32,
}

impl JavaSocket {
    fn adopt(env: &mut JNIEnv<'_>, vm: Arc<JavaVM>, socket: &JObject<'_>) -> JniResult<Arc<Self>> {
        if socket.is_null() {
            return Err(jni::errors::Error::NullPtr("Bluetooth socket"));
        }
        let object = env.new_global_ref(socket)?;
        Ok(Arc::new(Self {
            java: JavaObject { vm, object },
            closed: AtomicBool::new(false),
            read_buffer: Mutex::new(None),
        }))
    }
}

fn checked_read_size(count: i32, requested: usize) -> io::Result<usize> {
    if count == -1 {
        return Ok(0);
    }
    usize::try_from(count)
        .ok()
        .filter(|&length| length <= requested)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Android RFCOMM read length",
            )
        })
}

impl BlockingRfcommSocket for JavaSocket {
    fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let length = i32::try_from(buffer.len()).map_err(io::Error::other)?;
        let mut cached = lock(&self.read_buffer);
        self.java.call("read RFCOMM stream", |env, object| {
            if cached
                .as_ref()
                .is_none_or(|buffer| buffer.capacity < length)
            {
                let bytes = env.new_byte_array(length)?;
                *cached = Some(JavaReadBuffer {
                    array: env.new_global_ref(&bytes)?,
                    capacity: length,
                });
            }
            let cache = cached.as_ref().expect("read buffer initialized");
            let bytes: &JByteArray<'_> = cache.array.as_obj().into();
            let input = env
                .call_method(object, "getInputStream", "()Ljava/io/InputStream;", &[])?
                .l()?;
            let count = env
                .call_method(
                    &input,
                    "read",
                    "([BII)I",
                    &[JValue::Object(bytes), JValue::Int(0), JValue::Int(length)],
                )?
                .i()?;
            let valid = checked_read_size(count, buffer.len());
            if let Ok(count) = valid
                && count > 0
            {
                read_byte_range(env, bytes, 0, &mut buffer[..count])?;
            }
            Ok(valid)
        })?
    }

    fn write_all(&self, buffer: &[u8]) -> io::Result<()> {
        self.java.call("write RFCOMM stream", |env, object| {
            let output = env
                .call_method(object, "getOutputStream", "()Ljava/io/OutputStream;", &[])?
                .l()?;
            let bytes = env.byte_array_from_slice(buffer)?;
            env.call_method(&output, "write", "([B)V", &[JValue::Object(&bytes)])?
                .v()
        })
    }

    fn close(&self) {
        if !self.closed.swap(true, AcqRel) {
            let _ = self.java.call("close RFCOMM socket", |env, object| {
                env.call_method(object, "close", "()V", &[])?.v()
            });
        }
    }
}

impl Drop for JavaSocket {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Clone)]
struct JavaObject {
    vm: Arc<JavaVM>,
    object: GlobalRef,
}

impl JavaObject {
    fn call<T>(
        &self,
        operation: &'static str,
        call: impl FnOnce(&mut JNIEnv<'_>, &JObject<'_>) -> JniResult<T>,
    ) -> io::Result<T> {
        with_env(&self.vm, operation, |env| call(env, self.object.as_obj()))
    }
}

fn global_if_present(env: &mut JNIEnv<'_>, object: &JObject<'_>) -> JniResult<Option<GlobalRef>> {
    if object.is_null() {
        Ok(None)
    } else {
        env.new_global_ref(object).map(Some)
    }
}

// Do not report exception messages from platform code: they may contain
// network credentials, user identifiers or private filesystem paths.
fn exception_class(env: &mut JNIEnv<'_>, exception: &JObject<'_>) -> JniResult<String> {
    let class = env.get_object_class(exception)?;
    let name = env
        .call_method(class, "getName", "()Ljava/lang/String;", &[])?
        .l()?;
    Ok(env.get_string(&jni::objects::JString::from(name))?.into())
}

pub(crate) fn with_env<T>(
    vm: &JavaVM,
    operation: &'static str,
    call: impl FnOnce(&mut JNIEnv<'_>) -> JniResult<T>,
) -> io::Result<T> {
    let mut env = vm.attach_current_thread().map_err(io::Error::other)?;
    env.with_local_frame(16, |env| {
        Ok::<_, jni::errors::Error>(call(env).map_err(|error| {
            if env.exception_check().unwrap_or(false) {
                let exception = env.exception_occurred();
                let _ = env.exception_clear();
                if let Ok(exception) = exception {
                    let denied = env
                        .is_instance_of(&exception, "java/lang/SecurityException")
                        .unwrap_or(false);
                    let class =
                        exception_class(env, &exception).unwrap_or_else(|_| "JavaException".into());
                    let _ = env.exception_clear();
                    let kind = if denied {
                        io::ErrorKind::PermissionDenied
                    } else {
                        io::ErrorKind::Other
                    };
                    return io::Error::new(
                        kind,
                        format!("Android could not {operation} ({class})"),
                    );
                }
                let _ = env.exception_clear();
            }
            io::Error::other(format!("Android could not {operation}: {error}"))
        }))
    })
    .map_err(io::Error::other)?
}

fn make_uuid<'a>(env: &mut JNIEnv<'a>, service: RfcommService) -> JniResult<JObject<'a>> {
    let (high, low) = service.split_at(8);
    let high = i64::from_be_bytes(high.try_into().expect("eight octets"));
    let low = i64::from_be_bytes(low.try_into().expect("eight octets"));
    env.new_object(
        "java/util/UUID",
        "(JJ)V",
        &[JValue::Long(high), JValue::Long(low)],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfcomm_read_copies_only_a_valid_prefix() {
        assert_eq!(checked_read_size(-1, 16_384).unwrap(), 0);
        assert_eq!(checked_read_size(0, 16_384).unwrap(), 0);
        assert_eq!(checked_read_size(143, 16_384).unwrap(), 143);
        assert_eq!(checked_read_size(16_384, 16_384).unwrap(), 16_384);
        // A shorter subsequent read can reuse a larger array, but cannot return more than requested.
        assert_eq!(
            checked_read_size(128, 64).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            checked_read_size(-2, 16_384).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
