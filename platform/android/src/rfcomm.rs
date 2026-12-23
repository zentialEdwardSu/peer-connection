use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::AcqRel},
    },
};

use jni::{
    JNIEnv, JavaVM,
    errors::Result as JniResult,
    objects::{GlobalRef, JObject, JValue},
};
use peer_platform::bluetooth::{
    BlockingRfcommSocket, BluetoothAddress, BoxBluetoothStream, BufferedRfcommStream,
    RfcommEndpoint, RfcommFuture, RfcommListener, RfcommProvider, RfcommService, validate_service,
};

/// Android adapter using the public secure Bluetooth socket APIs and system SDP.
pub struct AndroidRfcomm {
    adapter: JavaObject,
    address: Option<BluetoothAddress>,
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
        Self::from_adapter(vm, adapter)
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
        })
    }

    /// Adds an independently verified Classic address to advertise the listener.
    /// Android restricts hardware-address access, so new providers expose no local address by default.
    #[must_use]
    pub const fn with_local_address(mut self, address: BluetoothAddress) -> Self {
        self.address = Some(address);
        self
    }

    fn create_listener(
        adapter: &JavaObject,
        service: RfcommService,
    ) -> io::Result<Arc<JavaSocket>> {
        adapter.call("register RFCOMM service", |env, object| {
            let uuid = make_uuid(env, service)?;
            let name = env.new_string("Peer Connection")?;
            let socket = env
                .call_method(
                    object,
                    "listenUsingRfcommWithServiceRecord",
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
                    "createRfcommSocketToServiceRecord",
                    "(Ljava/util/UUID;)Landroid/bluetooth/BluetoothSocket;",
                    &[JValue::Object(&uuid)],
                )?
                .l()?;
            JavaSocket::adopt(env, adapter.vm.clone(), &socket)
        })
    }
}

impl RfcommProvider for AndroidRfcomm {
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
            validate_service(service)?;
            let adapter = self.adapter.clone();
            let socket =
                tokio::task::spawn_blocking(move || Self::create_listener(&adapter, service))
                    .await
                    .map_err(io::Error::other)??;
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
            validate_service(endpoint.service)?;
            let adapter = self.adapter.clone();
            let socket =
                tokio::task::spawn_blocking(move || Self::create_client(&adapter, endpoint))
                    .await
                    .map_err(io::Error::other)??;
            let mut cancel = CloseOnCancel(Some(socket.clone()));
            let client = socket.clone();
            tokio::task::spawn_blocking(move || {
                client.java.call("connect RFCOMM socket", |env, object| {
                    env.call_method(object, "connect", "()V", &[])?.v()
                })
            })
            .await
            .map_err(io::Error::other)??;
            cancel.0 = None;
            Ok(Box::new(BufferedRfcommStream::new(socket)) as BoxBluetoothStream)
        })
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
        }))
    }
}

impl BlockingRfcommSocket for JavaSocket {
    fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = i32::try_from(buffer.len()).map_err(io::Error::other)?;
        let (bytes, count) = self.java.call("read RFCOMM stream", |env, object| {
            let input = env
                .call_method(object, "getInputStream", "()Ljava/io/InputStream;", &[])?
                .l()?;
            let bytes = env.new_byte_array(length)?;
            let count = env
                .call_method(&input, "read", "([B)I", &[JValue::Object(&bytes)])?
                .i()?;
            Ok((env.convert_byte_array(&bytes)?, count))
        })?;
        if count == -1 {
            return Ok(0);
        }
        let count = usize::try_from(count).map_err(io::Error::other)?;
        if count > buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Android RFCOMM read length",
            ));
        }
        buffer[..count].copy_from_slice(&bytes[..count]);
        Ok(count)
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
