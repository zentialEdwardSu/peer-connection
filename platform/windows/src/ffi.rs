use crate::{
    Error,
    ble::{BlePoll, MAX_VALUE, RadioApi},
    driver::Operation,
    legacy_sta::StaStatus,
    wfd::{self, Adapter, Buffer, Fields, WfdApi},
};
use peer_platform::{BleLinkId, BleStartState, WifiRole};
use std::{
    ffi::c_char,
    os::windows::ffi::OsStrExt,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use windows_sys::Win32::{
    Foundation::FreeLibrary,
    System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
        LoadLibraryExW,
    },
};

struct Library(isize);

impl Library {
    fn open(path: &Path) -> std::io::Result<Self> {
        let path = path.canonicalize()?;
        let mut wide: Vec<_> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "DLL path contains NUL",
            ));
        }
        wide.push(0);
        // SAFETY: wide is NUL-terminated, the reserved handle is null, and dependencies
        // are searched only in the DLL's directory and System32.
        let module = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(Self(module as isize))
        }
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: this handle owns one successful LoadLibraryExW reference.
        unsafe { FreeLibrary(self.0 as _) };
    }
}

macro_rules! exports {
    ($group:ident { $($name:ident: $signature:ty),+ $(,)? }) => {
        // Keep fields named after their exported C symbols.
        #[allow(clippy::struct_field_names)]
        struct $group {
            $($name: $signature,)+
        }

        impl $group {
            fn load(library: &Library) -> Result<Self, Error> {
                $(
                    // SAFETY: the module remains loaded and the static export name is
                    // NUL-terminated. Each signature matches the corresponding C header.
                    let $name = unsafe {
                        let export = GetProcAddress(library.0 as _, concat!(stringify!($name), "\0").as_ptr())
                            .ok_or_else(|| Error::Native {
                                operation: "resolve native DLL export",
                                detail: format!("{}: {}", stringify!($name), std::io::Error::last_os_error()),
                            })?;
                        std::mem::transmute::<unsafe extern "system" fn() -> isize, $signature>(export)
                    };
                )+
                Ok(Self { $($name,)+ })
            }
        }
    };
}

exports! {
    RadioExports {
        nl_initialize: unsafe extern "C" fn() -> i32,
        nl_last_error: unsafe extern "C" fn(*mut c_char, i32) -> i32,
        nl_shutdown: unsafe extern "C" fn(),
    }
}

exports! {
    BleExports {
        nl_ble_supported_v2: unsafe extern "C" fn() -> i32,
        nl_ble_start_v2: unsafe extern "C" fn(*const u8, i32) -> i32,
        nl_ble_poll_v2: unsafe extern "C" fn(*mut i32, *mut u64, *mut u8, i32, *mut i32, i32) -> i32,
        nl_ble_notify_v2: unsafe extern "C" fn(u64, *const u8, i32) -> i32,
        nl_ble_disconnect_v2: unsafe extern "C" fn(u64) -> i32,
        nl_ble_stop_v2: unsafe extern "C" fn(),
    }
}

exports! {
    ConfirmedBleStop {
        nl_ble_stop_confirmed_v3: unsafe extern "C" fn() -> i32,
    }
}

exports! {
    BleCentral {
        nl_ble_central_supported_v4: unsafe extern "C" fn() -> i32,
        nl_ble_scan_start_v4: unsafe extern "C" fn() -> i32,
        nl_ble_connect_v4: unsafe extern "C" fn(u64) -> i32,
        nl_ble_write_v4: unsafe extern "C" fn(u64, *const u8, i32) -> i32,
        nl_ble_central_stop_confirmed_v4: unsafe extern "C" fn() -> i32,
    }
}

exports! {
    BleDiscovery {
        nl_ble_discovery_supported_v5: unsafe extern "C" fn() -> i32,
        nl_ble_discovery_scan_start_v5: unsafe extern "C" fn(u64) -> i32,
        nl_ble_discovery_advertise_v5: unsafe extern "C" fn(u64, *const u8, i32) -> i32,
        nl_ble_discovery_connect_v5: unsafe extern "C" fn(u64, u64, *const u8, i32) -> i32,
        nl_ble_discovery_send_v5: unsafe extern "C" fn(u64, u64, *const u8, i32) -> i32,
        nl_ble_discovery_disconnect_v5: unsafe extern "C" fn(u64, u64) -> i32,
        nl_ble_discovery_stop_confirmed_v5: unsafe extern "C" fn(u64) -> i32,
        nl_ble_discovery_poll_v5: unsafe extern "C" fn(*mut u64, *mut i32, *mut u64, *mut u8, i32, *mut i32, i32) -> i32,
    }
}

exports! {
    WfdVersion { pt_wfd_abi_version: unsafe extern "C" fn() -> u32 }
}
type Handle = *mut std::ffi::c_void;
type Control = unsafe extern "C" fn(Handle, *mut Fields) -> i32;
type Connect = unsafe extern "C" fn(Handle, *const Fields, *const Callbacks, *mut Fields) -> i32;

#[repr(C)]
struct Callbacks {
    user: Handle,
    check: unsafe extern "C" fn(Handle) -> i32,
    found: unsafe extern "C" fn(Handle, *const Fields) -> i32,
    pair: unsafe extern "C" fn(Handle, *const Fields, *mut Buffer<8>) -> i32,
}

exports! {
    WfdExports {
        pt_wfd_open_v3: unsafe extern "C" fn(u32, *const u8, *mut Handle) -> i32,
        pt_wfd_close_v3: unsafe extern "C" fn(Handle) -> i32,
        pt_wfd_capabilities: Control,
        pt_wfd_recover: Control,
        pt_wfd_recover_sta: Control,
        pt_wfd_refresh: Control,
        pt_wfd_release: Control,
        pt_wfd_abort_sta: Control,
        pt_wfd_sta_check: unsafe extern "C" fn(Handle, u32, *mut Fields) -> i32,
        pt_wfd_scan: Connect,
        pt_wfd_join_sta: Connect,
        pt_wfd_start_ap: Connect,
        pt_wfd_join_gc: Connect,
    }
}

pub(crate) struct WfdDll {
    exports: WfdExports,
    _library: Arc<Library>,
}

impl WfdDll {
    fn load(library: Arc<Library>) -> Result<Self, Error> {
        let abi = WfdVersion::load(&library)?;
        // SAFETY: This stable export has no arguments. Check it before loading any v3 symbols.
        let version = unsafe { (abi.pt_wfd_abi_version)() };
        if version != wfd::ABI {
            return Err(Error::Native {
                operation: "check WFD DLL ABI",
                detail: format!("expected {:#x}, got {version:#x}", wfd::ABI),
            });
        }
        Ok(Self {
            exports: WfdExports::load(&library)?,
            _library: library,
        })
    }
}

pub(crate) struct Dll {
    radio: RadioExports,
    ble: Option<BleExports>,
    confirmed_ble_stop: Option<ConfirmedBleStop>,
    central: Option<BleCentral>,
    discovery: Option<BleDiscovery>,
    wfd: Arc<WfdDll>,
    calls: Mutex<()>,
    initialized: AtomicBool,
}

static RADIO_OWNED: AtomicBool = AtomicBool::new(false);

impl Dll {
    pub(crate) fn load(path: &Path, require_ble_stop_confirmation: bool) -> Result<Self, Error> {
        let library = Arc::new(Library::open(path)?);
        let radio = RadioExports::load(&library)?;
        let ble = BleExports::load(&library).ok();
        let central = ble.as_ref().and_then(|_| BleCentral::load(&library).ok());
        let discovery = central
            .as_ref()
            .and_then(|_| BleDiscovery::load(&library).ok());
        let confirmed_ble_stop = match ConfirmedBleStop::load(&library) {
            Ok(stop) => Some(stop),
            Err(error) if require_ble_stop_confirmation => return Err(error),
            Err(_) => None,
        };
        let wfd = Arc::new(WfdDll::load(library)?);
        Ok(Self {
            radio,
            ble,
            confirmed_ble_stop,
            central,
            discovery,
            wfd,
            calls: Mutex::new(()),
            initialized: AtomicBool::new(false),
        })
    }

    pub(crate) fn wfd(&self) -> Arc<WfdDll> {
        self.wfd.clone()
    }

    pub(crate) fn initialize(&self) -> Result<(), Error> {
        let _lock = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.initialized.load(Ordering::Acquire) {
            if RADIO_OWNED.swap(true, Ordering::AcqRel) {
                return Err(Error::Native {
                    operation: "initialize Windows radio",
                    detail: "process already owns the Windows radio bridge".into(),
                });
            }
            // SAFETY: process-global initialization is serialized across DLL owners.
            let status = unsafe { (self.radio.nl_initialize)() };
            if status != 0 {
                let error = self.last_error("initialize Windows radio");
                RADIO_OWNED.store(false, Ordering::Release);
                return Err(error);
            }
            self.initialized.store(true, Ordering::Release);
        }
        Ok(())
    }

    pub(crate) fn ble_supported(&self) -> bool {
        let _lock = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: initialize succeeded and the library is still loaded during the probe.
        self.ble
            .as_ref()
            .is_some_and(|ble| unsafe { (ble.nl_ble_supported_v2)() == 1 })
    }

    fn last_error(&self, operation: &'static str) -> Error {
        let mut buffer = vec![0u8; 4096];
        let mut n;
        loop {
            let capacity = i32::try_from(buffer.len()).unwrap_or(i32::MAX);
            // SAFETY: the supplied capacity never exceeds the live allocation.
            n = unsafe { (self.radio.nl_last_error)(buffer.as_mut_ptr().cast(), capacity) };
            let needed = n.unsigned_abs() as usize;
            if n >= 0 || needed <= buffer.len() || needed > 1024 * 1024 {
                break;
            }
            buffer.resize(needed.max(buffer.len() * 2), 0);
        }
        let detail = usize::try_from(n)
            .ok()
            .and_then(|n| buffer.get(..n))
            .map(String::from_utf8_lossy)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || "Windows native call failed".to_owned(),
                std::borrow::Cow::into_owned,
            );
        Error::Native { operation, detail }
    }

    fn checked(&self, operation: &'static str, call: impl FnOnce() -> i32) -> Result<(), Error> {
        let _lock = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if call() == 0 {
            Ok(())
        } else {
            Err(self.last_error(operation))
        }
    }
}

impl Drop for Dll {
    fn drop(&mut self) {
        if *self.initialized.get_mut() {
            // SAFETY: no wrapper users remain. The BLE owner has joined its reader.
            unsafe { (self.radio.nl_shutdown)() };
            RADIO_OWNED.store(false, Ordering::Release);
        }
    }
}

impl Dll {
    fn central_exports(&self) -> Result<&BleCentral, Error> {
        self.central.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Windows BLE Central v4 unavailable",
            )
            .into()
        })
    }

    fn ble_exports(&self) -> Result<&BleExports, Error> {
        self.ble.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Windows BLE requires a bridge with BLE v2 exports",
            )
            .into()
        })
    }

    fn discovery_exports(&self) -> Result<&BleDiscovery, Error> {
        self.discovery.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Windows BLE discovery v5 unavailable",
            )
            .into()
        })
    }
}

impl RadioApi for Dll {
    fn supports_confirmed_stop(&self) -> bool {
        self.ble.is_some() && self.confirmed_ble_stop.is_some()
    }

    fn central_supported(&self) -> bool {
        let _lock = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.central.as_ref().is_some_and(|central| {
            // SAFETY: the loaded versioned export takes no arguments.
            unsafe { (central.nl_ble_central_supported_v4)() == 1 }
        })
    }

    fn scan(&self) -> Result<BleStartState, Error> {
        let central = self.central_exports()?;
        // SAFETY: the loaded versioned export takes no arguments.
        self.checked("start Windows BLE Central scan", || unsafe {
            (central.nl_ble_scan_start_v4)()
        })?;
        Ok(BleStartState::Ready)
    }

    fn connect(&self, candidate: peer_platform::CandidateId) -> Result<(), Error> {
        let central = self.central_exports()?;
        // SAFETY: the bridge validates the opaque candidate for the active generation.
        self.checked("connect Windows BLE Central", || unsafe {
            (central.nl_ble_connect_v4)(candidate.0)
        })
    }

    fn write(&self, link: BleLinkId, bytes: &[u8]) -> Result<(), Error> {
        let central = self.central_exports()?;
        let len = length(bytes.len())?;
        // SAFETY: bytes is valid for len bytes during the call and the bridge copies it.
        self.checked("write Windows Central GATT value", || unsafe {
            (central.nl_ble_write_v4)(link.0, bytes.as_ptr(), len)
        })
    }

    fn stop_central(&self) -> Result<(), Error> {
        let central = self.central_exports()?;
        // SAFETY: the loaded versioned export takes no arguments.
        self.checked("confirm Windows BLE Central stop", || unsafe {
            (central.nl_ble_central_stop_confirmed_v4)()
        })
    }

    fn start(&self, hint: &[u8]) -> Result<BleStartState, Error> {
        let ble = self.ble_exports()?;
        let len = length(hint.len())?;
        let _lock = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: the native bridge copies the hint during this call.
        match unsafe { (ble.nl_ble_start_v2)(hint.as_ptr(), len) } {
            0 => Ok(BleStartState::Ready),
            1 => Ok(BleStartState::ReadyWithoutHint),
            _ => Err(self.last_error("start Windows BLE")),
        }
    }

    fn stop(&self) -> Result<(), Error> {
        let _lock = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(stop) = &self.confirmed_ble_stop {
            // SAFETY: the native export takes no arguments and the DLL remains loaded.
            if unsafe { (stop.nl_ble_stop_confirmed_v3)() } != 0 {
                return Err(self.last_error("confirm Windows BLE stop"));
            }
        } else if let Some(ble) = &self.ble {
            // SAFETY: the library remains loaded and its stop is idempotent.
            unsafe { (ble.nl_ble_stop_v2)() };
        }
        Ok(())
    }

    fn notify(&self, link: BleLinkId, bytes: &[u8]) -> Result<(), Error> {
        let ble = self.ble_exports()?;
        let len = length(bytes.len())?;
        self.checked("notify Windows GATT client", || {
            // SAFETY: bytes remains valid for len until the call returns.
            unsafe { (ble.nl_ble_notify_v2)(link.0, bytes.as_ptr(), len) }
        })
    }

    fn disconnect(&self, link: BleLinkId) -> Result<(), Error> {
        let ble = self.ble_exports()?;
        self.checked("disconnect Windows GATT link", || {
            // SAFETY: the native bridge resolves and validates the opaque link.
            unsafe { (ble.nl_ble_disconnect_v2)(link.0) }
        })
    }

    fn poll(&self, payload: &mut [u8; MAX_VALUE], timeout: i32) -> Result<Option<BlePoll>, Error> {
        let ble = self.ble_exports()?;
        let mut kind = 0;
        let mut link = 0;
        let mut used = 0;
        let capacity = length(payload.len())?;
        // SAFETY: all outputs are initialized, writable, and independent.
        let result = unsafe {
            (ble.nl_ble_poll_v2)(
                &raw mut kind,
                &raw mut link,
                payload.as_mut_ptr(),
                capacity,
                &raw mut used,
                timeout,
            )
        };
        decode_ble_poll(result, kind, link, used, "poll Windows BLE")
    }

    fn discovery_supported(&self) -> bool {
        let _lock = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.discovery.as_ref().is_some_and(|discovery| {
            // SAFETY: the loaded versioned export has no parameters.
            unsafe { (discovery.nl_ble_discovery_supported_v5)() == 1 }
        })
    }

    fn discovery_available(&self) -> bool {
        self.discovery.is_some()
    }

    fn discovery_scan(&self, generation: peer_platform::BleGeneration) -> Result<(), Error> {
        let bridge = self.discovery_exports()?;
        self.checked("start Windows BLE discovery scan", || {
            // SAFETY: the bridge operates on the scalar generation and remains loaded.
            unsafe { (bridge.nl_ble_discovery_scan_start_v5)(generation.0) }
        })
    }

    fn discovery_advertise(
        &self,
        generation: peer_platform::BleGeneration,
        hint: [u8; 10],
    ) -> Result<(), Error> {
        let bridge = self.discovery_exports()?;
        self.checked("start Windows BLE discovery advertiser", || {
            // SAFETY: the ten-byte buffer remains live through the synchronous call.
            unsafe { (bridge.nl_ble_discovery_advertise_v5)(generation.0, hint.as_ptr(), 10) }
        })
    }

    fn discovery_advertise_named(
        &self,
        generation: peer_platform::BleGeneration,
        hint: [u8; 10],
        name: Option<&str>,
    ) -> Result<(), Error> {
        if name.is_none() && hint[0] == 0xd1 {
            return self.discovery_advertise(generation, hint);
        }
        let mut data = hint.to_vec();
        if let Some(name) = name {
            let mut end = name.len().min(13);
            while !name.is_char_boundary(end) {
                end -= 1;
            }
            data.extend_from_slice(&name.as_bytes()[..end]);
        } else {
            // The SDK recognizes this marker as an explicitly absent display name.
            data.push(0);
        }
        let bridge = self.discovery_exports()?;
        let len = length(data.len())?;
        // The bridge retries without optional name data only for its explicit
        // without_hint result, after confirming the first advertiser stopped.
        // A generic failure (-1) cannot distinguish a legacy DLL from a radio error.
        self.checked("start named Windows BLE discovery advertiser", || {
            // SAFETY: the combined buffer remains live through the synchronous call.
            unsafe { (bridge.nl_ble_discovery_advertise_v5)(generation.0, data.as_ptr(), len) }
        })
    }

    fn discovery_connect(
        &self,
        generation: peer_platform::BleGeneration,
        candidate: peer_platform::CandidateId,
        hint: [u8; 10],
    ) -> Result<(), Error> {
        let bridge = self.discovery_exports()?;
        self.checked("connect to Windows BLE discovery candidate", || {
            // SAFETY: the native bridge validates the handles and reads ten bytes during the call.
            unsafe {
                (bridge.nl_ble_discovery_connect_v5)(generation.0, candidate.0, hint.as_ptr(), 10)
            }
        })
    }

    fn discovery_send(
        &self,
        generation: peer_platform::BleGeneration,
        link: BleLinkId,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let bridge = self.discovery_exports()?;
        let len = length(bytes.len())?;
        self.checked("send Windows BLE discovery GATT value", || {
            // SAFETY: bytes remains readable for len bytes until the call returns.
            unsafe { (bridge.nl_ble_discovery_send_v5)(generation.0, link.0, bytes.as_ptr(), len) }
        })
    }

    fn discovery_disconnect(
        &self,
        generation: peer_platform::BleGeneration,
        link: BleLinkId,
    ) -> Result<(), Error> {
        let bridge = self.discovery_exports()?;
        self.checked("disconnect Windows BLE discovery link", || {
            // SAFETY: the native bridge validates both scalar handles.
            unsafe { (bridge.nl_ble_discovery_disconnect_v5)(generation.0, link.0) }
        })
    }

    fn discovery_stop(&self, generation: peer_platform::BleGeneration) -> Result<(), Error> {
        let bridge = self.discovery_exports()?;
        self.checked("confirm Windows BLE discovery stop", || {
            // SAFETY: the native bridge validates the scalar generation.
            unsafe { (bridge.nl_ble_discovery_stop_confirmed_v5)(generation.0) }
        })
    }

    fn discovery_poll(
        &self,
        payload: &mut [u8; MAX_VALUE],
        timeout: i32,
    ) -> Result<Option<(peer_platform::BleGeneration, BlePoll)>, Error> {
        let bridge = self.discovery_exports()?;
        let mut generation = 0;
        let mut kind = 0;
        let mut link = 0;
        let mut used = 0;
        let capacity = length(payload.len())?;
        // SAFETY: the out-pointers are writable and nonoverlapping, and payload holds capacity bytes.
        let result = unsafe {
            (bridge.nl_ble_discovery_poll_v5)(
                &raw mut generation,
                &raw mut kind,
                &raw mut link,
                payload.as_mut_ptr(),
                capacity,
                &raw mut used,
                timeout,
            )
        };
        let operation = "poll Windows BLE discovery";
        if result == 1 && generation == 0 {
            return Err(malformed_output(operation));
        }
        Ok(decode_ble_poll(result, kind, link, used, operation)?
            .map(|frame| (peer_platform::BleGeneration(generation), frame)))
    }
}

fn decode_ble_poll(
    result: i32,
    kind: i32,
    link: u64,
    used: i32,
    operation: &'static str,
) -> Result<Option<BlePoll>, Error> {
    match result {
        0 => Ok(None),
        1 => {
            let len = usize::try_from(used)
                .ok()
                .filter(|len| *len <= MAX_VALUE)
                .ok_or_else(|| malformed_output(operation))?;
            Ok(Some(BlePoll {
                kind,
                link: BleLinkId(link),
                len,
            }))
        }
        _ => Err(malformed_output(operation)),
    }
}

struct NativeAdapter<'a> {
    api: &'a WfdExports,
    handle: Handle,
    sta: &'a StaStatus,
}

impl WfdApi for WfdDll {
    fn open<'a>(
        &'a self,
        guid: &[u8; 16],
        sta: &'a StaStatus,
    ) -> Result<Box<dyn Adapter + 'a>, Error> {
        let mut handle = std::ptr::null_mut();
        // SAFETY: the adapter GUID has 16 bytes. The DLL returns a thread-affine owned handle.
        let code =
            unsafe { (self.exports.pt_wfd_open_v3)(wfd::ABI, guid.as_ptr(), &raw mut handle) };
        if code != 0 {
            return Err(Error::status(
                "open Windows adapter",
                code.try_into().unwrap_or(13),
            ));
        }
        if handle.is_null() {
            return Err(malformed_output("open Windows adapter"));
        }
        Ok(Box::new(NativeAdapter {
            api: &self.exports,
            handle,
            sta,
        }))
    }
}

impl Drop for NativeAdapter<'_> {
    fn drop(&mut self) {
        // SAFETY: this non-Send owner consumes the handle on the opening thread.
        unsafe {
            (self.api.pt_wfd_close_v3)(self.handle);
        }
    }
}

// No unwind may cross a native callback, including a panic in the host policy.
fn callback(run: impl FnOnce() -> Result<(), Error>) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(Ok(())) => 0,
        Ok(Err(Error::Io {
            kind: std::io::ErrorKind::TimedOut,
            ..
        })) => 6,
        Ok(Err(Error::Io {
            kind: std::io::ErrorKind::Interrupted,
            ..
        })) => 11,
        Ok(Err(Error::Status { code, .. })) => i32::try_from(code).unwrap_or(13),
        _ => 13,
    }
}

unsafe extern "C" fn check(user: Handle) -> i32 {
    // SAFETY: the synchronous call borrows a live operation on this thread.
    callback(|| unsafe { (&*user.cast::<Operation<'_>>()).check() })
}

unsafe extern "C" fn found(user: Handle, fields: *const Fields) -> i32 {
    // SAFETY: discovery callbacks run serially with borrowed native fields.
    callback(|| unsafe { (&mut *user.cast::<Operation<'_>>()).found(&*fields) })
}

unsafe extern "C" fn pair(user: Handle, fields: *const Fields, pin: *mut Buffer<8>) -> i32 {
    // SAFETY: the DLL supplies a read-only prompt and separate writable PIN storage.
    callback(|| unsafe {
        pin.write((&*user.cast::<Operation<'_>>()).pair(&*fields)?);
        Ok(())
    })
}

impl NativeAdapter<'_> {
    fn call(
        &self,
        operation: &'static str,
        run: impl FnOnce(*mut Fields) -> i32,
    ) -> Result<Fields, Error> {
        let mut out = Fields::default();
        let code = run(&raw mut out);
        // Restoration evidence may accompany a failed join or release.
        self.sta.observe(&out);
        if code != 0 {
            return Err(Error::Status {
                operation,
                code: code.try_into().unwrap_or(13),
                native: (out.error_domain != 0)
                    .then_some((out.error_domain.into(), out.error_value.into())),
            });
        }
        Ok(out)
    }

    fn control(&self, label: &'static str, call: Control) -> Result<Fields, Error> {
        // SAFETY: live handle on its owning thread and writable caller-owned output.
        self.call(label, |out| unsafe { call(self.handle, out) })
    }

    fn connect(
        &self,
        label: &'static str,
        call: Connect,
        input: &Fields,
        op: &mut Operation<'_>,
    ) -> Result<Fields, Error> {
        let callbacks = Callbacks {
            user: std::ptr::from_mut(op).cast(),
            check,
            found,
            pair,
        };
        // SAFETY: inputs, operation and callbacks are borrowed only until the direct call returns.
        self.call(label, |out| unsafe {
            call(self.handle, input, &raw const callbacks, out)
        })
    }
}

impl Adapter for NativeAdapter<'_> {
    fn capabilities(&mut self) -> Result<u32, Error> {
        Ok(self
            .control("query Windows adapter", self.api.pt_wfd_capabilities)?
            .modes)
    }
    fn recover(&mut self) -> Result<(), Error> {
        self.control("recover WLAN", self.api.pt_wfd_recover)
            .map(drop)
    }
    fn recover_sta(&mut self) -> Result<(), Error> {
        self.control("restore WLAN", self.api.pt_wfd_recover_sta)
            .map(drop)
    }
    fn sta_check(&mut self, allow: bool) -> Result<(), Error> {
        // SAFETY: the DLL only borrows caller-owned output on the opening thread.
        self.call("check WLAN", |out| unsafe {
            (self.api.pt_wfd_sta_check)(self.handle, u32::from(allow), out)
        })
        .map(drop)
    }
    fn scan(&mut self, input: &Fields, op: &mut Operation<'_>) -> Result<(), Error> {
        self.connect("discover Wi-Fi Direct", self.api.pt_wfd_scan, input, op)
            .map(drop)
    }
    fn start(
        &mut self,
        role: WifiRole,
        input: &Fields,
        op: &mut Operation<'_>,
    ) -> Result<Fields, Error> {
        let call = match role {
            WifiRole::LegacySta => self.api.pt_wfd_join_sta,
            WifiRole::P2pGo | WifiRole::SoftAp => self.api.pt_wfd_start_ap,
            WifiRole::P2pClient => self.api.pt_wfd_join_gc,
        };
        self.connect("connect Windows WLAN", call, input, op)
    }
    fn refresh(&mut self) -> Result<(), Error> {
        self.control("check group", self.api.pt_wfd_refresh)
            .map(drop)
    }
    fn release(&mut self) -> Result<(), Error> {
        self.control("release WLAN", self.api.pt_wfd_release)
            .map(drop)
    }
    fn abort_sta(&mut self) -> Result<(), Error> {
        self.control("abort station join", self.api.pt_wfd_abort_sta)
            .map(drop)
    }
}

fn length(len: usize) -> Result<i32, Error> {
    i32::try_from(len).map_err(|_| {
        Error::from(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "native buffer length exceeds i32",
        ))
    })
}

fn malformed_output(operation: &'static str) -> Error {
    Error::Native {
        operation,
        detail: "invalid native output".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_legacy_wfd_before_loading_typed_functions() {
        let Some(path) = std::env::var_os("PEER_WINDOWS_OLD_WFD_DLL_TEST") else {
            return;
        };
        let library = Arc::new(Library::open(Path::new(&path)).unwrap());
        let error = WfdDll::load(library)
            .err()
            .expect("old DLL must fail to load");
        assert!(
            matches!(error, Error::Native { operation: "check WFD DLL ABI", detail }
            if detail.starts_with("expected 0x30000, got 0x"))
        );
    }

    #[test]
    fn load_real_dll_and_check_wireless_exports() {
        let Some(path) = std::env::var_os("PEER_WINDOWS_DLL_TEST") else {
            return;
        };
        let dll = Dll::load(Path::new(&path), false).unwrap();
        assert!(dll.supports_confirmed_stop());
        assert!(dll.central_exports().is_ok());
        dll.initialize().unwrap();
        assert_eq!(
            dll.wfd()
                .open(&[0; 16], &StaStatus::default())
                .err()
                .unwrap(),
            Error::status("open Windows adapter", 26)
        );
    }

    #[test]
    fn discovery_v5_exports_load_without_opening_a_radio() {
        let Some(path) = std::env::var_os("PEER_WINDOWS_DISCOVERY_DLL_TEST") else {
            return;
        };
        let dll = Dll::load(Path::new(&path), false).unwrap();
        let discovery = dll.discovery_exports().unwrap();
        // SAFETY: a zero generation and null outputs are rejected before using WinRT.
        unsafe {
            assert_eq!((discovery.nl_ble_discovery_scan_start_v5)(0), -1);
            assert_eq!(
                (discovery.nl_ble_discovery_poll_v5)(
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                ),
                -1
            );
        }
    }

    #[test]
    fn legacy_ble_exports_load_for_diagnostics_but_lack_confirmed_stop() {
        let Some(path) = std::env::var_os("PEER_WINDOWS_LEGACY_BLE_DLL_TEST") else {
            return;
        };
        let dll = Dll::load(Path::new(&path), false).unwrap();
        assert!(dll.ble_exports().is_ok());
        assert!(dll.central_exports().is_err());
        assert!(!dll.central_supported());
        assert!(!dll.supports_confirmed_stop());
        dll.stop().unwrap();
        assert!(Dll::load(Path::new(&path), true).is_err());
    }

    #[test]
    fn exercise_c_abi_against_native_wfd_test_backend() {
        use crate::{
            driver::{PairingPrompt, PairingResponse, WirelessPolicy},
            legacy_sta::{LegacyStaAssociation, LegacyStaRecovery},
        };
        use peer_platform::{WirelessAttempt, WirelessPlan};
        use std::time::{Duration, Instant};
        struct Policy;
        impl WirelessPolicy for Policy {
            fn allow_uplink_change(&self, _: &WirelessPlan) -> bool {
                true
            }
            fn pair(&self, _: PairingPrompt<'_>) -> PairingResponse {
                PairingResponse::ProvidePin("1234".into())
            }
        }
        let Some(path) = std::env::var_os("PEER_WINDOWS_WFD_FAKE_TEST") else {
            return;
        };
        let api = WfdDll::load(Arc::new(Library::open(Path::new(&path)).unwrap())).unwrap();
        let guid = 0x01234567_89ab_cdef_fedc_ba98765432ba_u128.to_be_bytes();
        let status = StaStatus::default();
        let mut adapter = api.open(&guid, &status).unwrap();
        let attempt = WirelessAttempt::new(1, 1, Instant::now() + Duration::from_secs(5));
        let mut op = Operation::new(&attempt, &Policy, Some("id".into()));
        assert_eq!(adapter.capabilities().unwrap(), 11);
        adapter.recover().unwrap();
        let mut input = Fields {
            consent: 1,
            remaining_ms: 1500,
            ..Fields::default()
        };
        let up = adapter.start(WifiRole::P2pGo, &input, &mut op).unwrap();
        assert_eq!(up.ssid.bytes().unwrap(), b"s");
        adapter.release().unwrap();
        // The fake endpoint asks Rust for a PIN synchronously during join.
        let mut gc = Fields {
            remaining_ms: 1500,
            ..Fields::default()
        };
        adapter.scan(&gc, &mut op).unwrap();
        gc.consent = 1;
        gc.aep = Buffer::new(b"id").unwrap();
        let joined = adapter.start(WifiRole::P2pClient, &gc, &mut op).unwrap();
        assert_eq!(joined.remote.bytes().unwrap(), &[127, 0, 0, 2]);
        adapter.release().unwrap();
        adapter.recover_sta().unwrap();
        adapter.sta_check(false).unwrap();
        assert_eq!(status.get().association, Some(LegacyStaAssociation::Idle));
        input.ssid = Buffer::new(b"DIRECT-fixture").unwrap();
        input.pass = Buffer::new(b"fixture-password").unwrap();
        input.remote = Buffer::new(&[192, 168, 49, 1]).unwrap();
        input.frequency_mhz = 5745;
        let sta = adapter.start(WifiRole::LegacySta, &input, &mut op).unwrap();
        assert_eq!(sta.local.bytes().unwrap(), &[192, 168, 49, 2]);
        assert_eq!(sta.remote.bytes().unwrap(), &[192, 168, 49, 1]);
        assert_eq!(sta.frequency_mhz, 5745);
        assert_eq!(status.get().uplink_changed, Some(false));
        adapter.release().unwrap();
        assert_eq!(
            status.get().recovery,
            Some(LegacyStaRecovery::PreviouslyDisconnected)
        );
        input.ssid = Buffer::new(b"DIRECT-fail").unwrap();
        let failed = adapter
            .start(WifiRole::LegacySta, &input, &mut op)
            .err()
            .unwrap();
        assert!(matches!(
            failed,
            Error::Status {
                code: 9,
                native: Some((3, 12345)),
                ..
            }
        ));
        adapter.abort_sta().unwrap();

        // Interrupt an operation already inside C++, without an Answer or Cancel message.
        gc.aep = Buffer::new(b"wait").unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(25));
                attempt.cancel();
            });
            let error = adapter
                .start(WifiRole::P2pClient, &gc, &mut op)
                .err()
                .unwrap();
            assert!(matches!(error, Error::Status { code: 11, .. }));
        });
        adapter.release().unwrap();
    }
}
