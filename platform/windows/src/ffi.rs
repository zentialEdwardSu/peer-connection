use crate::{
    Error,
    ble::{BlePoll, MAX_VALUE, RadioApi},
    session::WfdApi,
    wire,
};
use peer_platform::{BleLinkId, BleStartState};
use std::{
    ffi::{c_char, c_void},
    os::windows::ffi::OsStrExt,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(file: *const u16, reserved: *mut c_void, flags: u32) -> isize;
    fn GetProcAddress(module: isize, name: *const u8) -> Option<unsafe extern "system" fn()>;
    fn FreeLibrary(module: isize) -> i32;
}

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
        let module = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), 0x900) };
        if module == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(Self(module))
        }
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: this handle owns one successful LoadLibraryExW reference.
        unsafe { FreeLibrary(self.0) };
    }
}

/// Ownership token for the optional mobile hotspot export of the native bridge.
pub struct MobileHotspot {
    _library: Library,
    call: unsafe extern "C" fn(u32, *mut u64, *mut u32, *mut u8, *mut c_char, u32) -> i32,
    token: u64,
}

impl MobileHotspot {
    /// Opens the explicit bridge path without initializing another WFD session.
    /// # Errors
    /// Returns an error for a missing DLL or hotspot export.
    pub fn load(path: &Path) -> std::io::Result<Self> {
        let library = Library::open(path)?;
        // SAFETY: library is retained and the exported signature matches notelink_windows.h.
        let call = unsafe {
            let func = GetProcAddress(library.0, c"nl_mobile_hotspot".as_ptr().cast())
                .ok_or_else(std::io::Error::last_os_error)?;
            std::mem::transmute::<
                unsafe extern "system" fn(),
                unsafe extern "C" fn(u32, *mut u64, *mut u32, *mut u8, *mut c_char, u32) -> i32,
            >(func)
        };
        Ok(Self {
            _library: library,
            call,
            token: 0,
        })
    }

    fn invoke(&mut self, op: u32) -> std::io::Result<()> {
        let mut active = 0;
        let mut guid = [0u8; 16];
        let mut error = [0u8; 512];
        // SAFETY: all buffers and out-parameters remain valid throughout the synchronous call.
        let status = unsafe {
            (self.call)(
                op,
                &raw mut self.token,
                &raw mut active,
                guid.as_mut_ptr(),
                error.as_mut_ptr().cast(),
                512,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(std::io::Error::other("Windows Mobile Hotspot unavailable"))
        }
    }

    /// Starts or reuses sharing on the current uplink.
    /// # Errors
    /// Returns an error if `WinRT` cannot enable sharing.
    pub fn start(&mut self) -> std::io::Result<()> {
        self.invoke(1)
    }
    /// Whether this controller started sharing.
    #[must_use]
    pub fn owned(&self) -> bool {
        self.token != 0
    }
    /// Stops only a session started by this controller.
    /// # Errors
    /// Returns an error if `WinRT` cannot stop sharing.
    pub fn stop(&mut self) -> std::io::Result<()> {
        if self.owned() {
            self.invoke(2)?;
        }
        Ok(())
    }
}

impl Drop for MobileHotspot {
    fn drop(&mut self) {
        let _ = self.stop();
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
                        let export = GetProcAddress(library.0, concat!(stringify!($name), "\0").as_ptr())
                            .ok_or_else(|| Error::Native {
                                operation: "resolve native DLL export",
                                detail: format!("{}: {}", stringify!($name), std::io::Error::last_os_error()),
                            })?;
                        std::mem::transmute::<unsafe extern "system" fn(), $signature>(export)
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
        nl_lan_info: unsafe extern "C" fn(*mut c_char, i32, *mut u8, i32) -> i32,
        nl_protect: unsafe extern "C" fn(*const u8, i32, *mut u8, i32) -> i32,
        nl_unprotect: unsafe extern "C" fn(*const u8, i32, *mut u8, i32) -> i32,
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
    WfdExports {
        pt_wfd_abi_version: unsafe extern "C" fn() -> u32,
        pt_wfd_open: unsafe extern "C" fn(u32, *const u8, *mut u64) -> i32,
        pt_wfd_submit: unsafe extern "C" fn(u64, *const u8, u32) -> i32,
        pt_wfd_poll: unsafe extern "C" fn(u64, u32, *mut u8, u32, *mut u32) -> i32,
        pt_wfd_close: unsafe extern "C" fn(u64) -> i32,
    }
}

pub(crate) struct WfdDll {
    exports: WfdExports,
    _library: Arc<Library>,
}

impl WfdDll {
    fn load(library: Arc<Library>) -> Result<Self, Error> {
        let exports = WfdExports::load(&library)?;
        // SAFETY: this version export takes no arguments and has no side effects.
        let version = unsafe { (exports.pt_wfd_abi_version)() };
        if version != wire::ABI {
            return Err(Error::Native {
                operation: "check WFD DLL ABI",
                detail: format!("expected {:#x}, got {version:#x}", wire::ABI),
            });
        }
        Ok(Self {
            exports,
            _library: library,
        })
    }
}

pub(crate) struct Dll {
    radio: RadioExports,
    ble: Option<BleExports>,
    confirmed_ble_stop: Option<ConfirmedBleStop>,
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
            wfd,
            calls: Mutex::new(()),
            initialized: AtomicBool::new(false),
        })
    }

    pub(crate) fn wfd(&self) -> Arc<WfdDll> {
        self.wfd.clone()
    }

    pub(crate) fn initialize(&self) -> Result<(), Error> {
        let _lock = self.calls.lock().unwrap();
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
        let _lock = self.calls.lock().unwrap();
        // SAFETY: initialize succeeded and the library is still loaded during the probe.
        self.ble
            .as_ref()
            .is_some_and(|ble| unsafe { (ble.nl_ble_supported_v2)() == 1 })
    }

    fn last_error(&self, operation: &'static str) -> Error {
        let mut buffer = [0u8; 4096];
        // SAFETY: the native function only writes within the supplied capacity.
        let n = unsafe { (self.radio.nl_last_error)(buffer.as_mut_ptr().cast(), 4096) };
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
        let _lock = self.calls.lock().unwrap();
        if call() == 0 {
            Ok(())
        } else {
            Err(self.last_error(operation))
        }
    }

    pub(crate) fn lan(&self) -> Result<crate::LanInfo, Error> {
        let _lock = self.calls.lock().unwrap();
        let mut address = vec![0u8; 16_384];
        let mut ssid = [0u8; 32];
        // SAFETY: output buffers remain writable for their stated capacities.
        let result = unsafe {
            (self.radio.nl_lan_info)(address.as_mut_ptr().cast(), 16_384, ssid.as_mut_ptr(), 32)
        };
        let name = usize::try_from(result)
            .ok()
            .and_then(|len| ssid.get(..len))
            .ok_or_else(|| self.last_error("query Windows LAN"))?;
        let addresses = terminated(&address)?
            .split(',')
            .map(str::parse)
            .collect::<Result<_, _>>()
            .map_err(|_| malformed_output("query Windows LAN"))?;
        Ok(crate::LanInfo {
            addresses,
            ssid: name.to_vec(),
        })
    }

    pub(crate) fn transform(&self, input: &[u8], protect: bool) -> Result<Vec<u8>, Error> {
        let operation = if protect {
            "DPAPI protect"
        } else {
            "DPAPI unprotect"
        };
        let len = length(input.len())?;
        let transform = if protect {
            self.radio.nl_protect
        } else {
            self.radio.nl_unprotect
        };
        let _lock = self.calls.lock().unwrap();
        let mut output = vec![0; 4096];
        loop {
            // SAFETY: input/output are independent buffers, each valid for its stated
            // length. DPAPI does not retain either pointer.
            let result = unsafe {
                transform(
                    input.as_ptr(),
                    len,
                    output.as_mut_ptr(),
                    length(output.len())?,
                )
            };
            if let Ok(written) = usize::try_from(result) {
                if written > output.len() {
                    crate::wipe(&mut output);
                    return Err(malformed_output(operation));
                }
                output.truncate(written);
                return Ok(output);
            }
            let needed = usize::try_from(result.unsigned_abs()).expect("Windows usize fits u32");
            if needed <= output.len() {
                crate::wipe(&mut output);
                return Err(self.last_error(operation));
            }
            if needed > 1024 * 1024 {
                return Err(Error::Native {
                    operation,
                    detail: "DPAPI output exceeds 1 MiB".into(),
                });
            }
            output.resize(needed, 0);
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
    fn ble_exports(&self) -> Result<&BleExports, Error> {
        self.ble.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Windows BLE requires a bridge with BLE v2 exports",
            )
            .into()
        })
    }
}

impl RadioApi for Dll {
    fn supports_confirmed_stop(&self) -> bool {
        self.ble.is_some() && self.confirmed_ble_stop.is_some()
    }

    fn start(&self, hint: &[u8]) -> Result<BleStartState, Error> {
        let ble = self.ble_exports()?;
        let len = length(hint.len())?;
        let _lock = self.calls.lock().unwrap();
        // SAFETY: the native bridge copies the hint during this call.
        match unsafe { (ble.nl_ble_start_v2)(hint.as_ptr(), len) } {
            0 => Ok(BleStartState::Ready),
            1 => Ok(BleStartState::ReadyWithoutHint),
            _ => Err(self.last_error("start Windows BLE")),
        }
    }

    fn stop(&self) -> Result<(), Error> {
        let _lock = self.calls.lock().unwrap();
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
        match result {
            0 => Ok(None),
            1 => {
                let len = usize::try_from(used)
                    .ok()
                    .filter(|len| *len <= payload.len())
                    .ok_or_else(|| malformed_output("poll Windows BLE"))?;
                Ok(Some(BlePoll {
                    kind,
                    link: BleLinkId(link),
                    len,
                }))
            }
            _ => Err(malformed_output("poll Windows BLE")),
        }
    }
}

impl WfdApi for WfdDll {
    fn open(&self, guid: &[u8; 16]) -> Result<u64, Error> {
        let mut context = 0;
        // SAFETY: guid contains exactly 16 bytes, and context points to writable u64 storage.
        let result =
            unsafe { (self.exports.pt_wfd_open)(wire::ABI, guid.as_ptr(), &raw mut context) };
        status("open WFD context", result)?;
        if !(1..=wire::MAX_ID).contains(&context) {
            return Err(malformed_output("open WFD context"));
        }
        Ok(context)
    }

    fn submit(&self, context: u64, bytes: &[u8]) -> Result<(), Error> {
        let len = u32::try_from(bytes.len()).map_err(|_| malformed_output("submit WFD frame"))?;
        // SAFETY: the context token is numeric, and the DLL copies bytes before returning.
        status("submit WFD frame", unsafe {
            (self.exports.pt_wfd_submit)(context, bytes.as_ptr(), len)
        })
    }

    fn poll(&self, context: u64, timeout: u32) -> Result<Option<Vec<u8>>, Error> {
        let mut bytes = vec![0u8; wire::LIMIT];
        let mut used = 0;
        // SAFETY: bytes is writable for the frame limit, and used is writable u32 storage.
        let result = unsafe {
            (self.exports.pt_wfd_poll)(
                context,
                timeout,
                bytes.as_mut_ptr(),
                u32::try_from(wire::LIMIT).expect("frame limit"),
                &raw mut used,
            )
        };
        if result == 6 {
            return Ok(None);
        }
        status("poll WFD frame", result)?;
        let used = usize::try_from(used).expect("Windows usize fits u32");
        if !(wire::HEADER..=wire::LIMIT).contains(&used) {
            return Err(malformed_output("poll WFD frame"));
        }
        bytes.truncate(used);
        Ok(Some(bytes))
    }

    fn close(&self, context: u64) -> Result<(), Error> {
        // SAFETY: context is a numeric handle, and native close synchronizes with poll.
        let result = unsafe { (self.exports.pt_wfd_close)(context) };
        if result == 11 {
            Ok(())
        } else {
            status("close WFD context", result)
        }
    }
}

fn status(operation: &'static str, result: i32) -> Result<(), Error> {
    if result == 0 {
        Ok(())
    } else if let Ok(code) = u32::try_from(result) {
        Err(Error::status(operation, code))
    } else {
        Err(malformed_output(operation))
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

fn terminated(bytes: &[u8]) -> Result<&str, Error> {
    let nul = bytes
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| malformed_output("read native string"))?;
    str::from_utf8(&bytes[..nul]).map_err(|_| malformed_output("read native string"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_previous_wfd_minor_while_loading_dll() {
        let Some(path) = std::env::var_os("PEER_WINDOWS_OLD_WFD_DLL_TEST") else {
            return;
        };
        let error = Dll::load(Path::new(&path), false)
            .err()
            .expect("old DLL must fail to load");
        assert_eq!(
            error,
            Error::Native {
                operation: "check WFD DLL ABI",
                detail: "expected 0x10001, got 0x10000".into(),
            }
        );
    }

    #[test]
    fn load_real_dll_and_round_trip_dpapi() {
        let Some(path) = std::env::var_os("PEER_WINDOWS_DLL_TEST") else {
            return;
        };
        let dll = Dll::load(Path::new(&path), false).unwrap();
        assert!(dll.supports_confirmed_stop());
        dll.initialize().unwrap();
        let value = vec![0x6d; 8192];
        let protected = dll.transform(&value, true).unwrap();
        assert_ne!(value, protected);
        assert_eq!(dll.transform(&protected, false).unwrap(), value);
        let invalid = dll.transform(b"invalid DPAPI blob", false).unwrap_err();
        assert!(invalid.to_string().contains("CryptUnprotectData"));
        assert_eq!(
            dll.wfd().open(&[0; 16]).unwrap_err(),
            Error::status("open WFD context", 26)
        );
    }

    #[test]
    fn legacy_ble_exports_load_for_diagnostics_but_lack_confirmed_stop() {
        let Some(path) = std::env::var_os("PEER_WINDOWS_LEGACY_BLE_DLL_TEST") else {
            return;
        };
        let dll = Dll::load(Path::new(&path), false).unwrap();
        assert!(dll.ble_exports().is_ok());
        assert!(!dll.supports_confirmed_stop());
        dll.stop().unwrap();
        assert!(Dll::load(Path::new(&path), true).is_err());
    }

    #[test]
    fn exercise_c_abi_against_native_wfd_test_backend() {
        use crate::{
            session::Session,
            wire::{Fields, Kind, Tag},
        };
        let Some(path) = std::env::var_os("PEER_WINDOWS_WFD_FAKE_TEST") else {
            return;
        };
        let library = Arc::new(Library::open(Path::new(&path)).unwrap());
        let api = Arc::new(WfdDll::load(library).unwrap());
        let guid = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0xba,
        ];
        let session = Session::open(api, &guid).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let check = || {
            if std::time::Instant::now() < deadline {
                Ok(())
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "WFD test deadline",
                ))
            }
        };
        let caps = session.control(Kind::Query, 3, &check).unwrap();
        assert_eq!(caps.event.number(Tag::Modes), Ok(3));
        session.recover(3, &check).unwrap();
        let fields = Fields::from([
            (Tag::Consent, vec![1]),
            (Tag::Remaining, 1500u32.to_le_bytes().to_vec()),
        ]);
        let up = session
            .request(Kind::StartAp, 3, fields, &check, |_, _| unreachable!())
            .unwrap();
        assert_eq!(up.event.get(Tag::Ssid), Ok(b"s".as_slice()));
        let token = up.lease.unwrap();
        token.close().unwrap();
        assert!(token.loss.is_lost());
        session.recover(4, &check).unwrap();
    }
}
