//! Explicit desktop consent for an OS Classic numeric comparison.
//! Registration is opt-in and never changes the radio's discoverability.

use peer_platform::bluetooth::BluetoothAddress;
use std::{
    ffi::c_void,
    io,
    mem::size_of,
    ptr::{null, null_mut, without_provenance},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Devices::Bluetooth::{
        BLUETOOTH_ADDRESS, BLUETOOTH_ADDRESS_0, BLUETOOTH_AUTHENTICATE_RESPONSE,
        BLUETOOTH_AUTHENTICATE_RESPONSE_0, BLUETOOTH_AUTHENTICATION_CALLBACK_PARAMS,
        BLUETOOTH_AUTHENTICATION_METHOD_NUMERIC_COMPARISON, BLUETOOTH_DEVICE_INFO,
        BLUETOOTH_NUMERIC_COMPARISON_INFO, BluetoothRegisterForAuthenticationEx,
        BluetoothSendAuthenticationResponseEx, BluetoothUnregisterAuthentication,
    },
    UI::WindowsAndMessaging::{
        IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO, MessageBoxW,
    },
};

struct Pending {
    token: usize,
    expires: Instant,
    prompted: bool,
}

impl Pending {
    fn matches(&self, token: usize) -> bool {
        self.token == token && Instant::now() < self.expires
    }
}

static DIALOG: Mutex<Option<Pending>> = Mutex::new(None);
static NEXT: AtomicUsize = AtomicUsize::new(1);

/// Scoped, one-use native confirmation dialog for an interactive Windows app.
///
/// Keep the guard only while awaiting the user's chosen first connection.
/// Pass a known Classic address when available. With `None`, Windows reports
/// requests from any device, so the user must compare the six digits on the
/// intended device. No legacy PIN, passkey, or unattended pairing is accepted.
/// This does not grant SDK trust, which is always authenticated separately.
#[must_use = "dropping the guard unregisters the pairing prompt"]
pub struct WindowsPairingDialog {
    handle: isize,
    token: usize,
}

impl WindowsPairingDialog {
    /// Allow a single interactive numeric comparison for up to two minutes.
    ///
    /// # Errors
    /// Fails if the process has another active prompt or registration fails.
    pub fn register(address: Option<BluetoothAddress>, lifetime: Duration) -> io::Result<Self> {
        if lifetime.is_zero() || lifetime > Duration::from_secs(120) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let size = u32::try_from(size_of::<BLUETOOTH_DEVICE_INFO>()).map_err(io::Error::other)?;
        let filter = address.map(|address| {
            let mut bytes = [0; 8];
            bytes[2..].copy_from_slice(&address.bytes());
            BLUETOOTH_DEVICE_INFO {
                dwSize: size,
                Address: BLUETOOTH_ADDRESS {
                    Anonymous: BLUETOOTH_ADDRESS_0 {
                        ullLong: u64::from_be_bytes(bytes),
                    },
                },
                ..Default::default()
            }
        });
        let token = NEXT.fetch_add(1, Ordering::Relaxed);
        {
            let mut lock = DIALOG
                .lock()
                .map_err(|_| io::Error::other("pairing state unavailable"))?;
            if lock.is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            *lock = Some(Pending {
                token,
                expires: Instant::now() + lifetime,
                prompted: false,
            });
        }
        let mut handle = 0;
        // SAFETY: Windows copies the optional address filter during registration.
        // The opaque context is a generation number, never a dereferenced pointer.
        let status = unsafe {
            BluetoothRegisterForAuthenticationEx(
                filter.as_ref().map_or(null(), std::ptr::from_ref),
                &raw mut handle,
                Some(on_pairing),
                without_provenance(token),
            )
        };
        if status != 0 {
            clear(token);
            return Err(io::Error::from_raw_os_error(status.cast_signed()));
        }
        Ok(Self { handle, token })
    }
}

fn clear(token: usize) {
    if let Ok(mut lock) = DIALOG.lock()
        && lock.as_ref().is_some_and(|state| state.token == token)
    {
        *lock = None;
    }
}

impl Drop for WindowsPairingDialog {
    fn drop(&mut self) {
        clear(self.token);
        // SAFETY: only owns the handle after a successful registration.
        unsafe { BluetoothUnregisterAuthentication(self.handle) };
    }
}

unsafe extern "system" fn on_pairing(
    context: *const c_void,
    params: *const BLUETOOTH_AUTHENTICATION_CALLBACK_PARAMS,
) -> i32 {
    if params.is_null() {
        return 0;
    }
    // SAFETY: the OS supplies this structure for the duration of the callback.
    let data = unsafe { &*params };
    let _ = std::panic::catch_unwind(|| respond(context.addr(), data));
    0
}

fn respond(token: usize, params: &BLUETOOTH_AUTHENTICATION_CALLBACK_PARAMS) {
    if params.authenticationMethod != BLUETOOTH_AUTHENTICATION_METHOD_NUMERIC_COMPARISON {
        return;
    }
    // SAFETY: the checked method selects the numeric comparison union member.
    let code = unsafe { params.Anonymous.Numeric_Value };
    if code > 999_999 {
        return;
    }
    {
        let Ok(mut lock) = DIALOG.lock() else { return };
        let Some(state) = lock.as_mut() else { return };
        if !state.matches(token) || state.prompted {
            return;
        }
        state.prompted = true;
    }
    let question: Vec<u16> = format!(
        "请核对正在连接的手机是否也显示以下蓝牙配对数字。\n\n{code:06}\n\n只有两端数字一致时才选择“是”。如果没有发起配对，请选择“否”。\0"
    ).encode_utf16().collect();
    // SAFETY: both strings are null-terminated and remain live for the dialog.
    // Reject is the default. No response can be sent without a user action.
    let choice = unsafe {
        MessageBoxW(
            null_mut(),
            question.as_ptr(),
            windows_sys::core::w!("Peer Connection · 蓝牙配对"),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION | MB_SETFOREGROUND | MB_TOPMOST,
        )
    };
    if !DIALOG
        .lock()
        .is_ok_and(|state| state.as_ref().is_some_and(|s| s.matches(token)))
    {
        return;
    }
    let answer = BLUETOOTH_AUTHENTICATE_RESPONSE {
        bthAddressRemote: params.deviceInfo.Address,
        authMethod: params.authenticationMethod,
        Anonymous: BLUETOOTH_AUTHENTICATE_RESPONSE_0 {
            numericCompInfo: BLUETOOTH_NUMERIC_COMPARISON_INFO { NumericValue: code },
        },
        negativeResponse: u8::from(choice != IDYES),
    };
    // SAFETY: this responds only to the pending numeric comparison received
    // above, with a matching address and method. Windows selects its radio.
    unsafe { BluetoothSendAuthenticationResponseEx(null_mut(), &raw const answer) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_or_superseded_dialog_cannot_consent() {
        let mut state = Pending {
            token: 7,
            expires: Instant::now() + Duration::from_secs(2),
            prompted: true,
        };
        assert!(!state.matches(8));
        assert!(state.matches(7));
        state.expires = Instant::now();
        assert!(!state.matches(7));
        assert!(WindowsPairingDialog::register(None, Duration::ZERO).is_err());
    }
}
