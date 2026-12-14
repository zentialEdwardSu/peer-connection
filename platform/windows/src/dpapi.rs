use peer_platform::KeyProtection;
use std::{
    io,
    ptr::{null, null_mut},
    slice,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
};

/// Protects data for the current Windows user through DPAPI.
pub struct WindowsKeyProtection;

impl KeyProtection for WindowsKeyProtection {
    fn protect(&self, input: &[u8]) -> io::Result<Vec<u8>> {
        transform(input, true)
    }

    fn unprotect(&self, input: &[u8]) -> io::Result<Vec<u8>> {
        transform(input, false)
    }
}

struct Output {
    blob: CRYPT_INTEGER_BLOB,
    plaintext: bool,
}

impl Drop for Output {
    fn drop(&mut self) {
        if self.blob.pbData.is_null() {
            return;
        }
        // SAFETY: DPAPI owns the allocation until this guard frees it with LocalFree.
        unsafe {
            if self.plaintext {
                crate::wipe(slice::from_raw_parts_mut(
                    self.blob.pbData,
                    self.blob.cbData as usize,
                ));
            }
            LocalFree(self.blob.pbData.cast());
        }
    }
}

fn transform(input: &[u8], protect: bool) -> io::Result<Vec<u8>> {
    let source = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(input.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DPAPI input is too large"))?,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut blob = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the source points to input for the duration of the call. DPAPI reads the
    // source, writes the output blob in place, and accepts null for these optional inputs.
    let result = unsafe {
        if protect {
            CryptProtectData(
                &raw const source,
                windows_sys::w!("Peer transport data"),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut blob,
            )
        } else {
            CryptUnprotectData(
                &raw const source,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut blob,
            )
        }
    };
    if result == 0 {
        let operation = if protect {
            "CryptProtectData"
        } else {
            "CryptUnprotectData"
        };
        return Err(io::Error::other(format!(
            "{operation}: {}",
            io::Error::last_os_error()
        )));
    }
    let output = Output {
        blob,
        plaintext: !protect,
    };
    match output.blob.cbData as usize {
        0 => Ok(Vec::new()),
        len if len <= 1024 * 1024 && !output.blob.pbData.is_null() => {
            // SAFETY: on success, DPAPI returns cbData initialized bytes owned by output.
            Ok(unsafe { slice::from_raw_parts(output.blob.pbData, len) }.to_vec())
        }
        _ => Err(io::Error::other("Invalid or oversized DPAPI output")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_dpapi_without_loading_a_bridge() {
        let value = vec![0x6d; 8192];
        for input in [b"".as_slice(), &value] {
            let protected = WindowsKeyProtection.protect(input).unwrap();
            assert_ne!(input, protected);
            assert_eq!(WindowsKeyProtection.unprotect(&protected).unwrap(), input);
        }
        let error = WindowsKeyProtection
            .unprotect(b"invalid DPAPI blob")
            .unwrap_err();
        assert!(error.to_string().contains("CryptUnprotectData"));
    }
}
