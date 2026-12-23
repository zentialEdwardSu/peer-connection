//! Isolate Windows descriptor ownership and creation-time ACLs from the safe IPC codec.
#![cfg(windows)]
use std::{
    ffi::{OsString, c_void},
    fs::File,
    io::{self, Write as _},
    mem::{MaybeUninit, size_of},
    os::windows::{
        ffi::{OsStrExt as _, OsStringExt as _},
        io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
    },
    path::Path,
    ptr::null_mut,
};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::{
    Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
    Security::{
        ACE_HEADER, ACL,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation,
        OWNER_SECURITY_INFORMATION, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateDirectoryW, CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL,
        FILE_DISPOSITION_INFO, FILE_SHARE_READ, FileDispositionInfo, SetFileInformationByHandle,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "choose a private local state directory owned by this account",
    )
}

fn wide_owned(pointer: *const u16) -> io::Result<OsString> {
    if pointer.is_null() {
        return Err(io::Error::other(
            "Windows did not return its requested value",
        ));
    }
    // SAFETY: both callers pass the live NUL-terminated strings returned by Windows APIs.
    let units = unsafe {
        let mut len = 0;
        while *pointer.add(len) != 0 {
            len += 1;
        }
        std::slice::from_raw_parts(pointer, len)
    };
    Ok(OsString::from_wide(units))
}

struct Local<T = c_void>(*mut T);

impl<T> Drop for Local<T> {
    fn drop(&mut self) {
        // SAFETY: this owns a LocalAlloc-backed resource returned by Windows, or a null pointer.
        unsafe { LocalFree(self.0.cast()) };
    }
}

fn owner_sid() -> io::Result<OsString> {
    #[repr(C)]
    struct UserBuffer {
        user: TOKEN_USER,
        sid: [u8; SECURITY_MAX_SID_SIZE as usize],
    }

    let mut token = null_mut();
    let mut buffer = MaybeUninit::<UserBuffer>::uninit();
    let mut written = 0;
    let mut text = Local(null_mut());
    // SAFETY: OpenProcessToken transfers an owned handle. The aligned buffer holds a
    // TOKEN_USER and a maximum-length SID, and we use its SID only on success.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(token);
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            u32::try_from(size_of::<UserBuffer>()).map_err(io::Error::other)?,
            &raw mut written,
        ) == 0
            || ConvertSidToStringSidW((*buffer.as_ptr()).user.User.Sid, &raw mut text.0) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    wide_owned(text.0)
}

fn private_descriptor(directory: bool) -> io::Result<Local> {
    let user = owner_sid()?;
    let user = user.to_string_lossy();
    let flags = if directory { "OICI" } else { "" };
    let sddl = format!("O:{user}D:P(A;{flags};FA;;;{user})");
    let sddl: Vec<_> = sddl.encode_utf16().chain([0]).collect();
    let mut descriptor = Local(null_mut());
    // SAFETY: sddl is NUL terminated and descriptor receives a LocalAlloc security descriptor.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor.0,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(descriptor)
}

/// Verify the owner and the entire protected DACL of an already pinned handle.
///
/// # Errors
/// Rejects mismatched or unreadable security information.
pub fn verify(directory: &File, is_directory: bool) -> io::Result<()> {
    let expected = private_descriptor(is_directory)?;
    let mut owner = null_mut();
    let mut acl = null_mut();
    let mut actual = Local(null_mut());
    let mut expected_owner = null_mut();
    let mut expected_acl = null_mut();
    let mut control = 0;
    let mut revision = 0;
    let mut present = 0;
    let mut defaulted = 0;
    // SAFETY: the file is pinned with READ_CONTROL. Both descriptors remain live
    // while their owner and ACL pointers are compared, and all out-pointers are writable.
    let valid = unsafe {
        let status = GetSecurityInfo(
            directory.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            &raw mut acl,
            null_mut(),
            &raw mut actual.0,
        );
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status.cast_signed()));
        }
        GetSecurityDescriptorControl(actual.0, &raw mut control, &raw mut revision) != 0
            && control & SE_DACL_PROTECTED != 0
            && GetSecurityDescriptorOwner(expected.0, &raw mut expected_owner, &raw mut defaulted)
                != 0
            && !owner.is_null()
            && !expected_owner.is_null()
            && EqualSid(owner, expected_owner) != 0
            && GetSecurityDescriptorDacl(
                expected.0,
                &raw mut present,
                &raw mut expected_acl,
                &raw mut defaulted,
            ) != 0
            && matching_acls(acl, expected_acl)
    };
    valid.then_some(()).ok_or_else(denied)
}

/// Both ACLs must be null or belong to live descriptors supplied by Windows.
unsafe fn matching_acls(actual: *const ACL, expected: *const ACL) -> bool {
    // SAFETY: neither pointer is dereferenced until the null checks pass.
    unsafe {
        if actual.is_null() || expected.is_null() || (*actual).AceCount != (*expected).AceCount {
            return false;
        }
        (0..u32::from((*actual).AceCount)).all(|index| {
            let mut item = null_mut();
            let mut reference = null_mut();
            if GetAce(actual, index, &raw mut item) == 0
                || GetAce(expected, index, &raw mut reference) == 0
            {
                return false;
            }
            let size = usize::from((*item.cast::<ACE_HEADER>()).AceSize);
            size == usize::from((*reference.cast::<ACE_HEADER>()).AceSize)
                && std::slice::from_raw_parts(item.cast::<u8>(), size)
                    == std::slice::from_raw_parts(reference.cast::<u8>(), size)
        })
    }
}

fn attributes(descriptor: &Local) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("Win32 attributes size"),
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    }
}

/// Create a user-only directory without ever modifying an existing one.
///
/// # Errors
/// Reports descriptor or filesystem failures. The caller must verify the pinned result.
pub fn create_directory(path: &Path) -> io::Result<()> {
    let descriptor = private_descriptor(true)?;
    let attrs = attributes(&descriptor);
    let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    if wide[..wide.len() - 1].contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: both the terminated path and descriptor live through CreateDirectoryW.
    if unsafe { CreateDirectoryW(wide.as_ptr(), &raw const attrs) } == 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    Ok(())
}

/// Atomically create a user-only file and sync its contents.
///
/// # Errors
/// Reports existing names and descriptor or write failures.
pub fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let descriptor = private_descriptor(false)?;
    let attrs = attributes(&descriptor);
    let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    if wide[..wide.len() - 1].contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: path and descriptor live through the call. CREATE_NEW never follows an existing entry.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE | DELETE,
            FILE_SHARE_READ,
            &raw const attrs,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned a unique, owned file handle.
    let mut file = unsafe { File::from_raw_handle(raw) };
    if let Err(error) = file.write_all(data).and_then(|()| file.sync_all()) {
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: mark only the still-open CREATE_NEW handle for deletion.
        // Reopening by path could instead delete a replacement.
        unsafe {
            SetFileInformationByHandle(
                raw,
                FileDispositionInfo,
                (&raw const info).cast(),
                u32::try_from(size_of::<FILE_DISPOSITION_INFO>()).unwrap_or_default(),
            );
        }
        return Err(error);
    }
    Ok(())
}

/// Create a local-only named pipe with the same owner and protected ACL.
///
/// # Errors
/// Reports name conflicts or descriptor and pipe creation failures.
pub fn pipe(name: &str, first: bool) -> io::Result<NamedPipeServer> {
    let descriptor = private_descriptor(false)?;
    let mut attrs = attributes(&descriptor);
    // SAFETY: attributes and their descriptor are live throughout synchronous creation.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, (&raw mut attrs).cast())
    }
}
