use peer_platform::KeyProtection;
use std::{
    ffi::{OsString, c_void},
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    mem::{MaybeUninit, size_of},
    os::windows::{
        ffi::{OsStrExt as _, OsStringExt as _},
        fs::{MetadataExt as _, OpenOptionsExt as _},
        io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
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
        CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
        READ_CONTROL,
    },
    System::{
        Com::CoTaskMemFree,
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
    UI::Shell::{FOLDERID_Downloads, SHGetKnownFolderPath},
};
use zeroize::Zeroizing;

const MAX_BLOB: u64 = 256 * 1024;
const PENDING: &str = "pending-wlan.bin";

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
            size_of::<UserBuffer>() as u32,
            &raw mut written,
        ) == 0
            || ConvertSidToStringSidW((*buffer.as_ptr()).user.User.Sid, &raw mut text.0) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    wide_owned(text.0)
}

fn private_descriptor() -> io::Result<Local> {
    let user = owner_sid()?;
    let user = user.to_string_lossy();
    let sddl = format!("O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)");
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

fn verify_directory(directory: &File, expected: &Local) -> io::Result<()> {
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
        GetSecurityInfo(
            directory.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            &raw mut acl,
            null_mut(),
            &raw mut actual.0,
        ) == 0
            && GetSecurityDescriptorControl(actual.0, &raw mut control, &raw mut revision) != 0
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

fn pin(path: &Path, access: u32) -> io::Result<File> {
    open_checked(
        path,
        OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | access)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE),
        true,
    )
}

fn create_private(path: &Path, descriptor: &Local) -> io::Result<File> {
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: wide is NUL-terminated and attrs borrows the live descriptor.
    if unsafe { CreateDirectoryW(wide.as_ptr(), &raw const attrs) } == 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    let guard = pin(path, READ_CONTROL)?;
    verify_directory(&guard, descriptor)?;
    Ok(guard)
}

pub struct State {
    root: PathBuf,
    _guards: Vec<File>,
    _lock: File,
}

impl State {
    pub fn open(override_path: Option<PathBuf>) -> io::Result<Self> {
        let root = match override_path {
            Some(path) => path,
            None => PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or_else(denied)?)
                .join("PeerConnectionDemo"),
        };
        let root = std::path::absolute(root)?;
        let mut components = root.components();
        if !matches!(components.next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
            || components.any(|component| match component {
                Component::ParentDir => true,
                Component::Normal(name) => {
                    let bytes = name.as_encoded_bytes();
                    bytes.iter().any(|byte| matches!(byte, b':' | 0))
                        || matches!(bytes.last(), Some(b' ' | b'.'))
                }
                _ => false,
            })
        {
            return Err(denied());
        }
        let descriptor = private_descriptor()?;
        let parent = root.parent().ok_or_else(denied)?;
        let parents: Vec<_> = parent.ancestors().filter(|a| a.has_root()).collect();
        let mut guards = Vec::new();
        for ancestor in parents.into_iter().rev() {
            match pin(ancestor, 0) {
                Ok(guard) => guards.push(guard),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(ancestor)?;
                    guards.push(pin(ancestor, 0)?);
                }
                Err(error) => return Err(error),
            }
        }
        guards.push(create_private(&root, &descriptor)?);
        let lock = open_checked(
            &root.join("peer-demo.lock"),
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0),
            false,
        )?;
        guards.push(create_private(&root.join("runtime"), &descriptor)?);
        Ok(Self {
            root,
            _guards: guards,
            _lock: lock,
        })
    }

    pub fn inbox(&self) -> io::Result<PathBuf> {
        let path = self.root.join("mercury-inbox.json");
        match fs::read(path) {
            Ok(bytes) => {
                let inbox: PathBuf = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
                if !inbox.is_absolute() {
                    return Err(denied());
                }
                pin(&inbox, 0)?;
                Ok(inbox)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => downloads(),
            Err(error) => Err(error),
        }
    }
    pub fn set_inbox(&self, inbox: &Path) -> io::Result<()> {
        if !inbox.is_absolute() {
            return Err(denied());
        }
        pin(inbox, 0)?;
        let mut temp = tempfile::NamedTempFile::new_in(&self.root)?;
        serde_json::to_writer(&mut temp, inbox).map_err(io::Error::other)?;
        temp.as_file().sync_all()?;
        temp.persist(self.root.join("mercury-inbox.json"))
            .map_err(|e| e.error)?;
        Ok(())
    }
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn runtime(&self) -> PathBuf {
        self.root.join("runtime")
    }

    pub fn pending(&self, platform: &impl KeyProtection) -> io::Result<Option<[u8; 16]>> {
        let file = match open_checked(
            &self.root.join(PENDING),
            OpenOptions::new().read(true),
            false,
        ) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.take(MAX_BLOB + 1).read_to_end(&mut bytes)?;
        let plain = Zeroizing::new(platform.unprotect(bounded(&bytes)?)?);
        serde_json::from_slice(&plain)
            .map(Some)
            .map_err(io::Error::other)
    }

    pub fn pending_begin(
        &self,
        platform: &impl KeyProtection,
        adapter: [u8; 16],
    ) -> io::Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(&adapter).map_err(io::Error::other)?);
        let encrypted = platform.protect(&plain)?;
        let blob = bounded(&encrypted)?;
        let mut temp = tempfile::NamedTempFile::new_in(&self.root)?;
        temp.write_all(blob)?;
        temp.as_file().sync_all()?;
        temp.persist(self.root.join(PENDING))
            .map_err(|error| error.error)?;
        Ok(())
    }

    pub fn pending_clear(
        &self,
        platform: &impl KeyProtection,
        adapter: [u8; 16],
    ) -> io::Result<()> {
        if self.pending(platform)? == Some(adapter) {
            fs::remove_file(self.root.join(PENDING))?;
        }
        Ok(())
    }
}

fn bounded(blob: &[u8]) -> io::Result<&[u8]> {
    if blob.len() as u64 > MAX_BLOB {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private data is too large",
        ));
    }
    Ok(blob)
}

fn open_checked(path: &Path, options: &mut OpenOptions, directory: bool) -> io::Result<File> {
    let flags = if directory {
        FILE_FLAG_BACKUP_SEMANTICS
    } else {
        0
    };
    let file = options
        .custom_flags(flags | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    let valid_type = if directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    };
    if !valid_type || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(denied());
    }
    Ok(file)
}

pub fn downloads() -> io::Result<PathBuf> {
    let mut raw = null_mut();
    // SAFETY: the Downloads folder ID is static and raw receives one COM-allocated UTF-16 string.
    let result = unsafe { SHGetKnownFolderPath(&FOLDERID_Downloads, 0, null_mut(), &raw mut raw) };
    let folder = if result < 0 {
        Err(io::Error::other("Downloads known folder is unavailable"))
    } else {
        wide_owned(raw)
    };
    // SAFETY: raw is null or a pointer owned by this call from the COM allocator.
    unsafe { CoTaskMemFree(raw.cast()) };
    let inbox = PathBuf::from(folder?).join("PeerDemo");
    fs::create_dir_all(&inbox)?;
    pin(&inbox, 0)?;
    Ok(inbox)
}

pub const WINDOWS_DLL: &str = "peer_connection_windows.dll";

pub fn dll_path() -> io::Result<PathBuf> {
    let executable = std::env::current_exe()?;
    let path = executable.parent().ok_or_else(denied)?.join(WINDOWS_DLL);
    open_checked(&path, OpenOptions::new().read(true), false)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_directory_preference_survives_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("state");
        let inbox = temp.path().join("inbox");
        fs::create_dir(&inbox).unwrap();
        let state = State::open(Some(root.clone())).unwrap();
        state.set_inbox(&inbox).unwrap();
        assert_eq!(state.inbox().unwrap(), inbox);
        drop(state);
        let state = State::open(Some(root)).unwrap();
        assert_eq!(state.inbox().unwrap(), inbox);
        assert!(state.set_inbox(Path::new("relative")).is_err());
    }

    #[test]
    fn private_state_is_created_reopened_and_has_one_writer() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("state");
        let state = State::open(Some(path.clone())).unwrap();
        assert!(state.runtime().is_dir());
        assert!(State::open(Some(path.clone())).is_err());
        drop(state);
        assert!(State::open(Some(path)).is_ok());
    }
}
