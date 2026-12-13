use crate::args::hex;
use peer_platform::KeyProtection;
use peer_platform_windows::WindowsPlatform;
use peer_runtime::PeerId;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    ffi::{OsString, c_void},
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    mem::size_of,
    os::windows::{
        ffi::{OsStrExt as _, OsStringExt as _},
        fs::{MetadataExt as _, OpenOptionsExt as _},
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr::null_mut,
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, LocalFree},
    Security::{
        ACE_HEADER, ACL,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetNamedSecurityInfoW, SE_FILE_OBJECT,
        },
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation,
        OWNER_SECURITY_INFORMATION, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    },
    System::{
        Com::CoTaskMemFree,
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
    UI::Shell::{FOLDERID_Downloads, SHGetKnownFolderPath},
};
use zeroize::Zeroizing;

const MAX_BLOB: u64 = 256 * 1024;

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "choose a private local state directory owned by this account",
    )
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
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

struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: this owns a LocalAlloc-backed resource returned by Windows, or a null pointer.
        unsafe { LocalFree(self.0) };
    }
}

struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: the handle was obtained from OpenProcessToken and is uniquely owned here.
        unsafe { CloseHandle(self.0) };
    }
}

fn owner_sid() -> io::Result<OsString> {
    let mut token = null_mut();
    // SAFETY: the pseudo handle refers to the current process and token receives one handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = Token(token);
    let mut len = 0;
    // SAFETY: the null buffer with length zero requests the required size.
    unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &raw mut len) };
    if len < u32::try_from(size_of::<TOKEN_USER>()).unwrap_or(u32::MAX) {
        return Err(denied());
    }
    let mut buf = vec![0usize; (len as usize).div_ceil(size_of::<usize>())];
    // SAFETY: buf is aligned and writable for len bytes until the SID has been copied.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr().cast(),
            len,
            &raw mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: success initialized a TOKEN_USER and its embedded SID within buf.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = null_mut();
    // SAFETY: sid is valid for the call and text is an out-pointer for a LocalAlloc string.
    if unsafe { ConvertSidToStringSidW(sid, &raw mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _owned = Local(text.cast());
    wide_owned(text)
}

fn private_descriptor() -> io::Result<Local> {
    let user = owner_sid()?;
    let sddl = format!(
        "O:{}D:P(A;OICI;FA;;;{})(A;OICI;FA;;;SY)",
        user.to_string_lossy(),
        user.to_string_lossy()
    );
    let sddl: Vec<_> = sddl.encode_utf16().chain([0]).collect();
    let mut descriptor = null_mut();
    // SAFETY: sddl is NUL terminated and descriptor receives a LocalAlloc security descriptor.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &raw mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(Local(descriptor))
}

fn verify_directory(path: &Path, expected: &Local) -> io::Result<()> {
    let mut owner = null_mut();
    let mut acl = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: the path is NUL terminated and each out-pointer is writable. The directory is pinned.
    let result = unsafe {
        GetNamedSecurityInfoW(
            wide(path).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            &raw mut acl,
            null_mut(),
            &raw mut descriptor,
        )
    };
    if result != 0 {
        return Err(denied());
    }
    let actual = Local(descriptor);
    let mut expected_owner = null_mut();
    let mut expected_acl = null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: both live descriptors and their writable out-parameters have the Windows layout.
    let valid = unsafe {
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
    };
    if valid && matching_acls(acl, expected_acl) {
        Ok(())
    } else {
        Err(denied())
    }
}

fn matching_acls(actual: *const ACL, expected: *const ACL) -> bool {
    if actual.is_null() || expected.is_null() {
        return false;
    }
    // SAFETY: the callers hold the live security descriptors which own these ACLs.
    unsafe {
        if (*actual).AceCount != (*expected).AceCount {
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

fn pin(path: &Path) -> io::Result<File> {
    let directory = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(denied());
    }
    Ok(directory)
}

fn create_private(path: &Path, descriptor: &Local) -> io::Result<File> {
    let attrs = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or_default(),
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: the NUL-terminated path and SECURITY_ATTRIBUTES remain valid throughout the call.
    if unsafe { CreateDirectoryW(wide(path).as_ptr(), &raw const attrs) } == 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    let guard = pin(path)?;
    verify_directory(path, descriptor)?;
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
            || root.parent().is_none()
            || components.any(|component| match component {
                Component::ParentDir => true,
                Component::Normal(name) => {
                    name.to_string_lossy().contains([':', '\0'])
                        || name.to_string_lossy().ends_with([' ', '.'])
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
            match pin(ancestor) {
                Ok(guard) => guards.push(guard),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(ancestor)?;
                    guards.push(pin(ancestor)?);
                }
                Err(error) => return Err(error),
            }
        }
        guards.push(create_private(&root, &descriptor)?);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(root.join("peer-demo.lock"))?;
        check_file(&lock)?;
        guards.push(create_private(&root.join("runtime"), &descriptor)?);
        Ok(Self {
            root,
            _guards: guards,
            _lock: lock,
        })
    }

    pub fn runtime(&self) -> PathBuf {
        self.root.join("runtime")
    }

    fn read<T: DeserializeOwned>(
        &self,
        platform: &WindowsPlatform,
        name: &str,
    ) -> io::Result<Option<T>> {
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.root.join(name));
        let file = match handle {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        check_file(&file)?;
        let mut bytes = Vec::new();
        file.take(MAX_BLOB + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BLOB {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "private data is too large",
            ));
        }
        let plain = Zeroizing::new(platform.unprotect(&bytes)?);
        serde_json::from_slice(&plain)
            .map(Some)
            .map_err(io::Error::other)
    }

    fn write<T: Serialize>(
        &self,
        platform: &WindowsPlatform,
        name: &str,
        value: &T,
    ) -> io::Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(value).map_err(io::Error::other)?);
        let encrypted = platform.protect(&plain)?;
        if encrypted.len() as u64 > MAX_BLOB {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "private data is too large",
            ));
        }
        let mut temp = tempfile::NamedTempFile::new_in(&self.root)?;
        temp.write_all(&encrypted)?;
        temp.as_file().sync_all()?;
        temp.persist(self.root.join(name))
            .map_err(|error| error.error)?;
        Ok(())
    }

    pub fn pending(&self, platform: &WindowsPlatform) -> io::Result<Option<[u8; 16]>> {
        self.read(platform, "pending-wlan.bin")
    }

    pub fn pending_begin(&self, platform: &WindowsPlatform, adapter: [u8; 16]) -> io::Result<()> {
        self.write(platform, "pending-wlan.bin", &adapter)
    }

    pub fn pending_clear(&self, platform: &WindowsPlatform, adapter: [u8; 16]) -> io::Result<()> {
        if self.pending(platform)? == Some(adapter) {
            fs::remove_file(self.root.join("pending-wlan.bin"))?;
        }
        Ok(())
    }

    pub fn book(&self, platform: &WindowsPlatform) -> io::Result<Book> {
        Ok(self.read(platform, "peers.bin")?.unwrap_or_default())
    }

    pub fn save_book(&self, platform: &WindowsPlatform, book: &Book) -> io::Result<()> {
        self.write(platform, "peers.bin", book)
    }

    pub fn receipt(&self, platform: &WindowsPlatform, peer: PeerId, path: &Path) -> io::Result<()> {
        let mut receipts: Vec<Receipt> = self.read(platform, "receipts.bin")?.unwrap_or_default();
        if receipts.len() >= 128 {
            receipts.drain(..receipts.len() - 127);
        }
        let name = path
            .file_name()
            .ok_or_else(denied)?
            .to_string_lossy()
            .into_owned();
        receipts.push(Receipt {
            from: hex(&peer),
            name,
            received: now(),
            size: fs::metadata(path)?.len(),
        });
        self.write(platform, "receipts.bin", &receipts)
    }
}

fn check_file(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(denied());
    }
    Ok(())
}

pub type Book = BTreeMap<String, PeerEntry>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PeerEntry {
    pub alias: Option<String>,
    pub platform: String,
    pub network: String,
    pub last_success: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    from: String,
    name: String,
    received: u64,
    size: u64,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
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
    let _directory = pin(&inbox)?;
    Ok(inbox)
}

pub fn dll_path() -> io::Result<PathBuf> {
    let executable = std::env::current_exe()?;
    let path = executable
        .parent()
        .ok_or_else(denied)?
        .join("notelink_windows.dll");
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)?;
    check_file(&file)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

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
