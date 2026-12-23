//! Only the local inbox is a destination. No remote path is ever joined before validation.
use super::{Config, Offer, book, wire::Result};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tempfile::NamedTempFile;

#[derive(Clone, Default)]
pub(crate) struct Commit(Arc<Mutex<Phase>>);
#[derive(Clone, Default)]
enum Phase {
    #[default]
    Pending,
    Cancelled,
    Saved(PathBuf),
}
impl Commit {
    pub fn cancel(&self) -> Option<PathBuf> {
        let mut phase = self.0.lock().unwrap();
        if let Phase::Saved(p) = &*phase {
            return Some(p.clone());
        }
        *phase = Phase::Cancelled;
        None
    }
    pub fn check(&self) -> Result<()> {
        if matches!(*self.0.lock().unwrap(), Phase::Cancelled) {
            Err("cancelled")
        } else {
            Ok(())
        }
    }
}

fn plain(path: &Path) -> Result<()> {
    for p in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match p.symlink_metadata() {
            Ok(m) => {
                if m.is_symlink() {
                    return Err("unsafe_name");
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if m.file_attributes() & 0x400 != 0 {
                        return Err("unsafe_name");
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => return Err("io"),
        }
    }
    Ok(())
}

pub fn source(path: &Path) -> Result<(String, File)> {
    plain(path)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("unsafe_name")?;
    book::safe_name(name, false)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x00200000).share_mode(1);
    }
    let file = options.open(path).map_err(|_| "io")?;
    if !file.metadata().map_err(|_| "io")?.is_file() {
        return Err("unsafe_name");
    }
    Ok((name.to_owned(), file))
}

#[cfg(unix)]
fn available(path: &Path) -> Result<u64> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| "io")?;
    let mut stats = std::mem::MaybeUninit::uninit();
    // SAFETY: the path is NUL terminated and the result is read only after a successful call.
    let s = unsafe {
        if libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) != 0 {
            return Err("io");
        }
        stats.assume_init()
    };
    Ok((s.f_bavail as u128 * s.f_frsize as u128).min(u64::MAX as u128) as u64)
}
#[cfg(windows)]
fn available(path: &Path) -> Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut size = 0;
    // SAFETY: wide is NUL terminated and the two unused output pointers are optional.
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut size,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok != 0 { Ok(size) } else { Err("io") }
}

pub(crate) fn stage(c: &Config, offer: &Offer) -> Result<NamedTempFile> {
    plain(&c.inbox)?;
    fs::create_dir_all(&c.inbox).map_err(|_| "io")?;
    plain(&c.inbox)?;
    #[cfg(unix)]
    if c.kindle {
        use std::os::unix::fs::MetadataExt;
        let parent = c.inbox.parent().ok_or("io")?;
        if parent.metadata().map_err(|_| "io")?.dev() != c.inbox.metadata().map_err(|_| "io")?.dev()
        {
            return Err("unsafe_name");
        }
    }
    let space = offer
        .size
        .checked_mul(if c.kindle { 2 } else { 1 })
        .and_then(|n| n.checked_add(8 * 1024 * 1024))
        .ok_or("no_space")?;
    if available(&c.inbox)? < space {
        return Err("no_space");
    }
    tempfile::Builder::new()
        .prefix(".peer-")
        .rand_bytes(16)
        .suffix(".part")
        .tempfile_in(&c.inbox)
        .map_err(|_| "io")
}

pub(crate) fn publish(
    mut tmp: NamedTempFile,
    c: &Config,
    offer: &Offer,
    commit: &Commit,
) -> Result<PathBuf> {
    commit.check()?;
    let verified = book::validate_for(&offer.name, tmp.as_file_mut(), c.kindle_route())?;
    if verified.size != offer.size {
        return Err("length");
    }
    if verified.sha256 != offer.sha256 {
        return Err("hash");
    }
    tmp.as_file().sync_all().map_err(|_| "io")?;
    let name = book::canonical(&offer.name, c.kindle_route())?;
    let (stem, ext) = name.split_at(name.rfind('.').unwrap_or(name.len()));
    plain(&c.inbox)?;
    for i in 0..10000 {
        commit.check()?;
        let candidate = if i == 0 {
            name.clone()
        } else {
            format!("{stem} ({i}){ext}")
        };
        book::safe_name(&candidate, c.kindle_route())?;
        let dest = c.inbox.join(candidate);
        if c.kindle {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o644).custom_flags(libc::O_NOFOLLOW);
            }
            let mut out = match options.open(&dest) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                _ => return Err("io"),
            };
            let copied = (|| {
                let mut buf = vec![0; book::CHUNK];
                let mut hash = Sha256::new();
                let mut size = 0;
                loop {
                    commit.check()?;
                    let n = tmp.read(&mut buf).map_err(|_| "io")?;
                    if n == 0 {
                        break;
                    }
                    size += n as u64;
                    if size > offer.size {
                        return Err("length");
                    }
                    out.write_all(&buf[..n]).map_err(|_| "io")?;
                    hash.update(&buf[..n]);
                }
                if size != offer.size || hex::encode(hash.finalize()) != offer.sha256 {
                    return Err("hash");
                }
                out.sync_all().map_err(|_| "io")?;
                #[cfg(unix)]
                {
                    use std::os::fd::IntoRawFd;
                    // SAFETY: consume the owned descriptor exactly once, including on close failure.
                    if unsafe { libc::close(out.into_raw_fd()) } != 0 {
                        return Err("io");
                    }
                }
                #[cfg(windows)]
                drop(out);
                let mut phase = commit.0.lock().unwrap();
                if matches!(*phase, Phase::Cancelled) {
                    return Err("cancelled");
                }
                *phase = Phase::Saved(dest.clone());
                Ok(())
            })();
            if let Err(e) = copied {
                let _ = fs::remove_file(&dest);
                return Err(e);
            }
            // Dropping the owned temporary file unlinks only its private .part.
            drop(tmp);
            return Ok(dest);
        }
        let mut phase = commit.0.lock().unwrap();
        if matches!(*phase, Phase::Cancelled) {
            return Err("cancelled");
        }
        match tmp.persist_noclobber(&dest) {
            Ok(_) => {
                *phase = Phase::Saved(dest.clone());
                return Ok(dest);
            }
            Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => tmp = e.file,
            Err(_) => return Err("io"),
        }
    }
    Err("conflict")
}
