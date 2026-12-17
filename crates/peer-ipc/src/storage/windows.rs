use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Component, Path, PathBuf, Prefix},
    process::{Command, Stdio},
};

use crate::wire;

const OPEN_DIRECTORY: u32 = 0x0200_0000;
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const REPARSE_POINT: u32 = 0x0400;
const LIST_DIRECTORY_AND_READ_ATTRIBUTES: u32 = 0x0081;
const SHARE_READ_WRITE: u32 = 0x0003;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const ACL_HELPER: &str = include_str!("windows_acl.ps1");

// Open without FILE_SHARE_DELETE to pin the inspected directory names.
pub(super) type DirectoryGuard = Vec<File>;

pub(super) fn absolute(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let mut components = path.components();
    let local = matches!(components.next(), Some(Component::Prefix(prefix))
        if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)));
    if !local
        || components.any(|component| match component {
            Component::Normal(name) => {
                name.to_string_lossy().ends_with([' ', '.']) || name.to_string_lossy().contains(':')
            }
            Component::ParentDir => true,
            _ => false,
        })
    {
        return Err(wire::invalid("IPC path is not an unambiguous local path"));
    }
    Ok(path)
}

fn pin(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .access_mode(LIST_DIRECTORY_AND_READ_ATTRIBUTES)
        .custom_flags(OPEN_DIRECTORY | OPEN_REPARSE_POINT)
        .share_mode(SHARE_READ_WRITE)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & REPARSE_POINT != 0 {
        return Err(wire::denied());
    }
    Ok(file)
}

fn guard(path: &Path) -> io::Result<DirectoryGuard> {
    let ancestors = path.ancestors().collect::<Vec<_>>();
    let mut directories = Vec::with_capacity(ancestors.len());
    for ancestor in ancestors.into_iter().rev().filter(|item| item.has_root()) {
        directories.push(pin(ancestor)?);
    }
    Ok(directories)
}

fn acl(action: &str, path: &Path, data: Option<&[u8]>) -> io::Result<()> {
    let system_root = env::var_os("SystemRoot").ok_or_else(wire::denied)?;
    let helper = PathBuf::from(system_root).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    if !helper.is_absolute() {
        return Err(wire::denied());
    }

    let mut command = Command::new(helper);
    command
        .args([
            "-NoProfile",
            "-NoLogo",
            "-NonInteractive",
            "-Command",
            ACL_HELPER,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .env("PEER_IPC_ACL_ACTION", action)
        .env("PEER_IPC_ACL_PATH", path)
        .stdin(if data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = command.spawn()?;
    let written = if let Some(data) = data {
        let mut input = child.stdin.take().ok_or_else(wire::denied)?;
        input.write_all(data)
    } else {
        Ok(())
    };
    let status = child.wait()?;
    if status.code() == Some(3) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "private IPC file already exists",
        ));
    }
    if !status.success() {
        return Err(wire::denied());
    }
    written
}

pub(super) fn ensure_private_dir(path: &Path) -> io::Result<DirectoryGuard> {
    let parent = path
        .parent()
        .ok_or_else(|| wire::invalid("IPC directory has no parent"))?;
    let mut guard = guard(parent)?;
    acl("ensure-directory", path, None)?;
    guard.push(pin(path)?);
    // Recheck the pinned name. Never accept a directory exchanged during creation.
    acl("verify-directory", path, None)?;
    Ok(guard)
}

pub(super) fn verify_private_dir(path: &Path) -> io::Result<DirectoryGuard> {
    let guard = guard(path)?;
    acl("verify-directory", path, None)?;
    Ok(guard)
}

fn reject_reparse(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_attributes() & REPARSE_POINT != 0 {
        return Err(wire::denied());
    }
    Ok(())
}

// An elevated process may default to a group owner even inside a private
// directory. Set the user SID and protected DACL at creation for both files.
pub(super) fn private_tempfile(
    parent: &Path,
    data: &[u8],
) -> io::Result<tempfile::NamedTempFile<()>> {
    tempfile::Builder::new().make_in(parent, |path| acl("write-new", path, Some(data)))
}

pub(super) fn open_lock(path: &Path) -> io::Result<File> {
    match acl("write-new", path, Some(&[])) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            reject_reparse(path)?;
            acl("verify-file", path, None)?;
        }
        Err(error) => return Err(error),
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(path)
}

pub(super) fn open_credential(path: &Path) -> io::Result<File> {
    reject_reparse(path)?;
    acl("verify-file", path, None)?;
    OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(path)
}

pub(super) fn write_private_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| wire::invalid("IPC file has no parent"))?;
    let _guard = guard(parent)?;
    acl("write-new", path, Some(data))
}
