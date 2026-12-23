use std::{
    fs::{self, File, OpenOptions},
    io,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf, Prefix},
};

use crate::wire;

const OPEN_DIRECTORY: u32 = 0x0200_0000;
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const REPARSE_POINT: u32 = 0x0400;
const LIST_DIRECTORY_AND_READ_ATTRIBUTES: u32 = 0x0081;
const SHARE_READ_WRITE: u32 = 0x0003;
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

fn pin(path: &Path, verify: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .access_mode(LIST_DIRECTORY_AND_READ_ATTRIBUTES | if verify { 0x0002_0000 } else { 0 })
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
        directories.push(pin(ancestor, path == ancestor)?);
    }
    Ok(directories)
}

pub(super) fn ensure_private_dir(path: &Path) -> io::Result<DirectoryGuard> {
    let parent = path
        .parent()
        .ok_or_else(|| wire::invalid("IPC directory has no parent"))?;
    let mut guard = guard(parent)?;
    peer_windows_private::create_directory(path)?;
    guard.push(pin(path, true)?);
    // Recheck the pinned name. Never accept a directory exchanged during creation.
    peer_windows_private::verify(guard.last().ok_or_else(wire::denied)?, true)?;
    Ok(guard)
}

pub(super) fn verify_private_dir(path: &Path) -> io::Result<DirectoryGuard> {
    let guard = guard(path)?;
    peer_windows_private::verify(guard.last().ok_or_else(wire::denied)?, true)?;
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
    tempfile::Builder::new().make_in(parent, |path| peer_windows_private::write_new(path, data))
}

pub(super) fn open_lock(path: &Path) -> io::Result<File> {
    match peer_windows_private::write_new(path, &[]) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            reject_reparse(path)?;
        }
        Err(error) => return Err(error),
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(path)?;
    if file.metadata()?.file_attributes() & REPARSE_POINT != 0 {
        return Err(wire::denied());
    }
    peer_windows_private::verify(&file, false)?;
    Ok(file)
}

pub(super) fn open_credential(path: &Path) -> io::Result<File> {
    reject_reparse(path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(path)?;
    if file.metadata()?.file_attributes() & REPARSE_POINT != 0 {
        return Err(wire::denied());
    }
    peer_windows_private::verify(&file, false)?;
    Ok(file)
}

pub(super) fn check_private_output(parent: &Path) -> io::Result<()> {
    let _guard = guard(parent)?;
    private_tempfile(parent, &[])?.close()
}

pub(super) fn write_private_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| wire::invalid("IPC file has no parent"))?;
    let _guard = guard(parent)?;
    private_tempfile(parent, data)?
        .persist_noclobber(path)
        .map_err(|error| error.error)
}
