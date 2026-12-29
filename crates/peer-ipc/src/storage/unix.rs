use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use rustix::fs::OFlags;
use rustix::process::geteuid;

use crate::wire;

pub(super) struct DirectoryGuard;

pub(super) fn absolute(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    if path
        .components()
        .any(|part| part == std::path::Component::ParentDir)
    {
        return Err(wire::invalid("IPC path has a parent directory component"));
    }
    Ok(path)
}

fn validate_ancestors(root: &Path) -> io::Result<()> {
    let uid = geteuid().as_raw();
    let ancestors = root.ancestors().collect::<Vec<_>>();
    for path in ancestors.into_iter().rev() {
        let info = fs::symlink_metadata(path)?;
        let mode = info.mode();
        if !info.is_dir()
            || (info.uid() != 0 && info.uid() != uid)
            || (mode & 0o022 != 0 && mode & 0o1000 == 0)
        {
            return Err(wire::denied());
        }
    }
    Ok(())
}

pub(super) fn ensure_private_dir(path: &Path) -> io::Result<DirectoryGuard> {
    let parent = path
        .parent()
        .ok_or_else(|| wire::invalid("IPC directory has no parent"))?;
    validate_ancestors(parent)?;
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    verify_private_dir(path)
}

pub(super) fn verify_private_dir(path: &Path) -> io::Result<DirectoryGuard> {
    validate_ancestors(path)?;
    let info = fs::symlink_metadata(path)?;
    if info.uid() != geteuid().as_raw() || info.mode() & 0o777 != 0o700 {
        return Err(wire::denied());
    }
    Ok(DirectoryGuard)
}

fn no_follow() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed());
    options
}

fn verify_file(file: File) -> io::Result<File> {
    let info = file.metadata()?;
    if !info.is_file() || info.uid() != geteuid().as_raw() || info.mode() & 0o777 != 0o600 {
        return Err(wire::denied());
    }
    Ok(file)
}

pub(super) fn open_lock(path: &Path) -> io::Result<File> {
    verify_file(
        no_follow()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(path)?,
    )
}

pub(super) fn open_credential(path: &Path) -> io::Result<File> {
    verify_file(no_follow().read(true).open(path)?)
}

pub(super) fn verify_socket_type(path: &Path) -> io::Result<()> {
    let info = fs::symlink_metadata(path)?;
    if !info.file_type().is_socket() || info.uid() != geteuid().as_raw() {
        return Err(wire::denied());
    }
    Ok(())
}

pub(super) fn restrict_socket(path: &Path) -> io::Result<()> {
    verify_socket_type(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

pub(super) fn verify_socket(path: &Path) -> io::Result<()> {
    verify_socket_type(path)?;
    if fs::symlink_metadata(path)?.mode() & 0o777 != 0o600 {
        return Err(wire::denied());
    }
    Ok(())
}

pub(super) fn private_tempfile(parent: &Path, data: &[u8]) -> io::Result<tempfile::NamedTempFile> {
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    Ok(file)
}

pub(super) fn check_private_output(parent: &Path) -> io::Result<()> {
    validate_ancestors(parent)?;
    private_tempfile(parent, &[])?.close()
}

pub(super) fn write_private_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| wire::invalid("IPC file has no parent"))?;
    validate_ancestors(parent)?;
    private_tempfile(parent, data)?.persist_noclobber(path)?;
    File::open(parent)?.sync_all()
}
