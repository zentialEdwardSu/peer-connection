use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::fs;

use ring::hmac;
use zeroize::Zeroizing;

use crate::{Address, Role, wire};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as platform;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;

pub(crate) const DIRECTORY: &str = ".peer-ipc";
#[cfg(unix)]
const SOCKET: &str = "socket";
const KEY_LEN: usize = 32;
#[cfg(unix)]
const CREDENTIAL_LEN: usize = KEY_LEN;
#[cfg(windows)]
const CREDENTIAL_LEN: usize = 16 + KEY_LEN;

pub(crate) struct ServerStorage {
    root: PathBuf,
    #[cfg(unix)]
    socket_created: bool,
    _lock: File,
    _guard: platform::DirectoryGuard,
}

impl ServerStorage {
    pub(crate) fn new(state_dir: &Path) -> io::Result<Self> {
        let root = platform::absolute(state_dir)?.join(DIRECTORY);
        let guard = platform::ensure_private_dir(&root)?;
        let path = root.join("instance.lock");
        let lock = platform::open_lock(&path)?;
        lock.try_lock().map_err(io::Error::from)?;

        #[cfg(unix)]
        match fs::symlink_metadata(root.join(SOCKET)) {
            Ok(_) => {
                platform::verify_socket_type(&root.join(SOCKET))?;
                fs::remove_file(root.join(SOCKET))?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        Ok(Self {
            root,
            #[cfg(unix)]
            socket_created: false,
            _lock: lock,
            _guard: guard,
        })
    }

    #[cfg(unix)]
    pub(crate) fn socket(&self) -> PathBuf {
        self.root.join(SOCKET)
    }

    #[cfg(unix)]
    pub(crate) fn restrict_socket(&mut self) -> io::Result<()> {
        self.socket_created = true;
        platform::restrict_socket(&self.socket())
    }

    pub(crate) fn publish(
        &self,
        role: Role,
        #[cfg(windows)] address: Address,
    ) -> io::Result<hmac::Key> {
        let mut credential = Zeroizing::new([0; CREDENTIAL_LEN]);
        let offset = CREDENTIAL_LEN - KEY_LEN;
        #[cfg(windows)]
        credential[..offset].copy_from_slice(&address.to_be_bytes());
        getrandom::fill(&mut credential[offset..]).map_err(io::Error::other)?;
        let file = platform::private_tempfile(&self.root, &credential[..])?;
        file.persist(self.root.join(role.filename()))?;
        Ok(hmac::Key::new(hmac::HMAC_SHA256, &credential[offset..]))
    }
}

#[cfg(unix)]
impl Drop for ServerStorage {
    fn drop(&mut self) {
        if self.socket_created {
            let _ = fs::remove_file(self.socket());
        }
    }
}

pub(crate) fn load(path: &Path) -> io::Result<(Address, hmac::Key)> {
    let path = platform::absolute(path)?;
    let root = path
        .parent()
        .ok_or_else(|| wire::invalid("IPC credential has no parent"))?;
    let _guard = platform::verify_private_dir(root)?;
    let file = platform::open_credential(&path)?;
    let mut credential = Zeroizing::new([0; CREDENTIAL_LEN]);
    let mut file = file.take((CREDENTIAL_LEN + 1) as u64);
    file.read_exact(&mut credential[..])?;
    if file.read(&mut [0; 1])? != 0 {
        return Err(wire::invalid("invalid IPC credential length"));
    }

    #[cfg(unix)]
    let address = {
        let socket = root.join(SOCKET);
        platform::verify_socket(&socket)?;
        socket
    };
    #[cfg(windows)]
    let address = u128::from_be_bytes(
        credential[..16]
            .try_into()
            .map_err(|_| wire::invalid("invalid pipe ID"))?,
    );

    Ok((
        address,
        hmac::Key::new(hmac::HMAC_SHA256, &credential[CREDENTIAL_LEN - KEY_LEN..]),
    ))
}

pub(crate) fn ensure_private_dir(path: &Path) -> io::Result<()> {
    platform::ensure_private_dir(&platform::absolute(path)?).map(drop)
}

pub(crate) fn check_private_output(path: &Path) -> io::Result<()> {
    let raw = path.as_os_str().as_encoded_bytes();
    if path.file_name().is_none()
        || raw
            .last()
            .is_some_and(|b| std::path::is_separator(char::from(*b)))
        || raw.ends_with(b"/.")
        || (cfg!(windows) && raw.ends_with(b"\\."))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "output must name a file",
        ));
    }
    let target = platform::absolute(path)?;
    match std::fs::symlink_metadata(&target) {
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let parent = target
        .parent()
        .ok_or_else(|| wire::invalid("output has no parent"))?;
    platform::check_private_output(parent)
}

pub(crate) fn write_private_new(path: &Path, data: &[u8]) -> io::Result<()> {
    platform::write_private_new(&platform::absolute(path)?, data)
}
