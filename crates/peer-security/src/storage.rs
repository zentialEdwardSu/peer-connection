use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions, TryLockError},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use peer_platform::KeyProtection;
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use rustls::{
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    sign::CertifiedKey,
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::{AuthenticatedPin, Error, PeerId, peer_id_from_spki};

pub(crate) const ED25519_SPKI_PREFIX: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
const IDENTITY_MAX: u64 = 128;
const PROTECTED_IDENTITY_MAX: u64 = 4096;
const PROTECTED_IDENTITY_MAGIC: &[u8] = b"PC-ED25519-WRAPPED\x01";
const PIN_MAGIC: &[u8] = b"PC-PINS\x01";
const PIN_LIMIT: usize = 16_384;

/// An Ed25519 identity and its DER `SubjectPublicKeyInfo`.
#[derive(Clone)]
pub struct Identity {
    pub(crate) certified_key: Arc<CertifiedKey>,
    peer_id: PeerId,
}

impl Identity {
    /// Open a stored PKCS#8 identity or atomically create one.
    ///
    /// The parent must already exist and must restrict access to the current user.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid PKCS#8, unsafe Unix file permissions, I/O failures, or failed
    /// entropy collection.
    pub fn load_or_generate(path: &Path) -> Result<Self, Error> {
        Self::load_or_generate_inner(path, None)
    }

    /// Open or atomically create an Ed25519 identity wrapped using platform key protection.
    ///
    /// # Errors
    ///
    /// Returns an error if an existing file is unwrapped, malformed, or cannot be decrypted,
    /// if the platform rejects wrapping the key, or if persistence fails.
    pub fn load_or_generate_protected(
        path: &Path,
        protection: &dyn KeyProtection,
    ) -> Result<Self, Error> {
        Self::load_or_generate_inner(path, Some(protection))
    }

    fn load_or_generate_inner(
        path: &Path,
        protection: Option<&dyn KeyProtection>,
    ) -> Result<Self, Error> {
        match Self::load(path, protection) {
            Ok(identity) => Ok(identity),
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                    .map_err(|_| Error::Random)?;
                let bytes = Zeroizing::new(key.as_ref().to_vec());
                let protected;
                let content = if let Some(protection) = protection {
                    let wrapped = protection.protect(&bytes)?;
                    if wrapped.is_empty()
                        || (wrapped.len() + PROTECTED_IDENTITY_MAGIC.len()) as u64
                            > PROTECTED_IDENTITY_MAX
                    {
                        return Err(Error::InvalidIdentity);
                    }
                    protected = [PROTECTED_IDENTITY_MAGIC, &wrapped].concat();
                    protected.as_slice()
                } else {
                    bytes.as_slice()
                };
                let file = write_temp(path, content)?;
                match file.persist_noclobber(path) {
                    Ok(_) => {
                        sync_parent(path)?;
                        Self::load(path, protection)
                    }
                    Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
                        Self::load(path, protection)
                    }
                    Err(error) => Err(error.error.into()),
                }
            }
            Err(error) => Err(error),
        }
    }

    fn load(path: &Path, protection: Option<&dyn KeyProtection>) -> Result<Self, Error> {
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        let limit = if protection.is_some() {
            PROTECTED_IDENTITY_MAX
        } else {
            IDENTITY_MAX
        };
        if !metadata.is_file() || metadata.len() > limit {
            return Err(Error::InvalidIdentity);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(Error::InvalidIdentity);
            }
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            usize::try_from(metadata.len()).expect("identity bound"),
        ));
        file.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(Error::InvalidIdentity);
        }
        if let Some(protection) = protection {
            let wrapped = bytes
                .strip_prefix(PROTECTED_IDENTITY_MAGIC)
                .filter(|content| !content.is_empty())
                .ok_or(Error::InvalidIdentity)?;
            let plaintext = Zeroizing::new(
                protection
                    .unprotect(wrapped)
                    .map_err(|_| Error::InvalidIdentity)?,
            );
            if plaintext.len() as u64 > IDENTITY_MAX {
                return Err(Error::InvalidIdentity);
            }
            return Self::from_pkcs8(&plaintext);
        }
        Self::from_pkcs8(&bytes)
    }

    fn from_pkcs8(bytes: &[u8]) -> Result<Self, Error> {
        let key = Ed25519KeyPair::from_pkcs8(bytes).map_err(|_| Error::InvalidIdentity)?;
        let mut spki = ED25519_SPKI_PREFIX.to_vec();
        spki.extend_from_slice(key.public_key().as_ref());
        let peer_id = peer_id_from_spki(&spki)?;
        let secret = PrivatePkcs8KeyDer::from(bytes);
        let signing_key = rustls::crypto::ring::sign::any_eddsa_type(&secret)?;
        let certified_key = CertifiedKey::new(vec![CertificateDer::from(spki)], signing_key);
        Ok(Self {
            certified_key: Arc::new(certified_key),
            peer_id,
        })
    }

    /// Return the SHA-256 digest of this identity's DER `SubjectPublicKeyInfo`.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }
}

struct Database {
    path: PathBuf,
    _lock: File,
    pins: Mutex<BTreeSet<PeerId>>,
}

/// Atomically persisted peer IDs. Clones share a live set and exclusive writer lock.
#[derive(Clone)]
pub struct PinStore(Arc<Database>);

impl PinStore {
    /// Open the pin database and acquire an exclusive lock until the last clone is dropped.
    ///
    /// Use a user-private directory and the same path for all owners.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed database, a concurrent open, or an I/O failure.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let name = path.file_name().ok_or(Error::InvalidStore)?;
        let path = parent(path).canonicalize()?.join(name);
        let mut lock_name = path.as_os_str().to_os_string();
        lock_name.push(".lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_name)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::StoreInUse),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        let mut pins = BTreeSet::new();
        match File::open(&path) {
            Ok(file) => {
                let max_size = PIN_MAGIC.len() + PIN_LIMIT * 32;
                let mut bytes = Vec::new();
                file.take((max_size + 1) as u64).read_to_end(&mut bytes)?;
                let records = bytes.strip_prefix(PIN_MAGIC).ok_or(Error::InvalidStore)?;
                let (records, remainder) = records.as_chunks::<32>();
                if bytes.len() > max_size || !remainder.is_empty() {
                    return Err(Error::InvalidStore);
                }
                for &pin in records {
                    if !pins.insert(pin) {
                        return Err(Error::InvalidStore);
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(Self(Arc::new(Database {
            path,
            _lock: lock,
            pins: Mutex::new(pins),
        })))
    }

    /// Check whether this ID is trusted by the current persisted state.
    #[must_use]
    pub fn contains(&self, peer: PeerId) -> bool {
        self.0.pins.lock().is_ok_and(|pins| pins.contains(&peer))
    }

    /// Persist a pin after key confirmation and the pending mTLS proof.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is full or persistence fails. A
    /// `CommittedNotSynced` error means the change is visible to this process.
    #[allow(clippy::needless_pass_by_value)] // A proof is consumed once.
    pub fn commit(&self, pin: AuthenticatedPin) -> Result<(), Error> {
        self.update(|next| next.insert(pin.0)).map(|_| ())
    }

    /// Remove a peer and return whether a pin was removed.
    ///
    /// Existing transports must be closed separately by the runtime.
    ///
    /// # Errors
    ///
    /// Returns an error when persistence fails. A `CommittedNotSynced` error
    /// means the pin was removed, but the removal may not survive a crash.
    pub fn revoke(&self, peer: PeerId) -> Result<bool, Error> {
        self.update(|next| next.remove(&peer))
    }

    fn update(&self, change: impl FnOnce(&mut BTreeSet<PeerId>) -> bool) -> Result<bool, Error> {
        let mut pins = self.0.pins.lock().map_err(|_| Error::InvalidStore)?;
        let mut next = pins.clone();
        if !change(&mut next) {
            return Ok(false);
        }
        if next.len() > PIN_LIMIT {
            return Err(Error::InvalidStore);
        }
        let mut bytes = Vec::with_capacity(PIN_MAGIC.len() + next.len() * 32);
        bytes.extend_from_slice(PIN_MAGIC);
        for peer in &next {
            bytes.extend_from_slice(peer);
        }
        write_temp(&self.0.path, &bytes)?
            .persist(&self.0.path)
            .map_err(|error| error.error)?;
        *pins = next;
        sync_parent(&self.0.path).map_err(Error::CommittedNotSynced)?;
        Ok(true)
    }
}

fn write_temp(path: &Path, bytes: &[u8]) -> std::io::Result<NamedTempFile> {
    let mut file = NamedTempFile::new_in(parent(path))?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    Ok(file)
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> std::io::Result<()> {
    File::open(parent(path))?.sync_all()
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn sync_parent(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn store_is_exclusive_and_reloads_commits_and_revocations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pins");
        let peer = [13; 32];
        let pins = PinStore::open(&path).unwrap();
        assert!(PinStore::open(&path).is_err());
        pins.commit(AuthenticatedPin(peer)).unwrap();
        assert!(pins.clone().contains(peer));
        drop(pins);
        let pins = PinStore::open(&path).unwrap();
        assert!(pins.contains(peer));
        assert!(pins.revoke(peer).unwrap());
        assert!(!pins.revoke(peer).unwrap());
        drop(pins);
        assert!(!PinStore::open(&path).unwrap().contains(peer));
    }

    #[test]
    fn failed_replacement_preserves_in_memory_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pins");
        let backup = dir.path().join("backup");
        let peer = [13; 32];
        let pins = PinStore::open(&path).unwrap();
        pins.commit(AuthenticatedPin(peer)).unwrap();
        fs::rename(&path, &backup).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(pins.revoke(peer).is_err());
        assert!(pins.contains(peer));
        assert!(pins.commit(AuthenticatedPin([14; 32])).is_err());
        assert!(!pins.contains([14; 32]));
        fs::remove_dir(&path).unwrap();
        fs::rename(backup, &path).unwrap();
        drop(pins);
        assert!(PinStore::open(&path).unwrap().contains(peer));
    }

    #[test]
    fn identity_is_stable_and_corruption_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity");
        let first = Identity::load_or_generate(&path).unwrap().peer_id();
        assert_eq!(Identity::load_or_generate(&path).unwrap().peer_id(), first);
        fs::write(&path, b"invalid").unwrap();
        assert!(matches!(
            Identity::load_or_generate(&path),
            Err(Error::InvalidIdentity)
        ));
        assert_eq!(fs::read(path).unwrap(), b"invalid");
    }

    #[test]
    fn wrapped_identity_reloads_and_rejects_plaintext_or_a_different_wrapper() {
        struct Protector(u8);
        impl KeyProtection for Protector {
            fn protect(&self, bytes: &[u8]) -> std::io::Result<Vec<u8>> {
                let mut output = vec![self.0];
                output.extend(bytes.iter().map(|byte| byte ^ self.0));
                Ok(output)
            }
            fn unprotect(&self, bytes: &[u8]) -> std::io::Result<Vec<u8>> {
                let body = bytes.strip_prefix(&[self.0]).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "wrong test protector",
                    )
                })?;
                Ok(body.iter().map(|byte| byte ^ self.0).collect())
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity");
        let protector = Protector(71);
        let first = Identity::load_or_generate_protected(&path, &protector).unwrap();
        let encoded = fs::read(&path).unwrap();
        assert!(encoded.starts_with(PROTECTED_IDENTITY_MAGIC));
        assert_eq!(
            Identity::load_or_generate_protected(&path, &protector)
                .unwrap()
                .peer_id(),
            first.peer_id(),
        );
        assert!(matches!(
            Identity::load_or_generate_protected(&path, &Protector(72)),
            Err(Error::InvalidIdentity),
        ));
        assert!(Identity::load_or_generate(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), encoded);

        let plaintext = directory.path().join("plaintext");
        Identity::load_or_generate(&plaintext).unwrap();
        let previous = fs::read(&plaintext).unwrap();
        assert!(matches!(
            Identity::load_or_generate_protected(&plaintext, &protector),
            Err(Error::InvalidIdentity),
        ));
        assert_eq!(fs::read(plaintext).unwrap(), previous);
    }
}
