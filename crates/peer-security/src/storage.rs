use std::{
    collections::{BTreeMap, VecDeque},
    fs::{File, OpenOptions, TryLockError},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use peer_platform::KeyProtection;
use ring::{
    hkdf,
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

mod discovery;
mod noise_psk;
pub(crate) use noise_psk::{NoiseAttempt, NoisePin};

pub(crate) const ED25519_SPKI_PREFIX: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
const IDENTITY_MAX: u64 = 128;
const PROTECTED_IDENTITY_MAX: u64 = 4096;
const PROTECTED_IDENTITY_MAGIC: &[u8] = b"PC-ED25519-WRAPPED\x01";
const PIN_MAGIC: &[u8] = b"PC-PINS\x01";
// V2 adds a little-endian store serial followed by fixed-size peer records.
// The serial persists even when all pins are revoked, so an epoch is never reused.
const PIN_MAGIC_V2: &[u8] = b"PC-PINS\x02";
const PIN_LIMIT: usize = 16_384;
const WRAPPED_PSK_LEN: usize = 60;
const PIN_RECORD_LEN: usize = 32 + 8 + 1 + WRAPPED_PSK_LEN;

/// An Ed25519 identity and its DER `SubjectPublicKeyInfo`.
#[derive(Clone)]
pub struct Identity {
    pub(crate) certified_key: Arc<CertifiedKey>,
    peer_id: PeerId,
    noise_wrapping_key: Arc<Zeroizing<[u8; 32]>>,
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
        let wrapping_salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"peer-connection/pin-store/v2");
        let wrapping_prk = wrapping_salt.extract(bytes);
        let mut noise_wrapping_key = Zeroizing::new([0; 32]);
        wrapping_prk
            .expand(&[b"noise-psk-wrap"], hkdf::HKDF_SHA256)
            .map_err(|_| Error::InvalidIdentity)?
            .fill(&mut *noise_wrapping_key)
            .map_err(|_| Error::InvalidIdentity)?;
        Ok(Self {
            certified_key: Arc::new(certified_key),
            peer_id,
            noise_wrapping_key: Arc::new(noise_wrapping_key),
        })
    }

    /// Return the SHA-256 digest of this identity's DER `SubjectPublicKeyInfo`.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }
}

// Open the file once, then check that same descriptor before reading or locking.
fn open_private(path: &Path, lock: bool) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(lock).create(lock).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(file)
}

struct Database {
    // Serialize pin mutations with replay commits without blocking TLS readers.
    writer: Mutex<()>,
    disk: Option<DiskStore>,
    pins: Mutex<PinRecords>,
    confirmed_inits: Mutex<VecDeque<[u8; 32]>>,
    noise_attempts: Mutex<BTreeMap<Option<PeerId>, noise_psk::AttemptWindow>>,
}

struct DiskStore {
    path: PathBuf,
    _lock: File,
    // Rust drops fields in declaration order. A weak observer of this token
    // can see completion only after the OS file handle above has been closed.
    lock_lifetime: Arc<()>,
}

#[derive(Default)]
struct PinRecords {
    serial: u64,
    entries: BTreeMap<PeerId, PinRecord>,
    discovery: Option<discovery::Keys>,
}

impl PinRecords {
    fn advance(&mut self) -> Result<u64, Error> {
        self.serial = self.serial.checked_add(1).ok_or(Error::InvalidStore)?;
        Ok(self.serial)
    }
}

#[derive(Clone, Copy)]
struct PinRecord {
    epoch: u64,
    wrapped_psk: Option<[u8; WRAPPED_PSK_LEN]>,
}

impl PinRecord {
    fn new(epoch: u64) -> Self {
        Self {
            epoch,
            wrapped_psk: None,
        }
    }

    fn decode(bytes: &[u8; PIN_RECORD_LEN]) -> Result<(PeerId, Self), Error> {
        let peer = bytes[..32].try_into().expect("fixed peer ID range");
        let epoch = u64::from_le_bytes(bytes[32..40].try_into().expect("fixed epoch range"));
        let wrapped_psk = match bytes[40] {
            0 if bytes[41..].iter().all(|&byte| byte == 0) => None,
            1 if epoch > 0 => Some(bytes[41..].try_into().expect("fixed PSK range")),
            _ => return Err(Error::InvalidStore),
        };
        Ok((peer, Self { epoch, wrapped_psk }))
    }

    fn encode(self, peer: &PeerId, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(peer);
        bytes.extend_from_slice(&self.epoch.to_le_bytes());
        bytes.push(u8::from(self.wrapped_psk.is_some()));
        bytes.extend_from_slice(&self.wrapped_psk.unwrap_or([0; WRAPPED_PSK_LEN]));
    }
}

/// Atomically persisted peer IDs and optional wrapped BLE resumption PSKs.
/// Clones share the current records and the exclusive writer lock.
#[derive(Clone)]
pub struct PinStore(Arc<Database>);

/// Store revision captured before a first bootstrap starts.
#[derive(Clone)]
pub struct FirstPinSnapshot {
    store: std::sync::Weak<Database>,
    serial: u64,
}

impl PinStore {
    /// Observe this writer's lifetime without retaining it or its pin records.
    /// In-memory stores do not own a file lock.
    #[doc(hidden)]
    pub fn writer_pending(&self) -> impl Fn() -> bool + Send + Sync + use<> {
        let lifetime = self
            .0
            .disk
            .as_ref()
            .map(|disk| Arc::downgrade(&disk.lock_lifetime));
        move || {
            lifetime
                .as_ref()
                .is_some_and(|token| token.strong_count() != 0)
        }
    }

    /// Isolated trust scope for a single temporary connection. The store has
    /// no filesystem path and cannot modify device trust or replay state.
    #[must_use]
    pub fn temporary() -> Self {
        Self(Arc::new(Database {
            writer: Mutex::default(),
            disk: None,
            pins: Mutex::default(),
            confirmed_inits: Mutex::default(),
            noise_attempts: Mutex::default(),
        }))
    }

    /// Capture the revision that a first pin commit must still observe.
    ///
    /// # Errors
    /// Returns an error if the store cannot be read.
    pub fn first_pin_snapshot(&self) -> Result<FirstPinSnapshot, Error> {
        let pins = self.0.pins.lock().map_err(|_| Error::InvalidStore)?;
        Ok(FirstPinSnapshot {
            store: Arc::downgrade(&self.0),
            serial: pins.serial,
        })
    }

    /// Check whether a first commit is currently possible. Commit rechecks under the write lock.
    ///
    /// # Errors
    /// Returns an error when the snapshot is stale or the peer is already pinned.
    pub fn check_first_pin(&self, snapshot: &FirstPinSnapshot, peer: PeerId) -> Result<(), Error> {
        let pins = self.0.pins.lock().map_err(|_| Error::InvalidStore)?;
        self.check_first_pin_records(snapshot, &pins, peer)
    }

    fn check_first_pin_records(
        &self,
        snapshot: &FirstPinSnapshot,
        pins: &PinRecords,
        peer: PeerId,
    ) -> Result<(), Error> {
        if !snapshot.store.ptr_eq(&Arc::downgrade(&self.0))
            || pins.serial != snapshot.serial
            || pins.entries.contains_key(&peer)
        {
            return Err(Error::FirstPinConflict);
        }
        Ok(())
    }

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
        let lock = open_private(Path::new(&lock_name), true)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::StoreInUse),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        let mut pins = PinRecords::default();
        match open_private(&path, false) {
            Ok(file) => {
                let max_size = PIN_MAGIC_V2.len() + 8 + PIN_LIMIT * PIN_RECORD_LEN;
                let mut bytes = Vec::new();
                file.take((max_size + 1) as u64).read_to_end(&mut bytes)?;
                if bytes.len() > max_size {
                    return Err(Error::InvalidStore);
                }
                if let Some(records) = bytes.strip_prefix(PIN_MAGIC) {
                    let (records, remainder) = records.as_chunks::<32>();
                    if records.len() > PIN_LIMIT || !remainder.is_empty() {
                        return Err(Error::InvalidStore);
                    }
                    for &peer in records {
                        if pins.entries.insert(peer, PinRecord::new(0)).is_some() {
                            return Err(Error::InvalidStore);
                        }
                    }
                } else if let Some(records) = bytes.strip_prefix(PIN_MAGIC_V2) {
                    let (serial, records) = records
                        .split_first_chunk::<8>()
                        .ok_or(Error::InvalidStore)?;
                    pins.serial = u64::from_le_bytes(*serial);
                    let (records, remainder) = records.as_chunks::<PIN_RECORD_LEN>();
                    if !remainder.is_empty() {
                        return Err(Error::InvalidStore);
                    }
                    for record in records {
                        let (peer, pin) = PinRecord::decode(record)?;
                        if pin.epoch > pins.serial || pins.entries.insert(peer, pin).is_some() {
                            return Err(Error::InvalidStore);
                        }
                    }
                    if pins
                        .entries
                        .values()
                        .filter(|pin| pin.wrapped_psk.is_some())
                        .count()
                        > noise_psk::CANDIDATE_LIMIT
                    {
                        return Err(Error::InvalidStore);
                    }
                } else {
                    return Err(Error::InvalidStore);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let confirmed = noise_psk::load_replays(&path)?;
        Ok(Self(Arc::new(Database {
            writer: Mutex::default(),
            disk: Some(DiskStore {
                path,
                _lock: lock,
                lock_lifetime: Arc::new(()),
            }),
            pins: Mutex::new(pins),
            confirmed_inits: Mutex::new(confirmed),
            noise_attempts: Mutex::default(),
        })))
    }

    /// Check whether this ID is trusted by the current persisted state.
    #[must_use]
    pub fn contains(&self, peer: PeerId) -> bool {
        self.0
            .pins
            .lock()
            .is_ok_and(|pins| pins.entries.contains_key(&peer))
    }

    /// Persist a pin after key confirmation and the pending mTLS proof.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is full or persistence fails. A
    /// `CommittedNotSynced` error means the change is visible to this process.
    #[allow(clippy::needless_pass_by_value)] // A proof is consumed once.
    pub fn commit(&self, pin: AuthenticatedPin) -> Result<(), Error> {
        self.update::<Error>(|next| {
            if next.entries.contains_key(&pin.0) {
                return Ok(false);
            }
            let epoch = next.advance()?;
            next.entries.insert(pin.0, PinRecord::new(epoch));
            Ok(true)
        })
        .map(|_| ())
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
        self.update(|next| {
            if next.entries.remove(&peer).is_none() {
                return Ok(false);
            }
            next.advance()?;
            Ok(true)
        })
    }

    fn update<E>(&self, change: impl FnOnce(&mut PinRecords) -> Result<bool, E>) -> Result<bool, E>
    where
        E: From<Error>,
    {
        let _writer = self.0.writer.lock().map_err(|_| Error::InvalidStore)?;
        let mut next = {
            let pins = self.0.pins.lock().map_err(|_| Error::InvalidStore)?;
            PinRecords {
                serial: pins.serial,
                entries: pins.entries.clone(),
                discovery: None,
            }
        };
        if !change(&mut next)? {
            return Ok(false);
        }
        if next.entries.len() > PIN_LIMIT {
            return Err(Error::InvalidStore.into());
        }
        let Some(DiskStore { path, .. }) = &self.0.disk else {
            *self.0.pins.lock().map_err(|_| Error::InvalidStore)? = next;
            return Ok(true);
        };
        let mut bytes =
            Vec::with_capacity(PIN_MAGIC_V2.len() + 8 + next.entries.len() * PIN_RECORD_LEN);
        bytes.extend_from_slice(PIN_MAGIC_V2);
        bytes.extend_from_slice(&next.serial.to_le_bytes());
        for (peer, pin) in &next.entries {
            pin.encode(peer, &mut bytes);
        }
        write_temp(path, &bytes)
            .map_err(Error::Io)?
            .persist(path)
            .map_err(|error| Error::Io(error.error))?;
        *self.0.pins.lock().map_err(|_| Error::InvalidStore)? = next;
        sync_parent(path).map_err(Error::CommittedNotSynced)?;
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
    fn legacy_pin_has_no_psk_and_repin_uses_new_epoch_after_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pins");
        let peer = [13; 32];
        write_temp(&path, &[PIN_MAGIC, &peer].concat())
            .unwrap()
            .persist(&path)
            .unwrap();
        let pins = PinStore::open(&path).unwrap();
        assert_eq!(pins.noise_epoch(peer), Some(0));
        assert!(pins.contains(peer));
        let identity = Identity::load_or_generate(&dir.path().join("identity")).unwrap();
        assert!(
            pins.noise_candidates(&identity, Some(peer))
                .unwrap()
                .is_empty()
        );
        assert!(pins.revoke(peer).unwrap());
        drop(pins);

        let pins = PinStore::open(&path).unwrap();
        assert_eq!(pins.noise_epoch(peer), None);
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            (PIN_MAGIC_V2.len() + 8) as u64
        );
        pins.commit(AuthenticatedPin(peer)).unwrap();
        assert!(pins.noise_epoch(peer).unwrap() > 0);
    }

    #[test]
    #[cfg(unix)]
    fn rejects_public_and_symlinked_store_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        for name in ["pins", "pins.lock", "pins.replay"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("pins");
            let file = dir.path().join(name);
            let data: &[u8] = match name {
                "pins" => PIN_MAGIC,
                "pins.replay" => b"PCRW1",
                _ => b"",
            };
            fs::write(&file, data).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(PinStore::open(&path).is_err());
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            drop(PinStore::open(&path).unwrap());
            let target = dir.path().join("target");
            fs::rename(&file, &target).unwrap();
            symlink(target, file).unwrap();
            assert!(PinStore::open(&path).is_err());
        }
    }

    #[test]
    fn mutations_leave_tls_reads_available_and_discard_cached_keys() {
        let store = PinStore::temporary();
        let peer = [8; 32];
        store.commit(AuthenticatedPin(peer)).unwrap();
        store
            .update::<Error>(|next| {
                assert!(store.0.writer.try_lock().is_err());
                assert!(store.0.pins.try_lock().unwrap().entries.contains_key(&peer));
                assert!(next.discovery.is_none());
                Ok(false)
            })
            .unwrap();
    }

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
