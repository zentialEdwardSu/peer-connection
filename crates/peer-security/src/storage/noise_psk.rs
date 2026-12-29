use std::time::{Duration, Instant};

use ring::{
    aead, hmac,
    rand::{SecureRandom, SystemRandom},
};
use rustls::{ClientConnection, CommonState, HandshakeKind, ProtocolVersion, ServerConnection};
use zeroize::Zeroizing;

use super::{FirstPinSnapshot, Identity, PinRecord, PinStore, WRAPPED_PSK_LEN};
use crate::{ALPN, AuthenticatedPin, Error, PeerId, noise::NoiseError, peer_id_from_spki};

pub(super) const CANDIDATE_LIMIT: usize = 32;
const REPLAY_WINDOW: usize = 256;
const ATTEMPTS_PER_WINDOW: usize = 32;
const ATTEMPT_WINDOW: Duration = Duration::from_secs(10);
const EXPORTER_LABEL: &[u8] = b"EXPORTER-peer-connection-v5-ble-noise-psk";
const FIRST_EXPORTER_LABEL: &[u8] = b"EXPORTER-peer-connection-v5-ble-first-noise-psk";

const REPLAY_MAGIC: &[u8] = b"PCRW1";

fn replay_path(path: &std::path::Path) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".replay");
    name.into()
}

pub(super) fn load_replays(
    path: &std::path::Path,
) -> Result<std::collections::VecDeque<[u8; 32]>, Error> {
    use std::io::Read;
    let file = match super::open_private(&replay_path(path), false) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(std::collections::VecDeque::new());
        }
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take((REPLAY_MAGIC.len() + 32 * REPLAY_WINDOW + 1) as u64)
        .read_to_end(&mut bytes)?;
    let (records, tail) = bytes
        .strip_prefix(REPLAY_MAGIC)
        .ok_or(Error::InvalidStore)?
        .as_chunks::<32>();
    if !tail.is_empty() || records.len() > REPLAY_WINDOW {
        return Err(Error::InvalidStore);
    }
    Ok(records.iter().copied().collect())
}

#[derive(Default)]
pub(super) struct AttemptWindow {
    started: Option<Instant>,
    attempts: usize,
    links: std::collections::BTreeMap<(u64, u64), usize>,
}

pub(crate) struct NoiseAttempt {
    bucket: Option<PeerId>,
    ticket: Instant,
    link: Option<(u64, u64)>,
}

impl AttemptWindow {
    fn reserve(&mut self, now: Instant, link: Option<(u64, u64)>) -> Result<Instant, NoiseError> {
        if self
            .started
            .is_none_or(|started| now.duration_since(started) >= ATTEMPT_WINDOW)
        {
            self.started = Some(now);
            self.attempts = 0;
            self.links.clear();
        }
        if self.attempts >= ATTEMPTS_PER_WINDOW {
            return Err(NoiseError::RateLimited);
        }
        // At most 32 distinct links can be charged in the shared window.
        if let Some(link) = link {
            let count = self.links.entry(link).or_default();
            if *count >= 4 {
                return Err(NoiseError::RateLimited);
            }
            *count += 1;
        }
        self.attempts += 1;
        Ok(self.started.expect("attempt window initialized"))
    }

    fn refund(&mut self, ticket: Instant, link: Option<(u64, u64)>) {
        if self.started == Some(ticket) {
            self.attempts = self.attempts.saturating_sub(1);
            if let Some(link) = link
                && let Some(count) = self.links.get_mut(&link)
            {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.links.remove(&link);
                }
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct NoisePin {
    store: PinStore,
    pub(crate) peer: PeerId,
    pub(crate) epoch: u64,
}

type PskCandidate = (NoisePin, Zeroizing<[u8; 32]>);

impl NoisePin {
    pub(crate) fn ensure_current(&self) -> Result<(), NoiseError> {
        self.with_current(|| Ok(()))
    }

    pub(crate) fn with_current<T>(
        &self,
        operation: impl FnOnce() -> Result<T, NoiseError>,
    ) -> Result<T, NoiseError> {
        let pins = self.store.0.pins.lock().map_err(|_| Error::InvalidStore)?;
        if !pins
            .entries
            .get(&self.peer)
            .is_some_and(|pin| pin.epoch == self.epoch && pin.wrapped_psk.is_some())
        {
            return Err(NoiseError::StalePin);
        }
        operation()
    }

    pub(crate) fn confirm_init(
        &self,
        init_hash: [u8; 32],
        attempt: &NoiseAttempt,
    ) -> Result<(), NoiseError> {
        let _writer = self
            .store
            .0
            .writer
            .lock()
            .map_err(|_| Error::InvalidStore)?;
        self.ensure_current()?;
        let mut confirmed = self
            .store
            .0
            .confirmed_inits
            .lock()
            .map_err(|_| Error::InvalidStore)?;
        if confirmed.contains(&init_hash) {
            return Err(NoiseError::Replay);
        }
        let mut next = confirmed.clone();
        if next.len() == REPLAY_WINDOW {
            next.pop_front();
        }
        next.push_back(init_hash);
        let path = self
            .store
            .0
            .disk
            .as_ref()
            .map(|disk| replay_path(&disk.path));
        if let Some(path) = &path {
            let mut bytes = REPLAY_MAGIC.to_vec();
            for hash in &next {
                bytes.extend_from_slice(hash);
            }
            super::write_temp(path, &bytes)
                .map_err(Error::Io)?
                .persist(path)
                .map_err(|err| Error::Io(err.error))?;
        }
        *confirmed = next;
        if let Some(path) = &path {
            super::sync_parent(path).map_err(Error::CommittedNotSynced)?;
        }
        if let Some(bucket) = self
            .store
            .0
            .noise_attempts
            .lock()
            .map_err(|_| Error::InvalidStore)?
            .get_mut(&attempt.bucket)
        {
            bucket.refund(attempt.ticket, attempt.link);
        }
        Ok(())
    }
}

impl PinStore {
    /// Atomically commit a first BLE pin and its wrapped Resume PSK on the client.
    /// Use the same completed connection that verified the remote proof.
    ///
    /// # Errors
    /// Returns an error for stale trust, a failed exporter check, or failed persistence.
    pub fn commit_first_as_client(
        &self,
        snapshot: &FirstPinSnapshot,
        pin: AuthenticatedPin,
        identity: &Identity,
        connection: &ClientConnection,
    ) -> Result<(), NoiseError> {
        let context = exporter_context(connection, identity.peer_id(), pin.peer_id(), true)?;
        let mut psk = Zeroizing::new([0; 32]);
        connection
            .export_keying_material(&mut *psk, FIRST_EXPORTER_LABEL, Some(&context))
            .map_err(Error::from)?;
        self.commit_first(snapshot, pin, identity, &psk)
    }

    /// Atomically commit a first BLE pin and its wrapped Resume PSK on the server.
    /// Use the same completed connection that verified the remote proof.
    ///
    /// # Errors
    /// Returns an error for stale trust, a failed exporter check, or failed persistence.
    pub fn commit_first_as_server(
        &self,
        snapshot: &FirstPinSnapshot,
        pin: AuthenticatedPin,
        identity: &Identity,
        connection: &ServerConnection,
    ) -> Result<(), NoiseError> {
        let context = exporter_context(connection, identity.peer_id(), pin.peer_id(), false)?;
        let mut psk = Zeroizing::new([0; 32]);
        connection
            .export_keying_material(&mut *psk, FIRST_EXPORTER_LABEL, Some(&context))
            .map_err(Error::from)?;
        self.commit_first(snapshot, pin, identity, &psk)
    }

    #[allow(clippy::needless_pass_by_value)] // A verified pin is consumed by the commit.
    fn commit_first(
        &self,
        snapshot: &FirstPinSnapshot,
        pin: AuthenticatedPin,
        identity: &Identity,
        psk: &[u8; 32],
    ) -> Result<(), NoiseError> {
        let peer = pin.peer_id();
        self.update::<NoiseError>(|pins| {
            self.check_first_pin_records(snapshot, pins, peer)?;
            if pins
                .entries
                .values()
                .filter(|pin| pin.wrapped_psk.is_some())
                .count()
                >= CANDIDATE_LIMIT
            {
                return Err(NoiseError::CandidateLimit);
            }
            let epoch = pins.advance()?;
            pins.entries.insert(
                peer,
                PinRecord {
                    epoch,
                    wrapped_psk: Some(wrap_psk(identity, peer, epoch, psk)?),
                },
            );
            Ok(true)
        })?;
        Ok(())
    }
    pub(crate) fn reserve_noise_attempt(
        &self,
        expected: Option<PeerId>,
        link: Option<(u64, u64)>,
    ) -> Result<NoiseAttempt, NoiseError> {
        // Only current PSK records can create a dedicated bucket. An arbitrary
        // untrusted hint must never allocate a new per-peer counter.
        let pins = self.0.pins.lock().map_err(|_| Error::InvalidStore)?;
        let eligible = |peer: &PeerId| {
            pins.entries
                .get(peer)
                .is_some_and(|record| record.wrapped_psk.is_some())
        };
        let bucket = expected.filter(eligible);
        let link = link.filter(|_| bucket.is_none());
        let mut attempts = self
            .0
            .noise_attempts
            .lock()
            .map_err(|_| Error::InvalidStore)?;
        attempts.retain(|id, _| id.as_ref().is_none_or(eligible));
        let ticket = attempts
            .entry(bucket)
            .or_default()
            .reserve(Instant::now(), link)?;
        Ok(NoiseAttempt {
            bucket,
            ticket,
            link,
        })
    }

    pub(crate) fn reject_confirmed_init(&self, init_hash: &[u8; 32]) -> Result<(), NoiseError> {
        let confirmed = self
            .0
            .confirmed_inits
            .lock()
            .map_err(|_| Error::InvalidStore)?;
        if confirmed.contains(init_hash) {
            return Err(NoiseError::Replay);
        }
        Ok(())
    }

    /// Return the current local revocation epoch for a trusted peer, including legacy pins.
    #[must_use]
    pub fn noise_epoch(&self, peer: PeerId) -> Option<u64> {
        let pins = self.0.pins.lock().ok()?;
        pins.entries.get(&peer).map(|pin| pin.epoch)
    }

    /// Install or rotate a BLE resumption PSK using a completed V5 pinned mTLS client session.
    /// Use the local identity configured in the session and the epoch captured before starting it.
    /// Both sides must provision from the same mTLS handshake.
    ///
    /// # Errors
    ///
    /// Returns an error for an unauthenticated session, changed pin, or persistence failure.
    pub fn install_noise_psk_as_client(
        &self,
        identity: &Identity,
        expected: PeerId,
        epoch: u64,
        connection: &ClientConnection,
    ) -> Result<u64, NoiseError> {
        let context = exporter_context(connection, identity.peer_id(), expected, true)?;
        let mut psk = Zeroizing::new([0; 32]);
        connection
            .export_keying_material(&mut *psk, EXPORTER_LABEL, Some(&context))
            .map_err(Error::from)?;
        self.install_noise_psk(identity, expected, epoch, &psk)
    }

    /// Install or rotate a BLE resumption PSK using a completed V5 pinned mTLS server session.
    /// Use the local identity configured in the session and the epoch captured before starting it.
    /// Both sides must provision from the same mTLS handshake.
    ///
    /// # Errors
    ///
    /// Returns an error for an unauthenticated session, changed pin, or persistence failure.
    pub fn install_noise_psk_as_server(
        &self,
        identity: &Identity,
        expected: PeerId,
        epoch: u64,
        connection: &ServerConnection,
    ) -> Result<u64, NoiseError> {
        let context = exporter_context(connection, identity.peer_id(), expected, false)?;
        let mut psk = Zeroizing::new([0; 32]);
        connection
            .export_keying_material(&mut *psk, EXPORTER_LABEL, Some(&context))
            .map_err(Error::from)?;
        self.install_noise_psk(identity, expected, epoch, &psk)
    }

    /// Revoke a peer's BLE resumption PSK while retaining its V5 TLS pin.
    /// Return whether a PSK was revoked.
    ///
    /// # Errors
    ///
    /// Returns an error if persistence fails or the epoch is exhausted.
    pub fn revoke_noise_psk(&self, peer: PeerId) -> Result<bool, Error> {
        self.update(|pins| {
            let Some(mut pin) = pins
                .entries
                .get(&peer)
                .copied()
                .filter(|pin| pin.wrapped_psk.is_some())
            else {
                return Ok(false);
            };
            pin.epoch = pins.advance()?;
            pin.wrapped_psk = None;
            pins.entries.insert(peer, pin);
            Ok(true)
        })
    }

    fn install_noise_psk(
        &self,
        identity: &Identity,
        peer: PeerId,
        expected_epoch: u64,
        psk: &[u8; 32],
    ) -> Result<u64, NoiseError> {
        let mut epoch = 0;
        self.update::<NoiseError>(|pins| {
            let mut pin = *pins.entries.get(&peer).ok_or(NoiseError::StalePin)?;
            if pin.epoch != expected_epoch {
                return Err(NoiseError::StalePin);
            }
            let active = pins
                .entries
                .values()
                .filter(|pin| pin.wrapped_psk.is_some())
                .count();
            if pin.wrapped_psk.is_none() && active >= CANDIDATE_LIMIT {
                return Err(NoiseError::CandidateLimit);
            }
            if let Some(wrapped) = pin.wrapped_psk.as_ref()
                && let Ok(current) = unwrap_psk(identity, peer, pin.epoch, wrapped)
                && same_psk(&current, psk)
            {
                return Err(NoiseError::ReusedPsk);
            }
            epoch = pins.advance()?;
            pin.wrapped_psk = Some(wrap_psk(identity, peer, epoch, psk)?);
            pin.epoch = epoch;
            pins.entries.insert(peer, pin);
            Ok(true)
        })?;
        Ok(epoch)
    }

    pub(crate) fn noise_candidates(
        &self,
        identity: &Identity,
        expected: Option<PeerId>,
    ) -> Result<Vec<PskCandidate>, NoiseError> {
        let pins = self.0.pins.lock().map_err(|_| Error::InvalidStore)?;
        let eligible = |(&peer, pin): (&PeerId, &super::PinRecord)| {
            peer != identity.peer_id()
                && expected.is_none_or(|expected| peer == expected)
                && pin.wrapped_psk.is_some()
        };
        let mut candidates = Vec::new();
        for (&peer, record) in pins.entries.iter().filter(|entry| eligible(*entry)) {
            let wrapped = record.wrapped_psk.as_ref().expect("eligible PSK");
            let psk = unwrap_psk(identity, peer, record.epoch, wrapped)?;
            candidates.push((
                NoisePin {
                    store: self.clone(),
                    peer,
                    epoch: record.epoch,
                },
                psk,
            ));
        }
        Ok(candidates)
    }
}

fn same_psk(a: &[u8; 32], b: &[u8; 32]) -> bool {
    const LABEL: &[u8] = b"peer-connection/pin-store/noise-psk-equality";
    let a = hmac::Key::new(hmac::HMAC_SHA256, a);
    let b = hmac::Key::new(hmac::HMAC_SHA256, b);
    hmac::verify(&a, LABEL, hmac::sign(&b, LABEL).as_ref()).is_ok()
}

fn exporter_context(
    connection: &CommonState,
    local: PeerId,
    expected: PeerId,
    is_client: bool,
) -> Result<[u8; 64], NoiseError> {
    if local == expected
        || connection.is_handshaking()
        || connection.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || !matches!(
            connection.handshake_kind(),
            Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
        )
        || connection.alpn_protocol() != Some(ALPN)
    {
        return Err(Error::Authentication.into());
    }
    let Some([key]) = connection.peer_certificates() else {
        return Err(Error::Authentication.into());
    };
    if peer_id_from_spki(key.as_ref())? != expected {
        return Err(Error::Authentication.into());
    }
    let (client, server) = if is_client {
        (local, expected)
    } else {
        (expected, local)
    };
    let mut context = [0; 64];
    context[..32].copy_from_slice(&client);
    context[32..].copy_from_slice(&server);
    Ok(context)
}

fn wrapping_aad(identity: &Identity, peer: PeerId, epoch: u64) -> [u8; 72] {
    let mut aad = [0; 72];
    aad[..32].copy_from_slice(&identity.peer_id());
    aad[32..64].copy_from_slice(&peer);
    aad[64..].copy_from_slice(&epoch.to_le_bytes());
    aad
}

fn wrapping_aead(identity: &Identity) -> Result<aead::LessSafeKey, NoiseError> {
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &**identity.noise_wrapping_key)
            .map_err(|_| Error::InvalidIdentity)?,
    ))
}

fn wrap_psk(
    identity: &Identity,
    peer: PeerId,
    epoch: u64,
    psk: &[u8; 32],
) -> Result<[u8; WRAPPED_PSK_LEN], NoiseError> {
    let mut nonce = [0; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| Error::Random)?;
    let mut ciphertext = Zeroizing::new(*psk);
    let tag = wrapping_aead(identity)?
        .seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(wrapping_aad(identity, peer, epoch)),
            &mut *ciphertext,
        )
        .map_err(|_| Error::InvalidStore)?;
    let mut wrapped = [0; WRAPPED_PSK_LEN];
    wrapped[..12].copy_from_slice(&nonce);
    wrapped[12..44].copy_from_slice(&*ciphertext);
    wrapped[44..].copy_from_slice(tag.as_ref());
    Ok(wrapped)
}

pub(super) fn unwrap_psk(
    identity: &Identity,
    peer: PeerId,
    epoch: u64,
    wrapped: &[u8; WRAPPED_PSK_LEN],
) -> Result<Zeroizing<[u8; 32]>, NoiseError> {
    let nonce =
        aead::Nonce::try_assume_unique_for_key(&wrapped[..12]).map_err(|_| Error::InvalidStore)?;
    let mut ciphertext = Zeroizing::new([0; 48]);
    ciphertext.copy_from_slice(&wrapped[12..]);
    let plaintext = wrapping_aead(identity)?
        .open_in_place(
            nonce,
            aead::Aad::from(wrapping_aad(identity, peer, epoch)),
            &mut *ciphertext,
        )
        .map_err(|_| Error::InvalidStore)?;
    let mut psk = Zeroizing::new([0; 32]);
    psk.copy_from_slice(plaintext);
    Ok(psk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuthenticatedPin;

    #[test]
    fn bounds_unconfirmed_attempts_and_restores_budget() {
        let mut window = AttemptWindow::default();
        let now = Instant::now();
        for _ in 0..ATTEMPTS_PER_WINDOW {
            assert_eq!(window.reserve(now, None).unwrap(), now);
        }
        assert!(matches!(
            window.reserve(now, None),
            Err(NoiseError::RateLimited)
        ));
        window.refund(now, None);
        assert!(window.reserve(now, None).is_ok());
        assert!(matches!(
            window.reserve(now, None),
            Err(NoiseError::RateLimited)
        ));
        assert!(window.reserve(now + ATTEMPT_WINDOW, None).is_ok());
        window.refund(now, None);
        assert_eq!(window.attempts, 1);
    }

    #[test]
    fn unnamed_links_share_a_ceiling_but_not_a_single_link_budget() {
        let pins = PinStore::temporary();
        for _ in 0..4 {
            pins.reserve_noise_attempt(None, Some((1, 7))).unwrap();
        }
        assert!(matches!(
            pins.reserve_noise_attempt(None, Some((1, 7))),
            Err(NoiseError::RateLimited)
        ));
        pins.reserve_noise_attempt(None, Some((2, 7))).unwrap();
        for link in 8..35 {
            pins.reserve_noise_attempt(None, Some((1, link))).unwrap();
        }
        assert!(matches!(
            pins.reserve_noise_attempt(None, Some((1, 36))),
            Err(NoiseError::RateLimited)
        ));
    }

    #[test]
    fn shares_failed_init_budget_across_clones() {
        use crate::noise::{HANDSHAKE_LEN, NoiseResponder};

        let dir = tempfile::tempdir().unwrap();
        let identity = Identity::load_or_generate(&dir.path().join("identity")).unwrap();
        let pins = PinStore::open(&dir.path().join("pins")).unwrap();
        for _ in 0..ATTEMPTS_PER_WINDOW {
            assert!(matches!(
                NoiseResponder::reply(&identity, &pins.clone(), None, &[0; HANDSHAKE_LEN]),
                Err(NoiseError::Authentication)
            ));
        }
        assert!(matches!(
            NoiseResponder::reply(&identity, &pins, None, &[0; HANDSHAKE_LEN]),
            Err(NoiseError::RateLimited)
        ));
    }

    #[test]
    fn enforces_candidate_capacity_without_disabling_tls_pins() {
        let dir = tempfile::tempdir().unwrap();
        let identity = Identity::load_or_generate(&dir.path().join("identity")).unwrap();
        let pins = PinStore::open(&dir.path().join("pins")).unwrap();
        let psk = Zeroizing::new([71; 32]);
        for index in 0..CANDIDATE_LIMIT {
            let peer = [u8::try_from(index).unwrap(); 32];
            pins.commit(AuthenticatedPin(peer)).unwrap();
            let epoch = pins.noise_epoch(peer).unwrap();
            pins.install_noise_psk(&identity, peer, epoch, &psk)
                .unwrap();
        }
        let additional = [129; 32];
        pins.commit(AuthenticatedPin(additional)).unwrap();
        let epoch = pins.noise_epoch(additional).unwrap();
        assert!(matches!(
            pins.install_noise_psk(&identity, additional, epoch, &psk),
            Err(NoiseError::CandidateLimit)
        ));
        assert!(pins.contains(additional));
        assert_eq!(
            pins.noise_candidates(&identity, None).unwrap().len(),
            CANDIDATE_LIMIT
        );
        pins.revoke_noise_psk([0; 32]).unwrap();
        pins.install_noise_psk(&identity, additional, epoch, &psk)
            .unwrap();
    }
}
