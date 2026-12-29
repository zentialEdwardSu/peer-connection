use std::{
    net::Ipv4Addr,
    sync::Arc,
    time::{Duration, Instant},
};

use pakery_core::crypto::Kdf;
use pakery_crypto::HkdfSha256;
use ring::{aead, digest, hmac};
use rustls::{
    ClientConfig, ClientConnection, CommonState, Connection, ServerConfig, ServerConnection,
};
use zeroize::{Zeroize, Zeroizing};

use super::{BootstrapError, BootstrapRole, CAPABILITY_MASK, VERSION_FLAGS};
use crate::{
    AuthenticatedPin, Identity, PeerId, PendingPin, noise::NoiseTransport, pending_client_config,
    pending_server_config, storage::NoisePin,
};

const SPAKE_DOMAIN: &[u8] = b"peer-connection/ble-bootstrap/v1/spake2/application";
const PLAN_DOMAIN: &[u8] = b"peer-connection/ble-bootstrap/v1/plan";
const PROOF_DOMAIN: &[u8] = b"peer-connection/ble-bootstrap/v1/tls-proof";
const EXPORTER_LABEL: &[u8] = b"EXPORTER-peer-connection-ble-bootstrap-v1";
const HEADER_LEN: usize = 4;
const TAG_LEN: usize = 16;
const MAX_TTL: u16 = 120;

/// Protected BLE bootstrap record discriminants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BootstrapKind {
    /// The initiator's path request.
    Request = 0x30,
    /// The responder's network and listener offer.
    Offer = 0x31,
    /// The initiator's acceptance of the specific offer.
    Accept = 0x32,
    /// Either peer's terminal failure.
    Abort = 0x33,
}

impl BootstrapKind {
    fn valid_length(self, len: usize) -> bool {
        match self {
            Self::Request => matches!(len, 4 | 36),
            Self::Offer => len == 32 || (41..=159).contains(&len),
            Self::Accept => len == 17,
            Self::Abort => len == 1,
        }
    }

    fn header(self, sequence: u16) -> [u8; HEADER_LEN] {
        let [hi, lo] = sequence.to_be_bytes();
        [VERSION_FLAGS, self as u8, hi, lo]
    }
}

struct SpakeDirection {
    key: Zeroizing<Vec<u8>>,
    iv: Zeroizing<Vec<u8>>,
}

impl SpakeDirection {
    fn key(&self) -> Result<aead::LessSafeKey, BootstrapError> {
        let key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &self.key)
            .map_err(|_| BootstrapError::Authentication)?;
        Ok(aead::LessSafeKey::new(key))
    }

    fn nonce(&self, sequence: u16) -> aead::Nonce {
        let mut bytes: [u8; 12] = self.iv.as_slice().try_into().expect("12-byte IV");
        let [hi, lo] = sequence.to_be_bytes();
        bytes[10] ^= hi;
        bytes[11] ^= lo;
        aead::Nonce::assume_unique_for_key(bytes)
    }
}

enum Cipher {
    Spake {
        a: SpakeDirection,
        b: SpakeDirection,
        caps_a: u16,
        caps_b: u16,
    },
    Noise(NoiseTransport),
}

impl Cipher {
    fn guard(&self) -> Option<&NoisePin> {
        match self {
            Self::Spake { .. } => None,
            Self::Noise(transport) => Some(transport.pin()),
        }
    }

    fn is_spake(&self) -> bool {
        matches!(self, Self::Spake { .. })
    }
}

#[derive(Clone, Copy)]
struct Request {
    caps: u16,
    mode: u8,
}

#[derive(Clone, Copy)]
struct Offer {
    handoff_id: [u8; 16],
    deadline: Instant,
}

enum Phase {
    Request,
    Offer(Request),
    Accept(Offer),
    Complete(Offer),
    Aborted,
}

struct Session {
    cipher: Cipher,
    role: BootstrapRole,
    local_peer: PeerId,
    remote_peer: Option<PeerId>,
    revocation_epoch: u64,
    transcript: [u8; 32],
    plan: digest::Context,
    binding: Zeroizing<[u8; 32]>,
    next_a: u16,
    next_b: u16,
    phase: Phase,
}

/// A one-shot encrypted application channel after BLE handshake authentication.
pub struct BootstrapChannel(Option<Session>);

impl BootstrapChannel {
    pub(super) fn from_spake(
        role: BootstrapRole,
        local_peer: PeerId,
        caps: (u16, u16),
        revocation_epoch: u64,
        transcript: [u8; 32],
        session_key: &[u8],
    ) -> Result<Self, BootstrapError> {
        let prk = HkdfSha256::extract(&transcript, session_key);
        let derive = |label, size| {
            HkdfSha256::expand(&prk, &[SPAKE_DOMAIN, b"\0", label].concat(), size)
                .map_err(|_| BootstrapError::Authentication)
        };
        let cipher = Cipher::Spake {
            a: SpakeDirection {
                key: derive(b"A-to-B key", 32)?,
                iv: derive(b"A-to-B IV", 12)?,
            },
            b: SpakeDirection {
                key: derive(b"B-to-A key", 32)?,
                iv: derive(b"B-to-A IV", 12)?,
            },
            caps_a: caps.0,
            caps_b: caps.1,
        };
        let material = derive(b"TLS channel binding", 32)?;
        let mut binding = Zeroizing::new([0; 32]);
        binding.copy_from_slice(&material);
        Ok(Self::new(
            (role, local_peer, None, revocation_epoch),
            transcript,
            binding,
            cipher,
            4,
        ))
    }

    pub(crate) fn from_noise(
        role: BootstrapRole,
        transcript: [u8; 32],
        binding: Zeroizing<[u8; 32]>,
        transport: NoiseTransport,
        local_peer: PeerId,
        remote_peer: PeerId,
        revocation_epoch: u64,
    ) -> Self {
        Self::new(
            (role, local_peer, Some(remote_peer), revocation_epoch),
            transcript,
            binding,
            Cipher::Noise(transport),
            2,
        )
    }

    fn new(
        peer: (BootstrapRole, PeerId, Option<PeerId>, u64),
        transcript: [u8; 32],
        binding: Zeroizing<[u8; 32]>,
        cipher: Cipher,
        sequence: u16,
    ) -> Self {
        let mut plan = digest::Context::new(&digest::SHA256);
        plan.update(PLAN_DOMAIN);
        plan.update(&transcript);
        Self(Some(Session {
            cipher,
            role: peer.0,
            local_peer: peer.1,
            remote_peer: peer.2,
            revocation_epoch: peer.3,
            transcript,
            plan,
            binding,
            next_a: sequence,
            next_b: sequence,
            phase: Phase::Request,
        }))
    }

    /// Drop the channel and any pending offer after local cancellation or wire-decoding failure.
    pub fn cancel(&mut self) {
        self.0 = None;
    }

    /// Check the confirmed Noise pin before preparing a listener or wireless group.
    ///
    /// # Errors
    /// Rejects closed or SPAKE2 channels and replaced or revoked pins.
    pub fn validate_resume_epoch(&self, epoch: u64) -> Result<(), BootstrapError> {
        let session = self.0.as_ref().ok_or(BootstrapError::State)?;
        let Cipher::Noise(transport) = &session.cipher else {
            return Err(BootstrapError::Authentication);
        };
        let pin = transport.pin();
        if session.revocation_epoch != epoch {
            return Err(BootstrapError::Revoked);
        }
        pin.ensure_current().map_err(|_| BootstrapError::Revoked)
    }

    /// Encrypt an application record and advance the exact directional sequence.
    ///
    /// # Errors
    ///
    /// Any error closes the channel and discards its secrets.
    pub fn seal(
        &mut self,
        kind: BootstrapKind,
        sequence: u16,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, BootstrapError> {
        self.seal_with(kind, sequence, plaintext.len(), |body| {
            body.copy_from_slice(plaintext);
            true
        })
    }

    /// Encode directly into the zeroized plaintext buffer and encrypt the record.
    ///
    /// Return false from the encoder to close the channel immediately.
    ///
    /// # Errors
    ///
    /// Any error closes the channel and discards its secrets.
    pub fn seal_with(
        &mut self,
        kind: BootstrapKind,
        sequence: u16,
        plaintext_len: usize,
        encode: impl FnOnce(&mut [u8]) -> bool,
    ) -> Result<Vec<u8>, BootstrapError> {
        let mut session = self.0.take().ok_or(BootstrapError::State)?;
        let sender = session.role;
        session.check_order(sender, kind, sequence)?;
        if !kind.valid_length(plaintext_len) {
            return Err(BootstrapError::Malformed);
        }
        let header = kind.header(sequence);
        let mut framed = Zeroizing::new(vec![0; HEADER_LEN + plaintext_len]);
        let (prefix, body) = framed.split_at_mut(HEADER_LEN);
        prefix.copy_from_slice(&header);
        if !encode(body) {
            return Err(BootstrapError::Malformed);
        }
        session.advance(sender, kind, body)?;
        let output = match &mut session.cipher {
            Cipher::Spake { a, b, .. } => {
                let direction = if sender == BootstrapRole::Initiator {
                    a
                } else {
                    b
                };
                let aad = aad(&session.transcript, sender, header);
                let tag = direction
                    .key()?
                    .seal_in_place_separate_tag(
                        direction.nonce(sequence),
                        aead::Aad::from(aad),
                        &mut framed,
                    )
                    .map_err(|_| BootstrapError::Authentication)?;
                [framed.as_slice(), tag.as_ref()].concat()
            }
            Cipher::Noise(transport) => transport
                .seal(&framed)
                .map_err(|error| noise_error(&error))?,
        };
        session.update_plan(sender, header, &output);
        self.retain(session);
        Ok(output)
    }

    /// Authenticate and open a record for the exact peer direction and sequence.
    ///
    /// # Errors
    ///
    /// Any error closes the channel and discards its secrets.
    pub fn open(
        &mut self,
        kind: BootstrapKind,
        sequence: u16,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, BootstrapError> {
        let mut session = self.0.take().ok_or(BootstrapError::State)?;
        let sender = session.role.peer();
        session.check_order(sender, kind, sequence)?;
        let plaintext_len = ciphertext
            .len()
            .checked_sub(HEADER_LEN + TAG_LEN)
            .filter(|&len| kind.valid_length(len))
            .ok_or(BootstrapError::Malformed)?;
        let header = kind.header(sequence);
        let mut framed = match &mut session.cipher {
            Cipher::Spake { a, b, .. } => {
                let direction = if sender == BootstrapRole::Initiator {
                    a
                } else {
                    b
                };
                let aad = aad(&session.transcript, sender, header);
                let mut framed = Zeroizing::new(ciphertext.to_vec());
                direction
                    .key()?
                    .open_in_place(direction.nonce(sequence), aead::Aad::from(aad), &mut framed)
                    .map_err(|_| BootstrapError::Authentication)?;
                framed.truncate(HEADER_LEN + plaintext_len);
                framed
            }
            Cipher::Noise(transport) => transport
                .open(ciphertext)
                .map_err(|error| noise_error(&error))?,
        };
        let (prefix, body) = framed
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(BootstrapError::Malformed)?;
        if *prefix != header || body.len() != plaintext_len {
            return Err(BootstrapError::Authentication);
        }
        session.advance(sender, kind, body)?;
        session.update_plan(sender, header, ciphertext);
        self.retain(session);
        framed.copy_within(HEADER_LEN.., 0);
        framed[plaintext_len..].zeroize();
        framed.truncate(plaintext_len);
        Ok(framed)
    }

    fn retain(&mut self, session: Session) {
        if !matches!(session.phase, Phase::Aborted) {
            self.0 = Some(session);
        }
    }

    /// Consume an accepted channel and return its one-time handoff.
    ///
    /// # Errors
    ///
    /// Returns an error unless Request, Offer, and Accept completed and the handoff is still live.
    pub fn into_pending(self) -> Result<PendingBootstrap, BootstrapError> {
        let session = self.0.ok_or(BootstrapError::State)?;
        let Phase::Complete(offer) = session.phase else {
            return Err(BootstrapError::State);
        };
        let remote_peer = session.remote_peer.ok_or(BootstrapError::Authentication)?;
        let (a, b) = session.role.ordered(session.local_peer, remote_peer);
        let plan_digest: [u8; 32] = session
            .plan
            .finish()
            .as_ref()
            .try_into()
            .map_err(|_| BootstrapError::Authentication)?;
        let pending = PendingBootstrap {
            role: session.role,
            local_peer: session.local_peer,
            remote_peer,
            handoff_id: offer.handoff_id,
            deadline: offer.deadline,
            revocation_epoch: session.revocation_epoch,
            transcript: session.transcript,
            plan_digest,
            proof_context: [
                PROOF_DOMAIN,
                &session.transcript,
                &plan_digest[..],
                &offer.handoff_id,
                &a,
                &b,
            ]
            .concat(),
            binding: session.binding,
            noise_pin: session.cipher.guard().cloned(),
        };
        pending.validate(pending.revocation_epoch)?;
        Ok(pending)
    }
}

impl Session {
    fn sequence(&mut self, sender: BootstrapRole) -> &mut u16 {
        match sender {
            BootstrapRole::Initiator => &mut self.next_a,
            BootstrapRole::Responder => &mut self.next_b,
        }
    }

    fn check_order(
        &mut self,
        sender: BootstrapRole,
        kind: BootstrapKind,
        sequence: u16,
    ) -> Result<(), BootstrapError> {
        let expected = match self.phase {
            Phase::Request => (BootstrapRole::Initiator, BootstrapKind::Request),
            Phase::Offer(_) => (BootstrapRole::Responder, BootstrapKind::Offer),
            Phase::Accept(offer) => {
                if kind != BootstrapKind::Abort {
                    ensure_live(offer.deadline)?;
                }
                (BootstrapRole::Initiator, BootstrapKind::Accept)
            }
            Phase::Complete(_) | Phase::Aborted => return Err(BootstrapError::State),
        };
        if (kind != BootstrapKind::Abort && expected != (sender, kind))
            || *self.sequence(sender) != sequence
        {
            return Err(BootstrapError::State);
        }
        Ok(())
    }

    fn advance(
        &mut self,
        sender: BootstrapRole,
        kind: BootstrapKind,
        bytes: &[u8],
    ) -> Result<(), BootstrapError> {
        self.phase = match (kind, &self.phase) {
            (BootstrapKind::Request, Phase::Request) => Phase::Offer(self.request(sender, bytes)?),
            (BootstrapKind::Offer, Phase::Offer(request)) => {
                Phase::Accept(self.offer(sender, *request, bytes)?)
            }
            (BootstrapKind::Accept, Phase::Accept(offer))
                if bytes[..16] == offer.handoff_id && bytes[16] == 1 =>
            {
                Phase::Complete(*offer)
            }
            (BootstrapKind::Abort, _) if (1..=4).contains(&bytes[0]) => Phase::Aborted,
            _ => return Err(BootstrapError::Malformed),
        };
        let sequence = self.sequence(sender);
        *sequence = sequence.checked_add(1).ok_or(BootstrapError::State)?;
        Ok(())
    }

    fn update_plan(&mut self, sender: BootstrapRole, header: [u8; HEADER_LEN], ciphertext: &[u8]) {
        self.plan.update(&[sender as u8]);
        self.plan.update(&header);
        self.plan.update(
            &u16::try_from(ciphertext.len())
                .expect("bounded ciphertext")
                .to_be_bytes(),
        );
        self.plan.update(ciphertext);
    }

    fn request(&mut self, sender: BootstrapRole, bytes: &[u8]) -> Result<Request, BootstrapError> {
        let ([hi, lo, mode, identity], rest) =
            bytes.split_first_chunk().ok_or(BootstrapError::Malformed)?;
        let caps = u16::from_be_bytes([*hi, *lo]);
        let mask = match mode {
            1 => 0b001,
            2 => 0b110,
            3 => 0b1000,
            _ => return Err(BootstrapError::Malformed),
        };
        if caps & !CAPABILITY_MASK != 0 || caps & mask == 0 {
            return Err(BootstrapError::Malformed);
        }
        if let Cipher::Spake { caps_a, .. } = self.cipher
            && caps & !caps_a != 0
        {
            return Err(BootstrapError::Malformed);
        }
        self.identity(sender, *identity, rest)?;
        Ok(Request { caps, mode: *mode })
    }

    fn offer(
        &mut self,
        sender: BootstrapRole,
        request: Request,
        bytes: &[u8],
    ) -> Result<Offer, BootstrapError> {
        let (prefix, rest) = bytes
            .split_first_chunk::<32>()
            .ok_or(BootstrapError::Malformed)?;
        let handoff_id = *prefix.first_chunk::<16>().expect("bounded prefix");
        let ttl = u16::from_be_bytes([prefix[16], prefix[17]]);
        let role = prefix[18];
        let mode = prefix[19];
        // A Classic offer carries a six-byte address and an SDP UUID. Reject
        // cross-mode offers before reading either form's variable identity.
        if mode == 3 {
            const RFCOMM: u16 = 0x0008;
            let (fields, peer) = bytes
                .split_first_chunk::<43>()
                .ok_or(BootstrapError::Malformed)?;
            if role != 4
                || request.mode != mode
                || request.caps & RFCOMM == 0
                || handoff_id == [0; 16]
                || !(1..=MAX_TTL).contains(&ttl)
                || matches!(
                    &fields[20..26],
                    [0 | 2, 0, 0, 0, 0, 0] | [255, 255, 255, 255, 255, 255]
                )
                || fields[26..42] == [0; 16]
                || matches!(self.cipher, Cipher::Spake { caps_b, .. } if caps_b & RFCOMM == 0)
            {
                return Err(BootstrapError::Malformed);
            }
            self.identity(sender, fields[42], peer)?;
            return Ok(Offer {
                handoff_id,
                deadline: Instant::now() + Duration::from_secs(u64::from(ttl)),
            });
        }
        let band = prefix[20];
        let channel = u16::from_be_bytes([prefix[21], prefix[22]]);
        let address = Ipv4Addr::new(prefix[23], prefix[24], prefix[25], prefix[26]);
        let port = u16::from_be_bytes([prefix[27], prefix[28]]);
        let ssid = usize::from(prefix[29]);
        let passphrase = usize::from(prefix[30]);
        let identity = prefix[31];
        let role_cap = match (mode, role) {
            (1, 1) if band == 0 && channel == 0 && ssid == 0 && passphrase == 0 => 0b001,
            (2, 2 | 3)
                if (1..=32).contains(&ssid)
                    && (8..=63).contains(&passphrase)
                    && peer_proto::bootstrap::WifiBand::valid_channel(band, channel) =>
            {
                1 << (role - 1)
            }
            _ => return Err(BootstrapError::Malformed),
        };
        if mode != request.mode
            || request.caps & role_cap == 0
            || handoff_id == [0; 16]
            || !(1..=MAX_TTL).contains(&ttl)
            || port == 0
            || address.is_unspecified()
            || address.is_multicast()
            || address.is_broadcast()
            || address.is_loopback()
        {
            return Err(BootstrapError::Malformed);
        }
        if let Cipher::Spake { caps_b, .. } = self.cipher
            && role_cap & caps_b == 0
        {
            return Err(BootstrapError::Malformed);
        }
        self.identity(
            sender,
            identity,
            rest.get(ssid + passphrase..)
                .ok_or(BootstrapError::Malformed)?,
        )?;
        Ok(Offer {
            handoff_id,
            deadline: Instant::now() + Duration::from_secs(u64::from(ttl)),
        })
    }

    fn identity(
        &mut self,
        sender: BootstrapRole,
        flag: u8,
        bytes: &[u8],
    ) -> Result<(), BootstrapError> {
        if !self.cipher.is_spake() {
            return if flag == 0 && bytes.is_empty() {
                Ok(())
            } else {
                Err(BootstrapError::Malformed)
            };
        }
        let identity: PeerId = bytes.try_into().map_err(|_| BootstrapError::Malformed)?;
        if flag != 1 || (identity == self.local_peer) != (sender == self.role) {
            return Err(BootstrapError::Authentication);
        }
        if sender != self.role {
            self.remote_peer = Some(identity);
        }
        Ok(())
    }
}

fn aad(transcript: &[u8; 32], sender: BootstrapRole, header: [u8; HEADER_LEN]) -> Vec<u8> {
    [SPAKE_DOMAIN, &[0], transcript, &[sender as u8], &header].concat()
}

fn noise_error(error: &crate::noise::NoiseError) -> BootstrapError {
    match error {
        crate::noise::NoiseError::StalePin => BootstrapError::Revoked,
        _ => BootstrapError::Authentication,
    }
}

fn ensure_live(deadline: Instant) -> Result<(), BootstrapError> {
    if Instant::now() >= deadline {
        return Err(BootstrapError::Expired);
    }
    Ok(())
}

/// Accepted BLE handoff metadata and, for production, a fresh peer-bound V5 TLS connection.
pub struct PendingBootstrap {
    role: BootstrapRole,
    local_peer: PeerId,
    remote_peer: PeerId,
    handoff_id: [u8; 16],
    deadline: Instant,
    revocation_epoch: u64,
    transcript: [u8; 32],
    plan_digest: [u8; 32],
    proof_context: Vec<u8>,
    binding: Zeroizing<[u8; 32]>,
    noise_pin: Option<NoisePin>,
}

impl PendingBootstrap {
    /// Return the remote identity authenticated by the BLE channel.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.remote_peer
    }

    /// Return the accepted handoff identifier.
    #[must_use]
    pub fn handoff_id(&self) -> [u8; 16] {
        self.handoff_id
    }

    /// Return the absolute expiration of this handoff.
    #[must_use]
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Return the local epoch captured before bootstrap.
    #[must_use]
    pub fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    /// Return the shared BLE handshake transcript digest.
    #[must_use]
    pub fn transcript(&self) -> [u8; 32] {
        self.transcript
    }

    /// Return the digest of the handshake and the encrypted application records.
    #[must_use]
    pub fn plan_digest(&self) -> [u8; 32] {
        self.plan_digest
    }

    /// Check expiry and trust using the current local revocation epoch.
    ///
    /// Obtain the current epoch from the runtime's trust state at each use.
    ///
    /// # Errors
    ///
    /// Returns an error for expired or revoked handoffs.
    pub fn validate(&self, current_epoch: u64) -> Result<(), BootstrapError> {
        self.with_valid(current_epoch, || Ok(()))
    }

    /// Validates that this handoff came from an authenticated production Noise exchange.
    ///
    /// # Errors
    /// Rejects first pairings, expired handoffs and stale pins.
    pub fn validate_resume(&self, current_peer_epoch: u64) -> Result<(), BootstrapError> {
        if self.noise_pin.is_none() {
            return Err(BootstrapError::Authentication);
        }
        self.validate(current_peer_epoch)
    }

    /// Reject everything except a live production SPAKE2 handoff.
    ///
    /// # Errors
    /// Returns an error for a different bootstrap purpose, expiry or revocation.
    pub fn validate_pair(&self, current_epoch: u64) -> Result<(), BootstrapError> {
        if self.noise_pin.is_some() {
            return Err(BootstrapError::Authentication);
        }
        self.validate(current_epoch)
    }

    fn with_valid<T>(
        &self,
        current_epoch: u64,
        action: impl FnOnce() -> Result<T, BootstrapError>,
    ) -> Result<T, BootstrapError> {
        if current_epoch != self.revocation_epoch {
            return Err(BootstrapError::Revoked);
        }
        let live_action = || {
            ensure_live(self.deadline)?;
            action()
        };
        if let Some(pin) = &self.noise_pin {
            return pin
                .with_current(|| Ok(live_action()))
                .map_err(|_| BootstrapError::Revoked)?;
        }
        live_action()
    }

    /// Build an initiator TLS configuration pinned to the encrypted handoff identity.
    ///
    /// # Errors
    ///
    /// Returns an error for expiry, revocation, a role or identity mismatch, or TLS setup failure.
    pub fn client_config(
        &self,
        identity: &Identity,
        current_epoch: u64,
    ) -> Result<Arc<ClientConfig>, BootstrapError> {
        self.validate(current_epoch)?;
        if self.role != BootstrapRole::Initiator || identity.peer_id() != self.local_peer {
            return Err(BootstrapError::Authentication);
        }
        pending_client_config(identity, &PendingPin(self.remote_peer))
            .map_err(|_| BootstrapError::Authentication)
    }

    /// Build a responder TLS configuration pinned to the encrypted handoff identity.
    ///
    /// # Errors
    ///
    /// Returns an error for expiry, revocation, a role or identity mismatch, or TLS setup failure.
    pub fn server_config(
        &self,
        identity: &Identity,
        current_epoch: u64,
    ) -> Result<Arc<ServerConfig>, BootstrapError> {
        self.validate(current_epoch)?;
        if self.role != BootstrapRole::Responder || identity.peer_id() != self.local_peer {
            return Err(BootstrapError::Authentication);
        }
        pending_server_config(identity, &PendingPin(self.remote_peer))
            .map_err(|_| BootstrapError::Authentication)
    }

    /// Consume this handoff and bind its proof to an authenticated TLS connection's exporter.
    ///
    /// # Errors
    ///
    /// Returns an error for expiry, revocation, or failed V5 TLS authentication.
    pub fn into_tls_proof(
        self,
        current_epoch: u64,
        connection: &Connection,
    ) -> Result<BootstrapProof, BootstrapError> {
        match connection {
            Connection::Client(client) => self.into_client_tls_proof(current_epoch, client),
            Connection::Server(server) => self.into_server_tls_proof(current_epoch, server),
        }
    }

    /// Bind this initiator handoff to a completed client TLS connection.
    ///
    /// # Errors
    /// Rejects an ineligible handoff or a failed TLS identity or exporter check.
    pub fn into_client_tls_proof(
        self,
        current_epoch: u64,
        connection: &ClientConnection,
    ) -> Result<BootstrapProof, BootstrapError> {
        let (pin, message) = self.proof_material(
            current_epoch,
            BootstrapRole::Initiator,
            connection,
            |key, context| {
                connection
                    .export_keying_material(key, EXPORTER_LABEL, Some(context))
                    .map(|_| ())
            },
        )?;
        Ok(self.finish_proof(pin, message))
    }

    /// Bind this responder handoff to a completed server TLS connection.
    ///
    /// # Errors
    /// Rejects an ineligible handoff or a failed TLS identity or exporter check.
    pub fn into_server_tls_proof(
        self,
        current_epoch: u64,
        connection: &ServerConnection,
    ) -> Result<BootstrapProof, BootstrapError> {
        let (pin, message) = self.server_proof_material(current_epoch, connection)?;
        Ok(self.finish_proof(pin, message))
    }

    /// Precheck a client proof before claiming a pending server handoff.
    /// A successful check yields no pin. Verify the claimed proof again at admission.
    ///
    /// # Errors
    /// Rejects an ineligible handoff, TLS identity, or incorrect client proof.
    pub fn check_client_tag(
        &self,
        current_epoch: u64,
        connection: &ServerConnection,
        tag: &[u8],
    ) -> Result<(), BootstrapError> {
        let (_, mut message) = self.server_proof_material(current_epoch, connection)?;
        self.verify_tag(current_epoch, &mut message, tag)
    }

    fn server_proof_material(
        &self,
        current_epoch: u64,
        connection: &ServerConnection,
    ) -> Result<(AuthenticatedPin, Zeroizing<Vec<u8>>), BootstrapError> {
        self.proof_material(
            current_epoch,
            BootstrapRole::Responder,
            connection,
            |key, context| {
                connection
                    .export_keying_material(key, EXPORTER_LABEL, Some(context))
                    .map(|_| ())
            },
        )
    }

    fn proof_material(
        &self,
        current_epoch: u64,
        role: BootstrapRole,
        connection: &CommonState,
        export: impl FnOnce(&mut [u8], &[u8]) -> Result<(), rustls::Error>,
    ) -> Result<(AuthenticatedPin, Zeroizing<Vec<u8>>), BootstrapError> {
        self.validate(current_epoch)?;
        if self.role != role {
            return Err(BootstrapError::Authentication);
        }
        let pin = PendingPin(self.remote_peer)
            .authenticate(connection)
            .map_err(|_| BootstrapError::Authentication)?;
        let mut exporter = Zeroizing::new([0; 32]);
        export(exporter.as_mut(), &self.proof_context)
            .map_err(|_| BootstrapError::Authentication)?;
        self.validate(current_epoch)?;
        let mut message = Zeroizing::new(self.proof_context.clone());
        message.reserve_exact(exporter.len() + 1);
        message.extend_from_slice(&*exporter);
        Ok((pin, message))
    }

    fn finish_proof(self, pin: AuthenticatedPin, message: Zeroizing<Vec<u8>>) -> BootstrapProof {
        BootstrapProof {
            pin: self.noise_pin.is_none().then_some(pin),
            pending: self,
            message,
        }
    }

    fn verify_tag(
        &self,
        current_epoch: u64,
        message: &mut Vec<u8>,
        tag: &[u8],
    ) -> Result<(), BootstrapError> {
        self.with_valid(current_epoch, || {
            let key = hmac::Key::new(hmac::HMAC_SHA256, &*self.binding);
            message.push(self.role.peer() as u8);
            hmac::verify(&key, message, tag).map_err(|_| BootstrapError::Authentication)
        })
    }
}

/// A TLS exporter proof for a single accepted BLE handoff.
pub struct BootstrapProof {
    pin: Option<AuthenticatedPin>,
    pending: PendingBootstrap,
    message: Zeroizing<Vec<u8>>,
}

impl BootstrapProof {
    /// Produce the tag for this peer's ordered role.
    ///
    /// # Errors
    ///
    /// Returns an error if the handoff expired or the trust epoch changed.
    pub fn tag(&self, current_epoch: u64) -> Result<[u8; 32], BootstrapError> {
        self.pending.with_valid(current_epoch, || {
            let key = hmac::Key::new(hmac::HMAC_SHA256, &*self.pending.binding);
            let mut context = hmac::Context::with_key(&key);
            context.update(&self.message);
            context.update(&[self.pending.role as u8]);
            context
                .sign()
                .as_ref()
                .try_into()
                .map_err(|_| BootstrapError::Authentication)
        })
    }

    /// Consume the proof and verify the remote peer's ordered role.
    ///
    /// Successful first pairing yields the authenticated pin for persistence. Successful
    /// Noise resumption yields `None`.
    ///
    /// The caller must read the current epoch and serialize proof verification and any
    /// subsequent pin commit with revocation in the same live trust state.
    ///
    /// # Errors
    ///
    /// Returns an error for expiry, revocation, or an incorrect peer proof.
    pub fn verify_peer(
        self,
        current_epoch: u64,
        tag: &[u8],
    ) -> Result<Option<AuthenticatedPin>, BootstrapError> {
        let mut message = self.message;
        self.pending.verify_tag(current_epoch, &mut message, tag)?;
        Ok(self.pin)
    }
}

#[cfg(test)]
mod tests;
