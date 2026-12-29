//! PSK-authenticated BLE resumption using `Noise_NNpsk0_25519_ChaChaPoly_SHA256`.

mod state;
#[cfg(test)]
mod tests;

use ring::{agreement, rand::SystemRandom};
use zeroize::Zeroizing;

use self::state::{CipherState, PUBLIC_LEN, SymmetricState, TAG_LEN, sha256};
use crate::{
    Error, Identity, PeerId, PinStore,
    bootstrap::{BootstrapChannel, BootstrapError, BootstrapKind, BootstrapRole},
    storage::NoisePin,
};

const PROLOGUE: &[u8] = b"peer-connection\0ble-bootstrap\x01NNpsk0";

/// Size of each BLE Noise handshake message with an empty payload.
pub const HANDSHAKE_LEN: usize = PUBLIC_LEN + TAG_LEN;

/// A terminal BLE Noise handshake, transport, or PSK provisioning failure.
#[derive(Debug, thiserror::Error)]
pub enum NoiseError {
    /// A handshake or transport record has an invalid size.
    #[error("invalid BLE Noise record length")]
    Size,
    /// No PSK was provisioned for the expected peer.
    #[error("no BLE resumption PSK for peer")]
    NoPsk,
    /// A ciphertext or ephemeral key failed authentication.
    #[error("BLE Noise authentication failed")]
    Authentication,
    /// The pin or PSK changed after an operation started.
    #[error("BLE Noise pin changed")]
    StalePin,
    /// The authenticated session already supplied the current PSK.
    #[error("BLE Noise rotation requires a new TLS session")]
    ReusedPsk,
    /// Provisioning would exceed the allowed number of active PSKs.
    #[error("BLE Noise PSK limit reached")]
    CandidateLimit,
    /// Too many failed or unconfirmed responder attempts in the current window.
    #[error("BLE Noise responder attempt limit reached")]
    RateLimited,
    /// The initiator has already confirmed a request for this Init.
    #[error("replayed BLE Noise Init")]
    Replay,
    /// The transport counter has reached the reserved maximum nonce.
    #[error("BLE Noise nonce exhausted")]
    Exhausted,
    /// A local identity, trust store, random generator or TLS operation failed.
    #[error(transparent)]
    Security(#[from] Error),
    /// The first encrypted application record was not a valid Request.
    #[error(transparent)]
    Request(#[from] BootstrapError),
}

/// An initiator waiting for its single Noise Reply.
pub struct NoiseInitiator {
    state: SymmetricState,
    private: agreement::EphemeralPrivateKey,
    local: PeerId,
    pin: NoisePin,
}

impl NoiseInitiator {
    /// Start a BLE resume attempt for a pinned peer and return the encrypted Init.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer lacks a current PSK or ephemeral generation fails.
    pub fn start(
        identity: &Identity,
        pins: &PinStore,
        expected: PeerId,
    ) -> Result<(Self, [u8; HANDSHAKE_LEN]), NoiseError> {
        let (pin, psk) = pins
            .noise_candidates(identity, Some(expected))?
            .pop()
            .ok_or(NoiseError::NoPsk)?;
        let local = identity.peer_id();
        let mut state = SymmetricState::new(&prologue(local, expected), &psk)?;
        let private = generate_ephemeral()?;
        let init = send_init(&mut state, &private, &[])?;
        pin.ensure_current()?;
        Ok((
            Self {
                state,
                private,
                local,
                pin,
            },
            fixed_handshake(init),
        ))
    }

    /// Authenticate the Reply and prepare the channel to send its first encrypted Request.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid reply or stale pin.
    pub fn finish(mut self, reply: &[u8]) -> Result<BootstrapChannel, NoiseError> {
        let (remote, payload) = handshake_parts(reply)?;
        receive_reply(&mut self.state, self.private, remote, payload)?;
        self.pin.ensure_current()?;
        channel(self.state, BootstrapRole::Initiator, self.local, self.pin)
    }
}

/// A responder waiting for an authenticated Request after sending its Noise Reply.
pub struct NoiseResponder {
    channel: BootstrapChannel,
    confirmation: PinConfirmation,
}

struct PinConfirmation {
    pin: NoisePin,
    init_hash: [u8; 32],
    attempt: crate::storage::NoiseAttempt,
}

impl NoiseResponder {
    /// Verify a Noise Init and generate a fresh Reply. With no expected peer, try all
    /// active PSKs, up to the store's fixed limit. The first packet reserves one attempt
    /// within a bounded window. Replay state is recorded after a valid Request.
    /// Run on a blocking worker. For BLE listeners, use [`Self::reply_scoped`]
    /// to limit how much of the shared budget one link can consume.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, incorrect or replayed Init, or local key failure.
    pub fn reply(
        identity: &Identity,
        pins: &PinStore,
        expected: Option<PeerId>,
        init: &[u8],
    ) -> Result<(Self, [u8; HANDSHAKE_LEN]), NoiseError> {
        Self::reply_scoped(identity, pins, expected, init, None)
    }

    /// As for [`Self::reply`], with an additional unnamed-attempt limit per
    /// local BLE link. Pass the local (generation, link ID) pair. Neither field
    /// should come from the wire. After four unconfirmed attempts on one link
    /// or 32 across all unnamed links, wait for the ten-second window to reset.
    /// Call from a blocking worker, as candidate verification is synchronous.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::reply`], including rate limits.
    pub fn reply_scoped(
        identity: &Identity,
        pins: &PinStore,
        expected: Option<PeerId>,
        init: &[u8],
        link: Option<(u64, u64)>,
    ) -> Result<(Self, [u8; HANDSHAKE_LEN]), NoiseError> {
        let (remote, payload) = handshake_parts(init)?;
        let init_hash = sha256(&[init]);
        pins.reject_confirmed_init(&init_hash)?;
        let attempt = pins.reserve_noise_attempt(expected, link)?;
        let local = identity.peer_id();
        let mut matched = None;
        let mut ambiguous = false;
        for (pin, psk) in pins.noise_candidates(identity, expected)? {
            let mut state = SymmetricState::new(&prologue(pin.peer, local), &psk)?;
            if receive_init(&mut state, remote, payload).is_ok() {
                ambiguous |= matched.replace((pin, state)).is_some();
            }
        }
        if ambiguous {
            return Err(NoiseError::Authentication);
        }
        let (pin, mut state) = matched.ok_or(NoiseError::Authentication)?;
        let private = generate_ephemeral()?;
        let reply = send_reply(&mut state, private, remote, &[])?;
        pin.ensure_current()?;
        let channel = channel(state, BootstrapRole::Responder, local, pin.clone())?;
        Ok((
            Self {
                channel,
                confirmation: PinConfirmation {
                    pin,
                    init_hash,
                    attempt,
                },
            },
            fixed_handshake(reply),
        ))
    }

    /// Authenticate the Request and return the identity of the matching current pin.
    ///
    /// # Errors
    /// Rejects missing pins, replay, stale trust or invalid ciphertext.
    pub fn confirm_with_peer(
        self,
        sequence: u16,
        ciphertext: &[u8],
    ) -> Result<(BootstrapChannel, Zeroizing<Vec<u8>>, PeerId), NoiseError> {
        let peer = self.confirmation.pin.peer;
        let (channel, plaintext) = self.confirm(sequence, ciphertext)?;
        Ok((channel, plaintext, peer))
    }

    /// Confirm possession of both the current PSK and ephemeral key with a valid Request.
    /// Only a successful call releases the channel for responding to the Request.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed Request, replay or stale pin.
    pub fn confirm(
        mut self,
        sequence: u16,
        ciphertext: &[u8],
    ) -> Result<(BootstrapChannel, Zeroizing<Vec<u8>>), NoiseError> {
        let request = self
            .channel
            .open(BootstrapKind::Request, sequence, ciphertext)
            .map_err(|error| match error {
                BootstrapError::Revoked => NoiseError::StalePin,
                _ => NoiseError::Request(error),
            })?;
        let confirmation = self.confirmation;
        confirmation
            .pin
            .confirm_init(confirmation.init_hash, &confirmation.attempt)?;
        Ok((self.channel, request))
    }
}

pub(crate) struct NoiseTransport {
    outbound: CipherState,
    inbound: CipherState,
    pin: NoisePin,
}

impl NoiseTransport {
    pub(crate) fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        self.pin
            .with_current(|| self.outbound.encrypt(&[], plaintext))
    }

    pub(crate) fn open(&mut self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, NoiseError> {
        self.pin
            .with_current(|| self.inbound.decrypt(&[], ciphertext))
    }

    pub(crate) fn pin(&self) -> &NoisePin {
        &self.pin
    }
}

fn channel(
    state: SymmetricState,
    role: BootstrapRole,
    local: PeerId,
    pin: NoisePin,
) -> Result<BootstrapChannel, NoiseError> {
    let transcript = state.transcript();
    let binding = state.binding();
    let (initiator, responder) = state.split()?;
    let (outbound, inbound) = match role {
        BootstrapRole::Initiator => (initiator, responder),
        BootstrapRole::Responder => (responder, initiator),
    };
    let (remote, epoch) = (pin.peer, pin.epoch);
    let transport = NoiseTransport {
        outbound,
        inbound,
        pin,
    };
    Ok(BootstrapChannel::from_noise(
        role, transcript, binding, transport, local, remote, epoch,
    ))
}

fn prologue(initiator: PeerId, responder: PeerId) -> [u8; PROLOGUE.len() + 64] {
    let mut prologue = [0; PROLOGUE.len() + 64];
    prologue[..PROLOGUE.len()].copy_from_slice(PROLOGUE);
    prologue[PROLOGUE.len()..PROLOGUE.len() + 32].copy_from_slice(&initiator);
    prologue[PROLOGUE.len() + 32..].copy_from_slice(&responder);
    prologue
}

fn generate_ephemeral() -> Result<agreement::EphemeralPrivateKey, NoiseError> {
    agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
        .map_err(|_| Error::Random.into())
}

fn handshake_parts(message: &[u8]) -> Result<(&[u8], &[u8]), NoiseError> {
    if message.len() != HANDSHAKE_LEN {
        return Err(NoiseError::Size);
    }
    Ok(message.split_at(PUBLIC_LEN))
}

fn fixed_handshake(message: Vec<u8>) -> [u8; HANDSHAKE_LEN] {
    message.try_into().expect("empty Noise handshake payload")
}

fn send_init(
    state: &mut SymmetricState,
    private: &agreement::EphemeralPrivateKey,
    payload: &[u8],
) -> Result<Vec<u8>, NoiseError> {
    let public = private
        .compute_public_key()
        .map_err(|_| NoiseError::Authentication)?;
    state.mix_ephemeral(public.as_ref())?;
    let mut message = public.as_ref().to_vec();
    message.extend(state.encrypt_payload(payload)?);
    Ok(message)
}

fn receive_init(
    state: &mut SymmetricState,
    remote: &[u8],
    payload: &[u8],
) -> Result<Zeroizing<Vec<u8>>, NoiseError> {
    state.mix_ephemeral(remote)?;
    state.decrypt_payload(payload)
}

fn send_reply(
    state: &mut SymmetricState,
    private: agreement::EphemeralPrivateKey,
    remote: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, NoiseError> {
    let public = private
        .compute_public_key()
        .map_err(|_| NoiseError::Authentication)?;
    state.mix_ephemeral(public.as_ref())?;
    state.mix_dh(private, remote)?;
    let mut message = public.as_ref().to_vec();
    message.extend(state.encrypt_payload(payload)?);
    Ok(message)
}

fn receive_reply(
    state: &mut SymmetricState,
    private: agreement::EphemeralPrivateKey,
    remote: &[u8],
    payload: &[u8],
) -> Result<Zeroizing<Vec<u8>>, NoiseError> {
    state.mix_ephemeral(remote)?;
    state.mix_dh(private, remote)?;
    state.decrypt_payload(payload)
}
