//! PSK-authenticated BLE resumption using `Noise_NNpsk0_25519_ChaChaPoly_SHA256`.

mod state;
#[cfg(test)]
mod tests;

use std::time::Instant;

use ring::{agreement, rand::SystemRandom};
use zeroize::Zeroizing;

use self::state::{CipherState, PUBLIC_LEN, SymmetricState, TAG_LEN, sha256};
use crate::{
    Error, Identity, PeerId, PinStore,
    bootstrap::{
        BootstrapChannel, BootstrapError, BootstrapKind, BootstrapRole,
        diagnostic::{REVOCATION_EPOCH, peer_id},
    },
    storage::NoisePin,
};

const PROLOGUE: &[u8] = b"peer-connection\0ble-bootstrap\x01NNpsk0";
const DIAGNOSTIC_PROLOGUE: &[u8] = b"peer-connection\0ble-bootstrap-diagnostic\x01NNpsk0";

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
    pin: Option<NoisePin>,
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
        Self::start_exchange(local, Some(pin), &prologue(local, expected), &psk)
    }

    pub(crate) fn start_diagnostic(
        psk: &[u8; 32],
    ) -> Result<(Self, [u8; HANDSHAKE_LEN]), NoiseError> {
        Self::start_exchange(
            peer_id(BootstrapRole::Initiator),
            None,
            &diagnostic_prologue(),
            psk,
        )
    }

    fn start_exchange(
        local: PeerId,
        pin: Option<NoisePin>,
        prologue: &[u8],
        psk: &[u8; 32],
    ) -> Result<(Self, [u8; HANDSHAKE_LEN]), NoiseError> {
        let mut state = SymmetricState::new(prologue, psk)?;
        let private = generate_ephemeral()?;
        let init = send_init(&mut state, &private, &[])?;
        if let Some(pin) = &pin {
            pin.ensure_current()?;
        }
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
        if let Some(pin) = &self.pin {
            pin.ensure_current()?;
        }
        channel(self.state, BootstrapRole::Initiator, self.local, self.pin)
    }
}

/// A responder waiting for an authenticated Request after sending its Noise Reply.
pub struct NoiseResponder {
    channel: BootstrapChannel,
    confirmation: Option<PinConfirmation>,
}

struct PinConfirmation {
    pin: NoisePin,
    init_hash: [u8; 32],
    attempt: Instant,
}

impl NoiseResponder {
    /// Verify a Noise Init and generate a fresh Reply. With no expected peer, try all
    /// active PSKs, up to the store's fixed limit. The first packet reserves one attempt
    /// within a bounded window. Replay state is recorded after a valid Request.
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
        let attempt = pins.reserve_noise_attempt()?;
        let (remote, payload) = handshake_parts(init)?;
        let init_hash = sha256(&[init]);
        pins.reject_confirmed_init(&init_hash)?;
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
        let (pin, state) = matched.ok_or(NoiseError::Authentication)?;
        Self::respond(
            local,
            state,
            remote,
            Some(PinConfirmation {
                pin,
                init_hash,
                attempt,
            }),
        )
    }

    pub(crate) fn reply_diagnostic(
        psk: &[u8; 32],
        init: &[u8],
    ) -> Result<(Self, [u8; HANDSHAKE_LEN]), NoiseError> {
        let (remote, payload) = handshake_parts(init)?;
        let mut state = SymmetricState::new(&diagnostic_prologue(), psk)?;
        receive_init(&mut state, remote, payload)?;
        Self::respond(peer_id(BootstrapRole::Responder), state, remote, None)
    }

    fn respond(
        local: PeerId,
        mut state: SymmetricState,
        remote: &[u8],
        confirmation: Option<PinConfirmation>,
    ) -> Result<(Self, [u8; HANDSHAKE_LEN]), NoiseError> {
        let private = generate_ephemeral()?;
        let reply = send_reply(&mut state, private, remote, &[])?;
        let pin = confirmation.as_ref().map(|confirmation| &confirmation.pin);
        if let Some(pin) = pin {
            pin.ensure_current()?;
        }
        let channel = channel(state, BootstrapRole::Responder, local, pin.cloned())?;
        Ok((
            Self {
                channel,
                confirmation,
            },
            fixed_handshake(reply),
        ))
    }

    /// Authenticate the Request and return the identity of the matching current pin.
    /// Diagnostic channels have no authenticated pin and cannot use this entry point.
    ///
    /// # Errors
    /// Rejects missing pins, replay, stale trust or invalid ciphertext.
    pub fn confirm_with_peer(
        self,
        sequence: u16,
        ciphertext: &[u8],
    ) -> Result<(BootstrapChannel, Zeroizing<Vec<u8>>, PeerId), NoiseError> {
        let peer = self
            .confirmation
            .as_ref()
            .ok_or(NoiseError::Authentication)?
            .pin
            .peer;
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
        if let Some(confirmation) = self.confirmation {
            confirmation
                .pin
                .confirm_init(confirmation.init_hash, confirmation.attempt)?;
        }
        Ok((self.channel, request))
    }
}

pub(crate) struct NoiseTransport {
    outbound: CipherState,
    inbound: CipherState,
    pin: Option<NoisePin>,
}

impl NoiseTransport {
    pub(crate) fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        match &self.pin {
            Some(pin) => pin.with_current(|| self.outbound.encrypt(&[], plaintext)),
            None => self.outbound.encrypt(&[], plaintext),
        }
    }

    pub(crate) fn open(&mut self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, NoiseError> {
        match &self.pin {
            Some(pin) => pin.with_current(|| self.inbound.decrypt(&[], ciphertext)),
            None => self.inbound.decrypt(&[], ciphertext),
        }
    }

    pub(crate) fn pin(&self) -> Option<&NoisePin> {
        self.pin.as_ref()
    }
}

fn channel(
    state: SymmetricState,
    role: BootstrapRole,
    local: PeerId,
    pin: Option<NoisePin>,
) -> Result<BootstrapChannel, NoiseError> {
    let transcript = state.transcript();
    let binding = state.binding();
    let (initiator, responder) = state.split()?;
    let (outbound, inbound) = match role {
        BootstrapRole::Initiator => (initiator, responder),
        BootstrapRole::Responder => (responder, initiator),
    };
    let (remote, epoch) = pin.as_ref().map_or_else(
        || (peer_id(role.peer()), REVOCATION_EPOCH),
        |pin| (pin.peer, pin.epoch),
    );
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

fn diagnostic_prologue() -> [u8; DIAGNOSTIC_PROLOGUE.len() + 64] {
    // A local diagnostic PSK cannot authenticate against the production Noise context.
    let mut prologue = [0; DIAGNOSTIC_PROLOGUE.len() + 64];
    prologue[..DIAGNOSTIC_PROLOGUE.len()].copy_from_slice(DIAGNOSTIC_PROLOGUE);
    prologue[DIAGNOSTIC_PROLOGUE.len()..DIAGNOSTIC_PROLOGUE.len() + 32]
        .copy_from_slice(&peer_id(BootstrapRole::Initiator));
    prologue[DIAGNOSTIC_PROLOGUE.len() + 32..].copy_from_slice(&peer_id(BootstrapRole::Responder));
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
