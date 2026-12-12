use std::{
    num::NonZeroU32,
    time::{Duration, Instant},
};

use pakery_core::crypto::CpaceGroup;
use pakery_crypto::{P256Group, Spake2P256};
use pakery_spake2::{PartyA, PartyAState, PartyB, PartyBState, Spake2Output};
use rand::{SeedableRng, rngs::StdRng};
use ring::{digest, pbkdf2, rand::SecureRandom};
use zeroize::Zeroizing;

use super::{BootstrapChannel, BootstrapError, BootstrapHello, BootstrapRole, Purpose};
use crate::PeerId;

const ITERATIONS: NonZeroU32 = NonZeroU32::new(100_000).unwrap();
const DOMAIN: &[u8] = b"peer-connection/ble-bootstrap/v1/SPAKE2-P256-SHA256";
const DIAGNOSTIC_DOMAIN: &[u8] = b"peer-connection/ble-bootstrap/diagnostic/v1/SPAKE2-P256-SHA256";
const PARTY_A: &[u8] = b"initiator";
const PARTY_B: &[u8] = b"responder";

/// A six-digit secret for one BLE pairing attempt.
pub struct SpakeInvitation {
    code: Zeroizing<[u8; 6]>,
    deadline: Instant,
}

impl SpakeInvitation {
    /// Create an invitation from a code entered locally.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid digits or an invalid lifetime.
    pub fn new(code: &str, lifetime: Duration) -> Result<Self, BootstrapError> {
        if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(BootstrapError::InvalidCode);
        }
        let mut invitation = Self::with_lifetime(lifetime)?;
        invitation.code.copy_from_slice(code.as_bytes());
        Ok(invitation)
    }

    /// Create an invitation with a uniformly generated six-digit code.
    ///
    /// # Errors
    ///
    /// Returns an error for entropy failure or an invalid lifetime.
    pub fn generate(lifetime: Duration) -> Result<Self, BootstrapError> {
        const RANGE: u32 = 1_000_000;
        const LIMIT: u32 = (u32::MAX / RANGE) * RANGE;
        let mut invitation = Self::with_lifetime(lifetime)?;
        let random = ring::rand::SystemRandom::new();
        let mut bytes = Zeroizing::new([0; 4]);
        let mut sample = Zeroizing::new(0_u32);
        loop {
            random
                .fill(bytes.as_mut())
                .map_err(|_| BootstrapError::Random)?;
            *sample = u32::from_be_bytes(*bytes);
            if *sample < LIMIT {
                break;
            }
        }
        *sample %= RANGE;
        for digit in invitation.code.iter_mut().rev() {
            *digit = b'0' + (*sample % 10).to_le_bytes()[0];
            *sample /= 10;
        }
        Ok(invitation)
    }

    fn with_lifetime(lifetime: Duration) -> Result<Self, BootstrapError> {
        let deadline = Instant::now()
            .checked_add(lifetime)
            .ok_or(BootstrapError::Expired)?;
        if lifetime.is_zero() {
            return Err(BootstrapError::Expired);
        }
        Ok(Self {
            code: Zeroizing::new([0; 6]),
            deadline,
        })
    }

    /// Borrow the digits for display to the local user.
    ///
    /// # Errors
    ///
    /// Returns an error when the invitation has expired.
    pub fn code(&self) -> Result<&[u8; 6], BootstrapError> {
        ensure_live(self.deadline)?;
        Ok(&self.code)
    }
}

enum State {
    A(PartyAState<Spake2P256>),
    B(PartyBState<Spake2P256>),
}

/// A single BLE SPAKE2 exchange awaiting the remote key share.
pub struct SpakeExchange {
    state: State,
    point: [u8; 65],
    digest: digest::Context,
    context: Context,
}

struct Context {
    role: BootstrapRole,
    local_peer: PeerId,
    caps_a: u16,
    caps_b: u16,
    invitation_deadline: Instant,
    revocation_epoch: u64,
    purpose: Purpose,
}

impl SpakeExchange {
    /// Consume an invitation and bind both role-ordered BLE hellos to its exchange.
    ///
    /// Capture the current local revocation epoch for the eventual TLS handoff.
    ///
    /// # Errors
    ///
    /// Returns an error for an expired invitation, reflected hello, entropy failure, or SPAKE2
    /// failure.
    pub fn start(
        role: BootstrapRole,
        local_hello: BootstrapHello,
        remote_hello: BootstrapHello,
        invitation: SpakeInvitation,
        local_peer: PeerId,
        revocation_epoch: u64,
    ) -> Result<Self, BootstrapError> {
        Self::start_with_purpose(
            role,
            local_hello,
            remote_hello,
            invitation,
            local_peer,
            revocation_epoch,
            Purpose::Production,
        )
    }

    pub(super) fn start_with_purpose(
        role: BootstrapRole,
        local_hello: BootstrapHello,
        remote_hello: BootstrapHello,
        invitation: SpakeInvitation,
        local_peer: PeerId,
        revocation_epoch: u64,
        purpose: Purpose,
    ) -> Result<Self, BootstrapError> {
        ensure_live(invitation.deadline)?;
        let (a, b) = role.ordered(local_hello, remote_hello);
        if a.0[..32] == b.0[..32] {
            return Err(BootstrapError::Authentication);
        }

        // Keep diagnostic codes in their own transcript domain even if a code is reused.
        let domain = match purpose {
            Purpose::Production => DOMAIN,
            Purpose::Diagnostic => DIAGNOSTIC_DOMAIN,
        };
        let aad = [
            domain,
            &[0, BootstrapRole::Initiator as u8],
            &a.0,
            &[BootstrapRole::Responder as u8],
            &b.0,
        ]
        .concat();
        let mut wide = Zeroizing::new([0; 64]);
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA512,
            ITERATIONS,
            &aad,
            invitation.code.as_slice(),
            wide.as_mut(),
        );
        let deadline = invitation.deadline;
        drop(invitation);
        let scalar = Zeroizing::new(
            P256Group::scalar_from_wide_bytes(wide.as_slice())
                .map_err(|_| BootstrapError::Authentication)?,
        );
        drop(wide);
        // StdRng's opaque state is held only during pakery's key generation.
        let mut rng =
            StdRng::try_from_rng(&mut rand::rngs::SysRng).map_err(|_| BootstrapError::Random)?;
        let exchange = match role {
            BootstrapRole::Initiator => {
                PartyA::<Spake2P256>::start(&scalar, PARTY_A, PARTY_B, &aad, &mut rng)
                    .map(|(point, state)| (point, State::A(state)))
            }
            BootstrapRole::Responder => {
                PartyB::<Spake2P256>::start(&scalar, PARTY_A, PARTY_B, &aad, &mut rng)
                    .map(|(point, state)| (point, State::B(state)))
            }
        };
        let (point, state) = exchange.map_err(|_| BootstrapError::Authentication)?;
        ensure_live(deadline)?;
        let mut digest = digest::Context::new(&digest::SHA256);
        digest.update(&aad);
        Ok(Self {
            point: point
                .try_into()
                .map_err(|_| BootstrapError::Authentication)?,
            state,
            digest,
            context: Context {
                role,
                local_peer,
                caps_a: a.capabilities(),
                caps_b: b.capabilities(),
                invitation_deadline: deadline,
                revocation_epoch,
                purpose,
            },
        })
    }

    /// Return the local 65-byte uncompressed SEC1 SPAKE2 share.
    ///
    /// # Errors
    ///
    /// Returns an error when the invitation has expired.
    pub fn point(&self) -> Result<&[u8; 65], BootstrapError> {
        ensure_live(self.context.invitation_deadline)?;
        Ok(&self.point)
    }

    /// Process the remote 65-byte SEC1 key share, consuming this exchange.
    ///
    /// # Errors
    ///
    /// Returns an error for an expired invitation or an invalid or reflected point.
    pub fn receive(mut self, peer_point: &[u8]) -> Result<SpakeConfirmation, BootstrapError> {
        ensure_live(self.context.invitation_deadline)?;
        if peer_point.len() != 65 || peer_point[0] != 4 || peer_point == self.point {
            return Err(BootstrapError::Authentication);
        }
        let (a, b) = self.context.role.ordered(self.point.as_slice(), peer_point);
        self.digest.update(a);
        self.digest.update(b);
        let output = match self.state {
            State::A(state) => state.finish(peer_point),
            State::B(state) => state.finish(peer_point),
        }
        .map_err(|_| BootstrapError::Authentication)?;
        let state = ConfirmState {
            context: self.context,
            digest: self.digest,
            output,
        };
        Ok(match state.context.role {
            BootstrapRole::Initiator => SpakeConfirmation::Initiator(InitiatorConfirmation(state)),
            BootstrapRole::Responder => SpakeConfirmation::Responder(ResponderConfirmation(state)),
        })
    }
}

/// Role-specific first confirmation action.
pub enum SpakeConfirmation {
    /// The initiator sends its tag first.
    Initiator(InitiatorConfirmation),
    /// The responder must verify the initiator's tag first.
    Responder(ResponderConfirmation),
}

struct ConfirmState {
    context: Context,
    digest: digest::Context,
    output: Spake2Output,
}

impl ConfirmState {
    fn tag(&self) -> Result<[u8; 32], BootstrapError> {
        ensure_live(self.context.invitation_deadline)?;
        self.output
            .confirmation_mac
            .as_slice()
            .try_into()
            .map_err(|_| BootstrapError::Authentication)
    }

    fn verify(self, peer_tag: &[u8]) -> Result<BootstrapChannel, BootstrapError> {
        ensure_live(self.context.invitation_deadline)?;
        self.output
            .verify_peer_confirmation(peer_tag)
            .map_err(|_| BootstrapError::Authentication)?;
        let (a, b) = self
            .context
            .role
            .ordered(self.output.confirmation_mac.as_slice(), peer_tag);
        let mut digest = self.digest;
        digest.update(a);
        digest.update(b);
        let transcript = digest.finish().as_ref().try_into().expect("SHA-256 length");
        BootstrapChannel::from_spake(
            self.context.role,
            self.context.local_peer,
            (self.context.caps_a, self.context.caps_b),
            self.context.revocation_epoch,
            transcript,
            self.output.session_key.as_bytes(),
            self.context.purpose,
        )
    }
}

/// An initiator that can now send its single confirmation tag.
pub struct InitiatorConfirmation(ConfirmState);

impl InitiatorConfirmation {
    /// Consume this state and produce the initiator's 32-byte tag.
    ///
    /// # Errors
    ///
    /// Returns an error for an expired invitation.
    pub fn send(self) -> Result<([u8; 32], WaitingForResponder), BootstrapError> {
        let tag = self.0.tag()?;
        Ok((tag, WaitingForResponder(self.0)))
    }
}

/// A responder that must authenticate the initiator before sending confirmation.
pub struct ResponderConfirmation(ConfirmState);

impl ResponderConfirmation {
    /// Verify the initiator's tag and produce the responder's 32-byte tag and secured channel.
    ///
    /// # Errors
    ///
    /// Returns an error for an expired invitation or an incorrect tag.
    pub fn receive(self, tag: &[u8]) -> Result<([u8; 32], BootstrapChannel), BootstrapError> {
        let local_tag = self.0.tag()?;
        let channel = self.0.verify(tag)?;
        Ok((local_tag, channel))
    }
}

/// Initiator awaiting the responder's confirmation tag.
pub struct WaitingForResponder(ConfirmState);

impl WaitingForResponder {
    /// Verify the responder's tag and produce the secured channel.
    ///
    /// # Errors
    ///
    /// Returns an error for an expired invitation or an incorrect tag.
    pub fn receive(self, tag: &[u8]) -> Result<BootstrapChannel, BootstrapError> {
        self.0.verify(tag)
    }
}

fn ensure_live(deadline: Instant) -> Result<(), BootstrapError> {
    if Instant::now() >= deadline {
        return Err(BootstrapError::Expired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootstrap::BootstrapKind;

    fn invitation(code: &str) -> SpakeInvitation {
        SpakeInvitation::new(code, Duration::from_secs(60)).unwrap()
    }

    fn confirms(
        a_code: &str,
        b_code: &str,
        tamper: bool,
    ) -> (InitiatorConfirmation, ResponderConfirmation) {
        let a = BootstrapHello::generate(1).unwrap();
        let b = BootstrapHello::generate(1).unwrap();
        let mut claimed_b = b;
        if tamper {
            claimed_b.0[35] = 3;
        }
        let a_exchange = SpakeExchange::start(
            BootstrapRole::Initiator,
            a,
            claimed_b,
            invitation(a_code),
            [11; 32],
            5,
        )
        .unwrap();
        let b_exchange = SpakeExchange::start(
            BootstrapRole::Responder,
            b,
            a,
            invitation(b_code),
            [22; 32],
            8,
        )
        .unwrap();
        let a_point = *a_exchange.point().unwrap();
        let b_point = *b_exchange.point().unwrap();
        assert_eq!(a_point[0], 4);
        assert_eq!(b_point[0], 4);
        match (a_exchange.receive(&b_point), b_exchange.receive(&a_point)) {
            (Ok(SpakeConfirmation::Initiator(a)), Ok(SpakeConfirmation::Responder(b))) => (a, b),
            _ => panic!("expected role-ordered confirmations"),
        }
    }

    #[test]
    fn first_encrypted_request_requires_both_confirmations() {
        let (a, b) = confirms("054321", "054321", false);
        let (tag_a, a) = a.send().unwrap();
        let (tag_b, mut b) = b.receive(&tag_a).unwrap();
        let mut a = a.receive(&tag_b).unwrap();
        let mut request = [11; 36];
        request[..4].copy_from_slice(&[0, 1, 1, 1]);
        let encrypted = a.seal(BootstrapKind::Request, 4, &request).unwrap();
        assert_eq!(
            b.open(BootstrapKind::Request, 4, &encrypted)
                .unwrap()
                .as_slice(),
            request
        );
    }

    #[test]
    fn incorrect_code_and_hello_capability_tamper_fail_confirmation() {
        for (code, tamper) in [("054322", false), ("054321", true)] {
            let (a, b) = confirms("054321", code, tamper);
            let (tag_a, _) = a.send().unwrap();
            assert!(matches!(
                b.receive(&tag_a),
                Err(BootstrapError::Authentication)
            ));
        }
    }

    #[test]
    fn reflected_tag_and_expiry_destroy_the_exchange() {
        let (a, mut b) = confirms("054321", "054321", false);
        let (tag_a, a) = a.send().unwrap();
        assert!(matches!(
            a.receive(&tag_a),
            Err(BootstrapError::Authentication)
        ));
        b.0.context.invitation_deadline = Instant::now();
        assert!(matches!(b.receive(&tag_a), Err(BootstrapError::Expired)));
    }

    #[test]
    fn invalid_invitation_hello_and_point_are_rejected() {
        assert!(matches!(
            SpakeInvitation::new("０12345", Duration::from_secs(5)),
            Err(BootstrapError::InvalidCode)
        ));
        assert!(matches!(
            SpakeInvitation::new("012345", Duration::ZERO),
            Err(BootstrapError::Expired)
        ));
        let generated = SpakeInvitation::generate(Duration::from_secs(5)).unwrap();
        assert!(generated.code().unwrap().iter().all(u8::is_ascii_digit));
        let a = BootstrapHello::generate(1).unwrap();
        let b = BootstrapHello::generate(1).unwrap();
        let mut changed = b.encode();
        changed[33] = 2;
        assert!(matches!(
            BootstrapHello::decode(&changed),
            Err(BootstrapError::Malformed)
        ));
        assert!(matches!(
            SpakeExchange::start(
                BootstrapRole::Initiator,
                a,
                a,
                invitation("054321"),
                [11; 32],
                5
            ),
            Err(BootstrapError::Authentication)
        ));
        for malformed in [[0; 65], {
            let mut off_curve = [0; 65];
            off_curve[0] = 4;
            off_curve
        }] {
            let a_exchange = SpakeExchange::start(
                BootstrapRole::Initiator,
                a,
                b,
                invitation("054321"),
                [11; 32],
                5,
            )
            .unwrap();
            assert!(matches!(
                a_exchange.receive(&malformed),
                Err(BootstrapError::Authentication)
            ));
        }
        let a_exchange = SpakeExchange::start(
            BootstrapRole::Initiator,
            a,
            b,
            invitation("054321"),
            [11; 32],
            5,
        )
        .unwrap();
        let reflected = *a_exchange.point().unwrap();
        assert!(matches!(
            a_exchange.receive(&reflected),
            Err(BootstrapError::Authentication)
        ));
    }
}
