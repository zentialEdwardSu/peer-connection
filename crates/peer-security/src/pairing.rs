use std::num::NonZeroU32;

use pakery_core::crypto::CpaceGroup;
use pakery_crypto::{P256Group, Spake2P256};
use pakery_spake2::{PartyA, PartyAState, PartyB, PartyBState, Spake2Output};
use rand::{SeedableRng, rngs::StdRng};
use ring::{pbkdf2, rand::SecureRandom};
use rustls::{CommonState, HandshakeKind, ProtocolVersion};
use zeroize::Zeroizing;

use crate::{ALPN, Error, PeerId, peer_id_from_spki};

const CODE_KDF_ITERATIONS: NonZeroU32 = NonZeroU32::new(100_000).unwrap();

/// SPAKE2 role selected by the connection initiator and responder.
#[derive(Clone, Copy)]
pub enum Role {
    /// The initiating peer (RFC 9382 party A).
    Initiator,
    /// The responding peer (RFC 9382 party B).
    Responder,
}

/// First pairing round. Each hello contains a fresh nonce and a peer ID.
pub struct Pairing {
    role: Role,
    code: Zeroizing<[u8; 6]>,
    hello: [u8; 64],
}

impl Pairing {
    /// Prepare a hello with a fresh 32-byte nonce.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid code or failed entropy collection.
    pub fn start(role: Role, code: &str, local: PeerId) -> Result<Self, Error> {
        if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::InvalidCode);
        }
        let mut hello = [0; 64];
        ring::rand::SystemRandom::new()
            .fill(&mut hello[..32])
            .map_err(|_| Error::Random)?;
        hello[32..].copy_from_slice(&local);
        let mut secret = Zeroizing::new([0; 6]);
        secret.copy_from_slice(code.as_bytes());
        Ok(Self {
            role,
            code: secret,
            hello,
        })
    }

    /// Return the 32-byte nonce followed by the 32-byte SPKI digest.
    #[must_use]
    pub fn hello(&self) -> [u8; 64] {
        self.hello
    }

    /// Bind the ordered role, nonce, and peer ID for each party to the SPAKE2 exchange.
    ///
    /// # Errors
    ///
    /// Returns an error for reflection, entropy failure, or failed SPAKE2 setup.
    pub fn receive_hello(self, peer: &[u8; 64]) -> Result<Exchange, Error> {
        if peer[..32] == self.hello[..32] || peer[32..] == self.hello[32..] {
            return Err(Error::InvalidHello);
        }

        let (a, b) = match self.role {
            Role::Initiator => (&self.hello, peer),
            Role::Responder => (peer, &self.hello),
        };
        let mut aad = b"peer-connection\0\x05\x01".to_vec();
        aad.push(1);
        aad.extend_from_slice(a);
        aad.push(2);
        aad.extend_from_slice(b);
        let mut wide = Zeroizing::new([0; 64]);
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA512,
            CODE_KDF_ITERATIONS,
            &aad,
            self.code.as_slice(),
            wide.as_mut(),
        );
        let w = Zeroizing::new(
            P256Group::scalar_from_wide_bytes(wide.as_slice()).map_err(|_| Error::Pairing)?,
        );
        let mut rng = StdRng::try_from_rng(&mut rand::rngs::SysRng).map_err(|_| Error::Random)?;
        let (point, state) = match self.role {
            Role::Initiator => {
                let (point, state) =
                    PartyA::<Spake2P256>::start(&w, &a[32..], &b[32..], &aad, &mut rng)
                        .map_err(|_| Error::Pairing)?;
                (point, State::A(state))
            }
            Role::Responder => {
                let (point, state) =
                    PartyB::<Spake2P256>::start(&w, &a[32..], &b[32..], &aad, &mut rng)
                        .map_err(|_| Error::Pairing)?;
                (point, State::B(state))
            }
        };
        Ok(Exchange {
            state,
            point: point.try_into().map_err(|_| Error::Pairing)?,
            peer: *peer.last_chunk().ok_or(Error::InvalidHello)?,
        })
    }
}

enum State {
    A(PartyAState<Spake2P256>),
    B(PartyBState<Spake2P256>),
}

/// Awaiting the peer's uncompressed SEC1 P-256 SPAKE2 key share.
pub struct Exchange {
    state: State,
    point: [u8; 65],
    peer: PeerId,
}

impl Exchange {
    /// Return the local SPAKE2 key share.
    #[must_use]
    pub fn point(&self) -> [u8; 65] {
        self.point
    }

    /// Process the peer key share and derive one-time confirmation tags.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid point or failed SPAKE2 exchange.
    pub fn receive(self, peer_point: &[u8; 65]) -> Result<Confirm, Error> {
        if peer_point == &self.point || peer_point[0] != 4 {
            return Err(Error::Pairing);
        }
        let output = match self.state {
            State::A(state) => state.finish(peer_point),
            State::B(state) => state.finish(peer_point),
        }
        .map_err(|_| Error::Pairing)?;
        let tag = output
            .confirmation_mac
            .as_slice()
            .try_into()
            .map_err(|_| Error::Pairing)?;
        Ok(Confirm {
            output,
            tag,
            peer: self.peer,
        })
    }
}

/// Awaiting explicit SPAKE2 key confirmation.
pub struct Confirm {
    output: Spake2Output,
    tag: [u8; 32],
    peer: PeerId,
}

impl Confirm {
    /// Return the local confirmation tag. The responder sends its tag after verifying the initiator.
    #[must_use]
    pub fn tag(&self) -> [u8; 32] {
        self.tag
    }

    /// Verify the peer tag and yield a pending pin for the mTLS proof.
    ///
    /// # Errors
    ///
    /// Returns an error for an incorrect confirmation.
    pub fn verify(self, tag: &[u8; 32]) -> Result<PendingPin, Error> {
        self.output
            .verify_peer_confirmation(tag)
            .map_err(|_| Error::Pairing)?;
        Ok(PendingPin(self.peer))
    }
}

/// A confirmed pairing pin awaiting fresh mutual TLS authentication.
pub struct PendingPin(pub(crate) PeerId);

impl PendingPin {
    /// Return the expected peer ID.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.0
    }

    /// Verify a completed handshake on the pending TLS connection.
    ///
    /// Use the connection built with the pending config from this pairing attempt.
    ///
    /// # Errors
    ///
    /// Returns an error for an incomplete handshake, wrong protocol or ALPN, or wrong peer ID.
    pub fn authenticate(self, connection: &CommonState) -> Result<AuthenticatedPin, Error> {
        if connection.is_handshaking()
            || connection.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || !matches!(
                connection.handshake_kind(),
                Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
            )
            || connection.alpn_protocol() != Some(ALPN)
        {
            return Err(Error::Authentication);
        }
        let Some([key]) = connection.peer_certificates() else {
            return Err(Error::Authentication);
        };
        if peer_id_from_spki(key.as_ref())? != self.0 {
            return Err(Error::Authentication);
        }
        Ok(AuthenticatedPin(self.0))
    }
}

/// A pin backed by PAKE key confirmation and a completed pinned mutual TLS handshake.
pub struct AuthenticatedPin(pub(crate) PeerId);

impl AuthenticatedPin {
    /// Return the authenticated peer ID.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn states(
        a_code: &str,
        b_code: &str,
        change: impl FnOnce(&mut [u8; 64]),
        b_role: Role,
    ) -> (Confirm, Confirm) {
        let a = Pairing::start(Role::Initiator, a_code, [1; 32]).unwrap();
        let b = Pairing::start(b_role, b_code, [2; 32]).unwrap();
        let a_hello = a.hello();
        let mut b_hello = b.hello();
        change(&mut b_hello);
        let a = a.receive_hello(&b_hello).unwrap();
        let b = b.receive_hello(&a_hello).unwrap();
        let a_point = a.point();
        let b_point = b.point();
        (a.receive(&b_point).unwrap(), b.receive(&a_point).unwrap())
    }

    #[test]
    fn rejects_reflected_point() {
        let a = Pairing::start(Role::Initiator, "054321", [1; 32]).unwrap();
        let b = Pairing::start(Role::Responder, "054321", [2; 32]).unwrap();
        let a = a.receive_hello(&b.hello()).unwrap();
        let point = a.point();
        assert!(matches!(a.receive(&point), Err(Error::Pairing)));
    }

    #[test]
    fn confirms_expected_peers() {
        let (a, b) = states("054321", "054321", |_| {}, Role::Responder);
        let (ca, cb) = (a.tag(), b.tag());
        assert_eq!(a.verify(&cb).unwrap().peer_id(), [2; 32]);
        assert_eq!(b.verify(&ca).unwrap().peer_id(), [1; 32]);
    }

    #[test]
    fn confirmation_rejects_wrong_code_role_nonce_or_pin() {
        for (code, byte, role) in [
            ("054322", None, Role::Responder),
            ("054321", Some(0), Role::Responder),
            ("054321", Some(32), Role::Responder),
            ("054321", None, Role::Initiator),
        ] {
            let (a, b) = states(
                "054321",
                code,
                |hello| {
                    if let Some(byte) = byte {
                        hello[byte] ^= 1;
                    }
                },
                role,
            );
            let (ca, cb) = (a.tag(), b.tag());
            assert!(matches!(a.verify(&cb), Err(Error::Pairing)));
            assert!(matches!(b.verify(&ca), Err(Error::Pairing)));
        }
    }

    #[test]
    fn rejects_reflection_bad_code_and_off_curve_point() {
        for code in ["12345", "1234567", "123 56", "\u{FF11}\u{FF12}"] {
            assert!(matches!(
                Pairing::start(Role::Initiator, code, [1; 32]),
                Err(Error::InvalidCode)
            ));
        }
        let a = Pairing::start(Role::Initiator, "054321", [1; 32]).unwrap();
        let reflected = a.hello();
        assert!(matches!(
            a.receive_hello(&reflected),
            Err(Error::InvalidHello)
        ));
        let a = Pairing::start(Role::Initiator, "054321", [1; 32]).unwrap();
        let b = Pairing::start(Role::Responder, "054321", [2; 32]).unwrap();
        let a = a.receive_hello(&b.hello()).unwrap();
        let mut off_curve = [0; 65];
        off_curve[0] = 4;
        assert!(matches!(a.receive(&off_curve), Err(Error::Pairing)));
    }
}
