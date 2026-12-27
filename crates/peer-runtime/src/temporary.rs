//! Single-use numeric comparison for nearby invitations.
//!
//! The initiator commits to its fresh X25519 public key before learning the
//! responder's key. Only the short comparison string is shown. The separate
//! invitation secret is never sent over discovery or shown in the UI. Both
//! peers still perform the regular SPAKE2 and mutual TLS proofs.

use crate::bootstrap::SpakeInvitation;
use peer_platform::BleRole;
use ring::{agreement, digest, hkdf, rand::SystemRandom};
use std::{io, time::Instant};
use zeroize::Zeroizing;

pub(crate) type Confirm =
    dyn Fn(BleRole, String, Instant, &dyn Fn() -> bool) -> io::Result<bool> + Send + Sync;

pub(crate) struct Exchange {
    secret: agreement::EphemeralPrivateKey,
    pub(crate) public: [u8; 32],
}

fn invalid(_: ring::error::Unspecified) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "temporary invitation exchange failed",
    )
}

pub(crate) fn commitment(public: &[u8; 32]) -> [u8; 32] {
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(b"peer-connection/temporary/commit/v1");
    hash.update(public);
    hash.finish().as_ref().try_into().expect("SHA256")
}

impl Exchange {
    pub(crate) fn new() -> io::Result<Self> {
        let secret =
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
                .map_err(invalid)?;
        let public = secret
            .compute_public_key()
            .map_err(invalid)?
            .as_ref()
            .try_into()
            .expect("X25519");
        Ok(Self { secret, public })
    }

    pub(crate) fn compare(
        self,
        initiator: bool,
        remote: [u8; 32],
        context: &[u8],
    ) -> io::Result<Comparison> {
        if remote == self.public {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let (first, second) = if initiator {
            (self.public, remote)
        } else {
            (remote, self.public)
        };
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"peer-connection/temporary/v1");
        let remote = agreement::UnparsedPublicKey::new(&agreement::X25519, remote);
        let key = agreement::agree_ephemeral(self.secret, &remote, |shared| salt.extract(shared))
            .map_err(invalid)?;
        let derive = |purpose: &[u8]| -> io::Result<Zeroizing<String>> {
            let mut bytes = Zeroizing::new([0u8; 32]);
            key.expand(&[purpose, &first, &second, context], hkdf::HKDF_SHA256)
                .map_err(invalid)?
                .fill(&mut *bytes)
                .map_err(invalid)?;
            let sample = bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|word| u32::from_be_bytes(*word))
                .find(|value| *value < u32::MAX / 1_000_000 * 1_000_000)
                .ok_or_else(|| io::Error::other("temporary invitation unavailable"))?;
            Ok(Zeroizing::new(format!("{:06}", sample % 1_000_000)))
        };
        Ok(Comparison {
            display: derive(b"display")?.to_string(),
            secret: derive(b"private")?,
        })
    }
}

pub(crate) struct Comparison {
    display: String,
    secret: Zeroizing<String>,
}

impl Comparison {
    pub(crate) fn confirm(
        self,
        callback: &Confirm,
        role: BleRole,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<SpakeInvitation> {
        if cancelled()
            || Instant::now() >= deadline
            || !callback(role, self.display, deadline, cancelled)?
            || cancelled()
        {
            return Err(io::ErrorKind::Interrupted.into());
        }
        SpakeInvitation::new(
            &self.secret,
            deadline.saturating_duration_since(Instant::now()),
        )
        .map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparison_and_private_invitation_agree_only_with_the_same_context() {
        let first = Exchange::new().unwrap();
        let second = Exchange::new().unwrap();
        let a = first.public;
        let b = second.public;
        let left = first.compare(true, b, b"LAN").unwrap();
        let right = second.compare(false, a, b"LAN").unwrap();
        assert_eq!(left.secret, right.secret);
        assert_eq!(left.display, right.display);
        assert_eq!(left.display.len(), 6);
        assert_ne!(commitment(&a), commitment(&b));
        let invalid = Exchange::new().unwrap();
        assert!(invalid.compare(true, [0; 32], b"LAN").is_err());
    }
}
