//! Grants issued by an authenticated TCP session for one additional QUIC path.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use crate::{Error, PeerId, random};

pub(crate) const ATTACH_TTL: Duration =
    Duration::from_millis(peer_proto::MAX_UPGRADE_TTL_MS as u64);
const MAX_GRANTS: usize = 256;

struct Grant<T> {
    session_id: [u8; 16],
    peer: PeerId,
    generation: u64,
    expires: Instant,
    target: T,
}

// Only the QUIC admission path can redeem these capabilities. The owner holds
// its mutex through verification and removal. Never log a token or persist it.
pub(crate) struct AttachRegistry<T> {
    grants: HashMap<[u8; 32], Grant<T>>,
}

impl<T> Default for AttachRegistry<T> {
    fn default() -> Self {
        Self {
            grants: HashMap::new(),
        }
    }
}

impl<T> AttachRegistry<T> {
    /// Locate the session lock for an attempted redemption. Only `consume`
    /// authorizes a path, under that session's admission lock.
    pub(crate) fn target(&self, token: &[u8; 32]) -> Option<&T> {
        self.grants.get(token).map(|grant| &grant.target)
    }

    pub(crate) fn issue(
        &mut self,
        session_id: [u8; 16],
        peer: PeerId,
        generation: u64,
        target: T,
        now: Instant,
    ) -> Result<[u8; 32], Error> {
        self.grants.retain(|_, grant| now < grant.expires);
        let replaces = self
            .grants
            .values()
            .any(|grant| grant.session_id == session_id);
        if !replaces && self.grants.len() >= MAX_GRANTS {
            return Err(Error::Protocol("QUIC attachment grant limit reached"));
        }
        let mut token = [0; 32];
        loop {
            random(&mut token)?;
            if !self.grants.contains_key(&token) {
                break;
            }
        }
        self.evict_session(session_id);
        self.grants.insert(
            token,
            Grant {
                session_id,
                peer,
                generation,
                expires: now + ATTACH_TTL,
                target,
            },
        );
        Ok(token)
    }

    pub(crate) fn consume(
        &mut self,
        token: [u8; 32],
        session_id: [u8; 16],
        peer: PeerId,
        generation: u64,
        now: Instant,
    ) -> Option<T> {
        let entry = self.grants.get(&token)?;
        if now >= entry.expires {
            self.grants.remove(&token);
            return None;
        }
        if entry.peer != peer || entry.session_id != session_id || entry.generation != generation {
            return None;
        }
        self.grants.remove(&token).map(|entry| entry.target)
    }

    pub(crate) fn revoke(&mut self, peer: PeerId) {
        self.grants.retain(|_, grant| grant.peer != peer);
    }

    pub(crate) fn evict_session(&mut self, session_id: [u8; 16]) {
        self.grants
            .retain(|_, grant| grant.session_id != session_id);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier, Mutex};

    use super::*;

    #[test]
    fn bindings_expiry_rotation_and_revocation() {
        let mut grants = AttachRegistry::default();
        let now = Instant::now();
        let sid = [1; 16];
        let peer = [2; 32];
        let first = grants.issue(sid, peer, 1, 42, now).unwrap();
        let grant = grants.issue(sid, peer, 2, 42, now).unwrap();
        assert_ne!(first, grant);
        assert_eq!(grants.consume(first, sid, peer, 1, now), None);
        let mut wrong = grant;
        wrong[0] ^= 1;
        assert_eq!(grants.consume(wrong, sid, peer, 2, now), None);
        assert_eq!(grants.consume(grant, [3; 16], peer, 2, now), None);
        assert_eq!(grants.consume(grant, sid, [3; 32], 2, now), None);
        assert_eq!(grants.consume(grant, sid, peer, 1, now), None);
        assert_eq!(grants.consume(grant, sid, peer, 2, now), Some(42));
        assert_eq!(grants.consume(grant, sid, peer, 2, now), None);
        let grant = grants.issue(sid, peer, 3, 42, now).unwrap();
        assert_eq!(grants.consume(grant, sid, peer, 3, now + ATTACH_TTL), None);
        let revoked = grants.issue(sid, peer, 4, 42, now).unwrap();
        let other = grants.issue([3; 16], [3; 32], 4, 43, now).unwrap();
        grants.revoke(peer);
        assert_eq!(grants.consume(revoked, sid, peer, 4, now), None);
        assert_eq!(grants.consume(other, [3; 16], [3; 32], 4, now), Some(43));
    }

    #[test]
    fn concurrent_redemptions_return_one_target() {
        let now = Instant::now();
        let mut grants = AttachRegistry::default();
        let token = grants.issue([1; 16], [2; 32], 3, (), now).unwrap();
        let grants = Arc::new(Mutex::new(grants));
        let start = Arc::new(Barrier::new(2));
        let workers = (0..2)
            .map(|_| {
                let grants = grants.clone();
                let start = start.clone();
                std::thread::spawn(move || {
                    start.wait();
                    grants
                        .lock()
                        .unwrap()
                        .consume(token, [1; 16], [2; 32], 3, now)
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(
            workers
                .into_iter()
                .filter_map(|worker| worker.join().unwrap())
                .count(),
            1
        );
    }
}
