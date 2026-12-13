//! Short discovery tags are untrusted hints. Only Noise confirms the peer.
use super::{Identity, PinRecords, PinStore, noise_psk};
use crate::PeerId;
use peer_platform::D1Hint;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::io;
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"peer-connection/discovery/d1";

#[test]
fn d1_domain_and_order_vector() {
    let key = derive(&std::array::from_fn(|i| u8::try_from(i).unwrap()));
    assert_eq!(
        hex::encode(*key),
        "e56463a28fa9750a4c32d09714d60d9caa2348c2e0f00347c9dbe2efa4e3487b"
    );
    let bytes = [0xd1, 0x1e, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0];
    assert_eq!(tag(&key, &[b'a'; 32], &[b'b'; 32], &bytes), [0x37, 0x71]);
    assert_ne!(tag(&key, &[b'b'; 32], &[b'a'; 32], &bytes), [0x37, 0x71]);
}
type Key = Zeroizing<[u8; 32]>;
#[derive(Clone)]
pub(super) struct Keys {
    local: PeerId,
    entries: Vec<(PeerId, Key)>,
}

fn derive(psk: &[u8; 32]) -> Key {
    let hashed = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, psk), DOMAIN);
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(hashed.as_ref());
    key
}

fn tag(key: &Key, advertiser: &PeerId, observer: &PeerId, hint: &[u8; 10]) -> [u8; 2] {
    let mut mac = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, &**key));
    mac.update(advertiser);
    mac.update(observer);
    mac.update(&hint[..6]);
    let digest = mac.sign();
    [digest.as_ref()[0], digest.as_ref()[1]]
}

impl PinRecords {
    // Invalidated under this same mutex on every committed trust-store change.
    fn keys(&mut self, identity: &Identity) -> io::Result<&Keys> {
        let local = identity.peer_id();
        if self
            .discovery
            .as_ref()
            .is_none_or(|keys| keys.local != local)
        {
            self.discovery = None;
            let mut entries = Vec::new();
            for (&peer, pin) in &self.entries {
                let Some(wrapped) = &pin.wrapped_psk else {
                    continue;
                };
                if peer == local {
                    continue;
                }
                if entries.len() >= noise_psk::CANDIDATE_LIMIT {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let psk = noise_psk::unwrap_psk(identity, peer, pin.epoch, wrapped)
                    .map_err(io::Error::other)?;
                entries.push((peer, derive(&psk)));
            }
            self.discovery = Some(Keys { local, entries });
        }
        self.discovery
            .as_ref()
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }
}

impl PinStore {
    /// Current public IDs and availability of BLE resume material.
    #[must_use]
    pub fn paired_peers(&self) -> Vec<(PeerId, bool)> {
        self.0.pins.lock().map_or_else(
            |_| Vec::new(),
            |pins| {
                pins.entries
                    .iter()
                    .map(|(id, p)| (*id, p.wrapped_psk.is_some()))
                    .collect()
            },
        )
    }

    /// Create one page of discovery hints. Flags 5 and 6 are inferred from target and page count.
    /// A zero nonce requests a fresh nonce. A target is a short nonce and an optional pinned observer.
    ///
    /// # Errors
    /// Rejects invalid flags, stale pins, out-of-range pages and key or randomness failures.
    pub fn discovery_hint(
        &self,
        identity: &Identity,
        flags: u8,
        mut nonce: [u8; 4],
        page: usize,
        target: Option<(u16, Option<PeerId>)>,
    ) -> io::Result<D1Hint> {
        let random = SystemRandom::new();
        let fill = |out: &mut [u8]| {
            random
                .fill(out)
                .map_err(|_| io::Error::other("D1 entropy unavailable"))
        };
        while nonce == [0; 4] {
            fill(&mut nonce)?;
        }
        let mut pins = self
            .0
            .pins
            .lock()
            .map_err(|_| io::Error::other("pin store unavailable"))?;
        let keys = pins.keys(identity)?;
        let resume = flags & 8 != 0;
        let pages = if target.is_none() && resume {
            keys.entries.len().div_ceil(2).max(1)
        } else {
            1
        };
        if page >= pages {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut bytes = [0; 10];
        bytes[0] = 0xd1;
        bytes[1] = (flags & !0x60)
            | if target.is_some() {
                0x20
            } else if pages > 1 {
                0x40
            } else {
                0
            };
        bytes[2..6].copy_from_slice(&nonce);
        fill(&mut bytes[6..])?;
        D1Hint::decode(bytes)?;
        if let Some((short, id)) = target {
            bytes[6..8].copy_from_slice(&short.to_be_bytes());
            if let Some(id) = id {
                if !resume {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let (_, key) = keys
                    .entries
                    .iter()
                    .find(|(peer, _)| *peer == id)
                    .ok_or(io::ErrorKind::NotFound)?;
                let matching = tag(key, &keys.local, &id, &bytes);
                bytes[8..].copy_from_slice(&matching);
            }
        } else if resume {
            let mut flip = [0];
            fill(&mut flip)?;
            for (index, (id, key)) in keys.entries.iter().skip(page * 2).take(2).enumerate() {
                let offset = 6 + 2 * (index ^ usize::from(flip[0] & 1));
                let matching = tag(key, &keys.local, id, &bytes);
                bytes[offset..offset + 2].copy_from_slice(&matching);
            }
        }
        D1Hint::decode(bytes)
    }

    /// Return every possible local match. A short match never authenticates a peer.
    ///
    /// # Errors
    /// Fails if current key material cannot be read.
    pub fn discovery_matches(&self, identity: &Identity, hint: D1Hint) -> io::Result<Vec<PeerId>> {
        let bytes = hint.bytes();
        if bytes[1] & 8 == 0 {
            return Ok(Vec::new());
        }
        let mut pins = self
            .0
            .pins
            .lock()
            .map_err(|_| io::Error::other("pin store unavailable"))?;
        let keys = pins.keys(identity)?;
        Ok(keys
            .entries
            .iter()
            .filter_map(|(peer, key)| {
                let matching = tag(key, peer, &keys.local, &bytes);
                (matching == bytes[8..] || (bytes[1] & 0x20 == 0 && matching == bytes[6..8]))
                    .then_some(*peer)
            })
            .collect())
    }
}
