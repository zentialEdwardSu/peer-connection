use ring::{aead, agreement, digest, hkdf, hmac};
use zeroize::Zeroizing;

use super::NoiseError;

const PROTOCOL_NAME: &[u8] = b"Noise_NNpsk0_25519_ChaChaPoly_SHA256";
pub(super) const TAG_LEN: usize = 16;
pub(super) const PUBLIC_LEN: usize = 32;
const MAX_MESSAGE_LEN: usize = 65_535;

pub(super) struct CipherState {
    key: Zeroizing<[u8; 32]>,
    counter: u64,
}

impl CipherState {
    #[cfg(test)]
    pub(super) fn key_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    fn new(key: Zeroizing<[u8; 32]>) -> Self {
        Self { key, counter: 0 }
    }

    fn key(&self) -> Result<aead::LessSafeKey, NoiseError> {
        let key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &*self.key)
            .map_err(|_| NoiseError::Authentication)?;
        Ok(aead::LessSafeKey::new(key))
    }

    fn nonce(&self) -> Result<aead::Nonce, NoiseError> {
        if self.counter == u64::MAX {
            return Err(NoiseError::Exhausted);
        }
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&self.counter.to_le_bytes());
        Ok(aead::Nonce::assume_unique_for_key(nonce))
    }

    pub(super) fn encrypt(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if plaintext.len() > MAX_MESSAGE_LEN - TAG_LEN {
            return Err(NoiseError::Size);
        }
        let mut body = Zeroizing::new(plaintext.to_vec());
        let tag = self
            .key()?
            .seal_in_place_separate_tag(self.nonce()?, aead::Aad::from(aad), &mut body)
            .map_err(|_| NoiseError::Authentication)?;
        body.extend_from_slice(tag.as_ref());
        self.counter += 1;
        Ok(std::mem::take(&mut *body))
    }

    pub(super) fn decrypt(
        &mut self,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, NoiseError> {
        if !(TAG_LEN..=MAX_MESSAGE_LEN).contains(&ciphertext.len()) {
            return Err(NoiseError::Size);
        }
        let mut body = Zeroizing::new(ciphertext.to_vec());
        let plaintext_len = self
            .key()?
            .open_in_place(self.nonce()?, aead::Aad::from(aad), &mut body)
            .map_err(|_| NoiseError::Authentication)?
            .len();
        body.truncate(plaintext_len);
        self.counter += 1;
        Ok(body)
    }
}

pub(super) struct SymmetricState {
    hash: [u8; 32],
    chaining_key: Zeroizing<[u8; 32]>,
    cipher: CipherState,
}

impl SymmetricState {
    pub(super) fn new(prologue: &[u8], psk: &[u8; 32]) -> Result<Self, NoiseError> {
        let initial = sha256(&[PROTOCOL_NAME]);
        let hello_hash = sha256(&[&initial, prologue]);
        // psk0: MixKeyAndHash(psk), before the first e token.
        let [chaining_key, temp_hash, key] = noise_hkdf(&initial, psk)?;
        Ok(Self {
            hash: sha256(&[&hello_hash, &*temp_hash]),
            chaining_key,
            cipher: CipherState::new(key),
        })
    }

    fn mix_key(&mut self, input: &[u8]) -> Result<(), NoiseError> {
        let [chaining_key, key] = noise_hkdf(&self.chaining_key, input)?;
        self.chaining_key = chaining_key;
        self.cipher = CipherState::new(key);
        Ok(())
    }

    pub(super) fn mix_ephemeral(&mut self, public: &[u8]) -> Result<(), NoiseError> {
        self.hash = sha256(&[&self.hash, public]);
        // An e token both mixes the public key into h and rekeys in PSK patterns.
        self.mix_key(public)
    }

    pub(super) fn mix_dh(
        &mut self,
        private: agreement::EphemeralPrivateKey,
        remote: &[u8],
    ) -> Result<(), NoiseError> {
        let public = agreement::UnparsedPublicKey::new(&agreement::X25519, remote);
        agreement::agree_ephemeral(private, &public, |dh| self.mix_key(dh))
            .map_err(|_| NoiseError::Authentication)?
    }

    pub(super) fn encrypt_payload(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let ciphertext = self.cipher.encrypt(&self.hash, plaintext)?;
        self.hash = sha256(&[&self.hash, &ciphertext]);
        Ok(ciphertext)
    }

    pub(super) fn decrypt_payload(
        &mut self,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, NoiseError> {
        let plaintext = self.cipher.decrypt(&self.hash, ciphertext)?;
        self.hash = sha256(&[&self.hash, ciphertext]);
        Ok(plaintext)
    }

    pub(super) fn transcript(&self) -> [u8; 32] {
        self.hash
    }

    pub(super) fn binding(&self) -> Zeroizing<[u8; 32]> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &*self.chaining_key);
        let mut context = hmac::Context::with_key(&key);
        context.update(b"peer-connection/ble-bootstrap/noise-handoff/v1");
        context.update(&self.hash);
        let mut binding = Zeroizing::new([0; 32]);
        binding.copy_from_slice(context.sign().as_ref());
        binding
    }

    pub(super) fn split(self) -> Result<(CipherState, CipherState), NoiseError> {
        let [initiator, responder] = noise_hkdf(&self.chaining_key, &[])?;
        Ok((CipherState::new(initiator), CipherState::new(responder)))
    }
}

pub(super) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut context = digest::Context::new(&digest::SHA256);
    for part in parts {
        context.update(part);
    }
    context
        .finish()
        .as_ref()
        .try_into()
        .expect("SHA-256 length")
}

fn noise_hkdf<const N: usize>(
    salt: &[u8; 32],
    input: &[u8],
) -> Result<[Zeroizing<[u8; 32]>; N], NoiseError> {
    struct Length(usize);
    impl hkdf::KeyType for Length {
        fn len(&self) -> usize {
            self.0
        }
    }
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, salt);
    let prk = salt.extract(input);
    let mut output = Zeroizing::new([[0; 32]; N]);
    prk.expand(&[], Length(32 * N))
        .map_err(|_| NoiseError::Authentication)?
        .fill(output.as_flattened_mut())
        .map_err(|_| NoiseError::Authentication)?;
    Ok(std::array::from_fn(|index| Zeroizing::new(output[index])))
}
