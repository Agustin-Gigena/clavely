use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use thiserror::Error;
use zeroize::Zeroizing;

pub const BLOB_VERSION: u8 = 0x01;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

const AAD_PREFIX: &str = "clavely:v1:";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid encrypted blob")]
    InvalidBlob,
    #[error("unsupported blob version")]
    UnsupportedVersion,
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed")]
    Decrypt,
    #[error("decrypted value is not valid UTF-8")]
    InvalidUtf8,
}

pub struct Cipher {
    key: Zeroizing<[u8; 32]>,
}

impl Cipher {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(key),
        }
    }

    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        let mut rng = rand::rngs::OsRng;
        rng.fill_bytes(&mut key);
        Self::new(key)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let key: [u8; 32] = bytes.try_into().map_err(|_| CryptoError::InvalidBlob)?;
        Ok(Self::new(key))
    }

    pub fn key_bytes(&self) -> [u8; 32] {
        *self.key
    }

    pub fn encrypt(&self, name: &str, value: &str) -> Result<Vec<u8>, CryptoError> {
        let cipher = XChaCha20Poly1305::new_from_slice(&self.key[..])
            .map_err(|_| CryptoError::InvalidBlob)?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        let mut rng = rand::rngs::OsRng;
        rng.fill_bytes(&mut nonce_bytes);
        let aad = aad(name);
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: value.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::Encrypt)?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
        out.push(BLOB_VERSION);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn decrypt(&self, name: &str, blob: &[u8]) -> Result<Zeroizing<String>, CryptoError> {
        if blob.len() < 1 + NONCE_LEN + TAG_LEN {
            return Err(CryptoError::InvalidBlob);
        }
        if blob[0] != BLOB_VERSION {
            return Err(CryptoError::UnsupportedVersion);
        }
        let cipher = XChaCha20Poly1305::new_from_slice(&self.key[..])
            .map_err(|_| CryptoError::InvalidBlob)?;
        let nonce = XNonce::from_slice(&blob[1..1 + NONCE_LEN]);
        let ciphertext = &blob[1 + NONCE_LEN..];
        let aad = aad(name);
        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::Decrypt)?;
        let text = String::from_utf8(plaintext).map_err(|_| CryptoError::InvalidUtf8)?;
        Ok(Zeroizing::new(text))
    }
}

fn aad(name: &str) -> Vec<u8> {
    format!("{AAD_PREFIX}{name}").into_bytes()
}
