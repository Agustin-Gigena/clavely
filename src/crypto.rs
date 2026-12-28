use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const BLOB_VERSION: u8 = 0x01;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const KEY_LEN: usize = 32;

const AAD_PREFIX: &str = "clavely:v1:";
const WRAP_AAD_PREFIX: &str = "clavely:wrap:v1:";
const API_WRAP_VERSION: u8 = 0x01;
const API_WRAP_EPHEMERAL_LEN: usize = 32;
const API_WRAP_HKDF_SALT: &[u8] = b"clavely:api-wrap:v1";
const METADATA_MAC_HKDF_SALT: &[u8] = b"clavely:metadata-mac:v1";
const METADATA_MAC_INFO: &[u8] = b"vault-metadata";
type HmacSha256 = Hmac<Sha256>;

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
        encrypt_bytes(&self.key, &aad(name), value.as_bytes())
    }

    pub fn decrypt(&self, name: &str, blob: &[u8]) -> Result<Zeroizing<String>, CryptoError> {
        let mut plaintext = decrypt_bytes(&self.key, &aad(name), blob)?;
        let bytes = std::mem::take(&mut *plaintext);
        let text = String::from_utf8(bytes).map_err(|_| CryptoError::InvalidUtf8)?;
        Ok(Zeroizing::new(text))
    }

    pub fn wrap_key(&self, context: &str, key: &[u8; KEY_LEN]) -> Result<Vec<u8>, CryptoError> {
        encrypt_bytes(&self.key, &wrap_aad(context), key)
    }

    pub fn unwrap_key(
        &self,
        context: &str,
        blob: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
        let plaintext = decrypt_bytes(&self.key, &wrap_aad(context), blob)?;
        let key: [u8; KEY_LEN] = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidBlob)?;
        Ok(Zeroizing::new(key))
    }
}

pub fn owner_wrap_context(secret_name: &str) -> String {
    format!("owner:{secret_name}")
}

pub fn metadata_mac_key(master: &Cipher) -> Zeroizing<[u8; KEY_LEN]> {
    let hkdf = Hkdf::<Sha256>::new(Some(METADATA_MAC_HKDF_SALT), master.key.as_ref());
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(METADATA_MAC_INFO, &mut *key)
        .expect("32-byte HMAC key fits HKDF output");
    key
}

pub fn mac_metadata(key: &[u8; KEY_LEN], data: &[u8]) -> [u8; KEY_LEN] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&result);
    out
}

pub fn api_wrap_context(key_id: i64, public_key: &[u8; KEY_LEN], secret_name: &str) -> String {
    format!("api:{key_id}:{}:{secret_name}", hex::encode(public_key))
}

pub fn api_public_key(seed: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let secret = StaticSecret::from(*seed);
    PublicKey::from(&secret).to_bytes()
}

pub fn generate_api_key_seed() -> Zeroizing<[u8; KEY_LEN]> {
    let mut seed = [0u8; KEY_LEN];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    Zeroizing::new(seed)
}

/// Encrypts a per-secret key to the API key holder's public key using an ephemeral X25519 key.
pub fn seal_key_to_public(
    recipient_public: &[u8; KEY_LEN],
    context: &str,
    key: &[u8; KEY_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let mut ephemeral_bytes = [0u8; KEY_LEN];
    rand::rngs::OsRng.fill_bytes(&mut ephemeral_bytes);
    let ephemeral_secret = StaticSecret::from(ephemeral_bytes);
    let ephemeral_public = PublicKey::from(&ephemeral_secret).to_bytes();
    let shared = ephemeral_secret.diffie_hellman(&PublicKey::from(*recipient_public));
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidBlob);
    }
    let wrap_key = derive_api_wrap_key(shared.as_bytes(), context)?;
    let encrypted = encrypt_bytes(&wrap_key, context.as_bytes(), key)?;
    let mut out = Vec::with_capacity(1 + API_WRAP_EPHEMERAL_LEN + encrypted.len());
    out.push(API_WRAP_VERSION);
    out.extend_from_slice(&ephemeral_public);
    out.extend_from_slice(&encrypted);
    Ok(out)
}

/// Decrypts a per-secret key wrapped to the API key holder's public key.
pub fn open_key_from_public(
    seed: &[u8; KEY_LEN],
    context: &str,
    blob: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if blob.len() < 1 + API_WRAP_EPHEMERAL_LEN {
        return Err(CryptoError::InvalidBlob);
    }
    if blob[0] != API_WRAP_VERSION {
        return Err(CryptoError::UnsupportedVersion);
    }
    let mut ephemeral_public = [0u8; KEY_LEN];
    ephemeral_public.copy_from_slice(&blob[1..1 + API_WRAP_EPHEMERAL_LEN]);
    let secret = StaticSecret::from(*seed);
    let shared = secret.diffie_hellman(&PublicKey::from(ephemeral_public));
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidBlob);
    }
    let wrap_key = derive_api_wrap_key(shared.as_bytes(), context)?;
    let plaintext = decrypt_bytes(
        &wrap_key,
        context.as_bytes(),
        &blob[1 + API_WRAP_EPHEMERAL_LEN..],
    )?;
    let key: [u8; KEY_LEN] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidBlob)?;
    Ok(Zeroizing::new(key))
}

fn derive_api_wrap_key(
    shared: &[u8; KEY_LEN],
    context: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(Some(API_WRAP_HKDF_SALT), shared);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(context.as_bytes(), &mut *key)
        .map_err(|_| CryptoError::Encrypt)?;
    Ok(key)
}

fn encrypt_bytes(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidBlob)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
    out.push(BLOB_VERSION);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn decrypt_bytes(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if blob.len() < 1 + NONCE_LEN + TAG_LEN {
        return Err(CryptoError::InvalidBlob);
    }
    if blob[0] != BLOB_VERSION {
        return Err(CryptoError::UnsupportedVersion);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidBlob)?;
    let nonce = XNonce::from_slice(&blob[1..1 + NONCE_LEN]);
    let ciphertext = &blob[1 + NONCE_LEN..];
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)?;
    Ok(Zeroizing::new(plaintext))
}

fn aad(name: &str) -> Vec<u8> {
    format!("{AAD_PREFIX}{name}").into_bytes()
}

fn wrap_aad(context: &str) -> Vec<u8> {
    format!("{WRAP_AAD_PREFIX}{context}").into_bytes()
}
