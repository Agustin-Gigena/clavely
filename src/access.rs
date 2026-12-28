use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{api_public_key, generate_api_key_seed, KEY_LEN};
use crate::vault::{Vault, VaultError};

pub const API_KEY_ENV: &str = "CLAVELY_API_KEY";
pub const MIN_OWNER_PASSWORD_LEN: usize = 12;

#[derive(Debug, Error)]
pub enum AccessError {
    #[error("owner password must be at least 12 characters")]
    WeakOwnerPassword,
    #[error("owner passwords do not match")]
    PasswordMismatch,
    #[error("owner authentication requires a terminal")]
    NoTerminal,
    #[error("owner authentication failed")]
    OwnerAuthFailed,
    #[error("invalid API key")]
    InvalidApiKey,
    #[error("this command requires owner access (unset CLAVELY_API_KEY)")]
    OwnerRequired,
    #[error("invalid key name")]
    InvalidKeyName,
    #[error("folder path is invalid")]
    InvalidFolder,
    #[error("password hashing failed")]
    Hash,
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
}

impl AccessError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Vault(_) => 5,
            _ => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Owner,
    Key(i64),
}

pub fn validate_key_name(name: &str) -> Result<(), AccessError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 || !bytes[0].is_ascii_alphanumeric() {
        return Err(AccessError::InvalidKeyName);
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
    {
        return Err(AccessError::InvalidKeyName);
    }
    Ok(())
}

pub fn normalize_folder(input: &str) -> Result<String, AccessError> {
    if input.is_empty() || input == "/" {
        return Ok(String::new());
    }
    if input.len() > 256 || input.starts_with('/') || input.ends_with('/') {
        return Err(AccessError::InvalidFolder);
    }
    let mut out = String::with_capacity(input.len());
    for (index, segment) in input.split('/').enumerate() {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.len() > 64
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(AccessError::InvalidFolder);
        }
        if index > 0 {
            out.push('/');
        }
        out.push_str(segment);
    }
    Ok(out)
}

pub fn folder_matches(grant: &str, folder: &str) -> bool {
    if grant.is_empty() {
        return true;
    }
    folder == grant
        || folder
            .strip_prefix(grant)
            .map(|rest| rest.starts_with('/'))
            .unwrap_or(false)
}

pub struct GeneratedApiKey {
    pub token: String,
    pub hash: Vec<u8>,
    pub seed: Zeroizing<[u8; KEY_LEN]>,
    pub public_key: [u8; KEY_LEN],
}

pub fn generate_api_key() -> GeneratedApiKey {
    let seed = generate_api_key_seed();
    let token = format!("clv_{}", hex::encode(*seed));
    let hash = api_key_hash(&token).expect("generated token is valid");
    let public_key = api_public_key(&seed);
    GeneratedApiKey {
        token,
        hash,
        seed,
        public_key,
    }
}

pub fn parse_api_key(token: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, AccessError> {
    let Some(hex_part) = token.strip_prefix("clv_") else {
        return Err(AccessError::InvalidApiKey);
    };
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(AccessError::InvalidApiKey);
    }
    let bytes = hex::decode(hex_part).map_err(|_| AccessError::InvalidApiKey)?;
    let seed: [u8; KEY_LEN] = bytes.try_into().map_err(|_| AccessError::InvalidApiKey)?;
    Ok(Zeroizing::new(seed))
}

pub fn api_key_hash(token: &str) -> Result<Vec<u8>, AccessError> {
    let _ = parse_api_key(token)?;
    Ok(Sha256::digest(token.as_bytes()).to_vec())
}

pub fn hash_owner_password(password: &str) -> Result<String, AccessError> {
    if password.chars().count() < MIN_OWNER_PASSWORD_LEN {
        return Err(AccessError::WeakOwnerPassword);
    }
    let mut salt_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|_| AccessError::Hash)?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| AccessError::Hash)
}

pub fn verify_owner_password(hash: &str, password: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

fn read_password(prompt: &str) -> Option<Zeroizing<String>> {
    #[cfg(feature = "test-keyring")]
    {
        if let Ok(value) = std::env::var("CLAVELY_TEST_OWNER_PASSWORD") {
            return Some(Zeroizing::new(value));
        }
        if std::env::var_os("CLAVELY_TEST_NO_TTY").is_some() {
            return None;
        }
    }
    rpassword::prompt_password(prompt).ok().map(Zeroizing::new)
}

pub fn new_owner_password_hash() -> Result<String, AccessError> {
    let first = read_password("Set clavely owner password: ").ok_or(AccessError::NoTerminal)?;
    let second =
        read_password("Confirm clavely owner password: ").ok_or(AccessError::NoTerminal)?;
    if *first != *second {
        return Err(AccessError::PasswordMismatch);
    }
    hash_owner_password(&first)
}

fn set_new_owner_password(vault: &Vault) -> Result<(), AccessError> {
    let hash = new_owner_password_hash()?;
    vault.set_owner_password_hash(&hash)?;
    Ok(())
}

fn verify_owner(vault: &Vault) -> Result<(), AccessError> {
    let Some(hash) = vault.owner_password_hash()? else {
        return set_new_owner_password(vault);
    };
    let password = read_password("clavely owner password: ").ok_or(AccessError::NoTerminal)?;
    if !verify_owner_password(&hash, &password) {
        return Err(AccessError::OwnerAuthFailed);
    }
    Ok(())
}

pub fn reject_api_key_env() -> Result<(), AccessError> {
    if std::env::var_os(API_KEY_ENV).is_some() {
        Err(AccessError::OwnerRequired)
    } else {
        Ok(())
    }
}

pub fn owner_auth(vault: &Vault) -> Result<(), AccessError> {
    reject_api_key_env()?;
    verify_owner(vault)
}

pub fn change_owner_password(vault: &Vault) -> Result<(), AccessError> {
    reject_api_key_env()?;
    if vault.owner_password_hash()?.is_some() {
        verify_owner(vault)?;
    }
    set_new_owner_password(vault)
}

pub fn access_auth(vault: &Vault) -> Result<AuthMode, AccessError> {
    if let Some(token) = std::env::var_os(API_KEY_ENV) {
        let token = token.to_string_lossy();
        let hash = api_key_hash(&token).map_err(|_| AccessError::InvalidApiKey)?;
        let key_id = vault
            .authenticate_api_key(&hash)?
            .ok_or(AccessError::InvalidApiKey)?;
        return Ok(AuthMode::Key(key_id));
    }
    verify_owner(vault)?;
    Ok(AuthMode::Owner)
}
