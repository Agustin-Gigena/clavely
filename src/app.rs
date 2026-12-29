use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

use crate::crypto::{
    api_wrap_context, owner_wrap_context, seal_key_to_public, Cipher, CryptoError, KEY_LEN,
};
use crate::keystore::{KeyStoreError, MasterKeyStore};
use crate::vault::{Vault, VaultError};

#[derive(Debug, Error)]
pub enum AppError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("key store error: {0}")]
    KeyStore(#[from] KeyStoreError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("secret key material is missing for {0}")]
    MissingSecretKey(String),
    #[error("invalid API key public key in vault")]
    InvalidPublicKey,
    #[error("clavely is already initialized at {0}")]
    AlreadyInitialized(PathBuf),
    #[error("clavely is not initialized (run `clavely init`)")]
    NotInitialized,
}

pub fn home_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("CLAVELY_HOME") {
        return PathBuf::from(home);
    }
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("clavely")
}

pub fn db_path(home: &Path) -> PathBuf {
    home.join("vault.db")
}

pub struct App {
    pub vault: Vault,
    pub cipher: Cipher,
}

impl App {
    pub fn init(home: &Path, store: &dyn MasterKeyStore) -> Result<Self, AppError> {
        let db = db_path(home);
        if db.exists() {
            return Err(AppError::AlreadyInitialized(db));
        }
        fs::create_dir_all(home)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(home, fs::Permissions::from_mode(0o700))?;
        }
        let cipher = Cipher::generate();
        store.set(&cipher.key_bytes())?;
        let vault = Vault::open_with_master(&db, &cipher)?;
        vault.seal_metadata_mac(&cipher)?;
        store.mark_sealed()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&db, fs::Permissions::from_mode(0o600))?;
        }
        Ok(Self { vault, cipher })
    }

    pub fn open(home: &Path, store: &dyn MasterKeyStore) -> Result<Self, AppError> {
        let db = db_path(home);
        if !db.exists() {
            return Err(AppError::NotInitialized);
        }
        let key = store
            .get()?
            .ok_or(AppError::KeyStore(KeyStoreError::MissingKey))?;
        let cipher =
            Cipher::from_bytes(&key).map_err(|_| AppError::KeyStore(KeyStoreError::InvalidKey))?;
        let vault = Vault::open_with_master(&db, &cipher)?;
        let sealed = store.sealed()?;
        if sealed {
            vault.verify_metadata_mac_required(&cipher)?;
        } else {
            vault.verify_metadata_mac(&cipher)?;
        }
        vault.migrate_encryption(&cipher)?;
        vault.seal_metadata_mac_after_migration(&cipher)?;
        if !sealed {
            store.mark_sealed()?;
        }
        Ok(Self { vault, cipher })
    }
}

fn decode_public_key(bytes: &[u8]) -> Result<[u8; KEY_LEN], AppError> {
    bytes.try_into().map_err(|_| AppError::InvalidPublicKey)
}

/// Reconciles wraps for one secret after it is created, re-keyed, moved, or converted to Bitwarden.
pub fn sync_secret_wraps(
    vault: &Vault,
    master: &Cipher,
    name: &str,
    folder: &str,
) -> Result<(), AppError> {
    let Some(owner_wrap) = vault.owner_wrap(name)? else {
        vault.delete_key_wraps_for_secret(name)?;
        return Ok(());
    };
    let dek = master.unwrap_key(&owner_wrap_context(name), &owner_wrap)?;
    for (key_id, public_key) in vault.key_targets()? {
        let public_key = decode_public_key(&public_key)?;
        let allowed = vault.key_allows(key_id, name, folder)?;
        if allowed {
            if vault.key_wrap(key_id, name)?.is_none() {
                let context = api_wrap_context(key_id, &public_key, name);
                let wrap = seal_key_to_public(&public_key, &context, &dek)?;
                vault.set_key_wrap(key_id, name, &wrap)?;
            }
        } else {
            vault.delete_key_wrap(key_id, name)?;
        }
    }
    Ok(())
}

/// Reconciles wraps for one API key after creation, rotation, grant, or revocation.
pub fn sync_key_wraps(
    vault: &Vault,
    master: &Cipher,
    key_id: i64,
    public_key: &[u8; KEY_LEN],
) -> Result<(), AppError> {
    let local: std::collections::BTreeMap<String, String> =
        vault.local_secrets()?.into_iter().collect();
    for (name, _) in vault.key_wraps_for_key(key_id)? {
        let allowed = match local.get(&name) {
            Some(folder) => vault.key_allows(key_id, &name, folder)?,
            None => false,
        };
        if !allowed {
            vault.delete_key_wrap(key_id, &name)?;
        }
    }
    for (name, folder) in local {
        if !vault.key_allows(key_id, &name, &folder)? {
            continue;
        }
        if vault.key_wrap(key_id, &name)?.is_some() {
            continue;
        }
        let owner_wrap = vault
            .owner_wrap(&name)?
            .ok_or_else(|| AppError::MissingSecretKey(name.clone()))?;
        let dek = master.unwrap_key(&owner_wrap_context(&name), &owner_wrap)?;
        let context = api_wrap_context(key_id, public_key, &name);
        let wrap = seal_key_to_public(public_key, &context, &dek)?;
        vault.set_key_wrap(key_id, &name, &wrap)?;
    }
    Ok(())
}
