use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

use crate::crypto::Cipher;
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
        let vault = Vault::open(&db)?;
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
        let vault = Vault::open(&db)?;
        Ok(Self { vault, cipher })
    }
}
