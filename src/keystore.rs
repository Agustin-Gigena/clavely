use std::path::Path;
use thiserror::Error;

const SERVICE: &str = "clavely";
const ACCOUNT: &str = "master-key";
const SEALED_ACCOUNT: &str = "metadata-sealed";

#[cfg(feature = "test-keyring")]
use std::fs;

#[derive(Debug, Error)]
pub enum KeyStoreError {
    #[error("system keyring error: {0}")]
    Keyring(String),
    #[error("invalid master key encoding")]
    InvalidKey,
    #[error("master key missing from the key store; restore it or re-initialize the vault")]
    MissingKey,
    #[error("key store I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub trait MasterKeyStore: Send + Sync {
    fn get(&self) -> Result<Option<[u8; 32]>, KeyStoreError>;
    fn set(&self, key: &[u8; 32]) -> Result<(), KeyStoreError>;
    /// Out-of-band anchor that this vault has been sealed under the metadata MAC.
    fn sealed(&self) -> Result<bool, KeyStoreError>;
    fn mark_sealed(&self) -> Result<(), KeyStoreError>;
}

pub struct OsKeyring;

impl MasterKeyStore for OsKeyring {
    fn get(&self) -> Result<Option<[u8; 32]>, KeyStoreError> {
        let entry = keyring::Entry::new(SERVICE, ACCOUNT)
            .map_err(|e| KeyStoreError::Keyring(e.to_string()))?;
        match entry.get_password() {
            Ok(hex_key) => {
                let bytes = hex::decode(hex_key.trim()).map_err(|_| KeyStoreError::InvalidKey)?;
                let key: [u8; 32] = bytes.try_into().map_err(|_| KeyStoreError::InvalidKey)?;
                Ok(Some(key))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(KeyStoreError::Keyring(e.to_string())),
        }
    }

    fn set(&self, key: &[u8; 32]) -> Result<(), KeyStoreError> {
        let entry = keyring::Entry::new(SERVICE, ACCOUNT)
            .map_err(|e| KeyStoreError::Keyring(e.to_string()))?;
        entry
            .set_password(&hex::encode(key))
            .map_err(|e| KeyStoreError::Keyring(e.to_string()))
    }

    fn sealed(&self) -> Result<bool, KeyStoreError> {
        let entry = keyring::Entry::new(SERVICE, SEALED_ACCOUNT)
            .map_err(|e| KeyStoreError::Keyring(e.to_string()))?;
        match entry.get_password() {
            Ok(value) => Ok(value == "1"),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(KeyStoreError::Keyring(e.to_string())),
        }
    }

    fn mark_sealed(&self) -> Result<(), KeyStoreError> {
        let entry = keyring::Entry::new(SERVICE, SEALED_ACCOUNT)
            .map_err(|e| KeyStoreError::Keyring(e.to_string()))?;
        entry
            .set_password("1")
            .map_err(|e| KeyStoreError::Keyring(e.to_string()))
    }
}

#[cfg(feature = "test-keyring")]
pub struct TestFileKeyStore {
    pub path: std::path::PathBuf,
}

#[cfg(feature = "test-keyring")]
impl MasterKeyStore for TestFileKeyStore {
    fn get(&self) -> Result<Option<[u8; 32]>, KeyStoreError> {
        if !self.path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(&self.path)?;
        let bytes = hex::decode(text.trim()).map_err(|_| KeyStoreError::InvalidKey)?;
        let key: [u8; 32] = bytes.try_into().map_err(|_| KeyStoreError::InvalidKey)?;
        Ok(Some(key))
    }

    fn set(&self, key: &[u8; 32]) -> Result<(), KeyStoreError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&self.path, hex::encode(key))?;
        Ok(())
    }

    fn sealed(&self) -> Result<bool, KeyStoreError> {
        Ok(self.path.with_extension("sealed").exists())
    }

    fn mark_sealed(&self) -> Result<(), KeyStoreError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(self.path.with_extension("sealed"), "1")?;
        Ok(())
    }
}

#[cfg(feature = "test-keyring")]
pub fn default_keystore(home: &Path) -> Box<dyn MasterKeyStore> {
    Box::new(TestFileKeyStore {
        path: home.join("master.key"),
    })
}

#[cfg(not(feature = "test-keyring"))]
pub fn default_keystore(_home: &Path) -> Box<dyn MasterKeyStore> {
    Box::new(OsKeyring)
}
