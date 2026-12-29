use thiserror::Error;
use zeroize::Zeroizing;

use crate::access::{self, AccessError};
use crate::app::{sync_secret_wraps, App, AppError};
use crate::crypto::{owner_wrap_context, Cipher};
use crate::providers;
use crate::vault::{Approval, NewSecret, SecretMetadata, SecretValue, VaultError};

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("no such secret: {0}")]
    SecretNotFound(String),
    #[error("no such key: {0}")]
    KeyNotFound(String),
    #[error("key already exists: {0}")]
    KeyExists(String),
    #[error("a key needs at least one secret or folder grant")]
    EmptyScopes,
    #[error("owner authentication failed")]
    OwnerAuthFailed,
    #[error("owner password must be at least 12 characters")]
    WeakOwnerPassword,
    #[error("access error: {0}")]
    Access(#[from] AccessError),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("application error: {0}")]
    App(#[from] AppError),
}

pub enum SecretSourceInput {
    Local(Zeroizing<String>),
    Bitwarden(String),
}

pub struct SetSecretInput {
    pub name: String,
    pub description: Option<String>,
    pub approval: Option<Approval>,
    pub folder: Option<String>,
    pub source: SecretSourceInput,
}

fn validate_name(name: &str) -> Result<(), ServiceError> {
    crate::vault::validate_secret_name(name)
        .map_err(|_| ServiceError::InvalidInput(format!("invalid secret name: {name}")))
}

fn normalize_folder(path: &str) -> Result<String, ServiceError> {
    access::normalize_folder(path)
        .map_err(|_| ServiceError::InvalidInput("folder path is invalid".into()))
}

pub fn set_secret(app: &App, input: SetSecretInput) -> Result<SecretMetadata, ServiceError> {
    validate_name(&input.name)?;
    let folder = match input.folder {
        Some(path) => Some(normalize_folder(&path)?),
        None => None,
    };
    let settings = app.vault.settings()?;
    let existing = app.vault.get(&input.name)?;
    let target_folder = folder
        .clone()
        .or_else(|| existing.as_ref().map(|s| s.folder.clone()))
        .unwrap_or_default();
    let description = input
        .description
        .or_else(|| existing.as_ref().map(|s| s.description.clone()))
        .unwrap_or_default();
    let policy = input
        .approval
        .or_else(|| existing.as_ref().map(|s| s.approval))
        .unwrap_or(settings.default_approval);
    let mut owner_wrap = None;
    let value = match input.source {
        SecretSourceInput::Bitwarden(raw) => {
            if !settings.bitwarden_enabled {
                return Err(ServiceError::InvalidInput(
                    "Bitwarden is disabled for this vault".into(),
                ));
            }
            let reference = format!("bw:{}", raw.trim_start_matches("bw:"));
            providers::parse_bw_ref(&reference)
                .map_err(|e| ServiceError::InvalidInput(e.to_string()))?;
            SecretValue::Bitwarden(reference)
        }
        SecretSourceInput::Local(value) => {
            if !settings.local_enabled {
                return Err(ServiceError::InvalidInput(
                    "local storage is disabled for this vault".into(),
                ));
            }
            if value.is_empty() {
                return Err(ServiceError::InvalidInput(
                    "secret value must not be empty".into(),
                ));
            }
            if value.contains('\0') {
                return Err(ServiceError::InvalidInput(
                    "secret value must not contain NUL".into(),
                ));
            }
            let dek = Cipher::generate();
            let dek_bytes = dek.key_bytes();
            let blob = dek
                .encrypt(&input.name, &value)
                .map_err(|e| ServiceError::App(AppError::Crypto(e)))?;
            let wrap = app
                .cipher
                .wrap_key(&owner_wrap_context(&input.name), &dek_bytes)
                .map_err(|e| ServiceError::App(AppError::Crypto(e)))?;
            owner_wrap = Some(wrap);
            SecretValue::Local(blob)
        }
    };
    app.vault.upsert(&NewSecret {
        name: input.name.clone(),
        description,
        approval: policy,
        value,
    })?;
    if let Some(folder) = folder {
        app.vault.set_folder(&input.name, &folder)?;
    }
    if let Some(wrap) = owner_wrap {
        app.vault.set_secret_key(&input.name, &wrap)?;
        sync_secret_wraps(&app.vault, &app.cipher, &input.name, &target_folder)?;
    } else {
        app.vault.clear_secret_key(&input.name)?;
    }
    app.vault
        .metadata(&input.name)?
        .ok_or_else(|| ServiceError::SecretNotFound(input.name))
}

pub fn update_secret(
    app: &App,
    name: &str,
    description: Option<String>,
    folder: Option<String>,
    approval: Option<Approval>,
) -> Result<SecretMetadata, ServiceError> {
    validate_name(name)?;
    let normalized = match folder {
        Some(path) => Some(normalize_folder(&path)?),
        None => None,
    };
    let previous = app
        .vault
        .metadata(name)?
        .ok_or_else(|| ServiceError::SecretNotFound(name.to_string()))?;
    let changed = app.vault.update_secret_metadata(
        name,
        description.as_deref(),
        normalized.as_deref(),
        approval,
    )?;
    if !changed {
        return Err(ServiceError::SecretNotFound(name.to_string()));
    }
    if let Some(folder) = normalized.as_deref() {
        if folder != previous.folder {
            sync_secret_wraps(&app.vault, &app.cipher, name, folder)?;
        }
    }
    app.vault
        .metadata(name)?
        .ok_or_else(|| ServiceError::SecretNotFound(name.to_string()))
}

pub fn remove_secret(app: &App, name: &str) -> Result<(), ServiceError> {
    if app.vault.remove(name)? {
        Ok(())
    } else {
        Err(ServiceError::SecretNotFound(name.to_string()))
    }
}
