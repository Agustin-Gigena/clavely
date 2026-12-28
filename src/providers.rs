use std::path::Path;
use std::process::Command;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{
    api_public_key, api_wrap_context, open_key_from_public, owner_wrap_context, Cipher,
    CryptoError, KEY_LEN,
};
use crate::vault::{SecretRecord, SecretValue, Vault};

#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("invalid Bitwarden reference")]
    InvalidReference,
    #[error("BW_SESSION is not set; run `bw unlock` and export BW_SESSION")]
    BitwardenNotUnlocked,
    #[error("Bitwarden CLI `bw` could not be executed")]
    BitwardenUnavailable,
    #[error("Bitwarden item or field not found or empty")]
    BitwardenNotFound,
    #[error("invalid Bitwarden item JSON")]
    BitwardenInvalidJson,
}

#[derive(Debug, Error)]
pub enum ResolveError {
    #[error("decryption failed")]
    Decrypt(#[from] CryptoError),
    #[error("{0}")]
    Bitwarden(#[from] ProviderError),
    #[error("secret key unavailable: {0}")]
    KeyUnavailable(String),
    #[error("vault error: {0}")]
    Vault(String),
}

pub enum KeyMaterial<'a> {
    Owner(&'a Cipher),
    Api {
        key_id: i64,
        seed: &'a zeroize::Zeroizing<[u8; KEY_LEN]>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitwardenRef {
    pub item: String,
    pub field: String,
}

pub fn parse_bw_ref(raw: &str) -> Result<BitwardenRef, ProviderError> {
    let rest = raw
        .strip_prefix("bw:")
        .ok_or(ProviderError::InvalidReference)?;
    if rest.is_empty() {
        return Err(ProviderError::InvalidReference);
    }
    match rest.split_once('/') {
        Some((item, field)) => {
            if item.is_empty() || field.is_empty() {
                return Err(ProviderError::InvalidReference);
            }
            Ok(BitwardenRef {
                item: item.to_string(),
                field: field.to_string(),
            })
        }
        None => Ok(BitwardenRef {
            item: rest.to_string(),
            field: "password".to_string(),
        }),
    }
}

pub fn extract_bw_field(
    item: &serde_json::Value,
    field: &str,
) -> Result<Zeroizing<String>, ProviderError> {
    let value = match field {
        "password" => item
            .get("login")
            .and_then(|login| login.get("password"))
            .and_then(|v| v.as_str()),
        "username" => item
            .get("login")
            .and_then(|login| login.get("username"))
            .and_then(|v| v.as_str()),
        "notes" => item.get("notes").and_then(|v| v.as_str()),
        custom => item
            .get("fields")
            .and_then(|f| f.as_array())
            .and_then(|fields| {
                fields
                    .iter()
                    .find(|f| f.get("name").and_then(|n| n.as_str()) == Some(custom))
                    .and_then(|f| f.get("value"))
                    .and_then(|v| v.as_str())
            }),
    };
    match value {
        Some(v) if !v.is_empty() => Ok(Zeroizing::new(v.to_string())),
        _ => Err(ProviderError::BitwardenNotFound),
    }
}

pub fn resolve_bitwarden(reference: &str) -> Result<Zeroizing<String>, ProviderError> {
    let session = std::env::var("BW_SESSION").map_err(|_| ProviderError::BitwardenNotUnlocked)?;
    if session.is_empty() {
        return Err(ProviderError::BitwardenNotUnlocked);
    }
    let session = Zeroizing::new(session);
    resolve_bitwarden_with(Path::new("bw"), reference, &session)
}

pub fn resolve_bitwarden_with(
    bw: &Path,
    reference: &str,
    session: &str,
) -> Result<Zeroizing<String>, ProviderError> {
    let parsed = parse_bw_ref(reference)?;
    let output = Command::new(bw)
        .arg("get")
        .arg("item")
        .arg(&parsed.item)
        .env("BW_SESSION", session)
        .output()
        .map_err(|_| ProviderError::BitwardenUnavailable)?;
    if !output.status.success() {
        return Err(ProviderError::BitwardenNotFound);
    }
    let stdout = Zeroizing::new(output.stdout);
    let json: serde_json::Value =
        serde_json::from_slice(&stdout).map_err(|_| ProviderError::BitwardenInvalidJson)?;
    extract_bw_field(&json, &parsed.field)
}

pub fn resolve_secret(
    vault: &Vault,
    key: &KeyMaterial<'_>,
    record: &SecretRecord,
) -> Result<Zeroizing<String>, ResolveError> {
    match &record.value {
        SecretValue::Local(blob) => {
            let dek = unwrap_secret_key(vault, key, &record.name)?;
            Ok(Cipher::new(*dek).decrypt(&record.name, blob)?)
        }
        SecretValue::Bitwarden(reference) => Ok(resolve_bitwarden(reference)?),
    }
}

fn unwrap_secret_key(
    vault: &Vault,
    key: &KeyMaterial<'_>,
    name: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>, ResolveError> {
    match key {
        KeyMaterial::Owner(cipher) => {
            let wrap = vault
                .owner_wrap(name)
                .map_err(|e| ResolveError::Vault(e.to_string()))?
                .ok_or_else(|| {
                    ResolveError::KeyUnavailable(format!(
                        "missing owner wrap for {name}; vault may require owner migration"
                    ))
                })?;
            Ok(cipher.unwrap_key(&owner_wrap_context(name), &wrap)?)
        }
        KeyMaterial::Api { key_id, seed } => {
            let wrap = vault
                .key_wrap(*key_id, name)
                .map_err(|e| ResolveError::Vault(e.to_string()))?
                .ok_or_else(|| {
                    ResolveError::KeyUnavailable(format!(
                        "API key has no wrap for {name}; rotate the key or sync grants"
                    ))
                })?;
            let public_key = api_public_key(seed);
            let context = api_wrap_context(*key_id, &public_key, name);
            Ok(open_key_from_public(seed, &context, &wrap)?)
        }
    }
}
