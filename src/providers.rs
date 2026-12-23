use std::path::Path;
use std::process::Command;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{Cipher, CryptoError};
use crate::vault::{SecretRecord, SecretValue};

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
    cipher: &Cipher,
    record: &SecretRecord,
) -> Result<Zeroizing<String>, ResolveError> {
    match &record.value {
        SecretValue::Local(blob) => Ok(cipher.decrypt(&record.name, blob)?),
        SecretValue::Bitwarden(reference) => Ok(resolve_bitwarden(reference)?),
    }
}
