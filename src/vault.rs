use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::access;
use crate::crypto::{mac_metadata, metadata_mac_key, owner_wrap_context, Cipher};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Local,
    Bitwarden,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Bitwarden => "bitwarden",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "local" => Some(Self::Local),
            "bitwarden" => Some(Self::Bitwarden),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    Ask,
    Auto,
}

impl Approval {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::Auto => "auto",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ask" => Some(Self::Ask),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretSummary {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretValue {
    Local(Vec<u8>),
    Bitwarden(String),
}

#[derive(Debug, Clone)]
pub struct NewSecret {
    pub name: String,
    pub description: String,
    pub approval: Approval,
    pub value: SecretValue,
}

#[derive(Debug, Clone)]
pub struct SecretRecord {
    pub name: String,
    pub description: String,
    pub folder: String,
    pub approval: Approval,
    pub value: SecretValue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretMetadata {
    pub name: String,
    pub description: String,
    pub folder: String,
    pub approval: String,
    pub source: String,
    pub bw_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FolderSummary {
    pub folder: String,
    pub secrets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiKeySummary {
    pub name: String,
    pub created_at: i64,
    pub secrets: Vec<String>,
    pub folders: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UsageRecord {
    pub secret: String,
    pub api_key: Option<String>,
    pub used_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub local_enabled: bool,
    pub bitwarden_enabled: bool,
    pub default_source: Source,
    pub default_approval: Approval,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            local_enabled: true,
            bitwarden_enabled: false,
            default_source: Source::Local,
            default_approval: Approval::Ask,
        }
    }
}

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("storage error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("invalid secret name")]
    InvalidName,
    #[error("invalid stored data")]
    Corrupt,
    #[error("folder path is invalid")]
    InvalidFolder,
    #[error("invalid key name")]
    InvalidKeyName,
    #[error("no such key: {0}")]
    KeyNotFound(String),
    #[error("key name already exists: {0}")]
    KeyExists(String),
    #[error("unknown secret: {0}")]
    SecretNotFound(String),
    #[error("at least one --secret or --folder is required")]
    EmptyScopes,
}

pub fn validate_secret_name(name: &str) -> Result<(), VaultError> {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return Err(VaultError::InvalidName),
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(VaultError::InvalidName);
    }
    Ok(())
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn unique_strings(values: &[String]) -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();
    for value in values {
        set.insert(value.clone());
    }
    set.into_iter().collect()
}

fn normalized_folders(folders: &[String]) -> Result<Vec<String>, VaultError> {
    let mut set = std::collections::BTreeSet::new();
    for folder in folders {
        set.insert(access::normalize_folder(folder).map_err(|_| VaultError::InvalidFolder)?);
    }
    Ok(set.into_iter().collect())
}

pub struct Vault {
    conn: Connection,
    metadata_mac_key: Option<Zeroizing<[u8; 32]>>,
}

impl Vault {
    pub fn open(path: &Path) -> Result<Self, VaultError> {
        Self::init(Connection::open(path)?, None)
    }

    pub fn open_with_master(path: &Path, master: &Cipher) -> Result<Self, VaultError> {
        Self::init(Connection::open(path)?, Some(metadata_mac_key(master)))
    }

    pub fn open_in_memory() -> Result<Self, VaultError> {
        Self::init(Connection::open_in_memory()?, None)
    }

    fn init(
        conn: Connection,
        metadata_mac_key: Option<Zeroizing<[u8; 32]>>,
    ) -> Result<Self, VaultError> {
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS secrets (
               name TEXT PRIMARY KEY,
               description TEXT NOT NULL DEFAULT '',
               source TEXT NOT NULL CHECK (source IN ('local','bitwarden')),
               value_enc BLOB,
               bw_ref TEXT,
               folder TEXT NOT NULL DEFAULT '',
               CHECK ((source = 'local' AND value_enc IS NOT NULL AND bw_ref IS NULL)
                   OR (source = 'bitwarden' AND bw_ref IS NOT NULL AND value_enc IS NULL))
             );
             CREATE TABLE IF NOT EXISTS policies (
               name TEXT PRIMARY KEY REFERENCES secrets(name) ON DELETE CASCADE,
               approval TEXT NOT NULL CHECK (approval IN ('ask','auto'))
             );
             CREATE TABLE IF NOT EXISTS grants (
               project TEXT NOT NULL,
               name TEXT NOT NULL,
               command_hash BLOB NOT NULL,
               created_at INTEGER NOT NULL,
               PRIMARY KEY (project, name, command_hash)
             );
             CREATE TABLE IF NOT EXISTS settings (
               key TEXT PRIMARY KEY,
               value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS api_keys (
               id INTEGER PRIMARY KEY,
               name TEXT NOT NULL UNIQUE,
               token_hash BLOB NOT NULL UNIQUE,
               public_key BLOB,
               created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS secret_keys (
               secret_name TEXT PRIMARY KEY REFERENCES secrets(name) ON DELETE CASCADE,
               owner_wrap BLOB NOT NULL,
               created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS api_key_secret_wraps (
               key_id INTEGER NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
               secret_name TEXT NOT NULL REFERENCES secrets(name) ON DELETE CASCADE,
               wrap BLOB NOT NULL,
               PRIMARY KEY (key_id, secret_name)
             );
             CREATE TABLE IF NOT EXISTS api_key_secret_grants (
               key_id INTEGER NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
               secret_name TEXT NOT NULL REFERENCES secrets(name) ON DELETE CASCADE,
               PRIMARY KEY (key_id, secret_name)
             );
             CREATE TABLE IF NOT EXISTS api_key_folder_grants (
               key_id INTEGER NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
               folder TEXT NOT NULL,
               PRIMARY KEY (key_id, folder)
             );
             CREATE TABLE IF NOT EXISTS secret_usage (
               id INTEGER PRIMARY KEY,
               secret_name TEXT NOT NULL REFERENCES secrets(name) ON DELETE CASCADE,
               key_id INTEGER REFERENCES api_keys(id) ON DELETE SET NULL,
               key_name TEXT,
               used_at INTEGER NOT NULL
             );",
        )?;
        let vault = Self {
            conn,
            metadata_mac_key,
        };
        vault.migrate()?;
        Ok(vault)
    }

    fn migrate(&self) -> Result<(), VaultError> {
        let mut has_folder = false;
        {
            let mut stmt = self.conn.prepare("PRAGMA table_info(secrets)")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
            for name in rows {
                if name? == "folder" {
                    has_folder = true;
                }
            }
        }
        if !has_folder {
            self.conn
                .execute_batch("ALTER TABLE secrets ADD COLUMN folder TEXT NOT NULL DEFAULT '';")?;
        }
        let mut has_public_key = false;
        {
            let mut stmt = self.conn.prepare("PRAGMA table_info(api_keys)")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
            for name in rows {
                if name? == "public_key" {
                    has_public_key = true;
                }
            }
        }
        if !has_public_key {
            self.conn
                .execute_batch("ALTER TABLE api_keys ADD COLUMN public_key BLOB;")?;
        }
        match self.schema_version_opt()? {
            None => {
                self.conn.execute(
                    "INSERT INTO settings (key, value) VALUES ('schema_version', '3')",
                    [],
                )?;
            }
            Some(version) if version < 2 => {
                self.conn.execute(
                    "UPDATE settings SET value = '2' WHERE key = 'schema_version'",
                    [],
                )?;
            }
            Some(_) => {}
        }
        Ok(())
    }

    fn schema_version_opt(&self) -> Result<Option<i64>, VaultError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            None => Ok(None),
            Some(value) => value
                .parse::<i64>()
                .map(Some)
                .map_err(|_| VaultError::Corrupt),
        }
    }

    pub fn schema_version(&self) -> Result<i64, VaultError> {
        Ok(self.schema_version_opt()?.unwrap_or(2))
    }

    pub fn migrate_encryption(&self, master: &Cipher) -> Result<(), VaultError> {
        if self.schema_version()? >= 3 {
            return Ok(());
        }
        let pending: Vec<(String, Vec<u8>)> = {
            let mut stmt = self.conn.prepare(
                "SELECT s.name, s.value_enc FROM secrets s
                 WHERE s.source = 'local' AND s.value_enc IS NOT NULL
                   AND NOT EXISTS (SELECT 1 FROM secret_keys k WHERE k.secret_name = s.name)",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let mut migrated = Vec::with_capacity(pending.len());
        for (name, old_blob) in pending {
            let value = master
                .decrypt(&name, &old_blob)
                .map_err(|_| VaultError::Corrupt)?;
            let dek_cipher = Cipher::generate();
            let dek = dek_cipher.key_bytes();
            let new_blob = dek_cipher
                .encrypt(&name, &value)
                .map_err(|_| VaultError::Corrupt)?;
            let owner_wrap = master
                .wrap_key(&owner_wrap_context(&name), &dek)
                .map_err(|_| VaultError::Corrupt)?;
            migrated.push((name, new_blob, owner_wrap));
        }
        self.with_write_tx_unchecked(|conn| {
            for (name, new_blob, owner_wrap) in migrated {
                conn.execute(
                    "UPDATE secrets SET value_enc = ?2 WHERE name = ?1",
                    params![name, new_blob],
                )?;
                conn.execute(
                    "INSERT INTO secret_keys (secret_name, owner_wrap, created_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(secret_name) DO UPDATE SET owner_wrap = excluded.owner_wrap",
                    params![name, owner_wrap, now_epoch()],
                )?;
            }
            conn.execute(
                "INSERT INTO settings (key, value) VALUES ('schema_version', '3')
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [],
            )?;
            Ok(())
        })
    }

    pub fn owner_wrap(&self, name: &str) -> Result<Option<Vec<u8>>, VaultError> {
        Ok(self
            .conn
            .query_row(
                "SELECT owner_wrap FROM secret_keys WHERE secret_name = ?1",
                params![name],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn set_secret_key(&self, name: &str, owner_wrap: &[u8]) -> Result<(), VaultError> {
        self.with_write_tx(|conn| {
            conn.execute(
                "DELETE FROM api_key_secret_wraps WHERE secret_name = ?1",
                params![name],
            )?;
            conn.execute(
                "INSERT INTO secret_keys (secret_name, owner_wrap, created_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(secret_name) DO UPDATE SET owner_wrap = excluded.owner_wrap",
                params![name, owner_wrap, now_epoch()],
            )?;
            Ok(())
        })
    }

    pub fn clear_secret_key(&self, name: &str) -> Result<(), VaultError> {
        self.with_write_tx(|conn| {
            conn.execute(
                "DELETE FROM api_key_secret_wraps WHERE secret_name = ?1",
                params![name],
            )?;
            conn.execute(
                "DELETE FROM secret_keys WHERE secret_name = ?1",
                params![name],
            )?;
            Ok(())
        })
    }

    pub fn set_key_wrap(
        &self,
        key_id: i64,
        secret_name: &str,
        wrap: &[u8],
    ) -> Result<(), VaultError> {
        self.with_write_tx(|conn| {
            conn.execute(
                "INSERT INTO api_key_secret_wraps (key_id, secret_name, wrap)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key_id, secret_name) DO UPDATE SET wrap = excluded.wrap",
                params![key_id, secret_name, wrap],
            )?;
            Ok(())
        })
    }

    pub fn key_wrap(&self, key_id: i64, secret_name: &str) -> Result<Option<Vec<u8>>, VaultError> {
        Ok(self
            .conn
            .query_row(
                "SELECT wrap FROM api_key_secret_wraps WHERE key_id = ?1 AND secret_name = ?2",
                params![key_id, secret_name],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn delete_key_wrap(&self, key_id: i64, secret_name: &str) -> Result<(), VaultError> {
        self.with_write_tx(|conn| {
            conn.execute(
                "DELETE FROM api_key_secret_wraps WHERE key_id = ?1 AND secret_name = ?2",
                params![key_id, secret_name],
            )?;
            Ok(())
        })
    }

    pub fn delete_key_wraps_for_key(&self, key_id: i64) -> Result<(), VaultError> {
        self.with_write_tx(|conn| {
            conn.execute(
                "DELETE FROM api_key_secret_wraps WHERE key_id = ?1",
                params![key_id],
            )?;
            Ok(())
        })
    }

    pub fn delete_key_wraps_for_secret(&self, secret_name: &str) -> Result<(), VaultError> {
        self.with_write_tx(|conn| {
            conn.execute(
                "DELETE FROM api_key_secret_wraps WHERE secret_name = ?1",
                params![secret_name],
            )?;
            Ok(())
        })
    }

    pub fn key_wraps_for_key(&self, key_id: i64) -> Result<Vec<(String, Vec<u8>)>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT secret_name, wrap FROM api_key_secret_wraps WHERE key_id = ?1 ORDER BY secret_name ASC",
        )?;
        let rows = stmt.query_map(params![key_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn key_public_key(&self, key_id: i64) -> Result<Option<Vec<u8>>, VaultError> {
        Ok(self
            .conn
            .query_row(
                "SELECT public_key FROM api_keys WHERE id = ?1",
                params![key_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten())
    }

    pub fn key_id_and_public_key(&self, name: &str) -> Result<(i64, Option<Vec<u8>>), VaultError> {
        self.conn
            .query_row(
                "SELECT id, public_key FROM api_keys WHERE name = ?1",
                params![name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| VaultError::KeyNotFound(name.to_string()))
    }

    pub fn key_targets(&self) -> Result<Vec<(i64, Vec<u8>)>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, public_key FROM api_keys WHERE public_key IS NOT NULL ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn local_secrets(&self) -> Result<Vec<(String, String)>, VaultError> {
        let mut stmt = self
            .conn
            .prepare("SELECT name, folder FROM secrets WHERE source = 'local' ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    fn with_write_tx<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.with_write_tx_inner(true, f)
    }

    fn with_write_tx_unchecked<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.with_write_tx_inner(false, f)
    }

    fn with_write_tx_inner<T>(
        &self,
        require_sealed_mac: bool,
        f: impl FnOnce(&Connection) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        if require_sealed_mac {
            if let Some(key) = self.metadata_mac_key.as_ref() {
                if let Err(error) = self.verify_metadata_mac_with_key(key, true) {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                    return Err(error);
                }
            }
        }
        match f(&self.conn) {
            Ok(value) => {
                if let Some(key) = self.metadata_mac_key.as_ref() {
                    if let Err(error) = refresh_metadata_mac(&self.conn, key) {
                        let _ = self.conn.execute_batch("ROLLBACK;");
                        return Err(error);
                    }
                }
                self.conn.execute_batch("COMMIT;")?;
                Ok(value)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    pub fn verify_metadata_mac(&self, master: &Cipher) -> Result<(), VaultError> {
        let key = metadata_mac_key(master);
        self.verify_metadata_mac_with_key(&key, false)
    }

    pub fn verify_metadata_mac_required(&self, master: &Cipher) -> Result<(), VaultError> {
        let key = metadata_mac_key(master);
        self.verify_metadata_mac_with_key(&key, true)
    }

    pub fn verified_owner_login_data(
        &self,
        master: &Cipher,
    ) -> Result<(Settings, Option<String>), VaultError> {
        self.conn.execute_batch("BEGIN;")?;
        let result = (|| {
            self.verify_metadata_mac_required(master)?;
            Ok((self.settings()?, self.owner_password_hash()?))
        })();
        match result {
            Ok(data) => {
                self.conn.execute_batch("COMMIT;")?;
                Ok(data)
            }
            Err(error) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(error)
            }
        }
    }

    fn has_v3_artifacts(&self) -> Result<bool, VaultError> {
        let secret_keys: i64 =
            self.conn
                .query_row("SELECT EXISTS(SELECT 1 FROM secret_keys)", [], |row| {
                    row.get(0)
                })?;
        let public_keys: i64 = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM api_keys WHERE public_key IS NOT NULL)",
            [],
            |row| row.get(0),
        )?;
        let wraps: i64 = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM api_key_secret_wraps)",
            [],
            |row| row.get(0),
        )?;
        Ok(secret_keys != 0 || public_keys != 0 || wraps != 0)
    }

    fn verify_metadata_mac_with_key(
        &self,
        key: &[u8; 32],
        require_sealed: bool,
    ) -> Result<(), VaultError> {
        let expected = compute_metadata_mac(&self.conn, key)?;
        let stored: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'metadata_mac'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match stored {
            Some(stored) => {
                let bytes = hex::decode(stored).map_err(|_| VaultError::Corrupt)?;
                if bytes.as_slice() != expected.as_slice() {
                    return Err(VaultError::Corrupt);
                }
                Ok(())
            }
            None if require_sealed || self.schema_version()? >= 4 || self.has_v3_artifacts()? => {
                Err(VaultError::Corrupt)
            }
            None => Ok(()),
        }
    }

    pub fn seal_metadata_mac(&self, master: &Cipher) -> Result<(), VaultError> {
        self.seal_metadata_mac_inner(master, false)
    }

    pub(crate) fn seal_metadata_mac_after_migration(
        &self,
        master: &Cipher,
    ) -> Result<(), VaultError> {
        self.seal_metadata_mac_inner(master, true)
    }

    fn seal_metadata_mac_inner(
        &self,
        master: &Cipher,
        allow_missing_for_migration: bool,
    ) -> Result<(), VaultError> {
        let key = metadata_mac_key(master);
        let expected = compute_metadata_mac(&self.conn, &key)?;
        let stored: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'metadata_mac'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let expected_hex = hex::encode(expected);
        if self.schema_version()? >= 4 && stored.as_deref() == Some(expected_hex.as_str()) {
            return Ok(());
        }
        if stored.is_none()
            && !allow_missing_for_migration
            && (self.schema_version()? >= 4 || self.has_v3_artifacts()?)
        {
            return Err(VaultError::Corrupt);
        }
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let result = (|| {
            self.conn.execute(
                "INSERT INTO settings (key, value) VALUES ('schema_version', '4')
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [],
            )?;
            refresh_metadata_mac(&self.conn, &key)?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.conn.execute_batch("COMMIT;")?;
                Ok(())
            }
            Err(error) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(error)
            }
        }
    }

    pub fn upsert(&self, secret: &NewSecret) -> Result<(), VaultError> {
        validate_secret_name(&secret.name)?;
        let (source, value_enc, bw_ref): (Source, Option<&[u8]>, Option<&str>) = match &secret.value
        {
            SecretValue::Local(blob) => (Source::Local, Some(blob.as_slice()), None),
            SecretValue::Bitwarden(reference) => {
                (Source::Bitwarden, None, Some(reference.as_str()))
            }
        };
        self.with_write_tx(|conn| {
            conn.execute(
                "INSERT INTO secrets (name, description, source, value_enc, bw_ref)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(name) DO UPDATE SET
                   description = excluded.description,
                   source = excluded.source,
                   value_enc = excluded.value_enc,
                   bw_ref = excluded.bw_ref",
                params![
                    &secret.name,
                    &secret.description,
                    source.as_str(),
                    value_enc,
                    bw_ref
                ],
            )?;
            conn.execute(
                "INSERT INTO policies (name, approval) VALUES (?1, ?2)
                 ON CONFLICT(name) DO UPDATE SET approval = excluded.approval",
                params![&secret.name, secret.approval.as_str()],
            )?;
            Ok(())
        })
    }

    pub fn list(&self) -> Result<Vec<SecretSummary>, VaultError> {
        self.list_filtered(None)
    }

    pub fn list_owner_folder(
        &self,
        folder: Option<&str>,
    ) -> Result<Vec<SecretSummary>, VaultError> {
        self.list_filtered(folder)
    }

    fn list_filtered(&self, folder: Option<&str>) -> Result<Vec<SecretSummary>, VaultError> {
        let filter = match folder {
            Some(path) => {
                Some(access::normalize_folder(path).map_err(|_| VaultError::InvalidFolder)?)
            }
            None => None,
        };
        let mut stmt = self
            .conn
            .prepare("SELECT name, description, folder FROM secrets ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (name, description, secret_folder) = row?;
            if let Some(path) = &filter {
                if !access::folder_matches(path, &secret_folder) {
                    continue;
                }
            }
            out.push(SecretSummary { name, description });
        }
        Ok(out)
    }

    pub fn set_folder(&self, name: &str, folder: &str) -> Result<bool, VaultError> {
        let normalized = access::normalize_folder(folder).map_err(|_| VaultError::InvalidFolder)?;
        self.with_write_tx(|conn| {
            let changed = conn.execute(
                "UPDATE secrets SET folder = ?2 WHERE name = ?1",
                params![name, normalized],
            )?;
            Ok(changed > 0)
        })
    }

    pub fn folders(&self) -> Result<Vec<FolderSummary>, VaultError> {
        let mut stmt = self
            .conn
            .prepare("SELECT folder, name FROM secrets ORDER BY folder ASC, name ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in rows {
            let (folder, name) = row?;
            grouped.entry(folder).or_default().push(name);
        }
        Ok(grouped
            .into_iter()
            .map(|(folder, secrets)| FolderSummary { folder, secrets })
            .collect())
    }

    pub fn owner_password_hash(&self) -> Result<Option<String>, VaultError> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'owner_password_hash'",
                [],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn set_owner_password_hash(&self, hash: &str) -> Result<(), VaultError> {
        self.with_write_tx(|conn| {
            conn.execute(
                "INSERT INTO settings (key, value) VALUES ('owner_password_hash', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![hash],
            )?;
            Ok(())
        })
    }

    pub fn get(&self, name: &str) -> Result<Option<SecretRecord>, VaultError> {
        let record = self
            .conn
            .query_row(
                "SELECT s.name, s.description, s.source, s.value_enc, s.bw_ref, p.approval, s.folder
                 FROM secrets s JOIN policies p ON p.name = s.name
                 WHERE s.name = ?1",
                params![name],
                |row| {
                    let name: String = row.get(0)?;
                    let description: String = row.get(1)?;
                    let source_raw: String = row.get(2)?;
                    let value_enc: Option<Vec<u8>> = row.get(3)?;
                    let bw_ref: Option<String> = row.get(4)?;
                    let approval_raw: String = row.get(5)?;
                    let folder: String = row.get(6)?;
                    let source = Source::parse(&source_raw).ok_or(rusqlite::Error::InvalidQuery)?;
                    let approval =
                        Approval::parse(&approval_raw).ok_or(rusqlite::Error::InvalidQuery)?;
                    let value = match source {
                        Source::Local => {
                            SecretValue::Local(value_enc.ok_or(rusqlite::Error::InvalidQuery)?)
                        }
                        Source::Bitwarden => {
                            SecretValue::Bitwarden(bw_ref.ok_or(rusqlite::Error::InvalidQuery)?)
                        }
                    };
                    Ok(SecretRecord {
                        name,
                        description,
                        folder,
                        approval,
                        value,
                    })
                },
            )
            .optional()?;
        Ok(record)
    }

    pub fn list_metadata(&self, folder: Option<&str>) -> Result<Vec<SecretMetadata>, VaultError> {
        let filter = match folder {
            Some(path) => {
                Some(access::normalize_folder(path).map_err(|_| VaultError::InvalidFolder)?)
            }
            None => None,
        };
        let mut stmt = self.conn.prepare(
            "SELECT s.name, s.description, s.folder, p.approval, s.source, s.bw_ref
             FROM secrets s JOIN policies p ON p.name = s.name
             ORDER BY s.name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(SecretMetadata {
                name: row.get(0)?,
                description: row.get(1)?,
                folder: row.get(2)?,
                approval: row.get(3)?,
                source: row.get(4)?,
                bw_ref: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            let meta = row?;
            if let Some(path) = &filter {
                if !access::folder_matches(path, &meta.folder) {
                    continue;
                }
            }
            out.push(meta);
        }
        Ok(out)
    }

    pub fn metadata(&self, name: &str) -> Result<Option<SecretMetadata>, VaultError> {
        Ok(self
            .conn
            .query_row(
                "SELECT s.name, s.description, s.folder, p.approval, s.source, s.bw_ref
                 FROM secrets s JOIN policies p ON p.name = s.name
                 WHERE s.name = ?1",
                params![name],
                |row| {
                    Ok(SecretMetadata {
                        name: row.get(0)?,
                        description: row.get(1)?,
                        folder: row.get(2)?,
                        approval: row.get(3)?,
                        source: row.get(4)?,
                        bw_ref: row.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn update_secret_metadata(
        &self,
        name: &str,
        description: Option<&str>,
        folder: Option<&str>,
        approval: Option<Approval>,
    ) -> Result<bool, VaultError> {
        let normalized = match folder {
            Some(path) => {
                Some(access::normalize_folder(path).map_err(|_| VaultError::InvalidFolder)?)
            }
            None => None,
        };
        self.with_write_tx(|conn| {
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM secrets WHERE name = ?1)",
                params![name],
                |row| row.get(0),
            )?;
            if !exists {
                return Ok(false);
            }
            if let Some(description) = description {
                conn.execute(
                    "UPDATE secrets SET description = ?2 WHERE name = ?1",
                    params![name, description],
                )?;
            }
            if let Some(folder) = normalized.as_deref() {
                conn.execute(
                    "UPDATE secrets SET folder = ?2 WHERE name = ?1",
                    params![name, folder],
                )?;
            }
            if let Some(approval) = approval {
                conn.execute(
                    "UPDATE policies SET approval = ?2 WHERE name = ?1",
                    params![name, approval.as_str()],
                )?;
            }
            Ok(true)
        })
    }

    pub fn set_approval(&self, name: &str, approval: Approval) -> Result<bool, VaultError> {
        self.with_write_tx(|conn| {
            let changed = conn.execute(
                "UPDATE policies SET approval = ?2 WHERE name = ?1",
                params![name, approval.as_str()],
            )?;
            Ok(changed > 0)
        })
    }

    pub fn remove(&self, name: &str) -> Result<bool, VaultError> {
        self.with_write_tx(|conn| {
            conn.execute("DELETE FROM grants WHERE name = ?1", params![name])?;
            let deleted = conn.execute("DELETE FROM secrets WHERE name = ?1", params![name])?;
            Ok(deleted > 0)
        })
    }

    pub fn record_usage(
        &self,
        secret_names: &[String],
        key_id: Option<i64>,
    ) -> Result<(), VaultError> {
        if secret_names.is_empty() {
            return Ok(());
        }
        self.with_write_tx(|conn| {
            let key_name: Option<String> = match key_id {
                Some(id) => conn
                    .query_row(
                        "SELECT name FROM api_keys WHERE id = ?1",
                        params![id],
                        |row| row.get(0),
                    )
                    .optional()?,
                None => None,
            };
            let used_at = now_epoch();
            for secret_name in secret_names {
                conn.execute(
                    "INSERT INTO secret_usage (secret_name, key_id, key_name, used_at)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![secret_name, key_id, key_name, used_at],
                )?;
            }
            Ok(())
        })
    }

    pub fn usage_history(&self, secret_name: Option<&str>) -> Result<Vec<UsageRecord>, VaultError> {
        fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<UsageRecord> {
            Ok(UsageRecord {
                secret: row.get(0)?,
                api_key: row.get(1)?,
                used_at: row.get(2)?,
            })
        }
        if let Some(name) = secret_name {
            let mut stmt = self.conn.prepare(
                "SELECT secret_name, key_name, used_at FROM secret_usage
                 WHERE secret_name = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map(params![name], map_row)?;
            return Ok(rows.collect::<Result<Vec<_>, _>>()?);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT secret_name, key_name, used_at FROM secret_usage ORDER BY id DESC")?;
        let rows = stmt.query_map([], map_row)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn has_grant(
        &self,
        project: &str,
        name: &str,
        command_hash: &[u8],
    ) -> Result<bool, VaultError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM grants WHERE project = ?1 AND name = ?2 AND command_hash = ?3",
            params![project, name, command_hash],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn add_grant(
        &self,
        project: &str,
        name: &str,
        command_hash: &[u8],
    ) -> Result<(), VaultError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.with_write_tx(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO grants (project, name, command_hash, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![project, name, command_hash, now],
            )?;
            Ok(())
        })
    }

    pub fn settings(&self) -> Result<Settings, VaultError> {
        let mut settings = Settings::default();
        let mut stmt = self.conn.prepare("SELECT key, value FROM settings")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (key, value) = row?;
            match key.as_str() {
                "local_enabled" => settings.local_enabled = value == "true",
                "bitwarden_enabled" => settings.bitwarden_enabled = value == "true",
                "default_source" => {
                    settings.default_source = Source::parse(&value).ok_or(VaultError::Corrupt)?
                }
                "default_approval" => {
                    settings.default_approval =
                        Approval::parse(&value).ok_or(VaultError::Corrupt)?
                }
                _ => {}
            }
        }
        Ok(settings)
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<(), VaultError> {
        let entries = [
            (
                "local_enabled",
                if settings.local_enabled {
                    "true"
                } else {
                    "false"
                }
                .to_string(),
            ),
            (
                "bitwarden_enabled",
                if settings.bitwarden_enabled {
                    "true"
                } else {
                    "false"
                }
                .to_string(),
            ),
            (
                "default_source",
                settings.default_source.as_str().to_string(),
            ),
            (
                "default_approval",
                settings.default_approval.as_str().to_string(),
            ),
        ];
        self.with_write_tx(|conn| {
            for (key, value) in &entries {
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![key, value],
                )?;
            }
            Ok(())
        })
    }

    pub fn list_for_key(
        &self,
        key_id: i64,
        folder: Option<&str>,
    ) -> Result<Vec<SecretSummary>, VaultError> {
        let filter = match folder {
            Some(path) => {
                Some(access::normalize_folder(path).map_err(|_| VaultError::InvalidFolder)?)
            }
            None => None,
        };
        let mut stmt = self
            .conn
            .prepare("SELECT name, description, folder FROM secrets ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (name, description, secret_folder) = row?;
            if let Some(path) = &filter {
                if !access::folder_matches(path, &secret_folder) {
                    continue;
                }
            }
            if self.key_allows(key_id, &name, &secret_folder)? {
                out.push(SecretSummary { name, description });
            }
        }
        Ok(out)
    }

    pub fn authenticate_api_key(&self, token_hash: &[u8]) -> Result<Option<i64>, VaultError> {
        Ok(self
            .conn
            .query_row(
                "SELECT id FROM api_keys WHERE token_hash = ?1",
                params![token_hash],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn key_allows(&self, key_id: i64, name: &str, folder: &str) -> Result<bool, VaultError> {
        let granted_folder: Option<String> = self
            .conn
            .query_row(
                "SELECT s.folder FROM api_key_secret_grants g
                 JOIN secrets s ON s.name = g.secret_name
                 WHERE g.key_id = ?1 AND g.secret_name = ?2",
                params![key_id, name],
                |row| row.get(0),
            )
            .optional()?;
        if granted_folder.as_deref() == Some(folder) {
            return Ok(true);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT folder FROM api_key_folder_grants WHERE key_id = ?1")?;
        let rows = stmt.query_map(params![key_id], |row| row.get::<_, String>(0))?;
        for grant in rows {
            if access::folder_matches(&grant?, folder) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn key_create(
        &self,
        name: &str,
        token_hash: &[u8],
        public_key: &[u8],
        secrets: &[String],
        folders: &[String],
    ) -> Result<i64, VaultError> {
        access::validate_key_name(name).map_err(|_| VaultError::InvalidKeyName)?;
        if secrets.is_empty() && folders.is_empty() {
            return Err(VaultError::EmptyScopes);
        }
        let secrets = unique_strings(secrets);
        let folders = normalized_folders(folders)?;
        self.validate_secret_grants(&secrets)?;
        self.with_write_tx(|conn| {
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM api_keys WHERE name = ?1)",
                params![name],
                |row| row.get(0),
            )?;
            if exists {
                return Err(VaultError::KeyExists(name.to_string()));
            }
            conn.execute(
                "INSERT INTO api_keys (name, token_hash, public_key, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![name, token_hash, public_key, now_epoch()],
            )?;
            let id = conn.last_insert_rowid();
            for secret in &secrets {
                conn.execute(
                    "INSERT OR IGNORE INTO api_key_secret_grants (key_id, secret_name)
                     VALUES (?1, ?2)",
                    params![id, secret],
                )?;
            }
            for folder in &folders {
                conn.execute(
                    "INSERT OR IGNORE INTO api_key_folder_grants (key_id, folder)
                     VALUES (?1, ?2)",
                    params![id, folder],
                )?;
            }
            Ok(id)
        })
    }

    pub fn key_rotate(
        &self,
        name: &str,
        token_hash: &[u8],
        public_key: &[u8],
    ) -> Result<i64, VaultError> {
        self.with_write_tx(|conn| {
            let id: i64 = conn
                .query_row(
                    "SELECT id FROM api_keys WHERE name = ?1",
                    params![name],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or_else(|| VaultError::KeyNotFound(name.to_string()))?;
            conn.execute(
                "UPDATE api_keys SET token_hash = ?2, public_key = ?3 WHERE id = ?1",
                params![id, token_hash, public_key],
            )?;
            conn.execute(
                "DELETE FROM api_key_secret_wraps WHERE key_id = ?1",
                params![id],
            )?;
            Ok(id)
        })
    }

    pub fn key_list(&self) -> Result<Vec<ApiKeySummary>, VaultError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, name, created_at FROM api_keys ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, created_at) = row?;
            let mut secret_stmt = self.conn.prepare(
                "SELECT secret_name FROM api_key_secret_grants WHERE key_id = ?1 ORDER BY secret_name ASC",
            )?;
            let secrets = secret_stmt
                .query_map(params![id], |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            let mut folder_stmt = self.conn.prepare(
                "SELECT folder FROM api_key_folder_grants WHERE key_id = ?1 ORDER BY folder ASC",
            )?;
            let folders = folder_stmt
                .query_map(params![id], |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            out.push(ApiKeySummary {
                name,
                created_at,
                secrets,
                folders,
            });
        }
        Ok(out)
    }

    fn validate_secret_grants(&self, secrets: &[String]) -> Result<(), VaultError> {
        for secret in secrets {
            let exists: bool = self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM secrets WHERE name = ?1)",
                params![secret],
                |row| row.get(0),
            )?;
            if !exists {
                return Err(VaultError::SecretNotFound(secret.clone()));
            }
        }
        Ok(())
    }

    pub fn key_grant(
        &self,
        name: &str,
        secrets: &[String],
        folders: &[String],
    ) -> Result<(), VaultError> {
        if secrets.is_empty() && folders.is_empty() {
            return Err(VaultError::EmptyScopes);
        }
        let secrets = unique_strings(secrets);
        let folders = normalized_folders(folders)?;
        self.validate_secret_grants(&secrets)?;
        self.with_write_tx(|conn| {
            let id: i64 = conn
                .query_row(
                    "SELECT id FROM api_keys WHERE name = ?1",
                    params![name],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or_else(|| VaultError::KeyNotFound(name.to_string()))?;
            for secret in &secrets {
                conn.execute(
                    "INSERT OR IGNORE INTO api_key_secret_grants (key_id, secret_name)
                     VALUES (?1, ?2)",
                    params![id, secret],
                )?;
            }
            for folder in &folders {
                conn.execute(
                    "INSERT OR IGNORE INTO api_key_folder_grants (key_id, folder)
                     VALUES (?1, ?2)",
                    params![id, folder],
                )?;
            }
            Ok(())
        })
    }

    pub fn key_revoke(
        &self,
        name: &str,
        secrets: &[String],
        folders: &[String],
    ) -> Result<(), VaultError> {
        if secrets.is_empty() && folders.is_empty() {
            return Err(VaultError::EmptyScopes);
        }
        let secrets = unique_strings(secrets);
        let folders = normalized_folders(folders)?;
        self.with_write_tx(|conn| {
            let id: i64 = conn
                .query_row(
                    "SELECT id FROM api_keys WHERE name = ?1",
                    params![name],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or_else(|| VaultError::KeyNotFound(name.to_string()))?;
            for secret in &secrets {
                conn.execute(
                    "DELETE FROM api_key_secret_grants WHERE key_id = ?1 AND secret_name = ?2",
                    params![id, secret],
                )?;
            }
            for folder in &folders {
                conn.execute(
                    "DELETE FROM api_key_folder_grants WHERE key_id = ?1 AND folder = ?2",
                    params![id, folder],
                )?;
            }
            Ok(())
        })
    }

    pub fn key_delete(&self, name: &str) -> Result<bool, VaultError> {
        let changed = self.with_write_tx(|conn| {
            let changed = conn.execute("DELETE FROM api_keys WHERE name = ?1", params![name])?;
            Ok(changed > 0)
        })?;
        Ok(changed)
    }
}

fn push_field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value);
}

fn push_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(value) => {
            out.push(1);
            push_field(out, value.as_bytes());
        }
        None => out.push(0),
    }
}

fn push_opt_blob(out: &mut Vec<u8>, value: Option<&[u8]>) {
    match value {
        Some(value) => {
            out.push(1);
            push_field(out, value);
        }
        None => out.push(0),
    }
}

fn metadata_bytes(conn: &Connection) -> Result<Vec<u8>, VaultError> {
    let mut out = Vec::new();
    push_field(&mut out, b"clavely:metadata:v1");

    {
        push_field(&mut out, b"settings");
        let mut stmt = conn.prepare(
            "SELECT key, value FROM settings WHERE key <> 'metadata_mac' ORDER BY key ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (key, value) = row?;
            push_field(&mut out, key.as_bytes());
            push_field(&mut out, value.as_bytes());
        }
    }
    {
        push_field(&mut out, b"secrets");
        let mut stmt = conn.prepare(
            "SELECT name, description, source, value_enc, bw_ref, folder
             FROM secrets ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<Vec<u8>>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        for row in rows {
            let (name, description, source, value_enc, bw_ref, folder) = row?;
            push_field(&mut out, name.as_bytes());
            push_field(&mut out, description.as_bytes());
            push_field(&mut out, source.as_bytes());
            push_opt_blob(&mut out, value_enc.as_deref());
            push_opt_str(&mut out, bw_ref.as_deref());
            push_field(&mut out, folder.as_bytes());
        }
    }
    {
        push_field(&mut out, b"policies");
        let mut stmt = conn.prepare("SELECT name, approval FROM policies ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (name, approval) = row?;
            push_field(&mut out, name.as_bytes());
            push_field(&mut out, approval.as_bytes());
        }
    }
    {
        push_field(&mut out, b"grants");
        let mut stmt = conn.prepare(
            "SELECT project, name, command_hash, created_at FROM grants
             ORDER BY project ASC, name ASC, command_hash ASC, created_at ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        for row in rows {
            let (project, name, hash, created_at) = row?;
            push_field(&mut out, project.as_bytes());
            push_field(&mut out, name.as_bytes());
            push_field(&mut out, &hash);
            push_field(&mut out, &created_at.to_be_bytes());
        }
    }
    {
        push_field(&mut out, b"api_keys");
        let mut stmt = conn.prepare(
            "SELECT id, name, token_hash, public_key, created_at FROM api_keys
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Option<Vec<u8>>>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })?;
        for row in rows {
            let (id, name, token_hash, public_key, created_at) = row?;
            push_field(&mut out, &id.to_be_bytes());
            push_field(&mut out, name.as_bytes());
            push_field(&mut out, &token_hash);
            push_opt_blob(&mut out, public_key.as_deref());
            push_field(&mut out, &created_at.to_be_bytes());
        }
    }
    {
        push_field(&mut out, b"secret_keys");
        let mut stmt = conn.prepare(
            "SELECT secret_name, owner_wrap, created_at FROM secret_keys
             ORDER BY secret_name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (secret_name, owner_wrap, created_at) = row?;
            push_field(&mut out, secret_name.as_bytes());
            push_field(&mut out, &owner_wrap);
            push_field(&mut out, &created_at.to_be_bytes());
        }
    }
    {
        push_field(&mut out, b"api_key_secret_wraps");
        let mut stmt = conn.prepare(
            "SELECT key_id, secret_name, wrap FROM api_key_secret_wraps
             ORDER BY key_id ASC, secret_name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        for row in rows {
            let (key_id, secret_name, wrap) = row?;
            push_field(&mut out, &key_id.to_be_bytes());
            push_field(&mut out, secret_name.as_bytes());
            push_field(&mut out, &wrap);
        }
    }
    {
        push_field(&mut out, b"api_key_secret_grants");
        let mut stmt = conn.prepare(
            "SELECT key_id, secret_name FROM api_key_secret_grants
             ORDER BY key_id ASC, secret_name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (key_id, secret_name) = row?;
            push_field(&mut out, &key_id.to_be_bytes());
            push_field(&mut out, secret_name.as_bytes());
        }
    }
    {
        push_field(&mut out, b"api_key_folder_grants");
        let mut stmt = conn.prepare(
            "SELECT key_id, folder FROM api_key_folder_grants
             ORDER BY key_id ASC, folder ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (key_id, folder) = row?;
            push_field(&mut out, &key_id.to_be_bytes());
            push_field(&mut out, folder.as_bytes());
        }
    }
    Ok(out)
}

fn compute_metadata_mac(conn: &Connection, key: &[u8; 32]) -> Result<[u8; 32], VaultError> {
    let data = metadata_bytes(conn)?;
    Ok(mac_metadata(key, &data))
}

fn refresh_metadata_mac(conn: &Connection, key: &[u8; 32]) -> Result<(), VaultError> {
    let mac = compute_metadata_mac(conn, key)?;
    conn.execute(
        "INSERT INTO settings (key, value) VALUES ('metadata_mac', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![hex::encode(mac)],
    )?;
    Ok(())
}
