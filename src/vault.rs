use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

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
    pub approval: Approval,
    pub value: SecretValue,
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

pub struct Vault {
    conn: Connection,
}

impl Vault {
    pub fn open(path: &Path) -> Result<Self, VaultError> {
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self, VaultError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, VaultError> {
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS secrets (
               name TEXT PRIMARY KEY,
               description TEXT NOT NULL DEFAULT '',
               source TEXT NOT NULL CHECK (source IN ('local','bitwarden')),
               value_enc BLOB,
               bw_ref TEXT,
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
             );",
        )?;
        let vault = Self { conn };
        vault.set_setting_if_absent("schema_version", "1")?;
        Ok(vault)
    }

    fn set_setting_if_absent(&self, key: &str, value: &str) -> Result<(), VaultError> {
        self.conn.execute(
            "INSERT OR IGNORE INTO settings (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    fn with_write_tx<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        match f(&self.conn) {
            Ok(value) => {
                self.conn.execute_batch("COMMIT;")?;
                Ok(value)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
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
        let mut stmt = self
            .conn
            .prepare("SELECT name, description FROM secrets ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok(SecretSummary {
                name: row.get(0)?,
                description: row.get(1)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get(&self, name: &str) -> Result<Option<SecretRecord>, VaultError> {
        let record = self
            .conn
            .query_row(
                "SELECT s.name, s.description, s.source, s.value_enc, s.bw_ref, p.approval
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
                        approval,
                        value,
                    })
                },
            )
            .optional()?;
        Ok(record)
    }

    pub fn set_approval(&self, name: &str, approval: Approval) -> Result<bool, VaultError> {
        let changed = self.conn.execute(
            "UPDATE policies SET approval = ?2 WHERE name = ?1",
            params![name, approval.as_str()],
        )?;
        Ok(changed > 0)
    }

    pub fn remove(&self, name: &str) -> Result<bool, VaultError> {
        self.with_write_tx(|conn| {
            conn.execute("DELETE FROM grants WHERE name = ?1", params![name])?;
            let deleted = conn.execute("DELETE FROM secrets WHERE name = ?1", params![name])?;
            Ok(deleted > 0)
        })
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
        self.conn.execute(
            "INSERT OR IGNORE INTO grants (project, name, command_hash, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![project, name, command_hash, now],
        )?;
        Ok(())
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
}
