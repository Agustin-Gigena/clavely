use clavely::vault::{
    validate_secret_name, Approval, NewSecret, SecretSummary, SecretValue, Settings, Source, Vault,
    VaultError,
};
use std::path::Path;

fn local(name: &str, desc: &str, blob: &[u8], approval: Approval) -> NewSecret {
    NewSecret {
        name: name.to_string(),
        description: desc.to_string(),
        approval,
        value: SecretValue::Local(blob.to_vec()),
    }
}

#[test]
fn name_validation() {
    assert!(validate_secret_name("API_KEY").is_ok());
    assert!(validate_secret_name("_x1").is_ok());
    assert!(validate_secret_name("1ABC").is_err());
    assert!(validate_secret_name("A-B").is_err());
    assert!(validate_secret_name("").is_err());
}

#[test]
fn upsert_list_get_and_serialization_shape() {
    let vault = Vault::open_in_memory().unwrap();
    vault
        .upsert(&local("API_KEY", "demo key", b"cipher", Approval::Ask))
        .unwrap();
    let list = vault.list().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "API_KEY");
    assert_eq!(list[0].description, "demo key");

    let json = serde_json::to_value(&list[0]).unwrap();
    let mut keys: Vec<String> = json.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, vec!["description".to_string(), "name".to_string()]);

    let record = vault.get("API_KEY").unwrap().unwrap();
    assert_eq!(record.description, "demo key");
    assert_eq!(record.approval, Approval::Ask);
    assert_eq!(record.value, SecretValue::Local(b"cipher".to_vec()));
    assert!(vault.get("MISSING").unwrap().is_none());
}

#[test]
fn upsert_overwrites_and_stores_bitwarden_references() {
    let vault = Vault::open_in_memory().unwrap();
    vault
        .upsert(&local("TOKEN", "first", b"one", Approval::Ask))
        .unwrap();
    vault
        .upsert(&NewSecret {
            name: "TOKEN".into(),
            description: "second".into(),
            approval: Approval::Auto,
            value: SecretValue::Bitwarden("bw:GitHub token/password".into()),
        })
        .unwrap();
    let record = vault.get("TOKEN").unwrap().unwrap();
    assert_eq!(record.description, "second");
    assert_eq!(record.approval, Approval::Auto);
    assert_eq!(
        record.value,
        SecretValue::Bitwarden("bw:GitHub token/password".into())
    );
    assert_eq!(vault.list().unwrap().len(), 1);
}

#[test]
fn invalid_name_rejected() {
    let vault = Vault::open_in_memory().unwrap();
    let err = vault
        .upsert(&local("bad-name", "", b"x", Approval::Ask))
        .unwrap_err();
    assert!(matches!(err, VaultError::InvalidName));
}

#[test]
fn approval_update_and_removal_cascade_grants() {
    let vault = Vault::open_in_memory().unwrap();
    vault
        .upsert(&local("API_KEY", "", b"x", Approval::Ask))
        .unwrap();
    assert!(vault.set_approval("API_KEY", Approval::Auto).unwrap());
    assert!(!vault.set_approval("NOPE", Approval::Auto).unwrap());
    assert_eq!(
        vault.get("API_KEY").unwrap().unwrap().approval,
        Approval::Auto
    );

    vault.add_grant("/proj", "API_KEY", b"hash").unwrap();
    assert!(vault.has_grant("/proj", "API_KEY", b"hash").unwrap());
    assert!(vault.remove("API_KEY").unwrap());
    assert!(!vault.remove("API_KEY").unwrap());
    assert!(!vault.has_grant("/proj", "API_KEY", b"hash").unwrap());
    assert!(vault.get("API_KEY").unwrap().is_none());
}

#[test]
fn grants_are_scoped_by_project_name_and_hash() {
    let vault = Vault::open_in_memory().unwrap();
    vault.add_grant("/a", "K", b"h1").unwrap();
    assert!(vault.has_grant("/a", "K", b"h1").unwrap());
    assert!(!vault.has_grant("/b", "K", b"h1").unwrap());
    assert!(!vault.has_grant("/a", "OTHER", b"h1").unwrap());
    assert!(!vault.has_grant("/a", "K", b"h2").unwrap());
    vault.add_grant("/a", "K", b"h1").unwrap(); // idempotent
    assert!(vault.has_grant("/a", "K", b"h1").unwrap());
}

#[test]
fn settings_defaults_and_roundtrip() {
    let vault = Vault::open_in_memory().unwrap();
    assert_eq!(vault.settings().unwrap(), Settings::default());
    let settings = Settings {
        local_enabled: false,
        bitwarden_enabled: true,
        default_source: Source::Bitwarden,
        default_approval: Approval::Auto,
    };
    vault.save_settings(&settings).unwrap();
    assert_eq!(vault.settings().unwrap(), settings);
}

#[test]
fn persists_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.db");
    {
        let vault = Vault::open(&db).unwrap();
        vault
            .upsert(&local("API_KEY", "persisted", b"blob", Approval::Ask))
            .unwrap();
    }
    let vault = Vault::open(&db).unwrap();
    assert_eq!(vault.list().unwrap().len(), 1);
    assert!(Path::new(&db).exists());
}

#[test]
fn secret_summary_has_no_extra_fields() {
    let summary = SecretSummary {
        name: "A".into(),
        description: "d".into(),
    };
    let json = serde_json::to_string(&summary).unwrap();
    assert_eq!(json, r#"{"name":"A","description":"d"}"#);
}

#[test]
fn folders_are_stored_filtered_and_grouped() {
    let vault = Vault::open_in_memory().unwrap();
    vault
        .upsert(&local("API_KEY", "key", b"x", Approval::Ask))
        .unwrap();
    vault
        .upsert(&local("DEPLOY_TOKEN", "deploy", b"y", Approval::Ask))
        .unwrap();
    assert!(vault
        .set_folder("DEPLOY_TOKEN", "work/clients/acme")
        .unwrap());
    assert!(!vault.set_folder("MISSING", "work").unwrap());
    assert!(matches!(
        vault.set_folder("DEPLOY_TOKEN", "work//bad"),
        Err(VaultError::InvalidFolder)
    ));
    assert_eq!(vault.list().unwrap().len(), 2);
    let work = vault.list_owner_folder(Some("work")).unwrap();
    assert_eq!(work.len(), 1);
    assert_eq!(work[0].name, "DEPLOY_TOKEN");
    let folders = vault.folders().unwrap();
    assert_eq!(folders.len(), 2);
    assert_eq!(folders[0].folder, "");
    assert_eq!(folders[0].secrets, vec!["API_KEY".to_string()]);
    assert_eq!(folders[1].folder, "work/clients/acme");
    assert_eq!(folders[1].secrets, vec!["DEPLOY_TOKEN".to_string()]);
    assert_eq!(
        vault.get("DEPLOY_TOKEN").unwrap().unwrap().folder,
        "work/clients/acme"
    );
}

#[test]
fn owner_password_hash_roundtrips_in_settings() {
    let vault = Vault::open_in_memory().unwrap();
    assert!(vault.owner_password_hash().unwrap().is_none());
    vault
        .set_owner_password_hash("$argon2id$v=19$m=19456,t=2,p=1$hash")
        .unwrap();
    assert_eq!(
        vault.owner_password_hash().unwrap().as_deref(),
        Some("$argon2id$v=19$m=19456,t=2,p=1$hash")
    );
}

#[test]
fn v1_vault_migrates_without_losing_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.db");
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE secrets (
               name TEXT PRIMARY KEY,
               description TEXT NOT NULL DEFAULT '',
               source TEXT NOT NULL CHECK (source IN ('local','bitwarden')),
               value_enc BLOB,
               bw_ref TEXT
             );
             CREATE TABLE policies (
               name TEXT PRIMARY KEY REFERENCES secrets(name) ON DELETE CASCADE,
               approval TEXT NOT NULL CHECK (approval IN ('ask','auto'))
             );
             CREATE TABLE grants (
               project TEXT NOT NULL, name TEXT NOT NULL,
               command_hash BLOB NOT NULL, created_at INTEGER NOT NULL,
               PRIMARY KEY (project, name, command_hash)
             );
             CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO secrets (name, description, source, value_enc)
               VALUES ('OLD_KEY', 'old', 'local', X'00');
             INSERT INTO policies (name, approval) VALUES ('OLD_KEY', 'ask');
             INSERT INTO grants (project, name, command_hash, created_at)
               VALUES ('/proj', 'OLD_KEY', X'AB', 123);
             INSERT INTO settings (key, value) VALUES ('schema_version', '1');
             INSERT INTO settings (key, value) VALUES ('local_enabled', 'false');",
        )
        .unwrap();
    }
    let vault = Vault::open(&db).unwrap();
    assert_eq!(vault.list().unwrap().len(), 1);
    let record = vault.get("OLD_KEY").unwrap().unwrap();
    assert_eq!(record.folder, "");
    assert_eq!(record.approval, Approval::Ask);
    assert!(vault.has_grant("/proj", "OLD_KEY", &[0xAB]).unwrap());
    assert!(!vault.settings().unwrap().local_enabled);
    drop(vault);
    let conn = rusqlite::Connection::open(&db).unwrap();
    let version: String = conn
        .query_row(
            "SELECT value FROM settings WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(version, "2");
    for table in ["api_keys", "api_key_secret_grants", "api_key_folder_grants"] {
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(exists, 1, "missing migrated table {table}");
    }
}

#[test]
fn api_key_scopes_are_additive_and_folder_subtrees_match() {
    let vault = Vault::open_in_memory().unwrap();
    vault.upsert(&local("A", "", b"a", Approval::Ask)).unwrap();
    vault.upsert(&local("B", "", b"b", Approval::Ask)).unwrap();
    vault.upsert(&local("C", "", b"c", Approval::Ask)).unwrap();
    vault.set_folder("B", "work/clients").unwrap();
    vault.set_folder("C", "workshop").unwrap();
    let hash = vec![7u8; 32];
    vault
        .key_create(
            "bot",
            &hash,
            &[0u8; 32],
            &["A".to_string()],
            &["work".to_string()],
        )
        .unwrap();
    let id = vault.authenticate_api_key(&hash).unwrap().unwrap();
    let listed: Vec<String> = vault
        .list_for_key(id, None)
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(listed, vec!["A".to_string(), "B".to_string()]);
    assert!(vault.key_allows(id, "A", "").unwrap());
    assert!(vault.key_allows(id, "B", "work/clients").unwrap());
    assert!(!vault.key_allows(id, "C", "workshop").unwrap());
    assert_eq!(vault.authenticate_api_key(&[9u8; 32]).unwrap(), None);
}

#[test]
fn api_key_grant_revoke_delete_and_cascade() {
    let vault = Vault::open_in_memory().unwrap();
    vault.upsert(&local("A", "", b"a", Approval::Ask)).unwrap();
    vault.upsert(&local("B", "", b"b", Approval::Ask)).unwrap();
    vault
        .key_create("bot", &[1u8; 32], &[0u8; 32], &["A".to_string()], &[])
        .unwrap();
    let id = vault.authenticate_api_key(&[1u8; 32]).unwrap().unwrap();
    vault
        .key_grant("bot", &["B".to_string()], &["work".to_string()])
        .unwrap();
    assert!(vault.key_allows(id, "B", "work/sub").unwrap());
    let keys = vault.key_list().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].name, "bot");
    assert_eq!(keys[0].secrets, vec!["A".to_string(), "B".to_string()]);
    assert_eq!(keys[0].folders, vec!["work".to_string()]);
    vault
        .key_revoke("bot", &["A".to_string()], &["work".to_string()])
        .unwrap();
    assert!(!vault.key_allows(id, "A", "").unwrap());
    assert!(!vault.key_allows(id, "B", "work/sub").unwrap());
    assert!(vault.key_delete("bot").unwrap());
    assert!(!vault.key_delete("bot").unwrap());
    assert_eq!(vault.authenticate_api_key(&[1u8; 32]).unwrap(), None);
}

#[test]
fn deleting_secret_cascades_api_key_secret_grants() {
    let vault = Vault::open_in_memory().unwrap();
    vault.upsert(&local("A", "", b"a", Approval::Ask)).unwrap();
    vault
        .key_create("bot", &[2u8; 32], &[0u8; 32], &["A".to_string()], &[])
        .unwrap();
    let id = vault.authenticate_api_key(&[2u8; 32]).unwrap().unwrap();
    assert_eq!(vault.key_list().unwrap()[0].secrets, vec!["A".to_string()]);
    assert!(vault.remove("A").unwrap());
    assert!(vault.key_list().unwrap()[0].secrets.is_empty());
    assert!(!vault.key_allows(id, "A", "").unwrap());
    assert_eq!(vault.authenticate_api_key(&[2u8; 32]).unwrap(), Some(id));
}

#[test]
fn api_key_validation_errors_are_explicit() {
    let vault = Vault::open_in_memory().unwrap();
    assert!(matches!(
        vault.key_create("bot", &[1u8; 32], &[0u8; 32], &[], &[]),
        Err(VaultError::EmptyScopes)
    ));
    assert!(matches!(
        vault.key_create("-bad", &[1u8; 32], &[0u8; 32], &["A".to_string()], &[]),
        Err(VaultError::InvalidKeyName)
    ));
    assert!(matches!(
        vault.key_create("bot", &[1u8; 32], &[0u8; 32], &["MISSING".to_string()], &[]),
        Err(VaultError::SecretNotFound(_))
    ));
    assert!(matches!(
        vault.key_create(
            "bot",
            &[1u8; 32],
            &[0u8; 32],
            &[],
            &["bad//folder".to_string()]
        ),
        Err(VaultError::InvalidFolder)
    ));
}

#[test]
fn metadata_round_trip_and_update_without_exposing_values() {
    use clavely::vault::{Approval, NewSecret, SecretValue, Vault};

    let vault = Vault::open_in_memory().unwrap();
    vault
        .upsert(&NewSecret {
            name: "API_KEY".into(),
            description: "old".into(),
            approval: Approval::Ask,
            value: SecretValue::Bitwarden("bw:item".into()),
        })
        .unwrap();
    vault.set_folder("API_KEY", "work").unwrap();

    let meta = vault.metadata("API_KEY").unwrap().unwrap();
    assert_eq!(meta.name, "API_KEY");
    assert_eq!(meta.description, "old");
    assert_eq!(meta.folder, "work");
    assert_eq!(meta.approval, "ask");
    assert_eq!(meta.source, "bitwarden");
    assert_eq!(meta.bw_ref.as_deref(), Some("bw:item"));

    assert!(vault
        .update_secret_metadata("API_KEY", Some("new"), Some("/"), Some(Approval::Auto))
        .unwrap());
    let meta = vault.metadata("API_KEY").unwrap().unwrap();
    assert_eq!(meta.description, "new");
    assert_eq!(meta.folder, "");
    assert_eq!(meta.approval, "auto");

    let listed = vault.list_metadata(Some("work")).unwrap();
    assert!(listed.is_empty());
    assert!(vault
        .list_metadata(None)
        .unwrap()
        .iter()
        .any(|m| m.name == "API_KEY"));
    assert!(!vault
        .update_secret_metadata("MISSING", Some("x"), None, None)
        .unwrap());
}
