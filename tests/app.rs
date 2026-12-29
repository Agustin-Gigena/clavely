use clavely::app::{db_path, App, AppError};
use clavely::crypto::{owner_wrap_context, Cipher};
use clavely::keystore::{KeyStoreError, MasterKeyStore};
use clavely::providers::{resolve_secret, KeyMaterial};
use clavely::vault::{Approval, NewSecret, SecretValue, VaultError};
use std::sync::Mutex;

#[derive(Default)]
struct FakeState {
    key: Option<[u8; 32]>,
    sealed: bool,
}

struct FakeStore(Mutex<FakeState>);

impl FakeStore {
    fn new(key: Option<[u8; 32]>) -> Self {
        Self(Mutex::new(FakeState { key, sealed: false }))
    }

    fn clear_sealed(&self) {
        self.0.lock().unwrap().sealed = false;
    }
}

impl MasterKeyStore for FakeStore {
    fn get(&self) -> Result<Option<[u8; 32]>, KeyStoreError> {
        Ok(self.0.lock().unwrap().key)
    }
    fn set(&self, key: &[u8; 32]) -> Result<(), KeyStoreError> {
        self.0.lock().unwrap().key = Some(*key);
        Ok(())
    }
    fn sealed(&self) -> Result<bool, KeyStoreError> {
        Ok(self.0.lock().unwrap().sealed)
    }
    fn mark_sealed(&self) -> Result<(), KeyStoreError> {
        self.0.lock().unwrap().sealed = true;
        Ok(())
    }
}

#[test]
fn init_creates_vault_key_and_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = FakeStore::new(None);
    let app = App::init(&home, &store).unwrap();
    assert_eq!(store.get().unwrap(), Some(app.cipher.key_bytes()));
    assert!(store.sealed().unwrap());
    assert!(db_path(&home).exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&home).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(db_path(&home))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }
}

#[test]
fn init_twice_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = FakeStore::new(None);
    App::init(&home, &store).unwrap();
    assert!(matches!(
        App::init(&home, &store),
        Err(AppError::AlreadyInitialized(_))
    ));
}

#[test]
fn open_requires_stored_key_and_vault() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let empty = FakeStore::new(None);
    assert!(matches!(
        App::open(&home, &empty),
        Err(AppError::NotInitialized)
    ));

    let keyed = FakeStore::new(Some([9u8; 32]));
    assert!(matches!(
        App::open(&home, &keyed),
        Err(AppError::NotInitialized)
    ));
}

#[test]
fn reopened_app_decrypts_existing_secret() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = FakeStore::new(None);
    let app = App::init(&home, &store).unwrap();
    let dek = Cipher::generate();
    let blob = dek.encrypt("API_KEY", "s3cr3t-value").unwrap();
    let owner_wrap = app
        .cipher
        .wrap_key(&owner_wrap_context("API_KEY"), &dek.key_bytes())
        .unwrap();
    app.vault
        .upsert(&NewSecret {
            name: "API_KEY".into(),
            description: "demo".into(),
            approval: Approval::Ask,
            value: SecretValue::Local(blob),
        })
        .unwrap();
    app.vault.set_secret_key("API_KEY", &owner_wrap).unwrap();
    drop(app);

    let reopened = App::open(&home, &store).unwrap();
    let record = reopened.vault.get("API_KEY").unwrap().unwrap();
    let owner = KeyMaterial::Owner(&reopened.cipher);
    match record.value {
        SecretValue::Local(_) => {
            assert_eq!(
                &*resolve_secret(&reopened.vault, &owner, &record).unwrap(),
                "s3cr3t-value"
            );
        }
        other => panic!("unexpected value: {other:?}"),
    }
}

#[test]
fn open_with_existing_vault_but_missing_master_key_is_key_store_error() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = FakeStore::new(None);
    App::init(&home, &store).unwrap();
    let empty = FakeStore::new(None);
    assert!(matches!(
        App::open(&home, &empty),
        Err(AppError::KeyStore(KeyStoreError::MissingKey))
    ));
}

#[test]
fn v2_local_secret_migrates_to_per_secret_dek_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = FakeStore::new(None);
    let app = App::init(&home, &store).unwrap();
    let old_blob = app.cipher.encrypt("OLD_KEY", "legacy-secret").unwrap();
    app.vault
        .upsert(&NewSecret {
            name: "OLD_KEY".into(),
            description: "legacy".into(),
            approval: Approval::Ask,
            value: SecretValue::Local(old_blob),
        })
        .unwrap();
    drop(app);
    store.clear_sealed();
    {
        let conn = rusqlite::Connection::open(db_path(&home)).unwrap();
        conn.execute("DELETE FROM settings WHERE key = 'metadata_mac'", [])
            .unwrap();
        conn.execute(
            "UPDATE settings SET value = '2' WHERE key = 'schema_version'",
            [],
        )
        .unwrap();
    }

    let reopened = App::open(&home, &store).unwrap();
    assert!(store.sealed().unwrap());
    assert_eq!(reopened.vault.schema_version().unwrap(), 4);
    let record = reopened.vault.get("OLD_KEY").unwrap().unwrap();
    let owner = KeyMaterial::Owner(&reopened.cipher);
    assert_eq!(
        &*resolve_secret(&reopened.vault, &owner, &record).unwrap(),
        "legacy-secret"
    );
}

#[test]
fn downgraded_anchored_vault_without_v3_artifacts_fails_open() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = FakeStore::new(None);
    let app = App::init(&home, &store).unwrap();
    app.vault
        .upsert(&NewSecret {
            name: "API_KEY".into(),
            description: "demo".into(),
            approval: Approval::Ask,
            value: SecretValue::Bitwarden("bw:item".into()),
        })
        .unwrap();
    drop(app);
    {
        let conn = rusqlite::Connection::open(db_path(&home)).unwrap();
        conn.execute("DELETE FROM settings WHERE key = 'metadata_mac'", [])
            .unwrap();
        conn.execute(
            "UPDATE settings SET value = '2' WHERE key = 'schema_version'",
            [],
        )
        .unwrap();
    }
    assert!(matches!(
        App::open(&home, &store),
        Err(AppError::Vault(VaultError::Corrupt))
    ));
}

#[test]
fn downgraded_vault_with_v3_artifacts_fails_open() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = FakeStore::new(None);
    let app = App::init(&home, &store).unwrap();
    let dek = Cipher::generate();
    let blob = dek.encrypt("API_KEY", "secret-value").unwrap();
    let owner_wrap = app
        .cipher
        .wrap_key(&owner_wrap_context("API_KEY"), &dek.key_bytes())
        .unwrap();
    app.vault
        .upsert(&NewSecret {
            name: "API_KEY".into(),
            description: "demo".into(),
            approval: Approval::Ask,
            value: SecretValue::Local(blob),
        })
        .unwrap();
    app.vault.set_secret_key("API_KEY", &owner_wrap).unwrap();
    drop(app);
    {
        let conn = rusqlite::Connection::open(db_path(&home)).unwrap();
        conn.execute("DELETE FROM settings WHERE key = 'metadata_mac'", [])
            .unwrap();
        conn.execute(
            "UPDATE settings SET value = '2' WHERE key = 'schema_version'",
            [],
        )
        .unwrap();
    }
    assert!(matches!(
        App::open(&home, &store),
        Err(AppError::Vault(VaultError::Corrupt))
    ));
}

#[test]
fn legacy_v3_vault_migrates_and_seals_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = FakeStore::new(None);
    let app = App::init(&home, &store).unwrap();
    let dek = Cipher::generate();
    let blob = dek.encrypt("API_KEY", "secret-value").unwrap();
    let owner_wrap = app
        .cipher
        .wrap_key(&owner_wrap_context("API_KEY"), &dek.key_bytes())
        .unwrap();
    app.vault
        .upsert(&NewSecret {
            name: "API_KEY".into(),
            description: "demo".into(),
            approval: Approval::Ask,
            value: SecretValue::Local(blob),
        })
        .unwrap();
    app.vault.set_secret_key("API_KEY", &owner_wrap).unwrap();
    drop(app);
    store.clear_sealed();
    {
        let conn = rusqlite::Connection::open(db_path(&home)).unwrap();
        conn.execute("DELETE FROM settings WHERE key = 'metadata_mac'", [])
            .unwrap();
        conn.execute(
            "UPDATE settings SET value = '3' WHERE key = 'schema_version'",
            [],
        )
        .unwrap();
    }

    let reopened = App::open(&home, &store).unwrap();
    assert!(store.sealed().unwrap());
    assert_eq!(reopened.vault.schema_version().unwrap(), 4);
    let record = reopened.vault.get("API_KEY").unwrap().unwrap();
    let owner = KeyMaterial::Owner(&reopened.cipher);
    assert_eq!(
        &*resolve_secret(&reopened.vault, &owner, &record).unwrap(),
        "secret-value"
    );
}

#[test]
fn downgraded_anchored_schema_v3_without_mac_fails_open() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = FakeStore::new(None);
    App::init(&home, &store).unwrap();
    {
        let conn = rusqlite::Connection::open(db_path(&home)).unwrap();
        conn.execute("DELETE FROM settings WHERE key = 'metadata_mac'", [])
            .unwrap();
        conn.execute(
            "UPDATE settings SET value = '3' WHERE key = 'schema_version'",
            [],
        )
        .unwrap();
    }
    assert!(matches!(
        App::open(&home, &store),
        Err(AppError::Vault(VaultError::Corrupt))
    ));
}

#[test]
fn tampered_policy_metadata_fails_owner_open() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = FakeStore::new(None);
    let app = App::init(&home, &store).unwrap();
    app.vault
        .upsert(&NewSecret {
            name: "API_KEY".into(),
            description: "demo".into(),
            approval: Approval::Ask,
            value: SecretValue::Bitwarden("bw:item".into()),
        })
        .unwrap();
    drop(app);
    {
        let conn = rusqlite::Connection::open(db_path(&home)).unwrap();
        conn.execute(
            "UPDATE policies SET approval = 'auto' WHERE name = 'API_KEY'",
            [],
        )
        .unwrap();
    }
    assert!(matches!(
        App::open(&home, &store),
        Err(AppError::Vault(VaultError::Corrupt))
    ));
}

#[test]
fn tampered_secret_reference_metadata_fails_owner_open() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = FakeStore::new(None);
    let app = App::init(&home, &store).unwrap();
    app.vault
        .upsert(&NewSecret {
            name: "API_KEY".into(),
            description: "demo".into(),
            approval: Approval::Ask,
            value: SecretValue::Bitwarden("bw:item".into()),
        })
        .unwrap();
    drop(app);
    {
        let conn = rusqlite::Connection::open(db_path(&home)).unwrap();
        conn.execute(
            "UPDATE secrets SET bw_ref = 'bw:other' WHERE name = 'API_KEY'",
            [],
        )
        .unwrap();
    }
    assert!(matches!(
        App::open(&home, &store),
        Err(AppError::Vault(VaultError::Corrupt))
    ));
}

#[test]
fn owner_metadata_changes_reseal_mac() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = FakeStore::new(None);
    let app = App::init(&home, &store).unwrap();
    app.vault
        .upsert(&NewSecret {
            name: "API_KEY".into(),
            description: "demo".into(),
            approval: Approval::Ask,
            value: SecretValue::Bitwarden("bw:item".into()),
        })
        .unwrap();
    app.vault.set_approval("API_KEY", Approval::Auto).unwrap();
    app.vault.set_folder("API_KEY", "work").unwrap();
    drop(app);
    let reopened = App::open(&home, &store).unwrap();
    let record = reopened.vault.get("API_KEY").unwrap().unwrap();
    assert_eq!(record.approval, Approval::Auto);
    assert_eq!(record.folder, "work");
}
