use clavely::app::{db_path, App, AppError};
use clavely::keystore::{KeyStoreError, MasterKeyStore};
use clavely::vault::{Approval, NewSecret, SecretValue};
use std::sync::Mutex;

struct FakeStore(Mutex<Option<[u8; 32]>>);

impl MasterKeyStore for FakeStore {
    fn get(&self) -> Result<Option<[u8; 32]>, KeyStoreError> {
        Ok(*self.0.lock().unwrap())
    }
    fn set(&self, key: &[u8; 32]) -> Result<(), KeyStoreError> {
        *self.0.lock().unwrap() = Some(*key);
        Ok(())
    }
}

#[test]
fn init_creates_vault_key_and_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = FakeStore(Mutex::new(None));
    let app = App::init(&home, &store).unwrap();
    assert_eq!(store.get().unwrap(), Some(app.cipher.key_bytes()));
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
    let store = FakeStore(Mutex::new(None));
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
    let empty = FakeStore(Mutex::new(None));
    assert!(matches!(
        App::open(&home, &empty),
        Err(AppError::NotInitialized)
    ));

    let keyed = FakeStore(Mutex::new(Some([9u8; 32])));
    assert!(matches!(
        App::open(&home, &keyed),
        Err(AppError::NotInitialized)
    ));
}

#[test]
fn reopened_app_decrypts_existing_secret() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = FakeStore(Mutex::new(None));
    let app = App::init(&home, &store).unwrap();
    let blob = app.cipher.encrypt("API_KEY", "s3cr3t-value").unwrap();
    app.vault
        .upsert(&NewSecret {
            name: "API_KEY".into(),
            description: "demo".into(),
            approval: Approval::Ask,
            value: SecretValue::Local(blob),
        })
        .unwrap();
    drop(app);

    let reopened = App::open(&home, &store).unwrap();
    let record = reopened.vault.get("API_KEY").unwrap().unwrap();
    match record.value {
        SecretValue::Local(blob) => {
            assert_eq!(
                &*reopened.cipher.decrypt("API_KEY", &blob).unwrap(),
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
    let store = FakeStore(Mutex::new(None));
    App::init(&home, &store).unwrap();
    let empty = FakeStore(Mutex::new(None));
    assert!(matches!(
        App::open(&home, &empty),
        Err(AppError::KeyStore(KeyStoreError::MissingKey))
    ));
}
