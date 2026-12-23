#![cfg(feature = "test-keyring")]

use clavely::keystore::{default_keystore, KeyStoreError, MasterKeyStore, TestFileKeyStore};

#[test]
fn file_keystore_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestFileKeyStore {
        path: dir.path().join("master.key"),
    };
    assert_eq!(store.get().unwrap(), None);
    let key = [7u8; 32];
    store.set(&key).unwrap();
    assert_eq!(store.get().unwrap(), Some(key));
}

#[test]
fn file_keystore_rejects_invalid_content() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("master.key");
    std::fs::write(&path, "not-hex").unwrap();
    let store = TestFileKeyStore { path };
    assert!(matches!(store.get(), Err(KeyStoreError::InvalidKey)));
}

#[test]
fn default_keystore_uses_home_master_key_under_test_feature() {
    let dir = tempfile::tempdir().unwrap();
    let store = default_keystore(dir.path());
    assert_eq!(store.get().unwrap(), None);
    store.set(&[1u8; 32]).unwrap();
    assert!(dir.path().join("master.key").exists());
    assert_eq!(store.get().unwrap(), Some([1u8; 32]));
}
