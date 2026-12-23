use clavely::crypto::{Cipher, CryptoError, BLOB_VERSION};

const VALUE: &str = "s3cr3t-value\nline two";

#[test]
fn roundtrip_preserves_value() {
    let cipher = Cipher::generate();
    let blob = cipher.encrypt("API_KEY", VALUE).unwrap();
    let decrypted = cipher.decrypt("API_KEY", &blob).unwrap();
    assert_eq!(&*decrypted, VALUE);
}

#[test]
fn blob_starts_with_version_and_uses_random_nonce() {
    let cipher = Cipher::generate();
    let a = cipher.encrypt("API_KEY", "same").unwrap();
    let b = cipher.encrypt("API_KEY", "same").unwrap();
    assert_eq!(a[0], BLOB_VERSION);
    assert_ne!(a, b);
}

#[test]
fn decrypt_with_other_name_fails_aad_binding() {
    let cipher = Cipher::generate();
    let blob = cipher.encrypt("API_KEY", VALUE).unwrap();
    assert!(matches!(
        cipher.decrypt("OTHER_KEY", &blob),
        Err(CryptoError::Decrypt)
    ));
}

#[test]
fn decrypt_with_other_key_fails() {
    let blob = Cipher::generate().encrypt("API_KEY", VALUE).unwrap();
    let other = Cipher::generate();
    assert!(matches!(
        other.decrypt("API_KEY", &blob),
        Err(CryptoError::Decrypt)
    ));
}

#[test]
fn tampered_blob_fails() {
    let cipher = Cipher::generate();
    let mut blob = cipher.encrypt("API_KEY", VALUE).unwrap();
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    assert!(matches!(
        cipher.decrypt("API_KEY", &blob),
        Err(CryptoError::Decrypt)
    ));
}

#[test]
fn truncated_or_wrong_version_blob_is_rejected() {
    let cipher = Cipher::generate();
    let blob = cipher.encrypt("API_KEY", VALUE).unwrap();
    assert!(matches!(
        cipher.decrypt("API_KEY", &blob[..10]),
        Err(CryptoError::InvalidBlob)
    ));
    let mut wrong = blob.clone();
    wrong[0] = 0x02;
    assert!(matches!(
        cipher.decrypt("API_KEY", &wrong),
        Err(CryptoError::UnsupportedVersion)
    ));
}

#[test]
fn key_roundtrip_through_bytes() {
    let cipher = Cipher::generate();
    let restored = Cipher::from_bytes(&cipher.key_bytes()).unwrap();
    let blob = cipher.encrypt("API_KEY", VALUE).unwrap();
    assert_eq!(&*restored.decrypt("API_KEY", &blob).unwrap(), VALUE);
    assert!(matches!(
        Cipher::from_bytes(&[0u8; 31]),
        Err(CryptoError::InvalidBlob)
    ));
}
