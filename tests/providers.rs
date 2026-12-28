#![cfg(unix)]

use clavely::access::generate_api_key;
use clavely::crypto::{api_wrap_context, owner_wrap_context, seal_key_to_public, Cipher};
use clavely::providers::{
    extract_bw_field, parse_bw_ref, resolve_bitwarden_with, resolve_secret, KeyMaterial,
    ProviderError, ResolveError,
};
use clavely::vault::{Approval, NewSecret, SecretValue, Vault};
use serde_json::json;
use std::path::{Path, PathBuf};

fn fake_bw(dir: &tempfile::TempDir, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.path().join("bw");
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    // A sibling test's fork can briefly inherit this write fd and make exec fail with ETXTBSY.
    for attempt in 0..20 {
        match std::process::Command::new(&path).arg("--version").output() {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 19 => {
                std::thread::sleep(std::time::Duration::from_millis(10 * (attempt + 1)));
            }
            Err(e) => panic!("fake bw script cannot be executed: {e}"),
        }
    }
    path
}

#[test]
fn parses_bw_references() {
    let r = parse_bw_ref("bw:GitHub token").unwrap();
    assert_eq!(r.item, "GitHub token");
    assert_eq!(r.field, "password");

    let r = parse_bw_ref("bw:GitHub token/username").unwrap();
    assert_eq!(r.field, "username");

    let r = parse_bw_ref("bw:item/custom field").unwrap();
    assert_eq!(r.field, "custom field");

    for bad in ["GitHub token", "bw:", "bw:/password", "bw:item/"] {
        assert!(matches!(
            parse_bw_ref(bad),
            Err(ProviderError::InvalidReference)
        ));
    }
}

#[test]
fn extracts_builtin_and_custom_fields() {
    let item = json!({
        "login": { "username": "alice", "password": "s3cr3t" },
        "notes": "some notes",
        "fields": [ { "name": "region", "value": "us-east-1" } ]
    });
    assert_eq!(&*extract_bw_field(&item, "password").unwrap(), "s3cr3t");
    assert_eq!(&*extract_bw_field(&item, "username").unwrap(), "alice");
    assert_eq!(&*extract_bw_field(&item, "notes").unwrap(), "some notes");
    assert_eq!(&*extract_bw_field(&item, "region").unwrap(), "us-east-1");
    assert!(matches!(
        extract_bw_field(&item, "missing"),
        Err(ProviderError::BitwardenNotFound)
    ));
}

#[test]
fn rejects_empty_field_values() {
    let item = json!({ "login": { "password": "" } });
    assert!(matches!(
        extract_bw_field(&item, "password"),
        Err(ProviderError::BitwardenNotFound)
    ));
}

#[test]
fn resolves_value_through_bw_binary() {
    let dir = tempfile::tempdir().unwrap();
    let bw = fake_bw(
        &dir,
        r#"printf '%s' '{"login":{"password":"bw-secret-value"}}'"#,
    );
    let value = resolve_bitwarden_with(&bw, "bw:My item", "session").unwrap();
    assert_eq!(&*value, "bw-secret-value");
}

#[test]
fn failing_bw_does_not_leak_its_output() {
    let dir = tempfile::tempdir().unwrap();
    let bw = fake_bw(
        &dir,
        r#"echo 's3cr3t-raw-out'; echo 's3cr3t-raw-err' >&2; exit 1"#,
    );
    let err = resolve_bitwarden_with(&bw, "bw:My item", "session").unwrap_err();
    assert!(matches!(err, ProviderError::BitwardenNotFound));
    let text = err.to_string();
    assert!(!text.contains("s3cr3t"));
}

#[test]
fn invalid_bw_json_is_reported_without_content() {
    let dir = tempfile::tempdir().unwrap();
    let bw = fake_bw(&dir, r#"printf '%s' 's3cr3t-not-json'"#);
    let err = resolve_bitwarden_with(&bw, "bw:My item", "session").unwrap_err();
    assert!(matches!(err, ProviderError::BitwardenInvalidJson));
    assert!(!err.to_string().contains("s3cr3t"));
}

#[test]
fn missing_bw_binary_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no-such-bw");
    let err = resolve_bitwarden_with(Path::new(&missing), "bw:item", "s").unwrap_err();
    assert!(matches!(err, ProviderError::BitwardenUnavailable));
}

#[test]
fn resolve_secret_decrypts_local_and_reports_decrypt_errors() {
    let master = Cipher::generate();
    let dek = Cipher::generate();
    let blob = dek.encrypt("API_KEY", "s3cr3t").unwrap();
    let owner_wrap = master
        .wrap_key(&owner_wrap_context("API_KEY"), &dek.key_bytes())
        .unwrap();
    let vault = Vault::open_in_memory().unwrap();
    vault
        .upsert(&NewSecret {
            name: "API_KEY".into(),
            description: "d".into(),
            approval: Approval::Ask,
            value: SecretValue::Local(blob),
        })
        .unwrap();
    vault.set_secret_key("API_KEY", &owner_wrap).unwrap();
    let record = vault.get("API_KEY").unwrap().unwrap();

    let owner = KeyMaterial::Owner(&master);
    assert_eq!(&*resolve_secret(&vault, &owner, &record).unwrap(), "s3cr3t");

    let other = Cipher::generate();
    let other_owner = KeyMaterial::Owner(&other);
    assert!(matches!(
        resolve_secret(&vault, &other_owner, &record),
        Err(ResolveError::Decrypt(_))
    ));

    let generated = generate_api_key();
    let key_id = vault
        .key_create(
            "bot",
            &generated.hash,
            &generated.public_key,
            &["API_KEY".to_string()],
            &[],
        )
        .unwrap();
    let context = api_wrap_context(key_id, &generated.public_key, "API_KEY");
    let wrap = seal_key_to_public(&generated.public_key, &context, &dek.key_bytes()).unwrap();
    vault.set_key_wrap(key_id, "API_KEY", &wrap).unwrap();
    let api = KeyMaterial::Api {
        key_id,
        seed: &generated.seed,
    };
    assert_eq!(&*resolve_secret(&vault, &api, &record).unwrap(), "s3cr3t");
    let wrong = generate_api_key();
    let wrong_api = KeyMaterial::Api {
        key_id,
        seed: &wrong.seed,
    };
    assert!(matches!(
        resolve_secret(&vault, &wrong_api, &record),
        Err(ResolveError::Decrypt(_))
    ));

    vault.delete_key_wrap(key_id, "API_KEY").unwrap();
    assert!(matches!(
        resolve_secret(&vault, &api, &record),
        Err(ResolveError::KeyUnavailable(_))
    ));
}
