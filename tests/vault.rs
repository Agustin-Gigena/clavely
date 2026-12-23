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
