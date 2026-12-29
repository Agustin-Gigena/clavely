use clavely::access;
use clavely::app::App;
use clavely::crypto::Cipher;
use clavely::service::{
    change_owner_password, create_key, delete_key, grant_key, remove_secret, revoke_key,
    rotate_key, set_secret, update_secret, SecretSourceInput, SetSecretInput,
};
use clavely::vault::{Approval, Vault};
use zeroize::Zeroizing;

fn test_app() -> App {
    App {
        vault: Vault::open_in_memory().unwrap(),
        cipher: Cipher::generate(),
    }
}

#[test]
fn service_sets_updates_and_removes_without_returning_values() {
    let app = test_app();
    let meta = set_secret(
        &app,
        SetSecretInput {
            name: "OPENAI_API_KEY".into(),
            description: Some("OpenAI API key".into()),
            approval: Some(Approval::Ask),
            folder: Some("work".into()),
            source: SecretSourceInput::Local(Zeroizing::new("sk-test-value".into())),
        },
    )
    .unwrap();
    assert_eq!(meta.folder, "work");
    assert_eq!(meta.source, "local");
    assert!(serde_json::to_string(&meta)
        .unwrap()
        .find("sk-test-value")
        .is_none());

    let updated = update_secret(
        &app,
        "OPENAI_API_KEY",
        Some("Renamed description".into()),
        Some("work/clients".into()),
        Some(Approval::Auto),
    )
    .unwrap();
    assert_eq!(updated.description, "Renamed description");
    assert_eq!(updated.folder, "work/clients");
    assert_eq!(updated.approval, "auto");

    remove_secret(&app, "OPENAI_API_KEY").unwrap();
    assert!(app.vault.metadata("OPENAI_API_KEY").unwrap().is_none());
}

#[test]
fn service_manages_keys_and_owner_password() {
    let app = test_app();
    let (summary, token) = create_key(&app, "agent-test", &[], &["work".into()]).unwrap();
    assert_eq!(summary.name, "agent-test");
    assert!(token.starts_with("clv_"));
    assert!(app.vault.key_list().unwrap()[0].secrets.is_empty());

    let rotated = rotate_key(&app, "agent-test").unwrap().1;
    assert_ne!(token, rotated);
    let granted = grant_key(&app, "agent-test", &[], &["work/clients".into()]).unwrap();
    assert!(granted.folders.contains(&"work/clients".into()));
    let revoked = revoke_key(&app, "agent-test", &[], &["work/clients".into()]).unwrap();
    assert!(!revoked.folders.contains(&"work/clients".into()));
    delete_key(&app, "agent-test").unwrap();
    assert!(app.vault.key_list().unwrap().is_empty());

    let old_hash = access::hash_owner_password("owner-password-123").unwrap();
    app.vault.set_owner_password_hash(&old_hash).unwrap();
    assert!(change_owner_password(&app, "wrong-password", "new-password-456").is_err());
    change_owner_password(&app, "owner-password-123", "new-password-456").unwrap();
    let new_hash = app.vault.owner_password_hash().unwrap().unwrap();
    assert!(access::verify_owner_password(&new_hash, "new-password-456"));
}
