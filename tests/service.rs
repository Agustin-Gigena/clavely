use clavely::app::App;
use clavely::crypto::Cipher;
use clavely::service::{
    remove_secret, set_secret, update_secret, SecretSourceInput, SetSecretInput,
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
