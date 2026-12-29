use clavely::access;
use clavely::app::App;
use clavely::crypto::{api_wrap_context, open_key_from_public, owner_wrap_context, Cipher};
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

fn mac_app() -> (tempfile::TempDir, App, Cipher) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.db");
    let master = Cipher::generate();
    let vault = Vault::open_with_master(&db, &master).unwrap();
    vault.seal_metadata_mac(&master).unwrap();
    let verifier = Cipher::new(master.key_bytes());
    (
        dir,
        App {
            vault,
            cipher: master,
        },
        verifier,
    )
}

fn assert_metadata_mac(app: &App, verifier: &Cipher) {
    app.vault.verify_metadata_mac(verifier).unwrap();
}

fn key_wrap_matches_owner(app: &App, key_id: i64, name: &str, token: &str) -> bool {
    let Ok(seed) = access::parse_api_key(token) else {
        return false;
    };
    let Some(public_key) = app.vault.key_public_key(key_id).unwrap() else {
        return false;
    };
    let Ok(public_key) = <[u8; 32]>::try_from(public_key) else {
        return false;
    };
    let Some(wrap) = app.vault.key_wrap(key_id, name).unwrap() else {
        return false;
    };
    let context = api_wrap_context(key_id, &public_key, name);
    let Ok(dek) = open_key_from_public(&seed, &context, &wrap) else {
        return false;
    };
    let Some(owner_wrap) = app.vault.owner_wrap(name).unwrap() else {
        return false;
    };
    let Ok(owner_dek) = app
        .cipher
        .unwrap_key(&owner_wrap_context(name), &owner_wrap)
    else {
        return false;
    };
    *dek == *owner_dek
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

#[test]
fn tampered_metadata_blocks_writes_without_laundering() {
    let (dir, app, verifier) = mac_app();
    let owner_hash = access::hash_owner_password("owner-password-123").unwrap();
    app.vault.set_owner_password_hash(&owner_hash).unwrap();
    let forged_hash = access::hash_owner_password("attacker-password-123").unwrap();
    let db = dir.path().join("vault.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute(
        "UPDATE settings SET value = ?1 WHERE key = 'owner_password_hash'",
        [forged_hash],
    )
    .unwrap();
    drop(conn);
    assert!(set_secret(
        &app,
        SetSecretInput {
            name: "API_KEY".into(),
            description: None,
            approval: None,
            folder: None,
            source: SecretSourceInput::Local(Zeroizing::new("secret".into())),
        },
    )
    .is_err());
    assert!(app.vault.verify_metadata_mac(&verifier).is_err());
}

#[test]
fn schema_downgrade_without_mac_blocks_writes() {
    let (dir, app, verifier) = mac_app();
    let owner_hash = access::hash_owner_password("owner-password-123").unwrap();
    app.vault.set_owner_password_hash(&owner_hash).unwrap();
    let db = dir.path().join("vault.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute("DELETE FROM settings WHERE key = 'metadata_mac'", [])
        .unwrap();
    conn.execute(
        "UPDATE settings SET value = '3' WHERE key = 'schema_version'",
        [],
    )
    .unwrap();
    drop(conn);
    assert!(app
        .vault
        .update_secret_metadata("API_KEY", None, None, None)
        .is_err());
    assert!(app.vault.verify_metadata_mac_required(&verifier).is_err());
}

#[test]
fn service_mutations_preserve_metadata_mac() {
    let (_dir, app, verifier) = mac_app();
    assert_metadata_mac(&app, &verifier);

    let meta = set_secret(
        &app,
        SetSecretInput {
            name: "API_KEY".into(),
            description: Some("key".into()),
            approval: Some(Approval::Ask),
            folder: Some("work".into()),
            source: SecretSourceInput::Local(Zeroizing::new("secret".into())),
        },
    )
    .unwrap();
    assert_eq!(meta.folder, "work");
    assert_metadata_mac(&app, &verifier);

    update_secret(
        &app,
        "API_KEY",
        Some("updated".into()),
        Some("work/clients".into()),
        Some(Approval::Auto),
    )
    .unwrap();
    assert_metadata_mac(&app, &verifier);

    let (_summary, _token) = create_key(&app, "agent", &["API_KEY".into()], &[]).unwrap();
    assert_metadata_mac(&app, &verifier);

    grant_key(&app, "agent", &[], &["work".into()]).unwrap();
    assert_metadata_mac(&app, &verifier);

    revoke_key(&app, "agent", &["API_KEY".into()], &[]).unwrap();
    assert_metadata_mac(&app, &verifier);

    rotate_key(&app, "agent").unwrap();
    assert_metadata_mac(&app, &verifier);

    delete_key(&app, "agent").unwrap();
    assert_metadata_mac(&app, &verifier);

    let old_hash = access::hash_owner_password("owner-password-123").unwrap();
    app.vault.set_owner_password_hash(&old_hash).unwrap();
    assert_metadata_mac(&app, &verifier);

    change_owner_password(&app, "owner-password-123", "new-password-456").unwrap();
    assert_metadata_mac(&app, &verifier);

    remove_secret(&app, "API_KEY").unwrap();
    assert_metadata_mac(&app, &verifier);
}

#[test]
fn service_reconciles_key_wraps_on_folder_move_and_key_lifecycle() {
    let (_dir, app, verifier) = mac_app();
    for (name, folder) in [("API_KEY", "work"), ("OTHER_KEY", "other")] {
        set_secret(
            &app,
            SetSecretInput {
                name: name.into(),
                description: None,
                approval: None,
                folder: Some(folder.into()),
                source: SecretSourceInput::Local(Zeroizing::new("secret".into())),
            },
        )
        .unwrap();
        assert_metadata_mac(&app, &verifier);
    }

    let (_summary, first_token) = create_key(&app, "agent", &[], &["work".into()]).unwrap();
    assert_metadata_mac(&app, &verifier);
    let (key_id, _) = app.vault.key_id_and_public_key("agent").unwrap();
    assert!(key_wrap_matches_owner(
        &app,
        key_id,
        "API_KEY",
        &first_token
    ));
    assert!(app.vault.key_wrap(key_id, "OTHER_KEY").unwrap().is_none());

    update_secret(&app, "API_KEY", None, Some("other".into()), None).unwrap();
    assert_metadata_mac(&app, &verifier);
    assert!(app.vault.key_wrap(key_id, "API_KEY").unwrap().is_none());

    update_secret(&app, "API_KEY", None, Some("work/clients".into()), None).unwrap();
    assert_metadata_mac(&app, &verifier);
    assert!(key_wrap_matches_owner(
        &app,
        key_id,
        "API_KEY",
        &first_token
    ));

    grant_key(&app, "agent", &[], &["other".into()]).unwrap();
    assert_metadata_mac(&app, &verifier);
    assert!(key_wrap_matches_owner(
        &app,
        key_id,
        "OTHER_KEY",
        &first_token
    ));

    revoke_key(&app, "agent", &[], &["other".into()]).unwrap();
    assert_metadata_mac(&app, &verifier);
    assert!(app.vault.key_wrap(key_id, "OTHER_KEY").unwrap().is_none());

    grant_key(&app, "agent", &["OTHER_KEY".into()], &[]).unwrap();
    assert_metadata_mac(&app, &verifier);
    assert!(key_wrap_matches_owner(
        &app,
        key_id,
        "OTHER_KEY",
        &first_token
    ));

    revoke_key(&app, "agent", &["OTHER_KEY".into()], &[]).unwrap();
    assert_metadata_mac(&app, &verifier);
    assert!(app.vault.key_wrap(key_id, "OTHER_KEY").unwrap().is_none());

    let old_wrap = app.vault.key_wrap(key_id, "API_KEY").unwrap().unwrap();
    let (_summary, rotated_token) = rotate_key(&app, "agent").unwrap();
    assert_metadata_mac(&app, &verifier);
    let new_wrap = app.vault.key_wrap(key_id, "API_KEY").unwrap().unwrap();
    assert_ne!(old_wrap, new_wrap);
    assert!(key_wrap_matches_owner(
        &app,
        key_id,
        "API_KEY",
        &rotated_token
    ));
    assert!(!key_wrap_matches_owner(
        &app,
        key_id,
        "API_KEY",
        &first_token
    ));
}
