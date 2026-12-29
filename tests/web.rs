use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use clavely::app::App;
use clavely::crypto::Cipher;
use clavely::vault::Vault;
use clavely::web::{router, UiState};

fn test_app() -> App {
    App {
        vault: Vault::open_in_memory().unwrap(),
        cipher: Cipher::generate(),
    }
}

fn owner_app(password: &str) -> App {
    let app = test_app();
    let hash = clavely::access::hash_owner_password(password).unwrap();
    app.vault.set_owner_password_hash(&hash).unwrap();
    app.vault.seal_metadata_mac(&app.cipher).unwrap();
    app
}

fn mac_test_state() -> (tempfile::TempDir, Arc<UiState>, Cipher) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.db");
    let master = Cipher::generate();
    let vault = Vault::open_with_master(&db, &master).unwrap();
    vault.seal_metadata_mac(&master).unwrap();
    let verifier = Cipher::new(master.key_bytes());
    (
        dir,
        UiState::new(
            App {
                vault,
                cipher: master,
            },
            8787,
        ),
        verifier,
    )
}

async fn assert_metadata_mac(state: &Arc<UiState>, master: &Cipher) {
    let app = state.app.lock().await;
    app.vault.verify_metadata_mac(master).unwrap();
}

async fn key_wrap(state: &Arc<UiState>, key_name: &str, secret: &str) -> Option<Vec<u8>> {
    let app = state.app.lock().await;
    let (key_id, _) = app.vault.key_id_and_public_key(key_name).unwrap();
    app.vault.key_wrap(key_id, secret).unwrap()
}

async fn auth_cookie(state: &UiState) -> (String, String) {
    state.sessions.lock().await.create_session()
}

fn api_request(
    method: &str,
    uri: &str,
    cookie: &str,
    csrf: Option<&str>,
    body: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:8787")
        .header("x-clavely-session", cookie)
        .header("origin", "http://127.0.0.1:8787")
        .header("content-type", "application/json");
    if let Some(csrf) = csrf {
        builder = builder.header("x-clavely-csrf", csrf);
    }
    builder
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap()
}

async fn response_json(response: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn create_secret(
    state: &Arc<UiState>,
    cookie: &str,
    csrf: &str,
    body: &serde_json::Value,
) -> axum::response::Response {
    tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request(
            "POST",
            "/api/secrets",
            cookie,
            Some(csrf),
            Some(&body.to_string()),
        ),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn api_session_without_cookie_is_unauthorized() {
    let state = UiState::new(test_app(), 8787);
    let response = tower::ServiceExt::oneshot(
        router(state),
        Request::builder()
            .uri("/api/session")
            .header("host", "127.0.0.1:8787")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn missing_host_is_rejected_with_forbidden() {
    let state = UiState::new(test_app(), 8787);
    let response = tower::ServiceExt::oneshot(
        router(state),
        Request::builder()
            .uri("/api/session")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    assert!(response.headers().get("content-security-policy").is_some());
    assert_eq!(
        response.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(
        response.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );
}

#[tokio::test]
async fn owner_login_sets_cookie_and_session_returns_metadata() {
    let state = UiState::new(owner_app("owner-test-password-123"), 8787);
    let response = tower::ServiceExt::oneshot(
        router(state.clone()),
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("host", "127.0.0.1:8787")
            .header("origin", "http://127.0.0.1:8787")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"owner_password":"owner-test-password-123"}"#,
            ))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    assert!(response.headers().get("set-cookie").is_none());
    let login = response_json(response).await;
    let session_id = login["session_token"].as_str().unwrap().to_string();
    assert!(session_id.len() >= 64);
    assert!(login["csrf_token"].as_str().unwrap().len() >= 64);

    let response = tower::ServiceExt::oneshot(
        router(state),
        Request::builder()
            .uri("/api/session")
            .header("host", "127.0.0.1:8787")
            .header("x-clavely-session", &session_id)
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["authenticated"], true);
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["storage_mode"], "local");
    assert_eq!(json["default_approval"], "ask");
    assert!(json["csrf_token"].as_str().unwrap().len() >= 64);
}

#[tokio::test]
async fn wrong_owner_password_is_rejected_without_cookie() {
    let state = UiState::new(owner_app("owner-test-password-123"), 8787);
    let response = tower::ServiceExt::oneshot(
        router(state),
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("host", "127.0.0.1:8787")
            .header("origin", "http://127.0.0.1:8787")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"owner_password":"wrong-password-123"}"#))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get("set-cookie").is_none());
}

#[tokio::test]
async fn owner_login_requires_loopback_origin() {
    let state = UiState::new(owner_app("owner-test-password-123"), 8787);
    let response = tower::ServiceExt::oneshot(
        router(state),
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("host", "127.0.0.1:8787")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"owner_password":"owner-test-password-123"}"#,
            ))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get("set-cookie").is_none());
}

#[tokio::test]
async fn repeated_failed_logins_are_rate_limited() {
    let state = UiState::new(owner_app("owner-test-password-123"), 8787);
    for _ in 0..5 {
        let response = tower::ServiceExt::oneshot(
            router(state.clone()),
            Request::builder()
                .method("POST")
                .uri("/api/session")
                .header("host", "127.0.0.1:8787")
                .header("origin", "http://127.0.0.1:8787")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"owner_password":"wrong-password-123"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    let response = tower::ServiceExt::oneshot(
        router(state),
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("host", "127.0.0.1:8787")
            .header("origin", "http://127.0.0.1:8787")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"owner_password":"wrong-password-123"}"#))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(response.headers().get("set-cookie").is_none());
}

#[tokio::test]
async fn oversized_owner_password_is_rejected() {
    let state = UiState::new(test_app(), 8787);
    let body = serde_json::json!({ "owner_password": "x".repeat(257) }).to_string();
    let response = tower::ServiceExt::oneshot(
        router(state),
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("host", "127.0.0.1:8787")
            .header("origin", "http://127.0.0.1:8787")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn tampered_owner_hash_cannot_create_a_web_session() {
    let (dir, state, master) = mac_test_state();
    let owner_hash = clavely::access::hash_owner_password("owner-test-password-123").unwrap();
    state
        .app
        .lock()
        .await
        .vault
        .set_owner_password_hash(&owner_hash)
        .unwrap();
    let forged_hash = clavely::access::hash_owner_password("attacker-password-123").unwrap();
    let db = dir.path().join("vault.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute(
        "UPDATE settings SET value = ?1 WHERE key = 'owner_password_hash'",
        [forged_hash],
    )
    .unwrap();
    drop(conn);
    assert!(state
        .app
        .lock()
        .await
        .vault
        .verify_metadata_mac(&master)
        .is_err());

    let response = tower::ServiceExt::oneshot(
        router(state),
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("host", "127.0.0.1:8787")
            .header("origin", "http://127.0.0.1:8787")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"owner_password":"attacker-password-123"}"#))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&body).contains("session_token"));
}

#[tokio::test]
async fn schema_downgrade_without_mac_cannot_create_a_web_session() {
    let (dir, state, _master) = mac_test_state();
    let owner_hash = clavely::access::hash_owner_password("owner-test-password-123").unwrap();
    state
        .app
        .lock()
        .await
        .vault
        .set_owner_password_hash(&owner_hash)
        .unwrap();
    let forged_hash = clavely::access::hash_owner_password("attacker-password-123").unwrap();
    let db = dir.path().join("vault.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute("DELETE FROM settings WHERE key = 'metadata_mac'", [])
        .unwrap();
    conn.execute(
        "UPDATE settings SET value = '3' WHERE key = 'schema_version'",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE settings SET value = ?1 WHERE key = 'owner_password_hash'",
        [forged_hash],
    )
    .unwrap();
    drop(conn);

    let response = tower::ServiceExt::oneshot(
        router(state),
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("host", "127.0.0.1:8787")
            .header("origin", "http://127.0.0.1:8787")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"owner_password":"attacker-password-123"}"#))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&body).contains("session_token"));
}

#[tokio::test]
async fn foreign_host_is_rejected_with_security_headers() {
    let state = UiState::new(test_app(), 8787);
    let response = tower::ServiceExt::oneshot(
        router(state),
        Request::builder()
            .uri("/api/session")
            .header("host", "evil.example:8787")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    assert!(response
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("default-src 'self'"));
    assert_eq!(
        response.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(
        response.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );
}

#[tokio::test]
async fn api_errors_get_no_store_and_security_headers() {
    let state = UiState::new(test_app(), 8787);
    let response = tower::ServiceExt::oneshot(
        router(state.clone()),
        Request::builder()
            .method("PUT")
            .uri("/api/session")
            .header("host", "127.0.0.1:8787")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    assert!(response
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("default-src 'self'"));
    assert_eq!(
        response.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(
        response.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );

    let response = tower::ServiceExt::oneshot(
        router(state),
        Request::builder()
            .uri("/api/unknown")
            .header("host", "127.0.0.1:8787")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    assert!(response.headers().get("content-security-policy").is_some());
}

#[tokio::test]
async fn spa_routes_serve_index_with_security_headers() {
    let state = UiState::new(test_app(), 8787);
    for path in ["/", "/secrets/OPENAI_API_KEY"] {
        let response = tower::ServiceExt::oneshot(
            router(state.clone()),
            Request::builder()
                .uri(path)
                .header("host", "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "text/html; charset=utf-8"
        );
        assert!(response
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));
        assert_eq!(
            response.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(
            response.headers().get("referrer-policy").unwrap(),
            "no-referrer"
        );
    }
}

#[tokio::test]
async fn secrets_list_requires_session_and_returns_empty_array() {
    let state = UiState::new(test_app(), 8787);
    let unauthorized = tower::ServiceExt::oneshot(
        router(state.clone()),
        Request::builder()
            .uri("/api/secrets")
            .header("host", "127.0.0.1:8787")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let (cookie, _csrf) = auth_cookie(&state).await;
    let response = tower::ServiceExt::oneshot(
        router(state),
        api_request("GET", "/api/secrets", &cookie, None, None),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_json(response).await, serde_json::json!([]));
}

#[tokio::test]
async fn create_secret_returns_metadata_without_value() {
    let state = UiState::new(test_app(), 8787);
    let (cookie, csrf) = auth_cookie(&state).await;
    let value = "super-secret-value-123";
    let response = create_secret(
        &state,
        &cookie,
        &csrf,
        &serde_json::json!({
            "name": "OPENAI_API_KEY",
            "description": "OpenAI API key",
            "folder": "work",
            "approval": "auto",
            "value": value,
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(!text.contains(value));
    let json: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(json["name"], "OPENAI_API_KEY");
    assert_eq!(json["description"], "OpenAI API key");
    assert_eq!(json["folder"], "work");
    assert_eq!(json["approval"], "auto");
    assert_eq!(json["source"], "local");
    assert!(json.get("value").is_none());
}

#[tokio::test]
async fn mutating_secret_routes_without_csrf_are_forbidden() {
    let state = UiState::new(test_app(), 8787);
    let (cookie, _csrf) = auth_cookie(&state).await;
    let body = serde_json::json!({ "name": "OPENAI_API_KEY", "value": "secret" }).to_string();
    for (method, uri, body) in [
        ("POST", "/api/secrets", Some(body.as_str())),
        ("PATCH", "/api/secrets/OPENAI_API_KEY", None),
        ("DELETE", "/api/secrets/OPENAI_API_KEY", None),
    ] {
        let response = tower::ServiceExt::oneshot(
            router(state.clone()),
            api_request(method, uri, &cookie, None, body),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    }
}

#[tokio::test]
async fn patch_secret_updates_metadata_and_folder_filter() {
    let state = UiState::new(test_app(), 8787);
    let (cookie, csrf) = auth_cookie(&state).await;
    let created = create_secret(
        &state,
        &cookie,
        &csrf,
        &serde_json::json!({
            "name": "OPENAI_API_KEY",
            "description": "old",
            "value": "secret",
        }),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);

    let response = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request(
            "PATCH",
            "/api/secrets/OPENAI_API_KEY",
            &cookie,
            Some(&csrf),
            Some(r#"{"description":"new","folder":"team/infra","approval":"auto"}"#),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = response_json(response).await;
    assert_eq!(json["description"], "new");
    assert_eq!(json["folder"], "team/infra");
    assert_eq!(json["approval"], "auto");
    assert_eq!(json["source"], "local");

    let filtered = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request("GET", "/api/secrets?folder=team", &cookie, None, None),
    )
    .await
    .unwrap();
    assert_eq!(filtered.status(), StatusCode::OK);
    let list = response_json(filtered).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["name"], "OPENAI_API_KEY");

    let other = tower::ServiceExt::oneshot(
        router(state),
        api_request("GET", "/api/secrets?folder=other", &cookie, None, None),
    )
    .await
    .unwrap();
    assert_eq!(response_json(other).await, serde_json::json!([]));
}

#[tokio::test]
async fn get_secret_returns_metadata_without_value() {
    let state = UiState::new(test_app(), 8787);
    let (cookie, csrf) = auth_cookie(&state).await;
    let value = "secret-value-that-must-not-leak";
    let created = create_secret(
        &state,
        &cookie,
        &csrf,
        &serde_json::json!({
            "name": "OPENAI_API_KEY",
            "value": value,
        }),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);

    let response = tower::ServiceExt::oneshot(
        router(state),
        api_request("GET", "/api/secrets/OPENAI_API_KEY", &cookie, None, None),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(!text.contains(value));
    let json: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(json["name"], "OPENAI_API_KEY");
    assert!(json.get("value").is_none());
}

#[tokio::test]
async fn delete_secret_returns_no_content_then_not_found() {
    let state = UiState::new(test_app(), 8787);
    let (cookie, csrf) = auth_cookie(&state).await;
    let created = create_secret(
        &state,
        &cookie,
        &csrf,
        &serde_json::json!({ "name": "OPENAI_API_KEY", "value": "secret" }),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);

    let response = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request(
            "DELETE",
            "/api/secrets/OPENAI_API_KEY",
            &cookie,
            Some(&csrf),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    assert!(body.is_empty());

    let response = tower::ServiceExt::oneshot(
        router(state),
        api_request("GET", "/api/secrets/OPENAI_API_KEY", &cookie, None, None),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
}

#[tokio::test]
async fn folders_returns_derived_folder_summary() {
    let state = UiState::new(test_app(), 8787);
    let (cookie, csrf) = auth_cookie(&state).await;
    let created = create_secret(
        &state,
        &cookie,
        &csrf,
        &serde_json::json!({
            "name": "API_KEY",
            "folder": "work/clients",
            "value": "secret",
        }),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);

    let response = tower::ServiceExt::oneshot(
        router(state),
        api_request("GET", "/api/folders", &cookie, None, None),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await,
        serde_json::json!([{ "folder": "work/clients", "secrets": ["API_KEY"] }])
    );
}

#[tokio::test]
async fn api_keys_create_returns_token_once_and_list_hides_secrets() {
    let state = UiState::new(test_app(), 8787);
    let (cookie, csrf) = auth_cookie(&state).await;
    let created_secret = create_secret(
        &state,
        &cookie,
        &csrf,
        &serde_json::json!({
            "name": "API_KEY",
            "folder": "work",
            "value": "secret",
        }),
    )
    .await;
    assert_eq!(created_secret.status(), StatusCode::CREATED);

    let response = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request(
            "POST",
            "/api/keys",
            &cookie,
            Some(&csrf),
            Some(r#"{"name":"agent","secrets":["API_KEY"],"folders":["work"]}"#),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let json = response_json(response).await;
    let token = json["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("clv_"));
    assert_eq!(json["key"]["name"], "agent");
    assert_eq!(json["key"]["secrets"], serde_json::json!(["API_KEY"]));
    assert_eq!(json["key"]["folders"], serde_json::json!(["work"]));

    let response = tower::ServiceExt::oneshot(
        router(state),
        api_request("GET", "/api/keys", &cookie, None, None),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(!text.contains(&token));
    let list: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["name"], "agent");
    assert!(list[0].get("token").is_none());
    assert!(list[0].get("hash").is_none());
}

#[tokio::test]
async fn api_key_grant_revoke_rotate_and_delete_lifecycle() {
    let state = UiState::new(test_app(), 8787);
    let (cookie, csrf) = auth_cookie(&state).await;
    for (name, folder) in [("API_KEY", "work"), ("OTHER_KEY", "work/clients")] {
        let created = create_secret(
            &state,
            &cookie,
            &csrf,
            &serde_json::json!({ "name": name, "folder": folder, "value": "secret" }),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
    }
    let created = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request(
            "POST",
            "/api/keys",
            &cookie,
            Some(&csrf),
            Some(r#"{"name":"agent","secrets":["API_KEY"]}"#),
        ),
    )
    .await
    .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let first_token = response_json(created).await["token"]
        .as_str()
        .unwrap()
        .to_string();

    let granted = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request(
            "POST",
            "/api/keys/agent/grant",
            &cookie,
            Some(&csrf),
            Some(r#"{"secrets":["OTHER_KEY"],"folders":["work/clients"]}"#),
        ),
    )
    .await
    .unwrap();
    assert_eq!(granted.status(), StatusCode::OK);
    let json = response_json(granted).await;
    assert_eq!(json["secrets"], serde_json::json!(["API_KEY", "OTHER_KEY"]));
    assert_eq!(json["folders"], serde_json::json!(["work/clients"]));

    let revoked = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request(
            "POST",
            "/api/keys/agent/revoke",
            &cookie,
            Some(&csrf),
            Some(r#"{"secrets":["OTHER_KEY"],"folders":["work/clients"]}"#),
        ),
    )
    .await
    .unwrap();
    assert_eq!(revoked.status(), StatusCode::OK);
    let json = response_json(revoked).await;
    assert_eq!(json["secrets"], serde_json::json!(["API_KEY"]));
    assert_eq!(json["folders"], serde_json::json!([]));

    let rotated = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request("POST", "/api/keys/agent/rotate", &cookie, Some(&csrf), None),
    )
    .await
    .unwrap();
    assert_eq!(rotated.status(), StatusCode::OK);
    assert_eq!(rotated.headers().get("cache-control").unwrap(), "no-store");
    let json = response_json(rotated).await;
    let second_token = json["token"].as_str().unwrap();
    assert!(second_token.starts_with("clv_"));
    assert_ne!(second_token, first_token);
    assert_eq!(json["key"]["name"], "agent");

    let deleted = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request("DELETE", "/api/keys/agent", &cookie, Some(&csrf), None),
    )
    .await
    .unwrap();
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    let body = axum::body::to_bytes(deleted.into_body(), 1024)
        .await
        .unwrap();
    assert!(body.is_empty());

    let listed = tower::ServiceExt::oneshot(
        router(state),
        api_request("GET", "/api/keys", &cookie, None, None),
    )
    .await
    .unwrap();
    assert_eq!(response_json(listed).await, serde_json::json!([]));
}

#[tokio::test]
async fn web_mutations_preserve_metadata_mac_and_reconcile_wraps() {
    let (_dir, state, master) = mac_test_state();
    assert_metadata_mac(&state, &master).await;
    let (cookie, csrf) = auth_cookie(&state).await;

    for (name, folder) in [("API_KEY", "work"), ("OTHER_KEY", "other")] {
        let response = create_secret(
            &state,
            &cookie,
            &csrf,
            &serde_json::json!({ "name": name, "folder": folder, "value": "secret" }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_metadata_mac(&state, &master).await;
    }

    let created = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request(
            "POST",
            "/api/keys",
            &cookie,
            Some(&csrf),
            Some(r#"{"name":"agent","folders":["work"]}"#),
        ),
    )
    .await
    .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    assert_metadata_mac(&state, &master).await;
    assert!(key_wrap(&state, "agent", "API_KEY").await.is_some());
    assert!(key_wrap(&state, "agent", "OTHER_KEY").await.is_none());

    let moved = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request(
            "PATCH",
            "/api/secrets/API_KEY",
            &cookie,
            Some(&csrf),
            Some(r#"{"folder":"other"}"#),
        ),
    )
    .await
    .unwrap();
    assert_eq!(moved.status(), StatusCode::OK);
    assert_metadata_mac(&state, &master).await;
    assert!(key_wrap(&state, "agent", "API_KEY").await.is_none());

    let moved = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request(
            "PATCH",
            "/api/secrets/API_KEY",
            &cookie,
            Some(&csrf),
            Some(r#"{"folder":"work/clients"}"#),
        ),
    )
    .await
    .unwrap();
    assert_eq!(moved.status(), StatusCode::OK);
    assert_metadata_mac(&state, &master).await;
    assert!(key_wrap(&state, "agent", "API_KEY").await.is_some());

    for (path, body, expect_wrap) in [
        ("grant", r#"{"folders":["other"]}"#, true),
        ("revoke", r#"{"folders":["other"]}"#, false),
        ("grant", r#"{"secrets":["OTHER_KEY"]}"#, true),
        ("revoke", r#"{"secrets":["OTHER_KEY"]}"#, false),
    ] {
        let response = tower::ServiceExt::oneshot(
            router(state.clone()),
            api_request(
                "POST",
                &format!("/api/keys/agent/{path}"),
                &cookie,
                Some(&csrf),
                Some(body),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_metadata_mac(&state, &master).await;
        assert_eq!(
            key_wrap(&state, "agent", "OTHER_KEY").await.is_some(),
            expect_wrap
        );
    }

    let old_wrap = key_wrap(&state, "agent", "API_KEY").await.unwrap();
    let rotated = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request("POST", "/api/keys/agent/rotate", &cookie, Some(&csrf), None),
    )
    .await
    .unwrap();
    assert_eq!(rotated.status(), StatusCode::OK);
    assert_metadata_mac(&state, &master).await;
    let new_wrap = key_wrap(&state, "agent", "API_KEY").await.unwrap();
    assert_ne!(old_wrap, new_wrap);
    assert!(key_wrap(&state, "agent", "OTHER_KEY").await.is_none());

    let deleted = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request("DELETE", "/api/keys/agent", &cookie, Some(&csrf), None),
    )
    .await
    .unwrap();
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert_metadata_mac(&state, &master).await;

    for name in ["OTHER_KEY", "API_KEY"] {
        let response = tower::ServiceExt::oneshot(
            router(state.clone()),
            api_request(
                "DELETE",
                &format!("/api/secrets/{name}"),
                &cookie,
                Some(&csrf),
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_metadata_mac(&state, &master).await;
    }

    let old_hash = clavely::access::hash_owner_password("initial-password-123").unwrap();
    state
        .app
        .lock()
        .await
        .vault
        .set_owner_password_hash(&old_hash)
        .unwrap();
    assert_metadata_mac(&state, &master).await;
    let changed = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request(
            "POST",
            "/api/owner/password",
            &cookie,
            Some(&csrf),
            Some(
                r#"{"current_password":"initial-password-123","new_password":"replacement-password-456"}"#,
            ),
        ),
    )
    .await
    .unwrap();
    assert_eq!(changed.status(), StatusCode::NO_CONTENT);
    assert_metadata_mac(&state, &master).await;
}

#[tokio::test]
async fn history_returns_usage_entries() {
    let state = UiState::new(test_app(), 8787);
    let (cookie, csrf) = auth_cookie(&state).await;
    let created = create_secret(
        &state,
        &cookie,
        &csrf,
        &serde_json::json!({ "name": "HISTORY_KEY", "value": "secret" }),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    state
        .app
        .lock()
        .await
        .vault
        .record_usage(&["HISTORY_KEY".to_string()], None)
        .unwrap();

    let response = tower::ServiceExt::oneshot(
        router(state),
        api_request("GET", "/api/history", &cookie, None, None),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let entries = response_json(response).await;
    let entries = entries.as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["secret"], "HISTORY_KEY");
    assert!(entries[0]["api_key"].is_null());
    assert!(entries[0]["used_at"].as_i64().unwrap() > 0);
}

#[tokio::test]
async fn owner_password_change_rejects_wrong_current_and_weak_new() {
    let state = UiState::new(test_app(), 8787);
    let old_hash = clavely::access::hash_owner_password("initial-password-123").unwrap();
    state
        .app
        .lock()
        .await
        .vault
        .set_owner_password_hash(&old_hash)
        .unwrap();
    let (cookie, csrf) = auth_cookie(&state).await;

    let wrong = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request(
            "POST",
            "/api/owner/password",
            &cookie,
            Some(&csrf),
            Some(
                r#"{"current_password":"wrong-password-123","new_password":"replacement-password-456"}"#,
            ),
        ),
    )
    .await
    .unwrap();
    assert_eq!(wrong.status(), StatusCode::FORBIDDEN);

    let weak = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request(
            "POST",
            "/api/owner/password",
            &cookie,
            Some(&csrf),
            Some(r#"{"current_password":"initial-password-123","new_password":"short"}"#),
        ),
    )
    .await
    .unwrap();
    assert_eq!(weak.status(), StatusCode::BAD_REQUEST);

    let changed = tower::ServiceExt::oneshot(
        router(state.clone()),
        api_request(
            "POST",
            "/api/owner/password",
            &cookie,
            Some(&csrf),
            Some(
                r#"{"current_password":"initial-password-123","new_password":"replacement-password-456"}"#,
            ),
        ),
    )
    .await
    .unwrap();
    assert_eq!(changed.status(), StatusCode::NO_CONTENT);
    let body = axum::body::to_bytes(changed.into_body(), 1024)
        .await
        .unwrap();
    assert!(body.is_empty());

    let new_hash = state
        .app
        .lock()
        .await
        .vault
        .owner_password_hash()
        .unwrap()
        .unwrap();
    assert!(clavely::access::verify_owner_password(
        &new_hash,
        "replacement-password-456"
    ));
}

#[tokio::test]
async fn create_key_without_csrf_is_forbidden() {
    let state = UiState::new(test_app(), 8787);
    let (cookie, _csrf) = auth_cookie(&state).await;
    let response = tower::ServiceExt::oneshot(
        router(state),
        api_request(
            "POST",
            "/api/keys",
            &cookie,
            None,
            Some(r#"{"name":"agent","folders":["work"]}"#),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
}

#[tokio::test]
async fn oversized_secret_body_is_rejected() {
    let state = UiState::new(test_app(), 8787);
    let (cookie, csrf) = auth_cookie(&state).await;
    let body = "a".repeat(1024 * 1024 + 1);
    let response = tower::ServiceExt::oneshot(
        router(state),
        api_request("POST", "/api/secrets", &cookie, Some(&csrf), Some(&body)),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
