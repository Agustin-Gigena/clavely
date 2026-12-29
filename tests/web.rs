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

async fn auth_cookie(state: &UiState) -> (String, String) {
    let mut sessions = state.sessions.lock().await;
    let token = sessions.issue_bootstrap();
    sessions.exchange(&token).expect("bootstrap exchange")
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
        .header("cookie", format!("clavely_session={cookie}"))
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
async fn bootstrap_exchange_sets_cookie_and_session_returns_metadata() {
    let state = UiState::new(test_app(), 8787);
    let token = state.sessions.lock().await.issue_bootstrap();
    let response = tower::ServiceExt::oneshot(
        router(state.clone()),
        Request::builder()
            .uri(format!("/?bootstrap={token}"))
            .header("host", "127.0.0.1:8787")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers().get("location").unwrap(), "/");
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let cookie = response
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(cookie.contains("clavely_session="));
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Strict"));
    let session_id = cookie
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("clavely_session=")
        .unwrap();

    let response = tower::ServiceExt::oneshot(
        router(state),
        Request::builder()
            .uri("/api/session")
            .header("host", "127.0.0.1:8787")
            .header("cookie", format!("clavely_session={session_id}"))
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
async fn invalid_bootstrap_redirects_without_cookie() {
    let state = UiState::new(test_app(), 8787);
    let response = tower::ServiceExt::oneshot(
        router(state),
        Request::builder()
            .uri("/?bootstrap=not-a-valid-token")
            .header("host", "127.0.0.1:8787")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(response.headers().get("set-cookie").is_none());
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
            .method("POST")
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
