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
