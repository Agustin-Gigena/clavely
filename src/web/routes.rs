use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY, SET_COOKIE,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};

use super::auth::{self, cookie_header};
use super::embed::Assets;
use super::UiState;

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const MAX_BODY_BYTES: usize = 1024 * 1024;

pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "error": {
                "code": self.code,
                "message": self.message,
            }
        });
        let mut response = (self.status, Json(body)).into_response();
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }
}

pub fn router(state: Arc<UiState>) -> Router {
    Router::new()
        .route("/api/session", get(session_handler))
        .fallback(static_handler)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            guard_and_headers,
        ))
        .with_state(state)
}

async fn guard_and_headers(
    State(state): State<Arc<UiState>>,
    request: Request,
    next: Next,
) -> Response {
    let api_path = is_api_path(request.uri().path());
    if !auth::check_host(request.headers(), &state.host) {
        let mut response = ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_host",
            "invalid host header",
        )
        .into_response();
        apply_headers(&mut response, api_path);
        return response;
    }
    let mut response = next.run(request).await;
    apply_headers(&mut response, api_path);
    response
}

fn is_api_path(path: &str) -> bool {
    path == "/api" || path.starts_with("/api/")
}

fn apply_headers(response: &mut Response, no_store: bool) {
    let headers = response.headers_mut();
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    if no_store {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

async fn session_handler(State(state): State<Arc<UiState>>, headers: HeaderMap) -> Response {
    let session = match auth::session_id(&headers) {
        Some(id) => state.sessions.lock().await.session(&id).cloned(),
        None => None,
    };
    let Some(session) = session else {
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        )
        .into_response();
    };
    let settings = match state.app.lock().await.vault.settings() {
        Ok(settings) => settings,
        Err(_) => {
            return ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "internal server error",
            )
            .into_response()
        }
    };
    let storage_mode = match (settings.local_enabled, settings.bitwarden_enabled) {
        (true, true) => "both",
        (false, true) => "bitwarden",
        _ => "local",
    };
    let mut response = (
        StatusCode::OK,
        Json(serde_json::json!({
            "authenticated": true,
            "csrf_token": session.csrf,
            "version": env!("CARGO_PKG_VERSION"),
            "storage_mode": storage_mode,
            "default_approval": settings.default_approval.as_str(),
        })),
    )
        .into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn static_handler(
    State(state): State<Arc<UiState>>,
    uri: Uri,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if uri.path() == "/" {
        if let Some(token) = query.get("bootstrap") {
            return bootstrap_redirect(&state, token).await;
        }
    }
    let path = uri.path().trim_start_matches('/');
    if path == "api" || path.starts_with("api/") {
        return ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found").into_response();
    }
    let (path, asset) = if path.is_empty() {
        ("index.html", Assets::get("index.html"))
    } else {
        match Assets::get(path) {
            Some(asset) => (path, Some(asset)),
            None => ("index.html", Assets::get("index.html")),
        }
    };
    let Some(asset) = asset else {
        return ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found").into_response();
    };
    let mut response = Response::new(Body::from(asset.data));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type(path)));
    response
}

async fn bootstrap_redirect(state: &Arc<UiState>, token: &str) -> Response {
    let exchanged = state.sessions.lock().await.exchange(token);
    let mut response = Redirect::to("/").into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some((session_id, _csrf)) = exchanged {
        if let Ok(cookie) = HeaderValue::from_str(&cookie_header(&session_id)) {
            response.headers_mut().insert(SET_COOKIE, cookie);
        }
    }
    response
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|(_, ext)| ext) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("json") => "application/json",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
