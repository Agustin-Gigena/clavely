use std::sync::Arc;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY, SET_COOKIE,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use zeroize::Zeroizing;

use super::auth::{self, cookie_header};
use super::embed::Assets;
use super::UiState;
use crate::access::AccessError;
use crate::service::{self, SecretSourceInput, ServiceError, SetSecretInput};
use crate::vault::{Approval, Settings, VaultError};

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_OWNER_PASSWORD_BYTES: usize = 256;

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

    fn validation(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "validation_error", message)
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "internal server error",
        )
    }
}

impl From<VaultError> for ApiError {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::InvalidName => Self::validation("invalid secret name"),
            VaultError::InvalidFolder => Self::validation("folder path is invalid"),
            VaultError::InvalidKeyName => Self::validation("invalid key name"),
            VaultError::SecretNotFound(_) => Self::not_found("secret not found"),
            VaultError::KeyNotFound(_) => Self::not_found("key not found"),
            VaultError::KeyExists(_) => {
                Self::new(StatusCode::CONFLICT, "conflict", "key already exists")
            }
            VaultError::EmptyScopes => {
                Self::validation("at least one secret or folder is required")
            }
            VaultError::Sqlite(_) | VaultError::Corrupt => Self::internal(),
        }
    }
}

impl From<AccessError> for ApiError {
    fn from(error: AccessError) -> Self {
        match error {
            AccessError::WeakOwnerPassword => {
                Self::validation("owner password must be at least 12 characters")
            }
            AccessError::PasswordMismatch => Self::validation("owner passwords do not match"),
            AccessError::InvalidFolder => Self::validation("folder path is invalid"),
            AccessError::InvalidKeyName => Self::validation("invalid key name"),
            AccessError::OwnerAuthFailed => Self::new(
                StatusCode::FORBIDDEN,
                "invalid_password",
                "owner authentication failed",
            ),
            AccessError::InvalidApiKey => {
                Self::new(StatusCode::UNAUTHORIZED, "unauthorized", "invalid API key")
            }
            AccessError::NoTerminal | AccessError::Hash => Self::internal(),
            AccessError::Vault(error) => error.into(),
        }
    }
}

impl From<ServiceError> for ApiError {
    fn from(error: ServiceError) -> Self {
        match error {
            ServiceError::InvalidInput(message) => Self::validation(message),
            ServiceError::SecretNotFound(_) => Self::not_found("secret not found"),
            ServiceError::KeyNotFound(_) => Self::not_found("key not found"),
            ServiceError::KeyExists(_) => {
                Self::new(StatusCode::CONFLICT, "conflict", "key already exists")
            }
            ServiceError::EmptyScopes => {
                Self::validation("at least one secret or folder grant is required")
            }
            ServiceError::OwnerAuthFailed => Self::new(
                StatusCode::FORBIDDEN,
                "invalid_password",
                "owner authentication failed",
            ),
            ServiceError::WeakOwnerPassword => {
                Self::validation("owner password must be at least 12 characters")
            }
            ServiceError::Access(error) => error.into(),
            ServiceError::Vault(error) => error.into(),
            ServiceError::App(_) => Self::internal(),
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
        .route("/api/session", get(session_handler).post(login_handler))
        .route("/api/secrets", get(list_secrets).post(create_secret))
        .route(
            "/api/secrets/{name}",
            get(get_secret).patch(update_secret).delete(delete_secret),
        )
        .route("/api/folders", get(list_folders))
        .route("/api/keys", get(list_keys).post(create_key))
        .route("/api/keys/{name}", axum::routing::delete(delete_key))
        .route("/api/keys/{name}/grant", post(grant_key))
        .route("/api/keys/{name}/revoke", post(revoke_key))
        .route("/api/keys/{name}/rotate", post(rotate_key))
        .route("/api/history", get(list_history))
        .route("/api/owner/password", post(change_owner_password))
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

async fn require_session(state: &UiState, headers: &HeaderMap) -> Result<auth::Session, ApiError> {
    state.session(headers).await.ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        )
    })
}

fn require_csrf(
    state: &UiState,
    headers: &HeaderMap,
    session: &auth::Session,
) -> Result<(), ApiError> {
    if !auth::check_origin(headers, &state.origin) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid_origin",
            "invalid origin",
        ));
    }
    let provided = headers
        .get(auth::CSRF_HEADER)
        .and_then(|value| value.to_str().ok());
    if provided
        .map(|token| constant_time_eq(token, &session.csrf))
        .unwrap_or(false)
    {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid_csrf",
            "invalid CSRF token",
        ))
    }
}

async fn require_mutation(state: &UiState, headers: &HeaderMap) -> Result<(), ApiError> {
    let session = require_session(state, headers).await?;
    require_csrf(state, headers, &session)
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

async fn json_body<T: serde::de::DeserializeOwned>(request: Request) -> Result<T, ApiError> {
    let bytes = axum::body::to_bytes(request.into_body(), MAX_BODY_BYTES)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "request body too large",
            )
        })?;
    serde_json::from_slice(&bytes).map_err(|_| ApiError::validation("invalid request body"))
}

fn parse_approval(value: &str) -> Result<Approval, ApiError> {
    Approval::parse(value).ok_or_else(|| ApiError::validation("approval must be ask or auto"))
}

#[derive(serde::Deserialize)]
pub struct CreateSecretBody {
    pub name: String,
    pub description: Option<String>,
    pub folder: Option<String>,
    pub approval: Option<String>,
    pub value: Option<String>,
    pub bw_ref: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct UpdateSecretBody {
    pub description: Option<String>,
    pub folder: Option<String>,
    pub approval: Option<String>,
}

#[derive(serde::Deserialize)]
struct ListSecretsQuery {
    folder: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct KeyBody {
    pub name: String,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub folders: Vec<String>,
}

#[derive(serde::Deserialize)]
pub struct GrantBody {
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub folders: Vec<String>,
}

#[derive(serde::Deserialize)]
pub struct PasswordBody {
    pub current_password: String,
    pub new_password: String,
}

#[derive(serde::Deserialize)]
struct HistoryQuery {
    secret: Option<String>,
}

async fn list_secrets(
    State(state): State<Arc<UiState>>,
    headers: HeaderMap,
    Query(query): Query<ListSecretsQuery>,
) -> Result<Response, ApiError> {
    require_session(&state, &headers).await?;
    let app = state.app.lock().await;
    let secrets = app.vault.list_metadata(query.folder.as_deref())?;
    Ok((StatusCode::OK, Json(secrets)).into_response())
}

async fn create_secret(
    State(state): State<Arc<UiState>>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, ApiError> {
    require_mutation(&state, &headers).await?;
    let CreateSecretBody {
        name,
        description,
        folder,
        approval,
        value,
        bw_ref,
    } = json_body(request).await?;
    let approval = approval.as_deref().map(parse_approval).transpose()?;
    let source = match (value, bw_ref) {
        (Some(value), None) => SecretSourceInput::Local(Zeroizing::new(value)),
        (None, Some(bw_ref)) => SecretSourceInput::Bitwarden(bw_ref),
        _ => {
            return Err(ApiError::validation(
                "provide exactly one of value or bw_ref",
            ))
        }
    };
    let app = state.app.lock().await;
    let metadata = service::set_secret(
        &app,
        SetSecretInput {
            name,
            description,
            approval,
            folder,
            source,
        },
    )?;
    Ok((StatusCode::CREATED, Json(metadata)).into_response())
}

async fn get_secret(
    State(state): State<Arc<UiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_session(&state, &headers).await?;
    let app = state.app.lock().await;
    let metadata = app
        .vault
        .metadata(&name)?
        .ok_or_else(|| ApiError::not_found("secret not found"))?;
    Ok((StatusCode::OK, Json(metadata)).into_response())
}

async fn update_secret(
    State(state): State<Arc<UiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, ApiError> {
    require_mutation(&state, &headers).await?;
    let UpdateSecretBody {
        description,
        folder,
        approval,
    } = json_body(request).await?;
    let approval = approval.as_deref().map(parse_approval).transpose()?;
    let app = state.app.lock().await;
    let metadata = service::update_secret(&app, &name, description, folder, approval)?;
    Ok((StatusCode::OK, Json(metadata)).into_response())
}

async fn delete_secret(
    State(state): State<Arc<UiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_mutation(&state, &headers).await?;
    let app = state.app.lock().await;
    service::remove_secret(&app, &name)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn list_folders(
    State(state): State<Arc<UiState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_session(&state, &headers).await?;
    let app = state.app.lock().await;
    let folders = app.vault.folders()?;
    Ok((StatusCode::OK, Json(folders)).into_response())
}

async fn list_keys(
    State(state): State<Arc<UiState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_session(&state, &headers).await?;
    let app = state.app.lock().await;
    let keys = app.vault.key_list()?;
    Ok((StatusCode::OK, Json(keys)).into_response())
}

async fn create_key(
    State(state): State<Arc<UiState>>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, ApiError> {
    require_mutation(&state, &headers).await?;
    let KeyBody {
        name,
        secrets,
        folders,
    } = json_body(request).await?;
    let app = state.app.lock().await;
    let (key, token) = service::create_key(&app, &name, &secrets, &folders)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "key": key, "token": token })),
    )
        .into_response())
}

async fn grant_key(
    State(state): State<Arc<UiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, ApiError> {
    require_mutation(&state, &headers).await?;
    let GrantBody { secrets, folders } = json_body(request).await?;
    let app = state.app.lock().await;
    let key = service::grant_key(&app, &name, &secrets, &folders)?;
    Ok((StatusCode::OK, Json(key)).into_response())
}

async fn revoke_key(
    State(state): State<Arc<UiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, ApiError> {
    require_mutation(&state, &headers).await?;
    let GrantBody { secrets, folders } = json_body(request).await?;
    let app = state.app.lock().await;
    let key = service::revoke_key(&app, &name, &secrets, &folders)?;
    Ok((StatusCode::OK, Json(key)).into_response())
}

async fn rotate_key(
    State(state): State<Arc<UiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_mutation(&state, &headers).await?;
    let app = state.app.lock().await;
    let (key, token) = service::rotate_key(&app, &name)?;
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "key": key, "token": token })),
    )
        .into_response())
}

async fn delete_key(
    State(state): State<Arc<UiState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_mutation(&state, &headers).await?;
    let app = state.app.lock().await;
    service::delete_key(&app, &name)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn list_history(
    State(state): State<Arc<UiState>>,
    headers: HeaderMap,
    Query(query): Query<HistoryQuery>,
) -> Result<Response, ApiError> {
    require_session(&state, &headers).await?;
    let app = state.app.lock().await;
    let entries = app.vault.usage_history(query.secret.as_deref())?;
    Ok((StatusCode::OK, Json(entries)).into_response())
}

async fn change_owner_password(
    State(state): State<Arc<UiState>>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, ApiError> {
    require_mutation(&state, &headers).await?;
    let PasswordBody {
        current_password,
        new_password,
    } = json_body(request).await?;
    let app = state.app.lock().await;
    service::change_owner_password(&app, &current_password, &new_password)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn session_handler(State(state): State<Arc<UiState>>, headers: HeaderMap) -> Response {
    let Some(session) = state.session(&headers).await else {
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
    session_response(session.csrf, &settings, None)
}

#[derive(serde::Deserialize)]
struct LoginBody {
    owner_password: String,
}

async fn login_handler(
    State(state): State<Arc<UiState>>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, ApiError> {
    if !auth::check_origin(&headers, &state.origin) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid_origin",
            "invalid origin",
        ));
    }
    let LoginBody { owner_password } = json_body(request).await?;
    if owner_password.len() > MAX_OWNER_PASSWORD_BYTES {
        return Err(ApiError::validation("owner password is too long"));
    }
    let owner_password = Zeroizing::new(owner_password);
    let (settings, hash) = {
        let app = state.app.lock().await;
        let settings = app.vault.settings()?;
        let hash = app.vault.owner_password_hash()?;
        (settings, hash)
    };
    let Some(hash) = hash else {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid_password",
            "owner authentication failed",
        ));
    };
    let valid = state
        .login
        .verify_owner_password(&hash, &owner_password)
        .map_err(|retry| {
            ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                format!("too many failed attempts; try again in {retry} seconds"),
            )
        })?;
    if !valid {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid_password",
            "owner authentication failed",
        ));
    }
    let (session_id, csrf) = state.sessions.lock().await.create_session();
    Ok(session_response(csrf, &settings, Some(&session_id)))
}

fn session_response(csrf: String, settings: &Settings, session_id: Option<&str>) -> Response {
    let storage_mode = match (settings.local_enabled, settings.bitwarden_enabled) {
        (true, true) => "both",
        (false, true) => "bitwarden",
        _ => "local",
    };
    let mut response = (
        StatusCode::OK,
        Json(serde_json::json!({
            "authenticated": true,
            "csrf_token": csrf,
            "version": env!("CARGO_PKG_VERSION"),
            "storage_mode": storage_mode,
            "default_approval": settings.default_approval.as_str(),
        })),
    )
        .into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(session_id) = session_id {
        if let Ok(cookie) = HeaderValue::from_str(&cookie_header(session_id)) {
            response.headers_mut().insert(SET_COOKIE, cookie);
        }
    }
    response
}

async fn static_handler(uri: Uri) -> Response {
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
