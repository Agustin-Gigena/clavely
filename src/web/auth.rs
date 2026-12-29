use std::collections::HashMap;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use rand::RngCore;

pub const COOKIE_NAME: &str = "clavely_session";
pub const CSRF_HEADER: &str = "x-clavely-csrf";

#[derive(Debug, Clone)]
pub struct Session {
    pub csrf: String,
}

#[derive(Debug)]
struct Bootstrap {
    token: String,
    expires_at: Instant,
}

pub struct SessionStore {
    bootstrap: Option<Bootstrap>,
    sessions: HashMap<String, Session>,
    bootstrap_ttl: Duration,
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            bootstrap: None,
            sessions: HashMap::new(),
            bootstrap_ttl: Duration::from_secs(60),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_bootstrap_ttl(ttl: Duration) -> Self {
        let mut store = Self::new();
        store.bootstrap_ttl = ttl;
        store
    }

    pub fn issue_bootstrap(&mut self) -> String {
        let token = random_hex(32);
        self.bootstrap = Some(Bootstrap {
            token: token.clone(),
            expires_at: Instant::now() + self.bootstrap_ttl,
        });
        token
    }

    pub fn exchange(&mut self, token: &str) -> Option<(String, String)> {
        let valid = self
            .bootstrap
            .as_ref()
            .map(|b| b.token == token && Instant::now() < b.expires_at)
            .unwrap_or(false);
        if !valid {
            return None;
        }
        self.bootstrap = None;
        let session_id = random_hex(32);
        let csrf = random_hex(32);
        self.sessions
            .insert(session_id.clone(), Session { csrf: csrf.clone() });
        Some((session_id, csrf))
    }

    pub fn session(&self, id: &str) -> Option<&Session> {
        self.sessions.get(id)
    }

    pub fn remove(&mut self, id: &str) {
        self.sessions.remove(id);
    }
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn cookie_header(session_id: &str) -> String {
    format!("{COOKIE_NAME}={session_id}; HttpOnly; SameSite=Strict; Path=/")
}

pub fn session_id(headers: &HeaderMap) -> Option<String> {
    let cookie = headers.get("cookie")?.to_str().ok()?;
    for part in cookie.split(';') {
        let mut pieces = part.trim().splitn(2, '=');
        let name = pieces.next()?.trim();
        let value = pieces.next()?.trim();
        if name == COOKIE_NAME && !value.is_empty() {
            return Some(value.to_string());
        }
    }
    None
}

pub fn check_host(headers: &HeaderMap, expected_host: &str) -> bool {
    headers
        .get("host")
        .and_then(|value| value.to_str().ok())
        .map(|value| value == expected_host)
        .unwrap_or(false)
}

pub fn check_origin(headers: &HeaderMap, expected_origin: &str) -> bool {
    headers
        .get("origin")
        .and_then(|value| value.to_str().ok())
        .map(|value| value == expected_origin)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    #[test]
    fn bootstrap_is_single_use_and_yields_cookie_and_csrf() {
        let mut store = SessionStore::new();
        let token = store.issue_bootstrap();
        assert!(store.exchange(&token).is_some());
        assert!(store.exchange(&token).is_none());
    }

    #[test]
    fn expired_bootstrap_is_rejected() {
        let mut store = SessionStore::with_bootstrap_ttl(Duration::from_millis(0));
        let token = store.issue_bootstrap();
        assert!(store.exchange(&token).is_none());
    }

    #[test]
    fn cookie_is_http_only_same_site_strict_and_path_root() {
        let cookie = cookie_header("abc");
        assert!(cookie.contains("clavely_session=abc"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains("Path=/"));
    }

    #[test]
    fn host_and_origin_must_match_loopback_origin() {
        let mut host = HeaderMap::new();
        host.insert("host", "127.0.0.1:8787".parse().unwrap());
        assert!(check_host(&host, "127.0.0.1:8787"));
        assert!(!check_host(&host, "127.0.0.1:8788"));

        let mut origin = HeaderMap::new();
        origin.insert("origin", "http://127.0.0.1:8787".parse().unwrap());
        assert!(check_origin(&origin, "http://127.0.0.1:8787"));
        assert!(!check_origin(&origin, "http://evil.example"));
    }
}
