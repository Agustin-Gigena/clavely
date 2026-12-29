use std::collections::HashMap;

use axum::http::HeaderMap;
use rand::RngCore;

pub const COOKIE_NAME: &str = "clavely_session";
pub const CSRF_HEADER: &str = "x-clavely-csrf";

#[derive(Debug, Clone)]
pub struct Session {
    pub csrf: String,
}

pub struct SessionStore {
    sessions: HashMap<String, Session>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }

    pub fn create_session(&mut self) -> (String, String) {
        let session_id = random_hex(32);
        let csrf = random_hex(32);
        self.sessions
            .insert(session_id.clone(), Session { csrf: csrf.clone() });
        (session_id, csrf)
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
    fn session_store_creates_and_removes_sessions() {
        let mut store = SessionStore::new();
        let (session_id, csrf) = store.create_session();
        assert!(!session_id.is_empty());
        assert!(!csrf.is_empty());
        assert!(store.session(&session_id).is_some());
        store.remove(&session_id);
        assert!(store.session(&session_id).is_none());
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
