pub mod auth;
pub mod embed;
pub mod routes;

use std::process::{Command, Stdio};
use std::sync::Arc;

use axum::http::HeaderMap;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use crate::app::App;
use auth::{LoginLimiter, Session, SessionStore};
pub use routes::router;

pub struct UiState {
    pub app: Mutex<App>,
    pub sessions: Mutex<SessionStore>,
    pub login: LoginLimiter,
    pub origin: String,
    pub host: String,
}

impl UiState {
    pub fn new(app: App, port: u16) -> Arc<Self> {
        Arc::new(Self {
            app: Mutex::new(app),
            sessions: Mutex::new(SessionStore::new()),
            login: LoginLimiter::new(),
            origin: format!("http://127.0.0.1:{port}"),
            host: format!("127.0.0.1:{port}"),
        })
    }

    pub async fn session(&self, headers: &HeaderMap) -> Option<Session> {
        let id = auth::session_id(headers)?;
        self.sessions.lock().await.session(&id).cloned()
    }
}

pub async fn serve(app: App, port: u16, no_open: bool) -> Result<(), String> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .map_err(|e| format!("failed to bind 127.0.0.1:{port}: {e}"))?;
    let actual_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let state = UiState::new(app, actual_port);
    let url = state.origin.clone();
    let launched = !no_open && launch_browser(browser_command(&url), &url);
    println!("{}", startup_message(&state.origin, launched));
    if !no_open && !launched {
        eprintln!("clavely ui: browser launcher unavailable; open the URL above");
    }
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| e.to_string())
}

fn browser_command(url: &str) -> Command {
    let mut command = if cfg!(target_os = "macos") {
        let mut command = Command::new("/usr/bin/open");
        command.arg(url);
        command
    } else if cfg!(target_os = "windows") {
        let mut command = Command::new(r"C:\Windows\System32\cmd.exe");
        command.args(["/C", "start", "", url]);
        command
    } else {
        let mut command = Command::new("/usr/bin/xdg-open");
        command.arg(url);
        command
    };
    command
        .env_remove("BW_SESSION")
        .env_remove("CLAVELY_API_KEY")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn launch_browser(mut command: Command, url: &str) -> bool {
    let Ok(mut child) = command.spawn() else {
        return false;
    };
    let url = url.to_string();
    std::thread::spawn(move || {
        if !matches!(child.wait(), Ok(status) if status.success()) {
            println!("clavely ui: browser launcher failed; open {url}");
        }
    });
    true
}

fn startup_message(origin: &str, browser_launched: bool) -> String {
    if browser_launched {
        format!("clavely ui: listening on {origin} (browser launched; press Ctrl-C to stop)")
    } else {
        format!("clavely ui: listening on {origin}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn startup_message_contains_only_the_loopback_origin() {
        let origin = "http://127.0.0.1:8787";
        let launched = startup_message(origin, true);
        assert!(launched.contains(origin));
        assert!(!launched.contains("bootstrap"));
        let printed = startup_message(origin, false);
        assert_eq!(printed, "clavely ui: listening on http://127.0.0.1:8787");
    }

    #[test]
    fn browser_launch_reports_spawn_failure() {
        let command = Command::new("/nonexistent/clavely-browser-launcher");
        assert!(!launch_browser(command, "http://127.0.0.1:8787"));
    }

    #[test]
    fn browser_command_uses_absolute_launcher_and_strips_secrets() {
        let command = browser_command("http://127.0.0.1:8787");
        assert!(std::path::Path::new(command.get_program()).is_absolute());
        let envs: Vec<_> = command
            .get_envs()
            .map(|(key, value)| (key.to_string_lossy().to_string(), value.is_none()))
            .collect();
        assert!(envs.contains(&("BW_SESSION".to_string(), true)));
        assert!(envs.contains(&("CLAVELY_API_KEY".to_string(), true)));
    }

    #[cfg(unix)]
    #[test]
    fn browser_launch_does_not_block_on_child() {
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 2"]);
        let started = Instant::now();
        assert!(launch_browser(command, "http://127.0.0.1:8787"));
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
