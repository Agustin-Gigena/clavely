pub mod auth;
pub mod embed;
pub mod routes;

use std::process::Command;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::Mutex;

use crate::app::App;
use auth::SessionStore;
pub use routes::router;

pub struct UiState {
    pub app: Mutex<App>,
    pub sessions: Mutex<SessionStore>,
    pub origin: String,
    pub host: String,
}

impl UiState {
    pub fn new(app: App, port: u16) -> Arc<Self> {
        Arc::new(Self {
            app: Mutex::new(app),
            sessions: Mutex::new(SessionStore::new()),
            origin: format!("http://127.0.0.1:{port}"),
            host: format!("127.0.0.1:{port}"),
        })
    }
}

pub async fn serve(app: App, port: u16, no_open: bool) -> Result<(), String> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .map_err(|e| format!("failed to bind 127.0.0.1:{port}: {e}"))?;
    let actual_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let state = UiState::new(app, actual_port);
    let bootstrap = state.sessions.lock().await.issue_bootstrap();
    let url = format!("{}?bootstrap={}", state.origin, bootstrap);
    println!("clavely ui: listening on {url}");
    if !no_open {
        let _ = open_browser(&url);
    }
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| e.to_string())
}

fn open_browser(url: &str) -> std::io::Result<()> {
    let status = if cfg!(target_os = "macos") {
        Command::new("open")
            .arg(url)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?
    } else if cfg!(target_os = "windows") {
        Command::new("cmd")
            .args(["/C", "start", "", url])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?
    } else {
        Command::new("xdg-open")
            .arg(url)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?
    };
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(
            "browser launcher exited with failure",
        ))
    }
}
