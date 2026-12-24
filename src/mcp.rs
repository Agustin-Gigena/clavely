use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::{
    schemars, tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler, ServiceExt,
};
use serde::Deserialize;

use crate::app::{self, App, AppError};
use crate::approval::{self, TtyPrompter};
use crate::keystore;
use crate::run::{self, CaptureSink};
use crate::vault::Vault;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RunCommandParams {
    /// Shell command to run with the secrets injected as environment variables.
    command: String,
    /// Names of secrets to inject (names as returned by list_secrets).
    secrets: Vec<String>,
}

#[derive(Clone)]
pub struct ClavelyServer;

#[tool_router]
impl ClavelyServer {
    #[tool(
        description = "List stored secret names and descriptions. Secret values are never returned."
    )]
    fn list_secrets(&self) -> Result<CallToolResult, McpError> {
        match list_secrets_impl() {
            Ok(json) => Ok(CallToolResult::success(vec![ContentBlock::text(json)])),
            Err(message) => Ok(CallToolResult::error(vec![ContentBlock::text(message)])),
        }
    }

    #[tool(
        description = "Run a shell command with the given secrets injected as environment variables. Output is redacted."
    )]
    fn run_command(
        &self,
        Parameters(params): Parameters<RunCommandParams>,
    ) -> Result<CallToolResult, McpError> {
        match run_command_impl(&params.command, &params.secrets) {
            Ok(json) => Ok(CallToolResult::success(vec![ContentBlock::text(json)])),
            Err(message) => Ok(CallToolResult::error(vec![ContentBlock::text(message)])),
        }
    }
}

#[tool_handler(
    name = "clavely",
    instructions = "Secret broker: list secret names and run commands with secrets injected."
)]
impl ServerHandler for ClavelyServer {}

fn list_secrets_impl() -> Result<String, String> {
    let home = app::home_dir();
    let db = app::db_path(&home);
    if !db.exists() {
        return Err(format!("clavely: {}", AppError::NotInitialized));
    }
    let vault = Vault::open(&db).map_err(|e| format!("clavely: {e}"))?;
    let secrets = vault.list().map_err(|e| format!("clavely: {e}"))?;
    serde_json::to_string(&secrets).map_err(|e| format!("clavely: {e}"))
}

fn run_command_impl(command: &str, secrets: &[String]) -> Result<String, String> {
    let home = app::home_dir();
    let store = keystore::default_keystore(&home);
    let app = App::open(&home, store.as_ref()).map_err(|e| format!("clavely: {e}"))?;
    let cwd = std::env::current_dir().map_err(|e| format!("clavely: {e}"))?;
    let project = approval::project_root(&cwd);
    let prompter = TtyPrompter;
    let argv = shell_argv(command);
    let mut sink = CaptureSink::default();
    let exit_code = run::execute(
        run::RunRequest {
            vault: &app.vault,
            cipher: &app.cipher,
            prompter: &prompter,
            project: &project,
            argv: &argv,
            secret_names: secrets,
            stdin: std::process::Stdio::null(),
            key_id: None,
        },
        &mut sink,
    )
    .map_err(|e| format!("clavely: {e}"))?;

    let payload = serde_json::json!({
        "stdout": String::from_utf8_lossy(&sink.stdout),
        "stderr": String::from_utf8_lossy(&sink.stderr),
        "exit_code": exit_code,
    });
    serde_json::to_string(&payload).map_err(|e| format!("clavely: {e}"))
}

#[cfg(unix)]
fn shell_argv(command: &str) -> Vec<String> {
    vec!["sh".to_string(), "-c".to_string(), command.to_string()]
}

#[cfg(windows)]
fn shell_argv(command: &str) -> Vec<String> {
    vec!["cmd".to_string(), "/C".to_string(), command.to_string()]
}

#[cfg(not(any(unix, windows)))]
fn shell_argv(command: &str) -> Vec<String> {
    vec!["sh".to_string(), "-c".to_string(), command.to_string()]
}

pub fn serve() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let service = ClavelyServer.serve(rmcp::transport::stdio()).await?;
        service.waiting().await?;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
}
