use clap::{Parser, Subcommand, ValueEnum};
use std::io::{IsTerminal, Read};
use zeroize::Zeroizing;

use crate::access::{self, AccessError};
use crate::app::{self, sync_key_wraps, sync_secret_wraps, App, AppError};
use crate::approval::{self, TtyPrompter};
use crate::crypto::{owner_wrap_context, Cipher};
use crate::keystore;
use crate::providers::{self, KeyMaterial};
use crate::run::{self, StdioSink};
use crate::vault::{self, Approval, NewSecret, SecretValue, Settings, Source, Vault};

#[derive(Debug)]
pub struct CliError {
    pub code: i32,
    pub message: String,
}

impl CliError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for CliError {}

#[derive(Parser)]
#[command(name = "clavely", version, about = "Secret broker for coding agents")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new vault and store the master key
    Init {
        /// Where secrets are stored: local, bitwarden, or both
        #[arg(long, value_enum)]
        storage: Option<StorageArg>,
        /// Default approval policy for new secrets
        #[arg(long = "default-approval", value_enum)]
        default_approval: Option<ApprovalArg>,
    },
    /// Store or replace a secret
    Set {
        name: String,
        #[arg(long)]
        description: Option<String>,
        #[arg(long, value_enum)]
        approval: Option<ApprovalArg>,
        /// Store a live Bitwarden reference instead of a local value (item[/field])
        #[arg(long = "from-bw", conflicts_with = "local")]
        from_bw: Option<String>,
        /// Force local storage
        #[arg(long)]
        local: bool,
        /// Folder path for the secret (defaults to root)
        #[arg(long)]
        folder: Option<String>,
    },
    /// List secret names and descriptions
    List {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        folder: Option<String>,
    },
    /// Show owner-only usage history for secrets
    History {
        name: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Move a secret to another folder (use `/` for root)
    Move { name: String, path: String },
    /// Show folders and their direct secrets
    Folders {
        #[arg(long)]
        json: bool,
    },
    /// Change a secret's approval policy
    Approval {
        name: String,
        #[arg(value_enum)]
        policy: ApprovalArg,
    },
    /// Remove a secret
    Rm { name: String },
    /// Run a command with secrets injected as environment variables
    Run {
        #[arg(long = "with", value_delimiter = ',', required = true)]
        with: Vec<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Print the agent skill (SKILL.md) to stdout
    Skill,
    /// Update the clavely CLI from npm
    Update,
    /// Run the MCP server over stdio
    Mcp,
    /// Manage the owner password
    Owner {
        #[command(subcommand)]
        command: OwnerCommands,
    },
    /// Manage scoped API keys
    Key {
        #[command(subcommand)]
        command: KeyCommands,
    },
}

#[derive(Subcommand)]
enum KeyCommands {
    Create {
        name: String,
        #[arg(long = "secret")]
        secrets: Vec<String>,
        #[arg(long = "folder")]
        folders: Vec<String>,
    },
    List {
        #[arg(long)]
        json: bool,
    },
    Grant {
        name: String,
        #[arg(long = "secret")]
        secrets: Vec<String>,
        #[arg(long = "folder")]
        folders: Vec<String>,
    },
    Revoke {
        name: String,
        #[arg(long = "secret")]
        secrets: Vec<String>,
        #[arg(long = "folder")]
        folders: Vec<String>,
    },
    Delete {
        name: String,
    },
    Rotate {
        name: String,
    },
}

#[derive(Subcommand)]
enum OwnerCommands {
    /// Set or change the owner password
    Passwd,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum StorageArg {
    Local,
    Bitwarden,
    Both,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ApprovalArg {
    Ask,
    Auto,
}

impl From<ApprovalArg> for Approval {
    fn from(value: ApprovalArg) -> Self {
        match value {
            ApprovalArg::Ask => Approval::Ask,
            ApprovalArg::Auto => Approval::Auto,
        }
    }
}

pub fn run<I: IntoIterator<Item = String>>(args: I) -> Result<i32, CliError> {
    let cli = match Cli::try_parse_from(std::iter::once("clavely".to_string()).chain(args)) {
        Ok(cli) => cli,
        Err(err) => {
            use clap::error::ErrorKind;
            match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    print!("{err}");
                    return Ok(0);
                }
                _ => return Err(CliError::new(2, err.to_string())),
            }
        }
    };
    match cli.command {
        Commands::Init {
            storage,
            default_approval,
        } => cmd_init(storage, default_approval),
        Commands::Set {
            name,
            description,
            approval,
            from_bw,
            local,
            folder,
        } => cmd_set(&name, description, approval, from_bw, local, folder),
        Commands::List { json, folder } => cmd_list(json, folder),
        Commands::History { name, json } => cmd_history(name.as_deref(), json),
        Commands::Move { name, path } => cmd_move(&name, &path),
        Commands::Folders { json } => cmd_folders(json),
        Commands::Approval { name, policy } => cmd_approval(&name, policy.into()),
        Commands::Rm { name } => cmd_rm(&name),
        Commands::Run { with, command } => cmd_run(&with, &command),
        Commands::Skill => cmd_skill(),
        Commands::Update => cmd_update(),
        Commands::Mcp => cmd_mcp(),
        Commands::Owner { command } => match command {
            OwnerCommands::Passwd => cmd_owner_passwd(),
        },
        Commands::Key { command } => match command {
            KeyCommands::Create {
                name,
                secrets,
                folders,
            } => cmd_key_create(&name, &secrets, &folders),
            KeyCommands::List { json } => cmd_key_list(json),
            KeyCommands::Grant {
                name,
                secrets,
                folders,
            } => cmd_key_grant(&name, &secrets, &folders),
            KeyCommands::Revoke {
                name,
                secrets,
                folders,
            } => cmd_key_revoke(&name, &secrets, &folders),
            KeyCommands::Delete { name } => cmd_key_delete(&name),
            KeyCommands::Rotate { name } => cmd_key_rotate(&name),
        },
    }
}

fn cmd_update() -> Result<i32, CliError> {
    let npm = if cfg!(windows) { "npm.cmd" } else { "npm" };
    let checked = std::process::Command::new(npm)
        .args(["view", "clavely@latest", "version"])
        .env_remove("BW_SESSION")
        .env_remove(access::API_KEY_ENV)
        .output()
        .map_err(|e| CliError::new(1, format!("failed to run `{npm}`: {e}")))?;
    if !checked.status.success() {
        let detail = String::from_utf8_lossy(&checked.stderr).trim().to_string();
        let message = if detail.is_empty() {
            "failed to check latest clavely version on npm".to_string()
        } else {
            format!("failed to check latest clavely version on npm: {detail}")
        };
        return Err(CliError::new(checked.status.code().unwrap_or(1), message));
    }
    let latest = String::from_utf8_lossy(&checked.stdout).trim().to_string();
    if latest.is_empty() {
        return Err(CliError::new(1, "npm returned an empty clavely version"));
    }
    let current = env!("CARGO_PKG_VERSION");
    if latest == current {
        println!("clavely {current} is already up to date");
        return Ok(0);
    }
    let status = std::process::Command::new(npm)
        .args(["install", "-g", "--ignore-scripts", "clavely@latest"])
        .env_remove("BW_SESSION")
        .env_remove(access::API_KEY_ENV)
        .status()
        .map_err(|e| CliError::new(1, format!("failed to run `{npm}`: {e}")))?;
    if status.success() {
        println!("clavely updated to {latest}");
        Ok(0)
    } else {
        Err(CliError::new(
            status.code().unwrap_or(1),
            "npm install -g clavely@latest failed",
        ))
    }
}

fn open_app() -> Result<App, CliError> {
    let home = app::home_dir();
    let store = keystore::default_keystore(&home);
    App::open(&home, store.as_ref()).map_err(map_app_error)
}

fn open_vault() -> Result<Vault, CliError> {
    let home = app::home_dir();
    let db = app::db_path(&home);
    if !db.exists() {
        return Err(map_app_error(AppError::NotInitialized));
    }
    Vault::open(&db).map_err(map_vault_error)
}

fn map_app_error(err: AppError) -> CliError {
    let code = match &err {
        AppError::KeyStore(_)
        | AppError::Vault(_)
        | AppError::Crypto(_)
        | AppError::MissingSecretKey(_)
        | AppError::InvalidPublicKey => 5,
        _ => 2,
    };
    CliError::new(code, err.to_string())
}

fn map_vault_error(err: vault::VaultError) -> CliError {
    let code = match &err {
        vault::VaultError::InvalidName
        | vault::VaultError::InvalidFolder
        | vault::VaultError::InvalidKeyName
        | vault::VaultError::KeyNotFound(_)
        | vault::VaultError::KeyExists(_)
        | vault::VaultError::SecretNotFound(_)
        | vault::VaultError::EmptyScopes => 2,
        _ => 5,
    };
    CliError::new(code, err.to_string())
}

fn map_access_error(err: AccessError) -> CliError {
    let code = err.exit_code();
    CliError::new(code, err.to_string())
}

fn read_stdin_line() -> Result<String, CliError> {
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| CliError::new(2, e.to_string()))?;
    Ok(line.trim().to_string())
}

fn prompt_storage() -> Result<StorageArg, CliError> {
    eprintln!("How will secrets be stored? [1] local only  [2] Bitwarden only  [3] both");
    match read_stdin_line()?.as_str() {
        "1" | "local" => Ok(StorageArg::Local),
        "2" | "bitwarden" => Ok(StorageArg::Bitwarden),
        "3" | "both" => Ok(StorageArg::Both),
        other => Err(CliError::new(2, format!("invalid choice: {other}"))),
    }
}

fn prompt_approval() -> Result<ApprovalArg, CliError> {
    eprintln!("Ask for approval before a secret is used? [S] ask (recommended)  [A] auto");
    match read_stdin_line()?.to_ascii_lowercase().as_str() {
        "" | "s" | "ask" => Ok(ApprovalArg::Ask),
        "a" | "auto" => Ok(ApprovalArg::Auto),
        other => Err(CliError::new(2, format!("invalid choice: {other}"))),
    }
}

fn ensure_bitwarden_ready() -> Result<(), CliError> {
    let available = std::process::Command::new("bw")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !available {
        return Err(CliError::new(4, "Bitwarden CLI `bw` not found in PATH"));
    }
    match std::env::var("BW_SESSION") {
        Ok(session) if !session.is_empty() => Ok(()),
        _ => Err(CliError::new(
            4,
            "BW_SESSION is not set; run `bw unlock` and export BW_SESSION",
        )),
    }
}

fn cmd_init(
    storage: Option<StorageArg>,
    default_approval: Option<ApprovalArg>,
) -> Result<i32, CliError> {
    let interactive = std::io::stdin().is_terminal();
    let missing_msg = "non-interactive init requires --storage local|bitwarden|both and --default-approval ask|auto";
    let storage = match storage {
        Some(value) => value,
        None if interactive => prompt_storage()?,
        None => return Err(CliError::new(2, missing_msg)),
    };
    let default_approval = match default_approval {
        Some(value) => value,
        None if interactive => prompt_approval()?,
        None => return Err(CliError::new(2, missing_msg)),
    };
    let approval: Approval = default_approval.into();
    let settings = match storage {
        StorageArg::Local => Settings {
            local_enabled: true,
            bitwarden_enabled: false,
            default_source: Source::Local,
            default_approval: approval,
        },
        StorageArg::Bitwarden => Settings {
            local_enabled: false,
            bitwarden_enabled: true,
            default_source: Source::Bitwarden,
            default_approval: approval,
        },
        StorageArg::Both => Settings {
            local_enabled: true,
            bitwarden_enabled: true,
            default_source: Source::Local,
            default_approval: approval,
        },
    };
    if settings.bitwarden_enabled {
        ensure_bitwarden_ready()?;
    }
    let home = app::home_dir();
    let db = app::db_path(&home);
    if db.exists() {
        return Err(map_app_error(AppError::AlreadyInitialized(db)));
    }
    let owner_hash = access::new_owner_password_hash().map_err(map_access_error)?;
    let store = keystore::default_keystore(&home);
    let app = App::init(&home, store.as_ref()).map_err(map_app_error)?;
    app.vault
        .set_owner_password_hash(&owner_hash)
        .map_err(map_vault_error)?;
    app.vault
        .save_settings(&settings)
        .map_err(map_vault_error)?;
    println!("clavely initialized at {}", home.display());
    Ok(0)
}

fn read_secret_value(name: &str) -> Result<Zeroizing<String>, CliError> {
    let value = if std::io::stdin().is_terminal() {
        rpassword::prompt_password(format!("Value for {name}: "))
            .map_err(|e| CliError::new(2, e.to_string()))?
    } else {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| CliError::new(2, e.to_string()))?;
        buf
    };
    let value = Zeroizing::new(value);
    if value.is_empty() {
        return Err(CliError::new(2, "secret value must not be empty"));
    }
    if value.contains('\0') {
        return Err(CliError::new(2, "secret value must not contain NUL"));
    }
    Ok(value)
}

fn cmd_set(
    name: &str,
    description: Option<String>,
    approval: Option<ApprovalArg>,
    from_bw: Option<String>,
    local: bool,
    folder: Option<String>,
) -> Result<i32, CliError> {
    vault::validate_secret_name(name)
        .map_err(|_| CliError::new(2, format!("invalid secret name: {name}")))?;
    let app = open_app()?;
    require_owner(&app.vault)?;
    let folder = match folder {
        Some(path) => Some(
            access::normalize_folder(&path)
                .map_err(|_| CliError::new(2, "folder path is invalid"))?,
        ),
        None => None,
    };
    let settings = app.vault.settings().map_err(map_vault_error)?;
    let existing = app.vault.get(name).map_err(map_vault_error)?;
    let target_folder = folder
        .clone()
        .or_else(|| existing.as_ref().map(|s| s.folder.clone()))
        .unwrap_or_default();
    let description = description
        .or_else(|| existing.as_ref().map(|s| s.description.clone()))
        .unwrap_or_default();
    let policy: Approval = approval
        .map(Into::into)
        .or_else(|| existing.as_ref().map(|s| s.approval))
        .unwrap_or(settings.default_approval);
    let mut owner_wrap = None;
    let value = if let Some(raw_ref) = from_bw {
        if !settings.bitwarden_enabled {
            return Err(CliError::new(2, "Bitwarden is disabled for this vault"));
        }
        ensure_bitwarden_ready()?;
        let reference = format!("bw:{}", raw_ref.trim_start_matches("bw:"));
        providers::parse_bw_ref(&reference).map_err(|e| CliError::new(2, e.to_string()))?;
        SecretValue::Bitwarden(reference)
    } else if local || settings.default_source == Source::Local {
        if !settings.local_enabled {
            return Err(CliError::new(2, "local storage is disabled for this vault"));
        }
        let value = read_secret_value(name)?;
        let dek = Cipher::generate();
        let dek_bytes = dek.key_bytes();
        let blob = dek
            .encrypt(name, &value)
            .map_err(|e| CliError::new(5, e.to_string()))?;
        let wrap = app
            .cipher
            .wrap_key(&owner_wrap_context(name), &dek_bytes)
            .map_err(|e| CliError::new(5, e.to_string()))?;
        owner_wrap = Some(wrap);
        SecretValue::Local(blob)
    } else {
        return Err(CliError::new(
            2,
            "default source is Bitwarden; pass --from-bw \"item[/field]\"",
        ));
    };
    app.vault
        .upsert(&NewSecret {
            name: name.to_string(),
            description,
            approval: policy,
            value,
        })
        .map_err(map_vault_error)?;
    if let Some(folder) = folder {
        app.vault
            .set_folder(name, &folder)
            .map_err(map_vault_error)?;
    }
    if let Some(owner_wrap) = owner_wrap {
        app.vault
            .set_secret_key(name, &owner_wrap)
            .map_err(map_vault_error)?;
        sync_secret_wraps(&app.vault, &app.cipher, name, &target_folder).map_err(map_app_error)?;
    } else {
        app.vault.clear_secret_key(name).map_err(map_vault_error)?;
    }
    println!("stored {name}");
    Ok(0)
}

fn format_utc(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn cmd_history(name: Option<&str>, json: bool) -> Result<i32, CliError> {
    let app = open_app()?;
    require_owner(&app.vault)?;
    let entries = app.vault.usage_history(name).map_err(map_vault_error)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&entries).map_err(|e| CliError::new(2, e.to_string()))?
        );
    } else {
        for entry in entries {
            println!(
                "{}\t{}\t{}",
                format_utc(entry.used_at),
                entry.secret,
                entry.api_key.as_deref().unwrap_or("owner")
            );
        }
    }
    Ok(0)
}

fn cmd_list(json: bool, folder: Option<String>) -> Result<i32, CliError> {
    let vault = open_vault()?;
    let mode = access::access_auth(&vault).map_err(map_access_error)?;
    let secrets = match mode {
        access::AuthMode::Owner => vault
            .list_owner_folder(folder.as_deref())
            .map_err(map_vault_error)?,
        access::AuthMode::Key(key_id) => vault
            .list_for_key(key_id, folder.as_deref())
            .map_err(map_vault_error)?,
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&secrets).map_err(|e| CliError::new(2, e.to_string()))?
        );
    } else {
        for secret in secrets {
            if secret.description.is_empty() {
                println!("{}", secret.name);
            } else {
                println!("{}\t{}", secret.name, secret.description);
            }
        }
    }
    Ok(0)
}

fn cmd_move(name: &str, path: &str) -> Result<i32, CliError> {
    let normalized =
        access::normalize_folder(path).map_err(|_| CliError::new(2, "folder path is invalid"))?;
    let app = open_app()?;
    require_owner(&app.vault)?;
    if !app
        .vault
        .set_folder(name, &normalized)
        .map_err(map_vault_error)?
    {
        return Err(CliError::new(2, format!("no such secret: {name}")));
    }
    sync_secret_wraps(&app.vault, &app.cipher, name, &normalized).map_err(map_app_error)?;
    println!(
        "moved {name} to {}",
        if normalized.is_empty() {
            "/"
        } else {
            &normalized
        }
    );
    Ok(0)
}

fn cmd_folders(json: bool) -> Result<i32, CliError> {
    let app = open_app()?;
    require_owner(&app.vault)?;
    let folders = app.vault.folders().map_err(map_vault_error)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&folders).map_err(|e| CliError::new(2, e.to_string()))?
        );
    } else {
        for folder in folders {
            let display = if folder.folder.is_empty() {
                "/"
            } else {
                &folder.folder
            };
            println!("{}: {}", display, folder.secrets.join(", "));
        }
    }
    Ok(0)
}

fn cmd_approval(name: &str, policy: Approval) -> Result<i32, CliError> {
    let app = open_app()?;
    require_owner(&app.vault)?;
    if !app
        .vault
        .set_approval(name, policy)
        .map_err(map_vault_error)?
    {
        return Err(CliError::new(2, format!("no such secret: {name}")));
    }
    println!("updated {name}");
    Ok(0)
}

fn cmd_rm(name: &str) -> Result<i32, CliError> {
    let app = open_app()?;
    require_owner(&app.vault)?;
    if !app.vault.remove(name).map_err(map_vault_error)? {
        return Err(CliError::new(2, format!("no such secret: {name}")));
    }
    println!("removed {name}");
    Ok(0)
}

fn cmd_run(with: &[String], command: &[String]) -> Result<i32, CliError> {
    let vault = open_vault()?;
    let mode = access::access_auth(&vault).map_err(map_access_error)?;
    let cwd = std::env::current_dir().map_err(|e| CliError::new(2, e.to_string()))?;
    let project = approval::project_root(&cwd);
    let prompter = TtyPrompter;
    let mut sink = StdioSink;
    match mode {
        access::AuthMode::Owner => {
            let app = open_app()?;
            let key = KeyMaterial::Owner(&app.cipher);
            execute_run(
                &app.vault, &key, None, &prompter, &project, with, command, &mut sink,
            )
        }
        access::AuthMode::Key(key_id) => {
            if vault.schema_version().map_err(map_vault_error)? < 4 {
                return Err(CliError::new(
                    5,
                    "vault requires owner migration; run an owner command with the master key first",
                ));
            }
            let token = std::env::var(access::API_KEY_ENV)
                .map_err(|_| CliError::new(2, "invalid API key"))?;
            let seed = access::parse_api_key(&token).map_err(map_access_error)?;
            let key = KeyMaterial::Api {
                key_id,
                seed: &seed,
            };
            execute_run(
                &vault,
                &key,
                Some(key_id),
                &prompter,
                &project,
                with,
                command,
                &mut sink,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_run(
    vault: &Vault,
    key: &KeyMaterial<'_>,
    key_id: Option<i64>,
    prompter: &dyn approval::Prompter,
    project: &std::path::Path,
    with: &[String],
    command: &[String],
    sink: &mut StdioSink,
) -> Result<i32, CliError> {
    let result = run::execute(
        run::RunRequest {
            vault,
            key,
            prompter,
            project,
            argv: command,
            secret_names: with,
            stdin: std::process::Stdio::inherit(),
            key_id,
        },
        sink,
    );
    result.map_err(|e| CliError::new(e.exit_code(), e.to_string()))
}

fn require_owner(vault: &Vault) -> Result<(), CliError> {
    access::owner_auth(vault).map_err(map_access_error)
}

fn cmd_key_create(name: &str, secrets: &[String], folders: &[String]) -> Result<i32, CliError> {
    let app = open_app()?;
    require_owner(&app.vault)?;
    let generated = access::generate_api_key();
    let key_id = app
        .vault
        .key_create(
            name,
            &generated.hash,
            &generated.public_key,
            secrets,
            folders,
        )
        .map_err(map_vault_error)?;
    sync_key_wraps(&app.vault, &app.cipher, key_id, &generated.public_key)
        .map_err(map_app_error)?;
    println!("{}", generated.token);
    eprintln!("clavely: save this API key now; it will not be shown again");
    Ok(0)
}

fn cmd_key_list(json: bool) -> Result<i32, CliError> {
    let app = open_app()?;
    require_owner(&app.vault)?;
    let keys = app.vault.key_list().map_err(map_vault_error)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&keys).map_err(|e| CliError::new(2, e.to_string()))?
        );
    } else {
        for key in keys {
            let secrets = if key.secrets.is_empty() {
                "-".to_string()
            } else {
                key.secrets.join(",")
            };
            let folders = if key.folders.is_empty() {
                "-".to_string()
            } else {
                key.folders
                    .iter()
                    .map(|folder| {
                        if folder.is_empty() {
                            "/".to_string()
                        } else {
                            folder.clone()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            };
            println!("{}\tsecrets={}\tfolders={}", key.name, secrets, folders);
        }
    }
    Ok(0)
}

fn key_public_key_for_sync(name: &str, public_key: Option<Vec<u8>>) -> Result<[u8; 32], CliError> {
    match public_key {
        Some(bytes) => bytes.try_into().map_err(|_| {
            CliError::new(5, format!("invalid public key stored for API key: {name}"))
        }),
        None => Err(CliError::new(
            5,
            format!("API key {name} has no capability public key; run `clavely key rotate {name}` first"),
        )),
    }
}

fn cmd_key_grant(name: &str, secrets: &[String], folders: &[String]) -> Result<i32, CliError> {
    let app = open_app()?;
    require_owner(&app.vault)?;
    let (key_id, public_key) = app
        .vault
        .key_id_and_public_key(name)
        .map_err(map_vault_error)?;
    let public_key = key_public_key_for_sync(name, public_key)?;
    app.vault
        .key_grant(name, secrets, folders)
        .map_err(map_vault_error)?;
    sync_key_wraps(&app.vault, &app.cipher, key_id, &public_key).map_err(map_app_error)?;
    println!("updated {name}");
    Ok(0)
}

fn cmd_key_revoke(name: &str, secrets: &[String], folders: &[String]) -> Result<i32, CliError> {
    let app = open_app()?;
    require_owner(&app.vault)?;
    let (key_id, public_key) = app
        .vault
        .key_id_and_public_key(name)
        .map_err(map_vault_error)?;
    app.vault
        .key_revoke(name, secrets, folders)
        .map_err(map_vault_error)?;
    if let Some(public_key) = public_key {
        let public_key: [u8; 32] = public_key.try_into().map_err(|_| {
            CliError::new(5, format!("invalid public key stored for API key: {name}"))
        })?;
        sync_key_wraps(&app.vault, &app.cipher, key_id, &public_key).map_err(map_app_error)?;
    } else {
        app.vault
            .delete_key_wraps_for_key(key_id)
            .map_err(map_vault_error)?;
    }
    println!("updated {name}");
    Ok(0)
}

fn cmd_key_delete(name: &str) -> Result<i32, CliError> {
    let app = open_app()?;
    require_owner(&app.vault)?;
    if !app.vault.key_delete(name).map_err(map_vault_error)? {
        return Err(CliError::new(2, format!("no such key: {name}")));
    }
    println!("deleted {name}");
    Ok(0)
}

fn cmd_key_rotate(name: &str) -> Result<i32, CliError> {
    let app = open_app()?;
    require_owner(&app.vault)?;
    let generated = access::generate_api_key();
    let key_id = app
        .vault
        .key_rotate(name, &generated.hash, &generated.public_key)
        .map_err(map_vault_error)?;
    sync_key_wraps(&app.vault, &app.cipher, key_id, &generated.public_key)
        .map_err(map_app_error)?;
    println!("{}", generated.token);
    eprintln!("clavely: save this API key now; it will not be shown again");
    Ok(0)
}

fn cmd_owner_passwd() -> Result<i32, CliError> {
    let app = open_app()?;
    access::change_owner_password(&app.vault).map_err(map_access_error)?;
    println!("owner password updated");
    Ok(0)
}

fn cmd_skill() -> Result<i32, CliError> {
    print!("{}", crate::skill::SKILL_MD);
    Ok(0)
}

fn cmd_mcp() -> Result<i32, CliError> {
    crate::mcp::serve().map_err(|e| CliError::new(e.exit_code(), e.to_string()))?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::format_utc;

    #[test]
    fn formats_epoch_as_utc() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(1_700_000_000), "2023-11-14T22:13:20Z");
    }
}
