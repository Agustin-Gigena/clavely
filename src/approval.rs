use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

use crate::vault::{Approval, Vault, VaultError};

#[derive(Debug, Error)]
pub enum ApprovalError {
    #[error("denied by user or no terminal available")]
    Denied,
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Once,
    Remember,
    Deny,
}

pub trait Prompter {
    /// Returns None when no terminal is available or input could not be read.
    fn ask(&self, prompt: &str) -> Option<Decision>;
}

pub struct TtyPrompter;

impl Prompter for TtyPrompter {
    fn ask(&self, prompt: &str) -> Option<Decision> {
        #[cfg(feature = "test-keyring")]
        if std::env::var_os("CLAVELY_TEST_NO_TTY").is_some() {
            return None;
        }
        let line = read_tty_line(prompt).ok()??;
        match line.trim().to_ascii_lowercase().as_str() {
            "o" | "once" => Some(Decision::Once),
            "r" | "remember" => Some(Decision::Remember),
            _ => Some(Decision::Deny),
        }
    }
}

#[cfg(unix)]
fn read_tty_line(prompt: &str) -> std::io::Result<Option<String>> {
    use std::fs::OpenOptions;
    let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    let mut line = String::new();
    let n = BufReader::new(&tty).read_line(&mut line)?;
    if n == 0 {
        Ok(None)
    } else {
        Ok(Some(line))
    }
}

#[cfg(windows)]
fn read_tty_line(prompt: &str) -> std::io::Result<Option<String>> {
    use std::fs::OpenOptions;
    let mut out = OpenOptions::new().write(true).open("CONOUT$")?;
    out.write_all(prompt.as_bytes())?;
    out.flush()?;
    let inp = OpenOptions::new().read(true).open("CONIN$")?;
    let mut line = String::new();
    let n = BufReader::new(inp).read_line(&mut line)?;
    if n == 0 {
        Ok(None)
    } else {
        Ok(Some(line))
    }
}

#[cfg(not(any(unix, windows)))]
fn read_tty_line(_prompt: &str) -> std::io::Result<Option<String>> {
    Ok(None)
}

pub struct SecretApproval {
    pub name: String,
    pub description: String,
    pub approval: Approval,
}

pub fn project_root(start: &Path) -> PathBuf {
    let canonical = start.canonicalize().unwrap_or_else(|_| start.to_path_buf());
    let mut current = canonical.as_path();
    loop {
        if current.join(".git").exists() {
            return current.to_path_buf();
        }
        match current.parent() {
            Some(parent) => current = parent,
            None => return canonical,
        }
    }
}

fn shell_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    if arg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b))
    {
        return arg.to_string();
    }
    format!("'{}'", arg.replace('\'', "'\\''"))
}

pub fn command_display(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| shell_quote(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn escape_display(input: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

pub fn command_fingerprint(project: &Path, argv: &[String]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let project = project.to_string_lossy();
    hasher.update((project.len() as u64).to_be_bytes());
    hasher.update(project.as_bytes());
    for arg in argv {
        hasher.update((arg.len() as u64).to_be_bytes());
        hasher.update(arg.as_bytes());
    }
    hasher.finalize().into()
}

pub fn check_and_prompt(
    vault: &Vault,
    prompter: &dyn Prompter,
    project: &Path,
    argv: &[String],
    secrets: &[SecretApproval],
) -> Result<(), ApprovalError> {
    let project_str = project.to_string_lossy().to_string();
    let hash = command_fingerprint(project, argv);
    let command = command_display(argv);
    let mut pending: Vec<&SecretApproval> = Vec::new();
    for secret in secrets {
        if secret.approval == Approval::Auto {
            continue;
        }
        if vault.has_grant(&project_str, &secret.name, &hash)? {
            continue;
        }
        pending.push(secret);
    }
    if pending.is_empty() {
        return Ok(());
    }
    let mut prompt = String::new();
    prompt.push_str("clavely: the agent wants to use these secrets:\n");
    for secret in &pending {
        if secret.description.is_empty() {
            prompt.push_str(&format!("  - {}\n", secret.name));
        } else {
            prompt.push_str(&format!(
                "  - {} - {}\n",
                secret.name,
                escape_display(&secret.description)
            ));
        }
    }
    prompt.push_str(&format!("  project: {}\n", escape_display(&project_str)));
    prompt.push_str(&format!("  command: {}\n", escape_display(&command)));
    prompt.push_str("Allow? [o] once / [r] remember this command for this project / [n] deny: ");
    match prompter.ask(&prompt) {
        Some(Decision::Once) => Ok(()),
        Some(Decision::Remember) => {
            for secret in pending {
                vault.add_grant(&project_str, &secret.name, &hash)?;
            }
            Ok(())
        }
        _ => Err(ApprovalError::Denied),
    }
}
