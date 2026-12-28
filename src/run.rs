use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::access;
use crate::approval::{self, ApprovalError, Prompter, SecretApproval};
use crate::providers::{self, KeyMaterial, ResolveError};
use crate::redact::Redactor;
use crate::vault::{Approval, Vault};

#[derive(Debug, Error)]
pub enum RunError {
    #[error("{0}")]
    Usage(String),
    #[error("denied by user or no terminal available")]
    Denied,
    #[error("secret resolution failed: {0}")]
    Resolve(String),
    #[error("vault error: {0}")]
    Vault(String),
    #[error("failed to run command: {0}")]
    Io(String),
}

impl RunError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) | Self::Io(_) => 2,
            Self::Denied => 3,
            Self::Resolve(_) => 4,
            Self::Vault(_) => 5,
        }
    }
}

pub trait Sink {
    fn stdout(&mut self, data: &[u8]);
    fn stderr(&mut self, data: &[u8]);
}

pub struct StdioSink;

impl Sink for StdioSink {
    fn stdout(&mut self, data: &[u8]) {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(data);
        let _ = out.flush();
    }

    fn stderr(&mut self, data: &[u8]) {
        let mut err = std::io::stderr().lock();
        let _ = err.write_all(data);
        let _ = err.flush();
    }
}

#[derive(Default)]
pub struct CaptureSink {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Sink for CaptureSink {
    fn stdout(&mut self, data: &[u8]) {
        self.stdout.extend_from_slice(data);
    }

    fn stderr(&mut self, data: &[u8]) {
        self.stderr.extend_from_slice(data);
    }
}

pub struct RunRequest<'a> {
    pub vault: &'a Vault,
    pub key: &'a KeyMaterial<'a>,
    pub prompter: &'a dyn Prompter,
    pub project: &'a Path,
    pub argv: &'a [String],
    pub secret_names: &'a [String],
    pub stdin: Stdio,
    pub key_id: Option<i64>,
}

pub fn execute(req: RunRequest<'_>, sink: &mut dyn Sink) -> Result<i32, RunError> {
    if req.argv.is_empty() {
        return Err(RunError::Usage("empty command".into()));
    }
    let mut names: Vec<String> = Vec::new();
    for name in req.secret_names {
        if !names.iter().any(|n| n == name) {
            names.push(name.clone());
        }
    }
    if names.is_empty() {
        return Err(RunError::Usage("no secrets requested".into()));
    }

    struct Pending {
        name: String,
        description: String,
        approval: Approval,
        value: Zeroizing<String>,
    }

    let mut records = Vec::with_capacity(names.len());
    for name in &names {
        let record = req
            .vault
            .get(name)
            .map_err(|e| RunError::Vault(e.to_string()))?
            .ok_or_else(|| RunError::Usage(format!("unknown secret: {name}")))?;
        if let Some(key_id) = req.key_id {
            let allowed = req
                .vault
                .key_allows(key_id, &record.name, &record.folder)
                .map_err(|e| RunError::Vault(e.to_string()))?;
            if !allowed {
                return Err(RunError::Usage(format!("unknown secret: {name}")));
            }
        }
        records.push(record);
    }
    let mut pending: Vec<Pending> = Vec::with_capacity(records.len());
    for record in records {
        if matches!(req.key, providers::KeyMaterial::Api { .. })
            && matches!(record.value, crate::vault::SecretValue::Bitwarden(_))
        {
            return Err(RunError::Vault(
                "Bitwarden secrets require owner authentication".into(),
            ));
        }
        let value =
            providers::resolve_secret(req.vault, req.key, &record).map_err(|e| match e {
                ResolveError::Decrypt(_) => RunError::Vault("decryption failed".into()),
                ResolveError::Bitwarden(err) => RunError::Resolve(err.to_string()),
                ResolveError::KeyUnavailable(message) => RunError::Vault(message),
                ResolveError::Vault(message) => RunError::Vault(message),
            })?;
        pending.push(Pending {
            name: record.name,
            description: record.description,
            approval: record.approval,
            value,
        });
    }

    let approvals: Vec<SecretApproval> = pending
        .iter()
        .map(|p| SecretApproval {
            name: p.name.clone(),
            description: p.description.clone(),
            approval: p.approval,
        })
        .collect();
    match approval::check_and_prompt(req.vault, req.prompter, req.project, req.argv, &approvals) {
        Ok(()) => {}
        Err(ApprovalError::Denied) => return Err(RunError::Denied),
        Err(ApprovalError::Vault(e)) => return Err(RunError::Vault(e.to_string())),
    }

    let used_names: Vec<String> = pending.iter().map(|p| p.name.clone()).collect();
    req.vault
        .record_usage(&used_names, req.key_id)
        .map_err(|e| RunError::Vault(e.to_string()))?;

    let redact_values: Vec<(String, String)> = pending
        .iter()
        .map(|p| (p.name.clone(), p.value.as_str().to_string()))
        .collect();

    let mut cmd = Command::new(&req.argv[0]);
    cmd.args(&req.argv[1..])
        .stdin(req.stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.env_remove(access::API_KEY_ENV);
    cmd.env_remove("BW_SESSION");
    for p in &pending {
        cmd.env(&p.name, p.value.as_str());
    }
    let mut child = cmd.spawn().map_err(|e| RunError::Io(e.to_string()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| RunError::Io("missing stdout pipe".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| RunError::Io("missing stderr pipe".into()))?;

    let (tx, rx) = mpsc::channel::<(bool, Vec<u8>)>();
    let out_handle = spawn_reader(stdout, false, redact_values.clone(), tx.clone());
    let err_handle = spawn_reader(stderr, true, redact_values.clone(), tx.clone());
    drop(tx);

    for (is_err, data) in rx {
        if is_err {
            sink.stderr(&data);
        } else {
            sink.stdout(&data);
        }
    }
    let _ = out_handle.join();
    let _ = err_handle.join();
    for (_, mut value) in redact_values {
        value.zeroize();
    }

    let status = child.wait().map_err(|e| RunError::Io(e.to_string()))?;
    Ok(exit_code_of(status))
}

fn spawn_reader<R: Read + Send + 'static>(
    mut reader: R,
    is_stderr: bool,
    values: Vec<(String, String)>,
    tx: mpsc::Sender<(bool, Vec<u8>)>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut redactor = Redactor::new(&values);
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let data = redactor.push(&buf[..n]);
                    if !data.is_empty() && tx.send((is_stderr, data)).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let tail = redactor.finish();
        if !tail.is_empty() {
            let _ = tx.send((is_stderr, tail));
        }
        for (_, value) in values {
            let mut value = value;
            value.zeroize();
        }
    })
}

fn exit_code_of(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    1
}
