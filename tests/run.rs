#![cfg(unix)]

use clavely::access::generate_api_key;
use clavely::app::sync_key_wraps;
use clavely::approval::{Decision, Prompter};
use clavely::crypto::{owner_wrap_context, Cipher};
use clavely::providers::KeyMaterial;
use clavely::run::{execute, CaptureSink, RunError, RunRequest, Sink};
use clavely::vault::{Approval, NewSecret, SecretValue, Vault};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};

struct FakePrompter {
    decision: Option<Decision>,
    calls: AtomicUsize,
}

impl FakePrompter {
    fn new(decision: Option<Decision>) -> Self {
        Self {
            decision,
            calls: AtomicUsize::new(0),
        }
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Prompter for FakePrompter {
    fn ask(&self, _prompt: &str) -> Option<Decision> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.decision
    }
}

fn add_local_secret(
    vault: &Vault,
    master: &Cipher,
    name: &str,
    description: &str,
    approval: Approval,
    value: &str,
) {
    let dek = Cipher::generate();
    let blob = dek.encrypt(name, value).unwrap();
    let owner_wrap = master
        .wrap_key(&owner_wrap_context(name), &dek.key_bytes())
        .unwrap();
    vault
        .upsert(&NewSecret {
            name: name.into(),
            description: description.into(),
            approval,
            value: SecretValue::Local(blob),
        })
        .unwrap();
    vault.set_secret_key(name, &owner_wrap).unwrap();
}

fn setup(approval: Approval) -> (Vault, Cipher, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::open_in_memory().unwrap();
    let cipher = Cipher::generate();
    add_local_secret(&vault, &cipher, "API_KEY", "demo", approval, "s3cr3t-value");
    (vault, cipher, dir)
}

fn run(
    vault: &Vault,
    cipher: &Cipher,
    project: &Path,
    prompter: &dyn Prompter,
    argv: &[&str],
    names: &[&str],
) -> (Result<i32, RunError>, CaptureSink) {
    let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
    let key = KeyMaterial::Owner(cipher);
    let mut sink = CaptureSink::default();
    let result = execute(
        RunRequest {
            vault,
            key: &key,
            prompter,
            project,
            argv: &argv,
            secret_names: &names,
            stdin: Stdio::null(),
            key_id: None,
        },
        &mut sink,
    );
    (result, sink)
}

#[test]
fn injects_secret_and_redacts_stdout() {
    let (vault, cipher, dir) = setup(Approval::Auto);
    let prompter = FakePrompter::new(None);
    let (result, sink) = run(
        &vault,
        &cipher,
        dir.path(),
        &prompter,
        &["sh", "-c", "printf %s \"$API_KEY\""],
        &["API_KEY"],
    );
    assert_eq!(result.unwrap(), 0);
    assert_eq!(
        String::from_utf8(sink.stdout).unwrap(),
        "[redacted:API_KEY]"
    );
    assert!(sink.stderr.is_empty());
    assert_eq!(prompter.calls(), 0);
}

#[test]
fn redacts_stderr_and_propagates_exit_code() {
    let (vault, cipher, dir) = setup(Approval::Auto);
    let prompter = FakePrompter::new(None);
    let (result, sink) = run(
        &vault,
        &cipher,
        dir.path(),
        &prompter,
        &["sh", "-c", "printf 'err %s' \"$API_KEY\" >&2; exit 7"],
        &["API_KEY"],
    );
    assert_eq!(result.unwrap(), 7);
    assert_eq!(
        String::from_utf8(sink.stderr).unwrap(),
        "err [redacted:API_KEY]"
    );
}

#[test]
fn redacts_large_streamed_output() {
    let (vault, cipher, dir) = setup(Approval::Auto);
    let prompter = FakePrompter::new(None);
    let (result, sink) = run(
        &vault,
        &cipher,
        dir.path(),
        &prompter,
        &[
            "sh",
            "-c",
            "i=0; while [ $i -lt 500 ]; do printf '%s\\n' \"$API_KEY\"; i=$((i+1)); done",
        ],
        &["API_KEY"],
    );
    assert_eq!(result.unwrap(), 0);
    let text = String::from_utf8(sink.stdout).unwrap();
    assert!(!text.contains("s3cr3t-value"));
    assert_eq!(text.matches("[redacted:API_KEY]").count(), 500);
}

#[test]
fn unknown_secret_and_empty_requests_are_usage_errors() {
    let (vault, cipher, dir) = setup(Approval::Auto);
    let prompter = FakePrompter::new(None);
    let (result, _) = run(
        &vault,
        &cipher,
        dir.path(),
        &prompter,
        &["sh", "-c", "true"],
        &["NOPE"],
    );
    let err = result.unwrap_err();
    assert!(matches!(err, RunError::Usage(_)));
    assert_eq!(err.exit_code(), 2);
    assert!(err.to_string().contains("NOPE"));

    let (result, _) = run(
        &vault,
        &cipher,
        dir.path(),
        &prompter,
        &["sh", "-c", "true"],
        &[],
    );
    assert!(matches!(result, Err(RunError::Usage(_))));

    let (result, _) = run(&vault, &cipher, dir.path(), &prompter, &[], &["API_KEY"]);
    assert!(matches!(result, Err(RunError::Usage(_))));
}

#[test]
fn duplicate_secret_names_are_deduplicated() {
    let (vault, cipher, dir) = setup(Approval::Auto);
    let prompter = FakePrompter::new(None);
    let (result, sink) = run(
        &vault,
        &cipher,
        dir.path(),
        &prompter,
        &["sh", "-c", "printf %s \"$API_KEY\""],
        &["API_KEY", "API_KEY"],
    );
    assert_eq!(result.unwrap(), 0);
    assert_eq!(
        String::from_utf8(sink.stdout).unwrap(),
        "[redacted:API_KEY]"
    );
}

#[test]
fn denied_approval_does_not_execute_command() {
    let (vault, cipher, dir) = setup(Approval::Ask);
    let marker = dir.path().join("marker");
    let command = format!("touch '{}'", marker.display());
    let prompter = FakePrompter::new(None);
    let (result, sink) = run(
        &vault,
        &cipher,
        dir.path(),
        &prompter,
        &["sh", "-c", command.as_str()],
        &["API_KEY"],
    );
    let err = result.unwrap_err();
    assert!(matches!(err, RunError::Denied));
    assert_eq!(err.exit_code(), 3);
    assert!(!marker.exists());
    assert!(sink.stdout.is_empty());
    assert_eq!(prompter.calls(), 1);
}

#[test]
fn remember_grant_skips_prompt_for_same_command_only() {
    let (vault, cipher, dir) = setup(Approval::Ask);
    let prompter = FakePrompter::new(Some(Decision::Remember));
    let (result, _) = run(
        &vault,
        &cipher,
        dir.path(),
        &prompter,
        &["sh", "-c", "printf %s \"$API_KEY\""],
        &["API_KEY"],
    );
    assert_eq!(result.unwrap(), 0);
    assert_eq!(prompter.calls(), 1);

    let (result, _) = run(
        &vault,
        &cipher,
        dir.path(),
        &prompter,
        &["sh", "-c", "printf %s \"$API_KEY\""],
        &["API_KEY"],
    );
    assert_eq!(result.unwrap(), 0);
    assert_eq!(prompter.calls(), 1);

    let (result, _) = run(
        &vault,
        &cipher,
        dir.path(),
        &prompter,
        &["sh", "-c", "true"],
        &["API_KEY"],
    );
    assert_eq!(result.unwrap(), 0);
    assert_eq!(prompter.calls(), 2);
}

#[test]
fn once_approval_prompts_every_time() {
    let (vault, cipher, dir) = setup(Approval::Ask);
    let prompter = FakePrompter::new(Some(Decision::Once));
    let argv = ["sh", "-c", "true"];
    let (r1, _) = run(&vault, &cipher, dir.path(), &prompter, &argv, &["API_KEY"]);
    let (r2, _) = run(&vault, &cipher, dir.path(), &prompter, &argv, &["API_KEY"]);
    assert_eq!(r1.unwrap(), 0);
    assert_eq!(r2.unwrap(), 0);
    assert_eq!(prompter.calls(), 2);
}

#[test]
fn stdio_sink_writes_without_panicking() {
    let (vault, cipher, dir) = setup(Approval::Auto);
    let prompter = FakePrompter::new(None);
    let argv = vec!["sh".to_string(), "-c".to_string(), "true".to_string()];
    let names = vec!["API_KEY".to_string()];
    let mut sink = clavely::run::StdioSink;
    let key = KeyMaterial::Owner(&cipher);
    let result = execute(
        RunRequest {
            vault: &vault,
            key: &key,
            prompter: &prompter,
            project: dir.path(),
            argv: &argv,
            secret_names: &names,
            stdin: Stdio::null(),
            key_id: None,
        },
        &mut sink,
    );
    assert_eq!(result.unwrap(), 0);

    let mut capture = CaptureSink::default();
    capture.stdout(b"x");
    capture.stderr(b"y");
    assert_eq!(capture.stdout, vec![b'x']);
    assert_eq!(capture.stderr, vec![b'y']);
}

#[test]
fn scoped_key_checks_scope_before_resolving_values() {
    let (vault, cipher, dir) = setup(Approval::Auto);
    for name in ["IN_SCOPE", "OUT_OF_SCOPE"] {
        add_local_secret(&vault, &cipher, name, "", Approval::Auto, "value");
    }
    let generated = generate_api_key();
    vault
        .key_create(
            "bot",
            &generated.hash,
            &generated.public_key,
            &["IN_SCOPE".to_string()],
            &[],
        )
        .unwrap();
    let key_id = vault
        .authenticate_api_key(&generated.hash)
        .unwrap()
        .unwrap();
    let key = KeyMaterial::Api {
        key_id,
        seed: &generated.seed,
    };
    let prompter = FakePrompter::new(None);
    let names = vec!["IN_SCOPE".to_string(), "OUT_OF_SCOPE".to_string()];
    let argv = vec!["true".to_string()];
    let mut sink = CaptureSink::default();
    let result = execute(
        RunRequest {
            vault: &vault,
            key: &key,
            prompter: &prompter,
            project: dir.path(),
            argv: &argv,
            secret_names: &names,
            stdin: Stdio::null(),
            key_id: Some(key_id),
        },
        &mut sink,
    );
    match result {
        Err(RunError::Usage(message)) => {
            assert_eq!(message, "unknown secret: OUT_OF_SCOPE");
        }
        other => panic!("unexpected result: {other:?}"),
    }
}

#[test]
fn child_env_does_not_inherit_bw_session() {
    let (vault, cipher, dir) = setup(Approval::Auto);
    let previous = std::env::var_os("BW_SESSION");
    std::env::set_var("BW_SESSION", "test-bitwarden-session");
    let prompter = FakePrompter::new(None);
    let (result, sink) = run(
        &vault,
        &cipher,
        dir.path(),
        &prompter,
        &["sh", "-c", "printf '%s' \"${BW_SESSION:-missing}\""],
        &["API_KEY"],
    );
    match previous {
        Some(value) => std::env::set_var("BW_SESSION", value),
        None => std::env::remove_var("BW_SESSION"),
    }
    assert_eq!(result.unwrap(), 0);
    assert_eq!(String::from_utf8(sink.stdout).unwrap(), "missing");
}

#[test]
fn api_key_mode_refuses_bitwarden_secret() {
    let vault = Vault::open_in_memory().unwrap();
    vault
        .upsert(&NewSecret {
            name: "BW_KEY".into(),
            description: "bitwarden".into(),
            approval: Approval::Auto,
            value: SecretValue::Bitwarden("bw:item".into()),
        })
        .unwrap();
    let generated = generate_api_key();
    vault
        .key_create(
            "bot",
            &generated.hash,
            &generated.public_key,
            &["BW_KEY".to_string()],
            &[],
        )
        .unwrap();
    let key_id = vault
        .authenticate_api_key(&generated.hash)
        .unwrap()
        .unwrap();
    let key = KeyMaterial::Api {
        key_id,
        seed: &generated.seed,
    };
    let prompter = FakePrompter::new(None);
    let argv = vec!["true".to_string()];
    let names = vec!["BW_KEY".to_string()];
    let mut sink = CaptureSink::default();
    let result = execute(
        RunRequest {
            vault: &vault,
            key: &key,
            prompter: &prompter,
            project: Path::new("/p"),
            argv: &argv,
            secret_names: &names,
            stdin: Stdio::null(),
            key_id: Some(key_id),
        },
        &mut sink,
    );
    match result {
        Err(RunError::Vault(message)) => {
            assert!(message.contains("Bitwarden secrets require owner authentication"));
        }
        other => panic!("unexpected result: {other:?}"),
    }
}

#[test]
fn scoped_key_allows_only_its_scopes_and_propagates_to_child_env() {
    let (vault, cipher, dir) = setup(Approval::Auto);
    add_local_secret(
        &vault,
        &cipher,
        "OTHER_KEY",
        "other",
        Approval::Auto,
        "other-value",
    );
    let generated = generate_api_key();
    vault
        .key_create(
            "bot",
            &generated.hash,
            &generated.public_key,
            &["API_KEY".to_string()],
            &[],
        )
        .unwrap();
    let key_id = vault
        .authenticate_api_key(&generated.hash)
        .unwrap()
        .unwrap();
    sync_key_wraps(&vault, &cipher, key_id, &generated.public_key).unwrap();
    let key = KeyMaterial::Api {
        key_id,
        seed: &generated.seed,
    };
    let prompter = FakePrompter::new(None);
    let argv = vec![
        "sh".to_string(),
        "-c".to_string(),
        "printf '%s|%s' \"$API_KEY\" \"${CLAVELY_API_KEY:-missing}\"".to_string(),
    ];
    let names = vec!["API_KEY".to_string()];
    let mut sink = CaptureSink::default();
    let result = execute(
        RunRequest {
            vault: &vault,
            key: &key,
            prompter: &prompter,
            project: dir.path(),
            argv: &argv,
            secret_names: &names,
            stdin: Stdio::null(),
            key_id: Some(key_id),
        },
        &mut sink,
    );
    assert_eq!(result.unwrap(), 0);
    assert_eq!(
        String::from_utf8(sink.stdout).unwrap(),
        "[redacted:API_KEY]|missing"
    );

    let mut sink = CaptureSink::default();
    let denied = execute(
        RunRequest {
            vault: &vault,
            key: &key,
            prompter: &prompter,
            project: dir.path(),
            argv: &["true".to_string()],
            secret_names: &["OTHER_KEY".to_string()],
            stdin: Stdio::null(),
            key_id: Some(key_id),
        },
        &mut sink,
    );
    match denied {
        Err(RunError::Usage(message)) => {
            assert!(message.contains("OTHER_KEY"));
            assert_eq!(clavely::run::RunError::Usage(message).exit_code(), 2);
        }
        other => panic!("unexpected result: {other:?}"),
    }
}
