#![cfg(unix)]

use clavely::approval::{Decision, Prompter};
use clavely::crypto::Cipher;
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

fn setup(approval: Approval) -> (Vault, Cipher, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::open_in_memory().unwrap();
    let cipher = Cipher::generate();
    let blob = cipher.encrypt("API_KEY", "s3cr3t-value").unwrap();
    vault
        .upsert(&NewSecret {
            name: "API_KEY".into(),
            description: "demo".into(),
            approval,
            value: SecretValue::Local(blob),
        })
        .unwrap();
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
    let mut sink = CaptureSink::default();
    let result = execute(
        RunRequest {
            vault,
            cipher,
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
    let result = execute(
        RunRequest {
            vault: &vault,
            cipher: &cipher,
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
        vault
            .upsert(&NewSecret {
                name: name.into(),
                description: String::new(),
                approval: Approval::Auto,
                value: SecretValue::Local(vec![0u8; 5]),
            })
            .unwrap();
    }
    vault
        .key_create("bot", &[6u8; 32], &["IN_SCOPE".to_string()], &[])
        .unwrap();
    let key_id = vault.authenticate_api_key(&[6u8; 32]).unwrap().unwrap();
    let prompter = FakePrompter::new(None);
    let names = vec!["IN_SCOPE".to_string(), "OUT_OF_SCOPE".to_string()];
    let argv = vec!["true".to_string()];
    let mut sink = CaptureSink::default();
    let result = execute(
        RunRequest {
            vault: &vault,
            cipher: &cipher,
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
fn scoped_key_allows_only_its_scopes_and_propagates_to_child_env() {
    let (vault, cipher, dir) = setup(Approval::Auto);
    vault
        .upsert(&NewSecret {
            name: "OTHER_KEY".into(),
            description: "other".into(),
            approval: Approval::Auto,
            value: SecretValue::Local(cipher.encrypt("OTHER_KEY", "other-value").unwrap()),
        })
        .unwrap();
    vault
        .key_create("bot", &[5u8; 32], &["API_KEY".to_string()], &[])
        .unwrap();
    let key_id = vault.authenticate_api_key(&[5u8; 32]).unwrap().unwrap();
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
            cipher: &cipher,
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
            cipher: &cipher,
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
