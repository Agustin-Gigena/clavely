use clavely::approval::{
    check_and_prompt, command_display, command_fingerprint, project_root, ApprovalError, Decision,
    Prompter, SecretApproval,
};
use clavely::vault::Approval;
use std::cell::RefCell;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

struct FakePrompter {
    decision: Option<Decision>,
    calls: AtomicUsize,
    prompts: RefCell<Vec<String>>,
}

impl FakePrompter {
    fn new(decision: Option<Decision>) -> Self {
        Self {
            decision,
            calls: AtomicUsize::new(0),
            prompts: RefCell::new(Vec::new()),
        }
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Prompter for FakePrompter {
    fn ask(&self, prompt: &str) -> Option<Decision> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.prompts.borrow_mut().push(prompt.to_string());
        self.decision
    }
}

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

fn entry(name: &str, description: &str, approval: Approval) -> SecretApproval {
    SecretApproval {
        name: name.to_string(),
        description: description.to_string(),
        approval,
    }
}

#[test]
fn project_root_walks_up_to_git_directory() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let nested = repo.join("a").join("b");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    assert_eq!(project_root(&nested), repo.canonicalize().unwrap());
}

#[test]
fn project_root_falls_back_to_start_when_no_git() {
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("plain").join("dir");
    std::fs::create_dir_all(&nested).unwrap();
    assert_eq!(project_root(&nested), nested.canonicalize().unwrap());
}

#[test]
fn fingerprints_are_stable_and_scoped() {
    let curl_x = args(&["curl", "https://x"]);
    let curl_y = args(&["curl", "https://y"]);
    let a = command_fingerprint(Path::new("/proj-a"), &curl_x);
    let b = command_fingerprint(Path::new("/proj-a"), &curl_x);
    let c = command_fingerprint(Path::new("/proj-b"), &curl_x);
    let d = command_fingerprint(Path::new("/proj-a"), &curl_y);
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert_ne!(a, d);
    assert_eq!(command_display(&["curl".into(), "-s".into()]), "curl -s");
}

#[test]
fn fingerprints_preserve_argument_boundaries() {
    let joined = args(&["deploy prod"]);
    let separate = args(&["deploy", "prod"]);
    assert_ne!(
        command_fingerprint(Path::new("/proj"), &joined),
        command_fingerprint(Path::new("/proj"), &separate)
    );
    let display = command_display(&separate);
    assert_ne!(display, command_display(&joined));
}

#[test]
fn auto_secret_never_prompts() {
    let vault = clavely::vault::Vault::open_in_memory().unwrap();
    let prompter = FakePrompter::new(None);
    let secrets = [entry("AUTO_KEY", "auto", Approval::Auto)];
    assert!(check_and_prompt(
        &vault,
        &prompter,
        Path::new("/p"),
        &args(&["cmd"]),
        &secrets
    )
    .is_ok());
    assert_eq!(prompter.calls(), 0);
}

#[test]
fn ask_without_terminal_is_denied() {
    let vault = clavely::vault::Vault::open_in_memory().unwrap();
    let prompter = FakePrompter::new(None);
    let secrets = [entry("API_KEY", "demo", Approval::Ask)];
    let command = args(&["curl", "x"]);
    assert!(matches!(
        check_and_prompt(&vault, &prompter, Path::new("/p"), &command, &secrets),
        Err(ApprovalError::Denied)
    ));
    assert_eq!(prompter.calls(), 1);
    assert!(!vault
        .has_grant(
            "/p",
            "API_KEY",
            &command_fingerprint(Path::new("/p"), &command)
        )
        .unwrap());
}

#[test]
fn remember_stores_grant_and_skips_next_prompt_for_same_command() {
    let vault = clavely::vault::Vault::open_in_memory().unwrap();
    let secrets = [entry("API_KEY", "demo", Approval::Ask)];
    let command = args(&["curl", "x"]);
    let first = FakePrompter::new(Some(Decision::Remember));
    assert!(check_and_prompt(&vault, &first, Path::new("/p"), &command, &secrets).is_ok());
    assert_eq!(first.calls(), 1);
    let prompt = first.prompts.borrow()[0].clone();
    assert!(prompt.contains("API_KEY"));
    assert!(prompt.contains("demo"));
    assert!(prompt.contains("curl x"));

    let second = FakePrompter::new(None);
    assert!(check_and_prompt(&vault, &second, Path::new("/p"), &command, &secrets).is_ok());
    assert_eq!(second.calls(), 0);

    // A different command is a different grant.
    let third = FakePrompter::new(None);
    assert!(matches!(
        check_and_prompt(
            &vault,
            &third,
            Path::new("/p"),
            &args(&["curl", "y"]),
            &secrets
        ),
        Err(ApprovalError::Denied)
    ));
    assert_eq!(third.calls(), 1);
}

#[test]
fn once_does_not_store_grant() {
    let vault = clavely::vault::Vault::open_in_memory().unwrap();
    let secrets = [entry("API_KEY", "", Approval::Ask)];
    let command = args(&["cmd"]);
    let prompter = FakePrompter::new(Some(Decision::Once));
    assert!(check_and_prompt(&vault, &prompter, Path::new("/p"), &command, &secrets).is_ok());
    assert!(check_and_prompt(&vault, &prompter, Path::new("/p"), &command, &secrets).is_ok());
    assert_eq!(prompter.calls(), 2);
}

#[test]
fn deny_does_not_store_grant() {
    let vault = clavely::vault::Vault::open_in_memory().unwrap();
    let secrets = [entry("API_KEY", "", Approval::Ask)];
    let command = args(&["cmd"]);
    let prompter = FakePrompter::new(Some(Decision::Deny));
    assert!(matches!(
        check_and_prompt(&vault, &prompter, Path::new("/p"), &command, &secrets),
        Err(ApprovalError::Denied)
    ));
    assert!(!vault
        .has_grant(
            "/p",
            "API_KEY",
            &command_fingerprint(Path::new("/p"), &command)
        )
        .unwrap());
}

#[test]
fn prompt_lists_only_pending_secrets() {
    let vault = clavely::vault::Vault::open_in_memory().unwrap();
    let secrets = [
        entry("AUTO_KEY", "auto", Approval::Auto),
        entry("ASK_KEY", "asks", Approval::Ask),
    ];
    let prompter = FakePrompter::new(Some(Decision::Deny));
    let _ = check_and_prompt(
        &vault,
        &prompter,
        Path::new("/p"),
        &args(&["cmd"]),
        &secrets,
    );
    let prompt = prompter.prompts.borrow()[0].clone();
    assert!(prompt.contains("ASK_KEY"));
    assert!(prompt.contains("asks"));
    assert!(!prompt.contains("AUTO_KEY"));
}

#[test]
fn prompt_escapes_control_characters_from_agent_input() {
    let vault = clavely::vault::Vault::open_in_memory().unwrap();
    let secrets = [entry("API_KEY", "line1\nFAKE\x1b[31m", Approval::Ask)];
    let project = Path::new("/p\nq");
    let command = args(&["echo", "hi\ncmd\x1b[31m"]);
    let prompter = FakePrompter::new(Some(Decision::Remember));
    assert!(check_and_prompt(&vault, &prompter, project, &command, &secrets).is_ok());
    let prompt = prompter.prompts.borrow()[0].clone();
    assert!(!prompt.contains('\x1b'));
    assert!(!prompt.contains("line1\nFAKE"));
    assert!(!prompt.contains("project: /p\nq"));
    assert!(!prompt.contains("echo hi\ncmd"));
    assert!(prompt.contains("line1\\nFAKE\\u{1b}[31m"));
    assert!(prompt.contains("project: /p\\nq\n"));
    assert!(prompt.contains("command: echo 'hi\\ncmd\\u{1b}[31m'\n"));
    assert!(vault
        .has_grant("/p\nq", "API_KEY", &command_fingerprint(project, &command))
        .unwrap());
}
