#![cfg(all(feature = "test-keyring", unix))]

use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_clavely")
}

fn run_cli(home: &Path, args: &[&str], stdin: Option<&[u8]>) -> Output {
    run_cli_env(home, args, stdin, &[])
}

const TEST_OWNER_PASSWORD: &str = "owner-test-password-123";

fn run_cli_env(home: &Path, args: &[&str], stdin: Option<&[u8]>, envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .env("CLAVELY_HOME", home)
        .env_remove("BW_SESSION")
        .env_remove("CLAVELY_TEST_NO_TTY")
        .env_remove("CLAVELY_API_KEY");
    let has_owner = envs
        .iter()
        .any(|(key, _)| *key == "CLAVELY_TEST_OWNER_PASSWORD");
    if !has_owner {
        cmd.env("CLAVELY_TEST_OWNER_PASSWORD", TEST_OWNER_PASSWORD);
    }
    for (key, value) in envs {
        if *key == "CLAVELY_TEST_OWNER_PASSWORD" && value.is_empty() {
            cmd.env_remove(key);
        } else {
            cmd.env(key, value);
        }
    }
    match stdin {
        Some(bytes) => {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            child.stdin.as_mut().unwrap().write_all(bytes).unwrap();
            child.wait_with_output().unwrap()
        }
        None => {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            cmd.output().unwrap()
        }
    }
}

fn write_fake_bw(base: &Path, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin_dir = base.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let path = bin_dir.join("bw");
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    // A sibling test's fork can briefly inherit this write fd and make exec fail with ETXTBSY.
    for attempt in 0..20 {
        match Command::new(&path).arg("--version").output() {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 19 => {
                std::thread::sleep(std::time::Duration::from_millis(10 * (attempt + 1)));
            }
            Err(e) => panic!("fake bw script cannot be executed: {e}"),
        }
    }
    bin_dir
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

#[test]
fn full_local_flow_redacts_and_lists_only_two_fields() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();

    let out = run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None,
    );
    assert!(out.status.success(), "init failed: {}", stderr(&out));

    let out = run_cli(
        home,
        &["set", "API_KEY", "--description", "demo key"],
        Some(b"s3cr3t-value"),
    );
    assert!(out.status.success(), "set failed: {}", stderr(&out));

    let out = run_cli(home, &["list", "--json"], None);
    assert!(out.status.success());
    let list: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    let obj = list[0].as_object().unwrap();
    let mut keys: Vec<&String> = obj.keys().collect();
    keys.sort();
    assert_eq!(keys, vec!["description", "name"]);
    assert_eq!(obj["name"], "API_KEY");
    assert_eq!(obj["description"], "demo key");

    let out = run_cli(
        home,
        &[
            "run",
            "--with",
            "API_KEY",
            "--",
            "sh",
            "-c",
            "printf %s \"$API_KEY\"",
        ],
        None,
    );
    assert!(out.status.success(), "run failed: {}", stderr(&out));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "[redacted:API_KEY]");

    let out = run_cli(
        home,
        &["run", "--with", "API_KEY", "--", "sh", "-c", "exit 7"],
        None,
    );
    assert_eq!(out.status.code(), Some(7));

    let out = run_cli(home, &["rm", "API_KEY"], None);
    assert!(out.status.success());
    let out = run_cli(home, &["list", "--json"], None);
    let list: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list.to_string(), "[]");
}

#[test]
fn list_without_master_key_works_but_owner_run_fails() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let out = run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None,
    );
    assert!(out.status.success(), "init failed: {}", stderr(&out));
    let out = run_cli(home, &["set", "API_KEY"], Some(b"secret"));
    assert!(out.status.success(), "set failed: {}", stderr(&out));
    std::fs::remove_file(home.join("master.key")).unwrap();

    let out = run_cli(home, &["list"], None);
    assert!(out.status.success(), "list failed: {}", stderr(&out));
    assert!(home.join("vault.db").exists());

    let out = run_cli(
        home,
        &["run", "--with", "API_KEY", "--", "sh", "-c", "true"],
        None,
    );
    assert_eq!(out.status.code(), Some(5));
    assert!(stderr(&out).contains("master key"));
}

#[test]
fn non_interactive_init_requires_flags() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_cli(dir.path(), &["init"], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("non-interactive init requires"));
}

#[test]
fn set_rejects_empty_values_and_invalid_names() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None,
    );

    let out = run_cli(home, &["set", "EMPTY_KEY"], Some(b""));
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("must not be empty"));

    let out = run_cli(home, &["set", "bad-name"], Some(b"value"));
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("invalid secret name"));
}

#[test]
fn set_validates_input_before_opening_vault_or_prompting() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();

    let out = run_cli(home, &["set", "bad-name"], Some(b"value"));
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("invalid input: invalid secret name: bad-name"));
    assert!(!home.join("vault.db").exists());

    let out = run_cli(
        home,
        &["set", "API_KEY", "--folder", "bad//path"],
        Some(b"value"),
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("invalid input: folder path is invalid"));

    let out = run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None,
    );
    assert!(out.status.success(), "init failed: {}", stderr(&out));

    let out = run_cli_env(
        home,
        &["set", "bad-name"],
        None,
        &[("CLAVELY_TEST_OWNER_PASSWORD", "wrong-owner-password")],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("invalid input: invalid secret name: bad-name"));

    let out = run_cli(home, &["set", "API_KEY", "--folder", "bad//path"], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("invalid input: folder path is invalid"));
}

#[test]
fn ask_without_tty_denies_and_does_not_execute() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "ask"],
        None,
    );
    let out = run_cli(home, &["set", "API_KEY"], Some(b"value"));
    assert!(out.status.success(), "set failed: {}", stderr(&out));

    let marker = home.join("marker");
    let command = format!("touch '{}'", marker.display());
    let out = run_cli_env(
        home,
        &[
            "run",
            "--with",
            "API_KEY",
            "--",
            "sh",
            "-c",
            command.as_str(),
        ],
        None,
        &[("CLAVELY_TEST_NO_TTY", "1")],
    );
    assert_eq!(out.status.code(), Some(3));
    assert!(stderr(&out).contains("denied"));
    assert!(!marker.exists());
}

#[test]
fn init_with_bitwarden_requires_bw_and_session() {
    let dir = tempfile::tempdir().unwrap();
    let no_bw = dir.path().join("empty-path");
    std::fs::create_dir_all(&no_bw).unwrap();
    let home = dir.path().join("home-no-bw");
    let out = run_cli_env(
        &home,
        &[
            "init",
            "--storage",
            "bitwarden",
            "--default-approval",
            "ask",
        ],
        None,
        &[("PATH", no_bw.to_str().unwrap())],
    );
    assert_eq!(out.status.code(), Some(4));
    assert!(stderr(&out).contains("`bw` not found"));
    assert!(!home.join("vault.db").exists());

    let bin_dir = write_fake_bw(dir.path(), "echo 2025.1.0; exit 0");
    let home = dir.path().join("home-no-session");
    let out = run_cli_env(
        &home,
        &[
            "init",
            "--storage",
            "bitwarden",
            "--default-approval",
            "ask",
        ],
        None,
        &[("PATH", bin_dir.to_str().unwrap())],
    );
    assert_eq!(out.status.code(), Some(4));
    assert!(stderr(&out).contains("BW_SESSION"));
    assert!(!home.join("vault.db").exists());
}

#[test]
fn bitwarden_reference_is_resolved_at_run_time() {
    let dir = tempfile::tempdir().unwrap();
    let fake_bw = r#"if [ "$1" = "--version" ]; then echo "2025.1.0"; exit 0; fi
if [ "$1" = "get" ] && [ "$2" = "item" ] && [ "$3" = "MyItem" ]; then
  printf '%s' '{"login":{"password":"bw-secret-value"}}'
  exit 0
fi
exit 1"#;
    let bin_dir = write_fake_bw(dir.path(), fake_bw);
    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let home = dir.path().join("home");

    let out = run_cli_env(
        &home,
        &[
            "init",
            "--storage",
            "bitwarden",
            "--default-approval",
            "auto",
        ],
        None,
        &[("PATH", path_env.as_str()), ("BW_SESSION", "test-session")],
    );
    assert!(out.status.success(), "init failed: {}", stderr(&out));

    let out = run_cli_env(
        &home,
        &["set", "API_KEY", "--from-bw", "MyItem"],
        None,
        &[("PATH", path_env.as_str()), ("BW_SESSION", "test-session")],
    );
    assert!(out.status.success(), "set failed: {}", stderr(&out));

    let out = run_cli_env(
        &home,
        &[
            "run",
            "--with",
            "API_KEY",
            "--",
            "sh",
            "-c",
            "printf %s \"$API_KEY\"",
        ],
        None,
        &[("PATH", path_env.as_str()), ("BW_SESSION", "test-session")],
    );
    assert!(out.status.success(), "run failed: {}", stderr(&out));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "[redacted:API_KEY]");
}

#[test]
fn secret_access_requires_owner_authentication_or_api_key() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let out = run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None,
    );
    assert!(out.status.success(), "init failed: {}", stderr(&out));

    let out = run_cli_env(
        home,
        &["list"],
        None,
        &[
            ("CLAVELY_TEST_NO_TTY", "1"),
            ("CLAVELY_TEST_OWNER_PASSWORD", ""),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("owner authentication requires a terminal"));
}

#[test]
fn owner_password_is_required_for_management_and_list() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let out = run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None,
    );
    assert!(out.status.success(), "init failed: {}", stderr(&out));

    let out = run_cli_env(
        home,
        &["set", "API_KEY"],
        Some(b"value"),
        &[("CLAVELY_TEST_OWNER_PASSWORD", "wrong-owner-password")],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("owner authentication failed"));
    assert!(run_cli(home, &["list", "--json"], None).status.success());
}

#[test]
fn owner_passwd_command_succeeds_without_leaking_password() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let out = run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None,
    );
    assert!(out.status.success(), "init failed: {}", stderr(&out));

    let out = run_cli(home, &["owner", "passwd"], None);
    assert!(
        out.status.success(),
        "owner passwd failed: {}",
        stderr(&out)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("owner password updated"));
    assert!(!String::from_utf8_lossy(&out.stdout).contains(TEST_OWNER_PASSWORD));
    assert!(!stderr(&out).contains(TEST_OWNER_PASSWORD));
}

#[test]
fn skill_prints_frontmatter_and_usage() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_cli(dir.path(), &["skill"], None);
    assert!(out.status.success(), "skill failed: {}", stderr(&out));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.starts_with("---\nname: clavely\n"));
    assert!(text.contains("clavely run --with"));
    assert!(text.contains("sh -c 'curl"));
    assert!(text.contains("clavely list --json"));
}

#[test]
fn folders_can_be_set_moved_listed_and_filtered() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let out = run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None,
    );
    assert!(out.status.success(), "init failed: {}", stderr(&out));

    let out = run_cli(
        home,
        &[
            "set",
            "API_KEY",
            "--description",
            "root key",
            "--folder",
            "work/clients",
        ],
        Some(b"value-one"),
    );
    assert!(out.status.success(), "set failed: {}", stderr(&out));

    let out = run_cli(
        home,
        &["set", "OTHER_KEY", "--folder", "work"],
        Some(b"value-two"),
    );
    assert!(out.status.success(), "set failed: {}", stderr(&out));

    let out = run_cli(home, &["list", "--folder", "work", "--json"], None);
    assert!(out.status.success());
    let listed: Value = serde_json::from_slice(&out.stdout).unwrap();
    let names: Vec<&str> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["API_KEY", "OTHER_KEY"]);

    let out = run_cli(home, &["folders", "--json"], None);
    assert!(out.status.success());
    let folders: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(folders[0]["folder"], "work");
    assert_eq!(folders[1]["folder"], "work/clients");

    let out = run_cli(home, &["move", "API_KEY", "/"], None);
    assert!(out.status.success(), "move failed: {}", stderr(&out));
    let out = run_cli(home, &["list", "--folder", "work", "--json"], None);
    let listed: Value = serde_json::from_slice(&out.stdout).unwrap();
    let names: Vec<&str> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["OTHER_KEY"]);

    let out = run_cli(
        home,
        &["set", "NEW_KEY", "--folder", "bad//path"],
        Some(b"x"),
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("folder path is invalid"));
}

#[test]
fn api_key_lifecycle_and_scope_outputs() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    assert!(run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None
    )
    .status
    .success());
    assert!(run_cli(home, &["set", "API_KEY"], Some(b"secret-one"))
        .status
        .success());
    assert!(run_cli(home, &["set", "OTHER_KEY"], Some(b"secret-two"))
        .status
        .success());

    let out = run_cli_env(
        home,
        &[
            "key", "create", "bot", "--secret", "API_KEY", "--folder", "work",
        ],
        None,
        &[],
    );
    assert!(out.status.success(), "key create failed: {}", stderr(&out));
    let token = String::from_utf8(out.stdout.clone())
        .unwrap()
        .trim()
        .to_string();
    assert!(token.starts_with("clv_"));
    assert_eq!(token.len(), 68);
    assert!(stderr(&out).contains("not be shown again"));

    let list = run_cli(home, &["key", "list", "--json"], None);
    assert!(list.status.success());
    let keys: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(keys[0]["name"], "bot");
    assert_eq!(keys[0]["secrets"], json!(["API_KEY"]));
    assert_eq!(keys[0]["folders"], json!(["work"]));
    assert!(!String::from_utf8(list.stdout).unwrap().contains(&token));

    let scoped = run_cli_env(
        home,
        &["list", "--json"],
        None,
        &[("CLAVELY_API_KEY", token.as_str())],
    );
    assert!(
        scoped.status.success(),
        "scoped list failed: {}",
        stderr(&scoped)
    );
    let scoped_list: Value = serde_json::from_slice(&scoped.stdout).unwrap();
    assert_eq!(scoped_list.as_array().unwrap().len(), 1);
    assert_eq!(scoped_list[0]["name"], "API_KEY");

    let out = run_cli_env(
        home,
        &["key", "grant", "bot", "--secret", "OTHER_KEY"],
        None,
        &[],
    );
    assert!(out.status.success());
    let out = run_cli_env(
        home,
        &["key", "revoke", "bot", "--folder", "work"],
        None,
        &[],
    );
    assert!(out.status.success());
    let out = run_cli_env(home, &["key", "delete", "bot"], None, &[]);
    assert!(out.status.success());
    let out = run_cli_env(
        home,
        &["list", "--json"],
        None,
        &[("CLAVELY_API_KEY", token.as_str())],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("invalid API key"));
}

#[test]
fn api_key_creation_requires_owner_and_valid_scopes() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    assert!(run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None
    )
    .status
    .success());

    let out = run_cli(home, &["key", "create", "bot"], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("at least one --secret or --folder is required"));

    let out = run_cli(home, &["key", "create", "bot", "--secret", "MISSING"], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("unknown secret"));

    let out = run_cli_env(
        home,
        &["key", "list"],
        None,
        &[(
            "CLAVELY_API_KEY",
            "clv_0000000000000000000000000000000000000000000000000000000000000000",
        )],
    );
    assert!(out.status.success(), "{}", stderr(&out));

    let out = run_cli_env(
        home,
        &["key", "list"],
        None,
        &[
            (
                "CLAVELY_API_KEY",
                "clv_0000000000000000000000000000000000000000000000000000000000000000",
            ),
            ("CLAVELY_TEST_OWNER_PASSWORD", "wrong-owner-password"),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("owner authentication failed"));
}

#[test]
fn init_succeeds_with_api_key_env_set() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let out = run_cli_env(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None,
        &[(
            "CLAVELY_API_KEY",
            "clv_0000000000000000000000000000000000000000000000000000000000000000",
        )],
    );
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn set_without_folder_preserves_existing_folder_and_new_secrets_default_to_root() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    assert!(run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None
    )
    .status
    .success());

    let out = run_cli(
        home,
        &["set", "API_KEY", "--folder", "work/clients"],
        Some(b"value-one"),
    );
    assert!(out.status.success(), "set failed: {}", stderr(&out));
    let out = run_cli(home, &["set", "API_KEY"], Some(b"value-two"));
    assert!(out.status.success(), "update failed: {}", stderr(&out));
    let out = run_cli(home, &["set", "NEW_KEY"], Some(b"value-three"));
    assert!(out.status.success(), "set failed: {}", stderr(&out));

    let out = run_cli(home, &["list", "--folder", "work/clients", "--json"], None);
    assert!(out.status.success());
    let listed: Value = serde_json::from_slice(&out.stdout).unwrap();
    let names: Vec<&str> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["API_KEY"]);

    let out = run_cli(home, &["folders", "--json"], None);
    assert!(out.status.success());
    let folders: Value = serde_json::from_slice(&out.stdout).unwrap();
    let folders = folders.as_array().unwrap();
    assert_eq!(folders.len(), 2);
    assert_eq!(folders[0]["folder"], "");
    assert_eq!(folders[0]["secrets"], json!(["NEW_KEY"]));
    assert_eq!(folders[1]["folder"], "work/clients");
    assert_eq!(folders[1]["secrets"], json!(["API_KEY"]));
}

#[test]
fn scoped_run_denies_out_of_scope_and_ask_without_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    assert!(run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "ask"],
        None
    )
    .status
    .success());
    assert!(run_cli(home, &["set", "API_KEY"], Some(b"secret-one"))
        .status
        .success());
    assert!(run_cli(home, &["set", "OTHER_KEY"], Some(b"secret-two"))
        .status
        .success());
    let created = run_cli(home, &["key", "create", "bot", "--secret", "API_KEY"], None);
    assert!(
        created.status.success(),
        "key create failed: {}",
        stderr(&created)
    );
    let token = String::from_utf8(created.stdout)
        .unwrap()
        .trim()
        .to_string();

    let out = run_cli_env(
        home,
        &[
            "run",
            "--with",
            "API_KEY,OTHER_KEY",
            "--",
            "sh",
            "-c",
            "true",
        ],
        None,
        &[
            ("CLAVELY_API_KEY", token.as_str()),
            ("CLAVELY_TEST_NO_TTY", "1"),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    let denied_stderr = stderr(&out);
    assert!(denied_stderr.contains("unknown secret: OTHER_KEY"));
    assert!(!denied_stderr.contains("the agent wants to use these secrets"));

    let marker = home.join("marker");
    let command = format!("touch '{}'", marker.display());
    let out = run_cli_env(
        home,
        &[
            "run",
            "--with",
            "API_KEY",
            "--",
            "sh",
            "-c",
            command.as_str(),
        ],
        None,
        &[
            ("CLAVELY_API_KEY", token.as_str()),
            ("CLAVELY_TEST_NO_TTY", "1"),
        ],
    );
    assert_eq!(out.status.code(), Some(3));
    assert!(stderr(&out).contains("denied"));
    assert!(!marker.exists());
}

#[test]
fn failed_init_leaves_no_vault() {
    let dir = tempfile::tempdir().unwrap();
    let weak_home = dir.path().join("weak");
    let out = run_cli_env(
        &weak_home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None,
        &[("CLAVELY_TEST_OWNER_PASSWORD", "short")],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("at least 12 characters"));
    assert!(!weak_home.join("vault.db").exists());

    let no_tty_home = dir.path().join("no-tty");
    let out = run_cli_env(
        &no_tty_home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None,
        &[
            ("CLAVELY_TEST_OWNER_PASSWORD", ""),
            ("CLAVELY_TEST_NO_TTY", "1"),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("owner authentication requires a terminal"));
    assert!(!no_tty_home.join("vault.db").exists());
}

#[test]
fn run_child_does_not_inherit_api_key_env() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    assert!(run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None
    )
    .status
    .success());
    assert!(run_cli(home, &["set", "API_KEY"], Some(b"value"))
        .status
        .success());
    let created = run_cli(home, &["key", "create", "bot", "--secret", "API_KEY"], None);
    assert!(
        created.status.success(),
        "key create failed: {}",
        stderr(&created)
    );
    let token = String::from_utf8(created.stdout)
        .unwrap()
        .trim()
        .to_string();
    let out = run_cli_env(
        home,
        &[
            "run",
            "--with",
            "API_KEY",
            "--",
            "sh",
            "-c",
            "printf %s \"${CLAVELY_API_KEY:-missing}\"",
        ],
        None,
        &[("CLAVELY_API_KEY", token.as_str())],
    );
    assert!(out.status.success(), "run failed: {}", stderr(&out));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "missing");
}

#[test]
fn key_rotate_replaces_token_and_rebuilds_capability_wraps() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    assert!(run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None
    )
    .status
    .success());
    assert!(run_cli(home, &["set", "API_KEY"], Some(b"value"))
        .status
        .success());
    let created = run_cli(home, &["key", "create", "bot", "--secret", "API_KEY"], None);
    assert!(created.status.success(), "{}", stderr(&created));
    let old_token = String::from_utf8(created.stdout)
        .unwrap()
        .trim()
        .to_string();

    let rotated = run_cli(home, &["key", "rotate", "bot"], None);
    assert!(
        rotated.status.success(),
        "rotate failed: {}",
        stderr(&rotated)
    );
    let new_token = String::from_utf8(rotated.stdout)
        .unwrap()
        .trim()
        .to_string();
    assert_ne!(old_token, new_token);
    assert!(new_token.starts_with("clv_"));

    let old = run_cli_env(
        home,
        &["list", "--json"],
        None,
        &[("CLAVELY_API_KEY", old_token.as_str())],
    );
    assert_eq!(old.status.code(), Some(2));
    assert!(stderr(&old).contains("invalid API key"));

    let out = run_cli_env(
        home,
        &[
            "run",
            "--with",
            "API_KEY",
            "--",
            "sh",
            "-c",
            "printf %s \"$API_KEY\"",
        ],
        None,
        &[("CLAVELY_API_KEY", new_token.as_str())],
    );
    assert!(out.status.success(), "run failed: {}", stderr(&out));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "[redacted:API_KEY]");
}

#[test]
fn usage_history_records_actor_and_is_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    assert!(run_cli(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
        None
    )
    .status
    .success());
    assert!(run_cli(home, &["set", "API_KEY"], Some(b"value-one"))
        .status
        .success());
    assert!(run_cli(home, &["set", "OTHER_KEY"], Some(b"value-two"))
        .status
        .success());

    let out = run_cli(home, &["run", "--with", "API_KEY", "--", "true"], None);
    assert!(out.status.success(), "owner run failed: {}", stderr(&out));

    let created = run_cli(home, &["key", "create", "bot", "--secret", "API_KEY"], None);
    assert!(
        created.status.success(),
        "key create failed: {}",
        stderr(&created)
    );
    let token = String::from_utf8(created.stdout)
        .unwrap()
        .trim()
        .to_string();
    let out = run_cli_env(
        home,
        &["run", "--with", "API_KEY", "--", "true"],
        None,
        &[("CLAVELY_API_KEY", token.as_str())],
    );
    assert!(out.status.success(), "scoped run failed: {}", stderr(&out));

    let denied = run_cli_env(
        home,
        &["history", "--json"],
        None,
        &[
            ("CLAVELY_API_KEY", token.as_str()),
            ("CLAVELY_TEST_OWNER_PASSWORD", ""),
            ("CLAVELY_TEST_NO_TTY", "1"),
        ],
    );
    assert_eq!(denied.status.code(), Some(2));
    assert!(stderr(&denied).contains("owner authentication requires a terminal"));

    let out = run_cli(home, &["history", "--json"], None);
    assert!(out.status.success(), "history failed: {}", stderr(&out));
    let history: Value = serde_json::from_slice(&out.stdout).unwrap();
    let entries = history.as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["secret"], "API_KEY");
    assert_eq!(entries[0]["api_key"], "bot");
    assert_eq!(entries[1]["secret"], "API_KEY");
    assert!(entries[1]["api_key"].is_null());
    assert!(entries[0]["used_at"].as_i64().unwrap() > 0);

    let filtered = run_cli(home, &["history", "OTHER_KEY", "--json"], None);
    assert!(filtered.status.success());
    assert_eq!(String::from_utf8(filtered.stdout).unwrap().trim(), "[]");

    let human = run_cli(home, &["history", "API_KEY"], None);
    assert!(human.status.success(), "history failed: {}", stderr(&human));
    assert!(String::from_utf8_lossy(&human.stdout).contains("API_KEY\tbot"));
    assert!(String::from_utf8_lossy(&human.stdout).contains("API_KEY\towner"));

    let deleted = run_cli(home, &["key", "delete", "bot"], None);
    assert!(
        deleted.status.success(),
        "key delete failed: {}",
        stderr(&deleted)
    );
    let out = run_cli(home, &["history", "--json"], None);
    let history: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(history[0]["api_key"], "bot");
}

#[test]
fn update_checks_latest_and_installs_only_when_outdated() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let bin_dir = dir.path().join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let log = dir.path().join("npm.args");
    let envlog = dir.path().join("npm.env");
    let npm = bin_dir.join("npm");
    std::fs::write(
        &npm,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"view\" ]; then printf '%s\\n' \"$FAKE_NPM_VERSION\"; printf 'view:%s:%s\\n' \"${{BW_SESSION:-}}\" \"${{CLAVELY_API_KEY:-}}\" >> '{}'; exit 0; fi\nprintf '%s\\n' \"$@\" > '{}'\nprintf 'install:%s:%s\\n' \"${{BW_SESSION:-}}\" \"${{CLAVELY_API_KEY:-}}\" >> '{}'\n",
            envlog.display(),
            log.display(),
            envlog.display()
        ),
    )
    .unwrap();
    let mut perms = std::fs::metadata(&npm).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&npm, perms).unwrap();
    for attempt in 0..20 {
        match Command::new(&npm).arg("view").output() {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 19 => {
                std::thread::sleep(std::time::Duration::from_millis(10 * (attempt + 1)));
            }
            Err(e) => panic!("fake npm script cannot be executed: {e}"),
        }
    }
    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_file(&envlog);

    let original_path = std::env::var("PATH").unwrap_or_default();
    let path = format!("{}:{original_path}", bin_dir.display());
    let run = |version: &str| {
        Command::new(bin())
            .arg("update")
            .env("PATH", &path)
            .env("FAKE_NPM_VERSION", version)
            .env("BW_SESSION", "secret-session")
            .env("CLAVELY_API_KEY", "clv_secret")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    let current = run(env!("CARGO_PKG_VERSION"));
    assert!(current.status.success(), "{}", stderr(&current));
    assert!(String::from_utf8_lossy(&current.stdout).contains("already up to date"));
    assert!(!log.exists(), "up-to-date update must not run npm install");

    let outdated = run("9.9.9");
    assert!(outdated.status.success(), "{}", stderr(&outdated));
    assert!(String::from_utf8_lossy(&outdated.stdout).contains("9.9.9"));
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "install\n-g\n--ignore-scripts\nclavely@latest\n"
    );
    let envlog = std::fs::read_to_string(&envlog).unwrap();
    assert_eq!(envlog, "view::\nview::\ninstall::\n");
}
