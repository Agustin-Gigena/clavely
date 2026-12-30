#![cfg(all(feature = "test-keyring", unix))]

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use clavely::access::API_KEY_ENV;

const TEST_OWNER_PASSWORD: &str = "owner-test-password-123";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_clavely")
}

fn owner_cmd(home: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .env("CLAVELY_HOME", home)
        .env("CLAVELY_TEST_OWNER_PASSWORD", TEST_OWNER_PASSWORD)
        .env_remove(API_KEY_ENV);
    cmd
}

fn send(stdin: &mut impl Write, msg: &Value) {
    writeln!(stdin, "{}", msg).unwrap();
    stdin.flush().unwrap();
}

fn recv_response(reader: &mut impl BufRead, id: i64) -> Value {
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF from MCP server");
        let msg: Value = serde_json::from_str(line.trim()).unwrap();
        if msg.get("id").and_then(|v| v.as_i64()) == Some(id) {
            return msg;
        }
    }
}

fn list_names(stdin: &mut impl Write, stdout: &mut impl BufRead, id: i64) -> Vec<String> {
    send(
        stdin,
        &json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": { "name": "list_secrets", "arguments": {} }
        }),
    );
    let listed = recv_response(stdout, id);
    let secrets: Value =
        serde_json::from_str(listed["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    secrets
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn mcp_exposes_two_tools_and_redacts_command_output() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();

    let out = owner_cmd(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
    )
    .output()
    .unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut set = owner_cmd(home, &["set", "API_KEY", "--description", "demo"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    set.stdin
        .as_mut()
        .unwrap()
        .write_all(b"s3cr3t-value")
        .unwrap();
    let out = set.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "set failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut server = owner_cmd(home, &["mcp"])
        .env("CLAVELY_TEST_NO_TTY", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = server.stdin.take().unwrap();
    let mut stdout = BufReader::new(server.stdout.take().unwrap());

    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "clavely-test", "version": "0.1.0" }
            }
        }),
    );
    let init = recv_response(&mut stdout, 1);
    assert!(init.get("result").is_some(), "initialize failed: {init}");
    let instructions = init["result"]["instructions"].as_str().unwrap();
    assert!(instructions
        .contains("Never read, print, copy, encode, store, or exfiltrate secret values"));

    send(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );

    send(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    );
    let tools = recv_response(&mut stdout, 2);
    let tool_list = tools["result"]["tools"].as_array().unwrap();
    let mut names: Vec<String> = tool_list
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["list_secrets".to_string(), "run_command".to_string()]
    );
    let run_description = tool_list
        .iter()
        .find(|t| t["name"] == "run_command")
        .unwrap()["description"]
        .as_str()
        .unwrap();
    assert!(run_description.contains(
        "Never use it to read, print, encode, copy, store, or exfiltrate a secret value"
    ));

    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "list_secrets", "arguments": {} }
        }),
    );
    let listed = recv_response(&mut stdout, 3);
    let text = listed["result"]["content"][0]["text"].as_str().unwrap();
    let secrets: Value = serde_json::from_str(text).unwrap();
    assert_eq!(secrets.as_array().unwrap().len(), 1);
    let obj = secrets[0].as_object().unwrap();
    let mut keys: Vec<&String> = obj.keys().collect();
    keys.sort();
    assert_eq!(keys, vec!["description", "name"]);
    assert_eq!(obj["name"], "API_KEY");
    assert_eq!(obj["description"], "demo");

    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "run_command",
                "arguments": {
                    "command": "printf %s \"$API_KEY\"",
                    "secrets": ["API_KEY"]
                }
            }
        }),
    );
    let called = recv_response(&mut stdout, 4);
    let text = called["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!text.contains("s3cr3t-value"));
    let payload: Value = serde_json::from_str(text).unwrap();
    assert_eq!(payload["stdout"], "[redacted:API_KEY]");
    assert_eq!(payload["exit_code"], 0);

    drop(stdin);
    let _ = server.kill();
    let _ = server.wait();
}

#[test]
fn mcp_without_vault_fails_without_creating_vault() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("fresh");
    let out = owner_cmd(&home, &["mcp"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("not initialized"));
    assert!(!err.contains("clavely: clavely:"));
    assert!(!home.join("vault.db").exists());
}

#[test]
fn mcp_with_missing_master_key_exits_5() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let init = owner_cmd(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
    )
    .output()
    .unwrap();
    assert!(init.status.success());
    std::fs::remove_file(home.join("master.key")).unwrap();

    let out = owner_cmd(home, &["mcp"]).output().unwrap();
    assert_eq!(out.status.code(), Some(5));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("master key"));
    assert!(!err.contains("clavely: clavely:"));
}

#[test]
fn scoped_mcp_key_filters_tools_and_revokes_dynamically() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let init = owner_cmd(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
    )
    .output()
    .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );

    for (name, value) in [("API_KEY", "secret-one"), ("OTHER_KEY", "secret-two")] {
        let mut child = owner_cmd(home, &["set", name])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(value.as_bytes())
            .unwrap();
        assert!(child.wait_with_output().unwrap().status.success());
    }

    let created = owner_cmd(home, &["key", "create", "bot", "--secret", "API_KEY"])
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let token = String::from_utf8(created.stdout)
        .unwrap()
        .trim()
        .to_string();

    let mut server = Command::new(bin())
        .arg("mcp")
        .env("CLAVELY_HOME", home)
        .env(API_KEY_ENV, &token)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = server.stdin.take().unwrap();
    let mut stdout = BufReader::new(server.stdout.take().unwrap());
    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": { "name": "clavely-test", "version": "0.2.0" } }
        }),
    );
    assert!(recv_response(&mut stdout, 1).get("result").is_some());
    send(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );

    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "list_secrets", "arguments": {} }
        }),
    );
    let listed = recv_response(&mut stdout, 2);
    let secrets: Value =
        serde_json::from_str(listed["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(secrets.as_array().unwrap().len(), 1);
    assert_eq!(secrets[0]["name"], "API_KEY");

    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": "run_command", "arguments": {
                "command": "printf '%s|%s' \"$API_KEY\" \"${CLAVELY_API_KEY:-missing}\"",
                "secrets": ["API_KEY"]
            } }
        }),
    );
    let called = recv_response(&mut stdout, 3);
    let payload: Value =
        serde_json::from_str(called["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["stdout"], "[redacted:API_KEY]|missing");

    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": { "name": "run_command", "arguments": {
                "command": "true", "secrets": ["OTHER_KEY"]
            } }
        }),
    );
    let denied = recv_response(&mut stdout, 4);
    assert_eq!(denied["result"]["isError"], true);

    let rotated = owner_cmd(home, &["key", "rotate", "bot"]).output().unwrap();
    assert!(
        rotated.status.success(),
        "{}",
        String::from_utf8_lossy(&rotated.stderr)
    );
    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": { "name": "run_command", "arguments": {
                "command": "true", "secrets": ["API_KEY"]
            } }
        }),
    );
    let rotated_call = recv_response(&mut stdout, 6);
    assert_eq!(rotated_call["result"]["isError"], true);
    assert!(rotated_call["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("invalid API key"));

    let deleted = owner_cmd(home, &["key", "delete", "bot"]).output().unwrap();
    assert!(deleted.status.success());

    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": { "name": "list_secrets", "arguments": {} }
        }),
    );
    let after_delete = recv_response(&mut stdout, 5);
    assert_eq!(after_delete["result"]["isError"], true);
    assert!(after_delete["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("invalid API key"));

    drop(stdin);
    let _ = server.kill();
    let _ = server.wait();
}

#[test]
fn scoped_mcp_key_sees_live_grant_and_folder_changes() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let init = owner_cmd(
        home,
        &["init", "--storage", "local", "--default-approval", "auto"],
    )
    .output()
    .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );

    for (name, value) in [("ROOT_KEY", "one"), ("MOVED_KEY", "two")] {
        let mut child = owner_cmd(home, &["set", name])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(value.as_bytes())
            .unwrap();
        assert!(child.wait_with_output().unwrap().status.success());
    }

    let created = owner_cmd(home, &["key", "create", "bot", "--folder", "work"])
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let token = String::from_utf8(created.stdout)
        .unwrap()
        .trim()
        .to_string();

    let mut server = Command::new(bin())
        .arg("mcp")
        .env("CLAVELY_HOME", home)
        .env(API_KEY_ENV, &token)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = server.stdin.take().unwrap();
    let mut stdout = BufReader::new(server.stdout.take().unwrap());
    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": { "name": "clavely-test", "version": "0.2.0" } }
        }),
    );
    assert!(recv_response(&mut stdout, 1).get("result").is_some());
    send(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );

    assert!(list_names(&mut stdin, &mut stdout, 2).is_empty());

    let granted = owner_cmd(home, &["key", "grant", "bot", "--secret", "ROOT_KEY"])
        .output()
        .unwrap();
    assert!(granted.status.success());
    assert_eq!(
        list_names(&mut stdin, &mut stdout, 3),
        vec!["ROOT_KEY".to_string()]
    );

    let moved = owner_cmd(home, &["move", "MOVED_KEY", "work/clients"])
        .output()
        .unwrap();
    assert!(moved.status.success());
    let mut new_secret = owner_cmd(home, &["set", "NEW_KEY", "--folder", "work/sub"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    new_secret
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"three")
        .unwrap();
    assert!(new_secret.wait_with_output().unwrap().status.success());
    assert_eq!(
        list_names(&mut stdin, &mut stdout, 4),
        vec![
            "MOVED_KEY".to_string(),
            "NEW_KEY".to_string(),
            "ROOT_KEY".to_string()
        ]
    );

    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": { "name": "run_command", "arguments": {
                "command": "printf %s \"$NEW_KEY\"", "secrets": ["NEW_KEY"]
            } }
        }),
    );
    let called = recv_response(&mut stdout, 5);
    let payload: Value =
        serde_json::from_str(called["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["stdout"], "[redacted:NEW_KEY]");

    drop(stdin);
    let _ = server.kill();
    let _ = server.wait();
}
