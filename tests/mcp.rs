#![cfg(all(feature = "test-keyring", unix))]

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

const TEST_OWNER_PASSWORD: &str = "owner-test-password-123";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_clavely")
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

#[test]
fn mcp_exposes_two_tools_and_redacts_command_output() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();

    let out = Command::new(bin())
        .args(["init", "--storage", "local", "--default-approval", "auto"])
        .env("CLAVELY_HOME", home)
        .env("CLAVELY_TEST_OWNER_PASSWORD", TEST_OWNER_PASSWORD)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut set = Command::new(bin())
        .args(["set", "API_KEY", "--description", "demo"])
        .env("CLAVELY_HOME", home)
        .env("CLAVELY_TEST_OWNER_PASSWORD", TEST_OWNER_PASSWORD)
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

    let mut server = Command::new(bin())
        .arg("mcp")
        .env("CLAVELY_HOME", home)
        .env("CLAVELY_TEST_NO_TTY", "1")
        .env("CLAVELY_TEST_OWNER_PASSWORD", TEST_OWNER_PASSWORD)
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

    send(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );

    send(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    );
    let tools = recv_response(&mut stdout, 2);
    let mut names: Vec<String> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["list_secrets".to_string(), "run_command".to_string()]
    );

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
fn list_secrets_on_fresh_home_errors_without_creating_vault() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("fresh");

    let mut server = Command::new(bin())
        .arg("mcp")
        .env("CLAVELY_HOME", &home)
        .env("CLAVELY_TEST_NO_TTY", "1")
        .env("CLAVELY_TEST_OWNER_PASSWORD", TEST_OWNER_PASSWORD)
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

    send(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );

    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "list_secrets", "arguments": {} }
        }),
    );
    let listed = recv_response(&mut stdout, 2);
    assert_eq!(
        listed["result"]["isError"], true,
        "unexpected result: {listed}"
    );
    let text = listed["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("not initialized"), "unexpected text: {text}");
    assert!(!home.join("vault.db").exists());

    drop(stdin);
    let _ = server.kill();
    let _ = server.wait();
}
