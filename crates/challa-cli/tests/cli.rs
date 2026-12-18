//! End-to-end tests that drive the real binary, on every OS.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

const SECRET: &str = "e2e-secret-value-98765";

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_challa"))
}

fn echo_env(var: &str) -> Vec<String> {
    if cfg!(windows) {
        vec!["cmd".into(), "/C".into(), format!("echo %{var}%")]
    } else {
        vec!["sh".into(), "-c".into(), format!("echo \"${var}\"")]
    }
}

fn setup() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let env_file = dir.path().join(".env");
    std::fs::write(&env_file, format!("API_KEY={SECRET}\n")).unwrap();
    let home = dir.path().join("home");
    let ok = |c: &mut Command| {
        let out = c.env("CHALLA_HOME", &home).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    ok(bin().arg("init"));
    ok(bin()
        .args(["add", "API_KEY", "--approval", "auto", "--env-file"])
        .arg(&env_file));
    dir
}

#[test]
fn run_injects_secret_and_masks_output() {
    let dir = setup();
    let out = bin()
        .env("CHALLA_HOME", dir.path().join("home"))
        .args(["run", "--agent", "tester", "--secret", "API_KEY", "--"])
        .args(echo_env("API_KEY"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("[REDACTED:API_KEY]"),
        "stdout was: {stdout}"
    );
    assert!(!stdout.contains(SECRET));

    let verify = bin()
        .env("CHALLA_HOME", dir.path().join("home"))
        .args(["audit", "verify"])
        .output()
        .unwrap();
    assert!(verify.status.success());
}

#[test]
fn approval_needs_a_terminal() {
    let dir = setup();
    let home = dir.path().join("home");
    // make a secret that needs approval
    let env_file = dir.path().join(".env");
    let out = bin()
        .env("CHALLA_HOME", &home)
        .args(["add", "GATED", "--key", "API_KEY", "--env-file"])
        .arg(&env_file)
        .output()
        .unwrap();
    assert!(out.status.success());
    let req = bin()
        .env("CHALLA_HOME", &home)
        .args(["request", "GATED", "--agent", "tester"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&req.stdout).to_string();
    let id = text.split_whitespace().next().unwrap().to_string();
    let approve = bin()
        .env("CHALLA_HOME", &home)
        .env_remove("CHALLA_ALLOW_NONINTERACTIVE_APPROVE")
        .args(["approve", &id, "--yes"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!approve.status.success());
    assert!(String::from_utf8_lossy(&approve.stderr).contains("interactive terminal"));
}

#[test]
fn mcp_server_never_leaks_the_secret() {
    let dir = setup();
    let mut child = bin()
        .env("CHALLA_HOME", dir.path().join("home"))
        .args(["mcp", "--agent", "mcp-tester"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut rpc = |v: Value| -> Value {
        writeln!(stdin, "{}", v).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    let init = rpc(
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "challa");

    let tools = rpc(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}));
    let names: Vec<_> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&"run_with_secret".to_string()));
    assert!(
        !names.iter().any(|n| n.contains("get_secret")),
        "no tool may return a secret"
    );

    let list = rpc(
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_secrets","arguments":{}}}),
    );
    let list_text = list["result"]["content"][0]["text"].as_str().unwrap();
    assert!(list_text.contains("API_KEY"));
    assert!(!list_text.contains(SECRET));

    let run = rpc(
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run_with_secret","arguments":{
        "secret":"API_KEY","reason":"e2e","command": echo_env("API_KEY")}}}),
    );
    let run_text = run["result"]["content"][0]["text"].as_str().unwrap();
    assert!(run_text.contains("[REDACTED:API_KEY]"), "got: {run_text}");
    assert!(!run_text.contains(SECRET));
    assert_eq!(run["result"]["isError"], false);

    drop(stdin);
    let _ = child.wait();
}
