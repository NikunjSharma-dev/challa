//! A minimal MCP server over stdio (newline-delimited JSON-RPC 2.0).
//!
//! Tools: list_secrets, request_access, check_request, run_with_secret.
//! There is deliberately no tool that returns a secret value.

use anyhow::Result;
use challa_core::broker::Broker;
use challa_core::state::{Request, Scope, Status};
use challa_core::{now, Error};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::time::Duration;

const INSTRUCTIONS: &str = "Challa lets you use secrets without seeing them. \
Call list_secrets to see names, then run_with_secret to run a command with a secret injected \
as an environment variable (default name = the secret name; refer to it as $NAME in the \
command only if the command runs in a shell). Output comes back with the secret masked. \
A human may need to approve each request; if it is still pending, tell the user the request id.";

fn tools() -> Value {
    json!([
        {
            "name": "list_secrets",
            "description": "List the names and descriptions of secrets you may request. Never returns values.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "request_access",
            "description": "Ask for access to a secret without running anything. Returns a request id and its status.",
            "inputSchema": {"type": "object", "properties": {
                "secret": {"type": "string"},
                "reason": {"type": "string", "description": "Why you need it, shown to the human approver"},
                "scope": {"type": "string", "enum": ["once", "ttl"], "default": "once"},
                "ttl_secs": {"type": "integer", "minimum": 1}
            }, "required": ["secret", "reason"]}
        },
        {
            "name": "check_request",
            "description": "Check whether a request was approved.",
            "inputSchema": {"type": "object", "properties": {"request_id": {"type": "string"}}, "required": ["request_id"]}
        },
        {
            "name": "run_with_secret",
            "description": "Run a command with a secret injected as an environment variable. The command is an argv array and is not run through a shell. Output is returned with the secret masked.",
            "inputSchema": {"type": "object", "properties": {
                "secret": {"type": "string"},
                "request_id": {"type": "string", "description": "Reuse an approved request instead of creating a new one"},
                "reason": {"type": "string"},
                "command": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "env_name": {"type": "string", "description": "Environment variable name for the child process"},
                "scope": {"type": "string", "enum": ["once", "ttl"], "default": "once"},
                "ttl_secs": {"type": "integer", "minimum": 1},
                "wait_secs": {"type": "integer", "description": "How long to wait for a human to approve", "default": 60},
                "timeout_secs": {"type": "integer", "description": "How long the command may run", "default": 120}
            }, "required": ["command"]}
        }
    ])
}

fn text(body: impl Into<String>, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": body.into()}], "isError": is_error})
}

fn describe(r: &Request) -> Value {
    json!({
        "request_id": r.id,
        "status": r.display_status(now()),
        "secret": r.secret,
        "scope": r.scope,
        "ttl_secs": r.ttl_secs,
        "note": r.note,
    })
}

fn str_arg<'a>(a: &'a Value, k: &str) -> Option<&'a str> {
    a.get(k).and_then(Value::as_str)
}

fn scope_arg(a: &Value) -> Scope {
    if str_arg(a, "scope") == Some("ttl") {
        Scope::Ttl
    } else {
        Scope::Once
    }
}

fn call(b: &Broker, agent: &str, name: &str, a: &Value) -> Result<Value, Error> {
    match name {
        "list_secrets" => {
            let list: Vec<Value> = b
                .config
                .secrets
                .iter()
                .filter(|(_, d)| d.approval != challa_core::config::Approval::Deny)
                .map(|(n, d)| json!({"name": n, "description": d.description}))
                .collect();
            Ok(text(serde_json::to_string_pretty(&list)?, false))
        }
        "request_access" => {
            let secret =
                str_arg(a, "secret").ok_or_else(|| Error::Config("secret is required".into()))?;
            let reason = str_arg(a, "reason").unwrap_or("");
            let r = b.request(
                agent,
                secret,
                reason,
                scope_arg(a),
                a.get("ttl_secs").and_then(Value::as_u64),
            )?;
            Ok(text(serde_json::to_string_pretty(&describe(&r))?, false))
        }
        "check_request" => {
            let id = str_arg(a, "request_id")
                .ok_or_else(|| Error::Config("request_id is required".into()))?;
            let r = b.get(id)?;
            if r.agent != agent {
                return Err(Error::Denied(
                    "this request belongs to another agent".into(),
                ));
            }
            Ok(text(serde_json::to_string_pretty(&describe(&r))?, false))
        }
        "run_with_secret" => {
            let command: Vec<String> = a
                .get("command")
                .and_then(Value::as_array)
                .map(|v| {
                    v.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let id = match str_arg(a, "request_id") {
                Some(id) => id.to_string(),
                None => {
                    let secret = str_arg(a, "secret")
                        .ok_or_else(|| Error::Config("secret or request_id is required".into()))?;
                    let reason = str_arg(a, "reason").unwrap_or("");
                    b.request(
                        agent,
                        secret,
                        reason,
                        scope_arg(a),
                        a.get("ttl_secs").and_then(Value::as_u64),
                    )?
                    .id
                }
            };
            let mut r = b.get(&id)?;
            if r.agent != agent {
                return Err(Error::Denied(
                    "this request belongs to another agent".into(),
                ));
            }
            if r.status == Status::Pending {
                let wait = a
                    .get("wait_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(60)
                    .min(600);
                match b.wait_for_decision(&id, Duration::from_secs(wait)) {
                    Ok(done) => r = done,
                    Err(Error::Timeout) => {
                        return Ok(text(
                            format!(
                                "Still waiting for a human to approve request {id}. Tell the user to run `challa approve {id}`, then call run_with_secret again with request_id \"{id}\"."
                            ),
                            true,
                        ))
                    }
                    Err(e) => return Err(e),
                }
            }
            if r.status != Status::Approved {
                return Ok(text(
                    format!(
                        "Request {id} is {}{}",
                        r.status.as_str(),
                        if r.note.is_empty() {
                            String::new()
                        } else {
                            format!(": {}", r.note)
                        }
                    ),
                    true,
                ));
            }
            let timeout = a
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(120)
                .min(900);
            let out = b.run(
                &id,
                agent,
                &command,
                str_arg(a, "env_name"),
                Duration::from_secs(timeout),
            )?;
            let body = json!({
                "request_id": id,
                "exit_code": out.exit_code,
                "timed_out": out.timed_out,
                "secret_masked_times": out.redactions,
                "stdout": out.stdout,
                "stderr": out.stderr,
            });
            Ok(text(
                serde_json::to_string_pretty(&body)?,
                out.exit_code != Some(0),
            ))
        }
        other => Err(Error::NotFound(format!("tool '{other}'"))),
    }
}

fn write_line(out: &mut impl Write, v: &Value) -> Result<()> {
    writeln!(out, "{}", serde_json::to_string(v)?)?;
    out.flush()?;
    Ok(())
}

pub fn serve(broker: Broker, agent: String) -> Result<()> {
    eprintln!("challa mcp: serving as agent '{agent}'");
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                write_line(
                    &mut out,
                    &json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": format!("parse error: {e}")}}),
                )?;
                continue;
            }
        };
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        let result: Option<Result<Value, (i64, String)>> = match method {
            "initialize" => Some(Ok(json!({
                "protocolVersion": params.get("protocolVersion").and_then(Value::as_str).unwrap_or("2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "challa", "version": env!("CARGO_PKG_VERSION")},
                "instructions": INSTRUCTIONS,
            }))),
            "ping" => Some(Ok(json!({}))),
            "tools/list" => Some(Ok(json!({"tools": tools()}))),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                Some(Ok(match call(&broker, &agent, name, &args) {
                    Ok(v) => v,
                    Err(e) => text(e.to_string(), true),
                }))
            }
            m if m.starts_with("notifications/") => None,
            other => Some(Err((-32601, format!("method not found: {other}")))),
        };
        if let (Some(res), Some(id)) = (result, id) {
            let reply = match res {
                Ok(v) => json!({"jsonrpc": "2.0", "id": id, "result": v}),
                Err((code, message)) => {
                    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
                }
            };
            write_line(&mut out, &reply)?;
        }
    }
    Ok(())
}
