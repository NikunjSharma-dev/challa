//! The broker: requests, approvals, and running a command with a secret injected.
//!
//! Design rules:
//! - There is no function that hands a secret value to the caller. The value goes straight
//!   into the child process environment and output is redacted before it is returned.
//! - Every decision is written to the audit log.
//! - Fail closed: anything unexpected is a denial.

use crate::config::{valid_env_name, Approval, Config, SecretDef};
use crate::paths::Home;
use crate::redact::Redactor;
use crate::state::{Request, Scope, Status, Store};
use crate::{now, source, Error, Result};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Most output we keep from a command, per stream.
const OUTPUT_CAP: usize = 1024 * 1024;

pub struct Broker {
    pub store: Store,
    pub config: Config,
}

#[derive(Debug)]
pub struct RunOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub redactions: usize,
    pub timed_out: bool,
}

fn new_id(seed: usize) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let digest = Sha256::digest(format!("{nanos}:{}:{seed}", std::process::id()));
    format!("req_{}", &hex::encode(digest)[..8])
}

fn approve_in_place(r: &mut Request, at: u64, ttl: u64) {
    r.status = Status::Approved;
    r.decided_at = Some(at);
    r.ttl_secs = ttl;
    r.expires_at = Some(at + ttl);
    r.uses = match r.scope {
        Scope::Once => 1,
        Scope::Ttl => u32::MAX,
    };
}

fn deny_in_place(r: &mut Request, at: u64, why: &str) {
    r.status = Status::Denied;
    r.decided_at = Some(at);
    r.note = why.to_string();
}

fn exe_name(cmd: &str) -> String {
    let base = std::path::Path::new(cmd)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| cmd.to_string());
    let lower = base.to_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

fn command_allowed(def: &SecretDef, cmd: &str) -> bool {
    def.allowed_commands.is_empty()
        || def
            .allowed_commands
            .iter()
            .any(|a| exe_name(a) == exe_name(cmd))
}

impl Broker {
    pub fn new(home: Home) -> Result<Self> {
        let config = Config::load(&home)?;
        Self::with_config(home, config)
    }

    pub fn with_config(home: Home, config: Config) -> Result<Self> {
        Ok(Self {
            store: Store::new(home)?,
            config,
        })
    }

    fn def(&self, secret: &str) -> Result<&SecretDef> {
        self.config
            .secrets
            .get(secret)
            .ok_or_else(|| Error::NotFound(format!("secret '{secret}'")))
    }

    /// Ask for access. The outcome depends on the secret's approval setting and the policy.
    pub fn request(
        &self,
        agent: &str,
        secret: &str,
        reason: &str,
        scope: Scope,
        ttl: Option<u64>,
    ) -> Result<Request> {
        let approval = self.def(secret)?.approval;
        let ttl = ttl.unwrap_or(self.config.policy.default_ttl_secs);
        let max = self.config.policy.max_ttl_secs;
        let reason: String = reason.chars().take(500).collect();
        self.store.with_lock(|st, audit| {
            let at = now();
            let mut r = Request {
                id: new_id(st.requests.len()),
                agent: agent.into(),
                secret: secret.into(),
                reason: reason.clone(),
                scope,
                ttl_secs: ttl,
                status: Status::Pending,
                created_at: at,
                decided_at: None,
                expires_at: None,
                uses: 0,
                note: String::new(),
            };
            audit.append("requested", agent, secret, &r.id, &reason)?;
            if ttl == 0 || ttl > max {
                let why = format!("ttl {ttl}s is outside the policy limit of {max}s");
                deny_in_place(&mut r, at, &why);
                audit.append("denied_by_policy", agent, secret, &r.id, &why)?;
            } else {
                match approval {
                    Approval::Deny => {
                        deny_in_place(&mut r, at, "this secret is not available to agents");
                        audit.append("denied_by_policy", agent, secret, &r.id, &r.note)?;
                    }
                    Approval::Auto => {
                        approve_in_place(&mut r, at, ttl);
                        audit.append("auto_approved", agent, secret, &r.id, "policy: auto")?;
                    }
                    Approval::Ask => {}
                }
            }
            st.requests.push(r.clone());
            Ok(r)
        })
    }

    pub fn get(&self, id: &str) -> Result<Request> {
        self.store.with_lock(|st, _| {
            st.requests
                .iter()
                .find(|r| r.id == id)
                .cloned()
                .ok_or_else(|| Error::NotFound(format!("request '{id}'")))
        })
    }

    pub fn list(&self) -> Result<Vec<Request>> {
        self.store.with_lock(|st, _| Ok(st.requests.clone()))
    }

    /// A human approves a pending request, optionally with a different duration.
    pub fn approve(&self, id: &str, ttl: Option<u64>) -> Result<Request> {
        let max = self.config.policy.max_ttl_secs;
        self.store.with_lock(|st, audit| {
            let r = st
                .requests
                .iter_mut()
                .find(|r| r.id == id)
                .ok_or_else(|| Error::NotFound(format!("request '{id}'")))?;
            if r.status != Status::Pending {
                return Err(Error::Denied(format!(
                    "request {id} is already {}",
                    r.status.as_str()
                )));
            }
            let ttl = ttl.unwrap_or(r.ttl_secs);
            if ttl == 0 || ttl > max {
                return Err(Error::Denied(format!(
                    "ttl {ttl}s is outside the policy limit of {max}s"
                )));
            }
            approve_in_place(r, now(), ttl);
            audit.append(
                "approved",
                &r.agent,
                &r.secret,
                &r.id,
                &format!("ttl {ttl}s"),
            )?;
            Ok(r.clone())
        })
    }

    pub fn deny(&self, id: &str) -> Result<Request> {
        self.store.with_lock(|st, audit| {
            let r = st
                .requests
                .iter_mut()
                .find(|r| r.id == id)
                .ok_or_else(|| Error::NotFound(format!("request '{id}'")))?;
            if r.status != Status::Pending {
                return Err(Error::Denied(format!(
                    "request {id} is already {}",
                    r.status.as_str()
                )));
            }
            deny_in_place(r, now(), "denied by a human");
            audit.append("denied", &r.agent, &r.secret, &r.id, "")?;
            Ok(r.clone())
        })
    }

    /// Cancel a grant that is still pending or approved.
    pub fn revoke(&self, id: &str) -> Result<Request> {
        self.store.with_lock(|st, audit| {
            let r = st
                .requests
                .iter_mut()
                .find(|r| r.id == id)
                .ok_or_else(|| Error::NotFound(format!("request '{id}'")))?;
            if !matches!(r.status, Status::Pending | Status::Approved) {
                return Err(Error::Denied(format!(
                    "request {id} is already {}",
                    r.status.as_str()
                )));
            }
            r.status = Status::Revoked;
            r.decided_at = Some(now());
            audit.append("revoked", &r.agent, &r.secret, &r.id, "")?;
            Ok(r.clone())
        })
    }

    /// Block until a human decides, or the timeout passes.
    pub fn wait_for_decision(&self, id: &str, timeout: Duration) -> Result<Request> {
        let start = Instant::now();
        loop {
            let r = self.get(id)?;
            if r.status != Status::Pending {
                return Ok(r);
            }
            if start.elapsed() >= timeout {
                return Err(Error::Timeout);
            }
            thread::sleep(Duration::from_millis(300));
        }
    }

    fn log(&self, event: &str, r: &Request, detail: &str) -> Result<()> {
        self.store
            .with_lock(|_, audit| audit.append(event, &r.agent, &r.secret, &r.id, detail))
    }

    /// Run `command` with the secret injected as an environment variable and return
    /// redacted output. Uses up one use of the grant before anything is fetched.
    pub fn run(
        &self,
        id: &str,
        agent: &str,
        command: &[String],
        env_name: Option<&str>,
        timeout: Duration,
    ) -> Result<RunOutput> {
        if command.is_empty() {
            return Err(Error::Config("no command given".into()));
        }
        let program = command[0].clone();
        let request = self.store.with_lock(|st, audit| {
            let at = now();
            let r = st
                .requests
                .iter_mut()
                .find(|r| r.id == id)
                .ok_or_else(|| Error::NotFound(format!("request '{id}'")))?;
            let def = self.def(&r.secret)?;
            let rejected = |audit: &mut crate::audit::AuditLog, r: &Request, why: &str| {
                let _ = audit.append("use_rejected", &r.agent, &r.secret, &r.id, why);
                Err(Error::Denied(why.to_string()))
            };
            if r.agent != agent {
                return rejected(audit, r, "this grant belongs to a different agent");
            }
            if r.status != Status::Approved {
                let why = format!("grant is {}", r.status.as_str());
                return rejected(audit, r, &why);
            }
            if r.is_expired(at) {
                return rejected(audit, r, "grant has expired");
            }
            if !command_allowed(def, &program) {
                let why = format!(
                    "'{}' is not an allowed command for this secret",
                    exe_name(&program)
                );
                return rejected(audit, r, &why);
            }
            if r.uses == 0 {
                return rejected(audit, r, "grant has no uses left");
            }
            r.uses -= 1;
            if r.uses == 0 {
                r.status = Status::Consumed;
            }
            audit.append(
                "grant_used",
                &r.agent,
                &r.secret,
                &r.id,
                &exe_name(&program),
            )?;
            Ok(r.clone())
        })?;

        let def = self.def(&request.secret)?;
        let value = match source::fetch(&request.secret, def) {
            Ok(v) => v,
            Err(e) => {
                self.log("source_error", &request, &e.to_string())?;
                return Err(e);
            }
        };
        let var = env_name.unwrap_or(&request.secret);
        if !valid_env_name(var) {
            return Err(Error::Config(format!(
                "'{var}' is not a valid environment variable name"
            )));
        }

        let (exit_code, out, err, timed_out) = exec_capture(command, var, &value, timeout)?;
        let mut redactor = Redactor::new();
        redactor.add(&request.secret, &value);
        let (stdout, n1) = redactor.apply(&String::from_utf8_lossy(&out));
        let (stderr, n2) = redactor.apply(&String::from_utf8_lossy(&err));
        let redactions = n1 + n2;
        self.log(
            "command_finished",
            &request,
            &format!("exit={exit_code:?} redactions={redactions} timed_out={timed_out}"),
        )?;
        Ok(RunOutput {
            exit_code,
            stdout,
            stderr,
            redactions,
            timed_out,
        })
    }
}

fn drain(mut r: impl Read) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                // Keep reading so the child never blocks on a full pipe, but stop storing.
                let room = OUTPUT_CAP.saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..n.min(room)]);
            }
        }
    }
    kept
}

#[allow(clippy::type_complexity)]
fn exec_capture(
    command: &[String],
    env_name: &str,
    value: &str,
    timeout: Duration,
) -> Result<(Option<i32>, Vec<u8>, Vec<u8>, bool)> {
    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .env(env_name, value)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::Source(format!("cannot start '{}': {e}", command[0])))?;
    let so = child.stdout.take().expect("piped stdout");
    let se = child.stderr.take().expect("piped stderr");
    let t_out = thread::spawn(move || drain(so));
    let t_err = thread::spawn(move || drain(se));

    let start = Instant::now();
    let (mut code, mut timed_out) = (None, false);
    loop {
        match child.try_wait()? {
            Some(status) => {
                code = status.code();
                break;
            }
            None if start.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                timed_out = true;
                break;
            }
            None => thread::sleep(Duration::from_millis(20)),
        }
    }
    let out = t_out.join().unwrap_or_default();
    let err = t_err.join().unwrap_or_default();
    Ok((code, out, err, timed_out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Policy, Source};
    use std::collections::BTreeMap;

    const SECRET: &str = "s3cr3t-value-123";

    fn echo_env(var: &str) -> Vec<String> {
        if cfg!(windows) {
            vec!["cmd".into(), "/C".into(), format!("echo %{var}%")]
        } else {
            vec!["sh".into(), "-c".into(), format!("echo \"${var}\"")]
        }
    }

    fn setup(approval: Approval, allowed: &[&str]) -> (tempfile::TempDir, Broker) {
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join(".env");
        std::fs::write(&env_file, format!("TOKEN={SECRET}\n")).unwrap();
        let mut secrets = BTreeMap::new();
        secrets.insert(
            "TOKEN".to_string(),
            SecretDef {
                description: String::new(),
                approval,
                allowed_commands: allowed.iter().map(|s| s.to_string()).collect(),
                source: Source::EnvFile {
                    path: env_file.to_string_lossy().to_string(),
                    key: "TOKEN".into(),
                },
            },
        );
        let cfg = Config {
            policy: Policy::default(),
            secrets,
        };
        let broker = Broker::with_config(Home::at(dir.path().join("home")), cfg).unwrap();
        (dir, broker)
    }

    #[test]
    fn ask_then_approve_then_run_redacts_the_secret() {
        let (_d, b) = setup(Approval::Ask, &[]);
        let r = b
            .request("bot", "TOKEN", "test", Scope::Once, None)
            .unwrap();
        assert_eq!(r.status, Status::Pending);
        // not usable until approved
        assert!(b
            .run(
                &r.id,
                "bot",
                &echo_env("TOKEN"),
                None,
                Duration::from_secs(10)
            )
            .is_err());
        b.approve(&r.id, None).unwrap();
        let out = b
            .run(
                &r.id,
                "bot",
                &echo_env("TOKEN"),
                None,
                Duration::from_secs(10),
            )
            .unwrap();
        assert!(
            out.stdout.contains("[REDACTED:TOKEN]"),
            "got: {}",
            out.stdout
        );
        assert!(!out.stdout.contains(SECRET));
        assert!(out.redactions >= 1);
        assert!(crate::audit::verify(&b.store.home().audit_path()).unwrap() > 3);
    }

    #[test]
    fn read_once_grant_cannot_be_reused() {
        let (_d, b) = setup(Approval::Auto, &[]);
        let r = b.request("bot", "TOKEN", "", Scope::Once, None).unwrap();
        assert_eq!(r.status, Status::Approved);
        b.run(
            &r.id,
            "bot",
            &echo_env("TOKEN"),
            None,
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(b.get(&r.id).unwrap().status, Status::Consumed);
        assert!(b
            .run(
                &r.id,
                "bot",
                &echo_env("TOKEN"),
                None,
                Duration::from_secs(10)
            )
            .is_err());
    }

    #[test]
    fn ttl_grant_allows_repeated_use_until_revoked() {
        let (_d, b) = setup(Approval::Auto, &[]);
        let r = b.request("bot", "TOKEN", "", Scope::Ttl, Some(60)).unwrap();
        for _ in 0..3 {
            b.run(
                &r.id,
                "bot",
                &echo_env("TOKEN"),
                None,
                Duration::from_secs(10),
            )
            .unwrap();
        }
        b.revoke(&r.id).unwrap();
        assert!(b
            .run(
                &r.id,
                "bot",
                &echo_env("TOKEN"),
                None,
                Duration::from_secs(10)
            )
            .is_err());
    }

    #[test]
    fn grant_is_bound_to_its_agent() {
        let (_d, b) = setup(Approval::Auto, &[]);
        let r = b.request("bot", "TOKEN", "", Scope::Once, None).unwrap();
        assert!(b
            .run(
                &r.id,
                "other",
                &echo_env("TOKEN"),
                None,
                Duration::from_secs(10)
            )
            .is_err());
        // the failed attempt must not have spent the grant
        assert_eq!(b.get(&r.id).unwrap().status, Status::Approved);
    }

    #[test]
    fn policy_denies_long_ttl_and_deny_secrets() {
        let (_d, b) = setup(Approval::Auto, &[]);
        let r = b
            .request("bot", "TOKEN", "", Scope::Ttl, Some(999_999))
            .unwrap();
        assert_eq!(r.status, Status::Denied);
        let (_d2, b2) = setup(Approval::Deny, &[]);
        let r2 = b2.request("bot", "TOKEN", "", Scope::Once, None).unwrap();
        assert_eq!(r2.status, Status::Denied);
    }

    #[test]
    fn allowed_commands_are_enforced() {
        let (_d, b) = setup(Approval::Auto, &["curl"]);
        let r = b.request("bot", "TOKEN", "", Scope::Ttl, Some(60)).unwrap();
        let err = b
            .run(
                &r.id,
                "bot",
                &echo_env("TOKEN"),
                None,
                Duration::from_secs(10),
            )
            .unwrap_err();
        assert!(err.to_string().contains("not an allowed command"));
    }

    #[test]
    fn unknown_secret_is_rejected() {
        let (_d, b) = setup(Approval::Auto, &[]);
        assert!(b.request("bot", "NOPE", "", Scope::Once, None).is_err());
    }

    #[test]
    fn cannot_approve_twice() {
        let (_d, b) = setup(Approval::Ask, &[]);
        let r = b.request("bot", "TOKEN", "", Scope::Once, None).unwrap();
        b.approve(&r.id, None).unwrap();
        assert!(b.approve(&r.id, None).is_err());
        assert!(b.deny(&r.id).is_err());
    }

    #[test]
    fn config_round_trips_through_toml() {
        let (_d, b) = setup(Approval::Ask, &["curl"]);
        let text = toml::to_string_pretty(&b.config).unwrap();
        let back: Config = toml::from_str(&text).unwrap();
        assert_eq!(
            back.secrets["TOKEN"].allowed_commands,
            vec!["curl".to_string()]
        );
        assert!(matches!(
            back.secrets["TOKEN"].source,
            Source::EnvFile { .. }
        ));
    }
}
