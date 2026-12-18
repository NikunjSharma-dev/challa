mod mcp;

use anyhow::{bail, Context, Result};
use challa_core::audit;
use challa_core::broker::Broker;
use challa_core::config::{valid_env_name, Approval, Config, SecretDef, Source};
use challa_core::paths::Home;
use challa_core::state::{Request, Scope, Status};
use challa_core::{fmt_duration, fmt_ts, now};
use clap::{Parser, Subcommand, ValueEnum};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "challa",
    version,
    about = "Secrets access for AI agents: use a secret without seeing it"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum ApprovalArg {
    Ask,
    Auto,
    Deny,
}

#[derive(Clone, Copy, ValueEnum)]
enum ScopeArg {
    Once,
    Ttl,
}

impl From<ScopeArg> for Scope {
    fn from(s: ScopeArg) -> Scope {
        match s {
            ScopeArg::Once => Scope::Once,
            ScopeArg::Ttl => Scope::Ttl,
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the Challa home directory and a starter config
    Init,
    /// Register a secret by reference (the value is never stored by Challa)
    Add {
        /// Name of the secret, also the default environment variable name
        name: String,
        /// Read the value from a KEY=value line in this env file
        #[arg(long, value_name = "PATH")]
        env_file: Option<PathBuf>,
        /// Key inside the env file (defaults to NAME)
        #[arg(long)]
        key: Option<String>,
        /// Read the value from this environment variable of the Challa process
        #[arg(long, value_name = "VAR")]
        env: Option<String>,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, value_enum, default_value_t = ApprovalArg::Ask)]
        approval: ApprovalArg,
        /// Only allow these executables to receive the secret (repeatable)
        #[arg(long = "allow", value_name = "EXE")]
        allow: Vec<String>,
        /// Or: a command that prints the value, after `--`, e.g. `-- bw get password github`
        #[arg(last = true)]
        cmd: Vec<String>,
    },
    /// List registered secrets (names and sources only)
    Secrets,
    /// Ask for access without running anything
    Request {
        secret: String,
        #[arg(long)]
        agent: String,
        #[arg(long, default_value = "")]
        reason: String,
        #[arg(long, value_enum, default_value_t = ScopeArg::Once)]
        scope: ScopeArg,
        #[arg(long)]
        ttl: Option<u64>,
    },
    /// Show requests waiting for a decision
    Pending,
    /// Show requests and grants
    List {
        /// Include finished ones
        #[arg(long)]
        all: bool,
    },
    /// Approve a pending request (needs a terminal)
    Approve {
        id: String,
        /// Override the duration in seconds
        #[arg(long)]
        ttl: Option<u64>,
        /// Skip the confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },
    /// Deny a pending request
    Deny { id: String },
    /// Cancel a pending or approved grant
    Revoke { id: String },
    /// Run a command with a secret injected as an environment variable
    Run {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        secret: Option<String>,
        /// Use an existing approved request instead of creating one
        #[arg(long)]
        request: Option<String>,
        #[arg(long, default_value = "")]
        reason: String,
        /// Environment variable name for the child (defaults to the secret name)
        #[arg(long, value_name = "NAME")]
        env: Option<String>,
        #[arg(long, value_enum, default_value_t = ScopeArg::Once)]
        scope: ScopeArg,
        #[arg(long)]
        ttl: Option<u64>,
        /// Seconds to wait for approval
        #[arg(long, default_value_t = 120)]
        wait: u64,
        /// Seconds the command may run
        #[arg(long, default_value_t = 120)]
        timeout: u64,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Inspect the audit log
    Audit {
        #[command(subcommand)]
        sub: AuditCmd,
    },
    /// Serve the MCP protocol on stdin/stdout for an AI agent
    Mcp {
        /// Identity recorded for this agent
        #[arg(long, default_value = "mcp-agent")]
        agent: String,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Print recent entries
    Show {
        #[arg(long, default_value_t = 20)]
        tail: usize,
    },
    /// Check that the hash chain is intact
    Verify,
}

fn main() {
    if let Err(e) = real_main() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn broker() -> Result<Broker> {
    Ok(Broker::new(Home::discover()?)?)
}

fn real_main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Init => init(),
        Cmd::Add {
            name,
            env_file,
            key,
            env,
            description,
            approval,
            allow,
            cmd,
        } => add(name, env_file, key, env, description, approval, allow, cmd),
        Cmd::Secrets => secrets(),
        Cmd::Request {
            secret,
            agent,
            reason,
            scope,
            ttl,
        } => {
            let r = broker()?.request(&agent, &secret, &reason, scope.into(), ttl)?;
            print_request(&r);
            if r.status == Status::Pending {
                println!("waiting for a human: challa approve {}", r.id);
            }
            Ok(())
        }
        Cmd::Pending => list(false, true),
        Cmd::List { all } => list(all, false),
        Cmd::Approve { id, ttl, yes } => approve(&id, ttl, yes),
        Cmd::Deny { id } => {
            let r = broker()?.deny(&id)?;
            println!("denied {} ({} -> {})", r.id, r.agent, r.secret);
            Ok(())
        }
        Cmd::Revoke { id } => {
            let r = broker()?.revoke(&id)?;
            println!("revoked {} ({} -> {})", r.id, r.agent, r.secret);
            Ok(())
        }
        Cmd::Run {
            agent,
            secret,
            request,
            reason,
            env,
            scope,
            ttl,
            wait,
            timeout,
            command,
        } => run(
            agent, secret, request, reason, env, scope, ttl, wait, timeout, command,
        ),
        Cmd::Audit { sub } => audit_cmd(sub),
        Cmd::Mcp { agent } => mcp::serve(broker()?, agent),
    }
}

fn init() -> Result<()> {
    let home = Home::discover()?;
    home.ensure()?;
    let path = home.config_path();
    if path.exists() {
        println!("already set up: {}", path.display());
        return Ok(());
    }
    std::fs::write(
        &path,
        "# Challa config. Add secrets with `challa add`, or edit this file.\n\
         # Values are never stored here, only where to find them.\n\n\
         [policy]\nmax_ttl_secs = 3600\ndefault_ttl_secs = 600\n",
    )?;
    println!("created {}", path.display());
    println!("next: challa add MY_KEY --env-file ~/project/.env");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn add(
    name: String,
    env_file: Option<PathBuf>,
    key: Option<String>,
    env: Option<String>,
    description: String,
    approval: ApprovalArg,
    allow: Vec<String>,
    cmd: Vec<String>,
) -> Result<()> {
    if !valid_env_name(&name) {
        bail!("name must be letters, digits and underscores, and not start with a digit");
    }
    let source = match (env_file, env, cmd.is_empty()) {
        (Some(path), None, true) => {
            let path = std::fs::canonicalize(&path)
                .with_context(|| format!("cannot find {}", path.display()))?;
            Source::EnvFile {
                path: path.to_string_lossy().to_string(),
                key: key.unwrap_or_else(|| name.clone()),
            }
        }
        (None, Some(var), true) => Source::Env { var },
        (None, None, false) => Source::Command { command: cmd },
        _ => bail!("give exactly one source: --env-file PATH, --env VAR, or `-- COMMAND...`"),
    };
    let home = Home::discover()?;
    let mut cfg = Config::load(&home)?;
    let approval = match approval {
        ApprovalArg::Ask => Approval::Ask,
        ApprovalArg::Auto => Approval::Auto,
        ApprovalArg::Deny => Approval::Deny,
    };
    cfg.secrets.insert(
        name.clone(),
        SecretDef {
            description,
            approval,
            allowed_commands: allow,
            source,
        },
    );
    cfg.validate()?;
    cfg.save(&home)?;
    println!("added {name}");
    Ok(())
}

fn secrets() -> Result<()> {
    let b = broker()?;
    if b.config.secrets.is_empty() {
        println!("no secrets yet. Try: challa add MY_KEY --env-file path/to/.env");
    }
    for (name, def) in &b.config.secrets {
        let allowed = if def.allowed_commands.is_empty() {
            "any command".to_string()
        } else {
            def.allowed_commands.join(",")
        };
        println!(
            "{name:<24} source={:<9} approval={:<5} allowed={allowed}  {}",
            def.source.kind(),
            format!("{:?}", def.approval).to_lowercase(),
            def.description
        );
    }
    Ok(())
}

fn print_request(r: &Request) {
    let at = now();
    let left = r
        .expires_at
        .map(|e| fmt_duration(e.saturating_sub(at)))
        .unwrap_or_else(|| "-".into());
    println!(
        "{}  {:<9} {:<14} -> {:<22} {:<5} expires={}",
        r.id,
        r.display_status(at),
        r.agent,
        r.secret,
        format!("{:?}", r.scope).to_lowercase(),
        left
    );
    if !r.reason.is_empty() {
        println!("    reason: {}", r.reason);
    }
    if !r.note.is_empty() {
        println!("    note: {}", r.note);
    }
}

fn list(all: bool, only_pending: bool) -> Result<()> {
    let at = now();
    let mut shown = 0;
    for r in broker()?.list()? {
        let live = matches!(r.status, Status::Pending)
            || (r.status == Status::Approved && !r.is_expired(at));
        if (only_pending && r.status != Status::Pending) || (!all && !only_pending && !live) {
            continue;
        }
        print_request(&r);
        shown += 1;
    }
    if shown == 0 {
        println!("nothing to show");
    }
    Ok(())
}

fn approve(id: &str, ttl: Option<u64>, yes: bool) -> Result<()> {
    // Approval is a human decision. Requiring a terminal stops an agent that only has a
    // non-interactive shell from approving its own request.
    if !std::io::stdin().is_terminal()
        && std::env::var("CHALLA_ALLOW_NONINTERACTIVE_APPROVE").as_deref() != Ok("1")
    {
        bail!("approval needs an interactive terminal");
    }
    let b = broker()?;
    let r = b.get(id)?;
    print_request(&r);
    if !yes {
        print!("approve? [y/N] ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if !matches!(line.trim().to_lowercase().as_str(), "y" | "yes") {
            println!("not approved");
            return Ok(());
        }
    }
    let r = b.approve(id, ttl)?;
    println!("approved {} for {}", r.id, fmt_duration(r.ttl_secs));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run(
    agent: String,
    secret: Option<String>,
    request: Option<String>,
    reason: String,
    env: Option<String>,
    scope: ScopeArg,
    ttl: Option<u64>,
    wait: u64,
    timeout: u64,
    command: Vec<String>,
) -> Result<()> {
    let b = broker()?;
    let id = match (request, secret) {
        (Some(id), _) => id,
        (None, Some(secret)) => b.request(&agent, &secret, &reason, scope.into(), ttl)?.id,
        (None, None) => bail!("give --secret NAME or --request ID"),
    };
    let mut r = b.get(&id)?;
    if r.status == Status::Pending {
        eprintln!("waiting for approval of {id}. In another terminal run: challa approve {id}");
        r = b.wait_for_decision(&id, Duration::from_secs(wait))?;
    }
    if r.status != Status::Approved {
        bail!(
            "request {id} is {}{}",
            r.status.as_str(),
            if r.note.is_empty() {
                String::new()
            } else {
                format!(": {}", r.note)
            }
        );
    }
    let out = b.run(
        &id,
        &agent,
        &command,
        env.as_deref(),
        Duration::from_secs(timeout),
    )?;
    print!("{}", out.stdout);
    eprint!("{}", out.stderr);
    if out.redactions > 0 {
        eprintln!(
            "challa: masked the secret {} time(s) in the output",
            out.redactions
        );
    }
    if out.timed_out {
        eprintln!("challa: command timed out after {timeout}s");
    }
    std::process::exit(out.exit_code.unwrap_or(1));
}

fn audit_cmd(sub: AuditCmd) -> Result<()> {
    let home = Home::discover()?;
    match sub {
        AuditCmd::Verify => {
            let n = audit::verify(&home.audit_path())?;
            println!("ok: {n} entries, hash chain intact");
        }
        AuditCmd::Show { tail } => {
            let entries = audit::read_all(&home.audit_path())?;
            for e in entries.iter().skip(entries.len().saturating_sub(tail)) {
                println!(
                    "{:>4}  {}  {:<18} {:<14} {:<22} {} {}",
                    e.seq,
                    fmt_ts(e.ts),
                    e.event,
                    e.agent,
                    e.secret,
                    e.request_id,
                    e.detail
                );
            }
        }
    }
    Ok(())
}
