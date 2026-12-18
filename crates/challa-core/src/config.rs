use crate::{paths::Home, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

fn default_max_ttl() -> u64 {
    3600
}
fn default_ttl() -> u64 {
    600
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    /// Requests asking for longer than this are denied automatically.
    #[serde(default = "default_max_ttl")]
    pub max_ttl_secs: u64,
    /// Used when a request does not say how long it needs the grant.
    #[serde(default = "default_ttl")]
    pub default_ttl_secs: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_ttl_secs: default_max_ttl(),
            default_ttl_secs: default_ttl(),
        }
    }
}

/// What happens when an agent asks for a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Approval {
    /// Wait for a human (the default, and the safe choice).
    #[default]
    Ask,
    /// Grant immediately, within the policy limits.
    Auto,
    /// Never grant.
    Deny,
}

/// Where a secret value comes from. Challa never stores the value itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "kebab-case")]
pub enum Source {
    /// A `KEY=value` line in an env file.
    EnvFile { path: String, key: String },
    /// An environment variable of the Challa process.
    Env { var: String },
    /// A command that prints the secret on stdout, for example `bw get password github`.
    /// It is run directly, never through a shell.
    Command { command: Vec<String> },
}

impl Source {
    pub fn kind(&self) -> &'static str {
        match self {
            Source::EnvFile { .. } => "env-file",
            Source::Env { .. } => "env",
            Source::Command { .. } => "command",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretDef {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub approval: Approval,
    /// If not empty, only these executables may receive the secret.
    #[serde(default)]
    pub allowed_commands: Vec<String>,
    #[serde(flatten)]
    pub source: Source,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub policy: Policy,
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretDef>,
}

/// Names double as environment variable names, so keep them portable.
pub fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

impl Config {
    pub fn load(home: &Home) -> Result<Self> {
        let path = home.config_path();
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        let cfg: Config =
            toml::from_str(&text).map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn save(&self, home: &Home) -> Result<()> {
        home.ensure()?;
        let text = toml::to_string_pretty(self).map_err(|e| Error::Config(e.to_string()))?;
        std::fs::write(home.config_path(), text)?;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        for (name, def) in &self.secrets {
            if !valid_env_name(name) {
                return Err(Error::Config(format!(
                    "secret name '{name}' must be letters, digits and underscores"
                )));
            }
            if let Source::Command { command } = &def.source {
                if command.is_empty() {
                    return Err(Error::Config(format!(
                        "secret '{name}' has an empty command"
                    )));
                }
            }
        }
        if self.policy.max_ttl_secs == 0 {
            return Err(Error::Config("policy.max_ttl_secs must be above 0".into()));
        }
        Ok(())
    }
}
