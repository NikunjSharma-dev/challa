use crate::config::{SecretDef, Source};
use crate::{Error, Result};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// Fetch a secret value from its source. The value is wiped from memory when dropped.
pub fn fetch(name: &str, def: &SecretDef) -> Result<Zeroizing<String>> {
    let value = match &def.source {
        Source::Env { var } => std::env::var(var).map_err(|_| {
            Error::Source(format!("'{name}': environment variable {var} is not set"))
        })?,
        Source::EnvFile { path, key } => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| Error::Source(format!("'{name}': cannot read {path}: {e}")))?;
            parse_env_file(&text, key)
                .ok_or_else(|| Error::Source(format!("'{name}': key {key} not found in {path}")))?
        }
        Source::Command { command } => {
            let output = Command::new(&command[0])
                .args(&command[1..])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .map_err(|e| Error::Source(format!("'{name}': cannot run {}: {e}", command[0])))?;
            if !output.status.success() {
                return Err(Error::Source(format!(
                    "'{name}': {} exited with {}",
                    command[0], output.status
                )));
            }
            let text = String::from_utf8(output.stdout)
                .map_err(|_| Error::Source(format!("'{name}': command output is not UTF-8")))?;
            text.trim_end_matches(['\n', '\r']).to_string()
        }
    };
    if value.is_empty() {
        return Err(Error::Source(format!("'{name}': the value is empty")));
    }
    Ok(Zeroizing::new(value))
}

/// Parse `KEY=value` lines: `export` prefixes, quotes and trailing comments are handled.
pub fn parse_env_file(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let l = l.strip_prefix("export ").unwrap_or(l).trim_start();
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        if k.trim() != key {
            continue;
        }
        let v = v.trim();
        let quoted = v.len() >= 2
            && ((v.starts_with('"') && v.ends_with('"'))
                || (v.starts_with('\'') && v.ends_with('\'')));
        let v = if quoted {
            &v[1..v.len() - 1]
        } else if let Some(i) = v.find(" #") {
            v[..i].trim_end()
        } else {
            v
        };
        return Some(v.to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_env_file_forms() {
        let t = "# c\nA=1\nexport B=\"two words\"\nC='x' \nD=val # note\nE=\n";
        assert_eq!(parse_env_file(t, "A").as_deref(), Some("1"));
        assert_eq!(parse_env_file(t, "B").as_deref(), Some("two words"));
        assert_eq!(parse_env_file(t, "C").as_deref(), Some("x"));
        assert_eq!(parse_env_file(t, "D").as_deref(), Some("val"));
        assert_eq!(parse_env_file(t, "E").as_deref(), Some(""));
        assert_eq!(parse_env_file(t, "Z"), None);
    }
}
