use crate::{Error, Result};
use std::path::{Path, PathBuf};

/// Where Challa keeps its config, state and audit log.
///
/// Defaults to `~/.challa`; override with the `CHALLA_HOME` environment variable.
#[derive(Clone, Debug)]
pub struct Home {
    dir: PathBuf,
}

impl Home {
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn discover() -> Result<Self> {
        if let Some(p) = std::env::var_os("CHALLA_HOME") {
            return Ok(Self::at(p));
        }
        let base = directories::BaseDirs::new()
            .ok_or_else(|| Error::Config("cannot determine the home directory".into()))?;
        Ok(Self::at(base.home_dir().join(".challa")))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
    pub fn config_path(&self) -> PathBuf {
        self.dir.join("config.toml")
    }
    pub fn state_path(&self) -> PathBuf {
        self.dir.join("state.json")
    }
    pub fn lock_path(&self) -> PathBuf {
        self.dir.join("state.lock")
    }
    pub fn audit_path(&self) -> PathBuf {
        self.dir.join("audit.log")
    }

    /// Create the directory, readable only by the current user on Unix.
    pub fn ensure(&self) -> Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
}
