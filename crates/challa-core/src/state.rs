use crate::{audit::AuditLog, paths::Home, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pending,
    Approved,
    Denied,
    Revoked,
    /// A read-once grant that has been used.
    Consumed,
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Pending => "pending",
            Status::Approved => "approved",
            Status::Denied => "denied",
            Status::Revoked => "revoked",
            Status::Consumed => "consumed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// One use, then the grant is spent.
    Once,
    /// Any number of uses until it expires.
    Ttl,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub id: String,
    pub agent: String,
    pub secret: String,
    pub reason: String,
    pub scope: Scope,
    pub ttl_secs: u64,
    pub status: Status,
    pub created_at: u64,
    pub decided_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub uses: u32,
    pub note: String,
}

impl Request {
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|e| now >= e)
    }

    /// Like `status`, but shows an approved grant that ran out of time as `expired`.
    pub fn display_status(&self, now: u64) -> &'static str {
        if self.status == Status::Approved && self.is_expired(now) {
            "expired"
        } else {
            self.status.as_str()
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct State {
    pub requests: Vec<Request>,
}

/// On-disk state guarded by an exclusive file lock, so the CLI, the MCP server and
/// several agents can share one home directory safely.
pub struct Store {
    home: Home,
}

impl Store {
    pub fn new(home: Home) -> Result<Self> {
        home.ensure()?;
        Ok(Self { home })
    }

    pub fn home(&self) -> &Home {
        &self.home
    }

    /// Run `f` with the lock held. State is saved only if `f` succeeds.
    pub fn with_lock<T>(
        &self,
        f: impl FnOnce(&mut State, &mut AuditLog) -> Result<T>,
    ) -> Result<T> {
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.home.lock_path())?;
        lock.lock()?;
        let mut state = self.load()?;
        let mut audit = AuditLog::open(self.home.audit_path())?;
        let out = f(&mut state, &mut audit)?;
        self.save(&state)?;
        Ok(out)
    }

    fn load(&self) -> Result<State> {
        match std::fs::read_to_string(self.home.state_path()) {
            Ok(text) if !text.trim().is_empty() => Ok(serde_json::from_str(&text)?),
            Ok(_) => Ok(State::default()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(e.into()),
        }
    }

    fn save(&self, state: &State) -> Result<()> {
        let tmp = self.home.dir().join("state.json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(state)?)?;
        std::fs::rename(&tmp, self.home.state_path())?;
        Ok(())
    }
}
