//! Challa core: let an agent *use* a secret without ever *seeing* it.
//!
//! The pieces:
//! - [`config`]: which secrets exist and where they come from
//! - [`state`]: access requests and grants, stored on disk under a file lock
//! - [`audit`]: append-only, hash-chained log of everything that happens
//! - [`source`]: fetches a secret value from its source at the moment of use
//! - [`redact`]: masks secret values in output before it goes back to a model
//! - [`broker`]: ties it together (request, approve, run with injection)

pub mod audit;
pub mod broker;
pub mod config;
pub mod error;
pub mod paths;
pub mod redact;
pub mod source;
pub mod state;

pub use error::{Error, Result};

use std::time::{SystemTime, UNIX_EPOCH};

/// Current time as unix seconds.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format unix seconds as an RFC 3339 UTC timestamp.
pub fn fmt_ts(ts: u64) -> String {
    use time::format_description::well_known::Rfc3339;
    time::OffsetDateTime::from_unix_timestamp(ts as i64)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| ts.to_string())
}

/// Format a number of seconds as a short human string such as `9m 12s`.
pub fn fmt_duration(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    match (h, m) {
        (0, 0) => format!("{s}s"),
        (0, _) => format!("{m}m {s:02}s"),
        _ => format!("{h}h {m:02}m"),
    }
}
