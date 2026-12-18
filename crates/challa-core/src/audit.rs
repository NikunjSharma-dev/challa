//! Append-only, hash-chained audit log (one JSON object per line).
//!
//! Each entry stores the hash of the previous entry, so editing or removing an entry in
//! the middle of the log is detected by [`verify`]. Removing entries from the very end
//! cannot be detected without anchoring the latest hash somewhere else.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub seq: u64,
    pub ts: u64,
    pub event: String,
    pub agent: String,
    pub secret: String,
    pub request_id: String,
    pub detail: String,
    pub prev: String,
    pub hash: String,
}

impl Entry {
    pub fn compute_hash(&self) -> String {
        let mut copy = self.clone();
        copy.hash = String::new();
        let bytes = serde_json::to_vec(&copy).expect("entry serializes");
        hex::encode(Sha256::digest(bytes))
    }
}

pub struct AuditLog {
    path: PathBuf,
    seq: u64,
    prev: String,
}

impl AuditLog {
    pub fn open(path: PathBuf) -> Result<Self> {
        let (seq, prev) = match last_entry(&path)? {
            Some(e) => (e.seq, e.hash),
            None => (0, GENESIS.to_string()),
        };
        Ok(Self { path, seq, prev })
    }

    /// Append one event. Never put secret values in `detail`.
    pub fn append(
        &mut self,
        event: &str,
        agent: &str,
        secret: &str,
        request_id: &str,
        detail: &str,
    ) -> Result<()> {
        let mut e = Entry {
            seq: self.seq + 1,
            ts: crate::now(),
            event: event.into(),
            agent: agent.into(),
            secret: secret.into(),
            request_id: request_id.into(),
            detail: detail.chars().take(500).collect(),
            prev: self.prev.clone(),
            hash: String::new(),
        };
        e.hash = e.compute_hash();
        let mut line = serde_json::to_string(&e)?;
        line.push('\n');
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        f.sync_data()?;
        self.seq = e.seq;
        self.prev = e.hash;
        Ok(())
    }
}

fn last_entry(path: &Path) -> Result<Option<Entry>> {
    if !path.exists() {
        return Ok(None);
    }
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(16 * 1024)))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let Some(line) = text.lines().rev().find(|l| !l.trim().is_empty()) else {
        return Ok(None);
    };
    serde_json::from_str(line)
        .map(Some)
        .map_err(|e| Error::Audit(format!("last entry is unreadable: {e}")))
}

pub fn read_all(path: &Path) -> Result<Vec<Entry>> {
    if !path.exists() {
        return Ok(vec![]);
    }
    let text = std::fs::read_to_string(path)?;
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .enumerate()
        .map(|(i, l)| {
            serde_json::from_str(l)
                .map_err(|e| Error::Audit(format!("line {} is unreadable: {e}", i + 1)))
        })
        .collect()
}

/// Check the whole chain. Returns the number of entries, or the first problem found.
pub fn verify(path: &Path) -> Result<usize> {
    let entries = read_all(path)?;
    let mut prev = GENESIS.to_string();
    for (i, e) in entries.iter().enumerate() {
        let n = i as u64 + 1;
        if e.seq != n {
            return Err(Error::Audit(format!(
                "entry {n}: sequence number is {}",
                e.seq
            )));
        }
        if e.prev != prev {
            return Err(Error::Audit(format!("entry {n}: chain is broken")));
        }
        if e.hash != e.compute_hash() {
            return Err(Error::Audit(format!("entry {n}: contents were modified")));
        }
        prev = e.hash.clone();
    }
    Ok(entries.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log_with(n: usize) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        for i in 0..n {
            let mut log = AuditLog::open(path.clone()).unwrap();
            log.append("ev", "agent", "SECRET", &format!("req_{i}"), "detail")
                .unwrap();
        }
        (dir, path)
    }

    #[test]
    fn chain_verifies_across_reopens() {
        let (_d, path) = log_with(5);
        assert_eq!(verify(&path).unwrap(), 5);
    }

    #[test]
    fn editing_an_entry_is_detected() {
        let (_d, path) = log_with(4);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replacen("req_1", "req_X", 1)).unwrap();
        assert!(verify(&path).is_err());
    }

    #[test]
    fn deleting_a_middle_entry_is_detected() {
        let (_d, path) = log_with(4);
        let text = std::fs::read_to_string(&path).unwrap();
        let kept: Vec<_> = text
            .lines()
            .enumerate()
            .filter(|(i, _)| *i != 1)
            .map(|(_, l)| l)
            .collect();
        std::fs::write(&path, kept.join("\n") + "\n").unwrap();
        assert!(verify(&path).is_err());
    }

    #[test]
    fn empty_log_is_valid() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(verify(&dir.path().join("none.log")).unwrap(), 0);
    }
}
