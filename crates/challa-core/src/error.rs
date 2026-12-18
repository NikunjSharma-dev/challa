use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("config error: {0}")]
    Config(String),
    #[error("{0}")]
    Denied(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("secret source failed: {0}")]
    Source(String),
    #[error("audit log problem: {0}")]
    Audit(String),
    #[error("timed out waiting for approval")]
    Timeout,
}

pub type Result<T> = std::result::Result<T, Error>;
