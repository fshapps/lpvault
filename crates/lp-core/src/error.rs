use thiserror::Error;

/// Top-level error type for `lp-core`.
#[derive(Debug, Error)]
pub enum LpError {
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("invalid key derivation parameters: {0}")]
    Kdf(String),

    #[error("failed to parse vault blob: {0}")]
    BlobParse(String),

    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("XML response parsing failed: {0}")]
    Xml(String),

    #[error("authentication failed: {0}")]
    Auth(String),

    #[error("invalid redirect host rejected: {0}")]
    InvalidRedirectHost(String),

    #[error("session expired or not authenticated")]
    SessionExpired,

    #[error("server returned error: {0}")]
    Server(String),

    #[error("TOTP error: {0}")]
    Totp(String),

    #[error("local storage error: {0}")]
    Storage(String),

    #[error("keyring error: {0}")]
    Keyring(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, LpError>;
