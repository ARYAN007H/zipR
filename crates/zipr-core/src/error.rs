use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, ZiprError>;

#[derive(Debug, Error)]
pub enum ZiprError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("unsupported or unrecognized archive format: {0}")]
    UnsupportedFormat(String),

    #[error("corrupt or truncated archive structure: {0}")]
    CorruptHeader(String),

    #[error("archive entry '{0}' does not exist")]
    EntryNotFound(String),

    #[error("archive requires a password")]
    PasswordRequired,

    #[error("incorrect password or authentication tag mismatch")]
    InvalidPassword,

    #[error("integrity checksum mismatch for '{entry}': expected {expected}, got {actual}")]
    ChecksumMismatch {
        entry: String,
        expected: String,
        actual: String,
    },

    #[error("blocked unsafe extraction path '{0}' (path traversal attempt)")]
    PathTraversal(PathBuf),

    #[error("codec error ({codec}): {message}")]
    Codec { codec: String, message: String },

    #[error("operation cancelled by user")]
    Cancelled,

    #[error("format '{0}' is read-only")]
    ReadOnlyFormat(String),
}
