use thiserror::Error;

/// Errors produced by `kb-sync` path validation, ignore matching, cryptography, and sync planning.
#[derive(Debug, Error)]
pub enum SyncError {
    #[error("invalid vault relative path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    #[error("symlink escapes vault root: {path}")]
    SymlinkEscape { path: String },

    #[error("invalid ignore rule: {0}")]
    IgnoreRule(String),

    #[error("invalid master key: {0}")]
    InvalidMasterKey(String),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("mass-deletion guard triggered: deleting {delete_count} of {active_count} active files ({ratio:.1}%)")]
    MassDeleteGuard {
        active_count: usize,
        delete_count: usize,
        ratio: f64,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
