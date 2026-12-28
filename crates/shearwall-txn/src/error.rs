//! Error types for `shearwall-txn`.

use std::fmt;
use std::path::PathBuf;

use shearwall_core::CoreError;

/// Error returned by atomic hardening transactions, SSH canary checks, quorum
/// verification, Ed25519 receipt signing/verification, rollback, or offline
/// evidence verification.
#[derive(Debug)]
pub enum TxnError {
    /// Filesystem I/O error.
    Io {
        /// Path associated with the I/O failure.
        path: PathBuf,
        /// OS error detail.
        message: String,
    },
    /// Core canonicalization, solver, or evidence integrity error.
    Core(CoreError),
    /// JSON serialization or deserialization error.
    Json(String),
    /// Requested target path escapes the scoped `root_dir` boundary.
    PathEscape {
        /// Offending relative or raw path.
        path: String,
        /// Rejection reason.
        reason: String,
    },
    /// Symlink detected along a transaction target path, preventing symlink escape.
    SymlinkEscape {
        /// Path component where a symlink was detected.
        path: PathBuf,
    },
    /// SSH or firewall anti-lockout canary guard refused commit.
    SshCanaryBlocked {
        /// Controls triggering the anti-lockout guard.
        controls: Vec<String>,
        /// Remediation guidance to satisfy the canary guard.
        reason: String,
    },
    /// Irreversible hardware fuse or SL5 quorum step refused commit without verified [`crate::IntentSeal`].
    QuorumRequired {
        /// Controls requiring a verified human quorum token.
        controls: Vec<String>,
        /// Verification failure or missing token explanation.
        reason: String,
    },
    /// Cryptographic Ed25519 signature verification failed (`verify_strict`).
    SignatureVerificationFailed(String),
    /// Cryptographic digest (`BLAKE3` or `SHA-256`) mismatch during commit, verification, or rollback.
    HashMismatch {
        /// Field or artifact name that mismatched.
        artifact: String,
        /// Expected hex digest.
        expected: String,
        /// Actual computed hex digest.
        actual: String,
    },
    /// Required rollback journal or backup blob is missing.
    JournalMissing(PathBuf),
    /// Receipt schema or payload validation failed.
    InvalidReceipt(String),
    /// Offline evidence bundle verification failed.
    EvidenceVerificationFailed(String),
    /// Invalid Ed25519 key material or hex encoding.
    InvalidKey(String),
}

impl TxnError {
    /// Constructs a [`TxnError::Io`] from a path and `std::io::Error`.
    #[must_use]
    pub fn io(path: impl Into<PathBuf>, err: &std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            message: err.to_string(),
        }
    }
}

impl fmt::Display for TxnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message } => {
                write!(
                    f,
                    "transaction I/O error at '{}': {message}",
                    path.display()
                )
            }
            Self::Core(err) => write!(f, "core error: {err}"),
            Self::Json(msg) => write!(f, "JSON error: {msg}"),
            Self::PathEscape { path, reason } => {
                write!(f, "path containment violation for '{path}': {reason}")
            }
            Self::SymlinkEscape { path } => {
                write!(
                    f,
                    "refusing transaction write through symlink at '{}'",
                    path.display()
                )
            }
            Self::SshCanaryBlocked { controls, reason } => {
                write!(
                    f,
                    "SSH anti-lockout canary blocked controls [{}]: {reason}",
                    controls.join(", ")
                )
            }
            Self::QuorumRequired { controls, reason } => {
                write!(
                    f,
                    "human quorum IntentSeal required for controls [{}]: {reason}",
                    controls.join(", ")
                )
            }
            Self::SignatureVerificationFailed(msg) => {
                write!(f, "Ed25519 signature verification failed: {msg}")
            }
            Self::HashMismatch {
                artifact,
                expected,
                actual,
            } => write!(
                f,
                "cryptographic hash mismatch for '{artifact}': expected {expected}, actual {actual}"
            ),
            Self::JournalMissing(path) => {
                write!(f, "rollback journal entry missing: '{}'", path.display())
            }
            Self::InvalidReceipt(msg) => write!(f, "invalid transaction receipt: {msg}"),
            Self::EvidenceVerificationFailed(msg) => {
                write!(f, "offline evidence verification failed: {msg}")
            }
            Self::InvalidKey(msg) => write!(f, "invalid cryptographic key: {msg}"),
        }
    }
}

impl std::error::Error for TxnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(err) => Some(err),
            _ => None,
        }
    }
}

impl From<CoreError> for TxnError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

impl From<serde_json::Error> for TxnError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value.to_string())
    }
}
