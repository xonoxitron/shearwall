//! Error types for `shearwall-probe`.

use std::fmt;
use std::path::PathBuf;

use shearwall_core::CoreError;

/// Error returned by live host probing, offline directory probing, ELF inspection,
/// or zero-install bridge collector payload parsing.
#[derive(Debug)]
pub enum ProbeError {
    /// Filesystem or OS I/O error encountered while reading a probe target.
    Io {
        /// Path associated with the I/O operation.
        path: PathBuf,
        /// Underlying OS error message.
        message: String,
    },
    /// Supplied target path does not exist, is not a directory, or escapes containment.
    InvalidPath {
        /// Path that failed validation.
        path: PathBuf,
        /// Human-readable validation failure reason.
        reason: String,
    },
    /// Core snapshot sealing, validation, or canonicalization failure.
    Core(CoreError),
    /// JSON serialization or deserialization error.
    Json(String),
    /// Bridge collector payload violated schema or safety constraints.
    InvalidBridgePayload(String),
    /// Structured configuration or ELF header parse error.
    ParseError {
        /// Source label or file path.
        source: String,
        /// Parse failure detail.
        detail: String,
    },
}

impl ProbeError {
    /// Constructs a [`ProbeError::Io`] from a path and `std::io::Error`.
    #[must_use]
    pub fn io(path: impl Into<PathBuf>, err: &std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            message: err.to_string(),
        }
    }
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message } => {
                write!(f, "probe I/O error at '{}': {message}", path.display())
            }
            Self::InvalidPath { path, reason } => {
                write!(f, "invalid probe target '{}': {reason}", path.display())
            }
            Self::Core(err) => write!(f, "core snapshot error: {err}"),
            Self::Json(msg) => write!(f, "JSON parse error: {msg}"),
            Self::InvalidBridgePayload(msg) => {
                write!(f, "invalid bridge collector payload: {msg}")
            }
            Self::ParseError { source, detail } => {
                write!(f, "failed to parse '{source}': {detail}")
            }
        }
    }
}

impl std::error::Error for ProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(err) => Some(err),
            _ => None,
        }
    }
}

impl From<CoreError> for ProbeError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

impl From<serde_json::Error> for ProbeError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value.to_string())
    }
}
