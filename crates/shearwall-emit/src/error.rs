//! Error types returned by `shearwall-emit` compilers and report generators.

use std::fmt;

use shearwall_core::CoreError;

/// Error returned when an artifact or report cannot be emitted cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmitError {
    /// Underlying deterministic core engine or canonicalization failure.
    Core(CoreError),
    /// JSON serialization failed.
    Serialization(String),
    /// A target emitter required an optional field on [`crate::EmitContext`] that was omitted.
    MissingRequiredContext {
        /// Canonical target slug requested by the caller.
        target: &'static str,
        /// Name of the missing context field.
        field: &'static str,
    },
    /// Caller supplied an unknown emitter target slug.
    UnknownTarget(String),
    /// Caller supplied inconsistent or invalid context values.
    InvalidContext(String),
}

impl fmt::Display for EmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(err) => write!(f, "core engine error during emit: {err}"),
            Self::Serialization(msg) => write!(f, "artifact serialization error: {msg}"),
            Self::MissingRequiredContext { target, field } => write!(
                f,
                "emitter '{target}' requires context field '{field}', which was not supplied"
            ),
            Self::UnknownTarget(slug) => write!(f, "unknown emit target slug: '{slug}'"),
            Self::InvalidContext(msg) => write!(f, "invalid emit context: {msg}"),
        }
    }
}

impl std::error::Error for EmitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(err) => Some(err),
            _ => None,
        }
    }
}

impl From<CoreError> for EmitError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

impl From<serde_json::Error> for EmitError {
    fn from(value: serde_json::Error) -> Self {
        Self::Serialization(value.to_string())
    }
}
