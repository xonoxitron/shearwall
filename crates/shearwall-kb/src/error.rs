//! Error types returned while loading, validating, or querying the SHEARWALL knowledge base.

use std::fmt;

use shearwall_core::CoreError;

/// Typed validation and loader error for [`crate::KnowledgeBase`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KbError {
    /// Failed to parse an embedded or external TOML document.
    TomlParse {
        /// Relative source file path.
        file: String,
        /// Underlying parser diagnostic.
        message: String,
    },
    /// A TOML entry failed strict schema validation.
    InvalidSchema {
        /// Relative source file path.
        file: String,
        /// Control, source, or profile identifier where validation failed.
        context: String,
        /// Human-readable validation reason.
        message: String,
    },
    /// Error propagated from `shearwall-core` taxonomy parsing or snapshot sealing.
    Core(CoreError),
    /// Duplicate control identifier detected across domain files.
    DuplicateControlId(String),
    /// Duplicate bibliographic source identifier detected in `sources.toml`.
    DuplicateSourceId(String),
    /// Duplicate built-in reference profile identifier detected across profile files.
    DuplicateProfileId(String),
    /// A control referenced a `source_refs` identifier absent from `sources.toml`.
    UnknownSourceRef {
        /// Control declaring the broken citation.
        control_id: String,
        /// Unknown source identifier.
        source_id: String,
    },
    /// A control declared a `depends_on` prerequisite absent from the control catalog.
    UnknownDependency {
        /// Control declaring the dependency.
        control_id: String,
        /// Missing prerequisite control identifier.
        depends_on: String,
    },
    /// A conflict rule referenced a compensating control absent from the control catalog.
    UnknownCompensatingControl {
        /// Control declaring the conflict rule.
        control_id: String,
        /// Missing compensating control identifier.
        compensating_id: String,
    },
    /// Global dependency cycle detected among controls during Kahn topological verification.
    DependencyCycle {
        /// Sorted identifiers participating in or blocked by the cycle.
        nodes: Vec<String>,
    },
    /// Embedded corpus digest did not match the compile-time baked digest.
    CorpusIntegrityMismatch {
        /// Digest algorithm (`blake3` or `sha256`).
        algorithm: &'static str,
        /// Expected compile-time digest.
        expected: String,
        /// Recomputed runtime digest.
        actual: String,
    },
}

impl From<CoreError> for KbError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

impl fmt::Display for KbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TomlParse { file, message } => {
                write!(f, "failed to parse TOML '{file}': {message}")
            }
            Self::InvalidSchema {
                file,
                context,
                message,
            } => write!(f, "invalid schema in '{file}' ({context}): {message}"),
            Self::Core(err) => write!(f, "core validation error: {err}"),
            Self::DuplicateControlId(id) => write!(f, "duplicate control id: '{id}'"),
            Self::DuplicateSourceId(id) => write!(f, "duplicate source id: '{id}'"),
            Self::DuplicateProfileId(id) => write!(f, "duplicate profile id: '{id}'"),
            Self::UnknownSourceRef {
                control_id,
                source_id,
            } => write!(
                f,
                "control '{control_id}' references unknown source id '{source_id}'"
            ),
            Self::UnknownDependency {
                control_id,
                depends_on,
            } => write!(
                f,
                "control '{control_id}' depends on missing control '{depends_on}'"
            ),
            Self::UnknownCompensatingControl {
                control_id,
                compensating_id,
            } => write!(
                f,
                "control '{control_id}' references missing compensating control '{compensating_id}'"
            ),
            Self::DependencyCycle { nodes } => {
                write!(
                    f,
                    "dependency cycle detected among controls: {}",
                    nodes.join(", ")
                )
            }
            Self::CorpusIntegrityMismatch {
                algorithm,
                expected,
                actual,
            } => write!(
                f,
                "embedded corpus {algorithm} integrity mismatch: expected {expected}, computed {actual}"
            ),
        }
    }
}

impl std::error::Error for KbError {}
