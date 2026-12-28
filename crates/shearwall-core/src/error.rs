//! Error types for `shearwall-core` (`#![no_std]` + `alloc`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Core error type returned by parsing, canonicalization, solving, and verification routines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Unknown regulation slug or filter token.
    UnknownRegulation(String),
    /// Unknown compute tier slug.
    UnknownComputeTier(String),
    /// Unknown hardening profile slug.
    UnknownProfile(String),
    /// Unknown control domain slug.
    UnknownDomain(String),
    /// Unknown workload tag slug.
    UnknownWorkload(String),
    /// Unknown severity slug.
    UnknownSeverity(String),
    /// Duplicate control identifier detected in a control catalog.
    DuplicateControlId(String),
    /// A control depends on a control identifier not present in the catalog.
    MissingDependency {
        /// Identifier of the control declaring the dependency.
        control_id: String,
        /// Identifier of the missing prerequisite control.
        depends_on: String,
    },
    /// A dependency cycle was detected among active controls during topological sorting.
    DependencyCycle {
        /// Deterministically sorted identifiers participating in or blocked by the cycle.
        nodes: Vec<String>,
    },
    /// Canonical RFC 8785 JSON serialization failed (for example, non-finite float).
    CanonicalizationError(String),
    /// A snapshot's schema version did not match the expected contract.
    InvalidSchemaVersion {
        /// Expected schema identifier.
        expected: String,
        /// Observed schema identifier.
        actual: String,
    },
    /// Snapshot digest verification failed.
    SnapshotIntegrityMismatch {
        /// Digest algorithm name (`blake3` or `sha256`).
        algorithm: &'static str,
        /// Digest stored in the snapshot.
        expected: String,
        /// Digest recomputed from canonical payload bytes.
        actual: String,
    },
    /// Evidence bundle integrity or Merkle root verification failed.
    EvidenceIntegrityMismatch {
        /// Field that failed verification.
        field: &'static str,
        /// Expected stored digest or value.
        expected: String,
        /// Recomputed digest or value.
        actual: String,
    },
    /// Generic validation error for invalid caller inputs.
    InvalidInput(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownRegulation(slug) => write!(f, "unknown regulation slug: '{slug}'"),
            Self::UnknownComputeTier(slug) => write!(f, "unknown compute tier slug: '{slug}'"),
            Self::UnknownProfile(slug) => write!(f, "unknown hardening profile slug: '{slug}'"),
            Self::UnknownDomain(slug) => write!(f, "unknown control domain slug: '{slug}'"),
            Self::UnknownWorkload(slug) => write!(f, "unknown workload tag slug: '{slug}'"),
            Self::UnknownSeverity(slug) => write!(f, "unknown severity slug: '{slug}'"),
            Self::DuplicateControlId(id) => write!(f, "duplicate control id in catalog: '{id}'"),
            Self::MissingDependency {
                control_id,
                depends_on,
            } => write!(
                f,
                "control '{control_id}' depends on missing control '{depends_on}'"
            ),
            Self::DependencyCycle { nodes } => {
                write!(f, "dependency cycle detected among controls: ")?;
                for (idx, node) in nodes.iter().enumerate() {
                    if idx > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{node}")?;
                }
                Ok(())
            }
            Self::CanonicalizationError(msg) => {
                write!(f, "canonical JSON serialization failed: {msg}")
            }
            Self::InvalidSchemaVersion { expected, actual } => {
                write!(
                    f,
                    "invalid schema version: expected '{expected}', found '{actual}'"
                )
            }
            Self::SnapshotIntegrityMismatch {
                algorithm,
                expected,
                actual,
            } => write!(
                f,
                "snapshot {algorithm} integrity mismatch: expected {expected}, computed {actual}"
            ),
            Self::EvidenceIntegrityMismatch {
                field,
                expected,
                actual,
            } => write!(
                f,
                "evidence bundle integrity mismatch on '{field}': expected {expected}, computed {actual}"
            ),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
        }
    }
}

impl core::error::Error for CoreError {}
