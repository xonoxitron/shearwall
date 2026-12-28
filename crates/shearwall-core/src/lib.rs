#![no_std]
#![forbid(unsafe_code)]
//! `shearwall-core`: Deterministic `#![no_std]` + `alloc` Silicon-to-Supercluster
//! hardening engine, conflict-resolving DAG solver, global regulatory coverage matrix,
//! temporal snapshot diffing, and Merkle cryptographic evidence verifier.
//!
//! Designed to execute identically across bare-metal/embedded environments (`--no-default-features`)
//! and full host/CLI/MCP runtimes without runtime LLMs, floating-point non-determinism, or
//! `unsafe` code.

extern crate alloc;

pub mod assessment;
pub mod attack_sim;
pub mod canonical;
pub mod control;
pub mod diff;
pub mod error;
pub mod evidence;
pub mod predicate;
pub mod regulations;
pub mod snapshot;
pub mod solver;
pub mod taxonomy;

pub use assessment::{
    assess_snapshot, evaluate_regulatory_coverage, AssessmentReport, ClauseVerdict,
    ControlAssessment, ControlVerdict, CoverageStatus, DomainScore, MissingClause, PostureGrade,
    RegulationVerdict, RegulatoryCoverageMatrix, RemediationAction, RtmRow,
};
pub use attack_sim::{
    build_metamorph_targets, simulate_attack_paths, AttackChainSpec, AttackSimOptions,
    AttackSimReport, AttackStage, EvaluatedChain, EvaluatedStage, MetamorphChainTarget,
    MetamorphTargetExport, MinCutAction, MinCutSolution, StageCondition, StepwiseRoiPoint,
};
pub use canonical::{blake3_hex, canonical_json, domain_digest, sha256_hex, DualDigest};
pub use control::{ConflictAction, ConflictRule, Control, JustificationEntry, RemediationArtifact};
pub use diff::{diff_assessments, diff_snapshots, FootprintDelta, RegulatoryDelta, SnapshotDiff};
pub use error::CoreError;
pub use evidence::{
    build_evidence_bundle, compute_evidence_merkle_root, reverify_evidence_bundle_with_controls,
    verify_evidence_bundle, EvidenceBundleV1, EvidenceVerificationReport,
    EVIDENCE_BUNDLE_SCHEMA_VERSION, EVIDENCE_MERKLE_DOMAIN,
};
pub use predicate::{
    describe_footprint_predicate, evaluate_footprint_predicate, evaluate_probe_predicate,
    parse_semver_tuple, FootprintPredicate, PredicateOutcome, ProbePredicate,
};
pub use regulations::{
    parse_regulation_filter, RegulationId, RegulationMetadata, RegulatoryRef,
    RegulatoryRequirementLevel, SourceKind, SourceRef,
};
pub use snapshot::{
    Architecture, CollectorMetadata, HardwareSecuritySignals, NetworkExposure, ObservedFact,
    ObservedValue, OsKind, ProbeMode, ProductProvenance, RedactionManifest, SafetyConstraints,
    SiliconRot, SystemFootprint, SystemSnapshot, TeeKind, SNAPSHOT_SCHEMA_VERSION,
};
pub use solver::{
    solve_playbook, HardeningPlaybook, PlaybookStep, SolverOptions, BUILTIN_COMPENSATING_IDS,
};
pub use taxonomy::{
    ArtifactFormat, BlastRadius, BlastRadiusLevel, ComputeTier, ControlDisposition, ControlDomain,
    ExecutionPhase, HardeningProfile, HumanQuorumGate, ResidualRisk, ResourceBudget, Severity,
    WorkloadTag,
};
