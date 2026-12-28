//! Phase 6B: Deterministic Merkle Evidence Bundle (`shearwall.evidence-bundle/v1`)
//! and offline independent evidence re-verification engine.

use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::assessment::{
    assess_snapshot, AssessmentReport, ControlAssessment, PostureGrade, RegulatoryCoverageMatrix,
    RtmRow,
};
use crate::canonical::{domain_digest, DualDigest};
use crate::control::{Control, JustificationEntry};
use crate::error::CoreError;
use crate::snapshot::{ProductProvenance, SystemSnapshot};
use crate::solver::SolverOptions;

/// Canonical schema identifier for cryptographic evidence bundles.
pub const EVIDENCE_BUNDLE_SCHEMA_VERSION: &str = "shearwall.evidence-bundle/v1";

/// Domain separator for binary Merkle leaf and root computation.
pub const EVIDENCE_MERKLE_DOMAIN: &[u8] = b"shearwall.evidence-bundle/v1\0";

/// Cryptographic chain-of-custody bundle binding raw observed evidence, KB corpus digest,
/// control verdicts, and Requirements Traceability Matrix under dual `BLAKE3` + `SHA-256` Merkle roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceBundleV1 {
    /// Schema identifier (`"shearwall.evidence-bundle/v1"`).
    pub schema_version: String,
    /// Compile-time `BLAKE3` digest of the rule corpus and regulatory crosswalk.
    pub kb_corpus_blake3: String,
    /// Product, firmware, SBOM, and VEX provenance digests.
    pub provenance: ProductProvenance,
    /// Sealed privacy-redacted observed system snapshot.
    pub snapshot: SystemSnapshot,
    /// Canonical `BLAKE3` digest of `snapshot`.
    pub snapshot_digest_blake3: String,
    /// Canonical `SHA-256` digest of `snapshot`.
    pub snapshot_digest_sha256: String,
    /// Per-control evaluated verdicts.
    pub verdicts: Vec<ControlAssessment>,
    /// Canonical RFC 8785 JCS `BLAKE3` digest of `verdicts`.
    pub verdicts_digest_blake3: String,
    /// Canonical RFC 8785 JCS `SHA-256` digest of `verdicts`.
    pub verdicts_digest_sha256: String,
    /// Clause-Level Requirements Traceability Matrix.
    pub rtm: Vec<RtmRow>,
    /// Canonical RFC 8785 JCS `BLAKE3` digest of `rtm`.
    pub rtm_digest_blake3: String,
    /// Canonical RFC 8785 JCS `SHA-256` digest of `rtm`.
    pub rtm_digest_sha256: String,
    /// Compensating-control and applicability justification ledger.
    pub justifications: Vec<JustificationEntry>,
    /// Global 55-regulation coverage matrix.
    pub regulatory_coverage: RegulatoryCoverageMatrix,
    /// Overall weighted posture score in basis points (`0..=10000`).
    pub overall_score_bps: u16,
    /// Overall executive letter grade.
    pub grade: PostureGrade,
    /// Dual-tree `BLAKE3` Merkle root over `(snapshot || corpus || verdicts || rtm)`.
    pub merkle_root_blake3: String,
    /// Dual-tree `SHA-256` Merkle root over `(snapshot || corpus || verdicts || rtm)`.
    pub merkle_root_sha256: String,
    /// Optional detached `Ed25519` hex signature over the Merkle roots (populated by `shearwall-txn`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_ed25519: Option<String>,
}

/// Deterministic verification summary returned by [`verify_evidence_bundle`] and
/// [`reverify_evidence_bundle_with_controls`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceVerificationReport {
    /// `true` only when every cryptographic check (and optional offline re-evaluation) succeeded.
    pub valid: bool,
    /// Snapshot schema and dual digest integrity passed.
    pub snapshot_integrity_ok: bool,
    /// Canonical `verdicts` digest check passed.
    pub verdicts_digest_ok: bool,
    /// Canonical `rtm` digest check passed.
    pub rtm_digest_ok: bool,
    /// Recomputed `BLAKE3` Merkle root matched `bundle.merkle_root_blake3`.
    pub merkle_root_blake3_ok: bool,
    /// Recomputed `SHA-256` Merkle root matched `bundle.merkle_root_sha256`.
    pub merkle_root_sha256_ok: bool,
    /// When controls were provided for offline re-execution, whether score & grade matched bit-exactly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recomputed_score_matches: Option<bool>,
    /// When controls were provided for offline re-execution, whether all verdicts & RTM matched bit-exactly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recomputed_verdicts_match: Option<bool>,
    /// Recomputed `BLAKE3` Merkle root hex digest.
    pub recomputed_merkle_root_blake3: String,
    /// Recomputed `SHA-256` Merkle root hex digest.
    pub recomputed_merkle_root_sha256: String,
}

/// Computes the deterministic dual (`BLAKE3` + `SHA-256`) binary Merkle root over the 4 canonical
/// evidence leaves `(snapshot_digest, corpus_digest, verdicts_digest, rtm_digest)`.
#[must_use]
pub fn compute_evidence_merkle_root(
    snapshot_digest: &DualDigest,
    kb_corpus_blake3: &str,
    verdicts_digest: &DualDigest,
    rtm_digest: &DualDigest,
) -> DualDigest {
    let leaf0 = domain_digest(
        b"shearwall.merkle.leaf\0",
        &[
            b"snapshot",
            snapshot_digest.blake3.as_bytes(),
            snapshot_digest.sha256.as_bytes(),
        ],
    );
    let leaf1 = domain_digest(
        b"shearwall.merkle.leaf\0",
        &[b"kb_corpus", kb_corpus_blake3.as_bytes()],
    );
    let leaf2 = domain_digest(
        b"shearwall.merkle.leaf\0",
        &[
            b"verdicts",
            verdicts_digest.blake3.as_bytes(),
            verdicts_digest.sha256.as_bytes(),
        ],
    );
    let leaf3 = domain_digest(
        b"shearwall.merkle.leaf\0",
        &[
            b"rtm",
            rtm_digest.blake3.as_bytes(),
            rtm_digest.sha256.as_bytes(),
        ],
    );

    let left = domain_digest(
        b"shearwall.merkle.node\0",
        &[
            leaf0.blake3.as_bytes(),
            leaf0.sha256.as_bytes(),
            leaf1.blake3.as_bytes(),
            leaf1.sha256.as_bytes(),
        ],
    );
    let right = domain_digest(
        b"shearwall.merkle.node\0",
        &[
            leaf2.blake3.as_bytes(),
            leaf2.sha256.as_bytes(),
            leaf3.blake3.as_bytes(),
            leaf3.sha256.as_bytes(),
        ],
    );

    domain_digest(
        EVIDENCE_MERKLE_DOMAIN,
        &[
            left.blake3.as_bytes(),
            left.sha256.as_bytes(),
            right.blake3.as_bytes(),
            right.sha256.as_bytes(),
        ],
    )
}

/// Packages a sealed [`SystemSnapshot`] and its [`AssessmentReport`] into a tamper-evident
/// [`EvidenceBundleV1`] with dual `BLAKE3` + `SHA-256` Merkle roots.
pub fn build_evidence_bundle(
    kb_corpus_blake3: impl Into<String>,
    snapshot: SystemSnapshot,
    assessment: &AssessmentReport,
) -> Result<EvidenceBundleV1, CoreError> {
    let snap_digest = snapshot.verify_integrity()?;
    let corpus_digest = kb_corpus_blake3.into();
    let verdicts_digest = DualDigest::of_canonical_json(&assessment.control_assessments)?;
    let rtm_digest = DualDigest::of_canonical_json(&assessment.rtm)?;

    let merkle_root =
        compute_evidence_merkle_root(&snap_digest, &corpus_digest, &verdicts_digest, &rtm_digest);

    Ok(EvidenceBundleV1 {
        schema_version: String::from(EVIDENCE_BUNDLE_SCHEMA_VERSION),
        kb_corpus_blake3: corpus_digest,
        provenance: snapshot.footprint.provenance.clone(),
        snapshot,
        snapshot_digest_blake3: snap_digest.blake3,
        snapshot_digest_sha256: snap_digest.sha256,
        verdicts: assessment.control_assessments.clone(),
        verdicts_digest_blake3: verdicts_digest.blake3,
        verdicts_digest_sha256: verdicts_digest.sha256,
        rtm: assessment.rtm.clone(),
        rtm_digest_blake3: rtm_digest.blake3,
        rtm_digest_sha256: rtm_digest.sha256,
        justifications: assessment.justifications.clone(),
        regulatory_coverage: assessment.regulatory_coverage.clone(),
        overall_score_bps: assessment.overall_score_bps,
        grade: assessment.grade,
        merkle_root_blake3: merkle_root.blake3,
        merkle_root_sha256: merkle_root.sha256,
        signature_ed25519: None,
    })
}

/// Independently verifies every digest and dual Merkle root inside an [`EvidenceBundleV1`].
///
/// Fails closed with [`CoreError::InvalidSchemaVersion`], [`CoreError::SnapshotIntegrityMismatch`],
/// or [`CoreError::EvidenceIntegrityMismatch`] upon any tampering or corruption.
pub fn verify_evidence_bundle(
    bundle: &EvidenceBundleV1,
) -> Result<EvidenceVerificationReport, CoreError> {
    if bundle.schema_version != EVIDENCE_BUNDLE_SCHEMA_VERSION {
        return Err(CoreError::InvalidSchemaVersion {
            expected: String::from(EVIDENCE_BUNDLE_SCHEMA_VERSION),
            actual: bundle.schema_version.clone(),
        });
    }

    let snap_digest = bundle.snapshot.verify_integrity()?;
    if snap_digest.blake3 != bundle.snapshot_digest_blake3 {
        return Err(CoreError::EvidenceIntegrityMismatch {
            field: "snapshot_digest_blake3",
            expected: bundle.snapshot_digest_blake3.clone(),
            actual: snap_digest.blake3,
        });
    }
    if snap_digest.sha256 != bundle.snapshot_digest_sha256 {
        return Err(CoreError::EvidenceIntegrityMismatch {
            field: "snapshot_digest_sha256",
            expected: bundle.snapshot_digest_sha256.clone(),
            actual: snap_digest.sha256,
        });
    }

    let verdicts_digest = DualDigest::of_canonical_json(&bundle.verdicts)?;
    if verdicts_digest.blake3 != bundle.verdicts_digest_blake3 {
        return Err(CoreError::EvidenceIntegrityMismatch {
            field: "verdicts_digest_blake3",
            expected: bundle.verdicts_digest_blake3.clone(),
            actual: verdicts_digest.blake3,
        });
    }
    if verdicts_digest.sha256 != bundle.verdicts_digest_sha256 {
        return Err(CoreError::EvidenceIntegrityMismatch {
            field: "verdicts_digest_sha256",
            expected: bundle.verdicts_digest_sha256.clone(),
            actual: verdicts_digest.sha256,
        });
    }

    let rtm_digest = DualDigest::of_canonical_json(&bundle.rtm)?;
    if rtm_digest.blake3 != bundle.rtm_digest_blake3 {
        return Err(CoreError::EvidenceIntegrityMismatch {
            field: "rtm_digest_blake3",
            expected: bundle.rtm_digest_blake3.clone(),
            actual: rtm_digest.blake3,
        });
    }
    if rtm_digest.sha256 != bundle.rtm_digest_sha256 {
        return Err(CoreError::EvidenceIntegrityMismatch {
            field: "rtm_digest_sha256",
            expected: bundle.rtm_digest_sha256.clone(),
            actual: rtm_digest.sha256,
        });
    }

    let merkle = compute_evidence_merkle_root(
        &snap_digest,
        &bundle.kb_corpus_blake3,
        &verdicts_digest,
        &rtm_digest,
    );
    if merkle.blake3 != bundle.merkle_root_blake3 {
        return Err(CoreError::EvidenceIntegrityMismatch {
            field: "merkle_root_blake3",
            expected: bundle.merkle_root_blake3.clone(),
            actual: merkle.blake3,
        });
    }
    if merkle.sha256 != bundle.merkle_root_sha256 {
        return Err(CoreError::EvidenceIntegrityMismatch {
            field: "merkle_root_sha256",
            expected: bundle.merkle_root_sha256.clone(),
            actual: merkle.sha256,
        });
    }

    Ok(EvidenceVerificationReport {
        valid: true,
        snapshot_integrity_ok: true,
        verdicts_digest_ok: true,
        rtm_digest_ok: true,
        merkle_root_blake3_ok: true,
        merkle_root_sha256_ok: true,
        recomputed_score_matches: None,
        recomputed_verdicts_match: None,
        recomputed_merkle_root_blake3: merkle.blake3,
        recomputed_merkle_root_sha256: merkle.sha256,
    })
}

/// Performs full independent offline re-verification of an [`EvidenceBundleV1`]:
/// first validates all cryptographic digests and Merkle roots, then re-executes
/// [`assess_snapshot`] offline against `controls` and confirms bit-exact reproduction of
/// score, grade, verdicts, and Requirements Traceability Matrix.
pub fn reverify_evidence_bundle_with_controls(
    bundle: &EvidenceBundleV1,
    controls: &[Control],
    options: &SolverOptions,
) -> Result<EvidenceVerificationReport, CoreError> {
    let mut report = verify_evidence_bundle(bundle)?;

    let recomputed = assess_snapshot(&bundle.snapshot, controls, options)?;
    let recomputed_verdicts_digest =
        DualDigest::of_canonical_json(&recomputed.control_assessments)?;
    let recomputed_rtm_digest = DualDigest::of_canonical_json(&recomputed.rtm)?;

    let score_ok = recomputed.overall_score_bps == bundle.overall_score_bps
        && recomputed.grade == bundle.grade;
    let verdicts_ok = recomputed_verdicts_digest.blake3 == bundle.verdicts_digest_blake3
        && recomputed_rtm_digest.blake3 == bundle.rtm_digest_blake3;

    if !score_ok {
        return Err(CoreError::EvidenceIntegrityMismatch {
            field: "recomputed_score",
            expected: alloc::format!("{}bps/{}", bundle.overall_score_bps, bundle.grade),
            actual: alloc::format!("{}bps/{}", recomputed.overall_score_bps, recomputed.grade),
        });
    }
    if !verdicts_ok {
        return Err(CoreError::EvidenceIntegrityMismatch {
            field: "recomputed_verdicts_or_rtm",
            expected: bundle.verdicts_digest_blake3.clone(),
            actual: recomputed_verdicts_digest.blake3,
        });
    }

    report.recomputed_score_matches = Some(true);
    report.recomputed_verdicts_match = Some(true);
    Ok(report)
}
