//! Cryptographic Evidence Bundle builder and independent offline verifier
//! (`EvidenceVerifier`) supporting dual `BLAKE3` + `SHA-256` Merkle verification,
//! optional `Ed25519 verify_strict` signatures, deterministic offline `assess_snapshot`
//! re-execution, and bit-exact RTM + [`shearwall_core::RegulatoryCoverageMatrix`] checks.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use shearwall_core::{
    assess_snapshot, build_evidence_bundle, canonical_json, reverify_evidence_bundle_with_controls,
    AssessmentReport, Control, DualDigest, EvidenceBundleV1, EvidenceVerificationReport,
    SolverOptions, SystemSnapshot, EVIDENCE_MERKLE_DOMAIN,
};
use zeroize::Zeroize;

use crate::error::TxnError;

/// Detailed result returned by [`EvidenceVerifier::verify_evidence_offline`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceVerificationResult {
    /// `true` only when every cryptographic, signature, corpus, and offline re-execution check passed.
    pub valid: bool,
    /// Core dual-hash Merkle & offline verdict reproduction summary.
    pub core_report: EvidenceVerificationReport,
    /// When `expected_corpus_blake3` was supplied, whether `bundle.kb_corpus_blake3` matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corpus_blake3_matches: Option<bool>,
    /// When an Ed25519 signature or verifying key was evaluated, whether `verify_strict` succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_signature_valid: Option<bool>,
    /// Whether the recomputed 55-regulation [`shearwall_core::RegulatoryCoverageMatrix`] matched bit-exactly.
    pub regulatory_coverage_matches: bool,
    /// Number of RTM clause rows independently verified.
    pub rtm_rows_verified: usize,
    /// Number of per-control verdicts independently verified.
    pub verdicts_verified: usize,
    /// Verified `BLAKE3` Merkle root hex digest.
    pub merkle_root_blake3: String,
    /// Verified `SHA-256` Merkle root hex digest.
    pub merkle_root_sha256: String,
}

/// Cryptographic evidence bundle packager and independent offline verification engine.
pub struct EvidenceVerifier;

impl EvidenceVerifier {
    /// Packages `snapshot`, `assessment`, and `corpus_blake3` into a tamper-evident
    /// [`EvidenceBundleV1`], optionally signing the dual Merkle roots with `Ed25519`.
    pub fn create_evidence_bundle(
        snapshot: SystemSnapshot,
        assessment: &AssessmentReport,
        corpus_blake3: impl Into<String>,
        optional_signing_key: Option<&SigningKey>,
    ) -> Result<EvidenceBundleV1, TxnError> {
        let mut bundle = build_evidence_bundle(corpus_blake3, snapshot, assessment)?;
        if let Some(signing_key) = optional_signing_key {
            let msg = evidence_signing_message(&bundle);
            let sig = signing_key.sign(&msg);
            bundle.signature_ed25519 = Some(hex::encode(sig.to_bytes()));
        }
        Ok(bundle)
    }

    /// Performs full independent offline verification of `bundle` without live target access:
    ///
    /// 1. Checks `expected_corpus_blake3` (when supplied) against `bundle.kb_corpus_blake3`.
    /// 2. Verifies the detached `Ed25519` signature with `verify_strict` (when a verifying key
    ///    is supplied; fails closed if a verifying key is given for an unsigned bundle).
    /// 3. Validates dual `BLAKE3` + `SHA-256` snapshot integrity, verdicts digest, RTM digest,
    ///    and dual Merkle roots.
    /// 4. Re-executes [`assess_snapshot`] deterministically offline against `controls` and
    ///    confirms 100% bit-exact score, grade, verdicts, RTM, and [`shearwall_core::RegulatoryCoverageMatrix`].
    pub fn verify_evidence_offline(
        bundle: &EvidenceBundleV1,
        controls: &[Control],
        expected_corpus_blake3: Option<&str>,
        optional_verifying_key: Option<&VerifyingKey>,
        options: &SolverOptions,
    ) -> Result<EvidenceVerificationResult, TxnError> {
        // 1. Optional KB corpus digest pin check.
        let corpus_blake3_matches = if let Some(expected_corpus) = expected_corpus_blake3 {
            if bundle.kb_corpus_blake3 != expected_corpus {
                return Err(TxnError::HashMismatch {
                    artifact: String::from("evidence.kb_corpus_blake3"),
                    expected: expected_corpus.to_string(),
                    actual: bundle.kb_corpus_blake3.clone(),
                });
            }
            Some(true)
        } else {
            None
        };

        // 2. Optional Ed25519 signature verification (verify_strict).
        let ed25519_signature_valid = match (optional_verifying_key, &bundle.signature_ed25519) {
            (Some(vk), Some(sig_hex)) => {
                let sig_bytes = hex::decode(sig_hex).map_err(|e| {
                    TxnError::SignatureVerificationFailed(format!(
                        "invalid evidence signature hex: {e}"
                    ))
                })?;
                let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
                    TxnError::SignatureVerificationFailed(String::from(
                        "evidence Ed25519 signature must be 64 bytes",
                    ))
                })?;
                let sig = Signature::from_bytes(&sig_arr);
                let msg = evidence_signing_message(bundle);
                vk.verify_strict(&msg, &sig).map_err(|e| {
                    TxnError::SignatureVerificationFailed(format!(
                        "evidence bundle Ed25519 verify_strict failed: {e}"
                    ))
                })?;
                Some(true)
            }
            (Some(_), None) => {
                return Err(TxnError::SignatureVerificationFailed(String::from(
                    "verifying key provided but evidence bundle has no signature_ed25519",
                )));
            }
            (None, _) => None,
        };

        // 3. Core dual-hash Merkle & deterministic verdict/RTM re-execution check.
        let core_report = reverify_evidence_bundle_with_controls(bundle, controls, options)?;

        // 4. Bit-exact RegulatoryCoverageMatrix verification.
        let recomputed = assess_snapshot(&bundle.snapshot, controls, options)?;
        let stored_reg_digest = DualDigest::of_canonical_json(&bundle.regulatory_coverage)?;
        let recomputed_reg_digest = DualDigest::of_canonical_json(&recomputed.regulatory_coverage)?;
        if stored_reg_digest != recomputed_reg_digest {
            return Err(TxnError::EvidenceVerificationFailed(format!(
                "regulatory_coverage matrix mismatch: stored {}, recomputed {}",
                stored_reg_digest.blake3, recomputed_reg_digest.blake3
            )));
        }

        // Also ensure canonical serialization of the verified bundle succeeds cleanly.
        let _ = canonical_json(bundle)?;

        Ok(EvidenceVerificationResult {
            valid: true,
            merkle_root_blake3: core_report.recomputed_merkle_root_blake3.clone(),
            merkle_root_sha256: core_report.recomputed_merkle_root_sha256.clone(),
            core_report,
            corpus_blake3_matches,
            ed25519_signature_valid,
            regulatory_coverage_matches: true,
            rtm_rows_verified: bundle.rtm.len(),
            verdicts_verified: bundle.verdicts.len(),
        })
    }
}

/// Generates a fresh Ed25519 [`SigningKey`] from any cryptographically secure RNG,
/// zeroizing the temporary 32-byte seed buffer immediately.
pub fn generate_signing_key_with_rng<R: CryptoRng + RngCore>(rng: &mut R) -> SigningKey {
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    key
}

/// Constructs an Ed25519 [`SigningKey`] from a 32-byte seed and zeroizes the local copy.
#[must_use]
pub fn signing_key_from_seed(mut seed: [u8; 32]) -> SigningKey {
    let key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    key
}

/// Encodes an Ed25519 [`VerifyingKey`] as lowercase 64-character hexadecimal.
#[must_use]
pub fn verifying_key_to_hex(key: &VerifyingKey) -> String {
    hex::encode(key.to_bytes())
}

/// Decodes a lowercase/uppercase 64-character hex string into an Ed25519 [`VerifyingKey`].
pub fn verifying_key_from_hex(hex_str: &str) -> Result<VerifyingKey, TxnError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| TxnError::InvalidKey(format!("invalid public key hex: {e}")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| TxnError::InvalidKey(String::from("Ed25519 public key must be 32 bytes")))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| TxnError::InvalidKey(format!("invalid Ed25519 public key bytes: {e}")))
}

fn evidence_signing_message(bundle: &EvidenceBundleV1) -> Vec<u8> {
    let mut msg = Vec::with_capacity(EVIDENCE_MERKLE_DOMAIN.len() + 256);
    msg.extend_from_slice(EVIDENCE_MERKLE_DOMAIN);
    msg.extend_from_slice(bundle.kb_corpus_blake3.as_bytes());
    msg.extend_from_slice(bundle.merkle_root_blake3.as_bytes());
    msg.extend_from_slice(bundle.merkle_root_sha256.as_bytes());
    msg
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use shearwall_core::{
        Architecture, BlastRadius, CollectorMetadata, ComputeTier, ControlDomain, ExecutionPhase,
        FootprintPredicate, HardeningProfile, HumanQuorumGate, ObservedFact, ObservedValue, OsKind,
        ProbeMode, ProbePredicate, RedactionManifest, RegulationId, RegulatoryRef,
        RegulatoryRequirementLevel, Severity, SystemFootprint,
    };

    use super::*;

    fn sample_controls() -> Vec<Control> {
        vec![
            Control {
                id: String::from("SW-KRN-001"),
                title: String::from("Disable io_uring globally"),
                summary: String::from("Blocks unprivileged io_uring kernel exploits."),
                domain: ControlDomain::LinuxKernelKspp,
                compute_tiers: vec![ComputeTier::T2WorkstationServer],
                min_profile: HardeningProfile::L1Baseline,
                severity: Severity::Critical,
                blast_radius: BlastRadius::LOW,
                phase: ExecutionPhase::KernelAndMemory,
                reversible: true,
                reboot_required: false,
                quorum_gate: HumanQuorumGate::None,
                effort_score: 10,
                depends_on: Vec::new(),
                applicability: FootprintPredicate::Always,
                conflicts: Vec::new(),
                regulations: vec![RegulatoryRef {
                    regulation: RegulationId::Nis2,
                    clause: String::from("Art.21(2)(a)"),
                    clause_title: Some(String::from("Risk analysis and system security")),
                    level: RegulatoryRequirementLevel::Mandatory,
                }],
                sources: Vec::new(),
                attack_tactics: vec![String::from("Privilege Escalation")],
                d3fend_categories: vec![String::from("Harden")],
                kev_priority: true,
                probe: ProbePredicate::Eq {
                    key: String::from("sysctl.kernel.io_uring_disabled"),
                    value: ObservedValue::Int(2),
                },
                expected_state: String::from("kernel.io_uring_disabled = 2"),
                remediations: Vec::new(),
                rollback_note: String::from("Set io_uring_disabled = 0"),
            },
            Control {
                id: String::from("SW-AUTH-006"),
                title: String::from("Disable SSH root login"),
                summary: String::from("Prevents direct root authentication over SSH."),
                domain: ControlDomain::IdentityPamSsh,
                compute_tiers: vec![ComputeTier::T2WorkstationServer],
                min_profile: HardeningProfile::L1Baseline,
                severity: Severity::High,
                blast_radius: BlastRadius::LOW,
                phase: ExecutionPhase::IdentityAndAuth,
                reversible: true,
                reboot_required: false,
                quorum_gate: HumanQuorumGate::None,
                effort_score: 10,
                depends_on: Vec::new(),
                applicability: FootprintPredicate::Always,
                conflicts: Vec::new(),
                regulations: vec![RegulatoryRef {
                    regulation: RegulationId::Iso27001,
                    clause: String::from("A.8.5"),
                    clause_title: Some(String::from("Secure authentication")),
                    level: RegulatoryRequirementLevel::Mandatory,
                }],
                sources: Vec::new(),
                attack_tactics: vec![String::from("Initial Access")],
                d3fend_categories: vec![String::from("Harden")],
                kev_priority: false,
                probe: ProbePredicate::Eq {
                    key: String::from("sshd.permit_root_login"),
                    value: ObservedValue::Text(String::from("no")),
                },
                expected_state: String::from("PermitRootLogin no"),
                remediations: Vec::new(),
                rollback_note: String::from("Restore sshd_config"),
            },
        ]
    }

    fn sample_snapshot() -> SystemSnapshot {
        let fp = SystemFootprint::new(
            ComputeTier::T2WorkstationServer,
            HardeningProfile::L2Hardened,
            OsKind::Linux,
            Architecture::X86_64,
        );
        let mut facts = BTreeMap::new();
        facts.insert(
            String::from("sysctl.kernel.io_uring_disabled"),
            ObservedFact::new(
                "sysctl.kernel.io_uring_disabled",
                "/proc/sys/kernel/io_uring_disabled",
                2i64,
            ),
        );
        facts.insert(
            String::from("sshd.permit_root_login"),
            ObservedFact::new("sshd.permit_root_login", "/etc/ssh/sshd_config", "no"),
        );

        SystemSnapshot::new_sealed(
            CollectorMetadata {
                collector_name: String::from("shearwall-probe"),
                collector_version: String::from("0.1.0"),
                probe_mode: ProbeMode::LiveHost,
                target_label: String::from("host-abcdef012345"),
            },
            1_700_003_000,
            RedactionManifest::default(),
            fp,
            facts,
            None,
        )
        .unwrap()
    }

    #[test]
    fn creates_and_verifies_signed_evidence_bundle_offline() {
        let controls = sample_controls();
        let snap = sample_snapshot();
        let opts = SolverOptions::default();
        let assessment = assess_snapshot(&snap, &controls, &opts).unwrap();
        let key = signing_key_from_seed([42u8; 32]);
        let corpus_digest = "a".repeat(64);

        let bundle = EvidenceVerifier::create_evidence_bundle(
            snap,
            &assessment,
            corpus_digest.clone(),
            Some(&key),
        )
        .unwrap();
        assert!(bundle.signature_ed25519.is_some());

        let verified = EvidenceVerifier::verify_evidence_offline(
            &bundle,
            &controls,
            Some(&corpus_digest),
            Some(&key.verifying_key()),
            &opts,
        )
        .unwrap();
        assert!(verified.valid);
        assert_eq!(verified.corpus_blake3_matches, Some(true));
        assert_eq!(verified.ed25519_signature_valid, Some(true));
        assert!(verified.regulatory_coverage_matches);
        assert_eq!(verified.verdicts_verified, 2);
        assert_eq!(verified.rtm_rows_verified, 2);

        // Tampering with a verdict or regulatory coverage MUST fail closed!
        let mut tampered = bundle.clone();
        tampered.overall_score_bps = 0;
        assert!(EvidenceVerifier::verify_evidence_offline(
            &tampered,
            &controls,
            Some(&corpus_digest),
            Some(&key.verifying_key()),
            &opts,
        )
        .is_err());

        // Wrong verifying key MUST fail closed!
        let other_key = signing_key_from_seed([99u8; 32]);
        assert!(matches!(
            EvidenceVerifier::verify_evidence_offline(
                &bundle,
                &controls,
                Some(&corpus_digest),
                Some(&other_key.verifying_key()),
                &opts,
            ),
            Err(TxnError::SignatureVerificationFailed(_))
        ));

        // Key hex roundtrip check
        let hex_vk = verifying_key_to_hex(&key.verifying_key());
        assert_eq!(
            verifying_key_from_hex(&hex_vk).unwrap(),
            key.verifying_key()
        );
    }

    #[test]
    fn unsigned_evidence_bundle_verifies_without_key_and_rejects_key_expectation() {
        let controls = sample_controls();
        let snap = sample_snapshot();
        let opts = SolverOptions::default();
        let assessment = assess_snapshot(&snap, &controls, &opts).unwrap();
        let corpus_digest = "b".repeat(64);

        let bundle = EvidenceVerifier::create_evidence_bundle(
            snap,
            &assessment,
            corpus_digest.clone(),
            None,
        )
        .unwrap();
        assert!(bundle.signature_ed25519.is_none());

        let res = EvidenceVerifier::verify_evidence_offline(
            &bundle,
            &controls,
            Some(&corpus_digest),
            None,
            &opts,
        )
        .unwrap();
        assert!(res.valid);
        assert_eq!(res.ed25519_signature_valid, None);

        let expected_key = signing_key_from_seed([55u8; 32]).verifying_key();
        assert!(matches!(
            EvidenceVerifier::verify_evidence_offline(
                &bundle,
                &controls,
                Some(&corpus_digest),
                Some(&expected_key),
                &opts,
            ),
            Err(TxnError::SignatureVerificationFailed(_))
        ));
    }
}
