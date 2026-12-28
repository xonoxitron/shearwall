//! End-to-end integration tests for `shearwall-txn`:
//! atomic hardening commits, SSH canary enforcement, 2-of-3 Ed25519 IntentSeal quorum,
//! tamper detection on receipts/backups, byte-exact rollback, and offline Merkle +
//! Ed25519 + RegulatoryCoverageMatrix evidence verification.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use shearwall_core::{
    assess_snapshot, solve_playbook, Architecture, BlastRadius, CollectorMetadata, ComputeTier,
    Control, ControlDomain, ExecutionPhase, FootprintPredicate, HardeningProfile, HumanQuorumGate,
    ObservedFact, ObservedValue, OsKind, ProbeMode, ProbePredicate, RedactionManifest,
    RegulationId, RegulatoryRef, RegulatoryRequirementLevel, RemediationArtifact, Severity,
    SolverOptions, SystemFootprint, SystemSnapshot,
};
use shearwall_txn::{
    compute_playbook_blake3, signing_key_from_seed, CommitOptions, EvidenceVerifier, IntentSeal,
    PlannedFileWrite, SshCanaryConfig, TransactionEngine, TxnError,
};

static E2E_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempWorkspace(PathBuf);
impl TempWorkspace {
    fn new(label: &str) -> Self {
        let seq = E2E_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "shearwall_txn_e2e_{}_{}_{}",
            label,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn build_test_catalog() -> Vec<Control> {
    vec![
        Control {
            id: String::from("SW-KRN-008"),
            title: String::from("Restrict kernel pointer exposure"),
            summary: String::from("Sets kernel.kptr_restrict = 2."),
            domain: ControlDomain::LinuxKernelKspp,
            compute_tiers: vec![ComputeTier::T2WorkstationServer],
            min_profile: HardeningProfile::L1Baseline,
            severity: Severity::High,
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
                clause_title: Some(String::from("System security baseline")),
                level: RegulatoryRequirementLevel::Mandatory,
            }],
            sources: Vec::new(),
            attack_tactics: vec![String::from("Discovery")],
            d3fend_categories: vec![String::from("Harden")],
            kev_priority: false,
            probe: ProbePredicate::Eq {
                key: String::from("sysctl.kernel.kptr_restrict"),
                value: ObservedValue::Int(2),
            },
            expected_state: String::from("kernel.kptr_restrict = 2"),
            remediations: vec![RemediationArtifact {
                target_format: String::from("sysctl"),
                snippet: String::from("kernel.kptr_restrict = 2"),
                rollback_hint: String::from("Restore prior sysctl.d file"),
            }],
            rollback_note: String::from("Reversible via sysctl reload"),
        },
        Control {
            id: String::from("SW-AUTH-007"),
            title: String::from("Disable sshd PasswordAuthentication"),
            summary: String::from("Requires key-based SSH authentication only."),
            domain: ControlDomain::IdentityPamSsh,
            compute_tiers: vec![ComputeTier::T2WorkstationServer],
            min_profile: HardeningProfile::L1Baseline,
            severity: Severity::Critical,
            blast_radius: BlastRadius::HIGH,
            phase: ExecutionPhase::IdentityAndAuth,
            reversible: true,
            reboot_required: false,
            quorum_gate: HumanQuorumGate::OperatorCanary,
            effort_score: 15,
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
            attack_tactics: vec![String::from("Credential Access")],
            d3fend_categories: vec![String::from("Harden")],
            kev_priority: true,
            probe: ProbePredicate::Eq {
                key: String::from("sshd.password_authentication"),
                value: ObservedValue::Text(String::from("no")),
            },
            expected_state: String::from("PasswordAuthentication no"),
            remediations: vec![RemediationArtifact {
                target_format: String::from("sshd"),
                snippet: String::from("PasswordAuthentication no"),
                rollback_hint: String::from("Restore sshd_config drop-in"),
            }],
            rollback_note: String::from("Reversible via dead-man SSH canary"),
        },
        Control {
            id: String::from("SW-MAC-013"),
            title: String::from("Lock auditd rules in immutable mode (-e 2)"),
            summary: String::from("Irreversible until reboot; requires quorum."),
            domain: ControlDomain::MacLsmSandboxing,
            compute_tiers: vec![ComputeTier::T2WorkstationServer],
            min_profile: HardeningProfile::L2Hardened,
            severity: Severity::High,
            blast_radius: BlastRadius::EXTREME,
            phase: ExecutionPhase::AuditAndVerification,
            reversible: false,
            reboot_required: true,
            quorum_gate: HumanQuorumGate::RequiresHumanQuorum,
            effort_score: 30,
            depends_on: vec![String::from("SW-KRN-008")],
            applicability: FootprintPredicate::Always,
            conflicts: Vec::new(),
            regulations: vec![RegulatoryRef {
                regulation: RegulationId::Soc2,
                clause: String::from("CC7.2"),
                clause_title: Some(String::from("Immutable security monitoring")),
                level: RegulatoryRequirementLevel::Mandatory,
            }],
            sources: Vec::new(),
            attack_tactics: vec![String::from("Defense Evasion")],
            d3fend_categories: vec![String::from("Detect")],
            kev_priority: false,
            probe: ProbePredicate::Eq {
                key: String::from("auditd.immutable_mode"),
                value: ObservedValue::Int(2),
            },
            expected_state: String::from("auditctl -e 2"),
            remediations: vec![RemediationArtifact {
                target_format: String::from("auditd"),
                snippet: String::from("-e 2"),
                rollback_hint: String::from("Requires host reboot to unlock"),
            }],
            rollback_note: String::from("Irreversible until next reboot"),
        },
    ]
}

#[test]
fn full_solver_to_transaction_commit_tamper_and_rollback_pipeline() {
    let root = TempWorkspace::new("root");
    let journal = TempWorkspace::new("journal");

    // Pre-populate authorized_keys and an existing sysctl file.
    fs::create_dir_all(root.0.join("root/.ssh")).unwrap();
    fs::write(
        root.0.join("root/.ssh/authorized_keys"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyMaterial00000000000000000000 ops@test\n",
    )
    .unwrap();
    fs::create_dir_all(root.0.join("etc/sysctl.d")).unwrap();
    let orig_sysctl = b"kernel.kptr_restrict = 0\n# original\n";
    fs::write(root.0.join("etc/sysctl.d/99-shearwall.conf"), orig_sysctl).unwrap();

    let controls = build_test_catalog();
    let fp = SystemFootprint::new(
        ComputeTier::T2WorkstationServer,
        HardeningProfile::L2Hardened,
        OsKind::Linux,
        Architecture::X86_64,
    );
    let facts = BTreeMap::new();
    let pb = solve_playbook(&fp, &facts, &controls, &SolverOptions::default()).unwrap();

    // Dry-run must flag BOTH anti_lockout and quorum controls without modifying disk!
    let dry = TransactionEngine::plan_dry_run(&pb, &root.0).unwrap();
    assert!(dry
        .anti_lockout_controls
        .contains(&String::from("SW-AUTH-007")));
    assert!(dry
        .quorum_required_controls
        .contains(&String::from("SW-MAC-013")));
    assert_eq!(
        fs::read(root.0.join("etc/sysctl.d/99-shearwall.conf")).unwrap(),
        orig_sysctl
    );

    let txn_key = signing_key_from_seed([5u8; 32]);
    let q1 = signing_key_from_seed([10u8; 32]);
    let q2 = signing_key_from_seed([20u8; 32]);
    let pb_b3 = compute_playbook_blake3(&pb).unwrap();

    // 1-of-2 seal MUST be rejected when threshold is 2!
    let insufficient_seal = IntentSeal::create_signed(
        pb_b3.clone(),
        vec![String::from("SW-MAC-013")],
        2,
        2,
        1_700_050_000,
        "Single signer insufficient",
        &[("ops-1", &q1)],
    )
    .unwrap();
    let err = TransactionEngine::commit_transaction(
        &pb,
        &root.0,
        &journal.0,
        &CommitOptions {
            ssh_canary: SshCanaryConfig {
                confirm_canary: true,
                authorized_keys_rel_path: Some(String::from("root/.ssh/authorized_keys")),
                backup_ssh_port: Some(2222),
                recovery_window_secs: None,
            },
            intent_seal: Some(insufficient_seal),
            trusted_quorum_keys: Some(vec![q1.verifying_key(), q2.verifying_key()]),
            ..CommitOptions::default()
        },
        &txn_key,
    );
    assert!(matches!(err, Err(TxnError::QuorumRequired { .. })));

    // P0-2 fail-closed check: self-signed valid seal WITHOUT trusted_quorum_keys MUST be rejected!
    let valid_seal_untrusted = IntentSeal::create_signed(
        pb_b3.clone(),
        vec![String::from("SW-MAC-013")],
        2,
        2,
        1_700_050_005,
        "Self-signed without truststore",
        &[("ops-1", &q1), ("sec-2", &q2)],
    )
    .unwrap();
    assert_eq!(valid_seal_untrusted.schema_version, "intentseal/v1");
    let untrusted_err = TransactionEngine::commit_transaction(
        &pb,
        &root.0,
        &journal.0,
        &CommitOptions {
            ssh_canary: SshCanaryConfig {
                confirm_canary: true,
                authorized_keys_rel_path: Some(String::from("root/.ssh/authorized_keys")),
                backup_ssh_port: Some(2222),
                recovery_window_secs: Some(90),
            },
            intent_seal: Some(valid_seal_untrusted),
            trusted_quorum_keys: None,
            allow_insecure_dev_quorum: false,
            ..CommitOptions::default()
        },
        &txn_key,
    );
    assert!(matches!(
        untrusted_err,
        Err(TxnError::QuorumRequired { .. })
    ));

    // 2-of-2 verified seal + trusted_quorum_keys + confirmed SSH canary with authorized_keys succeeds!
    let valid_seal = IntentSeal::create_signed(
        pb_b3,
        vec![String::from("SW-MAC-013")],
        2,
        2,
        1_700_050_010,
        "Dual-control SL3 approval",
        &[("ops-1", &q1), ("sec-2", &q2)],
    )
    .unwrap();

    let receipt = TransactionEngine::commit_transaction(
        &pb,
        &root.0,
        &journal.0,
        &CommitOptions {
            ssh_canary: SshCanaryConfig {
                confirm_canary: true,
                authorized_keys_rel_path: Some(String::from("root/.ssh/authorized_keys")),
                backup_ssh_port: Some(2222),
                recovery_window_secs: Some(90),
            },
            intent_seal: Some(valid_seal),
            trusted_quorum_keys: Some(vec![q1.verifying_key(), q2.verifying_key()]),
            committed_at_unix: Some(1_700_050_020),
            ..CommitOptions::default()
        },
        &txn_key,
    )
    .unwrap();
    assert_eq!(receipt.quorum_trust_mode.as_deref(), Some("trusted_keyset"));

    TransactionEngine::verify_receipt(&receipt, Some(&txn_key.verifying_key())).unwrap();

    // Tampered backup blob MUST block rollback cleanly!
    let blob_name = receipt
        .file_records
        .iter()
        .find_map(|r| r.backup_blob_name.clone())
        .unwrap();
    let blob_path = journal
        .0
        .join(&receipt.txn_id)
        .join("blobs")
        .join(&blob_name);
    let saved_blob = fs::read(&blob_path).unwrap();
    fs::write(&blob_path, b"corrupted-backup").unwrap();
    assert!(matches!(
        TransactionEngine::rollback_transaction(
            &receipt,
            &journal.0,
            &root.0,
            Some(&txn_key.verifying_key()),
        ),
        Err(TxnError::HashMismatch { .. })
    ));

    // Restore genuine backup blob and verify byte-exact rollback succeeds!
    fs::write(&blob_path, &saved_blob).unwrap();
    let rb = TransactionEngine::rollback_transaction(
        &receipt,
        &journal.0,
        &root.0,
        Some(&txn_key.verifying_key()),
    )
    .unwrap();
    assert!(rb.receipt_signature_valid);
    assert_eq!(rb.restored_files, vec!["etc/sysctl.d/99-shearwall.conf"]);
    assert_eq!(
        fs::read(root.0.join("etc/sysctl.d/99-shearwall.conf")).unwrap(),
        orig_sysctl
    );
    assert!(!root
        .0
        .join("etc/ssh/sshd_config.d/99-shearwall.conf")
        .exists());
}

#[test]
fn commit_rejects_path_traversal_in_explicit_writes() {
    let root = TempWorkspace::new("escape_root");
    let journal = TempWorkspace::new("escape_journal");
    let fp = SystemFootprint::new(
        ComputeTier::T2WorkstationServer,
        HardeningProfile::L1Baseline,
        OsKind::Linux,
        Architecture::X86_64,
    );
    let pb = solve_playbook(&fp, &BTreeMap::new(), &[], &SolverOptions::default()).unwrap();
    let key = signing_key_from_seed([8u8; 32]);

    let res = TransactionEngine::commit_transaction(
        &pb,
        &root.0,
        &journal.0,
        &CommitOptions {
            explicit_writes: Some(vec![PlannedFileWrite {
                relative_path: String::from("../../outside.conf"),
                control_ids: vec![String::from("TEST-1")],
                content: String::from("evil=1\n"),
            }]),
            ..CommitOptions::default()
        },
        &key,
    );
    assert!(matches!(res, Err(TxnError::PathEscape { .. })));
}

#[test]
fn offline_evidence_bundle_verifies_merkle_rtm_and_regulatory_matrix() {
    let controls = build_test_catalog();
    let fp = SystemFootprint::new(
        ComputeTier::T2WorkstationServer,
        HardeningProfile::L2Hardened,
        OsKind::Linux,
        Architecture::X86_64,
    );
    let mut facts = BTreeMap::new();
    facts.insert(
        String::from("sysctl.kernel.kptr_restrict"),
        ObservedFact::new(
            "sysctl.kernel.kptr_restrict",
            "/proc/sys/kernel/kptr_restrict",
            2i64,
        ),
    );
    facts.insert(
        String::from("sshd.password_authentication"),
        ObservedFact::new("sshd.password_authentication", "/etc/ssh/sshd_config", "no"),
    );
    facts.insert(
        String::from("auditd.immutable_mode"),
        ObservedFact::new("auditd.immutable_mode", "/etc/audit/rules.d/99.rules", 2i64),
    );

    let snap = SystemSnapshot::new_sealed(
        CollectorMetadata {
            collector_name: String::from("shearwall-probe"),
            collector_version: String::from("0.1.0"),
            probe_mode: ProbeMode::LiveHost,
            target_label: String::from("host-112233445566"),
        },
        1_700_060_000,
        RedactionManifest::default(),
        fp,
        facts,
        None,
    )
    .unwrap();

    let opts = SolverOptions::default();
    let assessment = assess_snapshot(&snap, &controls, &opts).unwrap();
    let signing_key = signing_key_from_seed([77u8; 32]);
    let corpus_digest = "f".repeat(64);

    let bundle = EvidenceVerifier::create_evidence_bundle(
        snap,
        &assessment,
        corpus_digest.clone(),
        Some(&signing_key),
    )
    .unwrap();

    // Round-trip through JSON as an independent offline reviewer would receive it.
    let serialized = serde_json::to_string_pretty(&bundle).unwrap();
    let deserialized = serde_json::from_str(&serialized).unwrap();

    let res = EvidenceVerifier::verify_evidence_offline(
        &deserialized,
        &controls,
        Some(&corpus_digest),
        Some(&signing_key.verifying_key()),
        &opts,
    )
    .unwrap();
    assert!(res.valid);
    assert!(res.regulatory_coverage_matches);
    assert_eq!(res.corpus_blake3_matches, Some(true));
    assert_eq!(res.ed25519_signature_valid, Some(true));
    assert_eq!(res.verdicts_verified, 3);
    assert_eq!(res.rtm_rows_verified, 3);

    // Mismatched expected corpus digest MUST fail closed!
    let wrong_corpus = "0".repeat(64);
    assert!(matches!(
        EvidenceVerifier::verify_evidence_offline(
            &deserialized,
            &controls,
            Some(&wrong_corpus),
            Some(&signing_key.verifying_key()),
            &opts,
        ),
        Err(TxnError::HashMismatch { .. })
    ));
}
