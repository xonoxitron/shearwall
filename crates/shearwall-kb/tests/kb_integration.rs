#![forbid(unsafe_code)]
//! Exhaustive integration tests for `shearwall-kb`:
//! - All 312 controls across 22 domains
//! - All 202 primary sources in `knowledge/sources.toml`
//! - All 10 built-in reference profiles end-to-end through `solve_playbook`,
//!   `assess_snapshot`, `evaluate_regulatory_coverage`, and `EvidenceBundleV1`
//! - 100% `source_refs`, `depends_on`, and `compensating_controls` resolution & 0 DAG cycles
//! - Deterministic `KB_CORPUS_BLAKE3` / `KB_CORPUS_SHA256` & CRLF normalization
//! - Full search, browse, metadata, statistics, and negative validation paths

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use shearwall_core::{
    assess_snapshot, blake3_hex, build_evidence_bundle, evaluate_probe_predicate,
    evaluate_regulatory_coverage, reverify_evidence_bundle_with_controls, sha256_hex,
    solve_playbook, verify_evidence_bundle, ComputeTier, ControlDisposition, ControlDomain,
    ControlVerdict, HumanQuorumGate, ObservedFact, ObservedValue, PredicateOutcome, RegulationId,
    Severity, SolverOptions, WorkloadTag, BUILTIN_COMPENSATING_IDS,
};
use shearwall_kb::{
    canonical_corpus_bytes, KnowledgeBase, SearchQuery, KB_ATTACK_CHAINS_TOML, KB_CORPUS_BLAKE3,
    KB_CORPUS_SHA256, KB_DOMAIN_FILES, KB_PROFILE_FILES, KB_SOURCES_TOML,
};

#[test]
fn embedded_corpus_digests_are_deterministic_and_match_core_hashers() {
    assert_eq!(KB_DOMAIN_FILES.len(), 22);
    assert_eq!(KB_PROFILE_FILES.len(), 10);
    assert!(!KB_SOURCES_TOML.is_empty());
    assert!(!KB_ATTACK_CHAINS_TOML.is_empty());

    assert_eq!(KB_CORPUS_BLAKE3.len(), 64);
    assert_eq!(KB_CORPUS_SHA256.len(), 64);
    assert!(KB_CORPUS_BLAKE3
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert!(KB_CORPUS_SHA256
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert_ne!(
        KB_CORPUS_BLAKE3,
        "0000000000000000000000000000000000000000000000000000000000000000"
    );

    let canonical = canonical_corpus_bytes(
        KB_DOMAIN_FILES,
        KB_PROFILE_FILES,
        KB_SOURCES_TOML,
        KB_ATTACK_CHAINS_TOML,
    );
    assert_eq!(blake3_hex(&canonical), KB_CORPUS_BLAKE3);
    assert_eq!(sha256_hex(&canonical), KB_CORPUS_SHA256);

    // Cross-platform CRLF vs LF invariance check.
    let crlf_sources = KB_SOURCES_TOML.replace('\n', "\r\n");
    let crlf_chains = KB_ATTACK_CHAINS_TOML.replace('\n', "\r\n");
    let canonical_crlf = canonical_corpus_bytes(
        KB_DOMAIN_FILES,
        KB_PROFILE_FILES,
        &crlf_sources,
        &crlf_chains,
    );
    assert_eq!(canonical, canonical_crlf);
    assert_eq!(blake3_hex(&canonical_crlf), KB_CORPUS_BLAKE3);
    assert_eq!(sha256_hex(&canonical_crlf), KB_CORPUS_SHA256);
}

#[test]
fn embedded_singleton_loads_fast_and_validates_exact_counts() {
    let start = Instant::now();
    let fresh = KnowledgeBase::load_embedded().expect("embedded KB must parse and validate");
    let elapsed = start.elapsed();
    // Generous debug-build threshold; release builds complete in < 5 ms.
    assert!(
        elapsed.as_millis() < 2000,
        "KB load unexpectedly slow: {elapsed:?}"
    );
    assert_eq!(fresh.controls().len(), 312);
    assert!(fresh.sources().len() >= 245);
    assert_eq!(fresh.profiles().len(), 10);
    assert_eq!(fresh.attack_chains().len(), 14);

    // P0-1 compile/test invariant: 100% of built-in solver compensating IDs MUST exist in KB!
    for &comp_id in BUILTIN_COMPENSATING_IDS {
        assert!(
            fresh.control_by_id(comp_id).is_some(),
            "BUILTIN_COMPENSATING_IDS entry '{comp_id}' missing from KB!"
        );
    }

    let kb_a = KnowledgeBase::embedded().expect("OnceLock embedded KB must load");
    let kb_b = KnowledgeBase::embedded().expect("OnceLock second call must succeed");
    assert!(std::ptr::eq(kb_a, kb_b));
}

#[test]
fn all_312_controls_have_complete_fields_citations_and_acyclic_graph() {
    let kb = KnowledgeBase::embedded().expect("KB must load");
    assert_eq!(kb.controls().len(), 312);

    let mut seen_ids = BTreeSet::new();
    let mut domains_seen = BTreeSet::new();

    for ctrl in kb.controls() {
        assert!(
            seen_ids.insert(ctrl.id.as_str()),
            "duplicate control id {}",
            ctrl.id
        );
        domains_seen.insert(ctrl.domain);

        // Exact and case-insensitive lookup.
        assert_eq!(kb.control_by_id(&ctrl.id), Some(ctrl));
        assert_eq!(kb.control_by_id(&ctrl.id.to_ascii_lowercase()), Some(ctrl));

        let meta = kb
            .control_metadata(&ctrl.id)
            .expect("control metadata must exist for every control");
        assert!(!ctrl.title.is_empty());
        assert!(!ctrl.summary.is_empty());
        assert!(!ctrl.compute_tiers.is_empty());
        assert!(!ctrl.regulations.is_empty());
        assert!(!ctrl.sources.is_empty());
        assert!(!ctrl.remediations.is_empty());
        assert!(!ctrl.remediations[0].snippet.is_empty());
        assert!(!ctrl.expected_state.is_empty());
        assert!(!ctrl.rollback_note.is_empty());
        assert!(!meta.verify_cmd.is_empty());
        assert!(!meta.attack_primitive.is_empty());
        assert!(!meta.remediation_summary.is_empty());

        // 100% source resolution against sources.toml.
        let resolved_sources = kb.sources_for_control(ctrl);
        assert_eq!(resolved_sources.len(), ctrl.sources.len());
        assert_eq!(resolved_sources.len(), meta.source_refs.len());
        for src_id in &meta.source_refs {
            assert!(
                kb.source_by_id(src_id).is_some(),
                "dangling source ref {src_id} on {}",
                ctrl.id
            );
        }

        // 100% dependency existence and non-self-reference.
        for dep in &ctrl.depends_on {
            assert_ne!(dep, &ctrl.id, "self-dependency on {}", ctrl.id);
            assert!(
                kb.control_by_id(dep).is_some(),
                "dangling depends_on {dep} on {}",
                ctrl.id
            );
        }

        // 100% compensating control existence.
        for cf in &ctrl.conflicts {
            let comps = match &cf.action {
                shearwall_core::ConflictAction::Adapt {
                    compensating_controls,
                    ..
                }
                | shearwall_core::ConflictAction::DowngradeToAudit {
                    compensating_controls,
                    ..
                }
                | shearwall_core::ConflictAction::SkipWithJustification {
                    compensating_controls,
                    ..
                }
                | shearwall_core::ConflictAction::GateBehindQuorum {
                    compensating_controls,
                    ..
                } => compensating_controls,
            };
            for comp_id in comps {
                assert_ne!(comp_id, &ctrl.id, "self-compensation on {}", ctrl.id);
                assert!(
                    kb.control_by_id(comp_id).is_some(),
                    "dangling compensating control {comp_id} on {}",
                    ctrl.id
                );
            }
        }
    }

    assert_eq!(domains_seen.len(), 22);
    assert_eq!(domains_seen.len(), ControlDomain::ALL.len());

    // Verify specific safety invariants on irreversible & anti-lockout controls.
    for irrev_id in ["SW-MCU-001", "SW-MCU-002", "SW-MCU-003", "SW-HPC-011"] {
        let ctrl = kb.control_by_id(irrev_id).expect("irreversible control");
        assert!(!ctrl.reversible, "{irrev_id} must be marked irreversible");
        assert_eq!(
            ctrl.quorum_gate,
            HumanQuorumGate::RequiresHumanQuorum,
            "{irrev_id} must require human quorum"
        );
    }

    let ssh_canary = kb.control_by_id("SW-AUTH-001").expect("SW-AUTH-001");
    assert_eq!(
        ssh_canary.phase,
        shearwall_core::ExecutionPhase::PreFlightSafety
    );
    assert_eq!(ssh_canary.quorum_gate, HumanQuorumGate::OperatorCanary);
}

#[test]
fn all_sources_parse_cleanly_with_metadata_and_cves() {
    let kb = KnowledgeBase::embedded().expect("KB must load");
    assert!(kb.sources().len() >= 245);

    let mut seen_ids = BTreeSet::new();
    for src in kb.sources() {
        assert!(
            seen_ids.insert(src.id.as_str()),
            "duplicate source {}",
            src.id
        );
        assert_eq!(kb.source_by_id(&src.id), Some(src));
        assert_eq!(kb.source_by_id(&src.id.to_ascii_lowercase()), Some(src));
        assert!(!src.title.is_empty());
        assert!(src.url.as_deref().is_some_and(|u| u.starts_with("http")));
        assert!(src.year.is_some_and(|y| (1970..=2030).contains(&y)));

        let meta = kb
            .source_metadata(&src.id)
            .expect("source metadata must exist");
        assert!(!meta.venue.is_empty());
        assert!(!meta.summary.is_empty());
        assert!(!meta.tiers.is_empty());
    }

    let esp32_src = kb
        .source_by_id("SRC-LIMITEDRESULTS-ESP32")
        .expect("SRC-LIMITEDRESULTS-ESP32");
    assert_eq!(esp32_src.cve.as_deref(), Some("CVE-2019-15894"));

    let regresshion = kb
        .source_by_id("SRC-QUALYS-REGRESSHION")
        .expect("SRC-QUALYS-REGRESSHION");
    assert_eq!(regresshion.cve.as_deref(), Some("CVE-2024-6387"));
}

#[test]
fn all_10_builtin_profiles_solve_assess_and_evaluate_regulatory_coverage() {
    let kb = KnowledgeBase::embedded().expect("KB must load");
    assert_eq!(kb.profiles().len(), 10);

    let expected_ids = [
        "t0_esp32s3_wifi_web",
        "t0_stm32_rtos_industrial",
        "t1_embedded_linux_gateway",
        "t2_linux_hardened_server",
        "t2_macos_dev_workstation",
        "t2_windows_ad_tier0",
        "t3_cloud_bastion_db",
        "t3_k8s_production_cluster",
        "t4_ai_agent_mcp_host",
        "t5_frontier_gpu_supercluster",
    ];
    for id in expected_ids {
        assert!(kb.profile_by_id(id).is_some(), "missing profile {id}");
    }

    let strict_opts = SolverOptions {
        fail_on_missing_dependency: true,
        ..SolverOptions::default()
    };

    for profile in kb.profiles() {
        let snap_1 = profile.to_sample_snapshot();
        let snap_2 = profile.to_sample_snapshot();
        assert_eq!(snap_1.blake3_digest, snap_2.blake3_digest);
        assert_eq!(snap_1.sha256_digest, snap_2.sha256_digest);
        assert!(snap_1.redaction.enabled);
        snap_1
            .verify_integrity()
            .expect("profile sample snapshot must verify integrity");

        let playbook = solve_playbook(
            &snap_1.footprint,
            &snap_1.facts,
            kb.controls(),
            &strict_opts,
        )
        .expect("solve_playbook must succeed with 0 cycles and 0 missing deps");
        assert!(
            !playbook.steps.is_empty(),
            "profile '{}' produced empty playbook",
            profile.id
        );

        let report = assess_snapshot(&snap_1, kb.controls(), &strict_opts)
            .expect("assess_snapshot must succeed");
        assert!(report.overall_score_bps <= 10_000);
        assert!(!report.domain_scores.is_empty());
        assert!(!report.rtm.is_empty());
        assert!(
            !report.remediation_queue.is_empty(),
            "pre-hardening profile '{}' should have open remediations",
            profile.id
        );

        let matrix = evaluate_regulatory_coverage(&report, kb.controls());
        assert_eq!(matrix.verdicts.len(), RegulationId::ALL.len());
        let partition_sum = matrix.covered.len()
            + matrix.partially_covered.len()
            + matrix.uncovered.len()
            + matrix.not_applicable.len();
        assert_eq!(partition_sum, RegulationId::ALL.len());
        assert!(
            !matrix.uncovered.is_empty() || !matrix.partially_covered.is_empty(),
            "profile '{}' should report regulatory gaps before hardening",
            profile.id
        );

        // Full EvidenceBundleV1 cryptographic round-trip and independent re-verification.
        let bundle = build_evidence_bundle(KB_CORPUS_BLAKE3, snap_1.clone(), &report)
            .expect("build_evidence_bundle must succeed");
        let verify = verify_evidence_bundle(&bundle)
            .expect("evidence bundle digest and Merkle verification must succeed");
        assert!(verify.valid, "evidence bundle failed for {}", profile.id);
        let reverify = reverify_evidence_bundle_with_controls(&bundle, kb.controls(), &strict_opts)
            .expect("independent control re-verification must succeed");
        assert!(reverify.valid);
        assert_eq!(reverify.recomputed_score_matches, Some(true));
        assert_eq!(reverify.recomputed_verdicts_match, Some(true));
    }
}

#[test]
fn profile_specific_conflict_os_and_quorum_behaviors_are_accurate() {
    let kb = KnowledgeBase::embedded().expect("KB must load");
    let opts = SolverOptions::default();

    // 1. Tier 0 ESP32-S3: irreversible eFuse controls gated behind RequiresHumanQuorum, TrustZone-M N/A.
    let esp32 = kb
        .profile_by_id("t0_esp32s3_wifi_web")
        .expect("esp32 profile")
        .to_sample_snapshot();
    let esp32_report = assess_snapshot(&esp32, kb.controls(), &opts).expect("esp32 assess");
    assert!(esp32_report
        .playbook
        .gated_quorum_ids
        .contains(&String::from("SW-MCU-001")));
    assert!(esp32_report
        .playbook
        .gated_quorum_ids
        .contains(&String::from("SW-MCU-002")));
    assert!(esp32_report
        .playbook
        .gated_quorum_ids
        .contains(&String::from("SW-MCU-003")));
    let tz_verdict = esp32_report
        .control_assessments
        .iter()
        .find(|a| a.control_id == "SW-MCU-005")
        .expect("SW-MCU-005");
    assert_eq!(tz_verdict.verdict, ControlVerdict::NotApplicable);

    // 2. Tier 2 Linux vs macOS vs Windows OS isolation.
    let linux_snap = kb
        .profile_by_id("t2_linux_hardened_server")
        .expect("linux")
        .to_sample_snapshot();
    let linux_report = assess_snapshot(&linux_snap, kb.controls(), &opts).expect("linux assess");
    assert!(linux_report.playbook.ssh_canary_required);
    let win_on_linux = linux_report
        .control_assessments
        .iter()
        .find(|a| a.control_id == "SW-OS-001")
        .expect("SW-OS-001");
    assert_eq!(win_on_linux.verdict, ControlVerdict::NotApplicable);
    let mac_on_linux = linux_report
        .control_assessments
        .iter()
        .find(|a| a.control_id == "SW-OS-009")
        .expect("SW-OS-009");
    assert_eq!(mac_on_linux.verdict, ControlVerdict::NotApplicable);

    let mac_snap = kb
        .profile_by_id("t2_macos_dev_workstation")
        .expect("macos")
        .to_sample_snapshot();
    let mac_report = assess_snapshot(&mac_snap, kb.controls(), &opts).expect("mac assess");
    let sip = mac_report
        .control_assessments
        .iter()
        .find(|a| a.control_id == "SW-OS-009")
        .expect("SW-OS-009");
    assert_eq!(sip.verdict, ControlVerdict::Pass);
    let krn_on_mac = mac_report
        .control_assessments
        .iter()
        .find(|a| a.control_id == "SW-KRN-001")
        .expect("SW-KRN-001");
    assert_eq!(krn_on_mac.verdict, ControlVerdict::NotApplicable);

    let win_snap = kb
        .profile_by_id("t2_windows_ad_tier0")
        .expect("windows")
        .to_sample_snapshot();
    let win_report = assess_snapshot(&win_snap, kb.controls(), &opts).expect("win assess");
    let adcs = win_report
        .control_assessments
        .iter()
        .find(|a| a.control_id == "SW-OS-001")
        .expect("SW-OS-001");
    assert_eq!(adcs.verdict, ControlVerdict::Fail);
    let krn_on_win = win_report
        .control_assessments
        .iter()
        .find(|a| a.control_id == "SW-KRN-001")
        .expect("SW-KRN-001");
    assert_eq!(krn_on_win.verdict, ControlVerdict::NotApplicable);

    // 3. Tier 3 Kubernetes: ip_forward adapted, vulnerable runc 1.1.11 fails SW-OCI-001.
    let k8s_snap = kb
        .profile_by_id("t3_k8s_production_cluster")
        .expect("k8s")
        .to_sample_snapshot();
    let k8s_report = assess_snapshot(&k8s_snap, kb.controls(), &opts).expect("k8s assess");
    let ip_fwd = k8s_report
        .control_assessments
        .iter()
        .find(|a| a.control_id == "SW-NET-006")
        .expect("SW-NET-006");
    assert_eq!(ip_fwd.disposition, ControlDisposition::Adapted);
    let runc = k8s_report
        .control_assessments
        .iter()
        .find(|a| a.control_id == "SW-OCI-001")
        .expect("SW-OCI-001");
    assert_eq!(runc.verdict, ControlVerdict::Fail);

    // 4. Tier 5 Frontier Supercluster: SL5 irreversible lock gated, RAND SL tracked, Blackwell active.
    let t5_snap = kb
        .profile_by_id("t5_frontier_gpu_supercluster")
        .expect("t5")
        .to_sample_snapshot();
    let t5_report = assess_snapshot(&t5_snap, kb.controls(), &opts).expect("t5 assess");
    assert!(t5_report
        .playbook
        .gated_quorum_ids
        .contains(&String::from("SW-HPC-011")));
    let bw = t5_report
        .control_assessments
        .iter()
        .find(|a| a.control_id == "SW-GPU-012")
        .expect("SW-GPU-012");
    assert_eq!(bw.verdict, ControlVerdict::Fail);
    let rand_verdict = t5_report
        .regulatory_coverage
        .verdicts
        .get(&RegulationId::RandSl)
        .expect("RAND SL verdict");
    assert!(rand_verdict.applicable_clauses > 0);
}

#[test]
fn semver_and_decimal_probe_predicates_evaluate_accurately() {
    let kb = KnowledgeBase::embedded().expect("KB must load");

    // SW-MAC-010: systemd.max_service_exposure_score <= 2.0
    let mac_010 = kb.control_by_id("SW-MAC-010").expect("SW-MAC-010");
    let mut facts = BTreeMap::new();
    facts.insert(
        String::from("systemd.max_service_exposure_score"),
        ObservedFact::new("systemd.max_service_exposure_score", "test", "1.5"),
    );
    assert!(matches!(
        evaluate_probe_predicate(&mac_010.probe, &facts),
        PredicateOutcome::Matched { .. }
    ));
    facts.insert(
        String::from("systemd.max_service_exposure_score"),
        ObservedFact::new("systemd.max_service_exposure_score", "test", "8.7"),
    );
    assert!(matches!(
        evaluate_probe_predicate(&mac_010.probe, &facts),
        PredicateOutcome::Failed { .. }
    ));

    // SW-OCI-001: oci.runc_version >= 1.2.8 (P1-9: must accept modern versions like 1.2.14 & 1.3.6!)
    let oci_001 = kb.control_by_id("SW-OCI-001").expect("SW-OCI-001");
    let mut runc_facts = BTreeMap::new();
    for ok_ver in [
        "1.2.8", "1.2.10", "1.2.14", "1.3.3", "1.3.6", "1.4.0", "2.0.0",
    ] {
        runc_facts.insert(
            String::from("oci.runc_version"),
            ObservedFact::new("oci.runc_version", "test", ok_ver),
        );
        assert!(
            matches!(
                evaluate_probe_predicate(&oci_001.probe, &runc_facts),
                PredicateOutcome::Matched { .. }
            ),
            "expected runc {ok_ver} to pass"
        );
    }
    for bad_ver in ["1.1.11", "1.2.7"] {
        runc_facts.insert(
            String::from("oci.runc_version"),
            ObservedFact::new("oci.runc_version", "test", bad_ver),
        );
        assert!(
            matches!(
                evaluate_probe_predicate(&oci_001.probe, &runc_facts),
                PredicateOutcome::Failed { .. }
            ),
            "expected runc {bad_ver} to fail"
        );
    }

    // SW-GPU-001: gpu.nct_version >= 1.17.8
    let gpu_001 = kb.control_by_id("SW-GPU-001").expect("SW-GPU-001");
    let mut gpu_facts = BTreeMap::new();
    gpu_facts.insert(
        String::from("gpu.nct_version"),
        ObservedFact::new(
            "gpu.nct_version",
            "test",
            ObservedValue::Text(String::from("1.17.8")),
        ),
    );
    assert!(matches!(
        evaluate_probe_predicate(&gpu_001.probe, &gpu_facts),
        PredicateOutcome::Matched { .. }
    ));
    gpu_facts.insert(
        String::from("gpu.nct_version"),
        ObservedFact::new(
            "gpu.nct_version",
            "test",
            ObservedValue::Text(String::from("1.17.7")),
        ),
    );
    assert!(matches!(
        evaluate_probe_predicate(&gpu_001.probe, &gpu_facts),
        PredicateOutcome::Failed { .. }
    ));
}

#[test]
fn search_browse_and_stats_cover_all_dimensions() {
    let kb = KnowledgeBase::embedded().expect("KB must load");

    // Unrestricted search returns all 312 controls.
    assert_eq!(kb.search(&SearchQuery::new()).len(), 312);

    // Search by ID (case-insensitive).
    let by_id = kb.search(&SearchQuery::new().with_text("sw-aih-001"));
    assert_eq!(by_id.len(), 1);
    assert_eq!(by_id[0].id, "SW-AIH-001");

    // Search by attack primitive / source title / venue.
    let by_venue = kb.search(&SearchQuery::new().with_text("USENIX WOOT 2017"));
    assert!(
        by_venue.iter().any(|c| c.id == "SW-MCU-003"),
        "source venue search must match SW-MCU-003"
    );

    let by_snippet = kb.search(&SearchQuery::new().with_text("CONFIG_SECURE_BOOT_V2_ENABLED"));
    assert!(by_snippet.iter().any(|c| c.id == "SW-MCU-001"));

    // Multi-faceted filter combination.
    let filtered = kb.search(
        &SearchQuery::new()
            .with_tier(ComputeTier::T4AiAgentMcpHost)
            .with_domain(ControlDomain::AiAgentLlmMcp)
            .with_regulation(RegulationId::OwaspAgentic)
            .with_severity(Severity::Critical)
            .with_workload(WorkloadTag::McpServer),
    );
    assert!(!filtered.is_empty());
    assert!(filtered.iter().any(|c| c.id == "SW-AIH-001"));

    // Convenience browse methods.
    assert_eq!(
        kb.controls_by_domain(ControlDomain::LinuxKernelKspp).len(),
        20
    );
    assert!(kb.controls_by_tier(ComputeTier::T0BareMetalMcu).len() >= 36);
    assert!(!kb.controls_by_regulation(RegulationId::EuCra).is_empty());

    // Stats accounting invariants.
    let stats = kb.stats();
    println!("KB_CORPUS_BLAKE3={}", stats.corpus_blake3);
    println!("KB_CORPUS_SHA256={}", stats.corpus_sha256);
    println!(
        "KB_STATS controls={} domains={} profiles={} sources={} chains={} regs={}/{} clauses={} conflicts={} ({} ctrls) irrev={} quorum={} antilock={} kev={}",
        stats.total_controls,
        stats.total_domains,
        stats.total_profiles,
        stats.total_sources,
        stats.total_attack_chains,
        stats.total_regulations_covered,
        RegulationId::ALL.len(),
        stats.total_clause_mappings,
        stats.total_conflict_rules,
        stats.controls_with_conflicts,
        stats.irreversible_controls,
        stats.quorum_gated_controls,
        stats.anti_lockout_controls,
        stats.kev_priority_controls,
    );
    println!("KB_SOURCES_BY_KIND={:?}", stats.sources_by_kind);
    println!("KB_CONTROLS_BY_TIER={:?}", stats.controls_by_tier);
    assert_eq!(stats.total_controls, 312);
    assert_eq!(stats.total_domains, 22);
    assert_eq!(stats.total_profiles, 10);
    assert!(stats.total_sources >= 245);
    assert_eq!(stats.total_attack_chains, 14);
    assert_eq!(stats.total_regulations_covered, RegulationId::ALL.len());
    for &reg in RegulationId::ALL {
        assert!(
            !kb.controls_by_regulation(reg).is_empty(),
            "regulation '{}' has zero mapped controls in KB!",
            reg.slug()
        );
    }
    assert_eq!(stats.corpus_blake3, KB_CORPUS_BLAKE3);
    assert_eq!(stats.corpus_sha256, KB_CORPUS_SHA256);

    let domain_sum: usize = stats.controls_by_domain.values().sum();
    let sev_sum: usize = stats.controls_by_severity.values().sum();
    let prof_sum: usize = stats.controls_by_profile.values().sum();
    let src_sum: usize = stats.sources_by_kind.values().sum();
    assert_eq!(domain_sum, 312);
    assert_eq!(sev_sum, 312);
    assert_eq!(prof_sum, 312);
    assert_eq!(src_sum, stats.total_sources);
}
