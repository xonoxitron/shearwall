#![forbid(unsafe_code)]
//! Comprehensive Silicon-to-Supercluster unit & integration test suite for `shearwall-core`
//! (runs cleanly under `--no-default-features` to verify 100% `#![no_std]` + `alloc` execution).

use std::collections::BTreeMap;

use shearwall_core::{
    assess_snapshot, build_evidence_bundle, canonical_json, diff_snapshots,
    evaluate_probe_predicate, evaluate_regulatory_coverage, parse_regulation_filter,
    reverify_evidence_bundle_with_controls, solve_playbook, verify_evidence_bundle, Architecture,
    BlastRadius, ClauseVerdict, CollectorMetadata, ComputeTier, ConflictAction, ConflictRule,
    Control, ControlDisposition, ControlDomain, ControlVerdict, CoreError, CoverageStatus,
    ExecutionPhase, FootprintPredicate, HardeningProfile, HardwareSecuritySignals, HumanQuorumGate,
    NetworkExposure, ObservedFact, ObservedValue, OsKind, PostureGrade, PredicateOutcome,
    ProbeMode, ProbePredicate, ProductProvenance, RedactionManifest, RegulationId, RegulatoryRef,
    RegulatoryRequirementLevel, ResidualRisk, ResourceBudget, SafetyConstraints, Severity,
    SiliconRot, SolverOptions, SourceKind, SourceRef, SystemFootprint, SystemSnapshot, TeeKind,
    WorkloadTag,
};

fn base_control(
    id: &str,
    title: &str,
    domain: ControlDomain,
    tiers: Vec<ComputeTier>,
    probe: ProbePredicate,
) -> Control {
    Control {
        id: id.to_string(),
        title: title.to_string(),
        summary: format!("Hardening control {id}: {title}"),
        domain,
        compute_tiers: tiers,
        min_profile: HardeningProfile::L1Baseline,
        severity: Severity::High,
        blast_radius: BlastRadius::new(20),
        phase: ExecutionPhase::KernelAndMemory,
        reversible: true,
        reboot_required: false,
        quorum_gate: HumanQuorumGate::None,
        effort_score: 20,
        depends_on: Vec::new(),
        applicability: FootprintPredicate::Always,
        conflicts: Vec::new(),
        regulations: vec![RegulatoryRef::mandatory(RegulationId::Iso27001, "A.8.9")],
        sources: vec![SourceRef {
            id: "kspp-2025".to_string(),
            kind: SourceKind::KernelDoc,
            title: "KSPP Recommended Settings".to_string(),
            authors_or_org: Some("KSPP".to_string()),
            year: Some(2025),
            url: Some("https://kspp.github.io/Recommended_Settings.md".to_string()),
            cve: None,
        }],
        attack_tactics: vec!["Privilege Escalation".to_string()],
        d3fend_categories: vec!["Harden".to_string()],
        kev_priority: false,
        probe,
        expected_state: format!("{id} compliant"),
        remediations: Vec::new(),
        rollback_note: "Revert configuration file".to_string(),
    }
}

fn make_snapshot(footprint: SystemFootprint, facts: Vec<ObservedFact>) -> SystemSnapshot {
    let mut fact_map = BTreeMap::new();
    for fact in facts {
        fact_map.insert(fact.key.clone(), fact);
    }
    SystemSnapshot::new_sealed(
        CollectorMetadata {
            collector_name: "shearwall-test".to_string(),
            collector_version: "0.1.0".to_string(),
            probe_mode: ProbeMode::OfflineDirectory,
            target_label: "target-redacted".to_string(),
        },
        1_767_000_000,
        RedactionManifest::default(),
        footprint,
        fact_map,
        None,
    )
    .expect("snapshot must seal cleanly")
}

#[test]
fn all_55_regulations_roundtrip_and_filter_parsing() {
    assert!(RegulationId::ALL.len() >= 55);
    for &reg in RegulationId::ALL {
        let meta = reg.metadata();
        assert_eq!(meta.id, reg);
        assert!(!meta.slug.is_empty());
        assert!(!meta.full_name.is_empty());
        assert!(!meta.applicable_tiers.is_empty());
        let parsed = RegulationId::from_slug(meta.slug).expect("canonical slug must parse");
        assert_eq!(parsed, reg);
    }

    let all = parse_regulation_filter("all").expect("all filter");
    assert_eq!(all.len(), RegulationId::ALL.len());

    let combo = parse_regulation_filter("cra,en-18031,cis,owasp,bsi,nist-iot,rand-sl5")
        .expect("composite filter");
    assert!(combo.contains(&RegulationId::EuCra));
    assert!(combo.contains(&RegulationId::En18031));
    assert!(combo.contains(&RegulationId::CisControlsV8));
    assert!(combo.contains(&RegulationId::CisBenchmarks));
    assert!(combo.contains(&RegulationId::OwaspAsvs));
    assert!(combo.contains(&RegulationId::OwaspAgentic));
    assert!(combo.contains(&RegulationId::BsiGrundschutz));
    assert!(combo.contains(&RegulationId::BsiC5));
    assert!(combo.contains(&RegulationId::NistIr8259));
    assert!(combo.contains(&RegulationId::NistIr8425));
    assert!(combo.contains(&RegulationId::RandSl));

    assert!(matches!(
        parse_regulation_filter("nonexistent-law-999"),
        Err(CoreError::UnknownRegulation(_))
    ));
}

#[test]
fn all_probe_predicates_evaluate_deterministically() {
    let mut facts = BTreeMap::new();
    facts.insert(
        "k.bool".to_string(),
        ObservedFact::new("k.bool", "src", ObservedValue::Bool(true)),
    );
    facts.insert(
        "k.num".to_string(),
        ObservedFact::new("k.num", "src", ObservedValue::Int(2)),
    );
    facts.insert(
        "k.text".to_string(),
        ObservedFact::new("k.text", "src", "tls1.3-chacha20-poly1305"),
    );
    facts.insert(
        "k.list".to_string(),
        ObservedFact::new(
            "k.list",
            "src",
            vec!["landlock".to_string(), "apparmor".to_string()],
        ),
    );
    facts.insert(
        "k.mask".to_string(),
        ObservedFact::new("k.mask", "src", ObservedValue::Bitmask(0b1011)),
    );

    // Eq & Ne
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::Eq {
                key: "k.bool".into(),
                value: ObservedValue::Bool(true)
            },
            &facts
        ),
        PredicateOutcome::Matched { .. }
    ));
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::Ne {
                key: "k.num".into(),
                value: ObservedValue::Int(0)
            },
            &facts
        ),
        PredicateOutcome::Matched { .. }
    ));

    // Gte & Lte
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::Gte {
                key: "k.num".into(),
                value: 2
            },
            &facts
        ),
        PredicateOutcome::Matched { .. }
    ));
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::Lte {
                key: "k.num".into(),
                value: 1
            },
            &facts
        ),
        PredicateOutcome::Failed { .. }
    ));

    // Contains & NotContains
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::Contains {
                key: "k.list".into(),
                needle: "landlock".into()
            },
            &facts
        ),
        PredicateOutcome::Matched { .. }
    ));
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::NotContains {
                key: "k.text".into(),
                needle: "rc4".into()
            },
            &facts
        ),
        PredicateOutcome::Matched { .. }
    ));

    // InSet
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::InSet {
                key: "k.num".into(),
                values: vec!["1".into(), "2".into()]
            },
            &facts
        ),
        PredicateOutcome::Matched { .. }
    ));

    // BitmaskAll
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::BitmaskAll {
                key: "k.mask".into(),
                mask: 0b1001
            },
            &facts
        ),
        PredicateOutcome::Matched { .. }
    ));
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::BitmaskAll {
                key: "k.mask".into(),
                mask: 0b1100
            },
            &facts
        ),
        PredicateOutcome::Failed { .. }
    ));

    // Exists & Absent
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::Exists {
                key: "k.text".into()
            },
            &facts
        ),
        PredicateOutcome::Matched { .. }
    ));
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::Absent {
                key: "k.missing".into()
            },
            &facts
        ),
        PredicateOutcome::Matched { .. }
    ));

    // All -> Partial when 1 of 2 passes
    let partial = evaluate_probe_predicate(
        &ProbePredicate::All {
            predicates: vec![
                ProbePredicate::Gte {
                    key: "k.num".into(),
                    value: 1,
                },
                ProbePredicate::Eq {
                    key: "k.num".into(),
                    value: ObservedValue::Int(99),
                },
            ],
        },
        &facts,
    );
    assert!(matches!(
        partial,
        PredicateOutcome::Partial {
            passed_subchecks: 1,
            total_subchecks: 2,
            ..
        }
    ));

    // Any & Not & ManualVerify
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::Any {
                predicates: vec![
                    ProbePredicate::Eq {
                        key: "k.num".into(),
                        value: ObservedValue::Int(99)
                    },
                    ProbePredicate::Exists {
                        key: "k.bool".into()
                    }
                ]
            },
            &facts
        ),
        PredicateOutcome::Matched { .. }
    ));
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::Not {
                predicate: Box::new(ProbePredicate::Eq {
                    key: "k.num".into(),
                    value: ObservedValue::Int(99)
                })
            },
            &facts
        ),
        PredicateOutcome::Matched { .. }
    ));
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::ManualVerify {
                instruction: "Inspect hardware seal".into()
            },
            &facts
        ),
        PredicateOutcome::ManualVerifyRequired { .. }
    ));
}

#[test]
fn tier0_esp32_wifi_web_server_sram_adaptation_and_efuse_quorum_gate() {
    let mut fp = SystemFootprint::new(
        ComputeTier::T0BareMetalMcu,
        HardeningProfile::L2Hardened,
        OsKind::FreeRtos,
        Architecture::Xtensa,
    );
    fp.mcu_family = Some("esp32-s3".to_string());
    fp.distro_or_rtos = Some("esp-idf-5.3".to_string());
    fp.network_exposure = NetworkExposure::WifiLan;
    fp.workloads.insert(WorkloadTag::McuWifiWebServer);
    fp.workloads.insert(WorkloadTag::FreeRtos);
    fp.workloads.insert(WorkloadTag::Lwip);
    fp.workloads.insert(WorkloadTag::MbedTls);
    fp.workloads.insert(WorkloadTag::Mcuboot);
    fp.resource_budget = ResourceBudget {
        flash_kib: Some(4096),
        sram_kib: Some(512),
        max_boot_latency_ms: Some(250),
        max_isr_latency_us: Some(50),
        max_latency_overhead_pct: None,
    };
    fp.hardware_security = HardwareSecuritySignals {
        secure_boot: false,
        flash_encryption: true,
        jtag_locked: false,
        silicon_rot: SiliconRot::Efuse,
        ..Default::default()
    };
    fp.provenance = ProductProvenance {
        product_name: Some("smart-gateway-s3".to_string()),
        product_version: Some("1.2.0".to_string()),
        firmware_digest: Some("sha256:abcdef0123456789".to_string()),
        sbom_sha256: Some("deadbeef".repeat(8)),
        vex_sha256: None,
        release_tag: Some("v1.2.0".to_string()),
    };

    // Irreversible eFuse control
    let mut mcu_efuse = base_control(
        "MCU-001",
        "Burn Secure Boot v2 & JTAG Lockout eFuses",
        ControlDomain::McuHardwareRoot,
        vec![ComputeTier::T0BareMetalMcu],
        ProbePredicate::Eq {
            key: "mcu.efuse.secure_boot_v2".into(),
            value: ObservedValue::Bool(true),
        },
    );
    mcu_efuse.reversible = false;
    mcu_efuse.severity = Severity::Critical;
    mcu_efuse.blast_radius = BlastRadius::new(95);
    mcu_efuse.phase = ExecutionPhase::HardwareRootAndBoot;
    mcu_efuse.quorum_gate = HumanQuorumGate::RequiresHumanQuorum;
    mcu_efuse.regulations = vec![
        RegulatoryRef::mandatory(RegulationId::EuCra, "Annex-I.1(2)(d)"),
        RegulatoryRef::mandatory(RegulationId::PsaCertified, "PSA-RoT-SB"),
        RegulatoryRef::mandatory(RegulationId::En18031, "EN18031-1:ACM-1"),
    ];

    // TLS 1.3 embedded web server control (will be adapted for 512 KiB SRAM!)
    let mut iot_tls = base_control(
        "IOT-002",
        "Enforce TLS 1.3 mbedTLS Web Server Transport",
        ControlDomain::McuRtosWifiWeb,
        vec![ComputeTier::T0BareMetalMcu],
        ProbePredicate::Eq {
            key: "mbedtls.tls13_enabled".into(),
            value: ObservedValue::Bool(true),
        },
    );
    iot_tls.phase = ExecutionPhase::NetworkAndFirewall;
    iot_tls.regulations = vec![
        RegulatoryRef::mandatory(RegulationId::EuCra, "Annex-I.1(2)(e)"),
        RegulatoryRef::mandatory(RegulationId::EtsiEn303645, "5.8-1"),
        RegulatoryRef::mandatory(RegulationId::OwaspIot, "I7"),
    ];

    // Compensating HTTP header/buffer cap control (marked L3 so auto-promotion proves itself!)
    let mut iot_comp = base_control(
        "IOT-003",
        "Enforce 4 KiB mbedTLS Buffer & Strict HTTP Header Caps",
        ControlDomain::McuRtosWifiWeb,
        vec![ComputeTier::T0BareMetalMcu],
        ProbePredicate::Lte {
            key: "mbedtls.in_content_len".into(),
            value: 4096,
        },
    );
    iot_comp.min_profile = HardeningProfile::L3Paranoid;
    iot_comp.phase = ExecutionPhase::NetworkAndFirewall;
    iot_comp.regulations = vec![RegulatoryRef::mandatory(RegulationId::OwaspIot, "I7")];

    // Tier 5 control that MUST be excluded as NotApplicable on T0
    let hpc_only = base_control(
        "HPC-001",
        "Enforce InfiniBand PKey Partitioning",
        ControlDomain::FrontierGpuFabricVault,
        vec![ComputeTier::T5FrontierSupercluster],
        ProbePredicate::Eq {
            key: "ib.pkey_enforced".into(),
            value: ObservedValue::Bool(true),
        },
    );

    let snap = make_snapshot(
        fp,
        vec![
            ObservedFact::new(
                "mcu.efuse.secure_boot_v2",
                "sdkconfig",
                ObservedValue::Bool(false),
            ),
            ObservedFact::new(
                "mbedtls.tls13_enabled",
                "mbedtls_config.h",
                ObservedValue::Bool(false),
            ),
            ObservedFact::new(
                "mbedtls.in_content_len",
                "mbedtls_config.h",
                ObservedValue::Int(4096),
            ),
        ],
    );

    let controls = vec![mcu_efuse, iot_tls, iot_comp, hpc_only];
    let report = assess_snapshot(&snap, &controls, &SolverOptions::default())
        .expect("T0 assessment should succeed");

    // Verify eFuse was gated behind RequiresHumanQuorum
    assert_eq!(
        report.playbook.gated_quorum_ids,
        vec!["MCU-001".to_string()]
    );
    // Verify HPC-001 was excluded as NotApplicable
    assert_eq!(
        report.playbook.not_applicable_ids,
        vec!["HPC-001".to_string()]
    );
    // Verify IOT-002 was adapted for 512 KiB SRAM AND auto-promoted IOT-003 despite L3 threshold!
    let iot2_step = report
        .playbook
        .steps
        .iter()
        .find(|s| s.control_id == "IOT-002")
        .expect("IOT-002 active");
    assert_eq!(iot2_step.disposition, ControlDisposition::Adapted);
    let iot3_step = report
        .playbook
        .steps
        .iter()
        .find(|s| s.control_id == "IOT-003")
        .expect("IOT-003 auto-promoted as compensating control");
    assert_eq!(iot3_step.promoted_by, vec!["IOT-002".to_string()]);

    // Verify verdicts: IOT-002 earned Adapted because IOT-003 passed!
    let iot2_verdict = report
        .control_assessments
        .iter()
        .find(|a| a.control_id == "IOT-002")
        .expect("IOT-002 verdict");
    assert_eq!(iot2_verdict.verdict, ControlVerdict::Adapted);

    // Verify RegulatoryCoverageMatrix:
    // - EuCra has MCU-001 (Critical Fail) + IOT-002 (Adapted) => Uncovered due to blocking critical!
    // - EtsiEn303645 has only IOT-002 (Adapted) => Covered (100% compensated)!
    // - RandSl has 0 applicable clauses on T0 => NotApplicable!
    let cov = &report.regulatory_coverage;
    assert_eq!(
        cov.covered.len()
            + cov.partially_covered.len()
            + cov.uncovered.len()
            + cov.not_applicable.len(),
        RegulationId::ALL.len()
    );
    assert_eq!(
        cov.verdicts[&RegulationId::EuCra].status,
        CoverageStatus::Uncovered
    );
    assert_eq!(cov.verdicts[&RegulationId::EuCra].blocking_criticals, 1);
    assert_eq!(
        cov.verdicts[&RegulationId::EtsiEn303645].status,
        CoverageStatus::Covered
    );
    assert_eq!(
        cov.verdicts[&RegulationId::EtsiEn303645].compensated_clauses,
        1
    );
    assert_eq!(
        cov.verdicts[&RegulationId::RandSl].status,
        CoverageStatus::NotApplicable
    );
}

#[test]
fn tier3_k8s_wireguard_bulkhead_jit_conflict_adaptations() {
    let mut fp = SystemFootprint::new(
        ComputeTier::T3ContainerK8sCloud,
        HardeningProfile::L2Hardened,
        OsKind::Linux,
        Architecture::X86_64,
    );
    fp.workloads.insert(WorkloadTag::Kubernetes);
    fp.workloads.insert(WorkloadTag::CiliumEbpf);
    fp.workloads.insert(WorkloadTag::WireGuard);
    fp.workloads.insert(WorkloadTag::BulkheadEbpfAgent);
    fp.workloads.insert(WorkloadTag::JvmJit);
    fp.workloads.insert(WorkloadTag::WasmRuntime);
    fp.constraints.preserve_ssh_session = true;

    let mut net_fwd = base_control(
        "NET-002",
        "Disable IPv4 Forwarding (net.ipv4.ip_forward = 0)",
        ControlDomain::NetworkFirewallTls,
        vec![
            ComputeTier::T2WorkstationServer,
            ComputeTier::T3ContainerK8sCloud,
        ],
        ProbePredicate::Eq {
            key: "sysctl.net.ipv4.ip_forward".into(),
            value: ObservedValue::Int(0),
        },
    );
    net_fwd.expected_state = "net.ipv4.ip_forward = 0".to_string();

    let mut net_nft = base_control(
        "NET-001",
        "Enforce nftables Default-Drop Forward Chain",
        ControlDomain::NetworkFirewallTls,
        vec![
            ComputeTier::T2WorkstationServer,
            ComputeTier::T3ContainerK8sCloud,
        ],
        ProbePredicate::Eq {
            key: "nftables.forward_drop".into(),
            value: ObservedValue::Bool(true),
        },
    );
    net_nft.blast_radius = BlastRadius::new(50);

    let mut krn_bpf = base_control(
        "KRN-004",
        "Restrict Unprivileged eBPF (kernel.unprivileged_bpf_disabled = 1)",
        ControlDomain::LinuxKernelKspp,
        vec![ComputeTier::T3ContainerK8sCloud],
        ProbePredicate::InSet {
            key: "sysctl.kernel.unprivileged_bpf_disabled".into(),
            values: vec!["1".into(), "2".into()],
        },
    );
    krn_bpf.expected_state = "kernel.unprivileged_bpf_disabled = 1".to_string();

    let mut mac_mdwe = base_control(
        "MAC-005",
        "Enable systemd MemoryDenyWriteExecute=yes",
        ControlDomain::MacLsmSandboxing,
        vec![ComputeTier::T3ContainerK8sCloud],
        ProbePredicate::Eq {
            key: "systemd.mdwe".into(),
            value: ObservedValue::Bool(true),
        },
    );
    mac_mdwe.expected_state = "MemoryDenyWriteExecute=yes".to_string();

    let mac_landlock = base_control(
        "MAC-003",
        "Enforce Landlock ABI v6 Path/TCP/IPC Sandbox",
        ControlDomain::MacLsmSandboxing,
        vec![ComputeTier::T3ContainerK8sCloud],
        ProbePredicate::Gte {
            key: "kernel.landlock_abi".into(),
            value: 4,
        },
    );

    let snap = make_snapshot(
        fp,
        vec![
            ObservedFact::new(
                "sysctl.net.ipv4.ip_forward",
                "/proc/sys",
                ObservedValue::Int(1),
            ),
            ObservedFact::new("nftables.forward_drop", "nft", ObservedValue::Bool(true)),
            ObservedFact::new(
                "sysctl.kernel.unprivileged_bpf_disabled",
                "/proc/sys",
                ObservedValue::Int(1),
            ),
            ObservedFact::new("systemd.mdwe", "systemd", ObservedValue::Bool(false)),
            ObservedFact::new("kernel.landlock_abi", "/sys", ObservedValue::Int(6)),
        ],
    );

    let controls = vec![net_fwd, net_nft, krn_bpf, mac_mdwe, mac_landlock];
    let report = assess_snapshot(&snap, &controls, &SolverOptions::default())
        .expect("T3 assessment should succeed");

    // SSH anti-lockout canary automatically requested because nftables control is active with preserve_ssh_session
    assert!(report.playbook.ssh_canary_required);

    // NET-002 adapted (ip_forward=1 preserved) and earned Adapted because NET-001 passed
    let net2 = report
        .control_assessments
        .iter()
        .find(|a| a.control_id == "NET-002")
        .unwrap();
    assert_eq!(net2.disposition, ControlDisposition::Adapted);
    assert_eq!(net2.verdict, ControlVerdict::Adapted);

    // KRN-004 adapted for BulkheadEbpfAgent + CiliumEbpf
    let krn4 = report
        .control_assessments
        .iter()
        .find(|a| a.control_id == "KRN-004")
        .unwrap();
    assert_eq!(krn4.disposition, ControlDisposition::Adapted);
    assert_eq!(krn4.verdict, ControlVerdict::Adapted);

    // MAC-005 adapted for JvmJit + WasmRuntime and earned Adapted because MAC-003 passed
    let mac5 = report
        .control_assessments
        .iter()
        .find(|a| a.control_id == "MAC-005")
        .unwrap();
    assert_eq!(mac5.disposition, ControlDisposition::Adapted);
    assert_eq!(mac5.verdict, ControlVerdict::Adapted);

    assert_eq!(report.overall_score_pct, 100);
    assert_eq!(report.grade, PostureGrade::APlus);
}

#[test]
fn all_six_tiers_t1_t2_t4_t5_and_tier5_rdma_adaptation() {
    // Tier 1 Embedded Linux, Tier 2 Server, Tier 4 AI/MCP Host, Tier 5 Frontier Supercluster
    for tier in [
        ComputeTier::T1EmbeddedLinux,
        ComputeTier::T2WorkstationServer,
        ComputeTier::T4AiAgentMcpHost,
    ] {
        let mut fp = SystemFootprint::new(
            tier,
            HardeningProfile::L2Hardened,
            OsKind::Linux,
            Architecture::Aarch64,
        );
        if tier == ComputeTier::T4AiAgentMcpHost {
            fp.workloads.insert(WorkloadTag::AsmieInferenceHost);
            fp.workloads.insert(WorkloadTag::McpServer);
            fp.workloads.insert(WorkloadTag::CaplockL7Proxy);
        }
        let ctrl = base_control(
            "GEN-001",
            "Verify Loopback Binding",
            ControlDomain::AiAgentLlmMcp,
            vec![tier],
            ProbePredicate::Eq {
                key: "net.loopback_only".into(),
                value: ObservedValue::Bool(true),
            },
        );
        let snap = make_snapshot(
            fp,
            vec![ObservedFact::new(
                "net.loopback_only",
                "ss",
                ObservedValue::Bool(true),
            )],
        );
        let rep = assess_snapshot(&snap, &[ctrl], &SolverOptions::default()).unwrap();
        assert_eq!(rep.tier, tier);
        assert_eq!(rep.overall_score_pct, 100);
    }

    // Tier 5 Frontier GPU Supercluster with RDMA P2P preservation & SL5 vault quorum gate
    let mut fp5 = SystemFootprint::new(
        ComputeTier::T5FrontierSupercluster,
        HardeningProfile::L4Airgapped,
        OsKind::Linux,
        Architecture::X86_64,
    );
    fp5.workloads.insert(WorkloadTag::NvidiaGpuCluster);
    fp5.workloads.insert(WorkloadTag::FrontierGpuTraining);
    fp5.workloads.insert(WorkloadTag::InfiniBandRdma);
    fp5.workloads.insert(WorkloadTag::RoceV2);
    fp5.workloads.insert(WorkloadTag::GpudirectRdma);
    fp5.workloads.insert(WorkloadTag::SlurmHpc);
    fp5.workloads.insert(WorkloadTag::OpenBmcRedfish);
    fp5.workloads.insert(WorkloadTag::ModelWeightVault);
    fp5.hardware_security.tee = TeeKind::NvidiaBlackwellCc;
    fp5.hardware_security.silicon_rot = SiliconRot::Caliptra;
    fp5.constraints.preserve_rdma_p2p = true;

    let mut hpc_rdma = base_control(
        "HPC-004",
        "Enforce RoCEv2 MACsec & IOMMU Strict Isolation",
        ControlDomain::FrontierGpuFabricVault,
        vec![ComputeTier::T5FrontierSupercluster],
        ProbePredicate::Eq {
            key: "fabric.roce_macsec".into(),
            value: ObservedValue::Bool(true),
        },
    );
    hpc_rdma.phase = ExecutionPhase::FabricAndCluster;
    hpc_rdma.regulations = vec![
        RegulatoryRef::mandatory(RegulationId::RandSl, "SL4-FABRIC-1"),
        RegulatoryRef::mandatory(RegulationId::EuAiAct, "Art.15(5)"),
    ];

    let mut hpc_pkey = base_control(
        "HPC-001",
        "Enforce InfiniBand PKey & GPU MIG Tenant Fencing",
        ControlDomain::FrontierGpuFabricVault,
        vec![ComputeTier::T5FrontierSupercluster],
        ProbePredicate::Eq {
            key: "fabric.ib_pkey_mig".into(),
            value: ObservedValue::Bool(true),
        },
    );
    hpc_pkey.phase = ExecutionPhase::FabricAndCluster;
    hpc_pkey.regulations = vec![RegulatoryRef::mandatory(
        RegulationId::RandSl,
        "SL4-FABRIC-2",
    )];

    let mut hpc_vault = base_control(
        "HPC-009",
        "Burn SL5 Hardware Vault Attestation Key Lock",
        ControlDomain::FrontierBmcCcHw,
        vec![ComputeTier::T5FrontierSupercluster],
        ProbePredicate::Eq {
            key: "vault.sl5_lock".into(),
            value: ObservedValue::Bool(true),
        },
    );
    hpc_vault.reversible = false;
    hpc_vault.quorum_gate = HumanQuorumGate::RequiresHumanQuorum;
    hpc_vault.severity = Severity::Critical;
    hpc_vault.regulations = vec![RegulatoryRef::mandatory(
        RegulationId::RandSl,
        "SL5-VAULT-1",
    )];

    let snap5 = make_snapshot(
        fp5,
        vec![
            ObservedFact::new("fabric.roce_macsec", "mlx5", ObservedValue::Bool(false)),
            ObservedFact::new("fabric.ib_pkey_mig", "ibstat", ObservedValue::Bool(true)),
            ObservedFact::new("vault.sl5_lock", "spdm", ObservedValue::Bool(false)),
        ],
    );

    let rep5 = assess_snapshot(
        &snap5,
        &[hpc_rdma, hpc_pkey, hpc_vault],
        &SolverOptions::default(),
    )
    .expect("T5 assessment");
    assert_eq!(rep5.playbook.gated_quorum_ids, vec!["HPC-009".to_string()]);
    let rdma_step = rep5
        .playbook
        .steps
        .iter()
        .find(|s| s.control_id == "HPC-004")
        .unwrap();
    assert_eq!(rdma_step.disposition, ControlDisposition::Adapted);
    assert_eq!(
        rep5.regulatory_coverage.verdicts[&RegulationId::EuAiAct].status,
        CoverageStatus::Covered
    );
    assert_eq!(
        rep5.regulatory_coverage.verdicts[&RegulationId::RandSl].status,
        CoverageStatus::Uncovered
    );
}

#[test]
fn cycle_rejection_and_deterministic_kahn_tie_breaking() {
    let fp = SystemFootprint::new(
        ComputeTier::T2WorkstationServer,
        HardeningProfile::L2Hardened,
        OsKind::Linux,
        Architecture::X86_64,
    );
    let facts = BTreeMap::new();

    // 1. Cycle rejection
    let mut c1 = base_control(
        "CYC-A",
        "A",
        ControlDomain::LinuxKernelKspp,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Exists { key: "x".into() },
    );
    c1.depends_on = vec!["CYC-C".to_string()];

    let mut c2 = base_control(
        "CYC-B",
        "B",
        ControlDomain::LinuxKernelKspp,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Exists { key: "x".into() },
    );
    c2.depends_on = vec!["CYC-A".to_string()];

    let mut c3 = base_control(
        "CYC-C",
        "C",
        ControlDomain::LinuxKernelKspp,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Exists { key: "x".into() },
    );
    c3.depends_on = vec!["CYC-B".to_string()];

    let err = solve_playbook(&fp, &facts, &[c1, c2, c3], &SolverOptions::default())
        .expect_err("3-cycle must fail closed");
    assert_eq!(
        err,
        CoreError::DependencyCycle {
            nodes: vec!["CYC-A".into(), "CYC-B".into(), "CYC-C".into()]
        }
    );

    // 2. Deterministic Kahn tie-breaking: (phase_order, blast_radius, -severity, id)
    let mut s1 = base_control(
        "Z-EARLY-PHASE",
        "Phase 0",
        ControlDomain::IdentityPamSsh,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Exists { key: "x".into() },
    );
    s1.phase = ExecutionPhase::PreFlightSafety;
    s1.blast_radius = BlastRadius::new(50);

    let mut s2 = base_control(
        "B-LOW-BLAST-CRIT",
        "Phase 2 Low Blast Crit",
        ControlDomain::LinuxKernelKspp,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Exists { key: "x".into() },
    );
    s2.phase = ExecutionPhase::KernelAndMemory;
    s2.blast_radius = BlastRadius::new(10);
    s2.severity = Severity::Critical;

    let mut s3 = base_control(
        "A-LOW-BLAST-MED",
        "Phase 2 Low Blast Med",
        ControlDomain::LinuxKernelKspp,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Exists { key: "x".into() },
    );
    s3.phase = ExecutionPhase::KernelAndMemory;
    s3.blast_radius = BlastRadius::new(10);
    s3.severity = Severity::Medium;

    let mut s4 = base_control(
        "C-HIGH-BLAST-CRIT",
        "Phase 2 High Blast Crit",
        ControlDomain::LinuxKernelKspp,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Exists { key: "x".into() },
    );
    s4.phase = ExecutionPhase::KernelAndMemory;
    s4.blast_radius = BlastRadius::new(30);
    s4.severity = Severity::Critical;

    let mut s5 = base_control(
        "DEP-CHILD",
        "Depends on C-HIGH-BLAST-CRIT",
        ControlDomain::LinuxKernelKspp,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Exists { key: "x".into() },
    );
    s5.phase = ExecutionPhase::PreFlightSafety;
    s5.blast_radius = BlastRadius::new(0);
    s5.depends_on = vec!["C-HIGH-BLAST-CRIT".to_string()];

    let pb = solve_playbook(
        &fp,
        &facts,
        &[s5, s4, s3, s2, s1],
        &SolverOptions {
            include_builtin_conflict_rules: false,
            ..Default::default()
        },
    )
    .expect("DAG must sort deterministically");

    let ids: Vec<&str> = pb.steps.iter().map(|s| s.control_id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "Z-EARLY-PHASE",
            "B-LOW-BLAST-CRIT",
            "A-LOW-BLAST-MED",
            "C-HIGH-BLAST-CRIT",
            "DEP-CHILD",
        ]
    );
}

#[test]
fn snapshot_diff_tracks_velocity_and_regressions() {
    let mut fp_before = SystemFootprint::new(
        ComputeTier::T2WorkstationServer,
        HardeningProfile::L2Hardened,
        OsKind::Linux,
        Architecture::X86_64,
    );
    fp_before.listening_ports.insert(22);
    fp_before.listening_ports.insert(23);

    let mut fp_after = fp_before.clone();
    fp_after.listening_ports.remove(&23);

    let mut k1 = base_control(
        "KRN-001",
        "kptr_restrict=2",
        ControlDomain::LinuxKernelKspp,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Eq {
            key: "sysctl.kernel.kptr_restrict".into(),
            value: ObservedValue::Int(2),
        },
    );
    k1.severity = Severity::Critical;
    k1.regulations = vec![RegulatoryRef::mandatory(RegulationId::Nis2, "Art.21(2)(a)")];

    let mut k2 = base_control(
        "KRN-002",
        "dmesg_restrict=1",
        ControlDomain::LinuxKernelKspp,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Eq {
            key: "sysctl.kernel.dmesg_restrict".into(),
            value: ObservedValue::Int(1),
        },
    );
    k2.severity = Severity::Medium;
    k2.regulations = vec![RegulatoryRef::mandatory(RegulationId::Nis2, "Art.21(2)(b)")];

    let snap_before = make_snapshot(
        fp_before,
        vec![
            ObservedFact::new(
                "sysctl.kernel.kptr_restrict",
                "/proc/sys",
                ObservedValue::Int(0),
            ),
            ObservedFact::new(
                "sysctl.kernel.dmesg_restrict",
                "/proc/sys",
                ObservedValue::Int(0),
            ),
        ],
    );
    let snap_after = make_snapshot(
        fp_after.clone(),
        vec![
            ObservedFact::new(
                "sysctl.kernel.kptr_restrict",
                "/proc/sys",
                ObservedValue::Int(2),
            ),
            ObservedFact::new(
                "sysctl.kernel.dmesg_restrict",
                "/proc/sys",
                ObservedValue::Int(1),
            ),
        ],
    );

    let controls = vec![k1, k2];
    let diff = diff_snapshots(
        &snap_before,
        &snap_after,
        &controls,
        &SolverOptions::default(),
    )
    .expect("diff should succeed");

    assert_eq!(diff.score_pct_before, 0);
    assert_eq!(diff.score_pct_after, 100);
    assert_eq!(diff.score_delta_bps, 10_000);
    assert_eq!(diff.grade_before, PostureGrade::F);
    assert_eq!(diff.grade_after, PostureGrade::APlus);
    assert_eq!(diff.newly_passed, vec!["KRN-001", "KRN-002"]);
    assert!(diff.regressed.is_empty());
    assert!(!diff.has_regressions);
    assert_eq!(diff.footprint_changes.len(), 1);
    assert_eq!(diff.footprint_changes[0].field, "listening_ports");
    assert_eq!(
        diff.regulatory_deltas[&RegulationId::Nis2].status_before,
        CoverageStatus::Uncovered
    );
    assert_eq!(
        diff.regulatory_deltas[&RegulationId::Nis2].status_after,
        CoverageStatus::Covered
    );

    // Now simulate a regression on KRN-002!
    let snap_regressed = make_snapshot(
        fp_after,
        vec![
            ObservedFact::new(
                "sysctl.kernel.kptr_restrict",
                "/proc/sys",
                ObservedValue::Int(2),
            ),
            ObservedFact::new(
                "sysctl.kernel.dmesg_restrict",
                "/proc/sys",
                ObservedValue::Int(0),
            ),
        ],
    );
    let reg_diff = diff_snapshots(
        &snap_after,
        &snap_regressed,
        &controls,
        &SolverOptions::default(),
    )
    .expect("regression diff");
    assert!(reg_diff.has_regressions);
    assert_eq!(reg_diff.regressed, vec!["KRN-002"]);
    assert!(reg_diff.score_delta_bps < 0);
}

#[test]
fn merkle_evidence_bundle_verification_and_tamper_detection() {
    let fp = SystemFootprint::new(
        ComputeTier::T2WorkstationServer,
        HardeningProfile::L2Hardened,
        OsKind::Linux,
        Architecture::X86_64,
    );
    let mut ctrl = base_control(
        "AUTH-001",
        "Disable OpenSSH PasswordAuthentication",
        ControlDomain::IdentityPamSsh,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Eq {
            key: "sshd.password_authentication".into(),
            value: ObservedValue::Bool(false),
        },
    );
    ctrl.regulations = vec![
        RegulatoryRef::mandatory(RegulationId::CisBenchmarks, "5.2.10")
            .with_title("Ensure SSH PasswordAuthentication is disabled")
            .with_level(RegulatoryRequirementLevel::Mandatory),
        RegulatoryRef::mandatory(RegulationId::Nis2, "Art.21(2)(j)"),
    ];
    ctrl.conflicts.push(ConflictRule {
        id: "demo-unused".to_string(),
        when: FootprintPredicate::HasWorkload {
            workload: WorkloadTag::McuCaptivePortal,
        },
        trigger_description: "unused".to_string(),
        action: ConflictAction::DowngradeToAudit {
            technical_rationale: "unused".to_string(),
            compensating_controls: Vec::new(),
            residual_risk: ResidualRisk::Low,
        },
    });

    let snap = make_snapshot(
        fp,
        vec![ObservedFact::new(
            "sshd.password_authentication",
            "/etc/ssh/sshd_config",
            ObservedValue::Bool(false),
        )],
    );
    snap.verify_integrity().expect("sealed snapshot valid");

    let controls = vec![ctrl];
    let assessment = assess_snapshot(&snap, &controls, &SolverOptions::default()).unwrap();
    assert_eq!(assessment.rtm.len(), 2);
    assert_eq!(assessment.rtm[0].verdict, ClauseVerdict::Satisfied);

    let corpus_hash = "11".repeat(32);
    let bundle = build_evidence_bundle(&corpus_hash, snap, &assessment)
        .expect("evidence bundle build must succeed");

    // 1. Offline cryptographic verification passes
    let ver = verify_evidence_bundle(&bundle).expect("bundle must verify cleanly");
    assert!(ver.valid);
    assert!(ver.merkle_root_blake3_ok);
    assert!(ver.merkle_root_sha256_ok);

    // 2. Full independent offline re-verification with controls passes bit-exactly
    let rever =
        reverify_evidence_bundle_with_controls(&bundle, &controls, &SolverOptions::default())
            .expect("full re-verification must succeed");
    assert_eq!(rever.recomputed_score_matches, Some(true));
    assert_eq!(rever.recomputed_verdicts_match, Some(true));

    // 3. Tamper detection: mutate a fact in the snapshot
    let mut bad_snap = bundle.clone();
    bad_snap.snapshot.insert_fact(ObservedFact::new(
        "sshd.password_authentication",
        "/etc/ssh/sshd_config",
        ObservedValue::Bool(true),
    ));
    assert!(matches!(
        verify_evidence_bundle(&bad_snap),
        Err(CoreError::SnapshotIntegrityMismatch { .. })
    ));

    // 4. Tamper detection: mutate KB corpus hash
    let mut bad_corpus = bundle.clone();
    bad_corpus.kb_corpus_blake3 = "22".repeat(32);
    assert!(matches!(
        verify_evidence_bundle(&bad_corpus),
        Err(CoreError::EvidenceIntegrityMismatch {
            field: "merkle_root_blake3",
            ..
        })
    ));

    // 5. Tamper detection: mutate a verdict
    let mut bad_verdict = bundle.clone();
    bad_verdict.verdicts[0].verdict = ControlVerdict::Fail;
    assert!(matches!(
        verify_evidence_bundle(&bad_verdict),
        Err(CoreError::EvidenceIntegrityMismatch {
            field: "verdicts_digest_blake3",
            ..
        })
    ));

    // 6. Tamper detection: mutate RTM row
    let mut bad_rtm = bundle.clone();
    bad_rtm.rtm[0].verdict = ClauseVerdict::Gap;
    assert!(matches!(
        verify_evidence_bundle(&bad_rtm),
        Err(CoreError::EvidenceIntegrityMismatch {
            field: "rtm_digest_blake3",
            ..
        })
    ));

    // 7. Tamper detection: mutate SHA-256 Merkle root only
    let mut bad_sha = bundle.clone();
    bad_sha.merkle_root_sha256 = "00".repeat(32);
    assert!(matches!(
        verify_evidence_bundle(&bad_sha),
        Err(CoreError::EvidenceIntegrityMismatch {
            field: "merkle_root_sha256",
            ..
        })
    ));

    // 8. Tamper detection: mutate claimed score (digests still match, caught by full offline re-eval!)
    let mut bad_score = bundle.clone();
    bad_score.overall_score_bps = 5000;
    assert!(matches!(
        reverify_evidence_bundle_with_controls(&bad_score, &controls, &SolverOptions::default()),
        Err(CoreError::EvidenceIntegrityMismatch {
            field: "recomputed_score",
            ..
        })
    ));

    // 9. Canonical JSON determinism
    let j1 = canonical_json(&bundle).expect("canonical json");
    let j2 = canonical_json(&bundle).expect("canonical json repeat");
    assert_eq!(j1, j2);
}

#[test]
fn standalone_evaluate_regulatory_coverage_handles_partially_covered_vs_uncovered() {
    let fp = SystemFootprint::new(
        ComputeTier::T2WorkstationServer,
        HardeningProfile::L2Hardened,
        OsKind::Linux,
        Architecture::X86_64,
    );

    let mut c1 = base_control(
        "SOC-1",
        "Control 1 passes",
        ControlDomain::IdentityPamSsh,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Eq {
            key: "a".into(),
            value: ObservedValue::Bool(true),
        },
    );
    c1.severity = Severity::Medium;
    c1.regulations = vec![RegulatoryRef::mandatory(RegulationId::Soc2, "CC6.1")];

    let mut c2 = base_control(
        "SOC-2",
        "Control 2 fails (Medium, non-critical)",
        ControlDomain::IdentityPamSsh,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Eq {
            key: "b".into(),
            value: ObservedValue::Bool(true),
        },
    );
    c2.severity = Severity::Medium;
    c2.regulations = vec![RegulatoryRef::mandatory(RegulationId::Soc2, "CC6.2")];

    let snap = make_snapshot(
        fp,
        vec![
            ObservedFact::new("a", "src", ObservedValue::Bool(true)),
            ObservedFact::new("b", "src", ObservedValue::Bool(false)),
        ],
    );
    let controls = vec![c1, c2];
    let report = assess_snapshot(&snap, &controls, &SolverOptions::default()).unwrap();
    let matrix = evaluate_regulatory_coverage(&report, &controls);

    let soc2 = &matrix.verdicts[&RegulationId::Soc2];
    assert_eq!(soc2.status, CoverageStatus::PartiallyCovered);
    assert_eq!(soc2.applicable_clauses, 2);
    assert_eq!(soc2.covered_clauses, 1);
    assert_eq!(soc2.coverage_pct, 50);
    assert_eq!(soc2.blocking_criticals, 0);
    assert_eq!(soc2.missing_clauses.len(), 1);
    assert_eq!(soc2.missing_clauses[0].clause, "CC6.2");
    assert_eq!(soc2.top_remediation_ids, vec!["SOC-2"]);
}

#[test]
fn duplicate_id_missing_dep_quorum_unlock_and_priority_queue_ranking() {
    let mut fp = SystemFootprint::new(
        ComputeTier::T2WorkstationServer,
        HardeningProfile::L2Hardened,
        OsKind::Linux,
        Architecture::X86_64,
    );
    fp.workloads.insert(WorkloadTag::CiBuildRunner);

    let c1 = base_control(
        "DUP-1",
        "First",
        ControlDomain::LinuxKernelKspp,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Exists { key: "k".into() },
    );
    let c2 = c1.clone();
    assert!(matches!(
        solve_playbook(&fp, &BTreeMap::new(), &[c1, c2], &SolverOptions::default()),
        Err(CoreError::DuplicateControlId(id)) if id == "DUP-1"
    ));

    // Missing dependency check when fail_on_missing_dependency = true
    let mut c_missing = base_control(
        "DEP-1",
        "Needs ghost",
        ControlDomain::LinuxKernelKspp,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Exists { key: "k".into() },
    );
    c_missing.depends_on = vec!["GHOST-999".to_string()];
    assert!(matches!(
        solve_playbook(
            &fp,
            &BTreeMap::new(),
            &[c_missing],
            &SolverOptions {
                fail_on_missing_dependency: true,
                ..Default::default()
            }
        ),
        Err(CoreError::MissingDependency { control_id, depends_on })
            if control_id == "DEP-1" && depends_on == "GHOST-999"
    ));

    // Irreversible fuse unlocks when BOTH allow_irreversible_fuses & has_human_quorum_seal are true
    let mut fuse = base_control(
        "MCU-FUSE",
        "Permanent Hardware Lock",
        ControlDomain::McuHardwareRoot,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Eq {
            key: "hw.locked".into(),
            value: ObservedValue::Bool(true),
        },
    );
    fuse.reversible = false;
    fuse.quorum_gate = HumanQuorumGate::RequiresHumanQuorum;
    fuse.regulations = vec![RegulatoryRef::mandatory(RegulationId::EuCra, "Annex-I.1")];

    let mut tmp_noexec = base_control(
        "FS-001",
        "Mount /tmp with nodev,nosuid,noexec",
        ControlDomain::FilesystemMounts,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Eq {
            key: "mount.tmp.noexec".into(),
            value: ObservedValue::Bool(true),
        },
    );
    tmp_noexec.effort_score = 10;
    tmp_noexec.severity = Severity::High;
    tmp_noexec.kev_priority = true;
    tmp_noexec.regulations = vec![RegulatoryRef::mandatory(
        RegulationId::CisBenchmarks,
        "1.1.2",
    )];

    let mut slow_low = base_control(
        "FS-009",
        "Expensive low-severity check",
        ControlDomain::FilesystemMounts,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Eq {
            key: "fs.audit".into(),
            value: ObservedValue::Bool(true),
        },
    );
    slow_low.effort_score = 90;
    slow_low.severity = Severity::Low;
    slow_low.regulations = vec![RegulatoryRef::mandatory(
        RegulationId::CisBenchmarks,
        "1.1.9",
    )];

    fp.constraints = SafetyConstraints {
        allow_irreversible_fuses: true,
        has_human_quorum_seal: true,
        ..Default::default()
    };

    let mut comp_home = base_control(
        "FS-004",
        "Mount /home with nodev and nosuid",
        ControlDomain::FilesystemMounts,
        vec![ComputeTier::T2WorkstationServer],
        ProbePredicate::Eq {
            key: "mount.home.nosuid".into(),
            value: ObservedValue::Bool(true),
        },
    );
    comp_home.regulations = vec![RegulatoryRef::mandatory(
        RegulationId::CisBenchmarks,
        "1.1.4",
    )];

    let snap = make_snapshot(
        fp,
        vec![
            ObservedFact::new("hw.locked", "fuse", ObservedValue::Bool(false)),
            ObservedFact::new("mount.tmp.noexec", "mountinfo", ObservedValue::Bool(false)),
            ObservedFact::new("mount.home.nosuid", "mountinfo", ObservedValue::Bool(true)),
            ObservedFact::new("fs.audit", "audit", ObservedValue::Bool(false)),
        ],
    );

    // Full scope assessment (FS-001 fails directly, adapts with verified passing FS-004)
    let rep = assess_snapshot(
        &snap,
        &[
            fuse.clone(),
            tmp_noexec.clone(),
            comp_home.clone(),
            slow_low.clone(),
        ],
        &SolverOptions::default(),
    )
    .unwrap();
    // Quorum-approved irreversible fuse is Enforced (not GatedRequiresQuorum)
    assert!(rep.playbook.gated_quorum_ids.is_empty());
    let tmp_step = rep
        .playbook
        .steps
        .iter()
        .find(|s| s.control_id == "FS-001")
        .unwrap();
    assert_eq!(tmp_step.disposition, ControlDisposition::Adapted);
    let tmp_assess = rep
        .control_assessments
        .iter()
        .find(|a| a.control_id == "FS-001")
        .unwrap();
    assert_eq!(tmp_assess.verdict, ControlVerdict::Adapted);

    // P0-1 regression check: WITHOUT any compensating control present/passing, FS-001 MUST NOT
    // receive vacuous Adapted credit!
    let rep_no_comp = assess_snapshot(
        &snap,
        &[fuse.clone(), tmp_noexec.clone(), slow_low.clone()],
        &SolverOptions::default(),
    )
    .unwrap();
    let tmp_no_comp = rep_no_comp
        .control_assessments
        .iter()
        .find(|a| a.control_id == "FS-001")
        .unwrap();
    assert_eq!(tmp_no_comp.verdict, ControlVerdict::Fail);

    // Priority queue ranks higher risk_reduction / effort first (MCU-FUSE > FS-009)
    assert!(rep.remediation_queue.len() >= 2);
    assert_eq!(rep.remediation_queue[0].control_id, "MCU-FUSE");
    assert_eq!(rep.remediation_queue[0].priority_rank, 1);

    // Regulation filter scopes down to only EuCra
    let cra_only = assess_snapshot(
        &snap,
        &[fuse, tmp_noexec, slow_low],
        &SolverOptions {
            regulation_filter: vec![RegulationId::EuCra],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(cra_only.playbook.steps.len(), 1);
    assert_eq!(cra_only.playbook.steps[0].control_id, "MCU-FUSE");
    assert_eq!(cra_only.playbook.not_applicable_ids.len(), 2);
}

#[test]
fn semver_gte_predicate_compares_real_versions_cleanly() {
    let mut facts = BTreeMap::new();
    facts.insert(
        "oci.runc_version".to_string(),
        ObservedFact::new("oci.runc_version", "runc", "1.3.6+deb13u1"),
    );
    facts.insert(
        "ssh.version".to_string(),
        ObservedFact::new("ssh.version", "sshd", "OpenSSH_10.0p1"),
    );
    facts.insert(
        "old.runc".to_string(),
        ObservedFact::new("old.runc", "runc", "1.1.12"),
    );

    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::SemverGte {
                key: "oci.runc_version".into(),
                major: 1,
                minor: 2,
                patch: 8,
            },
            &facts
        ),
        PredicateOutcome::Matched { .. }
    ));
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::SemverGte {
                key: "ssh.version".into(),
                major: 9,
                minor: 8,
                patch: 0,
            },
            &facts
        ),
        PredicateOutcome::Matched { .. }
    ));
    assert!(matches!(
        evaluate_probe_predicate(
            &ProbePredicate::SemverGte {
                key: "old.runc".into(),
                major: 1,
                minor: 2,
                patch: 8,
            },
            &facts
        ),
        PredicateOutcome::Failed { .. }
    ));
}
