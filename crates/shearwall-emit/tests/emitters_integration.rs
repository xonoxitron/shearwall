//! Comprehensive integration test suite validating all 20 deterministic emitter
//! categories (33 `EmitTarget` variants), schema compliance, HTML XSS/zero-CDN
//! invariants, Conflict-DAG adaptations, cryptographic evidence round-trips,
//! and temporal diff reporting.

use std::collections::BTreeMap;

use serde_json::Value;
use shearwall_core::{
    assess_snapshot, canonical_json, diff_snapshots, reverify_evidence_bundle_with_controls,
    simulate_attack_paths, verify_evidence_bundle, Architecture, AttackChainSpec, AttackSimOptions,
    AttackStage, BlastRadius, CollectorMetadata, ComputeTier, Control, ControlDomain,
    EvidenceBundleV1, ExecutionPhase, FootprintPredicate, HardeningProfile,
    HardwareSecuritySignals, HumanQuorumGate, NetworkExposure, ObservedFact, ObservedValue, OsKind,
    ProbeMode, ProbePredicate, ProductProvenance, RedactionManifest, RegulationId, RegulatoryRef,
    RemediationArtifact, ResourceBudget, SafetyConstraints, Severity, SiliconRot, SolverOptions,
    SourceKind, SourceRef, StageCondition, SystemFootprint, SystemSnapshot, TeeKind, WorkloadTag,
};
use shearwall_emit::{
    emit_agent_report_json, emit_ansi_terminal_report, emit_artifact, emit_attack_sim_html,
    emit_attack_sim_json, emit_dashboard_html, emit_diff_ansi, emit_diff_json, emit_diff_markdown,
    emit_dossier_html, emit_esp_sdkconfig, emit_evidence_bundle_json, emit_kubernetes_manifest,
    emit_lwip_opts_h, emit_mbedtls_config_h, emit_mcu_hardening_policy_h, emit_nftables_rules,
    emit_oscal_112, emit_redfish_slurm_conf, emit_rtm_csv, emit_rtm_json, emit_sarif_210,
    emit_sshd_config, emit_suite_policies, emit_sysctl_conf, emit_systemd_drop_in,
    emit_terraform_hcl, emit_zephyr_prj_conf, EmitContext, EmitError, EmitTarget,
};

fn sample_source(id: &str, title: &str, year: u16, cve: Option<&str>) -> SourceRef {
    SourceRef {
        id: id.to_string(),
        kind: SourceKind::Paper,
        title: title.to_string(),
        authors_or_org: Some(String::from("Security Engineering Research Group")),
        year: Some(year),
        url: Some(format!("https://example.org/refs/{id}")),
        cve: cve.map(str::to_string),
    }
}

fn build_multi_tier_catalog() -> Vec<Control> {
    vec![
        // T0: Passing MCU Secure Boot control (CRA + PSA)
        Control {
            id: String::from("MCU-001"),
            title: String::from("Enable Secure Boot v2"),
            summary: String::from(
                "Verify cryptographic signature of firmware images before execution.",
            ),
            domain: ControlDomain::McuHardwareRoot,
            compute_tiers: vec![ComputeTier::T0BareMetalMcu],
            min_profile: HardeningProfile::L1Baseline,
            severity: Severity::Critical,
            blast_radius: BlastRadius::new(40),
            phase: ExecutionPhase::HardwareRootAndBoot,
            reversible: true,
            reboot_required: true,
            quorum_gate: HumanQuorumGate::None,
            effort_score: 20,
            depends_on: vec![],
            applicability: FootprintPredicate::Always,
            conflicts: vec![],
            regulations: vec![
                RegulatoryRef::mandatory(RegulationId::EuCra, "Annex-I.1(2)(a)")
                    .with_title("Secure by default boot integrity"),
                RegulatoryRef::mandatory(RegulationId::PsaCertified, "PSA-RoT-BOOT-1")
                    .with_title("Immutable root of trust boot"),
            ],
            sources: vec![sample_source(
                "src-esp-sbv2",
                "ESP32 Secure Boot v2 Architecture",
                2024,
                None,
            )],
            attack_tactics: vec![String::from("Persistence")],
            d3fend_categories: vec![String::from("Harden")],
            kev_priority: false,
            probe: ProbePredicate::Eq {
                key: String::from("mcu.secure_boot_v2"),
                value: ObservedValue::Bool(true),
            },
            expected_state: String::from("CONFIG_SECURE_BOOT_V2_ENABLED=y"),
            remediations: vec![RemediationArtifact {
                target_format: String::from("sdkconfig"),
                snippet: String::from("CONFIG_SECURE_BOOT_V2_ENABLED=y"),
                rollback_hint: String::from("Revert sdkconfig before burning eFuses"),
            }],
            rollback_note: String::from("Reversible before eFuse release lock"),
        },
        // T0: Irreversible eFuse JTAG Lockout (Gated behind RequiresHumanQuorum)
        Control {
            id: String::from("MCU-002"),
            title: String::from("Permanent eFuse JTAG & ROM Download Lockout"),
            summary: String::from(
                "Prevent physical flash readout and JTAG code injection on production silicon.",
            ),
            domain: ControlDomain::McuHardwareRoot,
            compute_tiers: vec![ComputeTier::T0BareMetalMcu],
            min_profile: HardeningProfile::L2Hardened,
            severity: Severity::High,
            blast_radius: BlastRadius::new(95),
            phase: ExecutionPhase::HardwareRootAndBoot,
            reversible: false,
            reboot_required: true,
            quorum_gate: HumanQuorumGate::RequiresHumanQuorum,
            effort_score: 50,
            depends_on: vec![String::from("MCU-001")],
            applicability: FootprintPredicate::Always,
            conflicts: vec![],
            regulations: vec![
                RegulatoryRef::mandatory(RegulationId::EuCra, "Annex-I.1(2)(d)")
                    .with_title("Unauthorized physical access protection"),
                RegulatoryRef::mandatory(RegulationId::EtsiEn303645, "5.6-1")
                    .with_title("Disable exposed hardware debug interfaces"),
            ],
            sources: vec![sample_source(
                "src-jtag-fi",
                "Hardware Debug Port Lockout Study",
                2023,
                None,
            )],
            attack_tactics: vec![String::from("Credential Access")],
            d3fend_categories: vec![String::from("Harden")],
            kev_priority: false,
            probe: ProbePredicate::Eq {
                key: String::from("mcu.jtag_locked"),
                value: ObservedValue::Bool(true),
            },
            expected_state: String::from("CONFIG_SECURE_DISABLE_ROM_DL_MODE=y"),
            remediations: vec![RemediationArtifact {
                target_format: String::from("sdkconfig"),
                snippet: String::from("CONFIG_SECURE_DISABLE_ROM_DL_MODE=y"),
                rollback_hint: String::new(),
            }],
            rollback_note: String::from("IRREVERSIBLE hardware eFuse lock"),
        },
        // T0: Embedded TLS 1.3 (triggers built-in SRAM <= 512 KiB adaptation)
        Control {
            id: String::from("IOT-001"),
            title: String::from("Enforce mbedTLS TLS 1.3 on MCU Wi-Fi Web Server"),
            summary: String::from("Protect Wi-Fi administrative endpoints with AEAD-only TLS 1.3."),
            domain: ControlDomain::McuRtosWifiWeb,
            compute_tiers: vec![ComputeTier::T0BareMetalMcu],
            min_profile: HardeningProfile::L1Baseline,
            severity: Severity::Critical,
            blast_radius: BlastRadius::new(30),
            phase: ExecutionPhase::NetworkAndFirewall,
            reversible: true,
            reboot_required: false,
            quorum_gate: HumanQuorumGate::None,
            effort_score: 15,
            depends_on: vec![],
            applicability: FootprintPredicate::Always,
            conflicts: vec![],
            regulations: vec![
                RegulatoryRef::mandatory(RegulationId::En18031, "EN-18031-1:CCM-1")
                    .with_title("Cryptographic communication protection"),
                RegulatoryRef::mandatory(RegulationId::OwaspIot, "IOT-I7")
                    .with_title("Insecure data transfer and storage"),
            ],
            sources: vec![sample_source(
                "src-tls13-rfc8446",
                "RFC 8446 TLS 1.3",
                2018,
                None,
            )],
            attack_tactics: vec![String::from("Collection")],
            d3fend_categories: vec![String::from("Harden")],
            kev_priority: true,
            probe: ProbePredicate::Eq {
                key: String::from("mcu.tls13_enabled"),
                value: ObservedValue::Bool(true),
            },
            expected_state: String::from("CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=y"),
            remediations: vec![RemediationArtifact {
                target_format: String::from("mbedtls"),
                snippet: String::from("#define MBEDTLS_SSL_PROTO_TLS1_3"),
                rollback_hint: String::from("Restore prior mbedtls_config.h"),
            }],
            rollback_note: String::from("Reversible firmware rebuild"),
        },
        // T2/T3/T4: KSPP kptr_restrict (Pass on hardened, Fail on baseline -> tests Covered/Uncovered/Diff)
        Control {
            id: String::from("KRN-001"),
            title: String::from("Restrict Kernel Pointer Exposure (kptr_restrict=2)"),
            summary: String::from("Prevent KASLR bypass via /proc/kallsyms kernel symbol leaks."),
            domain: ControlDomain::LinuxKernelKspp,
            compute_tiers: vec![
                ComputeTier::T2WorkstationServer,
                ComputeTier::T3ContainerK8sCloud,
                ComputeTier::T4AiAgentMcpHost,
                ComputeTier::T5FrontierSupercluster,
            ],
            min_profile: HardeningProfile::L1Baseline,
            severity: Severity::High,
            blast_radius: BlastRadius::new(10),
            phase: ExecutionPhase::KernelAndMemory,
            reversible: true,
            reboot_required: false,
            quorum_gate: HumanQuorumGate::None,
            effort_score: 10,
            depends_on: vec![],
            applicability: FootprintPredicate::Always,
            conflicts: vec![],
            regulations: vec![
                RegulatoryRef::mandatory(RegulationId::Kspp, "KSPP-SYSCTL-KPTR")
                    .with_title("Hide kernel pointers"),
                RegulatoryRef::mandatory(RegulationId::Iso27001, "A.8.9")
                    .with_title("Configuration management"),
            ],
            sources: vec![sample_source(
                "src-kspp",
                "Linux KSPP Recommendations",
                2025,
                None,
            )],
            attack_tactics: vec![String::from("Privilege Escalation")],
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
                rollback_hint: String::from("sysctl -w kernel.kptr_restrict=0"),
            }],
            rollback_note: String::from("sysctl -w kernel.kptr_restrict=0"),
        },
        // T3/T4: ip_forward conflict-DAG adapted for Kubernetes/Cilium
        Control {
            id: String::from("NET-002"),
            title: String::from("Disable IPv4 Forwarding (ip_forward=0)"),
            summary: String::from("Prevent unintended L3 routing across interfaces."),
            domain: ControlDomain::NetworkFirewallTls,
            compute_tiers: vec![
                ComputeTier::T2WorkstationServer,
                ComputeTier::T3ContainerK8sCloud,
                ComputeTier::T4AiAgentMcpHost,
            ],
            min_profile: HardeningProfile::L1Baseline,
            severity: Severity::Medium,
            blast_radius: BlastRadius::new(45),
            phase: ExecutionPhase::NetworkAndFirewall,
            reversible: true,
            reboot_required: false,
            quorum_gate: HumanQuorumGate::None,
            effort_score: 15,
            depends_on: vec![],
            applicability: FootprintPredicate::Always,
            conflicts: vec![],
            regulations: vec![
                RegulatoryRef::mandatory(RegulationId::CisBenchmarks, "CIS-3.1.1")
                    .with_title("Ensure IP forwarding is disabled or compensated"),
                RegulatoryRef::mandatory(RegulationId::Nis2, "Art.21(2)(a)")
                    .with_title("Network and information system security policies"),
            ],
            sources: vec![sample_source(
                "src-cis-linux",
                "CIS Linux Benchmark",
                2025,
                None,
            )],
            attack_tactics: vec![String::from("Lateral Movement")],
            d3fend_categories: vec![String::from("Isolate")],
            kev_priority: false,
            probe: ProbePredicate::Eq {
                key: String::from("sysctl.net.ipv4.ip_forward"),
                value: ObservedValue::Int(0),
            },
            expected_state: String::from("net.ipv4.ip_forward = 0"),
            remediations: vec![RemediationArtifact {
                target_format: String::from("sysctl"),
                snippet: String::from("net.ipv4.ip_forward = 0"),
                rollback_hint: String::from("sysctl -w net.ipv4.ip_forward=1"),
            }],
            rollback_note: String::from("sysctl -w net.ipv4.ip_forward=1"),
        },
        // Compensating control for NET-002 (nftables default-drop)
        Control {
            id: String::from("NET-001"),
            title: String::from("Enforce Default-Deny nftables Firewall Policy"),
            summary: String::from("Drop unsolicited ingress and unauthorized egress traffic."),
            domain: ControlDomain::NetworkFirewallTls,
            compute_tiers: vec![
                ComputeTier::T2WorkstationServer,
                ComputeTier::T3ContainerK8sCloud,
                ComputeTier::T4AiAgentMcpHost,
            ],
            min_profile: HardeningProfile::L1Baseline,
            severity: Severity::High,
            blast_radius: BlastRadius::new(60),
            phase: ExecutionPhase::NetworkAndFirewall,
            reversible: true,
            reboot_required: false,
            quorum_gate: HumanQuorumGate::OperatorCanary,
            effort_score: 25,
            depends_on: vec![],
            applicability: FootprintPredicate::Always,
            conflicts: vec![],
            regulations: vec![
                RegulatoryRef::mandatory(RegulationId::Nis2, "Art.21(2)(h)")
                    .with_title("Network segmentation and firewall enforcement"),
                RegulatoryRef::mandatory(RegulationId::PciDss4, "Req-1.2.1")
                    .with_title("Restrict inbound and outbound traffic"),
            ],
            sources: vec![sample_source(
                "src-nftables",
                "Netfilter nftables Reference",
                2024,
                None,
            )],
            attack_tactics: vec![String::from("Initial Access")],
            d3fend_categories: vec![String::from("Isolate")],
            kev_priority: false,
            probe: ProbePredicate::Eq {
                key: String::from("firewall.nftables_default_drop"),
                value: ObservedValue::Bool(true),
            },
            expected_state: String::from("nftables inet policy drop active"),
            remediations: vec![RemediationArtifact {
                target_format: String::from("nftables"),
                snippet: String::from("policy drop;"),
                rollback_hint: String::from("nft flush table inet shearwall_guard"),
            }],
            rollback_note: String::from("nft flush table inet shearwall_guard"),
        },
        // SSH control with anti-lockout OperatorCanary & Critical severity (tests Uncovered & Priority Queue)
        Control {
            id: String::from("AUTH-001"),
            title: String::from("Disable OpenSSH PasswordAuthentication & Enforce Strict-KEX"),
            summary: String::from(
                "Eliminate SSH credential stuffing and CVE-2023-48795 Terrapin downgrade.",
            ),
            domain: ControlDomain::IdentityPamSsh,
            compute_tiers: vec![
                ComputeTier::T2WorkstationServer,
                ComputeTier::T3ContainerK8sCloud,
                ComputeTier::T4AiAgentMcpHost,
            ],
            min_profile: HardeningProfile::L1Baseline,
            severity: Severity::Critical,
            blast_radius: BlastRadius::new(65),
            phase: ExecutionPhase::IdentityAndAuth,
            reversible: true,
            reboot_required: false,
            quorum_gate: HumanQuorumGate::OperatorCanary,
            effort_score: 12,
            depends_on: vec![],
            applicability: FootprintPredicate::Always,
            conflicts: vec![],
            regulations: vec![
                RegulatoryRef::mandatory(RegulationId::Nist80053, "IA-2(1)")
                    .with_title("Multi-factor / key-based authentication"),
                RegulatoryRef::mandatory(RegulationId::Nis2, "Art.21(2)(j)")
                    .with_title("Strong authentication solutions"),
                RegulatoryRef::mandatory(RegulationId::Dora, "Art.9(4)(c)")
                    .with_title("Strong authentication mechanisms"),
            ],
            sources: vec![sample_source(
                "src-terrapin",
                "Terrapin Prefix Truncation Attack on SSH",
                2023,
                Some("CVE-2023-48795"),
            )],
            attack_tactics: vec![
                String::from("Initial Access"),
                String::from("Credential Access"),
            ],
            d3fend_categories: vec![String::from("Harden")],
            kev_priority: true,
            probe: ProbePredicate::Eq {
                key: String::from("sshd.password_authentication"),
                value: ObservedValue::Bool(false),
            },
            expected_state: String::from("PasswordAuthentication no"),
            remediations: vec![RemediationArtifact {
                target_format: String::from("sshd"),
                snippet: String::from("PasswordAuthentication no\nPermitRootLogin no"),
                rollback_hint: String::from(
                    "rm /etc/ssh/sshd_config.d/99-shearwall.conf && systemctl reload ssh",
                ),
            }],
            rollback_note: String::from("Remove drop-in and reload sshd"),
        },
        // Non-critical gap for Iso27001 -> makes Iso27001 PartiallyCovered when KRN-001 passes and APP-001 fails!
        Control {
            id: String::from("APP-001"),
            title: String::from("Bind Local LLM / MCP Daemon Strictly to Loopback or UDS"),
            summary: String::from(
                "Prevent unauthenticated LAN exposure of inference and MCP tool APIs.",
            ),
            domain: ControlDomain::AiAgentLlmMcp,
            compute_tiers: vec![
                ComputeTier::T3ContainerK8sCloud,
                ComputeTier::T4AiAgentMcpHost,
            ],
            min_profile: HardeningProfile::L1Baseline,
            severity: Severity::Medium,
            blast_radius: BlastRadius::new(20),
            phase: ExecutionPhase::RuntimeAndWorkload,
            reversible: true,
            reboot_required: false,
            quorum_gate: HumanQuorumGate::None,
            effort_score: 10,
            depends_on: vec![],
            applicability: FootprintPredicate::Always,
            conflicts: vec![],
            regulations: vec![
                RegulatoryRef::mandatory(RegulationId::Iso27001, "A.8.20")
                    .with_title("Networks security"),
                RegulatoryRef::mandatory(RegulationId::OwaspAgentic, "ASI-02")
                    .with_title("Tool & daemon network boundary enforcement"),
            ],
            sources: vec![sample_source(
                "src-owasp-agentic",
                "OWASP Agentic Security Guide",
                2025,
                None,
            )],
            attack_tactics: vec![String::from("Execution")],
            d3fend_categories: vec![String::from("Isolate")],
            kev_priority: false,
            probe: ProbePredicate::Eq {
                key: String::from("ai.llm_loopback_only"),
                value: ObservedValue::Bool(true),
            },
            expected_state: String::from("OLLAMA_HOST=127.0.0.1:11434"),
            remediations: vec![RemediationArtifact {
                target_format: String::from("systemd"),
                snippet: String::from("Environment=OLLAMA_HOST=127.0.0.1:11434"),
                rollback_hint: String::from("Remove systemd drop-in override"),
            }],
            rollback_note: String::from("Remove systemd drop-in override"),
        },
        // T5 Frontier GPU control
        Control {
            id: String::from("HPC-001"),
            title: String::from("Enforce InfiniBand PKey & GPU MIG Tenant Isolation"),
            summary: String::from(
                "Prevent cross-tenant RDMA/HBM memory exposure on multi-tenant AI clusters.",
            ),
            domain: ControlDomain::FrontierGpuFabricVault,
            compute_tiers: vec![ComputeTier::T5FrontierSupercluster],
            min_profile: HardeningProfile::L1Baseline,
            severity: Severity::Critical,
            blast_radius: BlastRadius::new(70),
            phase: ExecutionPhase::FabricAndCluster,
            reversible: true,
            reboot_required: false,
            quorum_gate: HumanQuorumGate::None,
            effort_score: 40,
            depends_on: vec![],
            applicability: FootprintPredicate::Always,
            conflicts: vec![],
            regulations: vec![
                RegulatoryRef::mandatory(RegulationId::RandSl, "RAND-SL4-ISOLATION")
                    .with_title("Hardware tenant & fabric isolation for frontier model weights"),
                RegulatoryRef::mandatory(RegulationId::SpdmCcc, "CCC-GPU-CC-1")
                    .with_title("Confidential GPU hardware attestation"),
            ],
            sources: vec![sample_source(
                "src-rand-sl",
                "RAND Securing AI Model Weights",
                2024,
                None,
            )],
            attack_tactics: vec![String::from("Exfiltration")],
            d3fend_categories: vec![String::from("Isolate")],
            kev_priority: false,
            probe: ProbePredicate::Eq {
                key: String::from("hpc.ib_pkey_enforced"),
                value: ObservedValue::Bool(true),
            },
            expected_state: String::from("OpenSM PKey tenant partitioning active"),
            remediations: vec![RemediationArtifact {
                target_format: String::from("redfish-slurm"),
                snippet: String::from("TenantTrainA=0x8001, ipoib, defmember=full"),
                rollback_hint: String::from("Restore backup partitions.conf"),
            }],
            rollback_note: String::from("Restore backup partitions.conf"),
        },
    ]
}

fn make_t0_mcu_snapshot(xss_payload: bool) -> SystemSnapshot {
    let mut fp = SystemFootprint::new(
        ComputeTier::T0BareMetalMcu,
        HardeningProfile::L2Hardened,
        OsKind::FreeRtos,
        Architecture::Xtensa,
    );
    fp.mcu_family = Some(String::from("esp32-s3"));
    fp.network_exposure = NetworkExposure::WifiLan;
    fp.workloads.insert(WorkloadTag::McuWifiWebServer);
    fp.workloads.insert(WorkloadTag::FreeRtos);
    fp.workloads.insert(WorkloadTag::Lwip);
    fp.workloads.insert(WorkloadTag::MbedTls);
    fp.resource_budget = ResourceBudget {
        flash_kib: Some(4096),
        sram_kib: Some(512),
        max_boot_latency_ms: Some(250),
        max_isr_latency_us: Some(50),
        max_latency_overhead_pct: None,
    };
    fp.provenance = ProductProvenance {
        product_name: Some(if xss_payload {
            String::from("SensorHub <script>alert('xss')</script> & \"Gateway\"")
        } else {
            String::from("SensorHub-ESP32S3")
        }),
        product_version: Some(String::from("2.4.1")),
        firmware_digest: Some(String::from(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )),
        sbom_sha256: Some(String::from(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )),
        vex_sha256: Some(String::from(
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        )),
        release_tag: Some(String::from("v2.4.1-prod")),
    };

    let mut facts = BTreeMap::new();
    facts.insert(
        String::from("mcu.secure_boot_v2"),
        ObservedFact::new("mcu.secure_boot_v2", "sdkconfig", true),
    );
    facts.insert(
        String::from("mcu.jtag_locked"),
        ObservedFact::new("mcu.jtag_locked", "sdkconfig", false),
    );
    facts.insert(
        String::from("mcu.tls13_enabled"),
        ObservedFact::new("mcu.tls13_enabled", "mbedtls_config.h", false),
    );

    let collector = CollectorMetadata {
        collector_name: String::from("shearwall-probe"),
        collector_version: String::from("0.1.0"),
        probe_mode: ProbeMode::OfflineDirectory,
        target_label: if xss_payload {
            String::from("mcu-node<img src=x onerror=alert(1)>")
        } else {
            String::from("esp32s3-wifi-web")
        },
    };

    SystemSnapshot::new_sealed(
        collector,
        1_766_916_246,
        RedactionManifest::default(),
        fp,
        facts,
        None,
    )
    .expect("snapshot seals cleanly")
}

fn make_t4_k8s_ai_snapshot(
    kptr_ok: bool,
    nft_ok: bool,
    ssh_pw_disabled: bool,
    llm_loopback: bool,
) -> SystemSnapshot {
    let mut fp = SystemFootprint::new(
        ComputeTier::T4AiAgentMcpHost,
        HardeningProfile::L2Hardened,
        OsKind::Linux,
        Architecture::X86_64,
    );
    fp.network_exposure = NetworkExposure::InternalOnly;
    fp.workloads.insert(WorkloadTag::Kubernetes);
    fp.workloads.insert(WorkloadTag::CiliumEbpf);
    fp.workloads.insert(WorkloadTag::BulkheadEbpfAgent);
    fp.workloads.insert(WorkloadTag::OllamaLlm);
    fp.workloads.insert(WorkloadTag::McpServer);
    fp.workloads.insert(WorkloadTag::SshServer);
    fp.active_lsms.insert(String::from("bpf"));
    fp.active_lsms.insert(String::from("landlock"));
    fp.landlock_abi = Some(6);
    fp.listening_ports.insert(22);
    fp.listening_ports.insert(443);
    fp.listening_ports.insert(11434);
    fp.constraints = SafetyConstraints {
        allow_irreversible_fuses: false,
        allow_reboot: true,
        preserve_ssh_session: true,
        preserve_rdma_p2p: false,
        active_ssh_cidr: Some(String::from("10.42.0.10/32")),
        has_human_quorum_seal: false,
    };
    fp.provenance = ProductProvenance {
        product_name: Some(String::from("ai-k8s-node")),
        product_version: Some(String::from("1.0.0")),
        firmware_digest: Some(String::from("blake3:1111222233334444")),
        sbom_sha256: Some(String::from("dddddddddddddddddddddddddddddddd")),
        vex_sha256: None,
        release_tag: Some(String::from("v1.0.0")),
    };

    let mut facts = BTreeMap::new();
    facts.insert(
        String::from("sysctl.kernel.kptr_restrict"),
        ObservedFact::new(
            "sysctl.kernel.kptr_restrict",
            "/proc/sys/kernel/kptr_restrict",
            if kptr_ok { 2i64 } else { 0i64 },
        ),
    );
    facts.insert(
        String::from("sysctl.net.ipv4.ip_forward"),
        ObservedFact::new(
            "sysctl.net.ipv4.ip_forward",
            "/proc/sys/net/ipv4/ip_forward",
            1i64,
        ),
    );
    facts.insert(
        String::from("firewall.nftables_default_drop"),
        ObservedFact::new(
            "firewall.nftables_default_drop",
            "/etc/nftables.conf",
            nft_ok,
        ),
    );
    facts.insert(
        String::from("sshd.password_authentication"),
        ObservedFact::new(
            "sshd.password_authentication",
            "/etc/ssh/sshd_config",
            !ssh_pw_disabled,
        ),
    );
    facts.insert(
        String::from("ai.llm_loopback_only"),
        ObservedFact::new("ai.llm_loopback_only", "ss -tlnp", llm_loopback),
    );

    let collector = CollectorMetadata {
        collector_name: String::from("shearwall-probe"),
        collector_version: String::from("0.1.0"),
        probe_mode: ProbeMode::LiveHost,
        target_label: String::from("k8s-ai-worker-01"),
    };

    SystemSnapshot::new_sealed(
        collector,
        1_766_916_300,
        RedactionManifest::default(),
        fp,
        facts,
        None,
    )
    .expect("snapshot seals cleanly")
}

fn make_t5_frontier_snapshot() -> SystemSnapshot {
    let mut fp = SystemFootprint::new(
        ComputeTier::T5FrontierSupercluster,
        HardeningProfile::L4Airgapped,
        OsKind::Linux,
        Architecture::X86_64,
    );
    fp.network_exposure = NetworkExposure::Airgapped;
    fp.workloads.insert(WorkloadTag::NvidiaGpuCluster);
    fp.workloads.insert(WorkloadTag::FrontierGpuTraining);
    fp.workloads.insert(WorkloadTag::InfiniBandRdma);
    fp.workloads.insert(WorkloadTag::RoceV2);
    fp.workloads.insert(WorkloadTag::GpudirectRdma);
    fp.workloads.insert(WorkloadTag::SlurmHpc);
    fp.workloads.insert(WorkloadTag::OpenBmcRedfish);
    fp.workloads.insert(WorkloadTag::ModelWeightVault);
    fp.hardware_security = HardwareSecuritySignals {
        secure_boot: true,
        flash_encryption: true,
        jtag_locked: true,
        tpm2_present: true,
        iommu_enabled: true,
        pcie_acs_enabled: true,
        oob_bmc_present: true,
        bmc_airgapped: true,
        spdm_attested: true,
        tee: TeeKind::NvidiaHopperCc,
        silicon_rot: SiliconRot::OpenTitan,
        mig_enabled: true,
        ib_pkey_enforced: true,
        roce_macsec_offload: true,
    };
    fp.constraints.preserve_rdma_p2p = true;

    let mut facts = BTreeMap::new();
    facts.insert(
        String::from("hpc.ib_pkey_enforced"),
        ObservedFact::new("hpc.ib_pkey_enforced", "/etc/opensm/partitions.conf", true),
    );
    facts.insert(
        String::from("sysctl.kernel.kptr_restrict"),
        ObservedFact::new(
            "sysctl.kernel.kptr_restrict",
            "/proc/sys/kernel/kptr_restrict",
            2i64,
        ),
    );

    SystemSnapshot::new_sealed(
        CollectorMetadata {
            collector_name: String::from("shearwall-probe"),
            collector_version: String::from("0.1.0"),
            probe_mode: ProbeMode::OfflineDirectory,
            target_label: String::from("frontier-h100-pod01"),
        },
        1_766_916_400,
        RedactionManifest::default(),
        fp,
        facts,
        None,
    )
    .expect("snapshot seals cleanly")
}

fn sample_attack_chains() -> Vec<AttackChainSpec> {
    vec![AttackChainSpec {
        id: String::from("ATK-TEST-01"),
        name: String::from("SSH Brute-Force -> Unbound LLM Exfiltration"),
        summary: String::from("Test multi-step chain across AUTH-001 and AI-001."),
        applicable_tiers: vec![ComputeTier::T0BareMetalMcu, ComputeTier::T4AiAgentMcpHost],
        severity: Severity::Critical,
        risk_bps: 9_000,
        cisa_kev: true,
        cve_refs: vec![String::from("CVE-2023-48795")],
        stages: vec![
            AttackStage {
                stage_id: String::from("S1"),
                order: 1,
                title: String::from("SSH Password Brute-Force"),
                technique_id: String::from("T1110"),
                exploit_primitive: String::from("PasswordAuthentication yes"),
                open_if: StageCondition::AnyUnmitigated {
                    controls: vec![String::from("AUTH-001")],
                },
                cut_controls: vec![String::from("AUTH-001")],
            },
            AttackStage {
                stage_id: String::from("S2"),
                order: 2,
                title: String::from("Unauthenticated Local LLM Pivot"),
                technique_id: String::from("AML.T0051"),
                exploit_primitive: String::from("0.0.0.0:11434 exposed"),
                open_if: StageCondition::AnyUnmitigated {
                    controls: vec![String::from("APP-001")],
                },
                cut_controls: vec![String::from("APP-001")],
            },
        ],
        terminal_impact: String::from("Host & LLM prompt exfiltration"),
    }]
}

#[test]
fn all_emit_targets_roundtrip_slugs_and_are_deterministic_and_emdash_free() {
    let controls = build_multi_tier_catalog();
    let chains = sample_attack_chains();
    let base_snap = make_t4_k8s_ai_snapshot(false, false, false, false);
    let curr_snap = make_t4_k8s_ai_snapshot(true, true, false, false);
    let opts = SolverOptions::default();

    let assessment = assess_snapshot(&curr_snap, &controls, &opts).expect("assess");
    let diff = diff_snapshots(&base_snap, &curr_snap, &controls, &opts).expect("diff");
    let sim = simulate_attack_paths(
        &assessment,
        &controls,
        &chains,
        &AttackSimOptions::default(),
    );

    let ctx = EmitContext::new(&curr_snap, &assessment, &controls)
        .with_kb_corpus_blake3("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
        .with_diff(&diff)
        .with_attack_sim(&sim);

    assert_eq!(EmitTarget::ALL.len(), 35);

    for &target in EmitTarget::ALL {
        assert_eq!(EmitTarget::from_slug(target.slug()).expect("slug"), target);
        assert!(!target.default_filename().is_empty());

        let first = emit_artifact(target, &ctx).expect("first emit");
        let second = emit_artifact(target, &ctx).expect("second emit");
        assert_eq!(
            first.content, second.content,
            "non-deterministic target {target}"
        );
        assert_eq!(first.blake3_digest, second.blake3_digest);
        assert_eq!(first.sha256_digest, second.sha256_digest);
        assert!(!first.content.is_empty());
        assert!(
            !first.content.contains('\u{2014}'),
            "U+2014 em-dash detected in target {target}"
        );
        for file in &first.companion_files {
            assert!(
                !file.content.contains('\u{2014}'),
                "U+2014 em-dash detected in companion {} of {target}",
                file.filename
            );
        }
    }
}

#[test]
fn tier0_mcu_emitters_enforce_silicon_rtos_and_sram_constraints() {
    let controls = build_multi_tier_catalog();
    let snap = make_t0_mcu_snapshot(false);
    let assessment = assess_snapshot(&snap, &controls, &SolverOptions::default()).expect("assess");
    let ctx = EmitContext::new(&snap, &assessment, &controls);

    // 1. EspSdkconfig
    let sdk = emit_esp_sdkconfig(&ctx).expect("sdkconfig");
    assert!(sdk.content.contains("CONFIG_SECURE_BOOT_V2_ENABLED=y"));
    assert!(sdk.content.contains("CONFIG_SECURE_FLASH_ENC_ENABLED=y"));
    assert!(sdk
        .content
        .contains("CONFIG_SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT=y"));
    assert!(sdk.content.contains("CONFIG_ESP_WIFI_WPA3_SAE=y"));
    assert!(sdk.content.contains("CONFIG_ESP_WIFI_PMF_REQUIRED=y"));
    assert!(sdk.content.contains("CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=y"));
    assert!(sdk
        .content
        .contains("CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN=4096"));
    assert!(sdk
        .content
        .contains("CONFIG_COMPILER_STACK_CHECK_MODE_STRONG=y"));
    assert!(sdk.content.contains("CONFIG_ESP_BROWNOUT_DET=y"));
    assert!(!sdk.warnings.is_empty());

    // 2. ZephyrPrjConf
    let zephyr = emit_zephyr_prj_conf(&ctx).expect("zephyr");
    assert!(zephyr.content.contains("CONFIG_BOOTLOADER_MCUBOOT=y"));
    assert!(zephyr.content.contains("CONFIG_MPU_STACK_GUARD=y"));
    assert!(zephyr.content.contains("CONFIG_MBEDTLS_TLS_VERSION_1_3=y"));
    assert!(zephyr.content.contains("CONFIG_ENTROPY_GENERATOR=y"));
    assert!(zephyr.content.contains("CONFIG_SHELL=n"));

    // 3. LwipOptsH
    let lwip = emit_lwip_opts_h(&ctx).expect("lwip");
    assert!(lwip.content.contains("#ifndef SHEARWALL_LWIPOPTS_H"));
    assert!(lwip.content.contains("#define LWIP_HOOK_TCP_ISN"));
    assert!(lwip
        .content
        .contains("#define IP_REASSEMBLY                      0"));
    assert!(lwip
        .content
        .contains("#define IP_FRAG                            0"));
    assert!(lwip
        .content
        .contains("#define TCP_SYNMAXRTX                      3U"));
    assert!(lwip
        .content
        .contains("#define MEM_SIZE                           16384U"));
    assert!(lwip.content.contains("#endif /* SHEARWALL_LWIPOPTS_H */"));

    // 4. MbedtlsConfigH
    let mbed = emit_mbedtls_config_h(&ctx).expect("mbedtls");
    assert!(mbed.content.contains("#define MBEDTLS_SSL_PROTO_TLS1_3"));
    assert!(mbed.content.contains("#define MBEDTLS_GCM_C"));
    assert!(mbed.content.contains("#define MBEDTLS_CHACHAPOLY_C"));
    assert!(mbed.content.contains("#undef MBEDTLS_SHA1_C"));
    assert!(mbed.content.contains("#undef MBEDTLS_RSA_C"));
    assert!(mbed.content.contains("#undef MBEDTLS_CIPHER_MODE_CBC"));
    assert!(mbed
        .content
        .contains("#define MBEDTLS_SSL_IN_CONTENT_LEN         4096U"));

    // 5. McuHardeningPolicyH
    let pol = emit_mcu_hardening_policy_h(&ctx).expect("policy.h");
    assert!(pol.content.contains("#ifndef SHEARWALL_HARDENING_POLICY_H"));
    assert!(pol.content.contains("shearwall_ct_memeq"));
    assert!(pol.content.contains("shearwall_verify_host_header"));
    assert!(pol.content.contains("shearwall_verify_csrf_token"));
    assert!(pol.content.contains("SHEARWALL_GLITCH_CHECK_TRUE"));
    assert!(pol
        .content
        .contains("HTTPD_MAX_BODY_BYTES               4096U"));
    assert!(pol
        .content
        .contains("SHEARWALL_HTTP_MAX_BODY_BYTES      HTTPD_MAX_BODY_BYTES"));
    assert!(pol.content.contains("SHEARWALL_SECURITY_HEADERS"));
}

#[test]
fn tiers_1_to_5_emitters_reflect_conflict_dag_and_frontier_requirements() {
    let controls = build_multi_tier_catalog();
    let k8s_snap = make_t4_k8s_ai_snapshot(true, true, false, false);
    let k8s_assess =
        assess_snapshot(&k8s_snap, &controls, &SolverOptions::default()).expect("assess");
    let k8s_ctx = EmitContext::new(&k8s_snap, &k8s_assess, &controls);

    // 6. SysctlConf: Conflict-DAG adapts ip_forward=1 for K8s/Cilium & preserves CAP_BPF note
    let sysctl = emit_sysctl_conf(&k8s_ctx).expect("sysctl");
    assert!(sysctl.content.contains("kernel.kptr_restrict = 2"));
    assert!(sysctl.content.contains("net.ipv4.ip_forward = 1"));
    assert!(sysctl.content.contains("[CONFLICT-DAG ADAPTED]"));
    assert!(sysctl
        .content
        .contains("kernel.unprivileged_bpf_disabled = 1"));

    // 7. SshdConfig: PQ hybrid KEX, Terrapin strict-kex, FIDO2, PermitRootLogin no, anti-lockout
    let sshd = emit_sshd_config(&k8s_ctx).expect("sshd");
    assert!(sshd.content.contains("mlkem768x25519-sha256"));
    assert!(sshd.content.contains("sntrup761x25519-sha512@openssh.com"));
    assert!(sshd.content.contains("Terrapin"));
    assert!(sshd.content.contains("sk-ssh-ed25519@openssh.com"));
    assert!(sshd.content.contains("PermitRootLogin no"));
    assert!(sshd.content.contains("ANTI-LOCKOUT PRE-FLIGHT GUARD"));
    assert!(sshd.content.contains("10.42.0.10/32"));

    // 8. SystemdDropIn: JIT-adapted MemoryDenyWriteExecute=no for Ollama + CAP_BPF for Bulkhead
    let systemd = emit_systemd_drop_in(&k8s_ctx).expect("systemd");
    assert!(systemd.content.contains("ProtectSystem=strict"));
    assert!(systemd.content.contains("SystemCallFilter=@system-service"));
    assert!(systemd.content.contains("MemoryDenyWriteExecute=no"));
    assert!(systemd.content.contains("CAP_BPF"));

    // 9. NftablesRules: default-deny + IMDS 169.254.169.254 block + SSH CIDR
    let nft = emit_nftables_rules(&k8s_ctx).expect("nft");
    assert!(nft.content.contains("policy drop;"));
    assert!(nft.content.contains("169.254.169.254"));
    assert!(nft.content.contains("fd00:ec2::254"));
    assert!(nft.content.contains("10.42.0.10/32"));

    // 13. KubernetesManifest: PSS Restricted + Cilium eBPF + Kyverno Cosign
    let k8s = emit_kubernetes_manifest(&k8s_ctx).expect("k8s");
    assert!(k8s
        .content
        .contains("pod-security.kubernetes.io/enforce: restricted"));
    assert!(k8s.content.contains("kind: CiliumNetworkPolicy"));
    assert!(k8s.content.contains("169.254.169.254/32"));
    assert!(k8s.content.contains("kind: ClusterPolicy"));
    assert!(k8s.content.contains("verifyImages:"));

    // 14. TerraformHcl: IMDSv2 hop-limit=1 + KMS + Private Endpoints + IAM Boundary
    let tf = emit_terraform_hcl(&k8s_ctx).expect("tf");
    assert!(tf
        .content
        .contains("http_tokens                 = \"required\""));
    assert!(tf.content.contains("http_put_response_hop_limit = 1"));
    assert!(tf.content.contains("aws_kms_key"));
    assert!(tf.content.contains("aws_vpc_endpoint"));
    assert!(tf.content.contains("aws_iam_policy"));

    // 15. RedfishSlurmConf (Tier 5 Frontier Farm)
    let t5_snap = make_t5_frontier_snapshot();
    let t5_assess =
        assess_snapshot(&t5_snap, &controls, &SolverOptions::default()).expect("assess t5");
    let t5_ctx = EmitContext::new(&t5_snap, &t5_assess, &controls);
    let t5 = emit_redfish_slurm_conf(&t5_ctx).expect("redfish/slurm");
    let redfish_file = t5
        .file("redfish_hardening.json")
        .expect("redfish json file");
    let redfish_parsed: Value =
        serde_json::from_str(&redfish_file.content).expect("valid redfish json");
    assert_eq!(
        redfish_parsed["ManagerNetworkProtocol"]["HTTPS"]["MinTlsVersion"],
        "TLSv1.3"
    );
    assert_eq!(
        redfish_parsed["ManagerNetworkProtocol"]["IPMI"]["ProtocolEnabled"],
        false
    );
    assert_eq!(redfish_parsed["ComponentIntegrity"]["SPDMVersion"], "1.2");
    assert!(t5
        .file("slurm_hardening.conf")
        .expect("slurm")
        .content
        .contains("ProctrackType=proctrack/cgroup"));
    assert!(t5
        .file("opensm_pkeys.conf")
        .expect("pkeys")
        .content
        .contains("TenantTrainA=0x8001"));
    assert!(t5
        .file("rand_sl_egress_hsm_notes.md")
        .expect("rand notes")
        .content
        .contains("FIPS 140-3 Level 3 HSM"));

    // 16. SuitePolicies: 4 live-verified companion files tailored to T5 Frontier Farm
    let suite = emit_suite_policies(&t5_ctx).expect("suite");
    assert_eq!(suite.companion_files.len(), 4);
    assert!(suite
        .file("caplock.toml")
        .expect("caplock")
        .content
        .contains("schema = \"caplock.policy/v1\""));
    assert!(suite
        .file("bulkhead-hardening.toml")
        .expect("bulkhead")
        .content
        .contains("[daemon]"));
    assert!(suite
        .file("bulkhead-hardening.toml")
        .expect("bulkhead")
        .content
        .contains("mode = \"enforce\""));
    assert!(suite
        .file("caisson-guard.csn")
        .expect("caisson")
        .content
        .contains("guard \"shearwall-ingress-http-guard\""));
    assert!(suite
        .file("ironforge.toml")
        .expect("ironforge")
        .content
        .contains("schema_version = 1"));
    assert!(suite
        .file("ironforge.toml")
        .expect("ironforge")
        .content
        .contains("[cleanroom]"));
    assert!(suite
        .file("ironforge.toml")
        .expect("ironforge")
        .content
        .contains("[pkggate]"));
}

#[test]
fn html_dashboard_and_dossier_escape_xss_and_contain_zero_cdn_or_script_tags() {
    let controls = build_multi_tier_catalog();
    let snap = make_t0_mcu_snapshot(true); // Contains <script> and <img onerror=...> payloads!
    let assess = assess_snapshot(&snap, &controls, &SolverOptions::default()).expect("assess");
    let diff = diff_snapshots(&snap, &snap, &controls, &SolverOptions::default()).expect("diff");
    let ctx = EmitContext::new(&snap, &assess, &controls)
        .with_kb_corpus_blake3("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef")
        .with_diff(&diff);

    let dash = emit_dashboard_html(&ctx).expect("dashboard html");
    let dossier = emit_dossier_html(&ctx).expect("dossier html");

    for (name, html) in [("dashboard", &dash.content), ("dossier", &dossier.content)] {
        let lower = html.to_ascii_lowercase();
        assert!(
            !lower.contains("<script"),
            "{name} must contain zero <script> tags"
        );
        assert!(
            !lower.contains("<link"),
            "{name} must contain zero external <link> tags"
        );
        assert!(
            !lower.contains("http://"),
            "{name} must contain zero http:// external refs"
        );
        assert!(
            !lower.contains("https://"),
            "{name} must contain zero https:// external refs"
        );
        assert!(
            !lower.contains("<img src=x onerror="),
            "{name} leaked unescaped XSS img payload"
        );
        assert!(
            html.contains("<svg"),
            "{name} must embed inline SVG visuals"
        );
        assert!(
            html.contains("prefers-color-scheme: light"),
            "{name} must support light mode"
        );
        assert!(
            html.contains("prefers-color-scheme: dark"),
            "{name} must support dark mode"
        );
        assert!(
            html.contains("#2DD4BF"),
            "{name} must use Shield-Mint palette"
        );
        assert!(
            html.contains("#34D399"),
            "{name} must use Bastion Emerald palette"
        );
    }

    // Dashboard specifically escapes collector target_label XSS payload
    assert!(dash
        .content
        .contains("mcu-node&lt;img src=x onerror=alert(1)&gt;"));

    // Dossier specifically escapes product_name XSS payload and includes archival provenance & print CSS
    assert!(dossier
        .content
        .contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"));
    assert!(dossier.content.contains("@media print"));
    assert!(dossier.content.contains("2.4.1"));
    assert!(dossier.content.contains("aaaaaaaaaaaaaaaa"));
    assert!(dossier.content.contains("bbbbbbbbbbbbbbbb"));
    assert!(dossier.content.contains("snapshot_blake3"));
    assert!(dossier.content.contains("snapshot_sha256"));
    assert!(dossier.content.contains("corpus_blake3"));
    assert!(dossier.content.contains("merkle_root"));
    assert!(dossier.content.contains("Temporal Hardening Velocity"));
}

#[test]
fn ansi_report_rtm_agent_json_sarif_oscal_and_evidence_bundle_validate_strictly() {
    let controls = build_multi_tier_catalog();
    // kptr_ok=true (KSPP Covered, ISO27001 1/2), nft_ok=true (NET-002 Adapted -> CIS Covered),
    // ssh_pw_disabled=false (Critical Fail -> NIS2/NIST80053/DORA Uncovered),
    // llm_loopback=false (Medium Fail -> ISO27001 PartiallyCovered!)
    let snap = make_t4_k8s_ai_snapshot(true, true, false, false);
    let opts = SolverOptions::default();
    let assess = assess_snapshot(&snap, &controls, &opts).expect("assess");
    let ctx = EmitContext::new(&snap, &assess, &controls)
        .with_kb_corpus_blake3("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789");

    // 17a. ANSI Terminal Report clearly separates COVERED, PARTIAL, UNCOVERED, N/A
    let ansi = emit_ansi_terminal_report(&ctx).expect("ansi");
    assert!(ansi.content.contains("[COVERED"));
    assert!(ansi.content.contains("[PARTIAL"));
    assert!(ansi.content.contains("[UNCOVERED"));
    assert!(ansi.content.contains("[N/A"));
    assert!(ansi.content.contains("kspp"));
    assert!(ansi.content.contains("iso27001"));
    assert!(ansi.content.contains("nis2"));
    assert!(ansi.content.contains("missing:"));

    // 17e & 17f. RTM CSV & RTM JSON
    let rtm_csv = emit_rtm_csv(&ctx).expect("rtm csv");
    assert!(rtm_csv.content.starts_with(
        "regulation_slug,regulation_name,clause_id,clause_title,control_ids,observed_evidence_digests,verdict,compensating_rationale"
    ));
    let rtm_json = emit_rtm_json(&ctx).expect("rtm json");
    let rtm_val: Value = serde_json::from_str(&rtm_json.content).expect("valid rtm json");
    assert_eq!(rtm_val["schema_version"], "shearwall.rtm/v1");
    assert!(rtm_val["rows"].as_array().expect("rows array").len() >= 5);

    // 18a. AgentReportJson schema & ordering validation
    let agent = emit_agent_report_json(&ctx).expect("agent report");
    let agent_val: Value = serde_json::from_str(&agent.content).expect("valid agent json");
    assert_eq!(agent_val["schema_version"], "shearwall.agent-report/v1");
    assert!(agent_val["posture_score"].as_f64().is_some());
    assert!(agent_val["grade"].as_str().is_some());
    assert!(agent_val["regulatory_coverage"]["covered"].is_array());
    assert!(agent_val["regulatory_coverage"]["partially_covered"].is_array());
    assert!(agent_val["regulatory_coverage"]["uncovered"].is_array());
    assert!(agent_val["next_loop_command"]
        .as_str()
        .expect("next_loop_command")
        .contains("shearwall diff"));

    let queue = agent_val["priority_queue"]
        .as_array()
        .expect("priority_queue");
    assert!(!queue.is_empty());
    let first_item = &queue[0];
    assert_eq!(first_item["control_id"], "AUTH-001");
    assert_eq!(first_item["anti_lockout"], true);
    assert_eq!(first_item["requires_quorum"], false);
    assert!(first_item["observed"].is_string());
    assert!(first_item["expected"].is_string());
    assert!(first_item["blast_radius"].is_u64());
    assert!(first_item["artifact_kind"].is_string());
    assert!(first_item["artifact_snippet"].is_string());
    assert!(first_item["verify_cmd"].is_string());
    assert!(first_item["rollback_cmd"].is_string());
    assert!(!first_item["clauses_closed"]
        .as_array()
        .expect("clauses")
        .is_empty());
    assert!(!first_item["source_refs"]
        .as_array()
        .expect("sources")
        .is_empty());

    // 19a. OASIS SARIF 2.1.0 validation
    let sarif = emit_sarif_210(&ctx).expect("sarif");
    let sarif_val: Value = serde_json::from_str(&sarif.content).expect("valid sarif json");
    assert_eq!(sarif_val["version"], "2.1.0");
    let run = &sarif_val["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "SHEARWALL");
    assert!(!run["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules")
        .is_empty());
    let sarif_results = run["results"].as_array().expect("results");
    assert!(sarif_results
        .iter()
        .any(|r| r["ruleId"] == "AUTH-001" && r["level"] == "error"));

    // 19b. NIST OSCAL 1.1.2 Assessment Results validation
    let oscal = emit_oscal_112(&ctx).expect("oscal");
    let oscal_val: Value = serde_json::from_str(&oscal.content).expect("valid oscal json");
    let ar = &oscal_val["assessment-results"];
    assert_eq!(ar["metadata"]["oscal-version"], "1.1.2");
    assert_eq!(ar["uuid"].as_str().expect("uuid").len(), 36);
    let res0 = &ar["results"][0];
    assert!(!res0["observations"]
        .as_array()
        .expect("observations")
        .is_empty());
    assert!(!res0["findings"].as_array().expect("findings").is_empty());
    assert!(!res0["risks"].as_array().expect("risks").is_empty());
    assert!(!ar["back-matter"]["resources"]
        .as_array()
        .expect("resources")
        .is_empty());

    // 19c. EvidenceBundleJson canonical RFC 8785 JCS round-trip & offline re-verification
    let ev = emit_evidence_bundle_json(&ctx).expect("evidence bundle");
    let parsed_bundle: EvidenceBundleV1 =
        serde_json::from_str(&ev.content).expect("parse EvidenceBundleV1");
    assert_eq!(
        ev.content,
        canonical_json(&parsed_bundle).expect("canonical jcs")
    );
    let verify = verify_evidence_bundle(&parsed_bundle).expect("verify evidence");
    assert!(verify.valid);
    let reverify = reverify_evidence_bundle_with_controls(&parsed_bundle, &controls, &opts)
        .expect("reverify offline");
    assert!(reverify.valid);
    assert_eq!(reverify.recomputed_score_matches, Some(true));
    assert_eq!(reverify.recomputed_verdicts_match, Some(true));
}

#[test]
fn temporal_diff_emitters_show_progress_and_detect_regressions() {
    let controls = build_multi_tier_catalog();
    let opts = SolverOptions::default();

    // Missing diff context returns MissingRequiredContext error cleanly
    let base_snap = make_t4_k8s_ai_snapshot(false, false, false, false);
    let base_assess = assess_snapshot(&base_snap, &controls, &opts).expect("assess");
    let no_diff_ctx = EmitContext::new(&base_snap, &base_assess, &controls);
    assert!(matches!(
        emit_artifact(EmitTarget::DiffMarkdown, &no_diff_ctx),
        Err(EmitError::MissingRequiredContext {
            target: "diff-markdown",
            field: "diff"
        })
    ));

    // Improvement diff: baseline (all fail) -> hardened (all pass)
    let hardened_snap = make_t4_k8s_ai_snapshot(true, true, true, true);
    let improve_diff = diff_snapshots(&base_snap, &hardened_snap, &controls, &opts).expect("diff");
    assert!(!improve_diff.has_regressions);
    assert!(improve_diff.score_delta_bps > 0);

    let md = emit_diff_markdown(&improve_diff).expect("diff md");
    assert!(md.content.contains("CLEAN (ZERO REGRESSIONS)"));
    assert!(md.content.contains("AUTH-001"));
    assert!(md.content.contains("Newly Covered Regulations"));

    let ansi_plain = emit_diff_ansi(&improve_diff, false).expect("diff ansi plain");
    assert!(!ansi_plain.content.contains("\x1b["));
    assert!(ansi_plain.content.contains("ZERO SECURITY REGRESSIONS"));

    let json = emit_diff_json(&improve_diff).expect("diff json");
    let json_val: Value = serde_json::from_str(&json.content).expect("valid diff json");
    assert_eq!(json_val["schema_version"], "shearwall.diff-report/v1");
    assert!(!json_val["newly_covered_regulations"]
        .as_array()
        .expect("newly_covered")
        .is_empty());

    // Regression diff: hardened -> base (regressed controls flagged!)
    let regress_diff =
        diff_snapshots(&hardened_snap, &base_snap, &controls, &opts).expect("regress diff");
    assert!(regress_diff.has_regressions);
    let reg_md = emit_diff_markdown(&regress_diff).expect("reg md");
    assert!(reg_md.content.contains("REGRESSIONS DETECTED"));
    let reg_ansi = emit_diff_ansi(&regress_diff, true).expect("reg ansi");
    assert!(reg_ansi.content.contains("SECURITY REGRESSIONS DETECTED"));
    assert!(reg_ansi.content.contains("\x1b["));
}

#[test]
fn ansible_cloudinit_dockerfile_markdown_and_agent_kit_emitters_validate_cleanly() {
    let controls = build_multi_tier_catalog();
    let snap = make_t4_k8s_ai_snapshot(true, true, false, false);
    let assess = assess_snapshot(&snap, &controls, &SolverOptions::default()).expect("assess");
    let ctx = EmitContext::new(&snap, &assess, &controls);

    let ansible = emit_artifact(EmitTarget::AnsiblePlaybook, &ctx).expect("ansible");
    assert!(ansible.content.starts_with("---"));
    assert!(ansible.content.contains("check_mode: false"));
    assert!(ansible
        .content
        .contains("validate: \"/usr/sbin/sshd -t -f %s\""));
    assert!(ansible
        .content
        .contains("validate: \"/usr/sbin/nft -c -f %s\""));
    assert!(ansible
        .content
        .contains("tags: [shearwall, sysctl, kernel]"));

    let cloud_init = emit_artifact(EmitTarget::CloudInit, &ctx).expect("cloud-init");
    assert!(cloud_init.content.starts_with("#cloud-config"));
    assert!(cloud_init.content.contains("ssh_pwauth: false"));
    assert!(cloud_init.content.contains("disable_root: true"));
    assert!(cloud_init.content.contains("write_files:"));
    assert!(cloud_init.content.contains("runcmd:"));

    let docker = emit_artifact(EmitTarget::DockerfileDiff, &ctx).expect("dockerfile");
    assert!(docker
        .content
        .contains("gcr.io/distroless/static-debian12:nonroot@sha256:"));
    assert!(docker.content.contains("USER 65532:65532"));
    assert!(docker.content.contains("--read-only"));
    assert!(docker.content.contains("--cap-drop=ALL"));

    let md = emit_artifact(EmitTarget::MarkdownAuditReport, &ctx).expect("markdown audit");
    assert!(md
        .content
        .contains("# SHEARWALL Security Posture & Regulatory Audit Report"));
    assert!(md.content.contains("## Global Regulatory Coverage Matrix"));
    assert!(md
        .content
        .contains("## Conflict-DAG Adaptations & Justification Ledger"));
    assert!(md
        .content
        .contains("## Observed-vs-Expected Control Evidence"));
    assert!(md.content.contains("src-terrapin"));

    let plan = emit_artifact(EmitTarget::HardeningPlanMd, &ctx).expect("hardening plan");
    assert!(plan.content.contains("Prioritized Remediation Queue"));
    assert!(plan.content.contains("AUTH-001"));

    let agents = emit_artifact(EmitTarget::AgentsMd, &ctx).expect("agents.md");
    assert!(agents.content.contains("Mandatory Agent Safety Invariants"));
    assert!(agents.content.contains("IntentSeal/v1"));

    let llms = emit_artifact(EmitTarget::LlmsTxt, &ctx).expect("llms.txt");
    assert!(llms.content.contains("Regulatory Coverage Summary"));
    assert!(llms.content.contains("shearwall diff"));

    let skill = emit_artifact(EmitTarget::SkillMd, &ctx).expect("skill.md");
    assert!(skill.content.starts_with("---\nname: shearwall-harden-t4"));
    assert!(skill.content.contains("verify-evidence"));

    // SuitePolicies on T4 AI/MCP host includes Caplock MCP routes + Caisson guard + companion declassifier
    let suite_t4 = emit_suite_policies(&ctx).expect("suite t4");
    assert!(suite_t4
        .file("caplock.toml")
        .expect("caplock")
        .content
        .contains("[upstreams.mcp_routes]"));
    assert!(suite_t4
        .file("caisson-guard.csn")
        .expect("caisson")
        .content
        .contains("guard \"shearwall-ingress-http-guard\""));
    assert!(suite_t4
        .file("caisson-declassifier.csn")
        .expect("caisson declassifier")
        .content
        .contains("declassifier \"shearwall-mcp-c7-declassifier\""));
    assert_eq!(suite_t4.all_files().len(), 5);
    assert_eq!(docker.all_files().len(), 1);
}

#[test]
fn footprint_branch_variations_adapt_efuses_riscv_non_k8s_and_non_jit_units() {
    let controls = build_multi_tier_catalog();

    // T0 with authorized quorum fuses + LegacyWifiClients + RISC-V arch
    let mut t0_snap = make_t0_mcu_snapshot(false);
    t0_snap.footprint.arch = Architecture::Riscv32;
    t0_snap
        .footprint
        .workloads
        .insert(WorkloadTag::LegacyWifiClients);
    t0_snap.footprint.constraints.allow_irreversible_fuses = true;
    t0_snap.footprint.constraints.has_human_quorum_seal = true;
    t0_snap.seal().expect("seal");
    let t0_assess =
        assess_snapshot(&t0_snap, &controls, &SolverOptions::default()).expect("assess");
    let t0_ctx = EmitContext::new(&t0_snap, &t0_assess, &controls);

    let sdk = emit_esp_sdkconfig(&t0_ctx).expect("sdk");
    assert!(sdk
        .content
        .contains("CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y"));
    assert!(sdk.content.contains("CONFIG_SECURE_DISABLE_ROM_DL_MODE=y"));
    assert!(sdk.content.contains("CONFIG_ESP_WIFI_PMF_REQUIRED=n"));
    assert!(sdk.warnings.is_empty());

    let zephyr = emit_zephyr_prj_conf(&t0_ctx).expect("zephyr riscv");
    assert!(zephyr.content.contains("CONFIG_RISCV_PMP=y"));

    // SuitePolicies on T0 generates shearwall-mcu-http1-guard Caisson spec
    let t0_suite = emit_suite_policies(&t0_ctx).expect("suite t0");
    assert!(t0_suite
        .file("caisson-guard.csn")
        .expect("caisson")
        .content
        .contains("guard \"shearwall-mcu-http1-guard\""));

    // Plain T2 Linux server (non-K8s, non-JIT, air-gapped, custom service name)
    let mut fp = SystemFootprint::new(
        ComputeTier::T2WorkstationServer,
        HardeningProfile::L3Paranoid,
        OsKind::Linux,
        Architecture::X86_64,
    );
    fp.network_exposure = NetworkExposure::Airgapped;
    let t2_snap = SystemSnapshot::new_sealed(
        CollectorMetadata::default(),
        1_766_916_500,
        RedactionManifest::default(),
        fp,
        BTreeMap::new(),
        None,
    )
    .expect("seal");
    let t2_assess =
        assess_snapshot(&t2_snap, &controls, &SolverOptions::default()).expect("assess");
    let t2_ctx =
        EmitContext::new(&t2_snap, &t2_assess, &controls).with_service_name("payments-api");

    let sysctl = emit_sysctl_conf(&t2_ctx).expect("sysctl t2");
    assert!(sysctl.content.contains("net.ipv4.ip_forward = 0"));
    assert!(sysctl
        .content
        .contains("kernel.unprivileged_userns_clone = 0"));
    assert!(sysctl.content.contains("user.max_user_namespaces = 0"));

    let systemd = emit_systemd_drop_in(&t2_ctx).expect("systemd t2");
    assert!(systemd.content.contains("DynamicUser=yes"));
    assert!(systemd.content.contains("MemoryDenyWriteExecute=yes"));
    assert!(systemd.content.contains("PrivateNetwork=yes"));
    assert_eq!(
        systemd.recommended_path.as_deref(),
        Some("/etc/systemd/system/payments-api.service.d/99-shearwall-hardening.conf")
    );

    // Alias & unknown target parsing
    assert_eq!(
        EmitTarget::from_slug("sarif").expect("alias"),
        EmitTarget::Sarif210
    );
    assert_eq!(
        EmitTarget::from_slug("oscal").expect("alias"),
        EmitTarget::Oscal112
    );
    assert_eq!(
        EmitTarget::from_slug("k8s").expect("alias"),
        EmitTarget::KubernetesManifest
    );
    assert!(matches!(
        EmitTarget::from_slug("nonexistent-target"),
        Err(EmitError::UnknownTarget(_))
    ));
}

#[test]
fn deep_schema_invariants_priority_ordering_and_signed_dossier_bundle() {
    let controls = build_multi_tier_catalog();
    let opts = SolverOptions::default();
    let snap = make_t4_k8s_ai_snapshot(false, false, false, false);
    let assess = assess_snapshot(&snap, &controls, &opts).expect("assess");

    let mut bundle = shearwall_core::build_evidence_bundle(
        "9999999999999999999999999999999999999999999999999999999999999999",
        snap.clone(),
        &assess,
    )
    .expect("build bundle");
    bundle.signature_ed25519 = Some("ab".repeat(64));

    let ctx = EmitContext::new(&snap, &assess, &controls)
        .with_kb_corpus_blake3("9999999999999999999999999999999999999999999999999999999999999999")
        .with_evidence_bundle(&bundle)
        .with_generated_at_unix(1_766_916_600)
        .with_tool_version("0.1.0");

    // Verify AgentReportJson priority_queue is strictly sorted by descending priority_score
    let agent_art = emit_agent_report_json(&ctx).expect("agent");
    let agent_val: Value = serde_json::from_str(&agent_art.content).expect("parse");
    let queue = agent_val["priority_queue"].as_array().expect("queue");
    assert!(queue.len() >= 3);
    for pair in queue.windows(2) {
        let p0 = pair[0]["priority_score"].as_u64().expect("p0");
        let p1 = pair[1]["priority_score"].as_u64().expect("p1");
        assert!(
            p0 >= p1,
            "priority_queue not sorted descending: {p0} < {p1}"
        );
    }

    // Verify SARIF 2.1.0 ruleIndex maps cleanly to the exact matching ruleId in tool.driver.rules
    let sarif_art = emit_sarif_210(&ctx).expect("sarif");
    let sarif_val: Value = serde_json::from_str(&sarif_art.content).expect("parse");
    let rules = sarif_val["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules");
    let results = sarif_val["runs"][0]["results"].as_array().expect("results");
    assert!(!results.is_empty());
    for res in results {
        let idx = res["ruleIndex"].as_u64().expect("ruleIndex") as usize;
        assert_eq!(rules[idx]["id"], res["ruleId"]);
    }

    // Verify OSCAL 1.1.2 observations, findings, and risks link valid UUIDs
    let oscal_art = emit_oscal_112(&ctx).expect("oscal");
    let oscal_val: Value = serde_json::from_str(&oscal_art.content).expect("parse");
    let res0 = &oscal_val["assessment-results"]["results"][0];
    let obs_uuids: Vec<&str> = res0["observations"]
        .as_array()
        .expect("obs")
        .iter()
        .map(|o| o["uuid"].as_str().expect("obs uuid"))
        .collect();
    for finding in res0["findings"].as_array().expect("findings") {
        let rel = finding["related-observations"][0]["observation-uuid"]
            .as_str()
            .expect("rel obs uuid");
        assert!(obs_uuids.contains(&rel));
    }

    // Verify DossierHtml embeds pre-built bundle Merkle roots and detached Ed25519 signature
    let dossier = emit_dossier_html(&ctx).expect("dossier");
    assert!(dossier.content.contains(&bundle.merkle_root_blake3));
    assert!(dossier.content.contains(&bundle.merkle_root_sha256));
    assert!(dossier.content.contains(&"ab".repeat(64)));

    // Verify EvidenceBundleJson preserves the supplied Ed25519 signature and passes verify_evidence_bundle
    let ev = emit_evidence_bundle_json(&ctx).expect("evidence");
    let roundtrip: EvidenceBundleV1 = serde_json::from_str(&ev.content).expect("roundtrip");
    assert_eq!(
        roundtrip.signature_ed25519.as_deref(),
        bundle.signature_ed25519.as_deref()
    );
    assert!(verify_evidence_bundle(&roundtrip).expect("verify").valid);

    // Verify McuHardeningPolicyH adapts body cap upward on unconstrained (> 512 KiB) SRAM
    let mut big_mcu = make_t0_mcu_snapshot(false);
    big_mcu.footprint.resource_budget.sram_kib = Some(2048);
    big_mcu.seal().expect("seal");
    let big_assess = assess_snapshot(&big_mcu, &controls, &opts).expect("assess");
    let big_ctx = EmitContext::new(&big_mcu, &big_assess, &controls);
    let pol = emit_mcu_hardening_policy_h(&big_ctx).expect("policy.h");
    assert!(pol
        .content
        .contains("HTTPD_MAX_BODY_BYTES               16384U"));
    assert!(pol
        .content
        .contains("SHEARWALL_HTTP_MAX_BODY_BYTES      HTTPD_MAX_BODY_BYTES"));
}

#[test]
fn attack_sim_html_and_redacted_nftables_cidr_behave_safely() {
    let controls = build_multi_tier_catalog();
    let chains = sample_attack_chains();
    let mut snap = make_t4_k8s_ai_snapshot(true, true, false, false);
    // P1-1: simulate redacted SSH CIDR placeholder
    snap.footprint.constraints.active_ssh_cidr = Some(String::from("<redacted:ip>"));
    snap.seal().expect("seal");

    let assess = assess_snapshot(&snap, &controls, &SolverOptions::default()).expect("assess");
    let sim = simulate_attack_paths(&assess, &controls, &chains, &AttackSimOptions::default());
    assert_eq!(sim.reachable_chains_count, 1);

    let ctx_no_sim = EmitContext::new(&snap, &assess, &controls);
    assert!(matches!(
        emit_artifact(EmitTarget::AttackSimHtml, &ctx_no_sim),
        Err(EmitError::MissingRequiredContext {
            target: "attack-sim-html",
            field: "attack_sim"
        })
    ));

    let nft = emit_nftables_rules(&ctx_no_sim).expect("nft");
    assert!(nft.content.contains("define SSH_ADMIN_CIDR = 10.0.0.0/8"));
    assert!(!nft.content.contains("define SSH_ADMIN_CIDR = <redacted"));
    assert!(!nft.warnings.is_empty());

    let ctx = ctx_no_sim.with_attack_sim(&sim);
    let html = emit_attack_sim_html(&ctx, &sim).expect("attack sim html");
    let lower = html.content.to_ascii_lowercase();
    assert!(!lower.contains("<script"));
    assert!(!lower.contains("http://"));
    assert!(!lower.contains("https://"));
    assert!(html.content.contains("<svg"));
    assert!(html.content.contains("ATK-TEST-01"));
    assert!(html.content.contains("CISA KEV"));

    let json = emit_attack_sim_json(&sim).expect("attack sim json");
    let val: Value = serde_json::from_str(&json.content).expect("valid attack sim json");
    assert_eq!(val["schema_version"], "shearwall.attack-sim/v1");
    assert_eq!(val["reachable_chains_count"], 1);
}
