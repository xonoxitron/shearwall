//! End-to-end integration tests validating all 6 compute tier fixtures
//! (`examples/fixtures/**`), live POSIX sh bridge collector execution,
//! ELF inspection, privacy redaction, and Tier 0 CRA / EN 18031 / PSA coverage jump.

use std::path::{Path, PathBuf};
use std::process::Command;

use shearwall_core::{
    assess_snapshot, diff_snapshots, BlastRadius, ComputeTier, Control, ControlDomain,
    CoverageStatus, ExecutionPhase, FootprintPredicate, HardeningProfile, HumanQuorumGate,
    ObservedValue, PostureGrade, ProbeMode, ProbePredicate, ProductProvenance, RegulationId,
    RegulatoryRef, RegulatoryRequirementLevel, Severity, SolverOptions, WorkloadTag,
};
use shearwall_probe::{
    emit_bridge_collector, parse_bridge_payload, probe_target_dir, BridgeCollectorKind,
    OfflineProbeOptions,
};

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("examples")
        .join("fixtures")
}

fn t0_cra_en18031_psa_controls() -> Vec<Control> {
    let make_ctrl = |id: &str,
                     title: &str,
                     domain: ControlDomain,
                     key: &str,
                     expected: &str,
                     cra_clause: &str,
                     en18031_clause: &str,
                     psa_clause: &str| {
        Control {
            id: id.to_string(),
            title: title.to_string(),
            summary: title.to_string(),
            domain,
            compute_tiers: vec![ComputeTier::T0BareMetalMcu],
            min_profile: HardeningProfile::L1Baseline,
            severity: Severity::Critical,
            blast_radius: BlastRadius::LOW,
            phase: ExecutionPhase::HardwareRootAndBoot,
            reversible: true,
            reboot_required: false,
            quorum_gate: HumanQuorumGate::None,
            effort_score: 20,
            depends_on: Vec::new(),
            applicability: FootprintPredicate::Always,
            conflicts: Vec::new(),
            regulations: vec![
                RegulatoryRef {
                    regulation: RegulationId::EuCra,
                    clause: cra_clause.to_string(),
                    clause_title: Some(title.to_string()),
                    level: RegulatoryRequirementLevel::Mandatory,
                },
                RegulatoryRef {
                    regulation: RegulationId::En18031,
                    clause: en18031_clause.to_string(),
                    clause_title: Some(title.to_string()),
                    level: RegulatoryRequirementLevel::Mandatory,
                },
                RegulatoryRef {
                    regulation: RegulationId::PsaCertified,
                    clause: psa_clause.to_string(),
                    clause_title: Some(title.to_string()),
                    level: RegulatoryRequirementLevel::Mandatory,
                },
            ],
            sources: Vec::new(),
            attack_tactics: vec![String::from("Initial Access")],
            d3fend_categories: vec![String::from("Harden")],
            kev_priority: false,
            probe: ProbePredicate::Eq {
                key: key.to_string(),
                value: ObservedValue::Text(expected.to_string()),
            },
            expected_state: format!("{key} == {expected}"),
            remediations: Vec::new(),
            rollback_note: String::from("Restore firmware config"),
        }
    };

    vec![
        make_ctrl(
            "SW-MCU-001",
            "Secure Boot v2 enabled",
            ControlDomain::McuHardwareRoot,
            "mcu.secure_boot_v2",
            "enabled",
            "Annex-I.1(2)(f)",
            "EN-18031-1:SUM-1",
            "PSA-RoT-BOOT",
        ),
        make_ctrl(
            "SW-MCU-002",
            "Flash encryption in release mode",
            ControlDomain::McuHardwareRoot,
            "mcu.flash_encryption_mode",
            "release",
            "Annex-I.1(2)(e)",
            "EN-18031-1:SCM-2",
            "PSA-RoT-ENC",
        ),
        make_ctrl(
            "SW-MCU-007",
            "Hardware anti-rollback enabled",
            ControlDomain::McuHardwareRoot,
            "mcu.hw_anti_rollback",
            "enabled",
            "Annex-I.1(2)(c)",
            "EN-18031-1:SUM-2",
            "PSA-RoT-RB",
        ),
        make_ctrl(
            "SW-IOT-001",
            "Wi-Fi WPA3-SAE H2E enforced",
            ControlDomain::McuRtosWifiWeb,
            "wifi.auth_mode",
            "wpa3_sae_h2e",
            "Annex-I.1(2)(d)",
            "EN-18031-1:ACM-1",
            "PSA-NET-WIFI",
        ),
        make_ctrl(
            "SW-IOT-004",
            "lwIP TRNG TCP ISN hook enabled",
            ControlDomain::McuRtosWifiWeb,
            "lwip.trng_tcp_isn",
            "enabled",
            "Annex-I.1(2)(i)",
            "EN-18031-1:NCM-1",
            "PSA-NET-ISN",
        ),
        make_ctrl(
            "SW-IOT-007",
            "mbedTLS TLS 1.3 AEAD bounded buffers",
            ControlDomain::McuRtosWifiWeb,
            "mbedtls.tls13_aead_bounded",
            "enabled",
            "Annex-I.1(2)(e)-tls",
            "EN-18031-1:CCK-1",
            "PSA-CRYPTO-TLS",
        ),
        make_ctrl(
            "SW-IOT-009",
            "Disable plaintext HTTP on MCU web server",
            ControlDomain::McuRtosWifiWeb,
            "iot_http.plaintext_enabled",
            "false",
            "Annex-I.1(2)(e)-http",
            "EN-18031-1:CCK-2",
            "PSA-NET-HTTPS",
        ),
        make_ctrl(
            "SW-IOT-011",
            "Eliminate default passwords and enforce constant-time auth lockout",
            ControlDomain::McuRtosWifiWeb,
            "iot_http.auth_hardening",
            "unique_const_time_lockout",
            "Annex-I.1(2)(b)",
            "EN-18031-1:AUM-1",
            "PSA-AUTH-01",
        ),
    ]
}

#[test]
fn tier0_insecure_vs_hardened_fixtures_prove_massive_cra_en18031_psa_jump() {
    let root = fixtures_root();
    let opts_unhardened = OfflineProbeOptions {
        provenance: ProductProvenance {
            product_name: Some(String::from("esp32s3-wifi-web")),
            product_version: Some(String::from("1.0.0-default")),
            firmware_digest: Some(String::from("sha256:11111111")),
            sbom_sha256: None,
            vex_sha256: None,
            release_tag: Some(String::from("v1.0.0")),
        },
        captured_at_unix: Some(1_700_010_000),
        ..OfflineProbeOptions::default()
    };
    let snap_before =
        probe_target_dir(&root.join("t0-esp32s3-wifi-web"), &opts_unhardened).unwrap();
    assert!(snap_before.verify_integrity().is_ok());
    assert_eq!(snap_before.footprint.tier, ComputeTier::T0BareMetalMcu);

    let opts_hardened = OfflineProbeOptions {
        provenance: ProductProvenance {
            product_name: Some(String::from("esp32s3-wifi-web")),
            product_version: Some(String::from("2.0.0-hardened")),
            firmware_digest: Some(String::from("sha256:22222222")),
            sbom_sha256: Some(String::from("aaaa2222")),
            vex_sha256: None,
            release_tag: Some(String::from("v2.0.0")),
        },
        parent_snapshot_blake3: Some(snap_before.blake3_digest.clone()),
        captured_at_unix: Some(1_700_010_100),
        ..OfflineProbeOptions::default()
    };
    let snap_after = probe_target_dir(&root.join("t0-esp32s3-hardened"), &opts_hardened).unwrap();
    assert!(snap_after.verify_integrity().is_ok());
    assert_eq!(snap_after.footprint.tier, ComputeTier::T0BareMetalMcu);

    let controls = t0_cra_en18031_psa_controls();

    // 1. Strict raw posture check (without SRAM auto-adaptation): proves 0% Grade F -> 100% Grade A+.
    let strict_opts = SolverOptions {
        include_builtin_conflict_rules: false,
        ..SolverOptions::default()
    };
    let strict_before = assess_snapshot(&snap_before, &controls, &strict_opts).unwrap();
    let strict_after = assess_snapshot(&snap_after, &controls, &strict_opts).unwrap();

    assert_eq!(strict_before.grade, PostureGrade::F);
    assert_eq!(strict_before.overall_score_pct, 0);
    assert_eq!(strict_after.grade, PostureGrade::APlus);
    assert_eq!(strict_after.overall_score_pct, 100);

    for reg in [
        RegulationId::EuCra,
        RegulationId::En18031,
        RegulationId::PsaCertified,
    ] {
        assert_eq!(
            strict_before.regulatory_coverage.verdicts[&reg].status,
            CoverageStatus::Uncovered
        );
        assert_eq!(
            strict_after.regulatory_coverage.verdicts[&reg].status,
            CoverageStatus::Covered
        );
    }

    let strict_diff = diff_snapshots(&snap_before, &snap_after, &controls, &strict_opts).unwrap();
    assert!(!strict_diff.has_regressions);
    assert_eq!(strict_diff.score_delta_pct, 100);
    assert_eq!(strict_diff.newly_passed.len(), controls.len());

    // 2. Default Conflict-DAG check (512 KiB SRAM awareness): verifies justifications & jump to A+.
    let dag_opts = SolverOptions::default();
    let dag_before = assess_snapshot(&snap_before, &controls, &dag_opts).unwrap();
    let dag_after = assess_snapshot(&snap_after, &controls, &dag_opts).unwrap();
    assert!(dag_before.overall_score_pct < 70);
    assert_eq!(dag_after.grade, PostureGrade::APlus);
    assert_eq!(dag_after.overall_score_pct, 100);
    assert!(!dag_after.justifications.is_empty());
    for reg in [
        RegulationId::EuCra,
        RegulationId::En18031,
        RegulationId::PsaCertified,
    ] {
        assert_eq!(
            dag_before.regulatory_coverage.verdicts[&reg].status,
            CoverageStatus::Uncovered
        );
        assert_eq!(
            dag_after.regulatory_coverage.verdicts[&reg].status,
            CoverageStatus::Covered
        );
    }
}

#[test]
fn probes_all_six_compute_tier_fixtures_cleanly() {
    let root = fixtures_root();
    let opts = OfflineProbeOptions {
        captured_at_unix: Some(1_700_020_000),
        ..OfflineProbeOptions::default()
    };

    // Tier 1: Embedded Linux Edge Gateway
    let t1 = probe_target_dir(&root.join("t1-embedded-edge-gateway"), &opts).unwrap();
    assert!(t1.verify_integrity().is_ok());
    assert_eq!(t1.footprint.tier, ComputeTier::T1EmbeddedLinux);
    assert_eq!(
        t1.facts
            .get("uboot.fit_signature_required")
            .map(|f| f.value.display_value()),
        Some(String::from("enabled"))
    );
    assert_eq!(
        t1.facts
            .get("ota.ab_signed_rollback")
            .map(|f| f.value.display_value()),
        Some(String::from("enabled"))
    );
    assert_eq!(
        t1.facts
            .get("fs.root_dm_verity")
            .map(|f| f.value.display_value()),
        Some(String::from("enabled_ro"))
    );

    // Tier 2: Linux Server
    let t2 = probe_target_dir(&root.join("t2-linux-server"), &opts).unwrap();
    assert!(t2.verify_integrity().is_ok());
    assert_eq!(t2.footprint.tier, ComputeTier::T2WorkstationServer);
    assert!(t2.footprint.has_workload(WorkloadTag::SshServer));
    assert_eq!(
        t2.facts
            .get("sshd.permit_root_login")
            .map(|f| f.value.display_value()),
        Some(String::from("yes"))
    );
    assert_eq!(
        t2.facts
            .get("firewall.nftables_ingress_drop")
            .map(|f| f.value.display_value()),
        Some(String::from("accept"))
    );

    // Tier 3: Kubernetes Cluster + Dockerfile + Terraform
    let t3 = probe_target_dir(&root.join("t3-k8s-cluster"), &opts).unwrap();
    assert!(t3.verify_integrity().is_ok());
    assert_eq!(t3.footprint.tier, ComputeTier::T3ContainerK8sCloud);
    assert!(t3.footprint.has_workload(WorkloadTag::Kubernetes));
    assert!(t3.footprint.has_workload(WorkloadTag::Docker));
    assert!(t3.footprint.has_workload(WorkloadTag::CloudAws));
    assert_eq!(
        t3.facts
            .get("oci.bad_pods_blocked")
            .map(|f| f.value.display_value()),
        Some(String::from("false"))
    );
    assert_eq!(
        t3.facts
            .get("cloud.aws_imdsv2_hop_limit_1")
            .map(|f| f.value.display_value()),
        Some(String::from("false"))
    );
    assert_eq!(
        t3.facts
            .get("cloud.public_buckets_blocked")
            .map(|f| f.value.display_value()),
        Some(String::from("false"))
    );
    assert_eq!(
        t3.facts
            .get("cloud.static_iam_keys_count")
            .map(|f| f.value.display_value()),
        Some(String::from("1"))
    );

    // Tier 4: AI / MCP Host
    let t4 = probe_target_dir(&root.join("t4-ai-mcp-host"), &opts).unwrap();
    assert!(t4.verify_integrity().is_ok());
    assert_eq!(t4.footprint.tier, ComputeTier::T4AiAgentMcpHost);
    assert!(t4.footprint.has_workload(WorkloadTag::McpServer));
    assert!(t4.footprint.has_workload(WorkloadTag::OllamaLlm));
    assert_eq!(
        t4.facts
            .get("ai.mcp_tool_schema_pinned")
            .map(|f| f.value.display_value()),
        Some(String::from("false"))
    );
    assert_eq!(
        t4.facts
            .get("ai.agent_credentials_hidden")
            .map(|f| f.value.display_value()),
        Some(String::from("false"))
    );
    assert_eq!(
        t4.facts
            .get("ai.inference_loopback_mtls")
            .map(|f| f.value.display_value()),
        Some(String::from("false"))
    );
    // Ensure fixture plaintext credential value did not leak into the sealed snapshot!
    let t4_json = t4.to_canonical_json().unwrap();
    assert!(!t4_json.contains("demo-plaintext-credential-fixture-value"));

    // Tier 5: Frontier GPU Supercluster
    let t5 = probe_target_dir(&root.join("t5-frontier-gpu-farm"), &opts).unwrap();
    assert!(t5.verify_integrity().is_ok());
    assert_eq!(t5.footprint.tier, ComputeTier::T5FrontierSupercluster);
    assert!(t5.footprint.has_workload(WorkloadTag::OpenBmcRedfish));
    assert!(t5.footprint.has_workload(WorkloadTag::SlurmHpc));
    assert!(t5.footprint.has_workload(WorkloadTag::InfiniBandRdma));
    assert_eq!(
        t5.facts
            .get("hpc.bmc_oob_airgapped")
            .map(|f| f.value.display_value()),
        Some(String::from("false"))
    );
    assert_eq!(
        t5.facts
            .get("hpc.ib_pkey_default_limited")
            .map(|f| f.value.display_value()),
        Some(String::from("false"))
    );
    assert_eq!(
        t5.facts
            .get("hpc.slurm_cgroup_and_scrub_enforced")
            .map(|f| f.value.display_value()),
        Some(String::from("false"))
    );

    // Verify all 6 hardened T0..T5 fixtures probe cleanly with their expected tiers!
    let hardened_expected = [
        ("t0-esp32s3-hardened", ComputeTier::T0BareMetalMcu),
        (
            "t1-embedded-edge-gateway-hardened",
            ComputeTier::T1EmbeddedLinux,
        ),
        ("t2-linux-server-hardened", ComputeTier::T2WorkstationServer),
        ("t3-k8s-cluster-hardened", ComputeTier::T3ContainerK8sCloud),
        ("t4-ai-mcp-host-hardened", ComputeTier::T4AiAgentMcpHost),
        (
            "t5-frontier-gpu-farm-hardened",
            ComputeTier::T5FrontierSupercluster,
        ),
    ];
    for (dir_name, expected_tier) in hardened_expected {
        let snap = probe_target_dir(&root.join(dir_name), &opts).unwrap();
        assert!(
            snap.verify_integrity().is_ok(),
            "{dir_name} integrity failed"
        );
        assert_eq!(
            snap.footprint.tier, expected_tier,
            "{dir_name} tier mismatch"
        );
        assert!(snap.facts.len() >= 20, "{dir_name} yielded too few facts");
    }
}

#[test]
fn p1_parser_regression_guards_multiline_systemd_c_suffixes_and_false_positives() {
    use shearwall_core::{Architecture, OsKind, SystemFootprint};
    use shearwall_probe::parsers::{
        parse_c_int_literal, parse_esp_sdkconfig, parse_lwipopts_h, parse_mbedtls_config_h,
        parse_mcu_httpd_header, parse_sshd_config, parse_systemd_unit,
    };
    use shearwall_probe::{RedactionConfig, Redactor};
    use std::collections::BTreeMap;

    // P1-3: C integer suffixes (U, UL, hex, parens)
    assert_eq!(parse_c_int_literal("4096U"), Some(4096));
    assert_eq!(parse_c_int_literal("(16384UL)"), Some(16384));
    assert_eq!(parse_c_int_literal("0x1000U"), Some(4096));

    let mut fp = SystemFootprint::new(
        ComputeTier::T2WorkstationServer,
        HardeningProfile::L2Hardened,
        OsKind::Linux,
        Architecture::X86_64,
    );
    let mut facts = BTreeMap::new();
    let mut red = Redactor::new(RedactionConfig::default());

    // P1-2: Multi-line repeatable SystemCallFilter accumulation
    parse_systemd_unit(
        "test.service",
        "[Service]\nSystemCallFilter=@system-service\nSystemCallFilter=~@privileged\nProtectSystem=strict\nPrivateTmp=yes\nNoNewPrivileges=yes\nDynamicUser=yes\n",
        &mut fp,
        &mut facts,
        &mut red,
    );
    assert_eq!(
        facts
            .get("systemd.seccomp_filter_enforced")
            .map(|f| f.value.display_value()),
        Some(String::from("enabled"))
    );

    // P1-11: ssh.terrapin_kex_strict MUST NOT pass on KexAlgorithms alone without version >= 9.6 or disabled chacha+etm
    let mut ssh_facts = BTreeMap::new();
    parse_sshd_config(
        "sshd_config",
        "KexAlgorithms curve25519-sha256\n",
        &mut fp,
        &mut ssh_facts,
        &mut red,
    );
    assert_ne!(
        ssh_facts
            .get("ssh.terrapin_kex_strict")
            .map(|f| f.value.display_value()),
        Some(String::from("enabled"))
    );

    // P1-11: mcu.hw_trng_health_test MUST NOT pass on CONFIG_MBEDTLS_HARDWARE_AES alone,
    // and mcu.bootloader_flash_wrp MUST NOT pass on CONFIG_SECURE_BOOT_ALLOW_SHORT_APP_PARTITION!
    let mut mcu_facts = BTreeMap::new();
    parse_esp_sdkconfig(
        "sdkconfig",
        "CONFIG_IDF_TARGET=\"esp32s3\"\nCONFIG_MBEDTLS_HARDWARE_AES=y\nCONFIG_SECURE_BOOT_ALLOW_SHORT_APP_PARTITION=y\n",
        &mut fp,
        &mut mcu_facts,
        &mut red,
    );
    assert_eq!(
        mcu_facts
            .get("mcu.hw_trng_health_test")
            .map(|f| f.value.display_value()),
        Some(String::from("unverified"))
    );
    assert_eq!(
        mcu_facts
            .get("mcu.bootloader_flash_wrp")
            .map(|f| f.value.display_value()),
        Some(String::from("disabled"))
    );

    // P1-3 & P1-4: Self-emitted C headers with U suffixes parse cleanly!
    let mut c_facts = BTreeMap::new();
    parse_lwipopts_h(
        "lwipopts.h",
        "#define LWIP_HOOK_TCP_ISN fn\n#define IP_REASSEMBLY 0\n#define MEMP_NUM_TCP_PCB 6U\n#define TCP_LISTEN_BACKLOG 1\n",
        &mut fp,
        &mut c_facts,
        &mut red,
    );
    assert_eq!(
        c_facts
            .get("lwip.syn_mempool_bounded")
            .map(|f| f.value.display_value()),
        Some(String::from("enabled"))
    );
    parse_mbedtls_config_h(
        "mbedtls_config.h",
        "#define MBEDTLS_SSL_PROTO_TLS1_3\n#define MBEDTLS_GCM_C\n#define MBEDTLS_SSL_IN_CONTENT_LEN 4096U\n#define MBEDTLS_SSL_VERIFY_REQUIRED\n#define SHEARWALL_SPKI_PIN_REQUIRED\n#define MBEDTLS_PLATFORM_ZEROIZE_ALT\n",
        &mut fp,
        &mut c_facts,
        &mut red,
    );
    assert_eq!(
        c_facts
            .get("mbedtls.tls13_aead_bounded")
            .map(|f| f.value.display_value()),
        Some(String::from("enabled"))
    );
    parse_mcu_httpd_header(
        "hardening_policy.h",
        "#define HTTPD_ENABLE_PLAINTEXT_HTTP 0\n#define HTTPD_USE_HTTPS_ONLY 1\n#define HTTPD_STRICT_HOST_CHECK 1\n#define HTTPD_STRICT_CONTENT_LENGTH 1\n#define HTTPD_CONST_TIME_AUTH 1\n#define HTTPD_AUTH_LOCKOUT_MAX_ATTEMPTS 5U\n#define HTTPD_CSRF_TOKEN_REQUIRED 1\n#define HTTPD_MAX_BODY_BYTES 4096U\n#define SHEARWALL_HTTP_MAX_BODY_BYTES HTTPD_MAX_BODY_BYTES\n#define SW_FI_REDUNDANT_CHECKS 1\n",
        &mut fp,
        &mut c_facts,
        &mut red,
    );
    assert_eq!(
        c_facts
            .get("iot_http.csrf_and_body_caps")
            .map(|f| f.value.display_value()),
        Some(String::from("enforced"))
    );
    assert_eq!(
        c_facts
            .get("iot_http.auth_hardening")
            .map(|f| f.value.display_value()),
        Some(String::from("unique_const_time_lockout"))
    );
}

#[cfg(unix)]
#[test]
fn posix_sh_bridge_collector_executes_and_parses_live() {
    let script = emit_bridge_collector(BridgeCollectorKind::PosixSh);
    let output = Command::new("/bin/sh")
        .arg("-c")
        .arg(&script)
        .output()
        .expect("failed to invoke /bin/sh");
    assert!(
        output.status.success(),
        "POSIX sh bridge failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let snap = parse_bridge_payload(&stdout).unwrap();
    assert!(snap.verify_integrity().is_ok());
    assert_eq!(snap.collector.probe_mode, ProbeMode::BridgeCollector);
    assert!(snap.redaction.enabled);
}
