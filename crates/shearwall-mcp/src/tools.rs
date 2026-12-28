//! All 17 MCP `2025-11-25` / `2025-06-18` AI-Agent tools (plus documented compatibility aliases) for
//! live/offline probing, assessment, 55-regulation coverage evaluation, Conflict-DAG
//! synthesis & simulation, Exploit-Chain Kill Graph & Exact Minimum Control Cut simulation,
//! snapshot diffing, ranked next-actions, 35-target artifact compilation, bridge collector
//! emission/ingestion, dry-run diffing, and offline Merkle evidence verification.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{json, Value};
use shearwall_core::{
    assess_snapshot, build_evidence_bundle, build_metamorph_targets, diff_snapshots,
    parse_regulation_filter, simulate_attack_paths, solve_playbook, Architecture, AttackSimOptions,
    BlastRadius, ComputeTier, ControlDomain, CoverageStatus, EvidenceBundleV1, HardeningProfile,
    NetworkExposure, OsKind, ProductProvenance, RegulationId, ResourceBudget, SafetyConstraints,
    Severity, SolverOptions, SystemFootprint, SystemSnapshot, WorkloadTag,
};
use shearwall_emit::{emit_artifact, EmitContext, EmitTarget};
use shearwall_kb::{KnowledgeBase, SearchQuery};
use shearwall_probe::{
    emit_bridge_collector, parse_bridge_payload_with_options, probe_live_host, probe_target_dir,
    BridgeCollectorKind, BridgeParseOptions, LiveProbeOptions, OfflineProbeOptions,
    RedactionConfig,
};
use shearwall_txn::{verifying_key_from_hex, EvidenceVerifier, SignedReceipt, TransactionEngine};

use crate::transport::resolve_safe_path;

/// Outcome returned from executing a named MCP tool.
#[derive(Debug, Clone)]
pub enum ToolOutcome {
    /// Successful tool execution with structured JSON payload.
    Success(Value),
    /// Known tool failed due to invalid input arguments or runtime error (mapped to `isError: true`).
    ToolError(String),
    /// Requested tool name does not exist (mapped to JSON-RPC `-32602`).
    UnknownTool(String),
}

/// Returns the complete MCP `tools/list` schema catalog covering all 17 SHEARWALL tools.
#[must_use]
pub fn list_tools() -> Value {
    json!({
        "tools": [
            {
                "name": "probe_snapshot",
                "description": "Capture a read-only, privacy-redacted, dual-hash (BLAKE3+SHA-256) shearwall.snapshot/v1 from the live host or an offline firmware/IaC/config directory.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "mode": { "type": "string", "enum": ["live", "offline"], "description": "Probe mode (defaults to 'offline' when target_dir is provided, else 'live')." },
                        "target_dir": { "type": "string", "description": "Offline target directory to inspect (T0 MCU firmware, embedded Linux, server config, K8s/Terraform, AI/MCP, or HPC/BMC)." },
                        "tier": { "type": "string", "description": "Optional compute tier override (t0..t5)." },
                        "tier_profile": { "type": "string", "description": "Hardening intensity profile (l1-baseline, l2-hardened, l3-paranoid, l4-airgapped)." },
                        "product_name": { "type": "string", "description": "Optional product name stamped into snapshot provenance." },
                        "product_version": { "type": "string", "description": "Optional product/firmware version stamped into snapshot provenance." },
                        "firmware_digest": { "type": "string", "description": "Optional firmware/image digest." },
                        "sbom_sha256": { "type": "string", "description": "Optional CycloneDX/SPDX SBOM SHA-256." },
                        "redact": { "type": "boolean", "description": "Privacy redaction enabled (default: true)." }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "assess_snapshot",
                "description": "Evaluate a SystemSnapshot (JSON object, built-in profile ID, offline target_dir, or live host) against all applicable KB controls -> posture score (bps/%), grade (A+..F), domain scores, RTM, remediation queue, and 55-regulation coverage matrix.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "snapshot": { "type": "object", "description": "Sealed shearwall.snapshot/v1 JSON object." },
                        "profile": { "type": "string", "description": "Built-in KB reference profile ID (e.g. t0_esp32s3_wifi_web, t5_frontier_gpu_supercluster)." },
                        "target_dir": { "type": "string", "description": "Offline target directory to probe and assess directly." },
                        "regulation": { "type": "string", "description": "Optional regulation filter slug or comma-separated list (e.g. 'all', 'eu-cra,en-18031,nis2')." },
                        "tier_profile": { "type": "string", "description": "Optional hardening profile override (l1..l4)." }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "evaluate_regulatory_coverage",
                "description": "Evaluate live or offline regulatory coverage across all 55 global regulations -> Covered, PartiallyCovered, Uncovered, and NotApplicable with exact missing clauses, blocking criticals, and top remediation control IDs.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "snapshot": { "type": "object", "description": "Sealed shearwall.snapshot/v1 JSON object." },
                        "profile": { "type": "string", "description": "Built-in KB reference profile ID." },
                        "target_dir": { "type": "string", "description": "Offline target directory to probe and evaluate." },
                        "regulation": { "type": "string", "description": "Optional regulation filter ('all' or comma-separated slugs such as 'eu-cra,en-18031,nis2,iso27001,rand-sl')." },
                        "tier_profile": { "type": "string", "description": "Optional hardening profile override (l1..l4)." }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "synthesize_playbook",
                "description": "Run the 6-phase #![no_std] Conflict-Resolving DAG Solver over a footprint, snapshot, or built-in profile -> topologically sorted execution playbook, workload/SRAM adaptations, compensating controls, and quorum gates.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "snapshot": { "type": "object", "description": "Optional sealed shearwall.snapshot/v1 JSON object." },
                        "footprint": { "type": "object", "description": "Optional SystemFootprint JSON object." },
                        "profile": { "type": "string", "description": "Optional built-in KB profile ID." },
                        "target_dir": { "type": "string", "description": "Optional offline target directory." },
                        "regulation": { "type": "string", "description": "Optional regulation filter ('all' or comma-separated slugs)." },
                        "tier_profile": { "type": "string", "description": "Optional hardening profile override (l1..l4)." }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "diff_snapshots",
                "description": "Compare baseline and current snapshots (or profile/directory targets) -> deterministic score delta (bps/%), grade transition, newly passed/adapted controls, regressions, footprint changes, and per-regulation coverage shifts.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "old_snapshot": { "type": "object", "description": "Baseline shearwall.snapshot/v1 JSON object." },
                        "new_snapshot": { "type": "object", "description": "Current shearwall.snapshot/v1 JSON object." },
                        "old_profile": { "type": "string", "description": "Optional baseline built-in profile ID if old_snapshot is omitted." },
                        "new_profile": { "type": "string", "description": "Optional current built-in profile ID if new_snapshot is omitted." },
                        "old_target_dir": { "type": "string", "description": "Optional baseline offline target directory." },
                        "new_target_dir": { "type": "string", "description": "Optional current offline target directory." },
                        "regulation": { "type": "string", "description": "Optional regulation filter." },
                        "tier_profile": { "type": "string", "description": "Optional hardening profile override (l1..l4)." }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "next_hardening_actions",
                "description": "Return the risk/effort-prioritized remediation action queue enriched with operational blast radius, anti-lockout canary flags, human quorum gates, read-only verify_cmd, and reversible rollback_cmd.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "snapshot": { "type": "object", "description": "Sealed shearwall.snapshot/v1 JSON object." },
                        "profile": { "type": "string", "description": "Built-in KB reference profile ID." },
                        "target_dir": { "type": "string", "description": "Offline target directory to probe." },
                        "regulation": { "type": "string", "description": "Optional regulation filter." },
                        "tier_profile": { "type": "string", "description": "Optional hardening profile override (l1..l4)." },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 250, "description": "Maximum number of actions to return (default: 20)." }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "query_knowledge_base",
                "description": "Search all 312 embedded hardening controls across 22 domains by free-text, compute tier, domain, regulation, severity, and workload tag.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": { "type": "string", "description": "Case-insensitive text search across IDs, titles, rationales, attack primitives, probes, regulations, and primary sources." },
                        "tier": { "type": "string", "description": "Compute tier filter (t0..t5)." },
                        "domain": { "type": "string", "description": "Control domain slug (e.g. mcu-hardware-root, linux-kernel-kspp, ai-agent-llm-mcp)." },
                        "regulation": { "type": "string", "description": "Regulation slug (e.g. eu-cra, nis2, iso27001, rand-sl)." },
                        "severity": { "type": "string", "description": "Severity filter (info, low, medium, high, critical)." },
                        "workload": { "type": "string", "description": "Workload tag slug (e.g. kubernetes, mcu_wifi_web_server, nvidia_gpu_cluster)." },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 250, "description": "Maximum controls to return (default: 50)." }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "explain_control",
                "description": "Inspect complete technical details for one control ID: rationale, adversary attack primitive, verify/rollback commands, conflict rules, regulatory clauses, and all linked primary papers/blogs/CVEs from sources.toml.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string", "description": "Control identifier (e.g. SW-MCU-001, SW-IOT-001, SW-KRN-001, SW-GPU-001)." }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "simulate_conflict",
                "description": "Simulate how the Conflict-DAG solver adapts one control (or an entire tier) under custom workloads, SRAM/Flash/ISR budgets, SSH anti-lockout, RDMA P2P, and irreversible hardware quorum constraints.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "control_id": { "type": "string", "description": "Optional specific control ID to inspect (omitted to summarize all adapted/gated controls)." },
                        "tier": { "type": "string", "description": "Compute tier (t0..t5, default: t2)." },
                        "profile": { "type": "string", "description": "Hardening intensity profile (l1..l4, default: l2-hardened)." },
                        "os": { "type": "string", "description": "Optional OS/RTOS family (freertos, zephyr, linux, macos, windows)." },
                        "arch": { "type": "string", "description": "Optional CPU architecture (xtensa, riscv32, armv8m, x86_64, aarch64)." },
                        "workloads": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Workload tag slugs (e.g. ['kubernetes', 'cilium_ebpf', 'bulkhead_ebpf_agent'])."
                        },
                        "sram_kib": { "type": "integer", "minimum": 1, "description": "Optional MCU SRAM budget in KiB." },
                        "flash_kib": { "type": "integer", "minimum": 1, "description": "Optional MCU Flash budget in KiB." },
                        "max_isr_latency_us": { "type": "integer", "minimum": 1, "description": "Optional hard real-time ISR latency ceiling in microseconds." },
                        "preserve_ssh_session": { "type": "boolean", "description": "Protect active SSH operator session (default: true)." },
                        "preserve_rdma_p2p": { "type": "boolean", "description": "Preserve GPUDirect RDMA / NVLink P2P throughput." },
                        "allow_irreversible_fuses": { "type": "boolean", "description": "Allow irreversible hardware fuses (default: false)." },
                        "has_human_quorum_seal": { "type": "boolean", "description": "Whether IntentSeal/v1 human quorum attestation is present (default: false)." }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "export_artifact",
                "description": "Compile any of SHEARWALL's 35 native hardening configs, suite policies, dual-audience reports, technical dossiers, attack-sim HTML/JSON, SARIF 2.1.0, OSCAL 1.1.2, evidence bundles, or temporal diff artifacts.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": { "type": "string", "description": "EmitTarget slug or alias (e.g. esp-sdkconfig, zephyr-prj-conf, lwip-opts-h, mbedtls-config-h, mcu-hardening-policy-h, sysctl-conf, sshd-config, systemd-drop-in, nftables-rules, ansible-playbook, k8s, terraform, redfish-slurm, suite, dashboard-html, dossier-html, agent-report, sarif, oscal, rtm-csv, llms-txt, evidence-bundle, diff-md)." },
                        "snapshot": { "type": "object", "description": "Optional sealed shearwall.snapshot/v1 JSON object." },
                        "profile": { "type": "string", "description": "Optional built-in KB profile ID." },
                        "target_dir": { "type": "string", "description": "Optional offline target directory." },
                        "baseline_snapshot": { "type": "object", "description": "Optional baseline snapshot required when target is a diff target (diff-md, diff-ansi, diff-json)." },
                        "baseline_profile": { "type": "string", "description": "Optional baseline profile ID for diff targets." },
                        "regulation": { "type": "string", "description": "Optional regulation filter." },
                        "tier_profile": { "type": "string", "description": "Optional hardening profile override (l1..l4)." },
                        "service_name": { "type": "string", "description": "Optional systemd unit name override for systemd-drop-in." },
                        "ansi_color": { "type": "boolean", "description": "Include ANSI color escapes in terminal targets (default: false for MCP JSON)." }
                    },
                    "required": ["target"],
                    "additionalProperties": false
                }
            },
            {
                "name": "verify_evidence",
                "description": "Independently re-verify a shearwall.evidence-bundle/v1 offline: validates BLAKE3+SHA-256 snapshot/verdicts/RTM digests, dual Merkle roots, optional Ed25519 verify_strict signature, KB corpus pin, and bit-exact offline verdict & regulatory coverage reproduction.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "bundle": { "type": "object", "description": "EvidenceBundleV1 JSON object." },
                        "pubkey_hex": { "type": "string", "description": "Optional 64-character hex Ed25519 verifying public key." },
                        "verify_corpus_pin": { "type": "boolean", "description": "Verify bundle.kb_corpus_blake3 against this binary's compiled KB digest (default: true)." },
                        "regulation": { "type": "string", "description": "Optional regulation scope used when the bundle was generated." },
                        "tier_profile": { "type": "string", "description": "Optional hardening profile override used when the bundle was generated." }
                    },
                    "required": ["bundle"],
                    "additionalProperties": false
                }
            },
            {
                "name": "emit_bridge_collector",
                "description": "Generate a strictly read-only, zero-install target bridge collector script or freestanding C99 MCU header ('sh', 'macos-sh', 'ps1', or 'mcu-c') emitting shearwall.bridge/v1 JSON.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string", "enum": ["sh", "posix-sh", "macos-sh", "macos", "ps1", "powershell", "mcu-c", "mcu-c99"], "description": "Target bridge collector format: 'sh' (POSIX /bin/sh), 'macos-sh' (macOS SIP/FileVault/ALF), 'ps1' (Windows PowerShell), or 'mcu-c' (freestanding C99 MCU header)." }
                    },
                    "required": ["kind"],
                    "additionalProperties": false
                }
            },
            {
                "name": "parse_bridge_payload",
                "description": "Ingest, privacy-redact, and cryptographically seal a shearwall.bridge/v1 (or shearwall.snapshot/v1) JSON payload and immediately return its sealed SystemSnapshot, posture score, and 55-regulation RegulatoryCoverageMatrix.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "payload": { "description": "JSON object or JSON string emitted by a zero-install bridge collector or shearwall-bridge." },
                        "regulation": { "type": "string", "description": "Optional regulation filter ('all' or comma-separated slugs)." },
                        "tier_profile": { "type": "string", "description": "Optional hardening profile override (l1..l4)." },
                        "redact": { "type": "boolean", "description": "Enable privacy redaction before sealing (default: true)." }
                    },
                    "required": ["payload"],
                    "additionalProperties": false
                }
            },
            {
                "name": "plan_dry_run",
                "description": "Compute a strictly non-destructive TransactionEngine dry-run unified diff for a playbook against a scoped directory, exposing exact file diffs, SSH anti-lockout canary flags, and irreversible human quorum requirements.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "snapshot": { "type": "object", "description": "Optional sealed shearwall.snapshot/v1 JSON object." },
                        "profile": { "type": "string", "description": "Optional built-in KB profile ID." },
                        "target_dir": { "type": "string", "description": "Optional offline target directory to probe." },
                        "root_dir": { "type": "string", "description": "Optional existing root directory to diff against (confined to workspace_dir when configured)." },
                        "regulation": { "type": "string", "description": "Optional regulation filter." },
                        "tier_profile": { "type": "string", "description": "Optional hardening profile override (l1..l4)." }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "list_profiles",
                "description": "List all 10 built-in Silicon-to-Supercluster T0..T5 reference target profiles with compute tier, OS/arch, hardware resource budgets, active workloads, and regulatory scope.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tier": { "type": "string", "description": "Optional compute tier filter (t0..t5)." }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "kb_stats",
                "description": "Return compile-time baked BLAKE3 and SHA-256 corpus digests and full statistics across all 312 controls, 22 domains, 247 primary sources, 14 exploit chains, 55/55 mapped regulations, conflict rules, quorum gates, and 10 profiles.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "simulate_attack_paths",
                "description": "Run the #![no_std] Exploit-Chain Kill Graph & Exact Minimum Control Cut solver against a snapshot, offline directory, built-in profile, or live host -> reachable multi-step compromise chains, exact minimum hitting-set cut, stepwise ROI risk-collapse curve, and METAMORPH verification targets.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "snapshot": { "type": "object", "description": "Optional sealed shearwall.snapshot/v1 JSON object." },
                        "profile": { "type": "string", "description": "Optional built-in KB reference profile ID." },
                        "target_dir": { "type": "string", "description": "Optional offline target directory to probe and simulate." },
                        "tier_profile": { "type": "string", "description": "Optional hardening profile override (l1..l4)." },
                        "strict_unverified": { "type": "boolean", "description": "Count ManualVerify controls as unmitigated (fail-closed, default: true)." },
                        "max_blast_radius": { "type": "integer", "minimum": 0, "maximum": 100, "description": "Optional maximum permitted operational blast radius for cut controls." },
                        "cut_budget": { "type": "integer", "minimum": 1, "maximum": 64, "description": "Optional maximum number of controls in the recommended cut." },
                        "boresight_kev_cves": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional CVE identifiers from offline BORESIGHT KEV feed to boost risk weights."
                        }
                    },
                    "additionalProperties": false
                }
            }
        ]
    })
}

/// Dispatches an MCP `tools/call` invocation synchronously and read-only.
pub fn call_tool(
    kb: &KnowledgeBase,
    workspace_dir: Option<&Path>,
    name: &str,
    args: &Value,
) -> ToolOutcome {
    let result = match name.trim() {
        "probe_snapshot" | "fingerprint_host" => tool_probe_snapshot(workspace_dir, args),
        "assess_snapshot" => tool_assess_snapshot(kb, workspace_dir, args),
        "evaluate_regulatory_coverage" | "regulatory_matrix" => {
            tool_evaluate_regulatory_coverage(kb, workspace_dir, args)
        }
        "synthesize_playbook" => tool_synthesize_playbook(kb, workspace_dir, args),
        "diff_snapshots" => tool_diff_snapshots(kb, workspace_dir, args),
        "next_hardening_actions" | "next_actions" => {
            tool_next_hardening_actions(kb, workspace_dir, args)
        }
        "query_knowledge_base" => tool_query_knowledge_base(kb, args),
        "explain_control" => tool_explain_control(kb, args),
        "simulate_conflict" => tool_simulate_conflict(kb, args),
        "export_artifact" => tool_export_artifact(kb, workspace_dir, args),
        "verify_evidence" => tool_verify_evidence(kb, args),
        "verify_receipt" => tool_verify_receipt(args),
        "emit_bridge_collector" => tool_emit_bridge_collector(args),
        "parse_bridge_payload" => tool_parse_bridge_payload(kb, args),
        "plan_dry_run" => tool_plan_dry_run(kb, workspace_dir, args),
        "list_profiles" => tool_list_profiles(kb, args),
        "kb_stats" => tool_kb_stats(kb),
        "simulate_attack_paths" | "attack_sim" => {
            tool_simulate_attack_paths(kb, workspace_dir, args)
        }
        other => return ToolOutcome::UnknownTool(other.to_string()),
    };

    match result {
        Ok(val) => ToolOutcome::Success(val),
        Err(msg) => ToolOutcome::ToolError(msg),
    }
}

fn tool_probe_snapshot(workspace_dir: Option<&Path>, args: &Value) -> Result<Value, String> {
    let target_dir = opt_str(args, "target_dir");
    let mode = opt_str(args, "mode").unwrap_or(if target_dir.is_some() {
        "offline"
    } else {
        "live"
    });
    let tier_override = match opt_str(args, "tier") {
        Some(t) => Some(ComputeTier::from_slug(t).map_err(|e| e.to_string())?),
        None => None,
    };
    let profile = match opt_str(args, "tier_profile") {
        Some(p) => HardeningProfile::from_slug(p).map_err(|e| e.to_string())?,
        None => HardeningProfile::L2Hardened,
    };
    let redact = opt_bool(args, "redact").unwrap_or(true);
    let provenance = ProductProvenance {
        product_name: opt_str(args, "product_name").map(str::to_string),
        product_version: opt_str(args, "product_version").map(str::to_string),
        firmware_digest: opt_str(args, "firmware_digest").map(str::to_string),
        sbom_sha256: opt_str(args, "sbom_sha256").map(str::to_string),
        vex_sha256: None,
        release_tag: None,
    };

    let snapshot = match mode {
        "offline" => {
            let raw_dir =
                target_dir.ok_or_else(|| String::from("mode='offline' requires 'target_dir'"))?;
            let safe_dir = resolve_safe_path(raw_dir, workspace_dir, true)?;
            let opts = OfflineProbeOptions {
                profile,
                tier_override,
                network_exposure: None,
                redaction: RedactionConfig {
                    enabled: redact,
                    salt: None,
                },
                provenance,
                parent_snapshot_blake3: None,
                captured_at_unix: None,
            };
            probe_target_dir(&safe_dir, &opts).map_err(|e| e.to_string())?
        }
        "live" => {
            let opts = LiveProbeOptions {
                profile,
                tier_override,
                network_exposure: None,
                redaction: RedactionConfig {
                    enabled: redact,
                    salt: None,
                },
                provenance,
                parent_snapshot_blake3: None,
                captured_at_unix: None,
                sysroot: None,
            };
            probe_live_host(&opts).map_err(|e| e.to_string())?
        }
        other => {
            return Err(format!(
                "invalid probe mode '{other}'; expected 'live' or 'offline'"
            ));
        }
    };

    serde_json::to_value(&snapshot).map_err(|e| format!("failed to serialize snapshot: {e}"))
}

fn tool_assess_snapshot(
    kb: &KnowledgeBase,
    workspace_dir: Option<&Path>,
    args: &Value,
) -> Result<Value, String> {
    let snapshot =
        resolve_snapshot_arg(kb, workspace_dir, args, "snapshot", "profile", "target_dir")?;
    let opts = parse_solver_options(args)?;
    let report = assess_snapshot(&snapshot, kb.controls(), &opts).map_err(|e| e.to_string())?;
    serde_json::to_value(&report).map_err(|e| format!("failed to serialize assessment: {e}"))
}

fn tool_evaluate_regulatory_coverage(
    kb: &KnowledgeBase,
    workspace_dir: Option<&Path>,
    args: &Value,
) -> Result<Value, String> {
    let snapshot =
        resolve_snapshot_arg(kb, workspace_dir, args, "snapshot", "profile", "target_dir")?;
    let opts = parse_solver_options(args)?;
    let report = assess_snapshot(&snapshot, kb.controls(), &opts).map_err(|e| e.to_string())?;

    let scope: BTreeSet<RegulationId> = if opts.regulation_filter.is_empty() {
        RegulationId::ALL.iter().copied().collect()
    } else {
        opts.regulation_filter.iter().copied().collect()
    };

    let mut covered = Vec::new();
    let mut partially_covered = Vec::new();
    let mut uncovered = Vec::new();
    let mut not_applicable = Vec::new();

    for (&reg, verdict) in &report.regulatory_coverage.verdicts {
        if !scope.contains(&reg) {
            continue;
        }
        let meta = reg.metadata();
        let entry = json!({
            "regulation_id": reg,
            "slug": meta.slug,
            "full_name": meta.full_name,
            "jurisdiction": meta.jurisdiction,
            "statutory": meta.statutory,
            "status": verdict.status,
            "applicable_clauses": verdict.applicable_clauses,
            "covered_clauses": verdict.covered_clauses,
            "compensated_clauses": verdict.compensated_clauses,
            "coverage_bps": verdict.coverage_bps,
            "coverage_pct": verdict.coverage_pct,
            "blocking_criticals": verdict.blocking_criticals,
            "missing_clauses": verdict.missing_clauses,
            "top_remediation_ids": verdict.top_remediation_ids,
            "rationale": verdict.rationale,
        });
        match verdict.status {
            CoverageStatus::Covered => covered.push(entry),
            CoverageStatus::PartiallyCovered => partially_covered.push(entry),
            CoverageStatus::Uncovered => uncovered.push(entry),
            CoverageStatus::NotApplicable => not_applicable.push(entry),
        }
    }

    Ok(json!({
        "target_label": snapshot.collector.target_label,
        "tier": report.tier,
        "profile": report.profile,
        "snapshot_blake3": report.snapshot_blake3,
        "overall_score_bps": report.overall_score_bps,
        "overall_score_pct": report.overall_score_pct,
        "grade": report.grade.as_str(),
        "summary": {
            "total_evaluated": covered.len() + partially_covered.len() + uncovered.len() + not_applicable.len(),
            "covered_count": covered.len(),
            "partially_covered_count": partially_covered.len(),
            "uncovered_count": uncovered.len(),
            "not_applicable_count": not_applicable.len(),
        },
        "covered": covered,
        "partially_covered": partially_covered,
        "uncovered": uncovered,
        "not_applicable": not_applicable,
    }))
}

fn tool_synthesize_playbook(
    kb: &KnowledgeBase,
    workspace_dir: Option<&Path>,
    args: &Value,
) -> Result<Value, String> {
    let opts = parse_solver_options(args)?;

    let playbook = if let Some(fp_val) = args.get("footprint") {
        let footprint: SystemFootprint = serde_json::from_value(fp_val.clone())
            .map_err(|e| format!("invalid 'footprint' object: {e}"))?;
        let facts = BTreeMap::new();
        solve_playbook(&footprint, &facts, kb.controls(), &opts).map_err(|e| e.to_string())?
    } else {
        let snapshot =
            resolve_snapshot_arg(kb, workspace_dir, args, "snapshot", "profile", "target_dir")?;
        solve_playbook(&snapshot.footprint, &snapshot.facts, kb.controls(), &opts)
            .map_err(|e| e.to_string())?
    };

    serde_json::to_value(&playbook).map_err(|e| format!("failed to serialize playbook: {e}"))
}

fn tool_diff_snapshots(
    kb: &KnowledgeBase,
    workspace_dir: Option<&Path>,
    args: &Value,
) -> Result<Value, String> {
    let old_snap = resolve_snapshot_arg(
        kb,
        workspace_dir,
        args,
        "old_snapshot",
        "old_profile",
        "old_target_dir",
    )?;
    let new_snap = resolve_snapshot_arg(
        kb,
        workspace_dir,
        args,
        "new_snapshot",
        "new_profile",
        "new_target_dir",
    )?;
    let opts = parse_solver_options(args)?;
    let diff =
        diff_snapshots(&old_snap, &new_snap, kb.controls(), &opts).map_err(|e| e.to_string())?;

    let newly_covered_regulations: Vec<RegulationId> = diff
        .regulatory_deltas
        .values()
        .filter(|d| {
            d.status_before != CoverageStatus::Covered && d.status_after == CoverageStatus::Covered
        })
        .map(|d| d.regulation)
        .collect();

    Ok(json!({
        "diff": diff,
        "newly_covered_regulations": newly_covered_regulations,
    }))
}

fn tool_next_hardening_actions(
    kb: &KnowledgeBase,
    workspace_dir: Option<&Path>,
    args: &Value,
) -> Result<Value, String> {
    let snapshot =
        resolve_snapshot_arg(kb, workspace_dir, args, "snapshot", "profile", "target_dir")?;
    let opts = parse_solver_options(args)?;
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|v| v.clamp(1, 250) as usize)
        .unwrap_or(20);

    let report = assess_snapshot(&snapshot, kb.controls(), &opts).map_err(|e| e.to_string())?;
    let actions: Vec<Value> = report
        .remediation_queue
        .iter()
        .take(limit)
        .map(|act| {
            let meta = kb.control_metadata(&act.control_id);
            let ctrl = kb.control_by_id(&act.control_id);
            json!({
                "priority_rank": act.priority_rank,
                "control_id": act.control_id,
                "title": act.title,
                "domain": act.domain,
                "severity": act.severity,
                "blast_radius": act.blast_radius.score(),
                "blast_radius_level": act.blast_radius.level(),
                "effort_score": act.effort_score,
                "risk_reduction": act.risk_reduction,
                "priority_score": act.priority_score,
                "phase": act.phase,
                "quorum_gate": act.quorum_gate,
                "anti_lockout": meta.is_some_and(|m| m.anti_lockout),
                "requires_quorum": meta.is_some_and(|m| m.requires_quorum),
                "reversible": ctrl.is_none_or(|c| c.reversible),
                "reboot_required": ctrl.is_some_and(|c| c.reboot_required),
                "verdict": act.verdict,
                "expected_state": act.expected_state,
                "quick_fix_summary": act.quick_fix_summary,
                "verify_cmd": meta.map(|m| m.verify_cmd.as_str()).unwrap_or(""),
                "rollback_cmd": meta
                    .map(|m| m.rollback_cmd.as_str())
                    .or_else(|| ctrl.map(|c| c.rollback_note.as_str()))
                    .unwrap_or(""),
                "regulations_impacted": act.regulations_impacted,
            })
        })
        .collect();

    Ok(json!({
        "target_label": snapshot.collector.target_label,
        "tier": report.tier,
        "profile": report.profile,
        "overall_score_bps": report.overall_score_bps,
        "overall_score_pct": report.overall_score_pct,
        "grade": report.grade.as_str(),
        "total_pending_actions": report.remediation_queue.len(),
        "returned_actions": actions.len(),
        "actions": actions,
    }))
}

fn tool_query_knowledge_base(kb: &KnowledgeBase, args: &Value) -> Result<Value, String> {
    let mut query = SearchQuery::new();
    if let Some(text) = opt_str(args, "text") {
        query = query.with_text(text);
    }
    if let Some(tier_s) = opt_str(args, "tier") {
        query = query.with_tier(ComputeTier::from_slug(tier_s).map_err(|e| e.to_string())?);
    }
    if let Some(dom_s) = opt_str(args, "domain") {
        query = query.with_domain(ControlDomain::from_slug(dom_s).map_err(|e| e.to_string())?);
    }
    if let Some(reg_s) = opt_str(args, "regulation") {
        query = query.with_regulation(RegulationId::from_slug(reg_s).map_err(|e| e.to_string())?);
    }
    if let Some(sev_s) = opt_str(args, "severity") {
        query = query.with_severity(Severity::from_slug(sev_s).map_err(|e| e.to_string())?);
    }
    if let Some(wl_s) = opt_str(args, "workload") {
        query = query.with_workload(WorkloadTag::from_slug(wl_s).map_err(|e| e.to_string())?);
    }

    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|v| v.clamp(1, 250) as usize)
        .unwrap_or(50);

    let matches = kb.search(&query);
    let results: Vec<Value> = matches
        .iter()
        .take(limit)
        .map(|c| {
            let regs: Vec<&str> = c.regulations.iter().map(|r| r.regulation.slug()).collect();
            json!({
                "id": c.id,
                "title": c.title,
                "domain": c.domain.slug(),
                "severity": c.severity,
                "blast_radius": c.blast_radius.score(),
                "compute_tiers": c.compute_tiers,
                "min_profile": c.min_profile,
                "reversible": c.reversible,
                "quorum_gate": c.quorum_gate,
                "kev_priority": c.kev_priority,
                "regulations": regs,
                "expected_state": c.expected_state,
            })
        })
        .collect();

    Ok(json!({
        "total_matches": matches.len(),
        "returned": results.len(),
        "controls": results,
    }))
}

fn tool_explain_control(kb: &KnowledgeBase, args: &Value) -> Result<Value, String> {
    let id = opt_str(args, "id").ok_or_else(|| String::from("missing required argument 'id'"))?;
    let ctrl = kb
        .control_by_id(id)
        .or_else(|| kb.control_by_id(&format!("SW-{id}")))
        .ok_or_else(|| format!("control '{id}' not found in knowledge base"))?;
    let meta = kb.control_metadata(&ctrl.id);

    let sources: Vec<Value> = kb
        .sources_for_control(ctrl)
        .into_iter()
        .map(|s| {
            let smeta = kb.source_metadata(&s.id);
            json!({
                "id": s.id,
                "kind": s.kind,
                "title": s.title,
                "authors_or_org": s.authors_or_org,
                "year": s.year,
                "url": s.url,
                "cve": s.cve,
                "venue": smeta.map(|m| m.venue.as_str()),
                "summary": smeta.map(|m| m.summary.as_str()),
            })
        })
        .collect();

    Ok(json!({
        "control": ctrl,
        "metadata": meta,
        "primary_sources": sources,
    }))
}

fn tool_simulate_conflict(kb: &KnowledgeBase, args: &Value) -> Result<Value, String> {
    let tier = match opt_str(args, "tier") {
        Some(t) => ComputeTier::from_slug(t).map_err(|e| e.to_string())?,
        None => ComputeTier::T2WorkstationServer,
    };
    let profile = match opt_str(args, "profile") {
        Some(p) => HardeningProfile::from_slug(p).map_err(|e| e.to_string())?,
        None => HardeningProfile::L2Hardened,
    };
    let os = opt_str(args, "os")
        .map(OsKind::from_slug)
        .unwrap_or(match tier {
            ComputeTier::T0BareMetalMcu => OsKind::FreeRtos,
            _ => OsKind::Linux,
        });
    let arch = opt_str(args, "arch")
        .map(Architecture::from_slug)
        .unwrap_or(match tier {
            ComputeTier::T0BareMetalMcu => Architecture::Xtensa,
            _ => Architecture::X86_64,
        });

    let mut footprint = SystemFootprint::new(tier, profile, os, arch);
    footprint.network_exposure = if profile == HardeningProfile::L4Airgapped {
        NetworkExposure::Airgapped
    } else if tier == ComputeTier::T0BareMetalMcu {
        NetworkExposure::WifiLan
    } else {
        NetworkExposure::InternalOnly
    };

    if let Some(arr) = args.get("workloads").and_then(Value::as_array) {
        for item in arr {
            let Some(wl_s) = item.as_str() else {
                return Err(String::from("all entries in 'workloads' must be strings"));
            };
            let tag = WorkloadTag::from_slug(wl_s).map_err(|e| e.to_string())?;
            footprint.workloads.insert(tag);
        }
    }

    footprint.resource_budget = ResourceBudget {
        flash_kib: opt_u32(args, "flash_kib"),
        sram_kib: opt_u32(args, "sram_kib"),
        max_boot_latency_ms: None,
        max_isr_latency_us: opt_u32(args, "max_isr_latency_us"),
        max_latency_overhead_pct: if tier == ComputeTier::T5FrontierSupercluster {
            Some(5)
        } else {
            None
        },
    };
    footprint.constraints = SafetyConstraints {
        allow_irreversible_fuses: opt_bool(args, "allow_irreversible_fuses").unwrap_or(false),
        allow_reboot: true,
        preserve_ssh_session: opt_bool(args, "preserve_ssh_session").unwrap_or(true),
        preserve_rdma_p2p: opt_bool(args, "preserve_rdma_p2p").unwrap_or(
            footprint.has_any_workload(&[
                WorkloadTag::GpudirectRdma,
                WorkloadTag::InfiniBandRdma,
                WorkloadTag::RoceV2,
            ]),
        ),
        active_ssh_cidr: None,
        has_human_quorum_seal: opt_bool(args, "has_human_quorum_seal").unwrap_or(false),
    };

    let facts = BTreeMap::new();
    let playbook = solve_playbook(&footprint, &facts, kb.controls(), &SolverOptions::default())
        .map_err(|e| e.to_string())?;

    if let Some(target_id) = opt_str(args, "control_id") {
        let ctrl = kb
            .control_by_id(target_id)
            .or_else(|| kb.control_by_id(&format!("SW-{target_id}")))
            .ok_or_else(|| format!("control '{target_id}' not found"))?;
        let step = playbook
            .steps
            .iter()
            .find(|s| s.control_id.eq_ignore_ascii_case(&ctrl.id));
        let justification = playbook
            .justifications
            .iter()
            .find(|j| j.control_id.eq_ignore_ascii_case(&ctrl.id));
        let promoted_controls: Vec<&str> = playbook
            .steps
            .iter()
            .filter(|s| s.promoted_by.iter().any(|p| p == &ctrl.id))
            .map(|s| s.control_id.as_str())
            .collect();

        return Ok(json!({
            "control_id": ctrl.id,
            "title": ctrl.title,
            "footprint_tier": footprint.tier,
            "footprint_profile": footprint.profile,
            "active_in_playbook": step.is_some(),
            "step": step,
            "justification": justification,
            "auto_promoted_compensating_controls": promoted_controls,
            "ssh_canary_required": playbook.ssh_canary_required,
        }));
    }

    let adapted_steps: Vec<Value> = playbook
        .steps
        .iter()
        .filter(|s| s.adapted_target.is_some() || !s.promoted_by.is_empty())
        .map(|s| {
            let just = playbook
                .justifications
                .iter()
                .find(|j| j.control_id == s.control_id);
            json!({
                "control_id": s.control_id,
                "title": s.title,
                "disposition": s.disposition,
                "quorum_gate": s.quorum_gate,
                "adapted_target": s.adapted_target,
                "promoted_by": s.promoted_by,
                "justification": just,
            })
        })
        .collect();

    Ok(json!({
        "tier": playbook.tier,
        "profile": playbook.profile,
        "total_active_steps": playbook.steps.len(),
        "not_applicable_count": playbook.not_applicable_ids.len(),
        "gated_quorum_ids": playbook.gated_quorum_ids,
        "ssh_canary_required": playbook.ssh_canary_required,
        "cumulative_blast_radius": playbook.cumulative_blast_radius,
        "max_blast_radius": playbook.max_blast_radius.score(),
        "adapted_or_promoted_steps": adapted_steps,
    }))
}

fn tool_export_artifact(
    kb: &KnowledgeBase,
    workspace_dir: Option<&Path>,
    args: &Value,
) -> Result<Value, String> {
    let target_str = opt_str(args, "target")
        .ok_or_else(|| String::from("missing required argument 'target'"))?;
    let target = EmitTarget::from_slug(target_str).map_err(|e| e.to_string())?;
    let snapshot =
        resolve_snapshot_arg(kb, workspace_dir, args, "snapshot", "profile", "target_dir")?;
    let opts = parse_solver_options(args)?;
    let assessment = assess_snapshot(&snapshot, kb.controls(), &opts).map_err(|e| e.to_string())?;

    let is_diff_target = matches!(
        target,
        EmitTarget::DiffMarkdown | EmitTarget::DiffAnsi | EmitTarget::DiffJson
    );
    let maybe_diff = if is_diff_target
        || args.get("baseline_snapshot").is_some()
        || args.get("baseline_profile").is_some()
    {
        let baseline = resolve_snapshot_arg(
            kb,
            workspace_dir,
            args,
            "baseline_snapshot",
            "baseline_profile",
            "baseline_target_dir",
        )?;
        Some(
            diff_snapshots(&baseline, &snapshot, kb.controls(), &opts)
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };

    let needs_bundle = matches!(
        target,
        EmitTarget::DossierHtml | EmitTarget::EvidenceBundleJson
    );
    let maybe_bundle = if needs_bundle {
        Some(
            build_evidence_bundle(kb.corpus_blake3(), snapshot.clone(), &assessment)
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };

    let needs_attack_sim = matches!(
        target,
        EmitTarget::AttackSimHtml
            | EmitTarget::AttackSimJson
            | EmitTarget::DashboardHtml
            | EmitTarget::DossierHtml
    );
    let maybe_sim = if needs_attack_sim {
        Some(simulate_attack_paths(
            &assessment,
            kb.controls(),
            kb.attack_chains(),
            &AttackSimOptions::default(),
        ))
    } else {
        None
    };

    let mut ctx = EmitContext::new(&snapshot, &assessment, kb.controls())
        .with_kb_corpus_blake3(kb.corpus_blake3())
        .with_ansi_color(opt_bool(args, "ansi_color").unwrap_or(false));
    if let Some(svc) = opt_str(args, "service_name") {
        ctx = ctx.with_service_name(svc);
    }
    if let Some(ref diff) = maybe_diff {
        ctx = ctx.with_diff(diff);
    }
    if let Some(ref bundle) = maybe_bundle {
        ctx = ctx.with_evidence_bundle(bundle);
    }
    if let Some(ref sim) = maybe_sim {
        ctx = ctx.with_attack_sim(sim);
    }

    let artifact = emit_artifact(target, &ctx).map_err(|e| e.to_string())?;
    serde_json::to_value(&artifact).map_err(|e| format!("failed to serialize artifact: {e}"))
}

fn tool_verify_evidence(kb: &KnowledgeBase, args: &Value) -> Result<Value, String> {
    let bundle_val = args
        .get("bundle")
        .ok_or_else(|| String::from("missing required argument 'bundle'"))?;
    let bundle: EvidenceBundleV1 = serde_json::from_value(bundle_val.clone())
        .map_err(|e| format!("invalid EvidenceBundleV1 JSON: {e}"))?;

    let verify_corpus = opt_bool(args, "verify_corpus_pin").unwrap_or(true);
    let expected_corpus = if verify_corpus {
        Some(kb.corpus_blake3())
    } else {
        None
    };
    let vk = match opt_str(args, "pubkey_hex") {
        Some(hex_str) => Some(verifying_key_from_hex(hex_str).map_err(|e| e.to_string())?),
        None => None,
    };
    let opts = parse_solver_options(args)?;

    let verification = EvidenceVerifier::verify_evidence_offline(
        &bundle,
        kb.controls(),
        expected_corpus,
        vk.as_ref(),
        &opts,
    )
    .map_err(|e| e.to_string())?;

    serde_json::to_value(&verification)
        .map_err(|e| format!("failed to serialize verification report: {e}"))
}

fn tool_verify_receipt(args: &Value) -> Result<Value, String> {
    let receipt_val = args
        .get("receipt")
        .ok_or_else(|| String::from("missing required argument 'receipt'"))?;
    let receipt: SignedReceipt = serde_json::from_value(receipt_val.clone())
        .map_err(|e| format!("invalid SignedReceipt JSON: {e}"))?;
    let vk = match opt_str(args, "pubkey_hex") {
        Some(hex_str) => Some(verifying_key_from_hex(hex_str).map_err(|e| e.to_string())?),
        None => None,
    };

    TransactionEngine::verify_receipt(&receipt, vk.as_ref()).map_err(|e| e.to_string())?;
    Ok(json!({
        "valid": true,
        "txn_id": receipt.txn_id,
        "playbook_blake3": receipt.playbook_blake3,
        "signer_public_key_hex": receipt.signer_public_key_hex,
        "applied_controls_count": receipt.applied_control_ids.len(),
        "file_records_count": receipt.file_records.len(),
    }))
}

fn tool_emit_bridge_collector(args: &Value) -> Result<Value, String> {
    let kind_s = opt_str(args, "kind").ok_or_else(|| {
        String::from("missing required argument 'kind' ('sh', 'ps1', or 'mcu-c')")
    })?;
    let (kind, filename, media_type) = match kind_s.to_ascii_lowercase().as_str() {
        "sh" | "posix-sh" | "posix_sh" => (
            BridgeCollectorKind::PosixSh,
            "shearwall-collect.sh",
            "text/x-shellscript",
        ),
        "macos-sh" | "macos_sh" | "macos" | "darwin" => (
            BridgeCollectorKind::MacOsSh,
            "shearwall-collect-macos.sh",
            "text/x-shellscript",
        ),
        "ps1" | "powershell" => (
            BridgeCollectorKind::PowerShell,
            "shearwall-collect.ps1",
            "text/plain",
        ),
        "mcu-c" | "mcu-c99" | "mcu_c" | "c99" | "c" => (
            BridgeCollectorKind::McuC99Header,
            "shearwall_mcu_probe.h",
            "text/x-c",
        ),
        other => {
            return Err(format!(
                "unknown collector kind '{other}'; expected 'sh', 'macos-sh', 'ps1', or 'mcu-c'"
            ));
        }
    };
    let script = emit_bridge_collector(kind);
    Ok(json!({
        "kind": kind,
        "filename": filename,
        "media_type": media_type,
        "bytes": script.len(),
        "content": script,
    }))
}

fn tool_parse_bridge_payload(kb: &KnowledgeBase, args: &Value) -> Result<Value, String> {
    let payload_val = args
        .get("payload")
        .ok_or_else(|| String::from("missing required argument 'payload'"))?;
    let raw_json = match payload_val {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other)
            .map_err(|e| format!("failed to serialize bridge payload: {e}"))?,
    };

    let opts = parse_solver_options(args)?;
    let parse_opts = BridgeParseOptions {
        default_profile: opts
            .profile_override
            .unwrap_or(HardeningProfile::L2Hardened),
        redaction: RedactionConfig {
            enabled: opt_bool(args, "redact").unwrap_or(true),
            salt: None,
        },
        provenance: ProductProvenance::default(),
        parent_snapshot_blake3: None,
    };

    let snapshot =
        parse_bridge_payload_with_options(&raw_json, &parse_opts).map_err(|e| e.to_string())?;
    let assessment = assess_snapshot(&snapshot, kb.controls(), &opts).map_err(|e| e.to_string())?;

    Ok(json!({
        "snapshot": snapshot,
        "overall_score_bps": assessment.overall_score_bps,
        "overall_score_pct": assessment.overall_score_pct,
        "grade": assessment.grade.as_str(),
        "regulatory_coverage": assessment.regulatory_coverage,
        "top_remediation_actions": assessment.remediation_queue.into_iter().take(10).collect::<Vec<_>>(),
    }))
}

fn tool_plan_dry_run(
    kb: &KnowledgeBase,
    workspace_dir: Option<&Path>,
    args: &Value,
) -> Result<Value, String> {
    let snapshot =
        resolve_snapshot_arg(kb, workspace_dir, args, "snapshot", "profile", "target_dir")?;
    let opts = parse_solver_options(args)?;
    let playbook = solve_playbook(&snapshot.footprint, &snapshot.facts, kb.controls(), &opts)
        .map_err(|e| e.to_string())?;

    let root_dir = match opt_str(args, "root_dir") {
        Some(raw) => resolve_safe_path(raw, workspace_dir, true)?,
        None => match workspace_dir {
            Some(ws) => ws.to_path_buf(),
            None => std::env::temp_dir(),
        },
    };

    let diff = TransactionEngine::plan_dry_run(&playbook, &root_dir).map_err(|e| e.to_string())?;
    serde_json::to_value(&diff).map_err(|e| format!("failed to serialize dry-run diff: {e}"))
}

fn tool_list_profiles(kb: &KnowledgeBase, args: &Value) -> Result<Value, String> {
    let tier_filter = match opt_str(args, "tier") {
        Some(t) => Some(ComputeTier::from_slug(t).map_err(|e| e.to_string())?),
        None => None,
    };

    let profiles: Vec<Value> = kb
        .profiles()
        .iter()
        .filter(|p| tier_filter.is_none_or(|t| p.tier == t))
        .map(|p| {
            json!({
                "id": p.id,
                "title": p.title,
                "tier": p.tier,
                "profile": p.profile,
                "os": p.os,
                "arch": p.arch,
                "mcu_family": p.mcu_family,
                "flash_kib": p.flash_kib,
                "sram_kib": p.sram_kib,
                "max_isr_latency_us": p.max_isr_latency_us,
                "description": p.description,
                "workloads": p.workloads,
                "regulations": p.regulations,
                "sample_facts_count": p.sample_facts.len(),
            })
        })
        .collect();

    Ok(json!({
        "total_profiles": profiles.len(),
        "profiles": profiles,
    }))
}

fn tool_kb_stats(kb: &KnowledgeBase) -> Result<Value, String> {
    let stats = kb.stats();
    serde_json::to_value(&stats).map_err(|e| format!("failed to serialize kb stats: {e}"))
}

fn tool_simulate_attack_paths(
    kb: &KnowledgeBase,
    workspace_dir: Option<&Path>,
    args: &Value,
) -> Result<Value, String> {
    let snapshot =
        resolve_snapshot_arg(kb, workspace_dir, args, "snapshot", "profile", "target_dir")?;
    let solver_opts = parse_solver_options(args)?;
    let report =
        assess_snapshot(&snapshot, kb.controls(), &solver_opts).map_err(|e| e.to_string())?;

    let mut kev_set = BTreeSet::new();
    if let Some(arr) = args.get("boresight_kev_cves").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                let clean = s.trim().to_ascii_uppercase();
                if !clean.is_empty() {
                    kev_set.insert(clean);
                }
            }
        }
    }

    let sim_opts = AttackSimOptions {
        strict_unverified: opt_bool(args, "strict_unverified").unwrap_or(true),
        max_blast_radius: opt_u32(args, "max_blast_radius")
            .map(|v| BlastRadius::new(v.min(100) as u8)),
        cut_budget: opt_u32(args, "cut_budget").map(|v| v as usize),
        boresight_kev_cves: kev_set,
    };

    let sim = simulate_attack_paths(&report, kb.controls(), kb.attack_chains(), &sim_opts);
    let metamorph_targets = build_metamorph_targets(&sim);

    Ok(json!({
        "attack_sim": sim,
        "metamorph_targets": metamorph_targets,
    }))
}

fn resolve_snapshot_arg(
    kb: &KnowledgeBase,
    workspace_dir: Option<&Path>,
    args: &Value,
    snap_key: &str,
    profile_key: &str,
    dir_key: &str,
) -> Result<SystemSnapshot, String> {
    if let Some(snap_val) = args.get(snap_key) {
        let snap: SystemSnapshot = serde_json::from_value(snap_val.clone())
            .map_err(|e| format!("invalid '{snap_key}' SystemSnapshot JSON: {e}"))?;
        snap.verify_integrity()
            .map_err(|e| format!("snapshot integrity verification failed: {e}"))?;
        return Ok(snap);
    }

    if let Some(profile_id) = opt_str(args, profile_key) {
        let profile = kb
            .profile_by_id(profile_id)
            .ok_or_else(|| format!("unknown built-in profile '{profile_id}'"))?;
        return profile
            .try_to_sample_snapshot()
            .map_err(|e| format!("failed to build snapshot for profile '{profile_id}': {e}"));
    }

    if let Some(dir_raw) = opt_str(args, dir_key) {
        let safe_dir = resolve_safe_path(dir_raw, workspace_dir, true)?;
        let mut opts = OfflineProbeOptions::default();
        if let Some(p) = opt_str(args, "tier_profile") {
            opts.profile = HardeningProfile::from_slug(p).map_err(|e| e.to_string())?;
        }
        return probe_target_dir(&safe_dir, &opts).map_err(|e| e.to_string());
    }

    if snap_key == "snapshot" {
        let mut opts = LiveProbeOptions::default();
        if let Some(p) = opt_str(args, "tier_profile") {
            opts.profile = HardeningProfile::from_slug(p).map_err(|e| e.to_string())?;
        }
        return probe_live_host(&opts).map_err(|e| e.to_string());
    }

    Err(format!(
        "supply one of '{snap_key}', '{profile_key}', or '{dir_key}'"
    ))
}

fn parse_solver_options(args: &Value) -> Result<SolverOptions, String> {
    let profile_override = match opt_str(args, "tier_profile") {
        Some(p) => Some(HardeningProfile::from_slug(p).map_err(|e| e.to_string())?),
        None => None,
    };
    let regulation_filter = match opt_str(args, "regulation") {
        Some(r) if !r.eq_ignore_ascii_case("all") && r != "*" => {
            parse_regulation_filter(r).map_err(|e| e.to_string())?
        }
        _ => Vec::new(),
    };
    Ok(SolverOptions {
        profile_override,
        regulation_filter,
        include_builtin_conflict_rules: true,
        fail_on_missing_dependency: false,
    })
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn opt_bool(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(Value::as_bool)
}

fn opt_u32(args: &Value, key: &str) -> Option<u32> {
    args.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
}
