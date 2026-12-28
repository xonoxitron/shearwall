#![forbid(unsafe_code)]
//! `shearwall`: Silicon-to-Supercluster dynamic hardening engine, read-only probe,
//! global 55-regulation coverage oracle, 35-target artifact compiler, atomic anti-lockout
//! transaction engine, offline Merkle evidence verifier, and stdio MCP `2025-11-25` / `2025-06-18` server.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use serde_json::{json, Value};
use shearwall_cli::attack_sim::{run_attack_sim, AttackSimCliParams, ReachableFailThreshold};
use shearwall_cli::bench::run_bench;
use shearwall_cli::bridge::{
    execute_bridge_with_gates, render_bridge_ansi, render_bridge_json, render_collector,
    BridgeOptions, BridgeSource, BridgeSummaryFormat, BRIDGE_EXIT_CRITICAL_OR_CHAIN,
    BRIDGE_EXIT_OK,
};
use shearwall_cli::demo::run_demo;
use shearwall_cli::doctor::run_doctor;
use shearwall_cli::init::{run_init, InitParams};
use shearwall_cli::style::{
    amber_bold, format_bps, green_bold, heading, muted, red_bold, short_hex, should_use_color,
};
use shearwall_cli::{
    build_solver_options, generate_ephemeral_signing_key, load_or_probe_snapshot,
    load_signing_key_file, load_trusted_quorum_keys_file, read_text_or_stdin, write_text_file,
    SnapshotLoadArgs,
};
use shearwall_core::{
    assess_snapshot, build_evidence_bundle, diff_snapshots, parse_regulation_filter,
    simulate_attack_paths, solve_playbook, AttackSimOptions, ComputeTier, ControlDisposition,
    ControlDomain, EvidenceBundleV1, HardeningProfile, ProductProvenance, RegulationId, Severity,
    SourceKind, SystemSnapshot, WorkloadTag,
};
use shearwall_emit::{emit_artifact, EmitContext, EmitTarget};
use shearwall_kb::{KnowledgeBase, SearchQuery};
use shearwall_mcp::{McpConfig, McpServer, MAX_ALLOWED_FRAME_BYTES};
use shearwall_txn::{
    verifying_key_from_hex, CommitOptions, EvidenceVerifier, IntentSeal, SignedReceipt,
    SshCanaryConfig, TransactionEngine,
};

#[derive(Debug, Parser)]
#[command(
    name = "shearwall",
    version,
    about = "SHEARWALL: Silicon-to-Supercluster Dynamic Hardening Engine, Exploit-Chain Kill Graph, Target Bridge & 55-Regulation Oracle",
    long_about = "100% offline, deterministic Pure-Rust (#![forbid(unsafe_code)]) hardening solver spanning Tier 0 bare-metal MCUs to Tier 5 frontier AI GPU superclusters with a #![no_std] Conflict-Resolving DAG, #![no_std] Exploit-Chain Kill Graph & Exact Minimum Control Cut, 312-control / 22-domain / 55-regulation Knowledge Base, 35 native emitters, atomic anti-lockout rollback, offline Merkle evidence verification, and stdio MCP 2025-11-25 / 2025-06-18 server."
)]
struct Cli {
    /// Emit machine-readable JSON output across any subcommand.
    #[arg(long, global = true)]
    json: bool,

    /// Disable ANSI terminal color output.
    #[arg(long, global = true)]
    no_color: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Args, Clone, Default)]
struct TargetInputArgs {
    /// Probe the live local host read-only.
    #[arg(long)]
    live: bool,

    /// Load a previously captured sealed shearwall.snapshot/v1 JSON file (or '-' for stdin).
    #[arg(long, value_name = "FILE|-")]
    snapshot: Option<PathBuf>,

    /// Inspect an offline target firmware, config, container, IaC, or BMC directory.
    #[arg(long, value_name = "DIR")]
    target_dir: Option<PathBuf>,

    /// Use a built-in SHEARWALL reference target profile ID (e.g. t0_esp32s3_wifi_web).
    #[arg(long, value_name = "PROFILE_ID")]
    profile: Option<String>,

    /// Optional explicit compute tier override ('t0'..'t5').
    #[arg(long, value_name = "TIER")]
    tier: Option<String>,

    /// Hardening intensity profile ('l1-baseline', 'l2-hardened', 'l3-paranoid', 'l4-airgapped').
    #[arg(long, value_name = "L1..L4")]
    tier_profile: Option<String>,

    /// Disable automatic privacy redaction (isolated local audits only).
    #[arg(long)]
    no_redact: bool,
}

#[derive(Debug, Args, Clone, Default)]
struct ProvenanceArgs {
    /// Product or target system name stamped into snapshots and dossiers.
    #[arg(long, value_name = "NAME")]
    product_name: Option<String>,

    /// Product or firmware version string.
    #[arg(long, value_name = "VER")]
    product_version: Option<String>,

    /// Cryptographic digest of the target firmware or container image.
    #[arg(long, value_name = "DIGEST")]
    firmware_digest: Option<String>,

    /// SHA-256 digest of the CycloneDX/SPDX SBOM artifact.
    #[arg(long, value_name = "SHA256")]
    sbom_sha256: Option<String>,

    /// SHA-256 digest of the OpenVEX/CSAF document.
    #[arg(long, value_name = "SHA256")]
    vex_sha256: Option<String>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Capture a read-only, privacy-redacted BLAKE3+SHA-256 shearwall.snapshot/v1.
    Probe {
        #[command(flatten)]
        target: TargetInputArgs,
        #[command(flatten)]
        provenance: ProvenanceArgs,
        /// Optional prior snapshot BLAKE3 digest forming a posture timeline chain.
        #[arg(long, value_name = "BLAKE3")]
        parent_snapshot: Option<String>,
        /// Write the sealed snapshot JSON to this file.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },

    /// Assess posture score (A+..F), domain breakdown, Clause RTM, and 55-regulation coverage.
    #[command(visible_alias = "audit")]
    Assess {
        #[command(flatten)]
        target: TargetInputArgs,
        #[command(flatten)]
        provenance: ProvenanceArgs,
        /// Regulatory scope ('all' or comma-separated slugs such as 'eu-cra,en-18031,nis2').
        #[arg(long, default_value = "all", value_name = "SLUG|all")]
        regulation: String,
        /// Export standalone zero-JS HTML+SVG dashboard to path.
        #[arg(long, value_name = "FILE")]
        html: Option<PathBuf>,
        /// Export archival print-ready Technical Assurance Dossier HTML to path.
        #[arg(long, value_name = "FILE")]
        dossier_html: Option<PathBuf>,
        /// Export OASIS SARIF 2.1.0 report to path.
        #[arg(long, value_name = "FILE")]
        sarif: Option<PathBuf>,
        /// Export NIST OSCAL 1.1.2 Assessment Results JSON to path.
        #[arg(long, value_name = "FILE")]
        oscal: Option<PathBuf>,
        /// Export AI-Agent continuous-hardening report JSON to path.
        #[arg(long, value_name = "FILE")]
        agent_json: Option<PathBuf>,
        /// Export Clause-Level RTM RFC 4180 CSV to path.
        #[arg(long, value_name = "FILE")]
        rtm_csv: Option<PathBuf>,
        /// Export Clause-Level RTM JSON to path.
        #[arg(long, value_name = "FILE")]
        rtm_json: Option<PathBuf>,
        /// Export tamper-evident Merkle EvidenceBundleV1 JSON to path.
        #[arg(long, value_name = "FILE")]
        evidence_out: Option<PathBuf>,
        /// Fail with non-zero exit code if overall posture score percentage is below threshold.
        #[arg(long, value_name = "0..100")]
        fail_under: Option<u8>,
        /// Optional filter restricting assessment output to one or more comma-separated control IDs (P1-7).
        #[arg(long, value_name = "CONTROL_ID[,ID2...]")]
        control: Option<String>,
    },

    /// Simulate real-world multi-step exploit chains & compute the Exact Minimum Control Cut (ROI).
    #[command(visible_alias = "kill-graph")]
    AttackSim {
        #[command(flatten)]
        target: TargetInputArgs,
        #[command(flatten)]
        provenance: ProvenanceArgs,
        /// Treat ONLY Fail/Partial verdicts as open hops (default fail-closed treats ManualVerify as open).
        #[arg(long)]
        confirmed_only: bool,
        /// Maximum permitted operational blast radius (`0..=100`) for candidate minimum-cut controls.
        #[arg(long, value_name = "0..100")]
        max_blast_radius: Option<u8>,
        /// Hard ceiling on the number of controls recommended in the cut.
        #[arg(long, value_name = "N")]
        cut_budget: Option<usize>,
        /// Import offline BORESIGHT KEV CVE list (JSON/text) to boost risk weights on active KEVs.
        #[arg(long, value_name = "FILE")]
        boresight_kev: Option<PathBuf>,
        /// Export standalone zero-JS inline-SVG Kill-Graph & ROI HTML report to file.
        #[arg(long, value_name = "FILE")]
        out_html: Option<PathBuf>,
        /// Export reachable chains as METAMORPH PoV verification targets JSON.
        #[arg(long, value_name = "FILE")]
        export_metamorph_targets: Option<PathBuf>,
        /// Fail with exit code 4 if any exploit chain at or above this severity is reachable ('critical', 'high', 'medium').
        #[arg(long, value_name = "critical|high|medium")]
        fail_on_reachable: Option<String>,
    },

    /// Scaffold ready-to-commit shearwall.toml, SHA-40 pinned GitHub Actions CI gate, and AGENTS.md.
    Init {
        /// Repository directory to scaffold (defaults to current directory).
        #[arg(long, default_value = ".", value_name = "DIR")]
        dir: PathBuf,
        /// Explicit compute tier ('t0'..'t5' or 'auto' to auto-detect from repository files).
        #[arg(long, default_value = "auto", value_name = "auto|t0..t5")]
        tier: String,
        /// Hardening intensity profile ('l1-baseline', 'l2-hardened', 'l3-paranoid', 'l4-airgapped').
        #[arg(long, default_value = "l2-hardened", value_name = "L1..L4")]
        profile: String,
        /// Required regulation filter embedded in CI workflow ('all' or comma-separated slugs).
        #[arg(long, default_value = "all", value_name = "SLUG|all")]
        regulations: String,
        /// Minimum posture score percentage enforced by generated CI gate.
        #[arg(long, default_value_t = 80, value_name = "0..100")]
        fail_under: u8,
        /// Also generate starter 8-pillar xonoxitron suite policies under security/suite/.
        #[arg(long)]
        with_suite: bool,
        /// Overwrite existing files if present.
        #[arg(long)]
        force: bool,
    },

    /// List all 55 supported global regulations or evaluate Covered/Partial/Uncovered/N/A coverage on a target.
    #[command(visible_aliases = ["regs", "coverage"])]
    Regulations {
        #[command(flatten)]
        target: TargetInputArgs,
        /// Regulatory scope filter ('all' or comma-separated slugs).
        #[arg(long, default_value = "all", value_name = "SLUG|all")]
        regulation: String,
    },

    /// Run target regulatory coverage bridge, emit zero-install collectors (sh|ps1|mcu-c), or ingest collector JSON.
    Bridge {
        /// Probe the live local host read-only.
        #[arg(long)]
        live: bool,
        /// Inspect an offline target firmware/config/IaC directory.
        #[arg(long, value_name = "DIR")]
        target_dir: Option<PathBuf>,
        /// Ingest a bridge collector JSON payload or snapshot file (use '-' for stdin).
        #[arg(long, alias = "from-payload", value_name = "FILE|-")]
        from_snapshot: Option<PathBuf>,
        /// Evaluate a built-in KB profile ID.
        #[arg(long, value_name = "PROFILE_ID")]
        profile: Option<String>,
        /// Emit a zero-install target collector script or C99 MCU header ('sh', 'macos-sh', 'ps1', 'mcu-c').
        #[arg(long, value_name = "sh|macos-sh|ps1|mcu-c")]
        emit_collector: Option<String>,
        /// Filter regulations ('all' or comma-separated slugs).
        #[arg(long, default_value = "all", value_name = "SLUG|all")]
        regulation: String,
        /// Hardening profile intensity override ('l1'..'l4').
        #[arg(long, value_name = "L1..L4")]
        tier_profile: Option<String>,
        /// Optional explicit compute tier override ('t0'..'t5').
        #[arg(long, value_name = "TIER")]
        tier: Option<String>,
        /// Save the sealed shearwall.snapshot/v1 JSON to a file.
        #[arg(long, value_name = "FILE")]
        snapshot_out: Option<PathBuf>,
        /// Output only the sealed snapshot JSON.
        #[arg(long)]
        snapshot_only: bool,
        /// Output file path when using --emit-collector.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
        /// Disable automatic privacy redaction.
        #[arg(long)]
        no_redact: bool,
        /// Exit with code 2 if posture score is below threshold.
        #[arg(long, value_name = "PCT")]
        fail_under: Option<f64>,
        /// Exit with code 3 if any listed regulation slug is NOT Covered.
        #[arg(long, value_name = "SLUG[,SLUG2...]")]
        require_regulation: Option<String>,
        /// Exit with code 4 if any evaluated regulation has blocking criticals.
        #[arg(long)]
        fail_on_critical_blocker: bool,
        /// Exit with code 4 if any exploit chain at or above this severity is reachable.
        #[arg(long, value_name = "critical|high|medium")]
        fail_on_reachable_chain: Option<String>,
        /// Summary layout ('exec', 'table', or 'github-md').
        #[arg(long, default_value = "exec", value_name = "exec|table|github-md")]
        summary_format: String,
    },

    /// Compile a conflict-resolved, topologically ordered hardening playbook DAG.
    #[command(visible_alias = "playbook")]
    Plan {
        #[command(flatten)]
        target: TargetInputArgs,
        /// Regulatory scope ('all' or comma-separated slugs).
        #[arg(long, default_value = "all", value_name = "SLUG|all")]
        regulation: String,
        /// Output format ('ansi', 'md', 'json', 'agent-json', 'llms-txt', 'ansible', or any EmitTarget slug).
        #[arg(long, default_value = "ansi", value_name = "FORMAT")]
        format: String,
        /// Optional filter restricting plan output to one or more comma-separated control IDs (P1-7).
        #[arg(long, value_name = "CONTROL_ID[,ID2...]")]
        control: Option<String>,
        /// Write output to file instead of stdout.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },

    /// Export any of SHEARWALL's 33 native hardening configs, suite policies, dossiers, SARIF, or OSCAL artifacts.
    Export {
        /// Target slug(s), comma-separated (e.g. 'esp-sdkconfig', 'sysctl-conf', 'dossier-html', 'sarif', 'oscal', 'suite').
        #[arg(long, alias = "format", value_name = "TARGET[,TARGET2...]")]
        target: Option<String>,
        /// List all 33 supported EmitTarget slugs and default filenames.
        #[arg(long)]
        list_targets: bool,
        #[command(flatten)]
        input: TargetInputArgs,
        #[command(flatten)]
        provenance: ProvenanceArgs,
        /// Baseline snapshot JSON file required for temporal diff targets ('diff-md', 'diff-ansi', 'diff-json').
        #[arg(long, value_name = "FILE")]
        baseline: Option<PathBuf>,
        /// Regulatory scope ('all' or comma-separated slugs).
        #[arg(long, default_value = "all", value_name = "SLUG|all")]
        regulation: String,
        /// Optional systemd unit name override when exporting 'systemd-drop-in'.
        #[arg(long, value_name = "UNIT")]
        service_name: Option<String>,
        /// Write single emitted artifact to file.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
        /// Write one or multiple emitted artifacts (including companion files) into directory.
        #[arg(long, value_name = "DIR")]
        out_dir: Option<PathBuf>,
    },

    /// Compare baseline and current snapshots to prove hardening velocity and catch regressions.
    Diff {
        /// Baseline snapshot JSON file path (or built-in profile ID).
        old_snapshot: String,
        /// Current snapshot JSON file path (or built-in profile ID).
        new_snapshot: String,
        /// Regulatory scope ('all' or comma-separated slugs).
        #[arg(long, default_value = "all", value_name = "SLUG|all")]
        regulation: String,
        /// Hardening profile intensity override ('l1'..'l4').
        #[arg(long, value_name = "L1..L4")]
        tier_profile: Option<String>,
        /// Diff output format ('ansi', 'md', 'json').
        #[arg(long, default_value = "ansi", value_name = "ansi|md|json")]
        format: String,
        /// Exit non-zero if any control regressed or score dropped.
        #[arg(long)]
        fail_on_regression: bool,
        /// Write diff report to file instead of stdout.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },

    /// Preview atomic dry-run unified diffs (default) or commit with SSH anti-lockout canary, IntentSeal quorum, and Ed25519 receipt.
    Apply {
        /// Preview unified diffs and safety gates without modifying disk (default when --commit is omitted).
        #[arg(long)]
        dry_run: bool,
        /// Atomically commit planned writes inside --root with rollback journaling and signed receipt.
        #[arg(long)]
        commit: bool,
        #[command(flatten)]
        target: TargetInputArgs,
        /// Regulatory scope ('all' or comma-separated slugs).
        #[arg(long, default_value = "all", value_name = "SLUG|all")]
        regulation: String,
        /// Scoped root directory for dry-run diffing or atomic commit.
        #[arg(long, value_name = "DIR")]
        root: Option<PathBuf>,
        /// Rollback journal directory (defaults to `ROOT/.shearwall-journal`).
        #[arg(long, value_name = "DIR")]
        journal: Option<PathBuf>,
        /// Confirm SSH anti-lockout canary after verifying out-of-band/key access.
        #[arg(long)]
        confirm_canary: bool,
        /// Active dead-man SSH recovery window in seconds (30..=3600).
        #[arg(long, value_name = "SECS")]
        recovery_window: Option<u64>,
        /// Verified backup SSH port distinct from port 22.
        #[arg(long, value_name = "PORT")]
        backup_ssh_port: Option<u16>,
        /// Relative path inside --root to an authorized_keys file to verify non-empty.
        #[arg(long, value_name = "REL_PATH")]
        authorized_keys: Option<String>,
        /// Path to a verified M-of-N human quorum IntentSeal/v1 JSON file for irreversible controls.
        #[arg(long, value_name = "FILE")]
        intent_seal: Option<PathBuf>,
        /// File containing authorized operator Ed25519 verifying public keys (mandatory for RequiresHumanQuorum unless --insecure-dev-quorum is set; P0-2).
        #[arg(long, env = "SHEARWALL_TRUSTED_QUORUM_KEYS", value_name = "FILE")]
        trusted_quorum_keys: Option<PathBuf>,
        /// Explicitly allow self-signed development quorum seals without --trusted-quorum-keys (stamps receipt as insecure_dev; NEVER use in production).
        #[arg(long)]
        insecure_dev_quorum: bool,
        /// Path to 64-hex-char (or 32-byte raw) Ed25519 signing seed file for receipt signing.
        #[arg(long, value_name = "FILE")]
        key: Option<PathBuf>,
        /// Write the Ed25519-signed shearwall.receipt/v1 JSON to path.
        #[arg(long, value_name = "FILE")]
        receipt_out: Option<PathBuf>,
    },

    /// Verify a SignedReceipt's Ed25519 signature and dual-hash backup blobs, then restore exact pre-transaction state.
    Rollback {
        /// Path to the Ed25519-signed shearwall.receipt/v1 JSON file.
        #[arg(long, value_name = "FILE")]
        receipt: PathBuf,
        /// Rollback journal directory containing `TXN_ID/blobs/`.
        #[arg(long, value_name = "DIR")]
        journal: PathBuf,
        /// Scoped root directory to restore atomically.
        #[arg(long, value_name = "DIR")]
        root: PathBuf,
        /// Optional expected 64-character hex Ed25519 signer verifying public key.
        #[arg(long, value_name = "HEX")]
        pubkey: Option<String>,
    },

    /// Independently re-verify a shearwall.evidence-bundle/v1 offline (dual Merkle + verdicts + RTM + optional Ed25519).
    VerifyEvidence {
        /// Path to the EvidenceBundleV1 JSON file (or '-' for stdin).
        bundle: PathBuf,
        /// Optional 64-character hex Ed25519 verifying public key.
        #[arg(long, value_name = "HEX")]
        pubkey: Option<String>,
        /// Skip pinning bundle.kb_corpus_blake3 against this binary's compiled KB digest.
        #[arg(long)]
        skip_corpus_pin: bool,
        /// Optional regulation scope used when the bundle was generated.
        #[arg(long, default_value = "all", value_name = "SLUG|all")]
        regulation: String,
        /// Optional hardening profile override used when the bundle was generated.
        #[arg(long, value_name = "L1..L4")]
        tier_profile: Option<String>,
    },

    /// Independently verify an Ed25519-signed shearwall.receipt/v1 transaction receipt offline.
    VerifyReceipt {
        /// Path to the SignedReceipt JSON file (or '-' for stdin).
        receipt: PathBuf,
        /// Optional expected 64-character hex Ed25519 signer verifying public key.
        #[arg(long, value_name = "HEX")]
        pubkey: Option<String>,
    },

    /// Inspect full technical details, attack primitive, conflict rules, clauses, and primary papers/CVEs for one control.
    Explain {
        /// Control identifier (e.g. SW-MCU-001, SW-KRN-001, SW-GPU-001).
        control_id: String,
    },

    /// Query the compile-time validated embedded Knowledge Base (312 controls, 22 domains, 247 sources, 14 exploit chains).
    Kb {
        #[command(subcommand)]
        action: KbCommands,
    },

    /// List or inspect all 10 built-in T0..T5 Silicon-to-Supercluster reference target profiles.
    Profiles {
        /// Inspect detailed metadata and sample facts for one profile ID.
        #[arg(long, value_name = "PROFILE_ID")]
        show: Option<String>,
        /// Filter profiles by compute tier ('t0'..'t5').
        #[arg(long, value_name = "TIER")]
        tier: Option<String>,
    },

    /// Run end-to-end dual-tier showcase across Tier 0 ESP32-S3 MCU and Tier 5 Frontier GPU Supercluster.
    Demo,

    /// Run deterministic micro-benchmarks for KB search, Conflict-DAG solver, 55-reg matrix, Merkle verifier, and emitters.
    Bench {
        /// Number of timed iterations per benchmark (default: 50).
        #[arg(long, default_value_t = 50, value_name = "N")]
        iterations: usize,
    },

    /// Run full self-diagnostics (KB BLAKE3/SHA-256 integrity, 0 DAG cycles, 35 emitters, read-only live probe).
    Doctor,

    /// Launch synchronous zero-external-dep stdio JSON-RPC 2.0 MCP 2025-11-25 / 2025-06-18 server.
    Mcp {
        /// Confine all offline path arguments strictly within this canonical workspace directory.
        #[arg(long, value_name = "DIR")]
        workspace_dir: Option<PathBuf>,
        /// Maximum inbound frame size in bytes (capped at 16 MiB).
        #[arg(long, default_value_t = MAX_ALLOWED_FRAME_BYTES, value_name = "BYTES")]
        max_frame_bytes: usize,
    },
}

#[derive(Debug, Subcommand)]
enum KbCommands {
    /// Display KB integrity digests (BLAKE3/SHA-256) and summary statistics.
    Stats,
    /// Full-text and structured multi-faceted search across all 312 embedded controls.
    Search {
        /// Free-text search query (matches IDs, titles, rationales, attack primitives, clauses, and papers/CVEs).
        query: String,
        /// Optional compute tier filter ('t0'..'t5').
        #[arg(long, value_name = "TIER")]
        tier: Option<String>,
        /// Optional domain slug filter.
        #[arg(long, value_name = "DOMAIN")]
        domain: Option<String>,
        /// Optional regulation slug filter.
        #[arg(long, value_name = "REG")]
        regulation: Option<String>,
        /// Optional severity filter ('info', 'low', 'medium', 'high', 'critical').
        #[arg(long, value_name = "SEV")]
        severity: Option<String>,
        /// Optional workload tag filter.
        #[arg(long, value_name = "WORKLOAD")]
        workload: Option<String>,
        /// Maximum results to show (default: 50).
        #[arg(long, default_value_t = 50, value_name = "N")]
        limit: usize,
    },
    /// Browse the 202 primary literature sources (papers, CVEs, RFCs, standards, advisories, writeups).
    Sources {
        /// Optional kind filter ('paper', 'cve', 'rfc', 'standard', 'advisory', 'writeup', 'kernel-doc').
        #[arg(long, value_name = "KIND")]
        kind: Option<String>,
        /// Optional compute tier filter ('t0'..'t5').
        #[arg(long, value_name = "TIER")]
        tier: Option<String>,
        /// Maximum sources to display (default: 50).
        #[arg(long, default_value_t = 50, value_name = "N")]
        limit: usize,
    },
    /// List all 18 technical control domains and their control counts.
    Domains,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let color = should_use_color(cli.no_color);
    let as_json = cli.json;

    match dispatch(cli.command, as_json, color) {
        Ok((Some(output), code)) => {
            print!("{output}");
            if !output.ends_with('\n') {
                println!();
            }
            ExitCode::from(code)
        }
        Ok((None, code)) => ExitCode::from(code),
        Err(err) => {
            eprintln!("shearwall error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cmd: Commands, as_json: bool, color: bool) -> Result<(Option<String>, u8), String> {
    if let Commands::Mcp {
        workspace_dir,
        max_frame_bytes,
    } = cmd
    {
        let server = McpServer::new(McpConfig {
            workspace_dir,
            max_frame_bytes,
        })
        .map_err(|e| e.to_string())?;
        server.run_stdio().map_err(|e| e.to_string())?;
        return Ok((None, BRIDGE_EXIT_OK));
    }

    let kb = KnowledgeBase::embedded().map_err(|e| format!("failed to load embedded KB: {e}"))?;

    let mut exit_code: u8 = BRIDGE_EXIT_OK;
    let out = match cmd {
        Commands::Probe {
            target,
            provenance,
            parent_snapshot,
            out,
        } => cmd_probe(
            kb,
            &target,
            &provenance,
            parent_snapshot,
            out.as_deref(),
            as_json,
            color,
        )?,

        Commands::Assess {
            target,
            provenance,
            regulation,
            html,
            dossier_html,
            sarif,
            oscal,
            agent_json,
            rtm_csv,
            rtm_json,
            evidence_out,
            fail_under,
            control,
        } => cmd_assess(
            kb,
            &target,
            &provenance,
            &regulation,
            AssessExports {
                html,
                dossier_html,
                sarif,
                oscal,
                agent_json,
                rtm_csv,
                rtm_json,
                evidence_out,
            },
            fail_under,
            control.as_deref(),
            as_json,
            color,
        )?,

        Commands::AttackSim {
            target,
            provenance,
            confirmed_only,
            max_blast_radius,
            cut_budget,
            boresight_kev,
            out_html,
            export_metamorph_targets,
            fail_on_reachable,
        } => {
            let load_args = to_load_args(&target, &provenance, None)?;
            let snap = load_or_probe_snapshot(kb, &load_args)?;
            let solver_opts = build_solver_options(None, target.tier_profile.as_deref())?;
            let fail_thresh = match fail_on_reachable.as_deref() {
                Some(raw) => Some(ReachableFailThreshold::parse(raw)?),
                None => None,
            };
            let outcome = run_attack_sim(
                kb,
                &AttackSimCliParams {
                    snapshot: &snap,
                    solver_opts: &solver_opts,
                    strict_unverified: !confirmed_only,
                    max_blast_radius,
                    cut_budget,
                    boresight_kev_path: boresight_kev.as_deref(),
                    out_html: out_html.as_deref(),
                    export_metamorph_targets: export_metamorph_targets.as_deref(),
                    fail_on_reachable: fail_thresh,
                    as_json,
                    color,
                },
            )?;
            if outcome.gate_violated {
                exit_code = BRIDGE_EXIT_CRITICAL_OR_CHAIN;
            }
            outcome.rendered
        }

        Commands::Init {
            dir,
            tier,
            profile,
            regulations,
            fail_under,
            with_suite,
            force,
        } => {
            let parsed_tier = if tier.trim().eq_ignore_ascii_case("auto") || tier.trim().is_empty()
            {
                None
            } else {
                Some(ComputeTier::from_slug(&tier).map_err(|e| e.to_string())?)
            };
            let parsed_profile =
                HardeningProfile::from_slug(&profile).map_err(|e| e.to_string())?;
            run_init(
                kb,
                &InitParams {
                    dir,
                    tier: parsed_tier,
                    profile: parsed_profile,
                    regulations,
                    fail_under,
                    with_suite,
                    force,
                    as_json,
                    color,
                },
            )?
        }

        Commands::Regulations { target, regulation } => {
            cmd_regulations(kb, &target, &regulation, as_json, color)?
        }

        Commands::Bridge {
            live,
            target_dir,
            from_snapshot,
            profile,
            emit_collector,
            regulation,
            tier_profile,
            tier,
            snapshot_out,
            snapshot_only,
            out,
            no_redact,
            fail_under,
            require_regulation,
            fail_on_critical_blocker,
            fail_on_reachable_chain,
            summary_format,
        } => {
            if let Some(kind) = emit_collector {
                let script = render_collector(&kind)?;
                if let Some(ref p) = out {
                    write_text_file(p, &script)?;
                    return Ok((
                        Some(format!(
                            "Wrote bridge collector ({kind}) to {}",
                            p.display()
                        )),
                        BRIDGE_EXIT_OK,
                    ));
                }
                return Ok((Some(script), BRIDGE_EXIT_OK));
            }
            let tier_override = parse_opt_tier(tier.as_deref())?;
            let chain_thresh = match fail_on_reachable_chain.as_deref() {
                Some(s) => Some(ReachableFailThreshold::parse(s)?),
                None => None,
            };
            let parsed_summary = BridgeSummaryFormat::parse(&summary_format)?;
            let source = if let Some(path) = from_snapshot {
                BridgeSource::FromSnapshot(path)
            } else if let Some(dir) = target_dir {
                BridgeSource::TargetDir(dir)
            } else if let Some(pid) = profile {
                BridgeSource::Profile(pid)
            } else {
                let _ = live;
                BridgeSource::Live
            };
            let outcome = execute_bridge_with_gates(
                kb,
                &BridgeOptions {
                    source,
                    regulation: Some(regulation),
                    tier_profile,
                    tier_override,
                    redact: !no_redact,
                    snapshot_out,
                    snapshot_only,
                    json: as_json,
                    use_color: color,
                    fail_under,
                    require_regulation,
                    fail_on_critical_blocker,
                    fail_on_reachable_chain: chain_thresh,
                    summary_format: parsed_summary,
                },
            )?;
            exit_code = outcome.exit_code;
            for reason in &outcome.gate_failures {
                eprintln!("shearwall bridge gate failed: {reason}");
            }
            outcome.output
        }

        Commands::Plan {
            target,
            regulation,
            format,
            control,
            out,
        } => cmd_plan(
            kb,
            &target,
            &regulation,
            &format,
            control.as_deref(),
            out.as_deref(),
            as_json,
            color,
        )?,

        Commands::Export {
            target,
            list_targets,
            input,
            provenance,
            baseline,
            regulation,
            service_name,
            out,
            out_dir,
        } => cmd_export(
            kb,
            target.as_deref(),
            list_targets,
            &input,
            &provenance,
            baseline.as_deref(),
            &regulation,
            service_name.as_deref(),
            out.as_deref(),
            out_dir.as_deref(),
            as_json,
            color,
        )?,

        Commands::Diff {
            old_snapshot,
            new_snapshot,
            regulation,
            tier_profile,
            format,
            fail_on_regression,
            out,
        } => cmd_diff(
            kb,
            &old_snapshot,
            &new_snapshot,
            &regulation,
            tier_profile.as_deref(),
            &format,
            fail_on_regression,
            out.as_deref(),
            as_json,
            color,
        )?,

        Commands::Apply {
            dry_run,
            commit,
            target,
            regulation,
            root,
            journal,
            confirm_canary,
            recovery_window,
            backup_ssh_port,
            authorized_keys,
            intent_seal,
            trusted_quorum_keys,
            insecure_dev_quorum,
            key,
            receipt_out,
        } => cmd_apply(
            kb,
            ApplyParams {
                dry_run: dry_run || !commit,
                commit,
                target,
                regulation,
                root,
                journal,
                confirm_canary,
                recovery_window,
                backup_ssh_port,
                authorized_keys,
                intent_seal,
                trusted_quorum_keys,
                insecure_dev_quorum,
                key,
                receipt_out,
            },
            as_json,
            color,
        )?,

        Commands::Rollback {
            receipt,
            journal,
            root,
            pubkey,
        } => cmd_rollback(&receipt, &journal, &root, pubkey.as_deref(), as_json, color)?,

        Commands::VerifyEvidence {
            bundle,
            pubkey,
            skip_corpus_pin,
            regulation,
            tier_profile,
        } => cmd_verify_evidence(
            kb,
            &bundle,
            pubkey.as_deref(),
            !skip_corpus_pin,
            &regulation,
            tier_profile.as_deref(),
            as_json,
            color,
        )?,

        Commands::VerifyReceipt { receipt, pubkey } => {
            cmd_verify_receipt(&receipt, pubkey.as_deref(), as_json, color)?
        }

        Commands::Explain { control_id } => cmd_explain(kb, &control_id, as_json, color)?,

        Commands::Kb { action } => cmd_kb(kb, action, as_json, color)?,

        Commands::Profiles { show, tier } => {
            cmd_profiles(kb, show.as_deref(), tier.as_deref(), as_json, color)?
        }

        Commands::Demo => run_demo(kb, as_json, color)?,

        Commands::Bench { iterations } => run_bench(kb, iterations, as_json, color)?,

        Commands::Doctor => run_doctor(kb, as_json, color)?,

        Commands::Mcp { .. } => return Ok((None, BRIDGE_EXIT_OK)),
    };

    Ok((Some(out), exit_code))
}

fn to_load_args(
    target: &TargetInputArgs,
    prov: &ProvenanceArgs,
    parent: Option<String>,
) -> Result<SnapshotLoadArgs, String> {
    let tier = parse_opt_tier(target.tier.as_deref())?;
    let tier_profile = match target.tier_profile.as_deref() {
        Some(p) => Some(HardeningProfile::from_slug(p).map_err(|e| e.to_string())?),
        None => None,
    };
    Ok(SnapshotLoadArgs {
        live: target.live,
        snapshot: target.snapshot.clone(),
        target_dir: target.target_dir.clone(),
        profile: target.profile.clone(),
        tier,
        tier_profile,
        redact: !target.no_redact,
        provenance: ProductProvenance {
            product_name: prov.product_name.clone(),
            product_version: prov.product_version.clone(),
            firmware_digest: prov.firmware_digest.clone(),
            sbom_sha256: prov.sbom_sha256.clone(),
            vex_sha256: prov.vex_sha256.clone(),
            release_tag: None,
        },
        parent_snapshot_blake3: parent,
    })
}

fn parse_opt_tier(raw: Option<&str>) -> Result<Option<ComputeTier>, String> {
    match raw {
        Some(t) if !t.trim().is_empty() => {
            Ok(Some(ComputeTier::from_slug(t).map_err(|e| e.to_string())?))
        }
        _ => Ok(None),
    }
}

fn cmd_probe(
    kb: &KnowledgeBase,
    target: &TargetInputArgs,
    prov: &ProvenanceArgs,
    parent: Option<String>,
    out_path: Option<&Path>,
    as_json: bool,
    color: bool,
) -> Result<String, String> {
    let args = to_load_args(target, prov, parent)?;
    let snap = load_or_probe_snapshot(kb, &args)?;
    let snap_json =
        serde_json::to_string_pretty(&snap).map_err(|e| format!("JSON serialize error: {e}"))?;

    if let Some(p) = out_path {
        write_text_file(p, &snap_json)?;
    }

    if as_json {
        return Ok(snap_json);
    }

    let mut out = String::with_capacity(512);
    let _ = writeln!(
        out,
        "{}",
        heading("SHEARWALL SNAPSHOT CAPTURED (shearwall.snapshot/v1)", color)
    );
    let _ = writeln!(out, "  Target Label   : {}", snap.collector.target_label);
    let _ = writeln!(out, "  Probe Mode     : {:?}", snap.collector.probe_mode);
    let _ = writeln!(
        out,
        "  Compute Tier   : {}",
        snap.footprint.tier.display_name()
    );
    let _ = writeln!(
        out,
        "  OS / Arch      : {:?} / {:?}",
        snap.footprint.os, snap.footprint.arch
    );
    let _ = writeln!(out, "  Observed Facts : {}", snap.facts.len());
    let _ = writeln!(out, "  Privacy Redact : {}", snap.redaction.enabled);
    let _ = writeln!(out, "  BLAKE3 Digest  : {}", snap.blake3_digest);
    let _ = writeln!(out, "  SHA-256 Digest : {}", snap.sha256_digest);
    if let Some(p) = out_path {
        let _ = writeln!(
            out,
            "  Saved To       : {}",
            green_bold(&p.display().to_string(), color)
        );
    }
    Ok(out)
}

struct AssessExports {
    html: Option<PathBuf>,
    dossier_html: Option<PathBuf>,
    sarif: Option<PathBuf>,
    oscal: Option<PathBuf>,
    agent_json: Option<PathBuf>,
    rtm_csv: Option<PathBuf>,
    rtm_json: Option<PathBuf>,
    evidence_out: Option<PathBuf>,
}

#[allow(clippy::too_many_arguments)]
fn cmd_assess(
    kb: &KnowledgeBase,
    target: &TargetInputArgs,
    prov: &ProvenanceArgs,
    regulation: &str,
    exports: AssessExports,
    fail_under: Option<u8>,
    control_filter: Option<&str>,
    as_json: bool,
    color: bool,
) -> Result<String, String> {
    let load_args = to_load_args(target, prov, None)?;
    let snap = load_or_probe_snapshot(kb, &load_args)?;
    let solver_opts = build_solver_options(Some(regulation), target.tier_profile.as_deref())?;
    let selected_controls: Vec<shearwall_core::Control> = if let Some(raw_ids) = control_filter {
        let wanted: BTreeSet<String> = raw_ids
            .split(',')
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect();
        let filtered: Vec<_> = kb
            .controls()
            .iter()
            .filter(|c| wanted.contains(&c.id.to_ascii_uppercase()))
            .cloned()
            .collect();
        if filtered.is_empty() {
            return Err(format!("no KB controls matched --control '{raw_ids}'"));
        }
        filtered
    } else {
        kb.controls().to_vec()
    };
    let report =
        assess_snapshot(&snap, &selected_controls, &solver_opts).map_err(|e| e.to_string())?;
    let sim = simulate_attack_paths(
        &report,
        kb.controls(),
        kb.attack_chains(),
        &AttackSimOptions::default(),
    );

    let needs_bundle = exports.dossier_html.is_some() || exports.evidence_out.is_some();
    let bundle = if needs_bundle {
        Some(
            build_evidence_bundle(kb.corpus_blake3(), snap.clone(), &report)
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };

    let mut ctx = EmitContext::new(&snap, &report, &selected_controls)
        .with_kb_corpus_blake3(kb.corpus_blake3())
        .with_attack_sim(&sim)
        .with_ansi_color(color);
    if let Some(ref b) = bundle {
        ctx = ctx.with_evidence_bundle(b);
    }

    let side_exports: &[(Option<&PathBuf>, EmitTarget)] = &[
        (exports.html.as_ref(), EmitTarget::DashboardHtml),
        (exports.dossier_html.as_ref(), EmitTarget::DossierHtml),
        (exports.sarif.as_ref(), EmitTarget::Sarif210),
        (exports.oscal.as_ref(), EmitTarget::Oscal112),
        (exports.agent_json.as_ref(), EmitTarget::AgentReportJson),
        (exports.rtm_csv.as_ref(), EmitTarget::RtmCsv),
        (exports.rtm_json.as_ref(), EmitTarget::RtmJson),
        (
            exports.evidence_out.as_ref(),
            EmitTarget::EvidenceBundleJson,
        ),
    ];

    let mut exported_files = Vec::new();
    for &(maybe_path, emit_target) in side_exports {
        if let Some(path) = maybe_path {
            let art = emit_artifact(emit_target, &ctx).map_err(|e| e.to_string())?;
            write_text_file(path, &art.content)?;
            exported_files.push((emit_target.slug(), path.display().to_string()));
        }
    }

    if let Some(min_pct) = fail_under {
        if report.overall_score_pct < min_pct {
            return Err(format!(
                "posture score {}% ({}) is below --fail-under threshold {}%",
                report.overall_score_pct,
                format_bps(report.overall_score_bps),
                min_pct
            ));
        }
    }

    if as_json {
        let mut val = serde_json::to_value(&report)
            .map_err(|e| format!("failed to serialize assessment: {e}"))?;
        if !exported_files.is_empty() {
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    String::from("exported_files"),
                    json!(exported_files
                        .iter()
                        .map(|(k, p)| json!({ "target": k, "path": p }))
                        .collect::<Vec<_>>()),
                );
            }
        }
        return serde_json::to_string_pretty(&val)
            .map_err(|e| format!("failed to format assessment JSON: {e}"));
    }

    let art = emit_artifact(EmitTarget::AnsiTerminalReport, &ctx).map_err(|e| e.to_string())?;
    let mut out = art.content;
    if !exported_files.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", heading("[EXPORTED ARTIFACTS]", color));
        for (slug, path) in exported_files {
            let _ = writeln!(
                out,
                "  {} {:<22} -> {}",
                green_bold("[SAVED]", color),
                slug,
                path
            );
        }
    }
    Ok(out)
}

fn cmd_regulations(
    kb: &KnowledgeBase,
    target: &TargetInputArgs,
    regulation: &str,
    as_json: bool,
    color: bool,
) -> Result<String, String> {
    let has_target = target.live
        || target.snapshot.is_some()
        || target.target_dir.is_some()
        || target.profile.is_some();

    if has_target {
        let load_args = to_load_args(target, &ProvenanceArgs::default(), None)?;
        let snap = load_or_probe_snapshot(kb, &load_args)?;
        let solver_opts = build_solver_options(Some(regulation), target.tier_profile.as_deref())?;
        let report =
            assess_snapshot(&snap, kb.controls(), &solver_opts).map_err(|e| e.to_string())?;
        let scope: BTreeSet<RegulationId> = if solver_opts.regulation_filter.is_empty() {
            RegulationId::ALL.iter().copied().collect()
        } else {
            solver_opts.regulation_filter.iter().copied().collect()
        };
        if as_json {
            return render_bridge_json(&snap, &report, &scope);
        }
        return Ok(render_bridge_ansi(&snap, &report, &scope, color));
    }

    // Catalog mode: list all 55 supported global regulations & mapped control counts.
    let tier_filter = parse_opt_tier(target.tier.as_deref())?;
    let reg_scope: BTreeSet<RegulationId> =
        if regulation.trim().eq_ignore_ascii_case("all") || regulation.trim() == "*" {
            RegulationId::ALL.iter().copied().collect()
        } else {
            parse_regulation_filter(regulation)
                .map_err(|e| e.to_string())?
                .into_iter()
                .collect()
        };

    let entries: Vec<Value> = RegulationId::ALL
        .iter()
        .copied()
        .filter(|r| reg_scope.contains(r))
        .filter(|r| tier_filter.is_none_or(|t| r.applicable_tiers().contains(&t)))
        .map(|reg| {
            let meta = reg.metadata();
            let mapped = kb.controls_by_regulation(reg);
            let tiers: Vec<&str> = meta
                .applicable_tiers
                .iter()
                .map(|t| t.short_code())
                .collect();
            json!({
                "id": reg,
                "slug": meta.slug,
                "full_name": meta.full_name,
                "jurisdiction": meta.jurisdiction,
                "statutory": meta.statutory,
                "applicable_tiers": tiers,
                "mapped_controls_count": mapped.len(),
            })
        })
        .collect();

    if as_json {
        let payload = json!({
            "schema_version": "shearwall.regulations/v1",
            "total_regulations": entries.len(),
            "kb_corpus_blake3": kb.corpus_blake3(),
            "regulations": entries,
        });
        return serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize regulations JSON: {e}"));
    }

    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "{}",
        heading(
            &format!(
                "SHEARWALL GLOBAL REGULATORY & TECHNICAL CROSSWALK ({} frameworks)",
                entries.len()
            ),
            color
        )
    );
    let _ = writeln!(
        out,
        "  {:<18} {:<10} {:<24} {:<14} {:>5}  Official Name",
        "Slug", "Kind", "Jurisdiction", "Tiers", "Ctrls"
    );
    for reg in RegulationId::ALL
        .iter()
        .copied()
        .filter(|r| reg_scope.contains(r))
        .filter(|r| tier_filter.is_none_or(|t| r.applicable_tiers().contains(&t)))
    {
        let meta = reg.metadata();
        let kind = if meta.statutory {
            amber_bold("Statutory", color)
        } else {
            muted("Standard ", color)
        };
        let tiers: Vec<&str> = meta
            .applicable_tiers
            .iter()
            .map(|t| t.short_code())
            .collect();
        let ctrls = kb.controls_by_regulation(reg).len();
        let _ = writeln!(
            out,
            "  {:<18} {} {:<24} {:<14} {:>5}  {}",
            meta.slug,
            kind,
            meta.jurisdiction,
            tiers.join(","),
            ctrls,
            meta.full_name
        );
    }
    let _ = writeln!(
        out,
        "\nTip: Pass --live, --target-dir <DIR>, --snapshot <FILE>, or --profile <ID> to evaluate live Covered/Partial/Uncovered coverage."
    );
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn cmd_plan(
    kb: &KnowledgeBase,
    target: &TargetInputArgs,
    regulation: &str,
    format: &str,
    control_filter: Option<&str>,
    out_path: Option<&Path>,
    as_json: bool,
    color: bool,
) -> Result<String, String> {
    let load_args = to_load_args(target, &ProvenanceArgs::default(), None)?;
    let snap = load_or_probe_snapshot(kb, &load_args)?;
    let solver_opts = build_solver_options(Some(regulation), target.tier_profile.as_deref())?;

    let selected_controls: Vec<shearwall_core::Control> = if let Some(raw_ids) = control_filter {
        let wanted: BTreeSet<String> = raw_ids
            .split(',')
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect();
        let filtered: Vec<_> = kb
            .controls()
            .iter()
            .filter(|c| wanted.contains(&c.id.to_ascii_uppercase()))
            .cloned()
            .collect();
        if filtered.is_empty() {
            return Err(format!("no KB controls matched --control '{raw_ids}'"));
        }
        filtered
    } else {
        kb.controls().to_vec()
    };

    let fmt_lower = format.trim().to_ascii_lowercase();
    let output = if as_json || fmt_lower == "json" {
        let playbook = solve_playbook(
            &snap.footprint,
            &snap.facts,
            &selected_controls,
            &solver_opts,
        )
        .map_err(|e| e.to_string())?;
        serde_json::to_string_pretty(&playbook)
            .map_err(|e| format!("failed to serialize playbook JSON: {e}"))?
    } else if fmt_lower == "ansi" {
        let playbook = solve_playbook(
            &snap.footprint,
            &snap.facts,
            &selected_controls,
            &solver_opts,
        )
        .map_err(|e| e.to_string())?;
        render_playbook_ansi(&snap, &playbook, color)
    } else if fmt_lower == "md" || fmt_lower == "markdown" {
        let assessment =
            assess_snapshot(&snap, &selected_controls, &solver_opts).map_err(|e| e.to_string())?;
        let ctx = EmitContext::new(&snap, &assessment, &selected_controls)
            .with_kb_corpus_blake3(kb.corpus_blake3())
            .with_ansi_color(color);
        emit_artifact(EmitTarget::HardeningPlanMd, &ctx)
            .map_err(|e| e.to_string())?
            .content
    } else {
        let emit_target = EmitTarget::from_slug(&fmt_lower).map_err(|e| e.to_string())?;
        let assessment =
            assess_snapshot(&snap, &selected_controls, &solver_opts).map_err(|e| e.to_string())?;
        let ctx = EmitContext::new(&snap, &assessment, &selected_controls)
            .with_kb_corpus_blake3(kb.corpus_blake3())
            .with_ansi_color(color);
        emit_artifact(emit_target, &ctx)
            .map_err(|e| e.to_string())?
            .content
    };

    if let Some(p) = out_path {
        write_text_file(p, &output)?;
        return Ok(format!("Wrote hardening plan to {}", p.display()));
    }
    Ok(output)
}

fn render_playbook_ansi(
    snap: &SystemSnapshot,
    pb: &shearwall_core::HardeningPlaybook,
    color: bool,
) -> String {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "{}",
        heading(
            &format!(
                "SHEARWALL CONFLICT-RESOLVED PLAYBOOK DAG  |  {}  |  {}",
                pb.tier.display_name(),
                pb.profile.display_name()
            ),
            color
        )
    );
    let _ = writeln!(
        out,
        "  Target: {}  |  Active Steps: {}  |  Not Applicable: {}  |  Quorum Gated: {}  |  SSH Canary: {}  |  Max Blast: {}/100",
        snap.collector.target_label,
        pb.steps.len(),
        pb.not_applicable_ids.len(),
        pb.gated_quorum_ids.len(),
        pb.ssh_canary_required,
        pb.max_blast_radius.score()
    );
    let _ = writeln!(out);

    for step in &pb.steps {
        let disp = match step.disposition {
            ControlDisposition::Enforced => green_bold("ENFORCE", color),
            ControlDisposition::Adapted => heading("ADAPT  ", color),
            ControlDisposition::GatedRequiresQuorum => amber_bold("QUORUM ", color),
            ControlDisposition::DowngradedToAudit => amber_bold("AUDIT  ", color),
            ControlDisposition::WaivedWithCompensation => muted("WAIVED ", color),
            ControlDisposition::NotApplicable => muted("N/A    ", color),
        };
        let _ = writeln!(
            out,
            "  {:>3}. [{}] {:<12} ({:<8} | blast:{:>2} | {:?}) {}",
            step.order_index + 1,
            disp,
            step.control_id,
            step.severity.slug().to_uppercase(),
            step.blast_radius.score(),
            step.phase,
            step.title
        );
        if let Some(ref adapted) = step.adapted_target {
            let _ = writeln!(out, "       -> Adapted: {adapted}");
        }
        if !step.promoted_by.is_empty() {
            let _ = writeln!(
                out,
                "       -> Auto-promoted compensating defense for: [{}]",
                step.promoted_by.join(", ")
            );
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn cmd_export(
    kb: &KnowledgeBase,
    target_spec: Option<&str>,
    list_targets: bool,
    input: &TargetInputArgs,
    prov: &ProvenanceArgs,
    baseline_path: Option<&Path>,
    regulation: &str,
    service_name: Option<&str>,
    out_path: Option<&Path>,
    out_dir: Option<&Path>,
    as_json: bool,
    color: bool,
) -> Result<String, String> {
    if list_targets || target_spec.is_none() {
        let items: Vec<Value> = EmitTarget::ALL
            .iter()
            .map(|t| {
                json!({
                    "slug": t.slug(),
                    "default_filename": t.default_filename(),
                })
            })
            .collect();
        if as_json {
            return serde_json::to_string_pretty(&json!({
                "total_targets": items.len(),
                "targets": items,
            }))
            .map_err(|e| format!("failed to serialize targets: {e}"));
        }
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{}",
            heading(
                &format!(
                    "SHEARWALL NATIVE EMITTER TARGETS ({})",
                    EmitTarget::ALL.len()
                ),
                color
            )
        );
        for (idx, t) in EmitTarget::ALL.iter().enumerate() {
            let _ = writeln!(
                out,
                "  {:>2}. {:<26} -> {}",
                idx + 1,
                t.slug(),
                t.default_filename()
            );
        }
        return Ok(out);
    }

    let targets = expand_export_targets(target_spec.unwrap_or(""))?;
    let load_args = to_load_args(input, prov, None)?;
    let snap = load_or_probe_snapshot(kb, &load_args)?;
    let solver_opts = build_solver_options(Some(regulation), input.tier_profile.as_deref())?;
    let assessment =
        assess_snapshot(&snap, kb.controls(), &solver_opts).map_err(|e| e.to_string())?;

    let maybe_diff = if let Some(base_p) = baseline_path {
        let base_raw = read_text_or_stdin(base_p)?;
        let base_snap: SystemSnapshot = serde_json::from_str(&base_raw)
            .map_err(|e| format!("invalid baseline snapshot '{}': {e}", base_p.display()))?;
        base_snap
            .verify_integrity()
            .map_err(|e| format!("baseline snapshot integrity check failed: {e}"))?;
        Some(
            diff_snapshots(&base_snap, &snap, kb.controls(), &solver_opts)
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };

    let needs_bundle = targets
        .iter()
        .any(|t| matches!(t, EmitTarget::DossierHtml | EmitTarget::EvidenceBundleJson));
    let bundle = if needs_bundle {
        Some(
            build_evidence_bundle(kb.corpus_blake3(), snap.clone(), &assessment)
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };

    let needs_sim = targets.iter().any(|t| {
        matches!(
            t,
            EmitTarget::AttackSimHtml
                | EmitTarget::AttackSimJson
                | EmitTarget::DashboardHtml
                | EmitTarget::DossierHtml
        )
    });
    let sim = if needs_sim {
        Some(simulate_attack_paths(
            &assessment,
            kb.controls(),
            kb.attack_chains(),
            &AttackSimOptions::default(),
        ))
    } else {
        None
    };

    let mut ctx = EmitContext::new(&snap, &assessment, kb.controls())
        .with_kb_corpus_blake3(kb.corpus_blake3())
        .with_ansi_color(color);
    if let Some(svc) = service_name {
        ctx = ctx.with_service_name(svc);
    }
    if let Some(ref d) = maybe_diff {
        ctx = ctx.with_diff(d);
    }
    if let Some(ref b) = bundle {
        ctx = ctx.with_evidence_bundle(b);
    }
    if let Some(ref s) = sim {
        ctx = ctx.with_attack_sim(s);
    }

    let mut artifacts = Vec::with_capacity(targets.len());
    for target in targets {
        let art = emit_artifact(target, &ctx).map_err(|e| e.to_string())?;
        artifacts.push(art);
    }

    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed to create output dir '{}': {e}", dir.display()))?;
        let mut written = Vec::new();
        for art in &artifacts {
            for f in art.all_files() {
                let dest = dir.join(&f.filename);
                write_text_file(&dest, &f.content)?;
                written.push(json!({
                    "target": art.target.slug(),
                    "path": dest.display().to_string(),
                    "blake3": f.blake3_digest,
                    "bytes": f.content.len(),
                }));
            }
        }
        if as_json {
            return serde_json::to_string_pretty(&json!({
                "out_dir": dir.display().to_string(),
                "files_written": written.len(),
                "files": written,
            }))
            .map_err(|e| e.to_string());
        }
        let mut msg = format!("Exported {} file(s) to {}:\n", written.len(), dir.display());
        for item in written {
            let _ = writeln!(
                msg,
                "  {} {} (blake3: {})",
                green_bold("[WROTE]", color),
                item["path"].as_str().unwrap_or(""),
                short_hex(item["blake3"].as_str().unwrap_or(""), 16)
            );
        }
        return Ok(msg);
    }

    if let Some(single_out) = out_path {
        if artifacts.len() != 1 {
            return Err(String::from(
                "multiple targets selected; use --out-dir <DIR> instead of --out <FILE>",
            ));
        }
        let art = &artifacts[0];
        write_text_file(single_out, &art.content)?;
        if as_json {
            return serde_json::to_string_pretty(&json!({
                "target": art.target.slug(),
                "path": single_out.display().to_string(),
                "blake3_digest": art.blake3_digest,
                "sha256_digest": art.sha256_digest,
                "bytes": art.content.len(),
            }))
            .map_err(|e| e.to_string());
        }
        return Ok(format!(
            "Exported '{}' to {} (blake3: {})",
            art.target.slug(),
            single_out.display(),
            short_hex(&art.blake3_digest, 16)
        ));
    }

    if as_json {
        return serde_json::to_string_pretty(&artifacts)
            .map_err(|e| format!("failed to serialize artifacts JSON: {e}"));
    }

    if artifacts.len() == 1 {
        return Ok(artifacts[0].content.clone());
    }

    let mut combined = String::new();
    for art in &artifacts {
        let _ = writeln!(
            combined,
            "===== {} ({}) =====",
            art.target.slug(),
            art.filename
        );
        combined.push_str(&art.content);
        if !combined.ends_with('\n') {
            combined.push('\n');
        }
    }
    Ok(combined)
}

fn expand_export_targets(spec: &str) -> Result<Vec<EmitTarget>, String> {
    let mut out = Vec::new();
    for raw in spec.split(',') {
        let token = raw.trim().to_ascii_lowercase().replace('_', "-");
        if token.is_empty() {
            continue;
        }
        let group: Vec<EmitTarget> = match token.as_str() {
            "c-headers" => vec![
                EmitTarget::LwipOptsH,
                EmitTarget::MbedtlsConfigH,
                EmitTarget::McuHardeningPolicyH,
            ],
            "agent-kit" => vec![
                EmitTarget::AgentReportJson,
                EmitTarget::HardeningPlanMd,
                EmitTarget::AgentsMd,
                EmitTarget::LlmsTxt,
                EmitTarget::SkillMd,
            ],
            other => vec![EmitTarget::from_slug(other).map_err(|e| e.to_string())?],
        };
        for t in group {
            if !out.contains(&t) {
                out.push(t);
            }
        }
    }
    if out.is_empty() {
        return Err(String::from("no export targets specified"));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn cmd_diff(
    kb: &KnowledgeBase,
    old_spec: &str,
    new_spec: &str,
    regulation: &str,
    tier_profile: Option<&str>,
    format: &str,
    fail_on_regression: bool,
    out_path: Option<&Path>,
    as_json: bool,
    color: bool,
) -> Result<String, String> {
    let old_snap = load_snapshot_or_profile_or_dir(kb, old_spec)?;
    let new_snap = load_snapshot_or_profile_or_dir(kb, new_spec)?;
    let solver_opts = build_solver_options(Some(regulation), tier_profile)?;

    let diff = diff_snapshots(&old_snap, &new_snap, kb.controls(), &solver_opts)
        .map_err(|e| e.to_string())?;
    let new_assess =
        assess_snapshot(&new_snap, kb.controls(), &solver_opts).map_err(|e| e.to_string())?;
    let ctx = EmitContext::new(&new_snap, &new_assess, kb.controls())
        .with_kb_corpus_blake3(kb.corpus_blake3())
        .with_diff(&diff)
        .with_ansi_color(color);

    let emit_target = if as_json || format.eq_ignore_ascii_case("json") {
        EmitTarget::DiffJson
    } else if format.eq_ignore_ascii_case("md") || format.eq_ignore_ascii_case("markdown") {
        EmitTarget::DiffMarkdown
    } else {
        EmitTarget::DiffAnsi
    };

    let art = emit_artifact(emit_target, &ctx).map_err(|e| e.to_string())?;
    if let Some(p) = out_path {
        write_text_file(p, &art.content)?;
    }

    if fail_on_regression && diff.has_regressions {
        return Err(format!(
            "posture regression detected: {} regressed control(s), score delta {} bps",
            diff.regressed.len(),
            diff.score_delta_bps
        ));
    }

    Ok(art.content)
}

fn load_snapshot_or_profile_or_dir(
    kb: &KnowledgeBase,
    spec: &str,
) -> Result<SystemSnapshot, String> {
    let path = Path::new(spec);
    if path.is_dir() {
        return shearwall_probe::probe_target_dir(path, &Default::default())
            .map_err(|e| e.to_string());
    }
    if path.is_file() || spec == "-" {
        let raw = read_text_or_stdin(path)?;
        let snap: SystemSnapshot = serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse snapshot '{spec}': {e}"))?;
        snap.verify_integrity()
            .map_err(|e| format!("snapshot '{spec}' integrity verification failed: {e}"))?;
        return Ok(snap);
    }
    if let Some(profile) = kb.profile_by_id(spec) {
        return profile
            .try_to_sample_snapshot()
            .map_err(|e| format!("failed to build snapshot from profile '{spec}': {e}"));
    }
    Err(format!(
        "'{spec}' is neither an existing snapshot file, directory, nor built-in profile ID"
    ))
}

struct ApplyParams {
    dry_run: bool,
    commit: bool,
    target: TargetInputArgs,
    regulation: String,
    root: Option<PathBuf>,
    journal: Option<PathBuf>,
    confirm_canary: bool,
    recovery_window: Option<u64>,
    backup_ssh_port: Option<u16>,
    authorized_keys: Option<String>,
    intent_seal: Option<PathBuf>,
    trusted_quorum_keys: Option<PathBuf>,
    insecure_dev_quorum: bool,
    key: Option<PathBuf>,
    receipt_out: Option<PathBuf>,
}

fn cmd_apply(
    kb: &KnowledgeBase,
    params: ApplyParams,
    as_json: bool,
    color: bool,
) -> Result<String, String> {
    let load_args = to_load_args(&params.target, &ProvenanceArgs::default(), None)?;
    let snap = load_or_probe_snapshot(kb, &load_args)?;
    let solver_opts = build_solver_options(
        Some(&params.regulation),
        params.target.tier_profile.as_deref(),
    )?;
    let playbook = solve_playbook(&snap.footprint, &snap.facts, kb.controls(), &solver_opts)
        .map_err(|e| e.to_string())?;

    let root_dir = match params.root {
        Some(dir) => {
            if !dir.exists() {
                if params.commit {
                    fs::create_dir_all(&dir)
                        .map_err(|e| format!("failed to create --root '{}': {e}", dir.display()))?;
                } else {
                    return Err(format!(
                        "--root directory '{}' does not exist",
                        dir.display()
                    ));
                }
            }
            dir
        }
        None => std::env::temp_dir(),
    };

    if params.dry_run || !params.commit {
        let diff =
            TransactionEngine::plan_dry_run(&playbook, &root_dir).map_err(|e| e.to_string())?;
        if as_json {
            return serde_json::to_string_pretty(&diff).map_err(|e| e.to_string());
        }
        let mut out = String::with_capacity(2048);
        let _ = writeln!(
            out,
            "{}",
            heading(
                "SHEARWALL APPLY DRY-RUN PREVIEW (zero disk mutations performed)",
                color
            )
        );
        let _ = writeln!(out, "  Root Dir           : {}", root_dir.display());
        let _ = writeln!(out, "  Playbook BLAKE3    : {}", diff.playbook_blake3);
        let _ = writeln!(out, "  Total Steps        : {}", diff.total_steps);
        let _ = writeln!(out, "  Planned File Diffs : {}", diff.file_diffs.len());
        let _ = writeln!(
            out,
            "  SSH Anti-Lockout   : [{}]",
            diff.anti_lockout_controls.join(", ")
        );
        let _ = writeln!(
            out,
            "  Quorum Required    : [{}]",
            diff.quorum_required_controls.join(", ")
        );
        let _ = writeln!(
            out,
            "  Max Blast / Reboot : {}/100  |  reboot_required={}",
            diff.max_blast_radius.score(),
            diff.reboot_required
        );
        for entry in &diff.file_diffs {
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "  {} {} (controls: [{}])",
                heading("FILE:", color),
                entry.relative_path,
                entry.control_ids.join(", ")
            );
            for line in entry.unified_diff.lines().take(24) {
                let _ = writeln!(out, "    {line}");
            }
        }
        let _ = writeln!(
            out,
            "\nRe-run with --commit --root <DIR> [--confirm-canary] [--intent-seal <FILE>] [--receipt-out <FILE>] to execute atomically."
        );
        return Ok(out);
    }

    // Atomic --commit path.
    let journal_dir = params
        .journal
        .unwrap_or_else(|| root_dir.join(".shearwall-journal"));
    let intent_seal = match params.intent_seal {
        Some(ref seal_path) => {
            let raw = read_text_or_stdin(seal_path)?;
            let seal: IntentSeal = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid IntentSeal JSON '{}': {e}", seal_path.display()))?;
            Some(seal)
        }
        None => None,
    };

    let signing_key = match params.key {
        Some(ref key_path) => load_signing_key_file(key_path)?,
        None => generate_ephemeral_signing_key()?,
    };

    // P0-2: Load trusted operator Ed25519 quorum keyset; fail closed when omitted unless
    // --insecure-dev-quorum is explicitly requested.
    let trusted_quorum_keys = match params.trusted_quorum_keys {
        Some(ref keys_path) => Some(load_trusted_quorum_keys_file(keys_path)?),
        None => None,
    };

    let commit_opts = CommitOptions {
        ssh_canary: SshCanaryConfig {
            confirm_canary: params.confirm_canary,
            recovery_window_secs: params.recovery_window,
            backup_ssh_port: params.backup_ssh_port,
            authorized_keys_rel_path: params.authorized_keys,
        },
        intent_seal,
        trusted_quorum_keys,
        allow_insecure_dev_quorum: params.insecure_dev_quorum,
        explicit_writes: None,
        committed_at_unix: None,
    };

    let receipt = TransactionEngine::commit_transaction(
        &playbook,
        &root_dir,
        &journal_dir,
        &commit_opts,
        &signing_key,
    )
    .map_err(|e| e.to_string())?;

    let receipt_json =
        serde_json::to_string_pretty(&receipt).map_err(|e| format!("serialize error: {e}"))?;
    if let Some(ref receipt_out) = params.receipt_out {
        write_text_file(receipt_out, &receipt_json)?;
    }

    if as_json {
        return Ok(receipt_json);
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        green_bold("SHEARWALL ATOMIC TRANSACTION COMMITTED", color)
    );
    let _ = writeln!(out, "  Transaction ID    : {}", receipt.txn_id);
    let _ = writeln!(out, "  Root Dir          : {}", root_dir.display());
    let _ = writeln!(out, "  Journal Dir       : {}", journal_dir.display());
    let _ = writeln!(out, "  Files Written     : {}", receipt.file_records.len());
    let _ = writeln!(
        out,
        "  Controls Applied  : {}",
        receipt.applied_control_ids.len()
    );
    let _ = writeln!(
        out,
        "  Anti-Lockout Guard: {}",
        receipt.anti_lockout_guard_status
    );
    let _ = writeln!(
        out,
        "  Signer Pubkey Hex : {}",
        receipt.signer_public_key_hex
    );
    if let Some(ref p) = params.receipt_out {
        let _ = writeln!(out, "  Receipt Saved To  : {}", p.display());
    }
    Ok(out)
}

fn cmd_rollback(
    receipt_path: &Path,
    journal_dir: &Path,
    root_dir: &Path,
    pubkey_hex: Option<&str>,
    as_json: bool,
    color: bool,
) -> Result<String, String> {
    let raw = read_text_or_stdin(receipt_path)?;
    let receipt: SignedReceipt = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse SignedReceipt JSON: {e}"))?;
    let vk = match pubkey_hex {
        Some(h) => Some(verifying_key_from_hex(h).map_err(|e| e.to_string())?),
        None => None,
    };

    let summary =
        TransactionEngine::rollback_transaction(&receipt, journal_dir, root_dir, vk.as_ref())
            .map_err(|e| e.to_string())?;

    if as_json {
        return serde_json::to_string_pretty(&summary).map_err(|e| e.to_string());
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        green_bold("SHEARWALL TRANSACTION ROLLBACK COMPLETE", color)
    );
    let _ = writeln!(out, "  Transaction ID     : {}", summary.txn_id);
    let _ = writeln!(
        out,
        "  Receipt Sig Valid  : {}",
        summary.receipt_signature_valid
    );
    let _ = writeln!(
        out,
        "  Pre-State Verified : {} file(s)",
        summary.verified_pre_state_hashes
    );
    let _ = writeln!(
        out,
        "  Files Restored     : {}",
        summary.restored_files.len()
    );
    let _ = writeln!(
        out,
        "  Created Removed    : {}",
        summary.removed_created_files.len()
    );
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn cmd_verify_evidence(
    kb: &KnowledgeBase,
    bundle_path: &Path,
    pubkey_hex: Option<&str>,
    verify_corpus_pin: bool,
    regulation: &str,
    tier_profile: Option<&str>,
    as_json: bool,
    color: bool,
) -> Result<String, String> {
    let raw = read_text_or_stdin(bundle_path)?;
    let bundle: EvidenceBundleV1 = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse EvidenceBundleV1 JSON: {e}"))?;
    let vk = match pubkey_hex {
        Some(h) => Some(verifying_key_from_hex(h).map_err(|e| e.to_string())?),
        None => None,
    };
    let expected_corpus = if verify_corpus_pin {
        Some(kb.corpus_blake3())
    } else {
        None
    };
    let opts = build_solver_options(Some(regulation), tier_profile)?;

    let res = EvidenceVerifier::verify_evidence_offline(
        &bundle,
        kb.controls(),
        expected_corpus,
        vk.as_ref(),
        &opts,
    )
    .map_err(|e| e.to_string())?;

    if as_json {
        return serde_json::to_string_pretty(&res).map_err(|e| e.to_string());
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        green_bold("SHEARWALL OFFLINE EVIDENCE VERIFICATION: VALID", color)
    );
    let _ = writeln!(out, "  Bundle Path        : {}", bundle_path.display());
    let _ = writeln!(out, "  Snapshot Integrity : OK");
    let _ = writeln!(
        out,
        "  Verdicts Verified  : {} (bit-exact)",
        res.verdicts_verified
    );
    let _ = writeln!(
        out,
        "  RTM Rows Verified  : {} (bit-exact)",
        res.rtm_rows_verified
    );
    let _ = writeln!(
        out,
        "  55-Reg Coverage    : {}",
        if res.regulatory_coverage_matches {
            "BIT-EXACT MATCH"
        } else {
            "MISMATCH"
        }
    );
    let _ = writeln!(out, "  Merkle Root BLAKE3 : {}", res.merkle_root_blake3);
    let _ = writeln!(out, "  Merkle Root SHA256 : {}", res.merkle_root_sha256);
    if let Some(pin_ok) = res.corpus_blake3_matches {
        let _ = writeln!(
            out,
            "  KB Corpus Pin      : {}",
            if pin_ok { "MATCHED" } else { "MISMATCH" }
        );
    }
    if let Some(sig_ok) = res.ed25519_signature_valid {
        let _ = writeln!(
            out,
            "  Ed25519 Signature  : {}",
            if sig_ok {
                "VERIFIED (verify_strict)"
            } else {
                "FAILED"
            }
        );
    }
    Ok(out)
}

fn cmd_verify_receipt(
    receipt_path: &Path,
    pubkey_hex: Option<&str>,
    as_json: bool,
    color: bool,
) -> Result<String, String> {
    let raw = read_text_or_stdin(receipt_path)?;
    let receipt: SignedReceipt = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse SignedReceipt JSON: {e}"))?;
    let vk = match pubkey_hex {
        Some(h) => Some(verifying_key_from_hex(h).map_err(|e| e.to_string())?),
        None => None,
    };

    TransactionEngine::verify_receipt(&receipt, vk.as_ref()).map_err(|e| e.to_string())?;

    if as_json {
        return serde_json::to_string_pretty(&json!({
            "valid": true,
            "txn_id": receipt.txn_id,
            "playbook_blake3": receipt.playbook_blake3,
            "payload_blake3": receipt.payload_blake3,
            "payload_sha256": receipt.payload_sha256,
            "signer_public_key_hex": receipt.signer_public_key_hex,
            "applied_controls": receipt.applied_control_ids.len(),
            "file_records": receipt.file_records.len(),
        }))
        .map_err(|e| e.to_string());
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        green_bold(
            "SHEARWALL TRANSACTION RECEIPT VERIFIED (Ed25519 verify_strict)",
            color
        )
    );
    let _ = writeln!(out, "  Transaction ID    : {}", receipt.txn_id);
    let _ = writeln!(
        out,
        "  Signer Public Key : {}",
        receipt.signer_public_key_hex
    );
    let _ = writeln!(out, "  Payload BLAKE3    : {}", receipt.payload_blake3);
    let _ = writeln!(
        out,
        "  Applied Controls  : {}",
        receipt.applied_control_ids.len()
    );
    let _ = writeln!(out, "  File Records      : {}", receipt.file_records.len());
    Ok(out)
}

fn cmd_explain(
    kb: &KnowledgeBase,
    control_id: &str,
    as_json: bool,
    color: bool,
) -> Result<String, String> {
    let ctrl = kb
        .control_by_id(control_id)
        .or_else(|| kb.control_by_id(&format!("SW-{control_id}")))
        .ok_or_else(|| format!("control '{control_id}' not found in knowledge base"))?;
    let meta = kb.control_metadata(&ctrl.id);
    let sources = kb.sources_for_control(ctrl);

    if as_json {
        let src_json: Vec<Value> = sources
            .iter()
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
        return serde_json::to_string_pretty(&json!({
            "control": ctrl,
            "metadata": meta,
            "primary_sources": src_json,
        }))
        .map_err(|e| e.to_string());
    }

    let mut out = String::with_capacity(2048);
    let tiers: Vec<&str> = ctrl.compute_tiers.iter().map(|t| t.short_code()).collect();
    let _ = writeln!(
        out,
        "{}",
        heading(&format!("{}  |  {}", ctrl.id, ctrl.title), color)
    );
    let _ = writeln!(
        out,
        "  Domain: {}  |  Tiers: [{}]  |  Profile: {}  |  Severity: {}  |  Blast: {}/100  |  Reversible: {}",
        ctrl.domain.display_name(),
        tiers.join(", "),
        ctrl.min_profile.slug(),
        ctrl.severity.slug().to_uppercase(),
        ctrl.blast_radius.score(),
        ctrl.reversible
    );
    let _ = writeln!(out, "\n  Summary        : {}", ctrl.summary);
    if let Some(m) = meta {
        if !m.attack_primitive.is_empty() {
            let _ = writeln!(
                out,
                "  Attack Class   : {}",
                red_bold(&m.attack_primitive, color)
            );
        }
        let _ = writeln!(
            out,
            "  Probe Key      : {} ({} {})",
            m.probe_key, m.probe_op, m.probe_expected
        );
        let _ = writeln!(out, "  Verify Command : {}", m.verify_cmd);
        let _ = writeln!(out, "  Rollback       : {}", m.rollback_cmd);
    }
    let _ = writeln!(out, "  Expected State : {}", ctrl.expected_state);

    if !ctrl.regulations.is_empty() {
        let _ = writeln!(out, "\n  Regulatory Clauses ({}):", ctrl.regulations.len());
        for r in &ctrl.regulations {
            let _ = writeln!(out, "    - {:<18} {}", r.regulation.slug(), r.clause);
        }
    }
    if !sources.is_empty() {
        let _ = writeln!(
            out,
            "\n  Primary Literature & Advisories ({}):",
            sources.len()
        );
        for s in sources {
            let year_s = s.year.map(|y| format!(" ({y})")).unwrap_or_default();
            let url_s = s.url.as_deref().unwrap_or("");
            let _ = writeln!(out, "    - [{}] {}{}  {}", s.id, s.title, year_s, url_s);
        }
    }
    Ok(out)
}

fn cmd_kb(
    kb: &KnowledgeBase,
    action: KbCommands,
    as_json: bool,
    color: bool,
) -> Result<String, String> {
    match action {
        KbCommands::Stats => {
            let stats = kb.stats();
            if as_json {
                return serde_json::to_string_pretty(&stats).map_err(|e| e.to_string());
            }
            let mut out = String::new();
            let _ = writeln!(
                out,
                "{}",
                heading("SHEARWALL EMBEDDED KNOWLEDGE BASE STATS", color)
            );
            let _ = writeln!(out, "  Controls          : {}", stats.total_controls);
            let _ = writeln!(out, "  Domains           : {}", stats.total_domains);
            let _ = writeln!(out, "  Primary Sources   : {}", stats.total_sources);
            let _ = writeln!(out, "  Built-In Profiles : {}", stats.total_profiles);
            let _ = writeln!(
                out,
                "  Regulations       : {} mapped ({} total clause links)",
                stats.total_regulations_covered, stats.total_clause_mappings
            );
            let _ = writeln!(
                out,
                "  Conflict Rules    : {} rules across {} controls",
                stats.total_conflict_rules, stats.controls_with_conflicts
            );
            let _ = writeln!(
                out,
                "  Safety Gates      : {} irreversible | {} quorum | {} anti-lockout | {} KEV",
                stats.irreversible_controls,
                stats.quorum_gated_controls,
                stats.anti_lockout_controls,
                stats.kev_priority_controls
            );
            let _ = writeln!(out, "  Corpus BLAKE3     : {}", stats.corpus_blake3);
            let _ = writeln!(out, "  Corpus SHA-256    : {}", stats.corpus_sha256);
            Ok(out)
        }
        KbCommands::Search {
            query,
            tier,
            domain,
            regulation,
            severity,
            workload,
            limit,
        } => {
            let mut q = SearchQuery::new();
            if !query.trim().is_empty() && query.trim() != "*" {
                q = q.with_text(query);
            }
            if let Some(t) = parse_opt_tier(tier.as_deref())? {
                q = q.with_tier(t);
            }
            if let Some(d) = domain {
                q = q.with_domain(ControlDomain::from_slug(&d).map_err(|e| e.to_string())?);
            }
            if let Some(r) = regulation {
                q = q.with_regulation(RegulationId::from_slug(&r).map_err(|e| e.to_string())?);
            }
            if let Some(s) = severity {
                q = q.with_severity(Severity::from_slug(&s).map_err(|e| e.to_string())?);
            }
            if let Some(w) = workload {
                q = q.with_workload(WorkloadTag::from_slug(&w).map_err(|e| e.to_string())?);
            }
            let matches = kb.search(&q);
            let shown: Vec<_> = matches.iter().take(limit.max(1)).copied().collect();

            if as_json {
                return serde_json::to_string_pretty(&json!({
                    "total_matches": matches.len(),
                    "returned": shown.len(),
                    "controls": shown,
                }))
                .map_err(|e| e.to_string());
            }
            let mut out = String::new();
            let _ = writeln!(
                out,
                "{}",
                heading(
                    &format!(
                        "SHEARWALL KB SEARCH ({} matches, showing {})",
                        matches.len(),
                        shown.len()
                    ),
                    color
                )
            );
            for c in shown {
                let tiers: Vec<&str> = c.compute_tiers.iter().map(|t| t.short_code()).collect();
                let _ = writeln!(
                    out,
                    "  {:<12} [{}] ({:<10}) {}",
                    c.id,
                    c.severity.slug().to_uppercase(),
                    tiers.join(","),
                    c.title
                );
            }
            Ok(out)
        }
        KbCommands::Sources { kind, tier, limit } => {
            let tier_filter = parse_opt_tier(tier.as_deref())?;
            let kind_filter = match kind.as_deref() {
                Some(k) => Some(parse_source_kind(k)?),
                None => None,
            };
            let filtered: Vec<_> = kb
                .sources()
                .iter()
                .filter(|s| kind_filter.is_none_or(|k| s.kind == k))
                .filter(|s| {
                    tier_filter.is_none_or(|t| {
                        kb.source_metadata(&s.id)
                            .is_some_and(|m| m.tiers.contains(&t))
                    })
                })
                .collect();
            let shown: Vec<_> = filtered.iter().take(limit.max(1)).copied().collect();
            if as_json {
                return serde_json::to_string_pretty(&json!({
                    "total_matches": filtered.len(),
                    "returned": shown.len(),
                    "sources": shown,
                }))
                .map_err(|e| e.to_string());
            }
            let mut out = String::new();
            let _ = writeln!(
                out,
                "{}",
                heading(
                    &format!(
                        "SHEARWALL PRIMARY LITERATURE SOURCES ({} matched, showing {})",
                        filtered.len(),
                        shown.len()
                    ),
                    color
                )
            );
            for s in shown {
                let year_s = s
                    .year
                    .map(|y| format!("{y}"))
                    .unwrap_or_else(|| String::from("n/a"));
                let _ = writeln!(out, "  {:<28} ({})  {}", s.id, year_s, s.title);
            }
            Ok(out)
        }
        KbCommands::Domains => {
            let domains: Vec<Value> = ControlDomain::ALL
                .iter()
                .map(|&d| {
                    let count = kb.controls_by_domain(d).len();
                    json!({
                        "slug": d.slug(),
                        "prefix": d.id_prefix(),
                        "display_name": d.display_name(),
                        "controls_count": count,
                    })
                })
                .collect();
            if as_json {
                return serde_json::to_string_pretty(&json!({
                    "total_domains": domains.len(),
                    "domains": domains,
                }))
                .map_err(|e| e.to_string());
            }
            let mut out = String::new();
            let _ = writeln!(
                out,
                "{}",
                heading("SHEARWALL 18 TECHNICAL HARDENING DOMAINS", color)
            );
            for (idx, &d) in ControlDomain::ALL.iter().enumerate() {
                let count = kb.controls_by_domain(d).len();
                let _ = writeln!(
                    out,
                    "  {:>2}. {:<26} [SW-{:<4}]  {:>2} controls  {}",
                    idx + 1,
                    d.slug(),
                    d.id_prefix(),
                    count,
                    d.display_name()
                );
            }
            Ok(out)
        }
    }
}

fn parse_source_kind(raw: &str) -> Result<SourceKind, String> {
    match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
        "paper" => Ok(SourceKind::Paper),
        "cve" => Ok(SourceKind::Cve),
        "rfc" => Ok(SourceKind::Rfc),
        "standard" => Ok(SourceKind::Standard),
        "advisory" => Ok(SourceKind::Advisory),
        "writeup" | "blog" => Ok(SourceKind::Writeup),
        "kernel-doc" | "kernel" => Ok(SourceKind::KernelDoc),
        other => Err(format!("unknown source kind '{other}'")),
    }
}

fn cmd_profiles(
    kb: &KnowledgeBase,
    show: Option<&str>,
    tier: Option<&str>,
    as_json: bool,
    color: bool,
) -> Result<String, String> {
    if let Some(pid) = show {
        let p = kb
            .profile_by_id(pid)
            .ok_or_else(|| format!("unknown profile ID '{pid}'"))?;
        if as_json {
            return serde_json::to_string_pretty(p).map_err(|e| e.to_string());
        }
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{}",
            heading(&format!("{}  |  {}", p.id, p.title), color)
        );
        let _ = writeln!(
            out,
            "  Tier: {}  |  Profile: {}  |  OS/Arch: {:?}/{:?}",
            p.tier.display_name(),
            p.profile.slug(),
            p.os,
            p.arch
        );
        let _ = writeln!(out, "  Description  : {}", p.description);
        if p.sram_kib.is_some() || p.flash_kib.is_some() {
            let _ = writeln!(
                out,
                "  MCU Budget   : SRAM={:?} KiB | Flash={:?} KiB | Max ISR={:?} us",
                p.sram_kib, p.flash_kib, p.max_isr_latency_us
            );
        }
        let wls: Vec<&str> = p.workloads.iter().map(|w| w.slug()).collect();
        let regs: Vec<&str> = p.regulations.iter().map(|r| r.slug()).collect();
        let _ = writeln!(out, "  Workloads    : [{}]", wls.join(", "));
        let _ = writeln!(out, "  Regulations  : [{}]", regs.join(", "));
        let _ = writeln!(out, "  Sample Facts : {}", p.sample_facts.len());
        return Ok(out);
    }

    let tier_filter = parse_opt_tier(tier)?;
    let profiles: Vec<_> = kb
        .profiles()
        .iter()
        .filter(|p| tier_filter.is_none_or(|t| p.tier == t))
        .collect();

    if as_json {
        return serde_json::to_string_pretty(&json!({
            "total_profiles": profiles.len(),
            "profiles": profiles,
        }))
        .map_err(|e| e.to_string());
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        heading(
            &format!(
                "SHEARWALL BUILT-IN SILICON-TO-SUPERCLUSTER PROFILES ({})",
                profiles.len()
            ),
            color
        )
    );
    for p in profiles {
        let _ = writeln!(
            out,
            "  {:<30} [{}] ({:<12}) {}",
            p.id,
            p.tier.short_code(),
            p.profile.slug(),
            p.title
        );
    }
    let _ = writeln!(
        out,
        "\nInspect any profile with: shearwall profiles --show <PROFILE_ID>"
    );
    Ok(out)
}
