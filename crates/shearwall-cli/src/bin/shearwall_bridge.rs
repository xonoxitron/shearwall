#![forbid(unsafe_code)]
//! `shearwall-bridge`: Standalone drop-in read-only target regulatory coverage oracle.
//!
//! Drop this single static binary onto any Linux, macOS, or Windows target (or point it
//! at an offline firmware/IaC directory or piped collector JSON) to immediately report
//! which of SHEARWALL's 55 global regulations are Covered, Partially Covered, Uncovered,
//! or Not Applicable in the target's current state.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use shearwall_cli::attack_sim::ReachableFailThreshold;
use shearwall_cli::bridge::{
    execute_bridge_with_gates, render_collector, BridgeOptions, BridgeOutcome, BridgeSource,
    BridgeSummaryFormat, BRIDGE_EXIT_OK,
};
use shearwall_cli::style::should_use_color;
use shearwall_cli::write_text_file;
use shearwall_core::ComputeTier;
use shearwall_kb::KnowledgeBase;

/// Standalone read-only target regulatory coverage bridge for SHEARWALL.
#[derive(Debug, Parser)]
#[command(
    name = "shearwall-bridge",
    version,
    about = "Drop-in read-only target regulatory coverage oracle (55 global regulations, T0 MCU -> T5 Supercluster)",
    long_about = "Probes a live host, offline firmware/IaC directory, or piped collector payload strictly read-only and immediately reports which global regulations are Covered, Partially Covered, Uncovered, or Not Applicable."
)]
struct BridgeCli {
    /// Probe the live local host read-only (default when no other input source is given).
    #[arg(long)]
    live: bool,

    /// Inspect an offline target firmware, config, container, IaC, or BMC directory.
    #[arg(long, value_name = "DIR")]
    target_dir: Option<PathBuf>,

    /// Ingest a shearwall.bridge/v1 payload or shearwall.snapshot/v1 file (use '-' for stdin).
    #[arg(long, alias = "from-payload", value_name = "FILE|-")]
    from_snapshot: Option<PathBuf>,

    /// Evaluate a built-in SHEARWALL reference profile ID (e.g., t0_esp32s3_wifi_web).
    #[arg(long, value_name = "PROFILE_ID")]
    profile: Option<String>,

    /// Emit a zero-install target collector script or freestanding C99 MCU header ('sh', 'macos-sh', 'ps1', 'mcu-c').
    #[arg(long, value_name = "sh|macos-sh|ps1|mcu-c")]
    emit_collector: Option<String>,

    /// Optional output path when using --emit-collector.
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,

    /// Emit only the cryptographically sealed shearwall.snapshot/v1 JSON without regulatory scoring.
    #[arg(long)]
    snapshot_only: bool,

    /// Also save the sealed shearwall.snapshot/v1 JSON to a file.
    #[arg(long, value_name = "FILE")]
    snapshot_out: Option<PathBuf>,

    /// Filter regulations ('all' or comma-separated slugs such as 'eu-cra,en-18031,nis2,iso27001,rand-sl').
    #[arg(long, default_value = "all", value_name = "SLUG|all")]
    regulation: String,

    /// Hardening profile intensity override ('l1-baseline', 'l2-hardened', 'l3-paranoid', 'l4-airgapped').
    #[arg(long, value_name = "PROFILE")]
    tier_profile: Option<String>,

    /// Optional explicit compute tier override ('t0'..'t5').
    #[arg(long, value_name = "TIER")]
    tier: Option<String>,

    /// Disable automatic privacy redaction (for isolated local audits only).
    #[arg(long)]
    no_redact: bool,

    /// Disable ANSI color codes in terminal output.
    #[arg(long)]
    no_color: bool,

    /// Exit with code 2 if overall posture score percentage is below this threshold (e.g. 90.0).
    #[arg(long, value_name = "PCT")]
    fail_under: Option<f64>,

    /// Exit with code 3 if any listed regulation slug is NOT Covered (e.g. 'eu-cra,en-18031').
    #[arg(long, value_name = "SLUG[,SLUG2...]")]
    require_regulation: Option<String>,

    /// Exit with code 4 if any evaluated regulation has blocking critical control failures.
    #[arg(long)]
    fail_on_critical_blocker: bool,

    /// Exit with code 4 if any exploit chain at or above this severity is reachable ('critical', 'high', 'medium').
    #[arg(long, value_name = "critical|high|medium")]
    fail_on_reachable_chain: Option<String>,

    /// Terminal/CI summary layout ('exec', 'table', or 'github-md').
    #[arg(long, default_value = "exec", value_name = "exec|table|github-md")]
    summary_format: String,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let cli = BridgeCli::parse();
    match run(cli) {
        Ok(outcome) => {
            print!("{}", outcome.output);
            if !outcome.output.ends_with('\n') {
                println!();
            }
            for reason in &outcome.gate_failures {
                eprintln!("shearwall-bridge gate failed: {reason}");
            }
            ExitCode::from(outcome.exit_code)
        }
        Err(err) => {
            eprintln!("shearwall-bridge error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: BridgeCli) -> Result<BridgeOutcome, String> {
    if let Some(ref collector_kind) = cli.emit_collector {
        let script = render_collector(collector_kind)?;
        if let Some(ref out_path) = cli.out {
            write_text_file(out_path, &script)?;
            return Ok(BridgeOutcome {
                output: format!(
                    "Wrote bridge collector ({collector_kind}) to {}",
                    out_path.display()
                ),
                exit_code: BRIDGE_EXIT_OK,
                gate_failures: Vec::new(),
            });
        }
        return Ok(BridgeOutcome {
            output: script,
            exit_code: BRIDGE_EXIT_OK,
            gate_failures: Vec::new(),
        });
    }

    let kb = KnowledgeBase::embedded().map_err(|e| format!("failed to load KB: {e}"))?;

    let tier_override = match cli.tier.as_deref() {
        Some(t) => Some(ComputeTier::from_slug(t).map_err(|e| e.to_string())?),
        None => None,
    };
    let chain_thresh = match cli.fail_on_reachable_chain.as_deref() {
        Some(s) => Some(ReachableFailThreshold::parse(s)?),
        None => None,
    };
    let summary_format = BridgeSummaryFormat::parse(&cli.summary_format)?;

    let source = if let Some(path) = cli.from_snapshot {
        BridgeSource::FromSnapshot(path)
    } else if let Some(dir) = cli.target_dir {
        BridgeSource::TargetDir(dir)
    } else if let Some(profile_id) = cli.profile {
        BridgeSource::Profile(profile_id)
    } else {
        let _ = cli.live;
        BridgeSource::Live
    };

    let opts = BridgeOptions {
        source,
        regulation: Some(cli.regulation),
        tier_profile: cli.tier_profile,
        tier_override,
        redact: !cli.no_redact,
        snapshot_out: cli.snapshot_out,
        snapshot_only: cli.snapshot_only,
        json: cli.json,
        use_color: should_use_color(cli.no_color),
        fail_under: cli.fail_under,
        require_regulation: cli.require_regulation,
        fail_on_critical_blocker: cli.fail_on_critical_blocker,
        fail_on_reachable_chain: chain_thresh,
        summary_format,
    };

    execute_bridge_with_gates(kb, &opts)
}
