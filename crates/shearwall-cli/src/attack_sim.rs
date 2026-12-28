//! `shearwall attack-sim`: Exploit-Chain Kill Graph & Exact Minimum Control Cut CLI engine.
//!
//! Simulates real-world multi-step compromise chains against a live host, offline target
//! directory, sealed snapshot, or built-in profile, renders high-signal ANSI Kill Graphs
//! and Exact Min-Cut ROI tables, exports zero-JS standalone HTML+SVG reports, ingests
//! offline BORESIGHT KEV feeds, and exports METAMORPH PoV verification targets.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde_json::json;
use shearwall_core::{
    assess_snapshot, build_metamorph_targets, simulate_attack_paths, AttackSimOptions,
    AttackSimReport, BlastRadius, Severity, SolverOptions, SystemSnapshot,
};
use shearwall_emit::{emit_artifact, EmitContext, EmitTarget};
use shearwall_kb::KnowledgeBase;

use crate::style::{amber_bold, green_bold, heading, muted, red_bold, short_hex};
use crate::write_text_file;

/// Threshold for `--fail-on-reachable <critical|high|medium>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachableFailThreshold {
    /// Exit non-zero if any Critical exploit chain is reachable.
    Critical,
    /// Exit non-zero if any Critical or High exploit chain is reachable.
    High,
    /// Exit non-zero if any Critical, High, or Medium exploit chain is reachable.
    Medium,
}

impl ReachableFailThreshold {
    /// Parses a CLI severity gate string.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" | "crit" => Ok(Self::Critical),
            "high" => Ok(Self::High),
            "medium" | "med" | "any" => Ok(Self::Medium),
            other => Err(format!(
                "invalid --fail-on-reachable threshold '{other}'; expected 'critical', 'high', or 'medium'"
            )),
        }
    }

    /// Returns `true` when `sim` violates this severity gate.
    #[must_use]
    pub fn is_violated_by(self, sim: &AttackSimReport) -> bool {
        let Some(highest) = sim.highest_reachable_severity else {
            return false;
        };
        match self {
            Self::Critical => highest == Severity::Critical,
            Self::High => matches!(highest, Severity::Critical | Severity::High),
            Self::Medium => matches!(
                highest,
                Severity::Critical | Severity::High | Severity::Medium
            ),
        }
    }
}

/// Parameters controlling [`run_attack_sim`].
#[derive(Debug, Clone)]
pub struct AttackSimCliParams<'a> {
    /// Sealed target snapshot.
    pub snapshot: &'a SystemSnapshot,
    /// Solver options (profile override / regulation filter).
    pub solver_opts: &'a SolverOptions,
    /// When `true` (default), `ManualVerify` controls count as open hops (fail-closed).
    pub strict_unverified: bool,
    /// Optional maximum operational blast radius for candidate cut controls.
    pub max_blast_radius: Option<u8>,
    /// Optional hard limit on number of cut controls.
    pub cut_budget: Option<usize>,
    /// Optional path to offline BORESIGHT KEV CVE feed (JSON or newline-delimited CVEs).
    pub boresight_kev_path: Option<&'a Path>,
    /// Optional output path for standalone zero-JS inline-SVG Kill Graph HTML.
    pub out_html: Option<&'a Path>,
    /// Optional output path for METAMORPH verification target JSON export.
    pub export_metamorph_targets: Option<&'a Path>,
    /// Optional severity gate failing with non-zero exit status.
    pub fail_on_reachable: Option<ReachableFailThreshold>,
    /// Emit machine-readable JSON output.
    pub as_json: bool,
    /// Use ANSI terminal colors.
    pub color: bool,
}

/// Outcome of [`run_attack_sim`].
#[derive(Debug, Clone)]
pub struct AttackSimOutcome {
    /// Rendered ANSI or JSON stdout output.
    pub rendered: String,
    /// Structured simulation report.
    pub report: AttackSimReport,
    /// Whether the configured `--fail-on-reachable` gate was violated.
    pub gate_violated: bool,
}

/// Runs `shearwall attack-sim` end-to-end.
pub fn run_attack_sim(
    kb: &KnowledgeBase,
    params: &AttackSimCliParams<'_>,
) -> Result<AttackSimOutcome, String> {
    let assessment = assess_snapshot(params.snapshot, kb.controls(), params.solver_opts)
        .map_err(|e| e.to_string())?;

    let kev_cves = match params.boresight_kev_path {
        Some(path) => load_boresight_kev_cves(path)?,
        None => BTreeSet::new(),
    };

    let sim_opts = AttackSimOptions {
        strict_unverified: params.strict_unverified,
        max_blast_radius: params
            .max_blast_radius
            .map(|b| BlastRadius::new(b.min(100))),
        cut_budget: params.cut_budget,
        boresight_kev_cves: kev_cves,
    };

    let sim = simulate_attack_paths(&assessment, kb.controls(), kb.attack_chains(), &sim_opts);

    if let Some(html_path) = params.out_html {
        let ctx = EmitContext::new(params.snapshot, &assessment, kb.controls())
            .with_kb_corpus_blake3(kb.corpus_blake3())
            .with_attack_sim(&sim)
            .with_ansi_color(false);
        let art = emit_artifact(EmitTarget::AttackSimHtml, &ctx).map_err(|e| e.to_string())?;
        write_text_file(html_path, &art.content)?;
    }

    if let Some(meta_path) = params.export_metamorph_targets {
        let export = build_metamorph_targets(&sim);
        let json_str = serde_json::to_string_pretty(&export)
            .map_err(|e| format!("failed to serialize METAMORPH target export: {e}"))?;
        write_text_file(meta_path, &json_str)?;
    }

    let gate_violated = params
        .fail_on_reachable
        .is_some_and(|t| t.is_violated_by(&sim));

    let rendered = if params.as_json {
        let payload = json!({
            "attack_sim": sim,
            "gate_violated": gate_violated,
            "out_html": params.out_html.map(|p| p.display().to_string()),
            "metamorph_targets_out": params.export_metamorph_targets.map(|p| p.display().to_string()),
        });
        serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize attack-sim JSON: {e}"))?
    } else {
        render_attack_sim_ansi(params.snapshot, &sim, params, params.color)
    };

    Ok(AttackSimOutcome {
        rendered,
        report: sim,
        gate_violated,
    })
}

/// Parses CVE identifiers (`CVE-YYYY-NNNN...`) from an offline BORESIGHT JSON export or text file.
pub fn load_boresight_kev_cves(path: &Path) -> Result<BTreeSet<String>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read --boresight-kev '{}': {e}", path.display()))?;
    let mut cves = BTreeSet::new();

    // Scan uppercase tokens matching `CVE-YYYY-NNNN` regardless of JSON/CSV/plain layout.
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i + 9 <= bytes.len() {
        if bytes[i..i + 4].eq_ignore_ascii_case(b"CVE-") {
            let mut j = i + 4;
            let mut year_digits = 0usize;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                year_digits += 1;
                j += 1;
            }
            if year_digits == 4 && j < bytes.len() && bytes[j] == b'-' {
                j += 1;
                let id_start = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j >= id_start + 4 {
                    if let Ok(token) = std::str::from_utf8(&bytes[i..j]) {
                        cves.insert(token.to_ascii_uppercase());
                    }
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }

    Ok(cves)
}

fn render_attack_sim_ansi(
    snap: &SystemSnapshot,
    sim: &AttackSimReport,
    params: &AttackSimCliParams<'_>,
    color: bool,
) -> String {
    let mut out = String::with_capacity(4096);
    let bar = "================================================================================";
    let _ = writeln!(out, "{}", heading(bar, color));
    let _ = writeln!(
        out,
        "{}  |  {}",
        heading(
            "SHEARWALL EXPLOIT-CHAIN KILL GRAPH & EXACT MINIMUM CONTROL CUT",
            color
        ),
        sim.tier.display_name()
    );
    let _ = writeln!(out, "{}", heading(bar, color));

    let reach_badge = if sim.reachable_chains_count == 0 {
        green_bold("0 REACHABLE (ALL PATHS BLOCKED)", color)
    } else if sim.reachable_critical_count > 0 {
        red_bold(
            &format!(
                "{} / {} REACHABLE ({} CRITICAL, {} HIGH, {} CISA KEV)",
                sim.reachable_chains_count,
                sim.applicable_chains,
                sim.reachable_critical_count,
                sim.reachable_high_count,
                sim.reachable_kev_count
            ),
            color,
        )
    } else {
        amber_bold(
            &format!(
                "{} / {} REACHABLE ({} HIGH, {} CISA KEV)",
                sim.reachable_chains_count,
                sim.applicable_chains,
                sim.reachable_high_count,
                sim.reachable_kev_count
            ),
            color,
        )
    };

    let _ = writeln!(
        out,
        "Target   : {}  |  Snapshot: {}  |  Mode: {}",
        snap.collector.target_label,
        short_hex(&sim.snapshot_blake3, 16),
        if sim.strict_unverified {
            "strict-unverified (fail-closed)"
        } else {
            "confirmed-only"
        }
    );
    let _ = writeln!(
        out,
        "Exposure : {reach_badge}  |  Total Reachable Risk: {} bps",
        sim.total_reachable_risk_bps
    );
    let _ = writeln!(
        out,
        "Min-Cut  : {} control(s) sever {}/{} chains (solver: {}, blast: {}, clauses unlocked: {})",
        sim.min_cut.selected_controls.len(),
        sim.min_cut.chains_severed,
        sim.min_cut.chains_total_reachable,
        sim.min_cut.solver_mode,
        sim.min_cut.total_blast_penalty,
        sim.min_cut.regulatory_clauses_unlocked
    );
    let _ = writeln!(out);

    // 1. Exploit Chains
    let _ = writeln!(
        out,
        "{}",
        heading("[1] EVALUATED MULTI-STEP EXPLOIT CHAINS", color)
    );
    for chain in &sim.chains {
        let status = if chain.reachable {
            red_bold("[REACHABLE]", color)
        } else {
            green_bold("[BLOCKED  ]", color)
        };
        let kev = if chain.cisa_kev {
            format!(" {}", red_bold("[KEV]", color))
        } else {
            String::new()
        };
        let cves = if chain.cve_refs.is_empty() {
            String::new()
        } else {
            format!(" ({})", chain.cve_refs.join(", "))
        };
        let _ = writeln!(
            out,
            "  {} {} {:<8} {} ({} bps){}{}",
            status,
            chain.chain_id,
            chain.severity.slug().to_ascii_uppercase(),
            chain.name,
            chain.risk_bps,
            kev,
            cves
        );
        let stage_chain: Vec<String> = chain
            .stages
            .iter()
            .map(|s| {
                let mark = if s.open { "OPEN" } else { "BLOCK" };
                format!("{}:{}[{}]", s.stage_id, s.technique_id, mark)
            })
            .collect();
        let _ = writeln!(out, "      Path   : {}", stage_chain.join(" -> "));
        if chain.reachable {
            let _ = writeln!(
                out,
                "      Impact : {}  |  Cuts: [{}]",
                chain.terminal_impact,
                chain.candidate_cuts.join(", ")
            );
        } else if !chain.blocked_by_controls.is_empty() {
            let _ = writeln!(
                out,
                "      Blocked: [{}]",
                chain.blocked_by_controls.join(", ")
            );
        }
    }

    // 2. Exact Minimum Control Cut Plan
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}",
        heading(
            "[2] EXACT MINIMUM CONTROL CUT (STEPWISE RISK-COLLAPSE ROI)",
            color
        )
    );
    if sim.min_cut.selected_controls.is_empty() {
        let _ = writeln!(
            out,
            "  {}",
            green_bold(
                "Zero remediation cuts needed - all applicable exploit chains are blocked.",
                color
            )
        );
    } else {
        for act in &sim.min_cut.selected_controls {
            let _ = writeln!(
                out,
                "  #{:<2} {:<12} {:<8} blast:{:>2} eff:{:>2} | severs [{}] (-{} bps -> {} chains left)",
                act.rank,
                green_bold(&act.control_id, color),
                act.severity.slug().to_ascii_uppercase(),
                act.blast_radius.score(),
                act.effort_score,
                act.chains_severed_incrementally.join(", "),
                act.risk_reduction_bps,
                act.cumulative_chains_remaining
            );
            let _ = writeln!(out, "      {}", act.title);
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "  {}", muted("Stepwise ROI Curve:", color));
        for pt in &sim.min_cut.stepwise_roi_curve {
            let step_lbl = pt.applied_control_id.as_deref().unwrap_or("Baseline   ");
            let _ = writeln!(
                out,
                "    Step {:<2} ({:<12}): {:>2} reachable chain(s) | residual {:>5} bps | {:>3}% risk eliminated",
                pt.step,
                step_lbl,
                pt.reachable_chains,
                pt.residual_risk_bps,
                pt.risk_eliminated_pct
            );
        }
    }

    if let Some(p) = params.out_html {
        let _ = writeln!(
            out,
            "\n  {} Standalone Zero-JS Kill-Graph HTML -> {}",
            green_bold("[SAVED]", color),
            p.display()
        );
    }
    if let Some(p) = params.export_metamorph_targets {
        let _ = writeln!(
            out,
            "  {} METAMORPH Verification Targets JSON -> {}",
            green_bold("[SAVED]", color),
            p.display()
        );
    }
    out
}
