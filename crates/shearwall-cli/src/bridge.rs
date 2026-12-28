//! Shared Target Regulatory Coverage Bridge engine powering both `shearwall bridge`
//! and the standalone `shearwall-bridge` drop-in binary.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::PathBuf;

use serde_json::json;
use shearwall_core::{
    assess_snapshot, AssessmentReport, ComputeTier, CoverageStatus, HardeningProfile, PostureGrade,
    ProductProvenance, RegulationId, RegulationVerdict, SystemSnapshot,
};
use shearwall_kb::KnowledgeBase;
use shearwall_probe::{
    emit_bridge_collector, parse_bridge_payload_with_options, probe_live_host, probe_target_dir,
    BridgeCollectorKind, BridgeParseOptions, LiveProbeOptions, OfflineProbeOptions,
    RedactionConfig,
};

use crate::style::{
    amber_bold, ascii_bar, format_bps, green_bold, heading, muted, red_bold, short_hex,
};
use crate::{build_solver_options, read_text_or_stdin, write_text_file};

/// Input acquisition source for the target regulatory bridge.
#[derive(Debug, Clone)]
pub enum BridgeSource {
    /// Read-only live local host introspection.
    Live,
    /// Offline firmware, IaC, container, or config directory inspection.
    TargetDir(PathBuf),
    /// Existing `shearwall.bridge/v1` payload or `shearwall.snapshot/v1` file (or `-` for stdin).
    FromSnapshot(PathBuf),
    /// Built-in reference target profile ID.
    Profile(String),
}

/// Options configuring a single bridge execution.
#[derive(Debug, Clone)]
pub struct BridgeOptions {
    /// Target input acquisition source.
    pub source: BridgeSource,
    /// Optional regulation filter expression (`"all"` or comma-separated slugs).
    pub regulation: Option<String>,
    /// Hardening profile override (`l1..l4`, defaults to `l2-hardened`).
    pub tier_profile: Option<String>,
    /// Optional explicit compute tier override (`t0..t5`).
    pub tier_override: Option<ComputeTier>,
    /// Privacy redaction toggle (`true` by default).
    pub redact: bool,
    /// Optional output path where the sealed `shearwall.snapshot/v1` JSON is written.
    pub snapshot_out: Option<PathBuf>,
    /// Emit ONLY the sealed `shearwall.snapshot/v1` JSON (skipping regulatory evaluation).
    pub snapshot_only: bool,
    /// Emit machine-readable JSON output instead of ANSI terminal tables.
    pub json: bool,
    /// Enable ANSI SGR colors in human terminal output.
    pub use_color: bool,
}

/// Emits a zero-install target collector script or freestanding C99 MCU header (`sh`, `ps1`, `mcu-c`).
pub fn render_collector(kind_str: &str) -> Result<String, String> {
    let kind = match kind_str.trim().to_ascii_lowercase().as_str() {
        "sh" | "posix-sh" | "posix_sh" => BridgeCollectorKind::PosixSh,
        "ps1" | "powershell" => BridgeCollectorKind::PowerShell,
        "mcu-c" | "mcu-c99" | "mcu_c" | "c99" | "c" => BridgeCollectorKind::McuC99Header,
        other => {
            return Err(format!(
                "unknown bridge collector '{other}'; expected 'sh', 'ps1', or 'mcu-c'"
            ));
        }
    };
    Ok(emit_bridge_collector(kind))
}

/// Executes the read-only target bridge workflow and returns the formatted terminal or JSON output.
pub fn execute_bridge(kb: &KnowledgeBase, opts: &BridgeOptions) -> Result<String, String> {
    let solver_opts =
        build_solver_options(opts.regulation.as_deref(), opts.tier_profile.as_deref())?;
    let default_profile = solver_opts
        .profile_override
        .unwrap_or(HardeningProfile::L2Hardened);

    let snapshot = match &opts.source {
        BridgeSource::Live => {
            let live_opts = LiveProbeOptions {
                profile: default_profile,
                tier_override: opts.tier_override,
                network_exposure: None,
                redaction: RedactionConfig {
                    enabled: opts.redact,
                    salt: None,
                },
                provenance: ProductProvenance::default(),
                parent_snapshot_blake3: None,
                captured_at_unix: None,
                sysroot: None,
            };
            probe_live_host(&live_opts).map_err(|e| e.to_string())?
        }
        BridgeSource::TargetDir(dir) => {
            let off_opts = OfflineProbeOptions {
                profile: default_profile,
                tier_override: opts.tier_override,
                network_exposure: None,
                redaction: RedactionConfig {
                    enabled: opts.redact,
                    salt: None,
                },
                provenance: ProductProvenance::default(),
                parent_snapshot_blake3: None,
                captured_at_unix: None,
            };
            probe_target_dir(dir, &off_opts).map_err(|e| e.to_string())?
        }
        BridgeSource::FromSnapshot(path) => {
            let raw = read_text_or_stdin(path)?;
            let parse_opts = BridgeParseOptions {
                default_profile,
                redaction: RedactionConfig {
                    enabled: opts.redact,
                    salt: None,
                },
                provenance: ProductProvenance::default(),
                parent_snapshot_blake3: None,
            };
            parse_bridge_payload_with_options(&raw, &parse_opts).map_err(|e| e.to_string())?
        }
        BridgeSource::Profile(profile_id) => {
            let builtin = kb
                .profile_by_id(profile_id)
                .ok_or_else(|| format!("unknown built-in profile '{profile_id}'"))?;
            builtin
                .try_to_sample_snapshot()
                .map_err(|e| format!("failed to synthesize profile snapshot: {e}"))?
        }
    };

    if let Some(ref snap_out) = opts.snapshot_out {
        let snap_json = serde_json::to_string_pretty(&snapshot)
            .map_err(|e| format!("failed to serialize snapshot: {e}"))?;
        write_text_file(snap_out, &snap_json)?;
    }

    if opts.snapshot_only {
        return serde_json::to_string_pretty(&snapshot)
            .map_err(|e| format!("failed to serialize snapshot: {e}"));
    }

    let report =
        assess_snapshot(&snapshot, kb.controls(), &solver_opts).map_err(|e| e.to_string())?;
    let filter_set: BTreeSet<RegulationId> = if solver_opts.regulation_filter.is_empty() {
        RegulationId::ALL.iter().copied().collect()
    } else {
        solver_opts.regulation_filter.iter().copied().collect()
    };

    if opts.json {
        render_bridge_json(&snapshot, &report, &filter_set)
    } else {
        Ok(render_bridge_ansi(
            &snapshot,
            &report,
            &filter_set,
            opts.use_color,
        ))
    }
}

/// Renders a machine-readable JSON Regulatory Coverage Matrix report for `shearwall-bridge`.
pub fn render_bridge_json(
    snapshot: &SystemSnapshot,
    report: &AssessmentReport,
    scope: &BTreeSet<RegulationId>,
) -> Result<String, String> {
    let mut covered = Vec::new();
    let mut partially_covered = Vec::new();
    let mut uncovered = Vec::new();
    let mut not_applicable = Vec::new();

    for (&reg, v) in &report.regulatory_coverage.verdicts {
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
            "status": v.status,
            "applicable_clauses": v.applicable_clauses,
            "covered_clauses": v.covered_clauses,
            "compensated_clauses": v.compensated_clauses,
            "coverage_bps": v.coverage_bps,
            "coverage_pct": v.coverage_pct,
            "blocking_criticals": v.blocking_criticals,
            "missing_clauses": v.missing_clauses,
            "top_remediation_ids": v.top_remediation_ids,
            "rationale": v.rationale,
        });
        match v.status {
            CoverageStatus::Covered => covered.push(entry),
            CoverageStatus::PartiallyCovered => partially_covered.push(entry),
            CoverageStatus::Uncovered => uncovered.push(entry),
            CoverageStatus::NotApplicable => not_applicable.push(entry),
        }
    }

    let payload = json!({
        "schema_version": "shearwall.bridge-report/v1",
        "target": {
            "label": snapshot.collector.target_label,
            "probe_mode": snapshot.collector.probe_mode,
            "tier": report.tier,
            "profile": report.profile,
            "os": snapshot.footprint.os,
            "arch": snapshot.footprint.arch,
            "facts_observed": snapshot.facts.len(),
            "privacy_redacted": snapshot.redaction.enabled,
            "snapshot_blake3": report.snapshot_blake3,
            "snapshot_sha256": report.snapshot_sha256,
        },
        "posture": {
            "overall_score_bps": report.overall_score_bps,
            "overall_score_pct": report.overall_score_pct,
            "grade": report.grade.as_str(),
            "active_controls": report.playbook.steps.len(),
            "remediation_actions_pending": report.remediation_queue.len(),
        },
        "summary": {
            "total_evaluated": covered.len() + partially_covered.len() + uncovered.len() + not_applicable.len(),
            "covered": covered.len(),
            "partially_covered": partially_covered.len(),
            "uncovered": uncovered.len(),
            "not_applicable": not_applicable.len(),
        },
        "covered": covered,
        "partially_covered": partially_covered,
        "uncovered": uncovered,
        "not_applicable": not_applicable,
        "top_remediations": report.remediation_queue.iter().take(10).collect::<Vec<_>>(),
    });

    serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("failed to serialize bridge JSON report: {e}"))
}

/// Renders a crisp 4-section Covered / Partially Covered / Uncovered / Not Applicable
/// regulatory coverage report for terminal operators.
#[must_use]
pub fn render_bridge_ansi(
    snapshot: &SystemSnapshot,
    report: &AssessmentReport,
    scope: &BTreeSet<RegulationId>,
    color: bool,
) -> String {
    let mut covered: Vec<&RegulationVerdict> = Vec::new();
    let mut partial: Vec<&RegulationVerdict> = Vec::new();
    let mut uncovered: Vec<&RegulationVerdict> = Vec::new();
    let mut not_app: Vec<&RegulationVerdict> = Vec::new();

    for (&reg, v) in &report.regulatory_coverage.verdicts {
        if !scope.contains(&reg) {
            continue;
        }
        match v.status {
            CoverageStatus::Covered => covered.push(v),
            CoverageStatus::PartiallyCovered => partial.push(v),
            CoverageStatus::Uncovered => uncovered.push(v),
            CoverageStatus::NotApplicable => not_app.push(v),
        }
    }

    let mut out = String::with_capacity(4096);
    let rule = "================================================================================";
    let _ = writeln!(out, "{}", heading(rule, color));
    let _ = writeln!(
        out,
        "{}  |  {}  |  {}",
        heading("SHEARWALL TARGET REGULATORY COVERAGE BRIDGE", color),
        report.tier.display_name(),
        report.profile.display_name()
    );
    let _ = writeln!(out, "{}", heading(rule, color));

    let grade_str = match report.grade {
        PostureGrade::APlus | PostureGrade::A => green_bold(report.grade.as_str(), color),
        PostureGrade::B => heading(report.grade.as_str(), color),
        PostureGrade::C | PostureGrade::D => amber_bold(report.grade.as_str(), color),
        PostureGrade::F => red_bold(report.grade.as_str(), color),
    };

    let _ = writeln!(
        out,
        "Target: {}  |  OS/Arch: {:?}/{:?}  |  Facts: {}  |  Snapshot: {}",
        snapshot.collector.target_label,
        snapshot.footprint.os,
        snapshot.footprint.arch,
        snapshot.facts.len(),
        short_hex(&report.snapshot_blake3, 16)
    );
    let _ = writeln!(
        out,
        "Posture Grade: {} ({}) {}  |  Privacy Redacted: {}",
        grade_str,
        format_bps(report.overall_score_bps),
        ascii_bar(report.overall_score_pct, 20),
        snapshot.redaction.enabled
    );
    let _ = writeln!(
        out,
        "Coverage Totals ({} evaluated): {} {}  |  {} {}  |  {} {}  |  {} {}",
        covered.len() + partial.len() + uncovered.len() + not_app.len(),
        green_bold("COVERED:", color),
        covered.len(),
        amber_bold("PARTIAL:", color),
        partial.len(),
        red_bold("UNCOVERED:", color),
        uncovered.len(),
        muted("N/A:", color),
        not_app.len()
    );
    let _ = writeln!(out);

    // 1. COVERED
    let _ = writeln!(
        out,
        "{} ({})",
        green_bold(
            "[COVERED] Regulations Satisfied in Current Target State",
            color
        ),
        covered.len()
    );
    if covered.is_empty() {
        let _ = writeln!(out, "  {}", muted("(none fully covered yet)", color));
    } else {
        for v in &covered {
            let meta = v.regulation_id.metadata();
            let comp_note = if v.compensated_clauses > 0 {
                format!(" ({} compensated)", v.compensated_clauses)
            } else {
                String::new()
            };
            let _ = writeln!(
                out,
                "  {} {:<18} {} {:>6}  ({}/{} clauses){}",
                green_bold("[OK]", color),
                meta.slug,
                green_bold(&ascii_bar(v.coverage_pct, 12), color),
                format_bps(v.coverage_bps),
                v.covered_clauses,
                v.applicable_clauses,
                comp_note
            );
        }
    }
    let _ = writeln!(out);

    // 2. PARTIALLY COVERED
    let _ = writeln!(
        out,
        "{} ({})",
        amber_bold(
            "[PARTIALLY COVERED] Regulations With Remaining Clause Gaps",
            color
        ),
        partial.len()
    );
    if partial.is_empty() {
        let _ = writeln!(out, "  {}", muted("(none)", color));
    } else {
        for v in &partial {
            let meta = v.regulation_id.metadata();
            let missing_preview: Vec<&str> = v
                .missing_clauses
                .iter()
                .take(3)
                .map(|m| m.clause.as_str())
                .collect();
            let fixes: Vec<&str> = v
                .top_remediation_ids
                .iter()
                .take(3)
                .map(String::as_str)
                .collect();
            let _ = writeln!(
                out,
                "  {} {:<18} {} {:>6}  ({}/{} clauses)  missing: [{}]  fix: [{}]",
                amber_bold("[PART]", color),
                meta.slug,
                amber_bold(&ascii_bar(v.coverage_pct, 12), color),
                format_bps(v.coverage_bps),
                v.covered_clauses,
                v.applicable_clauses,
                missing_preview.join(", "),
                fixes.join(", ")
            );
        }
    }
    let _ = writeln!(out);

    // 3. UNCOVERED
    let _ = writeln!(
        out,
        "{} ({})",
        red_bold(
            "[UNCOVERED] Regulations Not Met (0% Covered or Critical Blockers Failing)",
            color
        ),
        uncovered.len()
    );
    if uncovered.is_empty() {
        let _ = writeln!(
            out,
            "  {}",
            green_bold("(zero uncovered regulations)", color)
        );
    } else {
        for v in &uncovered {
            let meta = v.regulation_id.metadata();
            let missing_preview: Vec<&str> = v
                .missing_clauses
                .iter()
                .take(3)
                .map(|m| m.clause.as_str())
                .collect();
            let fixes: Vec<&str> = v
                .top_remediation_ids
                .iter()
                .take(3)
                .map(String::as_str)
                .collect();
            let _ = writeln!(
                out,
                "  {} {:<18} {} {:>6}  ({}/{} clauses, {} crit)  missing: [{}]  fix: [{}]",
                red_bold("[FAIL]", color),
                meta.slug,
                red_bold(&ascii_bar(v.coverage_pct, 12), color),
                format_bps(v.coverage_bps),
                v.covered_clauses,
                v.applicable_clauses,
                v.blocking_criticals,
                missing_preview.join(", "),
                fixes.join(", ")
            );
        }
    }
    let _ = writeln!(out);

    // 4. NOT APPLICABLE (compact summary)
    let na_slugs: Vec<&str> = not_app.iter().map(|v| v.regulation_id.slug()).collect();
    let _ = writeln!(
        out,
        "{} ({}): {}",
        muted("[NOT APPLICABLE]", color),
        na_slugs.len(),
        if na_slugs.is_empty() {
            String::from("(none)")
        } else {
            na_slugs.join(", ")
        }
    );

    // 5. Top 5 immediate remediations
    if !report.remediation_queue.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{}",
            heading(
                "[TOP PRIORITY REMEDIATIONS TO EXPAND REGULATORY COVERAGE]",
                color
            )
        );
        for act in report.remediation_queue.iter().take(5) {
            let regs: Vec<&str> = act
                .regulations_impacted
                .iter()
                .take(4)
                .map(|r| r.slug())
                .collect();
            let _ = writeln!(
                out,
                "  #{:<2} {:<12} [{} | blast:{:>2}] {}  -> regs: [{}]",
                act.priority_rank,
                act.control_id,
                act.severity.slug().to_uppercase(),
                act.blast_radius.score(),
                act.title,
                regs.join(", ")
            );
        }
    }

    out
}
