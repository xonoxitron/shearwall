//! Target 20: Temporal Snapshot Diff Reports (`emit_diff_markdown`, `emit_diff_ansi`, `emit_diff_json`).
//! Shows posture score delta, newly covered regulations, newly passed/adapted controls,
//! structural footprint changes, and security regressions between two snapshots.

use std::fmt::Write;

use serde::Serialize;
use shearwall_core::{CoverageStatus, SnapshotDiff};

use crate::error::EmitError;
use crate::types::{EmitTarget, EmittedArtifact};
use crate::util::{format_bps_pct, format_signed_bps_delta, short_digest};

/// 20a. Emits a structured Markdown temporal diff report comparing two snapshots.
pub fn emit_diff_markdown(diff: &SnapshotDiff) -> Result<EmittedArtifact, EmitError> {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "# SHEARWALL Temporal Posture Diff Report");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **Baseline Snapshot**: `blake3:{}` (`sha256:{}`)",
        short_digest(&diff.baseline_blake3, 16),
        short_digest(&diff.baseline_sha256, 16)
    );
    let _ = writeln!(
        out,
        "- **Current Snapshot**: `blake3:{}` (`sha256:{}`)",
        short_digest(&diff.current_blake3, 16),
        short_digest(&diff.current_sha256, 16)
    );
    let _ = writeln!(
        out,
        "- **Posture Score Delta**: `{}` (`{}`) -> `{}` (`{}`) (**{}** / `{:+}%`)",
        format_bps_pct(diff.score_bps_before),
        diff.grade_before,
        format_bps_pct(diff.score_bps_after),
        diff.grade_after,
        format_signed_bps_delta(diff.score_delta_bps),
        diff.score_delta_pct
    );
    let _ = writeln!(
        out,
        "- **Regression Gate**: {}",
        if diff.has_regressions {
            "**REGRESSIONS DETECTED**"
        } else {
            "**CLEAN (ZERO REGRESSIONS)**"
        }
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## Control Transition Summary");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Category | Count | Control IDs |");
    let _ = writeln!(out, "| :--- | ---: | :--- |");
    let _ = writeln!(
        out,
        "| Newly Passed | {} | {} |",
        diff.newly_passed.len(),
        join_or_none(&diff.newly_passed)
    );
    let _ = writeln!(
        out,
        "| Newly Adapted | {} | {} |",
        diff.newly_adapted.len(),
        join_or_none(&diff.newly_adapted)
    );
    let _ = writeln!(
        out,
        "| Security Regressions | {} | {} |",
        diff.regressed.len(),
        join_or_none(&diff.regressed)
    );
    let _ = writeln!(
        out,
        "| Still Failing | {} | {} |",
        diff.still_failing.len(),
        join_or_none(&diff.still_failing)
    );
    let _ = writeln!(out);

    let newly_covered: Vec<_> = diff
        .regulatory_deltas
        .values()
        .filter(|d| {
            d.status_after == CoverageStatus::Covered && d.status_before != CoverageStatus::Covered
        })
        .collect();

    let _ = writeln!(out, "## Newly Covered Regulations");
    let _ = writeln!(out);
    if newly_covered.is_empty() {
        let _ = writeln!(
            out,
            "_No regulations newly transitioned to full COVERED status._"
        );
    } else {
        for delta in &newly_covered {
            let _ = writeln!(
                out,
                "- **{}** (`{}`): `{}` ({}) -> `COVERED` ({}) ({})",
                delta.regulation.metadata().full_name,
                delta.regulation.slug(),
                status_label(delta.status_before),
                format_bps_pct(delta.coverage_bps_before),
                format_bps_pct(delta.coverage_bps_after),
                format_signed_bps_delta(delta.delta_bps)
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## All Regulatory Coverage Deltas");
    let _ = writeln!(out);
    if diff.regulatory_deltas.is_empty() {
        let _ = writeln!(out, "_No regulatory coverage changes between snapshots._");
    } else {
        let _ = writeln!(out, "| Regulation | Before | After | Coverage Delta |");
        let _ = writeln!(out, "| :--- | :--- | :--- | ---: |");
        for delta in diff.regulatory_deltas.values() {
            let _ = writeln!(
                out,
                "| `{}` | {} ({}) | {} ({}) | {} |",
                delta.regulation.slug(),
                status_label(delta.status_before),
                format_bps_pct(delta.coverage_bps_before),
                status_label(delta.status_after),
                format_bps_pct(delta.coverage_bps_after),
                format_signed_bps_delta(delta.delta_bps)
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Footprint Structural Changes");
    let _ = writeln!(out);
    if diff.footprint_changes.is_empty() {
        let _ = writeln!(out, "_No structural footprint drift detected._");
    } else {
        let _ = writeln!(out, "| Field | Baseline | Current |");
        let _ = writeln!(out, "| :--- | :--- | :--- |");
        for change in &diff.footprint_changes {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` |",
                change.field, change.before, change.after
            );
        }
    }

    Ok(EmittedArtifact::new(
        EmitTarget::DiffMarkdown,
        "SHEARWALL_DIFF.md",
        None,
        "text/markdown",
        out,
    ))
}

/// 20b. Emits a colored (or plain when `use_color == false`) ANSI terminal temporal diff report.
pub fn emit_diff_ansi(diff: &SnapshotDiff, use_color: bool) -> Result<EmittedArtifact, EmitError> {
    let c = AnsiStyle::new(use_color);
    let mut out = String::with_capacity(2048);

    let _ = writeln!(
        out,
        "{}SHEARWALL TEMPORAL POSTURE DIFF{}",
        c.mint_bold, c.reset
    );
    let _ = writeln!(
        out,
        "{}Baseline:{} {}  {}Current:{} {}",
        c.muted,
        c.reset,
        short_digest(&diff.baseline_blake3, 16),
        c.muted,
        c.reset,
        short_digest(&diff.current_blake3, 16)
    );

    let delta_color = if diff.has_regressions {
        c.crimson_bold
    } else if diff.score_delta_bps > 0 {
        c.emerald_bold
    } else {
        c.amber_bold
    };
    let _ = writeln!(
        out,
        "Score: {} ({}) -> {} ({})  {}[{}]{}",
        format_bps_pct(diff.score_bps_before),
        diff.grade_before,
        format_bps_pct(diff.score_bps_after),
        diff.grade_after,
        delta_color,
        format_signed_bps_delta(diff.score_delta_bps),
        c.reset
    );

    if diff.has_regressions {
        let _ = writeln!(
            out,
            "{}[ALERT] SECURITY REGRESSIONS DETECTED ({} control(s)){}",
            c.crimson_bold,
            diff.regressed.len(),
            c.reset
        );
    } else {
        let _ = writeln!(
            out,
            "{}[OK] ZERO SECURITY REGRESSIONS{}",
            c.emerald_bold, c.reset
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "{}+ Newly Passed ({}):{} {}",
        c.emerald_bold,
        diff.newly_passed.len(),
        c.reset,
        join_or_none(&diff.newly_passed)
    );
    let _ = writeln!(
        out,
        "{}~ Newly Adapted ({}):{} {}",
        c.mint_bold,
        diff.newly_adapted.len(),
        c.reset,
        join_or_none(&diff.newly_adapted)
    );
    let _ = writeln!(
        out,
        "{}! Regressed ({}):{} {}",
        c.crimson_bold,
        diff.regressed.len(),
        c.reset,
        join_or_none(&diff.regressed)
    );
    let _ = writeln!(
        out,
        "{}- Still Failing ({}):{} {}",
        c.amber_bold,
        diff.still_failing.len(),
        c.reset,
        join_or_none(&diff.still_failing)
    );

    if !diff.regulatory_deltas.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}Regulatory Progress:{}", c.mint_bold, c.reset);
        for delta in diff.regulatory_deltas.values() {
            let tone = if delta.delta_bps > 0 {
                c.emerald_bold
            } else if delta.delta_bps < 0 {
                c.crimson_bold
            } else {
                c.muted
            };
            let _ = writeln!(
                out,
                "  {:<20} {:<16} -> {:<16} {}{:>8}{}",
                delta.regulation.slug(),
                status_label(delta.status_before),
                status_label(delta.status_after),
                tone,
                format_signed_bps_delta(delta.delta_bps),
                c.reset
            );
        }
    }

    if !diff.footprint_changes.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}Footprint Changes:{}", c.mint_bold, c.reset);
        for change in &diff.footprint_changes {
            let _ = writeln!(
                out,
                "  {}: {} -> {}",
                change.field, change.before, change.after
            );
        }
    }

    Ok(EmittedArtifact::new(
        EmitTarget::DiffAnsi,
        "shearwall-diff.ansi",
        None,
        "text/plain",
        out,
    ))
}

/// 20c. Emits a machine-readable JSON temporal diff report (`shearwall.diff-report/v1`).
pub fn emit_diff_json(diff: &SnapshotDiff) -> Result<EmittedArtifact, EmitError> {
    #[derive(Serialize)]
    struct DiffReportEnvelope<'a> {
        schema_version: &'static str,
        newly_covered_regulations: Vec<&'static str>,
        diff: &'a SnapshotDiff,
    }

    let newly_covered_regulations: Vec<&'static str> = diff
        .regulatory_deltas
        .values()
        .filter(|d| {
            d.status_after == CoverageStatus::Covered && d.status_before != CoverageStatus::Covered
        })
        .map(|d| d.regulation.slug())
        .collect();

    let payload = DiffReportEnvelope {
        schema_version: "shearwall.diff-report/v1",
        newly_covered_regulations,
        diff,
    };

    let json = serde_json::to_string_pretty(&payload)?;
    Ok(EmittedArtifact::new(
        EmitTarget::DiffJson,
        "shearwall-diff.json",
        None,
        "application/json",
        json,
    ))
}

fn join_or_none(items: &[String]) -> String {
    if items.is_empty() {
        String::from("none")
    } else {
        items.join(", ")
    }
}

const fn status_label(status: CoverageStatus) -> &'static str {
    match status {
        CoverageStatus::Covered => "COVERED",
        CoverageStatus::PartiallyCovered => "PARTIAL",
        CoverageStatus::Uncovered => "UNCOVERED",
        CoverageStatus::NotApplicable => "N/A",
    }
}

struct AnsiStyle {
    mint_bold: &'static str,
    emerald_bold: &'static str,
    amber_bold: &'static str,
    crimson_bold: &'static str,
    muted: &'static str,
    reset: &'static str,
}

impl AnsiStyle {
    const fn new(enabled: bool) -> Self {
        if enabled {
            Self {
                mint_bold: "\x1b[1;36m",
                emerald_bold: "\x1b[1;32m",
                amber_bold: "\x1b[1;33m",
                crimson_bold: "\x1b[1;31m",
                muted: "\x1b[2m",
                reset: "\x1b[0m",
            }
        } else {
            Self {
                mint_bold: "",
                emerald_bold: "",
                amber_bold: "",
                crimson_bold: "",
                muted: "",
                reset: "",
            }
        }
    }
}
