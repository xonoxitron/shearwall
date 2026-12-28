//! Target 17 (Text & Data Formats): Human Executive & Engineering Reports
//! (`AnsiTerminalReport`, `MarkdownAuditReport`, `RtmCsv`, `RtmJson`).

use std::fmt::Write;

use serde::Serialize;
use shearwall_core::{
    ClauseVerdict, ControlDisposition, ControlVerdict, CoverageStatus, HumanQuorumGate,
    PostureGrade, RegulationVerdict,
};

use crate::error::EmitError;
use crate::types::{EmitContext, EmitTarget, EmittedArtifact};
use crate::util::{
    ascii_bar, collect_unique_sources, csv_escape, disposition_label, format_bps_pct,
    format_unix_iso8601, opt_display, short_digest,
};

/// 17a. Emits a crisp colored (or plain when `use_ansi_color == false`) ANSI terminal
/// summary featuring Posture Grade `A+..F`, domain progress bars, a Regulatory Coverage Table
/// separating COVERED, PARTIAL, UNCOVERED, and N/A regulations with `%` bars and missing
/// clauses, Conflict-DAG adaptations, and prioritized quick wins.
pub fn emit_ansi_terminal_report(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let c = AnsiPalette::new(ctx.use_ansi_color);
    let a = ctx.assessment;
    let mut out = String::with_capacity(6144);

    let (pass_n, adapt_n, part_n, fail_n, manual_n, na_n) = count_verdicts(&a.control_assessments);
    let grade_color = match a.grade {
        PostureGrade::APlus | PostureGrade::A => c.emerald_bold,
        PostureGrade::B => c.mint_bold,
        PostureGrade::C | PostureGrade::D => c.amber_bold,
        PostureGrade::F => c.crimson_bold,
    };

    let _ = writeln!(
        out,
        "{}========================================================================{}",
        c.mint_bold, c.reset
    );
    let _ = writeln!(
        out,
        "{}SHEARWALL POSTURE ASSESSMENT{}  |  {}  |  {}",
        c.mint_bold,
        c.reset,
        a.tier.display_name(),
        a.profile.display_name()
    );
    let _ = writeln!(
        out,
        "{}========================================================================{}",
        c.mint_bold, c.reset
    );
    let _ = writeln!(
        out,
        "Target: {}   Snapshot BLAKE3: {}   Captured: {}",
        ctx.snapshot.collector.target_label,
        short_digest(&ctx.snapshot.blake3_digest, 16),
        format_unix_iso8601(ctx.effective_timestamp())
    );
    let _ = writeln!(
        out,
        "Posture Grade: {}{}{} ({})  {}  Pass:{} Adapt:{} Partial:{} Fail:{} Manual:{} N/A:{}",
        grade_color,
        a.grade,
        c.reset,
        format_bps_pct(a.overall_score_bps),
        ascii_bar(a.overall_score_pct, 20),
        pass_n,
        adapt_n,
        part_n,
        fail_n,
        manual_n,
        na_n
    );
    let _ = writeln!(out);

    // 1. Domain Progress Bars
    let _ = writeln!(
        out,
        "{}[1] DOMAIN POSTURE BREAKDOWN{}",
        c.mint_bold, c.reset
    );
    for ds in a.domain_scores.values() {
        let active = ds.passed + ds.adapted + ds.partial + ds.failed + ds.manual_verify;
        if active == 0 {
            continue;
        }
        let bar_color = if ds.score_pct >= 90 {
            c.emerald_bold
        } else if ds.score_pct >= 70 {
            c.amber_bold
        } else {
            c.crimson_bold
        };
        let _ = writeln!(
            out,
            "  {:<34} {}{}{} {:>6}  (P:{} A:{} F:{} M:{})",
            ds.domain.display_name(),
            bar_color,
            ascii_bar(ds.score_pct, 16),
            c.reset,
            format_bps_pct(ds.score_bps),
            ds.passed,
            ds.adapted,
            ds.failed + ds.partial,
            ds.manual_verify
        );
    }
    let _ = writeln!(out);

    // 2. Global Regulatory Coverage Table clearly separating COVERED, PARTIAL, UNCOVERED, N/A
    let rc = &a.regulatory_coverage;
    let _ = writeln!(
        out,
        "{}[2] GLOBAL REGULATORY COVERAGE MATRIX{}  (COVERED:{} | PARTIAL:{} | UNCOVERED:{} | N/A:{})",
        c.mint_bold,
        c.reset,
        rc.covered.len(),
        rc.partially_covered.len(),
        rc.uncovered.len(),
        rc.not_applicable.len()
    );

    render_ansi_reg_bucket(
        &mut out,
        "COVERED",
        c.emerald_bold,
        &c,
        &rc.covered,
        &rc.verdicts,
    );
    render_ansi_reg_bucket(
        &mut out,
        "PARTIAL",
        c.amber_bold,
        &c,
        &rc.partially_covered,
        &rc.verdicts,
    );
    render_ansi_reg_bucket(
        &mut out,
        "UNCOVERED",
        c.crimson_bold,
        &c,
        &rc.uncovered,
        &rc.verdicts,
    );

    let na_slugs: Vec<&str> = rc.not_applicable.iter().map(|r| r.slug()).collect();
    let _ = writeln!(
        out,
        "  {}[N/A ({})]{}: {}",
        c.muted,
        na_slugs.len(),
        c.reset,
        if na_slugs.is_empty() {
            String::from("none")
        } else {
            na_slugs.join(", ")
        }
    );
    let _ = writeln!(out);

    // 3. Conflict-DAG Adaptations & Quorum Gates
    let active_just: Vec<_> = a
        .justifications
        .iter()
        .filter(|j| j.disposition != ControlDisposition::NotApplicable)
        .collect();
    let _ = writeln!(
        out,
        "{}[3] CONFLICT-DAG ADAPTATIONS & QUORUM GATES ({}){}",
        c.mint_bold,
        active_just.len(),
        c.reset
    );
    if active_just.is_empty() {
        let _ = writeln!(
            out,
            "  {}None required on this footprint.{}",
            c.muted, c.reset
        );
    } else {
        for j in active_just {
            let comp = if j.compensating_controls.is_empty() {
                String::from("none")
            } else {
                j.compensating_controls.join(",")
            };
            let _ = writeln!(
                out,
                "  {}[{}]{} {} -> {} (compensating: {})",
                c.amber_bold,
                disposition_label(j.disposition),
                c.reset,
                j.control_id,
                j.technical_rationale,
                comp
            );
        }
    }
    let _ = writeln!(out);

    // 4. Prioritized Quick Wins
    let _ = writeln!(
        out,
        "{}[4] PRIORITIZED QUICK WINS (Risk Reduction / Effort){}",
        c.mint_bold, c.reset
    );
    if a.remediation_queue.is_empty() {
        let _ = writeln!(
            out,
            "  {}No failing or unverified controls remain.{}",
            c.emerald_bold, c.reset
        );
    } else {
        for action in a.remediation_queue.iter().take(10) {
            let sev_col = match action.severity {
                shearwall_core::Severity::Critical => c.crimson_bold,
                shearwall_core::Severity::High => c.amber_bold,
                _ => c.mint_bold,
            };
            let gate = match action.quorum_gate {
                HumanQuorumGate::RequiresHumanQuorum => " [QUORUM]",
                HumanQuorumGate::OperatorCanary => " [ANTI-LOCKOUT]",
                HumanQuorumGate::None => "",
            };
            let _ = writeln!(
                out,
                "  #{:<2} {:<10} {}{:<8}{} blast:{:>2} eff:{:>2} {}{}",
                action.priority_rank,
                action.control_id,
                sev_col,
                action.severity.slug().to_ascii_uppercase(),
                c.reset,
                action.blast_radius.score(),
                action.effort_score,
                action.title,
                gate
            );
            let _ = writeln!(
                out,
                "      {}fix:{} {}",
                c.muted, c.reset, action.quick_fix_summary
            );
        }
    }

    Ok(EmittedArtifact::new(
        EmitTarget::AnsiTerminalReport,
        "shearwall-posture.ansi",
        None,
        "text/plain",
        out,
    ))
}

fn render_ansi_reg_bucket(
    out: &mut String,
    label: &str,
    badge_color: &str,
    c: &AnsiPalette,
    regs: &[shearwall_core::RegulationId],
    verdicts: &std::collections::BTreeMap<shearwall_core::RegulationId, RegulationVerdict>,
) {
    let _ = writeln!(
        out,
        "  {}[{label} ({})]{}",
        badge_color,
        regs.len(),
        c.reset
    );
    if regs.is_empty() {
        let _ = writeln!(out, "    {}none{}", c.muted, c.reset);
        return;
    }
    for reg in regs {
        if let Some(v) = verdicts.get(reg) {
            let _ = writeln!(
                out,
                "    {:<18} {}{}{} {:>6} ({}/{}) crit_block:{}",
                reg.slug(),
                badge_color,
                ascii_bar(v.coverage_pct, 12),
                c.reset,
                format_bps_pct(v.coverage_bps),
                v.covered_clauses,
                v.applicable_clauses,
                v.blocking_criticals
            );
            if !v.missing_clauses.is_empty() {
                let missing: Vec<String> = v
                    .missing_clauses
                    .iter()
                    .take(4)
                    .map(|m| format!("{} [{}]", m.clause, m.failing_control_ids.join(",")))
                    .collect();
                let _ = writeln!(
                    out,
                    "      {}missing:{} {}",
                    c.muted,
                    c.reset,
                    missing.join("; ")
                );
            }
        }
    }
}

/// 17b. Emits the complete Markdown executive and engineering audit report (`AUDIT_REPORT.md`).
pub fn emit_markdown_audit_report(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let a = ctx.assessment;
    let fp = &ctx.snapshot.footprint;
    let prov = &fp.provenance;
    let (pass_n, adapt_n, part_n, fail_n, manual_n, na_n) = count_verdicts(&a.control_assessments);

    let mut out = String::with_capacity(8192);
    let _ = writeln!(
        out,
        "# SHEARWALL Security Posture & Regulatory Audit Report"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Executive Summary");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "| :--- | :--- |");
    let _ = writeln!(
        out,
        "| **Target** | `{}` (`{}` / `{}`) |",
        ctx.snapshot.collector.target_label,
        a.tier.display_name(),
        a.profile.display_name()
    );
    let _ = writeln!(
        out,
        "| **Posture Grade & Score** | **{}** (`{}`) |",
        a.grade,
        format_bps_pct(a.overall_score_bps)
    );
    let _ = writeln!(
        out,
        "| **Control Verdicts** | Pass: `{pass_n}` / Adapted: `{adapt_n}` / Partial: `{part_n}` / Fail: `{fail_n}` / Manual: `{manual_n}` / N/A: `{na_n}` |"
    );
    let _ = writeln!(
        out,
        "| **Product Provenance** | Name: `{}` / Version: `{}` / Firmware: `{}` / SBOM SHA-256: `{}` |",
        opt_display(prov.product_name.as_deref()),
        opt_display(prov.product_version.as_deref()),
        opt_display(prov.firmware_digest.as_deref()),
        opt_display(prov.sbom_sha256.as_deref())
    );
    let _ = writeln!(
        out,
        "| **Cryptographic Digests** | Snapshot BLAKE3: `{}` / SHA-256: `{}` / KB Corpus BLAKE3: `{}` |",
        short_digest(&ctx.snapshot.blake3_digest, 24),
        short_digest(&ctx.snapshot.sha256_digest, 24),
        short_digest(&ctx.kb_corpus_blake3, 24)
    );
    let _ = writeln!(
        out,
        "| **Generated UTC** | `{}` |",
        format_unix_iso8601(ctx.effective_timestamp())
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## Domain Posture Breakdown");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Domain | Score | Progress | Pass | Adapted | Partial | Fail | Manual | N/A |"
    );
    let _ = writeln!(
        out,
        "| :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for ds in a.domain_scores.values() {
        let _ = writeln!(
            out,
            "| {} | {} | `{}` | {} | {} | {} | {} | {} | {} |",
            ds.domain.display_name(),
            format_bps_pct(ds.score_bps),
            ascii_bar(ds.score_pct, 10),
            ds.passed,
            ds.adapted,
            ds.partial,
            ds.failed,
            ds.manual_verify,
            ds.not_applicable
        );
    }
    let _ = writeln!(out);

    let rc = &a.regulatory_coverage;
    let _ = writeln!(out, "## Global Regulatory Coverage Matrix");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **COVERED**: `{}` | **PARTIAL**: `{}` | **UNCOVERED**: `{}` | **N/A**: `{}`",
        rc.covered.len(),
        rc.partially_covered.len(),
        rc.uncovered.len(),
        rc.not_applicable.len()
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Status | Regulation | Coverage | Clauses | Blocking Criticals | Missing Clauses |"
    );
    let _ = writeln!(out, "| :--- | :--- | ---: | ---: | ---: | :--- |");
    for (status_label, list) in [
        ("COVERED", &rc.covered),
        ("PARTIAL", &rc.partially_covered),
        ("UNCOVERED", &rc.uncovered),
    ] {
        for reg in list {
            if let Some(v) = rc.verdicts.get(reg) {
                let missing = if v.missing_clauses.is_empty() {
                    String::from("none")
                } else {
                    v.missing_clauses
                        .iter()
                        .map(|m| format!("`{}` ({})", m.clause, m.failing_control_ids.join(",")))
                        .collect::<Vec<_>>()
                        .join("; ")
                };
                let _ = writeln!(
                    out,
                    "| **{status_label}** | `{}` ({}) | {} | {}/{} | {} | {} |",
                    reg.slug(),
                    reg.metadata().full_name,
                    format_bps_pct(v.coverage_bps),
                    v.covered_clauses,
                    v.applicable_clauses,
                    v.blocking_criticals,
                    missing
                );
            }
        }
    }
    let na_slugs: Vec<&str> = rc.not_applicable.iter().map(|r| r.slug()).collect();
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "**Not Applicable ({})**: `{}`",
        na_slugs.len(),
        if na_slugs.is_empty() {
            String::from("none")
        } else {
            na_slugs.join(", ")
        }
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## Conflict-DAG Adaptations & Justification Ledger");
    let _ = writeln!(out);
    let active_just: Vec<_> = a
        .justifications
        .iter()
        .filter(|j| j.disposition != ControlDisposition::NotApplicable)
        .collect();
    if active_just.is_empty() {
        let _ = writeln!(out, "_No conflict adaptations or quorum gates triggered._");
    } else {
        let _ = writeln!(
            out,
            "| Control | Disposition | Trigger | Technical Rationale | Compensating Controls | Residual Risk |"
        );
        let _ = writeln!(out, "| :--- | :--- | :--- | :--- | :--- | :--- |");
        for j in active_just {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | {} | `{}` | `{:?}` |",
                j.control_id,
                disposition_label(j.disposition),
                j.trigger_predicate,
                j.technical_rationale,
                if j.compensating_controls.is_empty() {
                    String::from("none")
                } else {
                    j.compensating_controls.join(", ")
                },
                j.residual_risk
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Prioritized Remediation Quick Wins");
    let _ = writeln!(out);
    if a.remediation_queue.is_empty() {
        let _ = writeln!(
            out,
            "_All applicable controls passed or are safely compensated._"
        );
    } else {
        let _ = writeln!(
            out,
            "| Rank | Control | Severity | Blast | Effort | Priority | Title | Quick Fix |"
        );
        let _ = writeln!(
            out,
            "| ---: | :--- | :--- | ---: | ---: | ---: | :--- | :--- |"
        );
        for action in &a.remediation_queue {
            let _ = writeln!(
                out,
                "| {} | `{}` | `{}` | {} | {} | {} | {} | `{}` |",
                action.priority_rank,
                action.control_id,
                action.severity.slug(),
                action.blast_radius.score(),
                action.effort_score,
                action.priority_score,
                action.title,
                action.quick_fix_summary.replace('|', "\\|")
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Observed-vs-Expected Control Evidence");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Control | Domain | Severity | Verdict | Observed Evidence | Expected State |"
    );
    let _ = writeln!(out, "| :--- | :--- | :--- | :--- | :--- | :--- |");
    for ca in &a.control_assessments {
        let _ = writeln!(
            out,
            "| `{}` | `{}` | `{}` | `{:?}` | {} | {} |",
            ca.control_id,
            ca.domain.slug(),
            ca.severity.slug(),
            ca.verdict,
            ca.observed_summary.replace('|', "\\|"),
            ca.expected_state.replace('|', "\\|")
        );
    }

    let sources = collect_unique_sources(ctx);
    if !sources.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "## Primary Literature & Normative References");
        let _ = writeln!(out);
        for src in sources {
            let _ = writeln!(
                out,
                "- **`{}`** ({:?}): {}{}{}",
                src.id,
                src.kind,
                src.title,
                src.authors_or_org
                    .as_deref()
                    .map(|a| format!(" - {a}"))
                    .unwrap_or_default(),
                src.year.map(|y| format!(" ({y})")).unwrap_or_default()
            );
        }
    }

    Ok(EmittedArtifact::new(
        EmitTarget::MarkdownAuditReport,
        "AUDIT_REPORT.md",
        None,
        "text/markdown",
        out,
    ))
}

/// 17e. Emits an RFC 4180 CSV Clause-Level Requirements Traceability Matrix (`shearwall-rtm.csv`).
pub fn emit_rtm_csv(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "regulation_slug,regulation_name,clause_id,clause_title,control_ids,observed_evidence_digests,verdict,compensating_rationale"
    );
    for row in &ctx.assessment.rtm {
        let meta = row.regulation.metadata();
        let controls = row.control_ids.join(";");
        let digests = row.observed_evidence_digests.join(";");
        let rationale = row.compensating_rationale.as_deref().unwrap_or("");
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{}",
            csv_escape(meta.slug),
            csv_escape(meta.full_name),
            csv_escape(&row.clause_id),
            csv_escape(&row.clause_title),
            csv_escape(&controls),
            csv_escape(&digests),
            csv_escape(clause_verdict_slug(row.verdict)),
            csv_escape(rationale)
        );
    }

    Ok(EmittedArtifact::new(
        EmitTarget::RtmCsv,
        "shearwall-rtm.csv",
        None,
        "text/csv",
        out,
    ))
}

/// 17f. Emits a machine-readable JSON Clause-Level Requirements Traceability Matrix (`shearwall-rtm.json`).
pub fn emit_rtm_json(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    #[derive(Serialize)]
    struct RtmSummary {
        total_rows: usize,
        satisfied: usize,
        adapted: usize,
        partial: usize,
        gap: usize,
        manual_verify: usize,
        not_applicable: usize,
    }

    #[derive(Serialize)]
    struct EnrichedRtmRow<'a> {
        regulation: shearwall_core::RegulationId,
        regulation_slug: &'static str,
        regulation_name: &'static str,
        clause_id: &'a str,
        clause_title: &'a str,
        control_ids: &'a [String],
        observed_evidence_digests: &'a [String],
        verdict: ClauseVerdict,
        #[serde(skip_serializing_if = "Option::is_none")]
        compensating_rationale: Option<&'a str>,
    }

    #[derive(Serialize)]
    struct RtmDocument<'a> {
        schema_version: &'static str,
        generated_at: String,
        snapshot_blake3: &'a str,
        snapshot_sha256: &'a str,
        kb_corpus_blake3: &'a str,
        tier: &'static str,
        profile: &'static str,
        summary: RtmSummary,
        rows: Vec<EnrichedRtmRow<'a>>,
    }

    let mut summary = RtmSummary {
        total_rows: ctx.assessment.rtm.len(),
        satisfied: 0,
        adapted: 0,
        partial: 0,
        gap: 0,
        manual_verify: 0,
        not_applicable: 0,
    };

    let rows: Vec<EnrichedRtmRow<'_>> = ctx
        .assessment
        .rtm
        .iter()
        .map(|row| {
            match row.verdict {
                ClauseVerdict::Satisfied => summary.satisfied += 1,
                ClauseVerdict::Adapted => summary.adapted += 1,
                ClauseVerdict::Partial => summary.partial += 1,
                ClauseVerdict::Gap => summary.gap += 1,
                ClauseVerdict::ManualVerify => summary.manual_verify += 1,
                ClauseVerdict::NotApplicable => summary.not_applicable += 1,
            }
            let meta = row.regulation.metadata();
            EnrichedRtmRow {
                regulation: row.regulation,
                regulation_slug: meta.slug,
                regulation_name: meta.full_name,
                clause_id: &row.clause_id,
                clause_title: &row.clause_title,
                control_ids: &row.control_ids,
                observed_evidence_digests: &row.observed_evidence_digests,
                verdict: row.verdict,
                compensating_rationale: row.compensating_rationale.as_deref(),
            }
        })
        .collect();

    let doc = RtmDocument {
        schema_version: "shearwall.rtm/v1",
        generated_at: format_unix_iso8601(ctx.effective_timestamp()),
        snapshot_blake3: &ctx.snapshot.blake3_digest,
        snapshot_sha256: &ctx.snapshot.sha256_digest,
        kb_corpus_blake3: &ctx.kb_corpus_blake3,
        tier: ctx.assessment.tier.slug(),
        profile: ctx.assessment.profile.slug(),
        summary,
        rows,
    };

    let json = serde_json::to_string_pretty(&doc)?;
    Ok(EmittedArtifact::new(
        EmitTarget::RtmJson,
        "shearwall-rtm.json",
        None,
        "application/json",
        json,
    ))
}

pub(crate) fn count_verdicts(
    assessments: &[shearwall_core::ControlAssessment],
) -> (u32, u32, u32, u32, u32, u32) {
    let (mut pass, mut adapt, mut partial, mut fail, mut manual, mut na) = (0, 0, 0, 0, 0, 0);
    for ca in assessments {
        match ca.verdict {
            ControlVerdict::Pass => pass += 1,
            ControlVerdict::Adapted => adapt += 1,
            ControlVerdict::Partial => partial += 1,
            ControlVerdict::Fail => fail += 1,
            ControlVerdict::ManualVerify => manual += 1,
            ControlVerdict::NotApplicable => na += 1,
        }
    }
    (pass, adapt, partial, fail, manual, na)
}

pub(crate) const fn clause_verdict_slug(v: ClauseVerdict) -> &'static str {
    match v {
        ClauseVerdict::Satisfied => "satisfied",
        ClauseVerdict::Adapted => "adapted",
        ClauseVerdict::Partial => "partial",
        ClauseVerdict::Gap => "gap",
        ClauseVerdict::ManualVerify => "manual_verify",
        ClauseVerdict::NotApplicable => "not_applicable",
    }
}

pub(crate) const fn coverage_status_label(s: CoverageStatus) -> &'static str {
    match s {
        CoverageStatus::Covered => "COVERED",
        CoverageStatus::PartiallyCovered => "PARTIAL",
        CoverageStatus::Uncovered => "UNCOVERED",
        CoverageStatus::NotApplicable => "N/A",
    }
}

struct AnsiPalette {
    mint_bold: &'static str,
    emerald_bold: &'static str,
    amber_bold: &'static str,
    crimson_bold: &'static str,
    muted: &'static str,
    reset: &'static str,
}

impl AnsiPalette {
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
