//! Target 17 & 20 (Standalone Air-Gapped HTML+SVG Artifacts):
//! - `DashboardHtml`: Zero-JS, zero-CDN Dark/Light Responsive Executive & Engineering Dashboard.
//! - `DossierHtml`: Archival Print-Ready `@media print` Technical Assurance Dossier with Product
//!   Provenance, Chain-of-Custody Merkle Digests, Clause-Level RTM, Justification Ledger, and
//!   Temporal Hardening Velocity (`SnapshotDiff`).
//! - `AttackSimHtml` / `AttackSimJson`: Standalone Zero-JS Inline-SVG Exploit-Chain Kill Graph
//!   and Exact Minimum Control Cut ROI Report.

use std::collections::BTreeSet;
use std::fmt::Write;

use shearwall_core::{
    build_evidence_bundle, AttackSimReport, ClauseVerdict, ControlDisposition, ControlVerdict,
    CoverageStatus, EvaluatedChain, PostureGrade, Severity, SnapshotDiff,
};

use crate::error::EmitError;
use crate::human_reports::{clause_verdict_slug, count_verdicts, coverage_status_label};
use crate::types::{EmitContext, EmitTarget, EmittedArtifact};
use crate::util::{
    collect_unique_sources, disposition_label, format_bps_pct, format_signed_bps_delta,
    format_unix_iso8601, html_escape, index_controls, opt_display, short_digest,
};

const SHARED_THEME_CSS: &str = r#"
:root {
  --bg0: #090E12;
  --bg1: #111920;
  --bg2: #18232D;
  --border: #1E2D38;
  --border-strong: #304656;
  --ink: #EDF4F2;
  --ink2: #9BB2AF;
  --muted: #7A9390;
  --mint: #2DD4BF;
  --emerald: #34D399;
  --amber: #F59E0B;
  --crimson: #F87171;
  --titanium: #94A3B8;
  --font-sans: 'Inter','SF Pro Display',-apple-system,BlinkMacSystemFont,'Segoe UI','Helvetica Neue','Liberation Sans','Noto Sans',sans-serif;
  --font-mono: 'JetBrains Mono','Noto Sans Mono','SFMono-Regular','Menlo','Consolas','Liberation Mono','DejaVu Sans Mono',monospace;
}
@media (prefers-color-scheme: light) {
  :root {
    --bg0: #FFFFFF;
    --bg1: #F4F7F6;
    --bg2: #E6EEEC;
    --border: #CBD8D5;
    --border-strong: #9DB3AE;
    --ink: #090E12;
    --ink2: #3D5250;
    --muted: #516966;
    --mint: #0F766E;
    --emerald: #047857;
    --amber: #B45309;
    --crimson: #B91C1C;
    --titanium: #475569;
  }
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg0: #090E12;
    --bg1: #111920;
    --bg2: #18232D;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px;
  background: var(--bg0);
  color: var(--ink);
  font-family: var(--font-sans);
  line-height: 1.5;
  font-size: 14px;
}
.container { max-width: 1220px; margin: 0 auto; }
header.hero {
  background: var(--bg1);
  border: 1px solid var(--border-strong);
  border-radius: 12px;
  padding: 20px 24px;
  display: flex;
  flex-wrap: wrap;
  gap: 24px;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 20px;
}
h1, h2, h3 { margin: 0 0 10px 0; font-weight: 700; letter-spacing: 0.01em; }
h1 { font-size: 22px; color: var(--ink); }
h2 { font-size: 16px; color: var(--mint); border-bottom: 1px solid var(--border); padding-bottom: 6px; margin-top: 24px; }
.eyebrow { font-size: 11px; text-transform: uppercase; letter-spacing: 0.12em; color: var(--mint); font-weight: 700; }
.meta-row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 8px; }
.chip {
  display: inline-block;
  padding: 3px 9px;
  border-radius: 6px;
  background: var(--bg2);
  border: 1px solid var(--border);
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--ink2);
}
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin: 16px 0; }
.card {
  background: var(--bg1);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 16px;
}
.kpi-val { font-size: 24px; font-weight: 700; font-family: var(--font-mono); margin-top: 4px; }
.badge {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 4px;
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  border: 1px solid transparent;
}
.b-ok { color: var(--emerald); border-color: var(--emerald); background: rgba(52,211,153,0.10); }
.b-mint { color: var(--mint); border-color: var(--mint); background: rgba(45,212,191,0.10); }
.b-warn { color: var(--amber); border-color: var(--amber); background: rgba(245,158,11,0.12); }
.b-fail { color: var(--crimson); border-color: var(--crimson); background: rgba(248,113,113,0.12); }
.b-na { color: var(--muted); border-color: var(--border); background: var(--bg2); }
table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12.5px; }
th, td { border: 1px solid var(--border); padding: 8px 10px; text-align: left; vertical-align: top; }
th { background: var(--bg2); color: var(--ink); font-weight: 700; }
tr:nth-child(even) td { background: rgba(128,128,128,0.03); }
code, pre { font-family: var(--font-mono); font-size: 12px; }
pre {
  background: var(--bg2);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 10px 12px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
  margin: 8px 0 0 0;
}
.heatmap { display: grid; grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)); gap: 10px; margin-top: 10px; }
.hm-tile { background: var(--bg1); border: 1px solid var(--border); border-left: 4px solid var(--border-strong); border-radius: 8px; padding: 10px 12px; }
.hm-covered { border-left-color: var(--emerald); }
.hm-partial { border-left-color: var(--amber); }
.hm-uncovered { border-left-color: var(--crimson); }
.hm-na { border-left-color: var(--titanium); opacity: 0.80; }
.dag-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 12px; margin-top: 10px; }
details { background: var(--bg1); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin-bottom: 8px; }
summary { cursor: pointer; font-weight: 600; color: var(--ink); }
.svg-wrap { background: var(--bg1); border: 1px solid var(--border); border-radius: 10px; padding: 14px; overflow-x: auto; }
.mono { font-family: var(--font-mono); word-break: break-all; }
footer { margin-top: 28px; padding-top: 12px; border-top: 1px solid var(--border); color: var(--muted); font-size: 12px; }
"#;

const PRINT_DOSSIER_CSS: &str = r#"
@page { size: A4; margin: 15mm; }
@media print {
  :root {
    --bg0: #FFFFFF;
    --bg1: #F8FAFA;
    --bg2: #EDF2F1;
    --border: #BAC9C6;
    --border-strong: #6E8581;
    --ink: #090E12;
    --ink2: #243634;
    --muted: #465B58;
    --mint: #0F766E;
    --emerald: #047857;
    --amber: #92400E;
    --crimson: #991B1B;
  }
  body { padding: 0; font-size: 11px; background: #FFFFFF; color: #090E12; }
  .card, .hm-tile, tr, .svg-wrap, header.hero { break-inside: avoid; page-break-inside: avoid; }
  h2, h3 { break-after: avoid; page-break-after: avoid; }
  .page-break { break-before: page; page-break-before: always; }
}
"#;

/// 17c. Emits a standalone, zero-JS, zero-CDN Dark/Light Responsive HTML + Inline Vector SVG
/// Executive & Engineering Posture Dashboard (`shearwall-dashboard.html`).
pub fn emit_dashboard_html(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let a = ctx.assessment;
    let ctrl_map = index_controls(ctx.controls);
    let (pass_n, adapt_n, part_n, fail_n, manual_n, na_n) = count_verdicts(&a.control_assessments);
    let rc = &a.regulatory_coverage;

    let mut out = String::with_capacity(24_576);
    let _ = writeln!(out, "<!DOCTYPE html>");
    let _ = writeln!(out, "<html lang=\"en\">");
    let _ = writeln!(out, "<head>");
    let _ = writeln!(out, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        out,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(
        out,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">"
    );
    let _ = writeln!(
        out,
        "<title>SHEARWALL Posture Dashboard - {}</title>",
        html_escape(&ctx.snapshot.collector.target_label)
    );
    let _ = writeln!(out, "<style>{SHARED_THEME_CSS}</style>");
    let _ = writeln!(out, "</head>");
    let _ = writeln!(out, "<body><div class=\"container\">");

    // Hero Header with Inline SVG Posture Gauge
    let _ = writeln!(out, "<header class=\"hero\">");
    let _ = writeln!(out, "<div>");
    let _ = writeln!(
        out,
        "<div class=\"eyebrow\">SHEARWALL EXECUTIVE &amp; ENGINEERING POSTURE DASHBOARD</div>"
    );
    let _ = writeln!(
        out,
        "<h1>{}</h1>",
        html_escape(&ctx.snapshot.collector.target_label)
    );
    let _ = writeln!(out, "<div class=\"meta-row\">");
    let _ = writeln!(
        out,
        "<span class=\"chip\">{}</span>",
        html_escape(a.tier.display_name())
    );
    let _ = writeln!(
        out,
        "<span class=\"chip\">{}</span>",
        html_escape(a.profile.display_name())
    );
    let _ = writeln!(
        out,
        "<span class=\"chip\">BLAKE3: {}</span>",
        html_escape(&short_digest(&ctx.snapshot.blake3_digest, 16))
    );
    let _ = writeln!(
        out,
        "<span class=\"chip\">UTC: {}</span>",
        html_escape(&format_unix_iso8601(ctx.effective_timestamp()))
    );
    let _ = writeln!(out, "</div></div>");
    out.push_str(&render_posture_gauge_svg(a.overall_score_pct, a.grade));
    let _ = writeln!(out, "</header>");

    // KPI Cards
    let _ = writeln!(out, "<section class=\"kpi-grid\">");
    render_kpi_card(
        &mut out,
        "Overall Posture",
        &format!("{} ({})", a.grade, format_bps_pct(a.overall_score_bps)),
        "b-mint",
    );
    render_kpi_card(
        &mut out,
        "Compliant (Pass + Adapted)",
        &format!("{} ({}P + {}A)", pass_n + adapt_n, pass_n, adapt_n),
        "b-ok",
    );
    render_kpi_card(
        &mut out,
        "Actionable Gaps",
        &format!(
            "{} ({}F / {}Part / {}Man)",
            fail_n + part_n + manual_n,
            fail_n,
            part_n,
            manual_n
        ),
        if fail_n > 0 { "b-fail" } else { "b-warn" },
    );
    render_kpi_card(
        &mut out,
        "Regulations Covered",
        &format!(
            "{} Cov / {} Part / {} Uncov",
            rc.covered.len(),
            rc.partially_covered.len(),
            rc.uncovered.len()
        ),
        "b-mint",
    );
    render_kpi_card(
        &mut out,
        "Blast Radius / N/A",
        &format!("Sum {} | {} N/A", a.playbook.cumulative_blast_radius, na_n),
        "b-na",
    );
    let _ = writeln!(out, "</section>");

    // Inline SVG Domain Bar Chart
    let _ = writeln!(out, "<h2>Domain Posture Breakdown</h2>");
    let _ = writeln!(out, "<div class=\"svg-wrap\">");
    out.push_str(&render_domain_bars_svg(ctx));
    let _ = writeln!(out, "</div>");

    // Optional Embedded Exploit-Chain Kill Graph & Exact Min-Cut Summary Card
    if let Some(sim) = ctx.attack_sim {
        let _ = writeln!(
            out,
            "<h2>Exploit-Chain Kill Graph &amp; Exact Minimum Control Cut</h2>"
        );
        render_attack_sim_summary_card(&mut out, sim);
    }

    // Regulatory Coverage Heatmap
    let _ = writeln!(out, "<h2>Global Regulatory Coverage Heatmap</h2>");
    let _ = writeln!(out, "<div class=\"heatmap\">");
    for reg_list in [&rc.covered, &rc.partially_covered, &rc.uncovered] {
        for reg in reg_list {
            if let Some(v) = rc.verdicts.get(reg) {
                let (tile_cls, badge_cls) = match v.status {
                    CoverageStatus::Covered => ("hm-covered", "b-ok"),
                    CoverageStatus::PartiallyCovered => ("hm-partial", "b-warn"),
                    CoverageStatus::Uncovered => ("hm-uncovered", "b-fail"),
                    CoverageStatus::NotApplicable => ("hm-na", "b-na"),
                };
                let _ = writeln!(out, "<div class=\"hm-tile {tile_cls}\">");
                let _ = writeln!(
                    out,
                    "<div><strong>{}</strong> <span class=\"badge {badge_cls}\">{}</span></div>",
                    html_escape(reg.slug()),
                    coverage_status_label(v.status)
                );
                let _ = writeln!(
                    out,
                    "<div style=\"color:var(--ink2);font-size:11.5px;margin:4px 0;\">{}</div>",
                    html_escape(reg.metadata().full_name)
                );
                let _ = writeln!(
                    out,
                    "<div class=\"mono\" style=\"font-size:11.5px;\">{} ({}/{} clauses, {} crit block)</div>",
                    html_escape(&format_bps_pct(v.coverage_bps)),
                    v.covered_clauses,
                    v.applicable_clauses,
                    v.blocking_criticals
                );
                if !v.missing_clauses.is_empty() {
                    let missing: Vec<String> = v
                        .missing_clauses
                        .iter()
                        .take(3)
                        .map(|m| m.clause.clone())
                        .collect();
                    let _ = writeln!(
                        out,
                        "<div style=\"color:var(--crimson);font-size:11px;margin-top:4px;\">Missing: {}</div>",
                        html_escape(&missing.join(", "))
                    );
                }
                let _ = writeln!(out, "</div>");
            }
        }
    }
    let _ = writeln!(out, "</div>");
    if !rc.not_applicable.is_empty() {
        let na_list: Vec<&str> = rc.not_applicable.iter().map(|r| r.slug()).collect();
        let _ = writeln!(
            out,
            "<p style=\"color:var(--muted);font-size:12px;\"><strong>Not Applicable ({}):</strong> <span class=\"mono\">{}</span></p>",
            na_list.len(),
            html_escape(&na_list.join(", "))
        );
    }

    // Conflict-DAG Adaptation Cards
    let _ = writeln!(out, "<h2>Conflict-DAG Adaptations &amp; Quorum Gates</h2>");
    let active_just: Vec<_> = a
        .justifications
        .iter()
        .filter(|j| j.disposition != ControlDisposition::NotApplicable)
        .collect();
    if active_just.is_empty() {
        let _ = writeln!(
            out,
            "<div class=\"card\">No workload conflicts required adaptation on this footprint.</div>"
        );
    } else {
        let _ = writeln!(out, "<div class=\"dag-grid\">");
        for j in active_just {
            let _ = writeln!(out, "<div class=\"card\">");
            let _ = writeln!(
                out,
                "<div><strong class=\"mono\">{}</strong> <span class=\"badge b-warn\">{}</span> <span class=\"badge b-na\">Residual: {:?}</span></div>",
                html_escape(&j.control_id),
                html_escape(disposition_label(j.disposition)),
                j.residual_risk
            );
            let _ = writeln!(
                out,
                "<p style=\"margin:6px 0;color:var(--ink2);font-size:12px;\"><strong>Trigger:</strong> <code>{}</code></p>",
                html_escape(&j.trigger_predicate)
            );
            let _ = writeln!(
                out,
                "<p style=\"margin:6px 0;\">{}</p>",
                html_escape(&j.technical_rationale)
            );
            let comp = if j.compensating_controls.is_empty() {
                String::from("none")
            } else {
                j.compensating_controls.join(", ")
            };
            let _ = writeln!(
                out,
                "<div style=\"font-size:11.5px;color:var(--mint);\"><strong>Compensating Controls:</strong> <code>{}</code></div>",
                html_escape(&comp)
            );
            let _ = writeln!(out, "</div>");
        }
        let _ = writeln!(out, "</div>");
    }

    // Copyable Remediation Snippets
    let _ = writeln!(out, "<h2>Prioritized Remediation Snippets</h2>");
    if a.remediation_queue.is_empty() {
        let _ = writeln!(
            out,
            "<div class=\"card\">All applicable controls are compliant or safely compensated.</div>"
        );
    } else {
        for action in &a.remediation_queue {
            let sev_cls = match action.severity {
                shearwall_core::Severity::Critical => "b-fail",
                shearwall_core::Severity::High => "b-warn",
                _ => "b-mint",
            };
            let _ = writeln!(out, "<details>");
            let _ = writeln!(
                out,
                "<summary>#{} <span class=\"mono\">{}</span> <span class=\"badge {sev_cls}\">{}</span> {} (Blast {}, Effort {})</summary>",
                action.priority_rank,
                html_escape(&action.control_id),
                html_escape(&action.severity.slug().to_ascii_uppercase()),
                html_escape(&action.title),
                action.blast_radius.score(),
                action.effort_score
            );
            let _ = writeln!(
                out,
                "<p style=\"margin:8px 0 4px 0;color:var(--ink2);\"><strong>Expected State:</strong> {}</p>",
                html_escape(&action.expected_state)
            );
            if let Some(ctrl) = ctrl_map.get(action.control_id.as_str()) {
                if !ctrl.remediations.is_empty() {
                    for rem in &ctrl.remediations {
                        let _ = writeln!(
                            out,
                            "<div style=\"margin-top:6px;font-size:11.5px;color:var(--mint);\">Target format: <code>{}</code></div>",
                            html_escape(&rem.target_format)
                        );
                        let _ =
                            writeln!(out, "<pre><code>{}</code></pre>", html_escape(&rem.snippet));
                    }
                } else {
                    let _ = writeln!(
                        out,
                        "<pre><code>{}</code></pre>",
                        html_escape(&action.quick_fix_summary)
                    );
                }
            } else {
                let _ = writeln!(
                    out,
                    "<pre><code>{}</code></pre>",
                    html_escape(&action.quick_fix_summary)
                );
            }
            let _ = writeln!(out, "</details>");
        }
    }

    // Observed-vs-Expected Evidence Table
    let _ = writeln!(out, "<h2>Observed-vs-Expected Control Evidence Table</h2>");
    let _ = writeln!(
        out,
        "<table><thead><tr><th>Control</th><th>Title</th><th>Domain</th><th>Severity</th><th>Verdict</th><th>Observed Evidence</th><th>Expected State</th></tr></thead><tbody>"
    );
    for ca in &a.control_assessments {
        let v_cls = verdict_badge_class(ca.verdict);
        let _ = writeln!(
            out,
            "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td><span class=\"badge {v_cls}\">{:?}</span></td><td>{}</td><td>{}</td></tr>",
            html_escape(&ca.control_id),
            html_escape(&ca.title),
            html_escape(ca.domain.slug()),
            html_escape(ca.severity.slug()),
            ca.verdict,
            html_escape(&ca.observed_summary),
            html_escape(&ca.expected_state)
        );
    }
    let _ = writeln!(out, "</tbody></table>");

    let _ = writeln!(
        out,
        "<footer>Generated offline by SHEARWALL v{} | Zero JavaScript | Zero External CDN Requests | Snapshot BLAKE3: <span class=\"mono\">{}</span></footer>",
        html_escape(&ctx.tool_version),
        html_escape(&ctx.snapshot.blake3_digest)
    );
    let _ = writeln!(out, "</div></body></html>");

    Ok(EmittedArtifact::new(
        EmitTarget::DashboardHtml,
        "shearwall-dashboard.html",
        None,
        "text/html",
        out,
    ))
}

/// 17d. Emits a standalone, zero-JS, zero-CDN archival print-ready (`@media print`)
/// Technical Assurance Dossier (`shearwall-technical-dossier.html`) containing Product
/// Provenance, Cryptographic Chain-of-Custody Merkle Digests, Clause-Level Requirements
/// Traceability Matrix (RTM), Applicability & Compensating-Control Justification Ledger,
/// and Temporal Hardening Velocity (`SnapshotDiff`).
pub fn emit_dossier_html(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let owned_bundle;
    let bundle = match ctx.evidence_bundle {
        Some(existing) => existing,
        None => {
            owned_bundle =
                build_evidence_bundle(&ctx.kb_corpus_blake3, ctx.snapshot.clone(), ctx.assessment)?;
            &owned_bundle
        }
    };

    let a = ctx.assessment;
    let prov = &bundle.provenance;
    let ts_iso = format_unix_iso8601(ctx.effective_timestamp());

    let mut out = String::with_capacity(28_672);
    let _ = writeln!(out, "<!DOCTYPE html>");
    let _ = writeln!(out, "<html lang=\"en\">");
    let _ = writeln!(out, "<head>");
    let _ = writeln!(out, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        out,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(
        out,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">"
    );
    let _ = writeln!(
        out,
        "<title>SHEARWALL Technical Assurance Dossier - {}</title>",
        html_escape(opt_display(prov.product_name.as_deref()))
    );
    let _ = writeln!(out, "<style>{SHARED_THEME_CSS}{PRINT_DOSSIER_CSS}</style>");
    let _ = writeln!(out, "</head>");
    let _ = writeln!(out, "<body><div class=\"container\">");

    // Cover / Title Block
    let _ = writeln!(out, "<header class=\"hero\">");
    let _ = writeln!(out, "<div>");
    let _ = writeln!(
        out,
        "<div class=\"eyebrow\">ARCHIVAL TECHNICAL ASSURANCE DOSSIER (OFFLINE RE-VERIFIABLE)</div>"
    );
    let _ = writeln!(
        out,
        "<h1>{} - Conformity &amp; Hardening Evidence Package</h1>",
        html_escape(opt_display(prov.product_name.as_deref()))
    );
    let _ = writeln!(out, "<div class=\"meta-row\">");
    let _ = writeln!(
        out,
        "<span class=\"chip\">Version: {}</span>",
        html_escape(opt_display(prov.product_version.as_deref()))
    );
    let _ = writeln!(
        out,
        "<span class=\"chip\">Tier: {}</span>",
        html_escape(a.tier.display_name())
    );
    let _ = writeln!(
        out,
        "<span class=\"chip\">Profile: {}</span>",
        html_escape(a.profile.display_name())
    );
    let _ = writeln!(
        out,
        "<span class=\"chip\">Issued UTC: {}</span>",
        html_escape(&ts_iso)
    );
    let _ = writeln!(out, "</div></div>");
    out.push_str(&render_posture_gauge_svg(a.overall_score_pct, a.grade));
    let _ = writeln!(out, "</header>");

    // Section 1: Product Provenance
    let _ = writeln!(out, "<h2>1. Product &amp; Artifact Provenance</h2>");
    let _ = writeln!(out, "<table><tbody>");
    render_kv_row(
        &mut out,
        "Product Name",
        opt_display(prov.product_name.as_deref()),
    );
    render_kv_row(
        &mut out,
        "Product Version",
        opt_display(prov.product_version.as_deref()),
    );
    render_kv_row(
        &mut out,
        "Release Tag",
        opt_display(prov.release_tag.as_deref()),
    );
    render_kv_row(
        &mut out,
        "Firmware / Image Digest",
        opt_display(prov.firmware_digest.as_deref()),
    );
    render_kv_row(
        &mut out,
        "SBOM SHA-256 Digest",
        opt_display(prov.sbom_sha256.as_deref()),
    );
    render_kv_row(
        &mut out,
        "VEX SHA-256 Digest",
        opt_display(prov.vex_sha256.as_deref()),
    );
    let _ = writeln!(out, "</tbody></table>");

    // Section 2: Cryptographic Chain-of-Custody Digests
    let _ = writeln!(out, "<h2>2. Cryptographic Chain-of-Custody Digests</h2>");
    let _ = writeln!(
        out,
        "<p style=\"color:var(--ink2);\">Every digest below is deterministically computed over RFC 8785 canonical JSON and can be independently re-verified offline via <code>shearwall verify-evidence</code> without live target access.</p>"
    );
    let _ = writeln!(out, "<table><tbody>");
    render_kv_row(&mut out, "Evidence Bundle Schema", &bundle.schema_version);
    render_kv_row(
        &mut out,
        "Snapshot BLAKE3 (snapshot_blake3)",
        &bundle.snapshot_digest_blake3,
    );
    render_kv_row(
        &mut out,
        "Snapshot SHA-256 (snapshot_sha256)",
        &bundle.snapshot_digest_sha256,
    );
    render_kv_row(
        &mut out,
        "Rule Corpus BLAKE3 (corpus_blake3)",
        &bundle.kb_corpus_blake3,
    );
    render_kv_row(
        &mut out,
        "Verdicts Canonical BLAKE3",
        &bundle.verdicts_digest_blake3,
    );
    render_kv_row(&mut out, "RTM Canonical BLAKE3", &bundle.rtm_digest_blake3);
    render_kv_row(
        &mut out,
        "Evidence Merkle Root BLAKE3 (merkle_root)",
        &bundle.merkle_root_blake3,
    );
    render_kv_row(
        &mut out,
        "Evidence Merkle Root SHA-256",
        &bundle.merkle_root_sha256,
    );
    render_kv_row(
        &mut out,
        "Detached Ed25519 Signature",
        opt_display(bundle.signature_ed25519.as_deref()),
    );
    let _ = writeln!(out, "</tbody></table>");

    // Section 3: Clause-by-Clause Requirements Traceability Matrix (RTM)
    let _ = writeln!(
        out,
        "<h2 class=\"page-break\">3. Clause-by-Clause Requirements Traceability Matrix (RTM)</h2>"
    );
    let _ = writeln!(
        out,
        "<table><thead><tr><th>Regulation</th><th>Clause ID</th><th>Clause Title</th><th>Applicable Controls</th><th>Evidence Digests</th><th>Verdict</th><th>Compensating Rationale</th></tr></thead><tbody>"
    );
    for row in &bundle.rtm {
        let v_cls = match row.verdict {
            ClauseVerdict::Satisfied => "b-ok",
            ClauseVerdict::Adapted => "b-mint",
            ClauseVerdict::Partial | ClauseVerdict::ManualVerify => "b-warn",
            ClauseVerdict::Gap => "b-fail",
            ClauseVerdict::NotApplicable => "b-na",
        };
        let short_digests: Vec<String> = row
            .observed_evidence_digests
            .iter()
            .map(|d| short_digest(d, 12))
            .collect();
        let _ = writeln!(
            out,
            "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td><span class=\"badge {v_cls}\">{}</span></td><td>{}</td></tr>",
            html_escape(row.regulation.slug()),
            html_escape(&row.clause_id),
            html_escape(&row.clause_title),
            html_escape(&row.control_ids.join(", ")),
            html_escape(&if short_digests.is_empty() {
                String::from("none")
            } else {
                short_digests.join(", ")
            }),
            html_escape(clause_verdict_slug(row.verdict)),
            html_escape(row.compensating_rationale.as_deref().unwrap_or("-"))
        );
    }
    let _ = writeln!(out, "</tbody></table>");

    // Section 4: Applicability & Compensating-Control Justification Ledger
    let _ = writeln!(
        out,
        "<h2>4. Applicability &amp; Compensating-Control Justification Ledger</h2>"
    );
    if bundle.justifications.is_empty() {
        let _ = writeln!(
            out,
            "<div class=\"card\">All catalog controls were enforced directly with zero exclusions or adaptations.</div>"
        );
    } else {
        let _ = writeln!(
            out,
            "<table><thead><tr><th>Control ID</th><th>Disposition</th><th>Trigger Predicate</th><th>Technical Rationale</th><th>Compensating Controls</th><th>Residual Risk</th></tr></thead><tbody>"
        );
        for j in &bundle.justifications {
            let _ = writeln!(
                out,
                "<tr><td class=\"mono\">{}</td><td><span class=\"badge b-warn\">{}</span></td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td>{:?}</td></tr>",
                html_escape(&j.control_id),
                html_escape(disposition_label(j.disposition)),
                html_escape(&j.trigger_predicate),
                html_escape(&j.technical_rationale),
                html_escape(&if j.compensating_controls.is_empty() {
                    String::from("none")
                } else {
                    j.compensating_controls.join(", ")
                }),
                j.residual_risk
            );
        }
        let _ = writeln!(out, "</tbody></table>");
    }

    // Section 5: Temporal Hardening Velocity (SnapshotDiff)
    let _ = writeln!(
        out,
        "<h2>5. Temporal Hardening Velocity (Snapshot Diff)</h2>"
    );
    if let Some(diff) = ctx.diff {
        render_dossier_diff_section(&mut out, diff);
    } else {
        let _ = writeln!(
            out,
            "<div class=\"card\">Single-snapshot baseline dossier. Supply a subsequent snapshot with <code>shearwall diff</code> to attach temporal hardening velocity and regression proofs.</div>"
        );
    }

    // Optional Section 5b: Exploit-Chain Reachability & Minimum Control Cut Evidence
    if let Some(sim) = ctx.attack_sim {
        let _ = writeln!(
            out,
            "<h2>5b. Exploit-Chain Kill Graph &amp; Exact Minimum Control Cut</h2>"
        );
        render_attack_sim_summary_card(&mut out, sim);
    }

    // Section 6: Primary Technical Literature & Normative References
    let sources = collect_unique_sources(ctx);
    if !sources.is_empty() {
        let _ = writeln!(
            out,
            "<h2>6. Primary Technical Literature &amp; References</h2>"
        );
        let _ = writeln!(out, "<ul>");
        for src in sources {
            let _ = writeln!(
                out,
                "<li><strong class=\"mono\">{}</strong> ({:?}): {}{}{}</li>",
                html_escape(&src.id),
                src.kind,
                html_escape(&src.title),
                src.authors_or_org
                    .as_deref()
                    .map(|org| format!(" - {}", html_escape(org)))
                    .unwrap_or_default(),
                src.year.map(|y| format!(" ({y})")).unwrap_or_default()
            );
        }
        let _ = writeln!(out, "</ul>");
    }

    let _ = writeln!(
        out,
        "<footer>Archival Technical Assurance Dossier generated offline by SHEARWALL v{} | Print-Ready @media print | Zero JavaScript | Zero External CDN Requests | Merkle Root: <span class=\"mono\">{}</span></footer>",
        html_escape(&ctx.tool_version),
        html_escape(&bundle.merkle_root_blake3)
    );
    let _ = writeln!(out, "</div></body></html>");

    Ok(EmittedArtifact::new(
        EmitTarget::DossierHtml,
        "shearwall-technical-dossier.html",
        None,
        "text/html",
        out,
    ))
}

fn render_dossier_diff_section(out: &mut String, diff: &SnapshotDiff) {
    let _ = writeln!(out, "<div class=\"svg-wrap\">");
    out.push_str(&render_diff_velocity_svg(diff));
    let _ = writeln!(out, "</div>");
    let _ = writeln!(out, "<table><tbody>");
    render_kv_row(out, "Baseline Snapshot BLAKE3", &diff.baseline_blake3);
    render_kv_row(out, "Current Snapshot BLAKE3", &diff.current_blake3);
    render_kv_row(
        out,
        "Score & Grade Velocity",
        &format!(
            "{} ({}) -> {} ({}) [{}]",
            format_bps_pct(diff.score_bps_before),
            diff.grade_before,
            format_bps_pct(diff.score_bps_after),
            diff.grade_after,
            format_signed_bps_delta(diff.score_delta_bps)
        ),
    );
    render_kv_row(
        out,
        "Newly Passed Controls",
        &if diff.newly_passed.is_empty() {
            String::from("none")
        } else {
            diff.newly_passed.join(", ")
        },
    );
    render_kv_row(
        out,
        "Newly Adapted Controls",
        &if diff.newly_adapted.is_empty() {
            String::from("none")
        } else {
            diff.newly_adapted.join(", ")
        },
    );
    render_kv_row(
        out,
        "Security Regressions",
        &if diff.regressed.is_empty() {
            String::from("none (0 regressions)")
        } else {
            diff.regressed.join(", ")
        },
    );
    let _ = writeln!(out, "</tbody></table>");
}

fn render_kpi_card(out: &mut String, label: &str, value: &str, badge_cls: &str) {
    let _ = writeln!(
        out,
        "<div class=\"card\"><div class=\"eyebrow\">{}</div><div class=\"kpi-val\"><span class=\"badge {badge_cls}\" style=\"font-size:15px;padding:4px 8px;\">{}</span></div></div>",
        html_escape(label),
        html_escape(value)
    );
}

fn render_kv_row(out: &mut String, key: &str, value: &str) {
    let _ = writeln!(
        out,
        "<tr><th style=\"width:30%;\">{}</th><td class=\"mono\">{}</td></tr>",
        html_escape(key),
        html_escape(value)
    );
}

fn render_posture_gauge_svg(score_pct: u8, grade: PostureGrade) -> String {
    let pct = f64::from(score_pct.min(100));
    let circumference = 2.0 * std::f64::consts::PI * 64.0;
    let filled = (pct / 100.0) * circumference;
    let gap = (circumference - filled).max(0.0);
    let stroke = match grade {
        PostureGrade::APlus | PostureGrade::A => "#34D399",
        PostureGrade::B => "#2DD4BF",
        PostureGrade::C | PostureGrade::D => "#F59E0B",
        PostureGrade::F => "#F87171",
    };

    format!(
        "<svg width=\"164\" height=\"164\" viewBox=\"0 0 164 164\" role=\"img\" aria-label=\"Posture Grade {} at {}%\">\
         <title>Posture Grade {} ({}%)</title>\
         <circle cx=\"82\" cy=\"82\" r=\"64\" fill=\"none\" stroke=\"var(--bg2)\" stroke-width=\"14\"/>\
         <circle cx=\"82\" cy=\"82\" r=\"64\" fill=\"none\" stroke=\"{stroke}\" stroke-width=\"14\" stroke-linecap=\"round\" \
         stroke-dasharray=\"{filled:.2} {gap:.2}\" transform=\"rotate(-90 82 82)\"/>\
         <text x=\"82\" y=\"78\" text-anchor=\"middle\" fill=\"var(--ink)\" font-size=\"32\" font-weight=\"700\" font-family=\"var(--font-mono)\">{}</text>\
         <text x=\"82\" y=\"104\" text-anchor=\"middle\" fill=\"var(--ink2)\" font-size=\"14\" font-family=\"var(--font-mono)\">{}%</text>\
         </svg>",
        html_escape(grade.as_str()),
        score_pct,
        html_escape(grade.as_str()),
        score_pct,
        html_escape(grade.as_str()),
        score_pct
    )
}

fn render_domain_bars_svg(ctx: &EmitContext<'_>) -> String {
    let rows: Vec<_> = ctx
        .assessment
        .domain_scores
        .values()
        .filter(|d| d.passed + d.adapted + d.partial + d.failed + d.manual_verify > 0)
        .collect();
    if rows.is_empty() {
        return String::from(
            "<svg width=\"600\" height=\"48\" viewBox=\"0 0 600 48\" role=\"img\"><title>No active domains</title><text x=\"10\" y=\"28\" fill=\"var(--muted)\" font-size=\"13\">No active domains evaluated.</text></svg>",
        );
    }
    let row_h = 28usize;
    let height = rows.len() * row_h + 24;
    let bar_max_w = 360.0_f64;

    let mut svg = String::with_capacity(2048);
    let _ = writeln!(
        svg,
        "<svg width=\"100%\" viewBox=\"0 0 740 {height}\" role=\"img\" aria-label=\"Domain posture chart\">"
    );
    let _ = writeln!(svg, "<title>Domain Posture Breakdown</title>");
    for (idx, ds) in rows.iter().enumerate() {
        let y = 14 + idx * row_h;
        let w = (f64::from(ds.score_pct.min(100)) / 100.0) * bar_max_w;
        let fill = if ds.score_pct >= 90 {
            "#34D399"
        } else if ds.score_pct >= 75 {
            "#2DD4BF"
        } else if ds.score_pct >= 50 {
            "#F59E0B"
        } else {
            "#F87171"
        };
        let _ = writeln!(
            svg,
            "<text x=\"6\" y=\"{}\" fill=\"var(--ink)\" font-size=\"12\" font-family=\"var(--font-sans)\">{}</text>",
            y + 14,
            html_escape(ds.domain.display_name())
        );
        let _ = writeln!(
            svg,
            "<rect x=\"270\" y=\"{}\" width=\"{bar_max_w:.0}\" height=\"16\" rx=\"4\" fill=\"var(--bg2)\"/>",
            y + 2
        );
        let _ = writeln!(
            svg,
            "<rect x=\"270\" y=\"{}\" width=\"{w:.1}\" height=\"16\" rx=\"4\" fill=\"{fill}\"/>",
            y + 2
        );
        let _ = writeln!(
            svg,
            "<text x=\"642\" y=\"{}\" fill=\"var(--ink2)\" font-size=\"12\" font-family=\"var(--font-mono)\">{}</text>",
            y + 14,
            html_escape(&format_bps_pct(ds.score_bps))
        );
    }
    let _ = writeln!(svg, "</svg>");
    svg
}

fn render_diff_velocity_svg(diff: &SnapshotDiff) -> String {
    let w_before = (f64::from(diff.score_pct_before.min(100)) / 100.0) * 420.0;
    let w_after = (f64::from(diff.score_pct_after.min(100)) / 100.0) * 420.0;
    let after_fill = if diff.has_regressions {
        "#F87171"
    } else {
        "#34D399"
    };
    format!(
        "<svg width=\"100%\" viewBox=\"0 0 680 86\" role=\"img\" aria-label=\"Temporal hardening velocity\">\
         <title>Temporal Hardening Velocity</title>\
         <text x=\"8\" y=\"26\" fill=\"var(--ink2)\" font-size=\"12\" font-family=\"var(--font-mono)\">Baseline ({})</text>\
         <rect x=\"140\" y=\"13\" width=\"420\" height=\"18\" rx=\"4\" fill=\"var(--bg2)\"/>\
         <rect x=\"140\" y=\"13\" width=\"{w_before:.1}\" height=\"18\" rx=\"4\" fill=\"#94A3B8\"/>\
         <text x=\"572\" y=\"26\" fill=\"var(--ink)\" font-size=\"12\" font-family=\"var(--font-mono)\">{}</text>\
         <text x=\"8\" y=\"62\" fill=\"var(--ink2)\" font-size=\"12\" font-family=\"var(--font-mono)\">Current  ({})</text>\
         <rect x=\"140\" y=\"49\" width=\"420\" height=\"18\" rx=\"4\" fill=\"var(--bg2)\"/>\
         <rect x=\"140\" y=\"49\" width=\"{w_after:.1}\" height=\"18\" rx=\"4\" fill=\"{after_fill}\"/>\
         <text x=\"572\" y=\"62\" fill=\"var(--ink)\" font-size=\"12\" font-family=\"var(--font-mono)\">{} ({})</text>\
         </svg>",
        html_escape(diff.grade_before.as_str()),
        html_escape(&format_bps_pct(diff.score_bps_before)),
        html_escape(diff.grade_after.as_str()),
        html_escape(&format_bps_pct(diff.score_bps_after)),
        html_escape(&format_signed_bps_delta(diff.score_delta_bps))
    )
}

const fn verdict_badge_class(v: ControlVerdict) -> &'static str {
    match v {
        ControlVerdict::Pass => "b-ok",
        ControlVerdict::Adapted => "b-mint",
        ControlVerdict::Partial | ControlVerdict::ManualVerify => "b-warn",
        ControlVerdict::Fail => "b-fail",
        ControlVerdict::NotApplicable => "b-na",
    }
}

const fn severity_badge_class(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "b-fail",
        Severity::High => "b-warn",
        Severity::Medium => "b-mint",
        Severity::Low | Severity::Info => "b-na",
    }
}

/// 20a. Emits a standalone, zero-JS, zero-CDN Dark/Light Responsive HTML + Inline Vector SVG
/// Exploit-Chain Kill Graph & Exact Minimum Control Cut report (`shearwall-attack-sim.html`).
pub fn emit_attack_sim_html(
    ctx: &EmitContext<'_>,
    sim: &AttackSimReport,
) -> Result<EmittedArtifact, EmitError> {
    let min_cut_set: BTreeSet<&str> = sim
        .min_cut
        .selected_controls
        .iter()
        .map(|a| a.control_id.as_str())
        .collect();

    let mut out = String::with_capacity(24_576);
    let _ = writeln!(out, "<!DOCTYPE html>");
    let _ = writeln!(out, "<html lang=\"en\">");
    let _ = writeln!(out, "<head>");
    let _ = writeln!(out, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        out,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(
        out,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">"
    );
    let _ = writeln!(
        out,
        "<title>SHEARWALL Exploit-Chain Kill Graph - {}</title>",
        html_escape(&ctx.snapshot.collector.target_label)
    );
    let _ = writeln!(out, "<style>{SHARED_THEME_CSS}{PRINT_DOSSIER_CSS}</style>");
    let _ = writeln!(out, "</head>");
    let _ = writeln!(out, "<body><div class=\"container\">");

    let _ = writeln!(out, "<header class=\"hero\">");
    let _ = writeln!(out, "<div>");
    let _ = writeln!(
        out,
        "<div class=\"eyebrow\">SHEARWALL EXPLOIT-CHAIN KILL GRAPH &amp; EXACT MINIMUM CONTROL CUT</div>"
    );
    let _ = writeln!(
        out,
        "<h1>{}</h1>",
        html_escape(&ctx.snapshot.collector.target_label)
    );
    let _ = writeln!(out, "<div class=\"meta-row\">");
    let _ = writeln!(
        out,
        "<span class=\"chip\">{}</span>",
        html_escape(sim.tier.display_name())
    );
    let _ = writeln!(
        out,
        "<span class=\"chip\">Mode: {}</span>",
        if sim.strict_unverified {
            "strict-unverified (fail-closed)"
        } else {
            "confirmed-only"
        }
    );
    let _ = writeln!(
        out,
        "<span class=\"chip\">Solver: {}</span>",
        html_escape(&sim.min_cut.solver_mode)
    );
    let _ = writeln!(
        out,
        "<span class=\"chip\">BLAKE3: {}</span>",
        html_escape(&short_digest(&sim.snapshot_blake3, 16))
    );
    let _ = writeln!(
        out,
        "<span class=\"chip\">UTC: {}</span>",
        html_escape(&format_unix_iso8601(ctx.effective_timestamp()))
    );
    let _ = writeln!(out, "</div></div>");
    out.push_str(&render_attack_risk_badge_svg(sim));
    let _ = writeln!(out, "</header>");

    // KPI Cards
    let _ = writeln!(out, "<section class=\"kpi-grid\">");
    render_kpi_card(
        &mut out,
        "Reachable Kill Chains",
        &format!("{} / {}", sim.reachable_chains_count, sim.applicable_chains),
        if sim.reachable_chains_count > 0 {
            "b-fail"
        } else {
            "b-ok"
        },
    );
    render_kpi_card(
        &mut out,
        "Critical / High Reachable",
        &format!(
            "{} Crit / {} High",
            sim.reachable_critical_count, sim.reachable_high_count
        ),
        if sim.reachable_critical_count > 0 {
            "b-fail"
        } else if sim.reachable_high_count > 0 {
            "b-warn"
        } else {
            "b-ok"
        },
    );
    render_kpi_card(
        &mut out,
        "CISA KEV Reachable",
        &format!("{} chains", sim.reachable_kev_count),
        if sim.reachable_kev_count > 0 {
            "b-fail"
        } else {
            "b-ok"
        },
    );
    render_kpi_card(
        &mut out,
        "Exact Min-Cut Size",
        &format!(
            "{} controls -> severs {}/{}",
            sim.min_cut.selected_controls.len(),
            sim.min_cut.chains_severed,
            sim.min_cut.chains_total_reachable
        ),
        "b-mint",
    );
    render_kpi_card(
        &mut out,
        "Clauses Unlocked by Cut",
        &format!("{} reg clauses", sim.min_cut.regulatory_clauses_unlocked),
        "b-ok",
    );
    let _ = writeln!(out, "</section>");

    // Inline SVG Stepwise ROI Risk-Collapse Curve
    let _ = writeln!(
        out,
        "<h2>1. Stepwise Minimum-Cut Risk-Collapse Curve (ROI)</h2>"
    );
    let _ = writeln!(out, "<div class=\"svg-wrap\">");
    out.push_str(&render_roi_curve_svg(sim));
    let _ = writeln!(out, "</div>");

    // Exact Minimum Control Cut Table
    let _ = writeln!(out, "<h2>2. Exact Minimum Control Cut Plan</h2>");
    if sim.min_cut.selected_controls.is_empty() {
        let _ = writeln!(
            out,
            "<div class=\"card\"><span class=\"badge b-ok\">ZERO REACHABLE PATHS</span> Every applicable exploit chain for this compute tier is already blocked by active verified controls.</div>"
        );
    } else {
        let _ = writeln!(
            out,
            "<table><thead><tr><th>Rank</th><th>Control ID</th><th>Title</th><th>Severity</th><th>Blast / Effort</th><th>Chains Severed</th><th>Risk Cut</th><th>Remaining</th><th>Regulations Advanced</th></tr></thead><tbody>"
        );
        for act in &sim.min_cut.selected_controls {
            let sev_cls = severity_badge_class(act.severity);
            let _ = writeln!(
                out,
                "<tr><td class=\"mono\">#{}</td><td class=\"mono\"><strong>{}</strong></td><td>{}</td><td><span class=\"badge {sev_cls}\">{}</span></td><td class=\"mono\">{} / {}</td><td class=\"mono\">{}</td><td class=\"mono\">-{} bps</td><td class=\"mono\">{} chains ({} bps)</td><td class=\"mono\">{}</td></tr>",
                act.rank,
                html_escape(&act.control_id),
                html_escape(&act.title),
                html_escape(&act.severity.slug().to_ascii_uppercase()),
                act.blast_radius.score(),
                act.effort_score,
                html_escape(&act.chains_severed_incrementally.join(", ")),
                act.risk_reduction_bps,
                act.cumulative_chains_remaining,
                act.cumulative_residual_risk_bps,
                html_escape(&if act.regulations_advanced.is_empty() {
                    String::from("-")
                } else {
                    act.regulations_advanced.join(", ")
                }),
            );
        }
        let _ = writeln!(out, "</tbody></table>");
    }

    // Per-Chain Inline SVG Kill Graphs
    let _ = writeln!(
        out,
        "<h2>3. Exploit-Chain Kill Graphs (Crimson = Open Hop, Emerald Dashed = Min-Cut Barrier)</h2>"
    );
    if sim.chains.is_empty() {
        let _ = writeln!(
            out,
            "<div class=\"card\">No exploit chains apply to tier {}.</div>",
            html_escape(sim.tier.display_name())
        );
    } else {
        for chain in &sim.chains {
            let status_badge = if chain.reachable {
                "<span class=\"badge b-fail\">REACHABLE</span>"
            } else {
                "<span class=\"badge b-ok\">BLOCKED</span>"
            };
            let sev_cls = severity_badge_class(chain.severity);
            let kev_badge = if chain.cisa_kev {
                " <span class=\"badge b-fail\">CISA KEV</span>"
            } else {
                ""
            };
            let _ = writeln!(out, "<div class=\"card\" style=\"margin-bottom:14px;\">");
            let _ = writeln!(
                out,
                "<div style=\"display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;align-items:center;\">\
                 <div><strong class=\"mono\">{}</strong> {} {} <span class=\"badge {sev_cls}\">{}</span>{kev_badge}</div>\
                 <div class=\"mono\" style=\"font-size:12px;color:var(--ink2);\">Risk: {} bps | CVEs: {}</div>\
                 </div>",
                html_escape(&chain.chain_id),
                html_escape(&chain.name),
                status_badge,
                html_escape(&chain.severity.slug().to_ascii_uppercase()),
                chain.risk_bps,
                html_escape(&if chain.cve_refs.is_empty() {
                    String::from("none")
                } else {
                    chain.cve_refs.join(", ")
                })
            );
            let _ = writeln!(
                out,
                "<p style=\"margin:6px 0 10px 0;color:var(--ink2);font-size:12.5px;\">{} <strong>Terminal Impact:</strong> {}</p>",
                html_escape(&chain.summary),
                html_escape(&chain.terminal_impact)
            );
            let _ = writeln!(out, "<div class=\"svg-wrap\">");
            out.push_str(&render_chain_kill_graph_svg(chain, &min_cut_set));
            let _ = writeln!(out, "</div>");
            if !chain.blocked_by_controls.is_empty() {
                let _ = writeln!(
                    out,
                    "<div style=\"margin-top:8px;font-size:11.5px;color:var(--emerald);\"><strong>Active Blocking Controls:</strong> <code>{}</code></div>",
                    html_escape(&chain.blocked_by_controls.join(", "))
                );
            } else if !chain.candidate_cuts.is_empty() {
                let _ = writeln!(
                    out,
                    "<div style=\"margin-top:8px;font-size:11.5px;color:var(--mint);\"><strong>Single-Control Cut Candidates:</strong> <code>{}</code></div>",
                    html_escape(&chain.candidate_cuts.join(", "))
                );
            }
            let _ = writeln!(out, "</div>");
        }
    }

    let _ = writeln!(
        out,
        "<footer>Generated offline by SHEARWALL v{} | Exploit-Chain Kill Graph &amp; Exact Minimum Control Cut | Zero JavaScript | Zero External CDN Requests | Snapshot BLAKE3: <span class=\"mono\">{}</span></footer>",
        html_escape(&ctx.tool_version),
        html_escape(&sim.snapshot_blake3)
    );
    let _ = writeln!(out, "</div></body></html>");

    Ok(EmittedArtifact::new(
        EmitTarget::AttackSimHtml,
        "shearwall-attack-sim.html",
        None,
        "text/html",
        out,
    ))
}

/// 20b. Emits the canonical machine-readable [`AttackSimReport`] JSON artifact
/// (`shearwall-attack-sim.json`).
pub fn emit_attack_sim_json(sim: &AttackSimReport) -> Result<EmittedArtifact, EmitError> {
    let json = serde_json::to_string_pretty(sim)?;
    Ok(EmittedArtifact::new(
        EmitTarget::AttackSimJson,
        "shearwall-attack-sim.json",
        None,
        "application/json",
        json,
    ))
}

fn render_attack_sim_summary_card(out: &mut String, sim: &AttackSimReport) {
    let min_cut_set: BTreeSet<&str> = sim
        .min_cut
        .selected_controls
        .iter()
        .map(|a| a.control_id.as_str())
        .collect();
    let badge_cls = if sim.reachable_chains_count == 0 {
        "b-ok"
    } else if sim.reachable_critical_count > 0 {
        "b-fail"
    } else {
        "b-warn"
    };
    let _ = writeln!(out, "<div class=\"card\">");
    let _ = writeln!(
        out,
        "<div style=\"display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:10px;\">\
         <span class=\"badge {badge_cls}\">{} / {} REACHABLE CHAINS</span>\
         <span class=\"chip\">{} Critical / {} High / {} KEV</span>\
         <span class=\"chip\">Exact Min-Cut: {} controls sever {}/{} chains</span>\
         <span class=\"chip\">Solver: {}</span>\
         </div>",
        sim.reachable_chains_count,
        sim.applicable_chains,
        sim.reachable_critical_count,
        sim.reachable_high_count,
        sim.reachable_kev_count,
        sim.min_cut.selected_controls.len(),
        sim.min_cut.chains_severed,
        sim.min_cut.chains_total_reachable,
        html_escape(&sim.min_cut.solver_mode)
    );
    if !sim.min_cut.selected_controls.is_empty() {
        let _ = writeln!(
            out,
            "<div class=\"svg-wrap\" style=\"margin-bottom:10px;\">"
        );
        out.push_str(&render_roi_curve_svg(sim));
        let _ = writeln!(out, "</div>");
    }
    for chain in sim.chains.iter().filter(|c| c.reachable).take(3) {
        let _ = writeln!(
            out,
            "<div style=\"margin-top:8px;\"><strong class=\"mono\">{}</strong> {} <span class=\"badge b-fail\">REACHABLE</span></div>",
            html_escape(&chain.chain_id),
            html_escape(&chain.name)
        );
        let _ = writeln!(out, "<div class=\"svg-wrap\" style=\"margin-top:4px;\">");
        out.push_str(&render_chain_kill_graph_svg(chain, &min_cut_set));
        let _ = writeln!(out, "</div>");
    }
    let _ = writeln!(out, "</div>");
}

fn render_attack_risk_badge_svg(sim: &AttackSimReport) -> String {
    let (stroke, label, sub) = if sim.reachable_chains_count == 0 {
        ("#34D399", "0 PATHS", "ALL BLOCKED")
    } else if sim.reachable_critical_count > 0 {
        ("#F87171", "CRITICAL", "KILL PATH OPEN")
    } else {
        ("#F59E0B", "EXPOSED", "PATH OPEN")
    };
    format!(
        "<svg width=\"164\" height=\"164\" viewBox=\"0 0 164 164\" role=\"img\" aria-label=\"Reachable exploit chains {} of {}\">\
         <title>Exploit-Chain Reachability: {} of {}</title>\
         <circle cx=\"82\" cy=\"82\" r=\"64\" fill=\"none\" stroke=\"var(--bg2)\" stroke-width=\"14\"/>\
         <circle cx=\"82\" cy=\"82\" r=\"64\" fill=\"none\" stroke=\"{stroke}\" stroke-width=\"14\"/>\
         <text x=\"82\" y=\"72\" text-anchor=\"middle\" fill=\"var(--ink)\" font-size=\"28\" font-weight=\"700\" font-family=\"var(--font-mono)\">{}/{}</text>\
         <text x=\"82\" y=\"96\" text-anchor=\"middle\" fill=\"{stroke}\" font-size=\"12\" font-weight=\"700\" font-family=\"var(--font-mono)\">{label}</text>\
         <text x=\"82\" y=\"114\" text-anchor=\"middle\" fill=\"var(--ink2)\" font-size=\"10\" font-family=\"var(--font-mono)\">{sub}</text>\
         </svg>",
        sim.reachable_chains_count,
        sim.applicable_chains,
        sim.reachable_chains_count,
        sim.applicable_chains,
        sim.reachable_chains_count,
        sim.applicable_chains
    )
}

fn render_roi_curve_svg(sim: &AttackSimReport) -> String {
    let pts = &sim.min_cut.stepwise_roi_curve;
    if pts.len() <= 1 {
        return String::from(
            "<svg width=\"680\" height=\"64\" viewBox=\"0 0 680 64\" role=\"img\"><title>Zero Reachable Risk</title><text x=\"12\" y=\"36\" fill=\"#34D399\" font-size=\"13\" font-family=\"var(--font-mono)\">0 reachable exploit chains - residual risk is already 0 bps.</text></svg>",
        );
    }

    let w = 740.0_f64;
    let h = 190.0_f64;
    let left = 64.0_f64;
    let right = 708.0_f64;
    let top = 24.0_f64;
    let bottom = 148.0_f64;
    let plot_w = right - left;
    let plot_h = bottom - top;
    let max_risk = f64::from(sim.total_reachable_risk_bps.max(1));
    let max_step = (pts.len() - 1).max(1) as f64;

    let mut poly_points = String::new();
    let mut svg = String::with_capacity(2048);
    let _ = writeln!(
        svg,
        "<svg width=\"100%\" viewBox=\"0 0 {w:.0} {h:.0}\" role=\"img\" aria-label=\"Stepwise minimum-cut risk-collapse curve\">"
    );
    let _ = writeln!(
        svg,
        "<title>Stepwise Minimum-Cut Risk-Collapse Curve</title>"
    );
    // Axes
    let _ = writeln!(
        svg,
        "<line x1=\"{left:.1}\" y1=\"{top:.1}\" x2=\"{left:.1}\" y2=\"{bottom:.1}\" stroke=\"var(--border-strong)\" stroke-width=\"1.5\"/>"
    );
    let _ = writeln!(
        svg,
        "<line x1=\"{left:.1}\" y1=\"{bottom:.1}\" x2=\"{right:.1}\" y2=\"{bottom:.1}\" stroke=\"var(--border-strong)\" stroke-width=\"1.5\"/>"
    );
    let _ = writeln!(
        svg,
        "<text x=\"8\" y=\"{:.1}\" fill=\"var(--ink2)\" font-size=\"10.5\" font-family=\"var(--font-mono)\">{} bps</text>",
        top + 4.0,
        sim.total_reachable_risk_bps
    );
    let _ = writeln!(
        svg,
        "<text x=\"28\" y=\"{:.1}\" fill=\"var(--ink2)\" font-size=\"10.5\" font-family=\"var(--font-mono)\">0 bps</text>",
        bottom + 4.0
    );

    let mut coords: Vec<(f64, f64)> = Vec::with_capacity(pts.len());
    for pt in pts {
        let x = left + (pt.step as f64 / max_step) * plot_w;
        let y = bottom - (f64::from(pt.residual_risk_bps) / max_risk) * plot_h;
        coords.push((x, y));
        let _ = write!(poly_points, "{x:.1},{y:.1} ");
    }

    let _ = writeln!(
        svg,
        "<polyline fill=\"none\" stroke=\"#2DD4BF\" stroke-width=\"3\" points=\"{}\"/>",
        poly_points.trim()
    );

    for (pt, (x, y)) in pts.iter().zip(coords.iter()) {
        let dot_fill = if pt.reachable_chains == 0 {
            "#34D399"
        } else if pt.step == 0 {
            "#F87171"
        } else {
            "#2DD4BF"
        };
        let _ = writeln!(
            svg,
            "<circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"5\" fill=\"{dot_fill}\" stroke=\"var(--bg0)\" stroke-width=\"1.5\"/>"
        );
        let label = pt.applied_control_id.as_deref().unwrap_or("Start");
        let _ = writeln!(
            svg,
            "<text x=\"{x:.1}\" y=\"{:.1}\" text-anchor=\"middle\" fill=\"var(--ink2)\" font-size=\"10\" font-family=\"var(--font-mono)\">{}</text>",
            bottom + 18.0,
            html_escape(label)
        );
        let _ = writeln!(
            svg,
            "<text x=\"{x:.1}\" y=\"{:.1}\" text-anchor=\"middle\" fill=\"var(--ink)\" font-size=\"10\" font-family=\"var(--font-mono)\">{}c ({}%)</text>",
            (y - 10.0).max(12.0),
            pt.reachable_chains,
            pt.risk_eliminated_pct
        );
    }

    let _ = writeln!(svg, "</svg>");
    svg
}

fn render_chain_kill_graph_svg(chain: &EvaluatedChain, min_cut_set: &BTreeSet<&str>) -> String {
    let stage_count = chain.stages.len().max(1);
    let box_w = 186usize;
    let gap = 36usize;
    let margin = 16usize;
    let total_w = margin * 2 + stage_count * box_w + stage_count.saturating_sub(1) * gap;
    let total_h = 116usize;

    let mut svg = String::with_capacity(2048);
    let _ = writeln!(
        svg,
        "<svg width=\"100%\" viewBox=\"0 0 {total_w} {total_h}\" role=\"img\" aria-label=\"Kill graph for {}\">",
        html_escape(&chain.chain_id)
    );
    let _ = writeln!(
        svg,
        "<title>{}: {}</title>",
        html_escape(&chain.chain_id),
        html_escape(&chain.name)
    );

    for (idx, st) in chain.stages.iter().enumerate() {
        let x = margin + idx * (box_w + gap);
        let y = 16usize;
        let box_h = 84usize;

        let cut_here: Vec<&str> = st
            .single_control_cuts
            .iter()
            .filter(|id| min_cut_set.contains(id.as_str()))
            .map(String::as_str)
            .collect();

        let (stroke, fill, status_txt) = if !st.open {
            ("#34D399", "rgba(52,211,153,0.10)", "BLOCKED")
        } else if !cut_here.is_empty() {
            ("#2DD4BF", "rgba(248,113,113,0.12)", "OPEN (MIN-CUT)")
        } else {
            ("#F87171", "rgba(248,113,113,0.12)", "OPEN")
        };

        // Stage node
        let _ = writeln!(
            svg,
            "<rect x=\"{x}\" y=\"{y}\" width=\"{box_w}\" height=\"{box_h}\" rx=\"8\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"2\"/>"
        );
        let _ = writeln!(
            svg,
            "<text x=\"{}\" y=\"{}\" fill=\"{stroke}\" font-size=\"10.5\" font-weight=\"700\" font-family=\"var(--font-mono)\">{} {} [{}]</text>",
            x + 8,
            y + 18,
            html_escape(&st.stage_id),
            html_escape(&st.technique_id),
            status_txt
        );
        let title_trunc = truncate_svg_label(&st.title, 26);
        let _ = writeln!(
            svg,
            "<text x=\"{}\" y=\"{}\" fill=\"var(--ink)\" font-size=\"11\" font-weight=\"600\" font-family=\"var(--font-sans)\">{}</text>",
            x + 8,
            y + 38,
            html_escape(&title_trunc)
        );
        let ctrls_line = if !st.open && !st.mitigating_controls.is_empty() {
            format!("OK: {}", st.mitigating_controls.join(","))
        } else if !cut_here.is_empty() {
            format!("CUT: {}", cut_here.join(","))
        } else {
            format!("GAP: {}", st.unmitigated_controls.join(","))
        };
        let ctrls_trunc = truncate_svg_label(&ctrls_line, 28);
        let _ = writeln!(
            svg,
            "<text x=\"{}\" y=\"{}\" fill=\"var(--ink2)\" font-size=\"10\" font-family=\"var(--font-mono)\">{}</text>",
            x + 8,
            y + 58,
            html_escape(&ctrls_trunc)
        );
        let prim_trunc = truncate_svg_label(&st.exploit_primitive, 28);
        let _ = writeln!(
            svg,
            "<text x=\"{}\" y=\"{}\" fill=\"var(--muted)\" font-size=\"9.5\" font-family=\"var(--font-sans)\">{}</text>",
            x + 8,
            y + 74,
            html_escape(&prim_trunc)
        );

        // Emerald dashed Min-Cut barrier vertical line if this stage is severed by the Min-Cut
        if st.open && !cut_here.is_empty() {
            let bx = x + box_w - 6;
            let _ = writeln!(
                svg,
                "<line x1=\"{bx}\" y1=\"8\" x2=\"{bx}\" y2=\"{}\" stroke=\"#34D399\" stroke-width=\"3\" stroke-dasharray=\"5 4\"/>",
                total_h - 8
            );
        }

        // Edge arrow to next stage
        if idx + 1 < chain.stages.len() {
            let x1 = x + box_w + 2;
            let x2 = x + box_w + gap - 4;
            let mid_y = y + box_h / 2;
            let edge_color = if chain.reachable {
                "#F87171"
            } else if st.open {
                "#F59E0B"
            } else {
                "#34D399"
            };
            let _ = writeln!(
                svg,
                "<line x1=\"{x1}\" y1=\"{mid_y}\" x2=\"{x2}\" y2=\"{mid_y}\" stroke=\"{edge_color}\" stroke-width=\"2.5\"/>"
            );
            let _ = writeln!(
                svg,
                "<polygon points=\"{x2},{mid_y} {},{} {},{}\" fill=\"{edge_color}\"/>",
                x2 - 7,
                mid_y - 5,
                x2 - 7,
                mid_y + 5
            );
        }
    }

    let _ = writeln!(svg, "</svg>");
    svg
}

fn truncate_svg_label(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}
