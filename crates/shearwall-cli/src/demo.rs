//! End-to-end self-contained dual-tier demonstration (`shearwall demo`) showcasing
//! BOTH Tier 0 (ESP32-S3 Bare-Metal Wi-Fi Web Server) AND Tier 5 (Frontier AI GPU
//! Supercluster, RAND SL4-SL5) from insecure baseline -> Conflict-DAG hardened posture ->
//! temporal snapshot diff -> Regulatory Coverage shifts -> offline Merkle verification.

use std::fmt::Write as _;

use serde_json::{json, Value};
use shearwall_core::{
    assess_snapshot, diff_snapshots, AssessmentReport, ControlDisposition, CoverageStatus,
    ObservedFact, ObservedValue, SnapshotDiff, SolverOptions, SystemSnapshot,
};
use shearwall_kb::KnowledgeBase;
use shearwall_txn::EvidenceVerifier;

use crate::style::{amber_bold, ascii_bar, format_bps, green_bold, heading, red_bold, short_hex};

struct TierDemoOutcome {
    scenario_title: String,
    profile_id: String,
    baseline_snap: SystemSnapshot,
    hardened_snap: SystemSnapshot,
    baseline_report: AssessmentReport,
    hardened_report: AssessmentReport,
    diff: SnapshotDiff,
    merkle_root_blake3: String,
    merkle_root_sha256: String,
    evidence_verified_offline: bool,
}

/// Runs the dual-tier T0 + T5 live demonstration and returns either JSON or ANSI terminal output.
pub fn run_demo(kb: &KnowledgeBase, as_json: bool, color: bool) -> Result<String, String> {
    let t0 = run_profile_demo(
        kb,
        "t0_esp32s3_wifi_web",
        "Tier 0: ESP32-S3 Bare-Metal / FreeRTOS Wi-Fi Web Server (512 KiB SRAM, EU CRA & EN 18031)",
    )?;
    let t5 = run_profile_demo(
        kb,
        "t5_frontier_gpu_supercluster",
        "Tier 5: Frontier AI GPU Supercluster & Weight Vault (H100/B200, GPUDirect RDMA, RAND SL4-SL5)",
    )?;

    if as_json {
        let payload = json!({
            "schema_version": "shearwall.demo/v1",
            "kb_corpus_blake3": kb.corpus_blake3(),
            "kb_controls": kb.controls().len(),
            "kb_sources": kb.sources().len(),
            "regulations_total": shearwall_core::RegulationId::ALL.len(),
            "scenarios": [
                scenario_to_json(&t0),
                scenario_to_json(&t5),
            ]
        });
        return serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize demo JSON: {e}"));
    }

    let mut out = String::with_capacity(6144);
    let bar = "================================================================================";
    let _ = writeln!(out, "{}", heading(bar, color));
    let _ = writeln!(
        out,
        "{}",
        heading(
            "SHEARWALL LIVE DUAL-TIER SHOWCASE  |  TIER 0 MCU -> TIER 5 FRONTIER SUPERCLUSTER",
            color
        )
    );
    let _ = writeln!(out, "{}", heading(bar, color));
    let _ = writeln!(
        out,
        "Offline Pure-Rust Engine  |  KB: {} controls, {} sources, {} regulations  |  BLAKE3: {}",
        kb.controls().len(),
        kb.sources().len(),
        shearwall_core::RegulationId::ALL.len(),
        short_hex(kb.corpus_blake3(), 16)
    );
    let _ = writeln!(out);

    render_scenario_ansi(&mut out, 1, &t0, color);
    let _ = writeln!(out);
    render_scenario_ansi(&mut out, 2, &t5, color);

    Ok(out)
}

fn run_profile_demo(
    kb: &KnowledgeBase,
    profile_id: &str,
    scenario_title: &str,
) -> Result<TierDemoOutcome, String> {
    let profile = kb
        .profile_by_id(profile_id)
        .ok_or_else(|| format!("demo profile '{profile_id}' missing from KB"))?;
    let opts = SolverOptions::default();

    let baseline_snap = profile
        .try_to_sample_snapshot()
        .map_err(|e| format!("failed to synthesize baseline snapshot: {e}"))?;
    let baseline_report =
        assess_snapshot(&baseline_snap, kb.controls(), &opts).map_err(|e| e.to_string())?;

    // Synthesize hardened post-remediation snapshot satisfying all active control probes while
    // keeping hardware/workload conflict adaptations intact and chaining parent_snapshot_blake3.
    let mut hardened_snap = baseline_snap.clone();
    hardened_snap.captured_at_unix = baseline_snap.captured_at_unix.saturating_add(3600);
    hardened_snap.parent_snapshot_blake3 = Some(baseline_snap.blake3_digest.clone());
    hardened_snap.collector.target_label = format!("{profile_id}-hardened");

    for step in &baseline_report.playbook.steps {
        if let Some(meta) = kb.control_metadata(&step.control_id) {
            if !meta.probe_key.is_empty() && !meta.probe_expected.is_empty() {
                let val = parse_demo_expected_value(&meta.probe_op, &meta.probe_expected);
                hardened_snap.insert_fact(ObservedFact::new(
                    meta.probe_key.clone(),
                    format!("hardened:{profile_id}"),
                    val,
                ));
            }
        }
    }
    hardened_snap
        .seal()
        .map_err(|e| format!("failed to seal hardened demo snapshot: {e}"))?;

    let hardened_report =
        assess_snapshot(&hardened_snap, kb.controls(), &opts).map_err(|e| e.to_string())?;
    let diff = diff_snapshots(&baseline_snap, &hardened_snap, kb.controls(), &opts)
        .map_err(|e| e.to_string())?;

    let bundle = EvidenceVerifier::create_evidence_bundle(
        hardened_snap.clone(),
        &hardened_report,
        kb.corpus_blake3(),
        None,
    )
    .map_err(|e| e.to_string())?;
    let verified = EvidenceVerifier::verify_evidence_offline(
        &bundle,
        kb.controls(),
        Some(kb.corpus_blake3()),
        None,
        &opts,
    )
    .map_err(|e| e.to_string())?;

    Ok(TierDemoOutcome {
        scenario_title: scenario_title.to_string(),
        profile_id: profile_id.to_string(),
        baseline_snap,
        hardened_snap,
        baseline_report,
        hardened_report,
        diff,
        merkle_root_blake3: verified.merkle_root_blake3,
        merkle_root_sha256: verified.merkle_root_sha256,
        evidence_verified_offline: verified.valid,
    })
}

/// P1-10: Synthesizes a compliant fact value matching `probe_op` (`in_set`, `contains_all`,
/// `gte`, `lte`, `eq`, etc.) so both T0 and T5 hardened showcase scenarios hit true 100.00% A+.
fn parse_demo_expected_value(probe_op: &str, raw: &str) -> ObservedValue {
    let op = probe_op.trim().to_ascii_lowercase();
    let trimmed = raw.trim();

    if matches!(op.as_str(), "in_set" | "one_of" | "in") {
        let first = trimmed
            .split([',', '|'])
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or(trimmed);
        return parse_demo_scalar(first);
    }
    if op == "contains_all" {
        let items: Vec<String> = trimmed
            .split([',', '|'])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        return ObservedValue::List(items);
    }
    if op == "lte" && trimmed.contains('.') {
        if let Ok(f) = trimmed.parse::<f64>() {
            return ObservedValue::Int(f.floor() as i64);
        }
    }
    parse_demo_scalar(trimmed)
}

fn parse_demo_scalar(trimmed: &str) -> ObservedValue {
    if trimmed.eq_ignore_ascii_case("true") {
        ObservedValue::Bool(true)
    } else if trimmed.eq_ignore_ascii_case("false") {
        ObservedValue::Bool(false)
    } else if let Ok(i) = trimmed.parse::<i64>() {
        ObservedValue::Int(i)
    } else {
        ObservedValue::Text(trimmed.to_string())
    }
}

fn scenario_to_json(sc: &TierDemoOutcome) -> Value {
    let adapted: Vec<Value> = sc
        .hardened_report
        .playbook
        .steps
        .iter()
        .filter(|s| {
            matches!(
                s.disposition,
                ControlDisposition::Adapted
                    | ControlDisposition::GatedRequiresQuorum
                    | ControlDisposition::DowngradedToAudit
            )
        })
        .map(|s| {
            json!({
                "control_id": s.control_id,
                "title": s.title,
                "disposition": s.disposition,
                "quorum_gate": s.quorum_gate,
                "adapted_target": s.adapted_target,
            })
        })
        .collect();

    let newly_covered: Vec<&str> = sc
        .diff
        .regulatory_deltas
        .values()
        .filter(|d| {
            d.status_before != CoverageStatus::Covered && d.status_after == CoverageStatus::Covered
        })
        .map(|d| d.regulation.slug())
        .collect();

    json!({
        "title": sc.scenario_title,
        "profile_id": sc.profile_id,
        "tier": sc.baseline_report.tier,
        "profile": sc.baseline_report.profile,
        "baseline": {
            "snapshot_blake3": sc.baseline_snap.blake3_digest,
            "score_bps": sc.baseline_report.overall_score_bps,
            "score_pct": sc.baseline_report.overall_score_pct,
            "grade": sc.baseline_report.grade.as_str(),
            "covered_regulations": sc.baseline_report.regulatory_coverage.covered.len(),
            "partially_covered_regulations": sc.baseline_report.regulatory_coverage.partially_covered.len(),
            "uncovered_regulations": sc.baseline_report.regulatory_coverage.uncovered.len(),
        },
        "hardened": {
            "snapshot_blake3": sc.hardened_snap.blake3_digest,
            "score_bps": sc.hardened_report.overall_score_bps,
            "score_pct": sc.hardened_report.overall_score_pct,
            "grade": sc.hardened_report.grade.as_str(),
            "covered_regulations": sc.hardened_report.regulatory_coverage.covered.len(),
            "partially_covered_regulations": sc.hardened_report.regulatory_coverage.partially_covered.len(),
            "uncovered_regulations": sc.hardened_report.regulatory_coverage.uncovered.len(),
        },
        "delta": {
            "score_delta_bps": sc.diff.score_delta_bps,
            "score_delta_pct": sc.diff.score_delta_pct,
            "newly_passed_count": sc.diff.newly_passed.len(),
            "newly_adapted_count": sc.diff.newly_adapted.len(),
            "regressions": sc.diff.regressed.len(),
            "newly_covered_regulations": newly_covered,
        },
        "conflict_dag_adaptations_and_gates": adapted,
        "evidence": {
            "merkle_root_blake3": sc.merkle_root_blake3,
            "merkle_root_sha256": sc.merkle_root_sha256,
            "verified_offline": sc.evidence_verified_offline,
        }
    })
}

fn render_scenario_ansi(out: &mut String, idx: usize, sc: &TierDemoOutcome, color: bool) {
    let _ = writeln!(
        out,
        "{}",
        heading(&format!("[SCENARIO {idx}] {}", sc.scenario_title), color)
    );
    let _ = writeln!(
        out,
        "  Baseline : Grade {} ({:>6}) {}  |  Covered: {}  Partial: {}  Uncovered: {}",
        red_bold(sc.baseline_report.grade.as_str(), color),
        format_bps(sc.baseline_report.overall_score_bps),
        red_bold(&ascii_bar(sc.baseline_report.overall_score_pct, 16), color),
        sc.baseline_report.regulatory_coverage.covered.len(),
        sc.baseline_report
            .regulatory_coverage
            .partially_covered
            .len(),
        sc.baseline_report.regulatory_coverage.uncovered.len()
    );
    let _ = writeln!(
        out,
        "  Hardened : Grade {} ({:>6}) {}  |  Covered: {}  Partial: {}  Uncovered: {}",
        green_bold(sc.hardened_report.grade.as_str(), color),
        format_bps(sc.hardened_report.overall_score_bps),
        green_bold(&ascii_bar(sc.hardened_report.overall_score_pct, 16), color),
        sc.hardened_report.regulatory_coverage.covered.len(),
        sc.hardened_report
            .regulatory_coverage
            .partially_covered
            .len(),
        sc.hardened_report.regulatory_coverage.uncovered.len()
    );
    let _ = writeln!(
        out,
        "  Progress : +{} bps (+{}%)  |  Newly Passed: {}  Newly Adapted: {}  Regressions: {}",
        sc.diff.score_delta_bps,
        sc.diff.score_delta_pct,
        sc.diff.newly_passed.len(),
        sc.diff.newly_adapted.len(),
        sc.diff.regressed.len()
    );

    let adapted: Vec<_> = sc
        .hardened_report
        .playbook
        .steps
        .iter()
        .filter(|s| {
            matches!(
                s.disposition,
                ControlDisposition::Adapted | ControlDisposition::GatedRequiresQuorum
            )
        })
        .take(4)
        .collect();
    if !adapted.is_empty() {
        let _ = writeln!(out, "  Conflict-DAG Adaptations & Quorum Gates:");
        for s in adapted {
            let tag = if s.disposition == ControlDisposition::GatedRequiresQuorum {
                amber_bold("[QUORUM]", color)
            } else {
                heading("[ADAPT ]", color)
            };
            let detail = s.adapted_target.as_deref().unwrap_or(&s.title);
            let _ = writeln!(
                out,
                "    {} {} ({}) -> {}",
                tag, s.control_id, s.title, detail
            );
        }
    }

    let newly_cov: Vec<&str> = sc
        .diff
        .regulatory_deltas
        .values()
        .filter(|d| {
            d.status_before != CoverageStatus::Covered && d.status_after == CoverageStatus::Covered
        })
        .map(|d| d.regulation.slug())
        .collect();
    let _ = writeln!(
        out,
        "  Newly Covered Regulations ({}): {}",
        newly_cov.len(),
        if newly_cov.is_empty() {
            String::from("(none)")
        } else {
            newly_cov.join(", ")
        }
    );
    let _ = writeln!(
        out,
        "  Evidence Bundle Offline Merkle Verification: {}  (BLAKE3: {})",
        green_bold(
            if sc.evidence_verified_offline {
                "VERIFIED"
            } else {
                "FAILED"
            },
            color
        ),
        short_hex(&sc.merkle_root_blake3, 24)
    );
}
