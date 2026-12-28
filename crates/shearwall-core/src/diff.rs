//! Phase 6A: Temporal Snapshot Diff Engine (`diff_snapshots` & `diff_assessments`)
//! proving continuous hardening velocity, regression detection, and regulatory progress.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::assessment::{
    assess_snapshot, AssessmentReport, ControlVerdict, CoverageStatus, PostureGrade,
};
use crate::control::Control;
use crate::error::CoreError;
use crate::regulations::RegulationId;
use crate::snapshot::{SystemFootprint, SystemSnapshot};
use crate::solver::SolverOptions;

/// Single structural change detected between baseline and current system footprints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FootprintDelta {
    /// Footprint attribute that changed (for example, `"tier"`, `"listening_ports"`, `"workloads"`).
    pub field: String,
    /// Value observed in the baseline snapshot.
    pub before: String,
    /// Value observed in the current snapshot.
    pub after: String,
}

/// Coverage change for one global regulation between baseline and current snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegulatoryDelta {
    /// Target regulation.
    pub regulation: RegulationId,
    /// Coverage status in baseline snapshot.
    pub status_before: CoverageStatus,
    /// Coverage status in current snapshot.
    pub status_after: CoverageStatus,
    /// Coverage basis points (`0..=10000`) in baseline snapshot.
    pub coverage_bps_before: u16,
    /// Coverage basis points (`0..=10000`) in current snapshot.
    pub coverage_bps_after: u16,
    /// Signed basis-point change (`after - before`).
    pub delta_bps: i32,
}

/// Complete temporal diff proving posture improvement or configuration regression across snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDiff {
    /// Baseline snapshot BLAKE3 digest.
    pub baseline_blake3: String,
    /// Current snapshot BLAKE3 digest.
    pub current_blake3: String,
    /// Baseline snapshot SHA-256 digest.
    pub baseline_sha256: String,
    /// Current snapshot SHA-256 digest.
    pub current_sha256: String,
    /// Baseline overall score in basis points (`0..=10000`).
    pub score_bps_before: u16,
    /// Current overall score in basis points (`0..=10000`).
    pub score_bps_after: u16,
    /// Signed basis-point score delta (`after - before`).
    pub score_delta_bps: i32,
    /// Baseline integer percentage (`0..=100`).
    pub score_pct_before: u8,
    /// Current integer percentage (`0..=100`).
    pub score_pct_after: u8,
    /// Signed percentage delta (`after - before`).
    pub score_delta_pct: i16,
    /// Executive letter grade before hardening.
    pub grade_before: PostureGrade,
    /// Executive letter grade after hardening.
    pub grade_after: PostureGrade,
    /// Controls that moved from non-compliant (`Fail`/`Partial`/`ManualVerify`) to `Pass`.
    pub newly_passed: Vec<String>,
    /// Controls that moved from non-compliant to `Adapted`.
    pub newly_adapted: Vec<String>,
    /// Controls that regressed from compliant (`Pass`/`Adapted`) to non-compliant (`Fail`/`Partial`/`ManualVerify`).
    pub regressed: Vec<String>,
    /// Controls that remain in `Fail` or `Partial` state across both snapshots.
    pub still_failing: Vec<String>,
    /// Structural changes detected between baseline and current footprints.
    pub footprint_changes: Vec<FootprintDelta>,
    /// Per-regulation coverage changes for every regulation whose status or coverage changed.
    pub regulatory_deltas: BTreeMap<RegulationId, RegulatoryDelta>,
    /// Convenience flag (`!regressed.is_empty() || score_delta_bps < 0`).
    pub has_regressions: bool,
}

/// Computes a deterministic [`SnapshotDiff`] from two already-evaluated [`AssessmentReport`]s.
#[must_use]
pub fn diff_assessments(
    baseline_snap: &SystemSnapshot,
    baseline: &AssessmentReport,
    current_snap: &SystemSnapshot,
    current: &AssessmentReport,
) -> SnapshotDiff {
    let base_verdicts: BTreeMap<&str, ControlVerdict> = baseline
        .control_assessments
        .iter()
        .map(|a| (a.control_id.as_str(), a.verdict))
        .collect();
    let curr_verdicts: BTreeMap<&str, ControlVerdict> = current
        .control_assessments
        .iter()
        .map(|a| (a.control_id.as_str(), a.verdict))
        .collect();

    let mut newly_passed = Vec::new();
    let mut newly_adapted = Vec::new();
    let mut regressed = Vec::new();
    let mut still_failing = Vec::new();

    for (&cid, &curr_v) in &curr_verdicts {
        let base_v = base_verdicts
            .get(cid)
            .copied()
            .unwrap_or(ControlVerdict::NotApplicable);

        let base_ok = base_v.is_compliant();
        let curr_ok = curr_v.is_compliant();

        if !base_ok && curr_v == ControlVerdict::Pass && base_v != ControlVerdict::NotApplicable {
            newly_passed.push(cid.to_string());
        } else if !base_ok
            && curr_v == ControlVerdict::Adapted
            && base_v != ControlVerdict::NotApplicable
        {
            newly_adapted.push(cid.to_string());
        } else if base_ok && !curr_ok && curr_v != ControlVerdict::NotApplicable {
            regressed.push(cid.to_string());
        } else if matches!(curr_v, ControlVerdict::Fail | ControlVerdict::Partial) {
            still_failing.push(cid.to_string());
        }
    }

    newly_passed.sort();
    newly_adapted.sort();
    regressed.sort();
    still_failing.sort();

    let footprint_changes = diff_footprints(&baseline_snap.footprint, &current_snap.footprint);

    let mut regulatory_deltas = BTreeMap::new();
    for &reg in RegulationId::ALL {
        let before = baseline.regulatory_coverage.verdicts.get(&reg);
        let after = current.regulatory_coverage.verdicts.get(&reg);
        if let (Some(b), Some(a)) = (before, after) {
            if b.status != a.status || b.coverage_bps != a.coverage_bps {
                regulatory_deltas.insert(
                    reg,
                    RegulatoryDelta {
                        regulation: reg,
                        status_before: b.status,
                        status_after: a.status,
                        coverage_bps_before: b.coverage_bps,
                        coverage_bps_after: a.coverage_bps,
                        delta_bps: i32::from(a.coverage_bps) - i32::from(b.coverage_bps),
                    },
                );
            }
        }
    }

    let score_delta_bps =
        i32::from(current.overall_score_bps) - i32::from(baseline.overall_score_bps);
    let score_delta_pct =
        i16::from(current.overall_score_pct) - i16::from(baseline.overall_score_pct);
    let has_regressions = !regressed.is_empty() || score_delta_bps < 0;

    SnapshotDiff {
        baseline_blake3: baseline.snapshot_blake3.clone(),
        current_blake3: current.snapshot_blake3.clone(),
        baseline_sha256: baseline.snapshot_sha256.clone(),
        current_sha256: current.snapshot_sha256.clone(),
        score_bps_before: baseline.overall_score_bps,
        score_bps_after: current.overall_score_bps,
        score_delta_bps,
        score_pct_before: baseline.overall_score_pct,
        score_pct_after: current.overall_score_pct,
        score_delta_pct,
        grade_before: baseline.grade,
        grade_after: current.grade,
        newly_passed,
        newly_adapted,
        regressed,
        still_failing,
        footprint_changes,
        regulatory_deltas,
        has_regressions,
    }
}

/// Evaluates both snapshots against `controls` and computes their deterministic [`SnapshotDiff`].
pub fn diff_snapshots(
    baseline_snap: &SystemSnapshot,
    current_snap: &SystemSnapshot,
    controls: &[Control],
    options: &SolverOptions,
) -> Result<SnapshotDiff, CoreError> {
    let base_report = assess_snapshot(baseline_snap, controls, options)?;
    let curr_report = assess_snapshot(current_snap, controls, options)?;
    Ok(diff_assessments(
        baseline_snap,
        &base_report,
        current_snap,
        &curr_report,
    ))
}

fn diff_footprints(before: &SystemFootprint, after: &SystemFootprint) -> Vec<FootprintDelta> {
    let mut deltas = Vec::new();
    if before.tier != after.tier {
        deltas.push(FootprintDelta {
            field: String::from("tier"),
            before: before.tier.slug().to_string(),
            after: after.tier.slug().to_string(),
        });
    }
    if before.profile != after.profile {
        deltas.push(FootprintDelta {
            field: String::from("profile"),
            before: before.profile.slug().to_string(),
            after: after.profile.slug().to_string(),
        });
    }
    if before.network_exposure != after.network_exposure {
        deltas.push(FootprintDelta {
            field: String::from("network_exposure"),
            before: format!("{:?}", before.network_exposure),
            after: format!("{:?}", after.network_exposure),
        });
    }
    if before.workloads != after.workloads {
        let b_str: Vec<&str> = before.workloads.iter().map(|w| w.slug()).collect();
        let a_str: Vec<&str> = after.workloads.iter().map(|w| w.slug()).collect();
        deltas.push(FootprintDelta {
            field: String::from("workloads"),
            before: b_str.join(","),
            after: a_str.join(","),
        });
    }
    if before.listening_ports != after.listening_ports {
        let b_str: Vec<String> = before.listening_ports.iter().map(u16::to_string).collect();
        let a_str: Vec<String> = after.listening_ports.iter().map(u16::to_string).collect();
        deltas.push(FootprintDelta {
            field: String::from("listening_ports"),
            before: b_str.join(","),
            after: a_str.join(","),
        });
    }
    if before.active_lsms != after.active_lsms {
        let b_str: Vec<&str> = before.active_lsms.iter().map(String::as_str).collect();
        let a_str: Vec<&str> = after.active_lsms.iter().map(String::as_str).collect();
        deltas.push(FootprintDelta {
            field: String::from("active_lsms"),
            before: b_str.join(","),
            after: a_str.join(","),
        });
    }
    if before.provenance.firmware_digest != after.provenance.firmware_digest {
        deltas.push(FootprintDelta {
            field: String::from("provenance.firmware_digest"),
            before: before
                .provenance
                .firmware_digest
                .clone()
                .unwrap_or_else(|| String::from("<none>")),
            after: after
                .provenance
                .firmware_digest
                .clone()
                .unwrap_or_else(|| String::from("<none>")),
        });
    }
    deltas
}
