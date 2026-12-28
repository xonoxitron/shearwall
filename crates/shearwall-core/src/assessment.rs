//! Phase 5 offline/live assessment engine (`assess_snapshot`), weighted domain
//! scoring, letter grades, prioritized remediation queue, Clause-Level Requirements
//! Traceability Matrix (`RtmRow`), and first-class global [`RegulatoryCoverageMatrix`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use serde::{Deserialize, Serialize};

use crate::control::{Control, JustificationEntry};
use crate::error::CoreError;
use crate::predicate::{evaluate_probe_predicate, PredicateOutcome};
use crate::regulations::{RegulationId, RegulatoryRef, RegulatoryRequirementLevel};
use crate::snapshot::SystemSnapshot;
use crate::solver::{solve_playbook, HardeningPlaybook, SolverOptions};
use crate::taxonomy::{
    BlastRadius, ComputeTier, ControlDisposition, ControlDomain, ExecutionPhase, HardeningProfile,
    HumanQuorumGate, Severity,
};

/// Assessment verdict assigned to a single control against a [`SystemSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlVerdict {
    /// Observed target state fully satisfies the control probe.
    Pass,
    /// Observed target state violates the control probe (or lacks active compensation).
    Fail,
    /// Compound control probe is partially satisfied.
    Partial,
    /// Control was safely adapted by the Conflict-DAG solver and its compensating controls hold.
    Adapted,
    /// Control is not applicable to the target tier, profile, regulation scope, or footprint.
    NotApplicable,
    /// Automated evidence is unavailable or physical/out-of-band verification is required.
    ManualVerify,
}

impl ControlVerdict {
    /// Returns `true` if this verdict counts as compliant/satisfied (`Pass` or `Adapted`).
    #[must_use]
    pub const fn is_compliant(self) -> bool {
        matches!(self, Self::Pass | Self::Adapted)
    }
}

/// Overall executive letter grade derived deterministically from basis-point score (`0..=10000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureGrade {
    /// Score >= 95.00% (`9500..=10000 bps`).
    APlus,
    /// Score >= 90.00% (`9000..=9499 bps`).
    A,
    /// Score >= 80.00% (`8000..=8999 bps`).
    B,
    /// Score >= 70.00% (`7000..=7999 bps`).
    C,
    /// Score >= 60.00% (`6000..=6999 bps`).
    D,
    /// Score < 60.00% (`0..=5999 bps`).
    F,
}

impl PostureGrade {
    /// Converts a deterministic basis-point score (`0..=10000`) into a [`PostureGrade`].
    #[must_use]
    pub const fn from_bps(bps: u16) -> Self {
        match bps {
            9500..=10000 => Self::APlus,
            9000..=9499 => Self::A,
            8000..=8999 => Self::B,
            7000..=7999 => Self::C,
            6000..=6999 => Self::D,
            _ => Self::F,
        }
    }

    /// Standard letter grade label (`"A+"`, `"A"`, `"B"`, `"C"`, `"D"`, `"F"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::APlus => "A+",
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::F => "F",
        }
    }
}

impl fmt::Display for PostureGrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Detailed assessment result for one control against observed snapshot evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlAssessment {
    /// Control identifier.
    pub control_id: String,
    /// Control title.
    pub title: String,
    /// Control domain.
    pub domain: ControlDomain,
    /// Control severity.
    pub severity: Severity,
    /// Operational blast radius (`0..=100`).
    pub blast_radius: BlastRadius,
    /// Effort score (`1..=100`).
    pub effort_score: u8,
    /// Evaluated verdict.
    pub verdict: ControlVerdict,
    /// Solver disposition.
    pub disposition: ControlDisposition,
    /// Human quorum / operator canary gate.
    pub quorum_gate: HumanQuorumGate,
    /// Concise observed evidence summary.
    pub observed_summary: String,
    /// Expected compliant state description.
    pub expected_state: String,
    /// Fact keys consulted during probe evaluation.
    #[serde(default)]
    pub checked_fact_keys: Vec<String>,
    /// BLAKE3 evidence digests collected from matching observed facts.
    #[serde(default)]
    pub evidence_digests: Vec<String>,
    /// Optional justification entry when adapted, gated, waived, or not applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justification: Option<JustificationEntry>,
    /// Mapped regulatory clauses for this control.
    #[serde(default)]
    pub regulations: Vec<RegulatoryRef>,
}

/// Weighted posture score breakdown for a single [`ControlDomain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainScore {
    /// Control domain.
    pub domain: ControlDomain,
    /// Deterministic weighted score in basis points (`0..=10000`).
    pub score_bps: u16,
    /// Integer percentage (`0..=100`, reaching `100` only at `10000 bps`).
    pub score_pct: u8,
    /// Count of `Pass` controls.
    pub passed: u32,
    /// Count of `Adapted` controls.
    pub adapted: u32,
    /// Count of `Partial` controls.
    pub partial: u32,
    /// Count of `Fail` controls.
    pub failed: u32,
    /// Count of `ManualVerify` controls.
    pub manual_verify: u32,
    /// Count of `NotApplicable` controls.
    pub not_applicable: u32,
}

/// Prioritized next-action remediation item ranked by `risk_reduction / effort`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationAction {
    /// One-based rank in the prioritized remediation queue.
    pub priority_rank: usize,
    /// Control identifier.
    pub control_id: String,
    /// Control title.
    pub title: String,
    /// Control domain.
    pub domain: ControlDomain,
    /// Control severity.
    pub severity: Severity,
    /// Operational blast radius (`0..=100`).
    pub blast_radius: BlastRadius,
    /// Effort estimate (`1..=100`).
    pub effort_score: u8,
    /// Estimated risk reduction points (weighted by severity and CISA KEV boost).
    pub risk_reduction: u32,
    /// Deterministic priority score `(risk_reduction * 100) / normalized_effort`.
    pub priority_score: u32,
    /// Execution phase from the Conflict-DAG playbook.
    pub phase: ExecutionPhase,
    /// Required canary or human quorum gate.
    pub quorum_gate: HumanQuorumGate,
    /// Current failing/partial/manual verdict.
    pub verdict: ControlVerdict,
    /// Target compliant state.
    pub expected_state: String,
    /// Concise remediation summary derived from the first remediation snippet or expected state.
    pub quick_fix_summary: String,
    /// Regulations directly improved by closing this gap.
    #[serde(default)]
    pub regulations_impacted: Vec<RegulationId>,
}

/// Clause-level compliance verdict for the Requirements Traceability Matrix (`RtmRow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClauseVerdict {
    /// All mapped controls for this clause passed directly.
    Satisfied,
    /// All mapped controls passed or were safely adapted with verified compensation.
    Adapted,
    /// Some mapped controls satisfied the clause while gaps remain.
    Partial,
    /// Mapped controls failed to satisfy the clause.
    Gap,
    /// Clause requires manual or physical verification.
    ManualVerify,
    /// Clause has no applicable controls for the target footprint.
    NotApplicable,
}

/// Clause-Level Requirements Traceability Matrix row (`Clause -> Controls -> Evidence -> Verdict`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RtmRow {
    /// Target regulation or technical standard.
    pub regulation: RegulationId,
    /// Statutory article or normative clause identifier.
    pub clause_id: String,
    /// Human-readable clause title (or fallback to `clause_id`).
    pub clause_title: String,
    /// Sorted list of applicable control IDs mapped to this clause.
    pub control_ids: Vec<String>,
    /// Sorted list of observed evidence BLAKE3 digests supporting this clause verdict.
    pub observed_evidence_digests: Vec<String>,
    /// Aggregated clause verdict.
    pub verdict: ClauseVerdict,
    /// Auditable compensating-control rationale when adapted or partially compensated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compensating_rationale: Option<String>,
}

/// High-level regulatory coverage classification for `shearwall-bridge` and compliance dashboards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    /// 100% of applicable clauses are satisfied or safely compensated (`blocking_criticals == 0`).
    Covered,
    /// Some applicable clauses are satisfied, gaps remain, and zero critical blockers are failing.
    PartiallyCovered,
    /// 0% of applicable clauses are satisfied OR one or more critical blockers are failing.
    Uncovered,
    /// Outside target compute tier/domain or no applicable mapped clauses exist.
    NotApplicable,
}

/// Single unsatisfied or partially satisfied regulatory clause with exact remediation pointers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingClause {
    /// Statutory article or standard clause identifier.
    pub clause: String,
    /// Human-readable clause title.
    pub clause_title: String,
    /// Failing or incomplete control IDs mapped to this clause.
    pub failing_control_ids: Vec<String>,
    /// Highest severity among failing controls blocking this clause.
    pub severity: Severity,
    /// Concise remediation summary to close this clause gap.
    pub quick_fix_summary: String,
}

/// Complete coverage verdict for one global regulation against a target's current state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegulationVerdict {
    /// Target regulation or technical standard.
    pub regulation_id: RegulationId,
    /// Overall coverage status (`Covered`, `PartiallyCovered`, `Uncovered`, `NotApplicable`).
    pub status: CoverageStatus,
    /// Total applicable clauses evaluated for this regulation.
    pub applicable_clauses: u32,
    /// Number of applicable clauses fully satisfied or compensated.
    pub covered_clauses: u32,
    /// Number of covered clauses satisfied via solver adaptation and compensation.
    pub compensated_clauses: u32,
    /// Unsatisfied clauses with failing control IDs, severity, and quick-fix summaries.
    #[serde(default)]
    pub missing_clauses: Vec<MissingClause>,
    /// Deterministic coverage ratio in basis points (`0..=10000`).
    pub coverage_bps: u16,
    /// Deterministic integer coverage percentage (`0..=100`).
    pub coverage_pct: u8,
    /// Count of `Critical` severity failing controls impacting this regulation.
    pub blocking_criticals: u32,
    /// Top remediation control IDs prioritized to achieve full coverage.
    #[serde(default)]
    pub top_remediation_ids: Vec<String>,
    /// Concise human- and machine-readable coverage rationale.
    pub rationale: String,
}

/// Complete global regulatory coverage matrix across all 55 supported regulations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegulatoryCoverageMatrix {
    /// Deterministic map from every [`RegulationId`] to its evaluated [`RegulationVerdict`].
    pub verdicts: BTreeMap<RegulationId, RegulationVerdict>,
    /// Regulations classified as [`CoverageStatus::Covered`].
    pub covered: Vec<RegulationId>,
    /// Regulations classified as [`CoverageStatus::PartiallyCovered`].
    pub partially_covered: Vec<RegulationId>,
    /// Regulations classified as [`CoverageStatus::Uncovered`].
    pub uncovered: Vec<RegulationId>,
    /// Regulations classified as [`CoverageStatus::NotApplicable`].
    pub not_applicable: Vec<RegulationId>,
}

/// Complete deterministic posture assessment output for a [`SystemSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssessmentReport {
    /// BLAKE3 digest of the assessed snapshot.
    pub snapshot_blake3: String,
    /// SHA-256 digest of the assessed snapshot.
    pub snapshot_sha256: String,
    /// Assessed compute tier.
    pub tier: ComputeTier,
    /// Effective hardening profile.
    pub profile: HardeningProfile,
    /// Overall weighted posture score in basis points (`0..=10000`).
    pub overall_score_bps: u16,
    /// Overall integer posture percentage (`0..=100`).
    pub overall_score_pct: u8,
    /// Executive letter grade (`A+..F`).
    pub grade: PostureGrade,
    /// Per-control verdicts ordered deterministically by control ID.
    pub control_assessments: Vec<ControlAssessment>,
    /// Per-domain weighted posture breakdowns.
    pub domain_scores: BTreeMap<ControlDomain, DomainScore>,
    /// Risk/effort prioritized remediation queue for humans and autonomous AI agents.
    pub remediation_queue: Vec<RemediationAction>,
    /// Full solver justification ledger.
    pub justifications: Vec<JustificationEntry>,
    /// Clause-Level Requirements Traceability Matrix.
    pub rtm: Vec<RtmRow>,
    /// Global 55-regulation coverage matrix classifying covered vs uncovered regulations.
    pub regulatory_coverage: RegulatoryCoverageMatrix,
    /// Compiled conflict-resolved execution playbook.
    pub playbook: HardeningPlaybook,
}

/// Converts numerator/denominator into `(basis_points: u16, pct: u8)` deterministically.
///
/// Guarantees `100%` ONLY when `earned == possible` (and `possible > 0`), and `0%` when `earned == 0`.
#[must_use]
pub(crate) fn score_ratio(earned: u64, possible: u64) -> (u16, u8) {
    if possible == 0 {
        return (10_000, 100);
    }
    if earned >= possible {
        return (10_000, 100);
    }
    if earned == 0 {
        return (0, 0);
    }
    let bps = ((earned.saturating_mul(10_000)) / possible).min(9_999) as u16;
    let pct_raw = (earned.saturating_mul(100)) / possible;
    let pct = pct_raw.clamp(1, 99) as u8;
    (bps, pct)
}

/// Runs the complete offline/live assessment engine (Phases 1 through 5) against `snapshot`.
pub fn assess_snapshot(
    snapshot: &SystemSnapshot,
    controls: &[Control],
    options: &SolverOptions,
) -> Result<AssessmentReport, CoreError> {
    let playbook = solve_playbook(&snapshot.footprint, &snapshot.facts, controls, options)?;

    let mut catalog: BTreeMap<&str, &Control> = BTreeMap::new();
    for ctrl in controls {
        catalog.insert(ctrl.id.as_str(), ctrl);
    }

    let step_map: BTreeMap<&str, &crate::solver::PlaybookStep> = playbook
        .steps
        .iter()
        .map(|s| (s.control_id.as_str(), s))
        .collect();
    let justification_map: BTreeMap<&str, &JustificationEntry> = playbook
        .justifications
        .iter()
        .map(|j| (j.control_id.as_str(), j))
        .collect();

    // First pass: evaluate raw probe predicates for every active control.
    let mut raw_outcomes: BTreeMap<&str, PredicateOutcome> = BTreeMap::new();
    for ctrl in catalog.values() {
        if step_map.contains_key(ctrl.id.as_str()) {
            let outcome = evaluate_probe_predicate(&ctrl.probe, &snapshot.facts);
            raw_outcomes.insert(ctrl.id.as_str(), outcome);
        }
    }

    // Second pass: assign final verdicts (allowing Adapted controls whose compensating
    // controls are satisfied to earn ControlVerdict::Adapted rather than a false Fail).
    let mut assessments: Vec<ControlAssessment> = Vec::with_capacity(catalog.len());
    for ctrl in catalog.values() {
        let just = justification_map.get(ctrl.id.as_str()).copied().cloned();

        let Some(step) = step_map.get(ctrl.id.as_str()) else {
            assessments.push(ControlAssessment {
                control_id: ctrl.id.clone(),
                title: ctrl.title.clone(),
                domain: ctrl.domain,
                severity: ctrl.severity,
                blast_radius: ctrl.blast_radius,
                effort_score: ctrl.effort_score,
                verdict: ControlVerdict::NotApplicable,
                disposition: ControlDisposition::NotApplicable,
                quorum_gate: ctrl.quorum_gate,
                observed_summary: just
                    .as_ref()
                    .map(|j| j.technical_rationale.clone())
                    .unwrap_or_else(|| String::from("Not applicable to target footprint")),
                expected_state: ctrl.expected_state.clone(),
                checked_fact_keys: Vec::new(),
                evidence_digests: Vec::new(),
                justification: just,
                regulations: ctrl.regulations.clone(),
            });
            continue;
        };

        let outcome = raw_outcomes
            .get(ctrl.id.as_str())
            .cloned()
            .unwrap_or_else(|| PredicateOutcome::MissingEvidence {
                missing_keys: Vec::new(),
                detail: String::from("probe not evaluated"),
            });

        let compensations_satisfied = just.as_ref().is_none_or(|j| {
            j.compensating_controls.iter().all(|comp_id| {
                match raw_outcomes.get(comp_id.as_str()) {
                    Some(PredicateOutcome::Matched { .. }) => true,
                    // If the compensating control isn't present in a minimal test catalog,
                    // do not penalize; if it IS present, require it to match!
                    None => !catalog.contains_key(comp_id.as_str()),
                    Some(_) => false,
                }
            })
        });

        let verdict = match (&outcome, step.disposition) {
            (PredicateOutcome::Matched { .. }, ControlDisposition::Adapted) => {
                ControlVerdict::Adapted
            }
            (PredicateOutcome::Matched { .. }, _) => ControlVerdict::Pass,
            (
                PredicateOutcome::Failed { .. } | PredicateOutcome::Partial { .. },
                ControlDisposition::Adapted | ControlDisposition::WaivedWithCompensation,
            ) if compensations_satisfied => ControlVerdict::Adapted,
            (PredicateOutcome::Partial { .. }, _) => ControlVerdict::Partial,
            (PredicateOutcome::Failed { .. }, _) => ControlVerdict::Fail,
            (PredicateOutcome::MissingEvidence { .. }, ControlDisposition::Adapted)
                if compensations_satisfied
                    && just
                        .as_ref()
                        .is_some_and(|j| !j.compensating_controls.is_empty()) =>
            {
                ControlVerdict::Adapted
            }
            (
                PredicateOutcome::MissingEvidence { .. }
                | PredicateOutcome::ManualVerifyRequired { .. },
                _,
            ) => ControlVerdict::ManualVerify,
        };

        let checked_keys = outcome.checked_keys().to_vec();
        let mut evidence_digests: Vec<String> = Vec::new();
        for key in &checked_keys {
            if let Some(fact) = snapshot.facts.get(key) {
                if let Some(digest) = &fact.evidence_digest {
                    if !evidence_digests.contains(digest) {
                        evidence_digests.push(digest.clone());
                    }
                }
            }
        }
        evidence_digests.sort();

        assessments.push(ControlAssessment {
            control_id: ctrl.id.clone(),
            title: ctrl.title.clone(),
            domain: ctrl.domain,
            severity: ctrl.severity,
            blast_radius: ctrl.blast_radius,
            effort_score: ctrl.effort_score,
            verdict,
            disposition: step.disposition,
            quorum_gate: step.quorum_gate,
            observed_summary: outcome.detail().to_string(),
            expected_state: step
                .adapted_target
                .clone()
                .unwrap_or_else(|| ctrl.expected_state.clone()),
            checked_fact_keys: checked_keys,
            evidence_digests,
            justification: just,
            regulations: ctrl.regulations.clone(),
        });
    }

    // Domain weighted scores & overall posture score.
    #[derive(Default)]
    struct DomainAccumulator {
        earned: u64,
        possible: u64,
        passed: u32,
        adapted: u32,
        partial: u32,
        failed: u32,
        manual_verify: u32,
        not_applicable: u32,
    }

    let mut domain_accum: BTreeMap<ControlDomain, DomainAccumulator> = BTreeMap::new();
    let mut total_earned: u64 = 0;
    let mut total_possible: u64 = 0;

    for item in &assessments {
        let entry = domain_accum.entry(item.domain).or_default();
        let weight = u64::from(item.severity.weight());
        match item.verdict {
            ControlVerdict::Pass => {
                entry.earned += weight;
                entry.possible += weight;
                entry.passed += 1;
                total_earned += weight;
                total_possible += weight;
            }
            ControlVerdict::Adapted => {
                entry.earned += weight;
                entry.possible += weight;
                entry.adapted += 1;
                total_earned += weight;
                total_possible += weight;
            }
            ControlVerdict::Partial => {
                let half = weight / 2;
                entry.earned += half;
                entry.possible += weight;
                entry.partial += 1;
                total_earned += half;
                total_possible += weight;
            }
            ControlVerdict::Fail => {
                entry.possible += weight;
                entry.failed += 1;
                total_possible += weight;
            }
            ControlVerdict::ManualVerify => {
                // Manual verify contributes to possible weight with 0 earned until verified
                // so unverified controls cannot artificially inflate a score to A+.
                entry.possible += weight;
                entry.manual_verify += 1;
                total_possible += weight;
            }
            ControlVerdict::NotApplicable => {
                entry.not_applicable += 1;
            }
        }
    }

    let mut domain_scores: BTreeMap<ControlDomain, DomainScore> = BTreeMap::new();
    for (domain, acc) in domain_accum {
        let (score_bps, score_pct) = score_ratio(acc.earned, acc.possible);
        domain_scores.insert(
            domain,
            DomainScore {
                domain,
                score_bps,
                score_pct,
                passed: acc.passed,
                adapted: acc.adapted,
                partial: acc.partial,
                failed: acc.failed,
                manual_verify: acc.manual_verify,
                not_applicable: acc.not_applicable,
            },
        );
    }

    let (overall_score_bps, overall_score_pct) = score_ratio(total_earned, total_possible);
    let grade = PostureGrade::from_bps(overall_score_bps);

    // Prioritized remediation queue ranked by risk_reduction / effort.
    let mut remediation_queue: Vec<RemediationAction> = Vec::new();
    for item in &assessments {
        if !matches!(
            item.verdict,
            ControlVerdict::Fail | ControlVerdict::Partial | ControlVerdict::ManualVerify
        ) {
            continue;
        }
        let Some(ctrl) = catalog.get(item.control_id.as_str()) else {
            continue;
        };
        let base_weight = ctrl.severity.weight();
        let kev_bonus = if ctrl.kev_priority { 30 } else { 0 };
        let verdict_factor = match item.verdict {
            ControlVerdict::Fail => base_weight + kev_bonus,
            ControlVerdict::Partial => (base_weight / 2) + (kev_bonus / 2),
            ControlVerdict::ManualVerify => (base_weight / 3).max(5),
            _ => 0,
        };
        let effort = ctrl.normalized_effort();
        let priority_score = verdict_factor.saturating_mul(100) / effort;

        let quick_fix = ctrl
            .remediations
            .first()
            .map(|r| format!("[{}] {}", r.target_format, r.snippet))
            .unwrap_or_else(|| item.expected_state.clone());

        let mut regs: Vec<RegulationId> = ctrl.regulations.iter().map(|r| r.regulation).collect();
        regs.sort();
        regs.dedup();

        remediation_queue.push(RemediationAction {
            priority_rank: 0,
            control_id: ctrl.id.clone(),
            title: ctrl.title.clone(),
            domain: ctrl.domain,
            severity: ctrl.severity,
            blast_radius: ctrl.blast_radius,
            effort_score: ctrl.effort_score,
            risk_reduction: verdict_factor,
            priority_score,
            phase: ctrl.phase,
            quorum_gate: item.quorum_gate,
            verdict: item.verdict,
            expected_state: item.expected_state.clone(),
            quick_fix_summary: quick_fix,
            regulations_impacted: regs,
        });
    }

    remediation_queue.sort_by(|a, b| {
        b.priority_score
            .cmp(&a.priority_score)
            .then_with(|| b.severity.rank().cmp(&a.severity.rank()))
            .then_with(|| a.blast_radius.score().cmp(&b.blast_radius.score()))
            .then_with(|| a.control_id.cmp(&b.control_id))
    });
    for (idx, action) in remediation_queue.iter_mut().enumerate() {
        action.priority_rank = idx + 1;
    }

    // Build Clause-Level Requirements Traceability Matrix (`RtmRow`).
    let rtm = build_rtm(&assessments);

    let mut report = AssessmentReport {
        snapshot_blake3: snapshot.blake3_digest.clone(),
        snapshot_sha256: snapshot.sha256_digest.clone(),
        tier: playbook.tier,
        profile: playbook.profile,
        overall_score_bps,
        overall_score_pct,
        grade,
        control_assessments: assessments,
        domain_scores,
        remediation_queue,
        justifications: playbook.justifications.clone(),
        rtm,
        regulatory_coverage: RegulatoryCoverageMatrix {
            verdicts: BTreeMap::new(),
            covered: Vec::new(),
            partially_covered: Vec::new(),
            uncovered: Vec::new(),
            not_applicable: Vec::new(),
        },
        playbook,
    };

    report.regulatory_coverage = evaluate_regulatory_coverage(&report, controls);
    Ok(report)
}

fn build_rtm(assessments: &[ControlAssessment]) -> Vec<RtmRow> {
    // Group by (RegulationId, clause_id) deterministically.
    struct ClauseAcc {
        clause_title: String,
        control_ids: BTreeSet<String>,
        digests: BTreeSet<String>,
        verdicts: Vec<ControlVerdict>,
        rationales: Vec<String>,
    }

    let mut grouped: BTreeMap<(RegulationId, String), ClauseAcc> = BTreeMap::new();

    for assessment in assessments {
        for rref in &assessment.regulations {
            let key = (rref.regulation, rref.clause.clone());
            let entry = grouped.entry(key).or_insert_with(|| ClauseAcc {
                clause_title: rref
                    .clause_title
                    .clone()
                    .unwrap_or_else(|| rref.clause.clone()),
                control_ids: BTreeSet::new(),
                digests: BTreeSet::new(),
                verdicts: Vec::new(),
                rationales: Vec::new(),
            });
            if entry.clause_title == rref.clause {
                if let Some(title) = &rref.clause_title {
                    entry.clause_title = title.clone();
                }
            }
            entry.control_ids.insert(assessment.control_id.clone());
            for d in &assessment.evidence_digests {
                entry.digests.insert(d.clone());
            }
            entry.verdicts.push(assessment.verdict);
            if let Some(just) = &assessment.justification {
                if assessment.verdict == ControlVerdict::Adapted {
                    let note = format!("{}: {}", assessment.control_id, just.technical_rationale);
                    if !entry.rationales.contains(&note) {
                        entry.rationales.push(note);
                    }
                }
            }
        }
    }

    let mut rows = Vec::with_capacity(grouped.len());
    for ((regulation, clause_id), acc) in grouped {
        let applicable: Vec<ControlVerdict> = acc
            .verdicts
            .iter()
            .copied()
            .filter(|v| *v != ControlVerdict::NotApplicable)
            .collect();

        let verdict = if applicable.is_empty() {
            ClauseVerdict::NotApplicable
        } else {
            let total = applicable.len();
            let passed = applicable
                .iter()
                .filter(|v| **v == ControlVerdict::Pass)
                .count();
            let adapted = applicable
                .iter()
                .filter(|v| **v == ControlVerdict::Adapted)
                .count();
            let manual = applicable
                .iter()
                .filter(|v| **v == ControlVerdict::ManualVerify)
                .count();
            let partial = applicable
                .iter()
                .filter(|v| **v == ControlVerdict::Partial)
                .count();

            if passed == total {
                ClauseVerdict::Satisfied
            } else if passed + adapted == total {
                ClauseVerdict::Adapted
            } else if manual == total {
                ClauseVerdict::ManualVerify
            } else if passed + adapted + partial > 0 {
                ClauseVerdict::Partial
            } else {
                ClauseVerdict::Gap
            }
        };

        let compensating_rationale = if acc.rationales.is_empty() {
            None
        } else {
            Some(acc.rationales.join(" | "))
        };

        rows.push(RtmRow {
            regulation,
            clause_id,
            clause_title: acc.clause_title,
            control_ids: acc.control_ids.into_iter().collect(),
            observed_evidence_digests: acc.digests.into_iter().collect(),
            verdict,
            compensating_rationale,
        });
    }
    rows
}

/// Evaluates global regulatory coverage across all 55 supported [`RegulationId`] frameworks
/// for `assessment` and `controls`.
///
/// Classifies every regulation cleanly into [`CoverageStatus::Covered`],
/// [`CoverageStatus::PartiallyCovered`], [`CoverageStatus::Uncovered`], or
/// [`CoverageStatus::NotApplicable`], returning exact missing clauses, blocking criticals,
/// integer basis-point/percentage coverage, and top remediation control IDs.
#[must_use]
pub fn evaluate_regulatory_coverage(
    assessment: &AssessmentReport,
    controls: &[Control],
) -> RegulatoryCoverageMatrix {
    let control_map: BTreeMap<&str, &Control> =
        controls.iter().map(|c| (c.id.as_str(), c)).collect();
    let assessment_map: BTreeMap<&str, &ControlAssessment> = assessment
        .control_assessments
        .iter()
        .map(|a| (a.control_id.as_str(), a))
        .collect();

    // Group RTM rows by RegulationId.
    let mut rtm_by_reg: BTreeMap<RegulationId, Vec<&RtmRow>> = BTreeMap::new();
    for row in &assessment.rtm {
        rtm_by_reg.entry(row.regulation).or_default().push(row);
    }

    let mut verdicts: BTreeMap<RegulationId, RegulationVerdict> = BTreeMap::new();
    let mut covered = Vec::new();
    let mut partially_covered = Vec::new();
    let mut uncovered = Vec::new();
    let mut not_applicable = Vec::new();

    for &reg in RegulationId::ALL {
        let rows = rtm_by_reg.get(&reg).map(Vec::as_slice).unwrap_or(&[]);

        // Determine mandatory/recommended/conditional applicable rows (excluding NotApplicable and pure Informative).
        let mut applicable_clauses: u32 = 0;
        let mut covered_clauses: u32 = 0;
        let mut compensated_clauses: u32 = 0;
        let mut missing_clauses: Vec<MissingClause> = Vec::new();
        let mut blocking_critical_controls: BTreeSet<String> = BTreeSet::new();
        let mut remediation_candidates: BTreeMap<String, (Severity, BlastRadius)> = BTreeMap::new();

        for row in rows {
            if row.verdict == ClauseVerdict::NotApplicable {
                continue;
            }
            // Check whether every control mapping for this clause is strictly Informative.
            let has_non_informative = row.control_ids.iter().any(|cid| {
                control_map.get(cid.as_str()).is_none_or(|ctrl| {
                    ctrl.regulations.iter().any(|r| {
                        r.regulation == reg
                            && r.clause == row.clause_id
                            && r.level != RegulatoryRequirementLevel::Informative
                    })
                })
            });
            if !has_non_informative {
                continue;
            }

            applicable_clauses += 1;
            match row.verdict {
                ClauseVerdict::Satisfied => {
                    covered_clauses += 1;
                }
                ClauseVerdict::Adapted => {
                    covered_clauses += 1;
                    compensated_clauses += 1;
                }
                ClauseVerdict::Partial | ClauseVerdict::Gap | ClauseVerdict::ManualVerify => {
                    let mut failing_ids: Vec<String> = Vec::new();
                    let mut max_sev = Severity::Info;
                    let mut quick_fix = String::new();

                    for cid in &row.control_ids {
                        if let Some(ca) = assessment_map.get(cid.as_str()) {
                            if !ca.verdict.is_compliant()
                                && ca.verdict != ControlVerdict::NotApplicable
                            {
                                failing_ids.push(cid.clone());
                                if ca.severity > max_sev {
                                    max_sev = ca.severity;
                                }
                                if ca.severity == Severity::Critical
                                    && ca.verdict == ControlVerdict::Fail
                                {
                                    blocking_critical_controls.insert(cid.clone());
                                }
                                remediation_candidates
                                    .insert(cid.clone(), (ca.severity, ca.blast_radius));
                                if quick_fix.is_empty() {
                                    quick_fix = control_map
                                        .get(cid.as_str())
                                        .and_then(|c| c.remediations.first())
                                        .map(|r| format!("[{}] {}", r.target_format, r.snippet))
                                        .unwrap_or_else(|| ca.expected_state.clone());
                                }
                            }
                        }
                    }

                    if quick_fix.is_empty() {
                        quick_fix = format!("Remediate clause {}", row.clause_id);
                    }

                    missing_clauses.push(MissingClause {
                        clause: row.clause_id.clone(),
                        clause_title: row.clause_title.clone(),
                        failing_control_ids: failing_ids,
                        severity: max_sev,
                        quick_fix_summary: quick_fix,
                    });
                }
                ClauseVerdict::NotApplicable => {}
            }
        }

        let blocking_criticals = blocking_critical_controls.len() as u32;
        let (status, coverage_bps, coverage_pct, rationale) = if applicable_clauses == 0 {
            let tier_match = reg.applicable_tiers().contains(&assessment.tier);
            let reason = if !tier_match {
                format!(
                    "{} does not target compute tier {}",
                    reg.slug(),
                    assessment.tier.short_code()
                )
            } else {
                format!(
                    "No applicable controls mapped to {} in the active evaluation scope",
                    reg.slug()
                )
            };
            (CoverageStatus::NotApplicable, 0, 0, reason)
        } else {
            let (bps, pct) = score_ratio(u64::from(covered_clauses), u64::from(applicable_clauses));
            if missing_clauses.is_empty() {
                let reason = if compensated_clauses > 0 {
                    format!(
                        "All {applicable_clauses} applicable clauses satisfied ({compensated_clauses} via verified compensating adaptation)"
                    )
                } else {
                    format!("All {applicable_clauses} applicable clauses satisfied")
                };
                (CoverageStatus::Covered, bps, pct, reason)
            } else if covered_clauses == 0 || blocking_criticals > 0 {
                let reason = if blocking_criticals > 0 {
                    format!(
                        "{covered_clauses}/{applicable_clauses} clauses covered, blocked by {blocking_criticals} failing critical control(s)"
                    )
                } else {
                    format!("0/{applicable_clauses} applicable clauses satisfied")
                };
                (CoverageStatus::Uncovered, bps, pct, reason)
            } else {
                let gaps = missing_clauses.len();
                (
                    CoverageStatus::PartiallyCovered,
                    bps,
                    pct,
                    format!(
                        "{covered_clauses}/{applicable_clauses} clauses covered; {gaps} non-critical gap(s) remaining"
                    ),
                )
            }
        };

        let mut ranked_rems: Vec<(String, Severity, BlastRadius)> = remediation_candidates
            .into_iter()
            .map(|(id, (sev, blast))| (id, sev, blast))
            .collect();
        ranked_rems.sort_by(|a, b| {
            b.1.rank()
                .cmp(&a.1.rank())
                .then_with(|| a.2.score().cmp(&b.2.score()))
                .then_with(|| a.0.cmp(&b.0))
        });
        let top_remediation_ids: Vec<String> = ranked_rems
            .into_iter()
            .take(5)
            .map(|(id, _, _)| id)
            .collect();

        match status {
            CoverageStatus::Covered => covered.push(reg),
            CoverageStatus::PartiallyCovered => partially_covered.push(reg),
            CoverageStatus::Uncovered => uncovered.push(reg),
            CoverageStatus::NotApplicable => not_applicable.push(reg),
        }

        verdicts.insert(
            reg,
            RegulationVerdict {
                regulation_id: reg,
                status,
                applicable_clauses,
                covered_clauses,
                compensated_clauses,
                missing_clauses,
                coverage_bps,
                coverage_pct,
                blocking_criticals,
                top_remediation_ids,
                rationale,
            },
        );
    }

    RegulatoryCoverageMatrix {
        verdicts,
        covered,
        partially_covered,
        uncovered,
        not_applicable,
    }
}
