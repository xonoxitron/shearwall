//! `#![no_std]` + `alloc` Exploit-Chain Kill Graph & Exact Minimum Control Cut Solver.
//!
//! Maps a target's failing and unverified controls onto real-world multi-step exploit chains
//! (`knowledge/attack_chains.toml`), computes end-to-end reachability, and solves the exact
//! weighted hitting-set problem via unit-clause reduction, dominance pruning, and admissible
//! lower-bound branch-and-bound to find the smallest, lowest-blast-radius, highest-ROI set
//! of controls that severs reachable compromise paths.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::assessment::{AssessmentReport, ControlVerdict};
use crate::control::Control;
use crate::taxonomy::{BlastRadius, BlastRadiusLevel, ComputeTier, Severity};

/// Maximum branch-and-bound nodes explored before falling back to the greedy upper bound.
const MAX_BRANCH_AND_BOUND_NODES: usize = 100_000;

/// Basis-point boost applied when a chain's CVE matches an offline BORESIGHT KEV feed.
const BORESIGHT_KEV_BOOST_BPS: u32 = 1_500;

/// Logical condition determining whether a single stage of a multi-step exploit chain is open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum StageCondition {
    /// Stage is exploitable if ANY listed applicable control is unmitigated.
    AnyUnmitigated {
        /// Control IDs whose failure/unverified status opens this attack hop.
        controls: Vec<String>,
    },
    /// Stage is exploitable ONLY if ALL listed applicable controls are unmitigated (defense-in-depth).
    AllUnmitigated {
        /// Control IDs that must all be unmitigated for this hop to remain open.
        controls: Vec<String>,
    },
}

/// One concrete adversarial hop inside a multi-step exploit chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackStage {
    /// Stable stage identifier (e.g. `"S1"`, `"S2"`).
    pub stage_id: String,
    /// Monotonic 1-based stage order along the kill chain.
    pub order: u8,
    /// Concise human-readable stage title.
    pub title: String,
    /// MITRE ATT&CK / EMB3D / ATLAS technique identifier (e.g. `"T1611"`, `"AML.T0051.001"`).
    pub technique_id: String,
    /// Concrete exploit primitive, CVE, or research technique enabling this hop.
    pub exploit_primitive: String,
    /// Condition on SHEARWALL control verdicts keeping this hop open.
    pub open_if: StageCondition,
    /// Candidate control IDs whose remediation can sever this stage.
    pub cut_controls: Vec<String>,
}

/// Real-world multi-step exploit chain specification compiled into `shearwall-kb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackChainSpec {
    /// Globally unique chain identifier (e.g. `"ATK-T3-01"`).
    pub id: String,
    /// Human-readable kill-chain name.
    pub name: String,
    /// Concise technical summary of the end-to-end attack path.
    pub summary: String,
    /// Compute tiers where this exploit chain applies.
    pub applicable_tiers: Vec<ComputeTier>,
    /// Impact severity of full chain exploitation.
    pub severity: Severity,
    /// Deterministic impact weight in basis points (`1000..=10000`).
    pub risk_bps: u32,
    /// Whether this chain involves a CISA KEV actively exploited vulnerability.
    pub cisa_kev: bool,
    /// Primary CVE identifiers referenced by this exploit chain.
    #[serde(default)]
    pub cve_refs: Vec<String>,
    /// Ordered multi-step stages forming the kill chain.
    pub stages: Vec<AttackStage>,
    /// Ultimate impact when all stages are open.
    pub terminal_impact: String,
}

/// Evaluated status of one stage against an [`AssessmentReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluatedStage {
    /// Stage identifier.
    pub stage_id: String,
    /// Stage order (`1..=N`).
    pub order: u8,
    /// Stage title.
    pub title: String,
    /// ATT&CK / EMB3D / ATLAS technique identifier.
    pub technique_id: String,
    /// Exploit primitive description.
    pub exploit_primitive: String,
    /// Whether this stage is currently open (exploitable).
    pub open: bool,
    /// Unmitigated controls keeping this stage open.
    pub unmitigated_controls: Vec<String>,
    /// Compliant controls actively blocking this stage.
    pub mitigating_controls: Vec<String>,
    /// Single-control cuts that close this stage if remediated.
    pub single_control_cuts: Vec<String>,
}

/// Evaluated reachability of a single exploit chain against a target [`AssessmentReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluatedChain {
    /// Chain identifier.
    pub chain_id: String,
    /// Human-readable kill-chain name.
    pub name: String,
    /// Concise summary.
    pub summary: String,
    /// Severity level.
    pub severity: Severity,
    /// Effective risk basis points (including any KEV boost).
    pub risk_bps: u32,
    /// Whether CISA KEV priority applies.
    pub cisa_kev: bool,
    /// Referenced CVE identifiers.
    #[serde(default)]
    pub cve_refs: Vec<String>,
    /// `true` iff EVERY stage in this chain is currently open (end-to-end exploitable).
    pub reachable: bool,
    /// Stage-by-stage evaluation details.
    pub stages: Vec<EvaluatedStage>,
    /// IDs of stages currently open.
    pub open_stages: Vec<String>,
    /// Controls already passing/adapted that block one or more stages.
    pub blocked_by_controls: Vec<String>,
    /// Candidate single controls that, if fixed, sever this chain.
    pub candidate_cuts: Vec<String>,
    /// Terminal impact description.
    pub terminal_impact: String,
}

/// One ranked remediation step inside a [`MinCutSolution`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinCutAction {
    /// 1-based execution rank in marginal ROI order.
    pub rank: usize,
    /// Control identifier.
    pub control_id: String,
    /// Control title.
    pub title: String,
    /// Operational severity.
    pub severity: Severity,
    /// Operational blast radius (`0..=100`).
    pub blast_radius: BlastRadius,
    /// Effort score (`1..=100`).
    pub effort_score: u8,
    /// Reachable chains severed exclusively by this control (not yet severed by earlier ranks).
    pub chains_severed_incrementally: Vec<String>,
    /// All reachable chains that this control can sever.
    pub all_chains_severed: Vec<String>,
    /// Incremental risk basis points eliminated at this step.
    pub risk_reduction_bps: u32,
    /// Reachable chains remaining after applying ranks `1..=rank`.
    pub cumulative_chains_remaining: usize,
    /// Residual risk basis points remaining after applying ranks `1..=rank`.
    pub cumulative_residual_risk_bps: u32,
    /// Regulations advanced by remediating this control.
    pub regulations_advanced: Vec<String>,
}

/// One point along the `Step 0 -> Step K` marginal risk-collapse curve.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepwiseRoiPoint {
    /// Number of cut controls applied (`0` = current baseline).
    pub step: usize,
    /// Control applied at this step (`None` for step `0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_control_id: Option<String>,
    /// Remaining reachable exploit chains.
    pub reachable_chains: usize,
    /// Remaining cumulative risk in basis points.
    pub residual_risk_bps: u32,
    /// Percentage of initial reachable risk eliminated (`0..=100`).
    pub risk_eliminated_pct: u8,
}

/// Exact (or bounded-fallback) Minimum Control Cut solution over reachable chains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinCutSolution {
    /// `"exact_branch_and_bound"` or `"deterministic_greedy_fallback"`.
    pub solver_mode: String,
    /// Ranked controls comprising the minimum cut.
    pub selected_controls: Vec<MinCutAction>,
    /// Number of reachable chains severed by `selected_controls`.
    pub chains_severed: usize,
    /// Total reachable chains prior to applying the cut.
    pub chains_total_reachable: usize,
    /// Residual risk basis points across any unsevered reachable chains.
    pub residual_risk_bps: u32,
    /// Total risk basis points eliminated by `selected_controls`.
    pub eliminated_risk_bps: u32,
    /// Cumulative operational blast-radius penalty of `selected_controls`.
    pub total_blast_penalty: u32,
    /// Cumulative effort penalty of `selected_controls`.
    pub total_effort_penalty: u32,
    /// Distinct regulatory clauses advanced by `selected_controls`.
    pub regulatory_clauses_unlocked: usize,
    /// Stepwise risk-collapse curve from baseline (`step = 0`) through full cut.
    pub stepwise_roi_curve: Vec<StepwiseRoiPoint>,
}

/// Options governing [`simulate_attack_paths`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackSimOptions {
    /// When `true` (default), `ManualVerify` controls count as unmitigated (fail-closed).
    /// When `false` (`--confirmed-only`), only `Fail` and `Partial` count as unmitigated.
    pub strict_unverified: bool,
    /// Optional maximum permitted operational blast radius for candidate cut controls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_blast_radius: Option<BlastRadius>,
    /// Optional hard ceiling on the number of controls recommended in the cut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cut_budget: Option<usize>,
    /// Optional set of uppercase CVE IDs imported offline from BORESIGHT KEV feeds.
    #[serde(default)]
    pub boresight_kev_cves: BTreeSet<String>,
}

impl Default for AttackSimOptions {
    fn default() -> Self {
        Self {
            strict_unverified: true,
            max_blast_radius: None,
            cut_budget: None,
            boresight_kev_cves: BTreeSet::new(),
        }
    }
}

/// Complete deterministic Exploit-Chain Kill Graph simulation report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackSimReport {
    /// Schema identifier (`"shearwall.attack-sim/v1"`).
    pub schema_version: String,
    /// Target compute tier.
    pub tier: ComputeTier,
    /// Snapshot BLAKE3 digest.
    pub snapshot_blake3: String,
    /// Whether `ManualVerify` counted as open during simulation.
    pub strict_unverified: bool,
    /// Total applicable exploit chains evaluated for this compute tier.
    pub applicable_chains: usize,
    /// Count of chains currently reachable end-to-end.
    pub reachable_chains_count: usize,
    /// Count of reachable chains with `Critical` severity.
    pub reachable_critical_count: usize,
    /// Count of reachable chains with `High` severity.
    pub reachable_high_count: usize,
    /// Count of reachable CISA KEV chains.
    pub reachable_kev_count: usize,
    /// Total cumulative risk basis points across all currently reachable chains.
    pub total_reachable_risk_bps: u32,
    /// Highest severity among currently reachable chains (`None` if zero reachable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highest_reachable_severity: Option<Severity>,
    /// All applicable evaluated chains sorted deterministically by `(reachable desc, risk_bps desc, id)`.
    pub chains: Vec<EvaluatedChain>,
    /// Optimal minimum control cut severing reachable chains.
    pub min_cut: MinCutSolution,
}

/// Structured target verification export consumed by Pillar 8 (`METAMORPH`) to prove or refute
/// active exploit-chain reachability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetamorphTargetExport {
    /// Export schema identifier (`"shearwall.metamorph-targets/v1"`).
    pub schema_version: String,
    /// Source snapshot BLAKE3 digest.
    pub snapshot_blake3: String,
    /// Source target compute tier.
    pub tier: ComputeTier,
    /// Active reachable chains handed off for authorized PoV confirmation.
    pub targets: Vec<MetamorphChainTarget>,
}

/// Single reachable chain target handed off to `METAMORPH`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetamorphChainTarget {
    /// Exploit chain ID (e.g. `"ATK-T3-01"`).
    pub chain_id: String,
    /// Human-readable chain name.
    pub name: String,
    /// Severity classification.
    pub severity: Severity,
    /// Risk basis points.
    pub risk_bps: u32,
    /// Whether CISA KEV applies.
    pub cisa_kev: bool,
    /// Relevant CVEs.
    pub cve_refs: Vec<String>,
    /// Unmitigated SHEARWALL control IDs opening this chain.
    pub failing_controls: Vec<String>,
    /// MITRE ATT&CK / EMB3D / ATLAS techniques along the open path.
    pub technique_ids: Vec<String>,
    /// Recommended minimum-cut control IDs expected to sever this chain.
    pub candidate_cuts: Vec<String>,
    /// Terminal impact statement.
    pub terminal_impact: String,
}

/// Simulates real-world multi-step exploit-chain reachability against `report` and computes the
/// exact minimum control cut severing active chains.
#[must_use]
pub fn simulate_attack_paths(
    report: &AssessmentReport,
    controls: &[Control],
    chains: &[AttackChainSpec],
    opts: &AttackSimOptions,
) -> AttackSimReport {
    let verdict_map: BTreeMap<&str, ControlVerdict> = report
        .control_assessments
        .iter()
        .map(|a| (a.control_id.as_str(), a.verdict))
        .collect();
    let control_map: BTreeMap<&str, &Control> =
        controls.iter().map(|c| (c.id.as_str(), c)).collect();

    let mut evaluated: Vec<EvaluatedChain> = Vec::new();
    for spec in chains {
        if !spec.applicable_tiers.contains(&report.tier) {
            continue;
        }
        evaluated.push(evaluate_chain(spec, &verdict_map, opts));
    }

    evaluated.sort_by(|a, b| {
        b.reachable
            .cmp(&a.reachable)
            .then_with(|| b.risk_bps.cmp(&a.risk_bps))
            .then_with(|| b.severity.rank().cmp(&a.severity.rank()))
            .then_with(|| a.chain_id.cmp(&b.chain_id))
    });

    let reachable_chains: Vec<&EvaluatedChain> = evaluated.iter().filter(|c| c.reachable).collect();
    let reachable_chains_count = reachable_chains.len();
    let reachable_critical_count = reachable_chains
        .iter()
        .filter(|c| c.severity == Severity::Critical)
        .count();
    let reachable_high_count = reachable_chains
        .iter()
        .filter(|c| c.severity == Severity::High)
        .count();
    let reachable_kev_count = reachable_chains.iter().filter(|c| c.cisa_kev).count();
    let total_reachable_risk_bps: u32 = reachable_chains
        .iter()
        .fold(0u32, |acc, c| acc.saturating_add(c.risk_bps));
    let highest_reachable_severity = reachable_chains
        .iter()
        .map(|c| c.severity)
        .max_by_key(|s| s.rank());

    let min_cut = solve_minimum_control_cut(&reachable_chains, &control_map, opts);

    AttackSimReport {
        schema_version: String::from("shearwall.attack-sim/v1"),
        tier: report.tier,
        snapshot_blake3: report.snapshot_blake3.clone(),
        strict_unverified: opts.strict_unverified,
        applicable_chains: evaluated.len(),
        reachable_chains_count,
        reachable_critical_count,
        reachable_high_count,
        reachable_kev_count,
        total_reachable_risk_bps,
        highest_reachable_severity,
        chains: evaluated,
        min_cut,
    }
}

/// Builds a structured `METAMORPH` verification handoff document from an [`AttackSimReport`].
#[must_use]
pub fn build_metamorph_targets(sim: &AttackSimReport) -> MetamorphTargetExport {
    let mut targets = Vec::new();
    for ch in &sim.chains {
        if !ch.reachable {
            continue;
        }
        let mut failing_set: BTreeSet<String> = BTreeSet::new();
        let mut techniques: Vec<String> = Vec::new();
        for st in &ch.stages {
            if st.open {
                for cid in &st.unmitigated_controls {
                    failing_set.insert(cid.clone());
                }
                if !techniques.contains(&st.technique_id) {
                    techniques.push(st.technique_id.clone());
                }
            }
        }
        targets.push(MetamorphChainTarget {
            chain_id: ch.chain_id.clone(),
            name: ch.name.clone(),
            severity: ch.severity,
            risk_bps: ch.risk_bps,
            cisa_kev: ch.cisa_kev,
            cve_refs: ch.cve_refs.clone(),
            failing_controls: failing_set.into_iter().collect(),
            technique_ids: techniques,
            candidate_cuts: ch.candidate_cuts.clone(),
            terminal_impact: ch.terminal_impact.clone(),
        });
    }

    MetamorphTargetExport {
        schema_version: String::from("shearwall.metamorph-targets/v1"),
        snapshot_blake3: sim.snapshot_blake3.clone(),
        tier: sim.tier,
        targets,
    }
}

fn is_control_unmitigated(verdict: Option<ControlVerdict>, strict_unverified: bool) -> bool {
    match verdict {
        Some(ControlVerdict::Fail | ControlVerdict::Partial) => true,
        Some(ControlVerdict::ManualVerify) => strict_unverified,
        Some(ControlVerdict::Pass | ControlVerdict::Adapted | ControlVerdict::NotApplicable) => {
            false
        }
        None => false,
    }
}

fn evaluate_chain(
    spec: &AttackChainSpec,
    verdicts: &BTreeMap<&str, ControlVerdict>,
    opts: &AttackSimOptions,
) -> EvaluatedChain {
    let mut stages_sorted = spec.stages.clone();
    stages_sorted.sort_by_key(|s| s.order);

    let mut evaluated_stages = Vec::with_capacity(stages_sorted.len());
    let mut open_stages = Vec::new();
    let mut blocked_by: BTreeSet<String> = BTreeSet::new();
    let mut candidate_cuts: BTreeSet<String> = BTreeSet::new();
    let mut all_stages_open = !stages_sorted.is_empty();

    for st in &stages_sorted {
        let (open, unmitigated, mitigating, stage_single_cuts) =
            evaluate_stage(st, verdicts, opts.strict_unverified);

        if open {
            open_stages.push(st.stage_id.clone());
            for cid in &stage_single_cuts {
                candidate_cuts.insert(cid.clone());
            }
        } else {
            all_stages_open = false;
            for cid in &mitigating {
                blocked_by.insert(cid.clone());
            }
        }

        evaluated_stages.push(EvaluatedStage {
            stage_id: st.stage_id.clone(),
            order: st.order,
            title: st.title.clone(),
            technique_id: st.technique_id.clone(),
            exploit_primitive: st.exploit_primitive.clone(),
            open,
            unmitigated_controls: unmitigated,
            mitigating_controls: mitigating,
            single_control_cuts: stage_single_cuts,
        });
    }

    let boresight_kev_hit = !opts.boresight_kev_cves.is_empty()
        && spec
            .cve_refs
            .iter()
            .any(|cve| opts.boresight_kev_cves.contains(&cve.to_ascii_uppercase()));
    let cisa_kev = spec.cisa_kev || boresight_kev_hit;
    let effective_risk_bps = if boresight_kev_hit && !spec.cisa_kev {
        spec.risk_bps
            .saturating_add(BORESIGHT_KEV_BOOST_BPS)
            .min(10_000)
    } else {
        spec.risk_bps.min(10_000)
    };

    EvaluatedChain {
        chain_id: spec.id.clone(),
        name: spec.name.clone(),
        summary: spec.summary.clone(),
        severity: spec.severity,
        risk_bps: effective_risk_bps,
        cisa_kev,
        cve_refs: spec.cve_refs.clone(),
        reachable: all_stages_open,
        stages: evaluated_stages,
        open_stages,
        blocked_by_controls: blocked_by.into_iter().collect(),
        candidate_cuts: if all_stages_open {
            candidate_cuts.into_iter().collect()
        } else {
            Vec::new()
        },
        terminal_impact: spec.terminal_impact.clone(),
    }
}

fn evaluate_stage(
    stage: &AttackStage,
    verdicts: &BTreeMap<&str, ControlVerdict>,
    strict_unverified: bool,
) -> (bool, Vec<String>, Vec<String>, Vec<String>) {
    let mut unmitigated = Vec::new();
    let mut mitigating = Vec::new();

    let controls_list = match &stage.open_if {
        StageCondition::AnyUnmitigated { controls }
        | StageCondition::AllUnmitigated { controls } => controls,
    };

    let mut applicable_count = 0usize;
    for cid in controls_list {
        let verdict = verdicts.get(cid.as_str()).copied();
        if matches!(verdict, Some(ControlVerdict::NotApplicable) | None) {
            continue;
        }
        applicable_count += 1;
        if is_control_unmitigated(verdict, strict_unverified) {
            unmitigated.push(cid.clone());
        } else {
            mitigating.push(cid.clone());
        }
    }

    if applicable_count == 0 {
        // Stage references only non-applicable controls: not exploitable on this footprint.
        return (false, unmitigated, mitigating, Vec::new());
    }

    let open = match &stage.open_if {
        StageCondition::AnyUnmitigated { .. } => !unmitigated.is_empty(),
        StageCondition::AllUnmitigated { .. } => mitigating.is_empty() && !unmitigated.is_empty(),
    };

    let mut single_cuts: BTreeSet<String> = BTreeSet::new();
    if open {
        match &stage.open_if {
            StageCondition::AllUnmitigated { .. } => {
                // Fixing ANY single unmitigated control in an AllUnmitigated stage closes it!
                for cid in &unmitigated {
                    single_cuts.insert(cid.clone());
                }
            }
            StageCondition::AnyUnmitigated { .. } => {
                // If only 1 control is unmitigated, fixing it closes this stage immediately.
                // If multiple are unmitigated, also offer explicit cut_controls that are unmitigated.
                if unmitigated.len() == 1 {
                    single_cuts.insert(unmitigated[0].clone());
                } else {
                    for cid in &stage.cut_controls {
                        if unmitigated.contains(cid) {
                            single_cuts.insert(cid.clone());
                        }
                    }
                    if single_cuts.is_empty() {
                        for cid in &unmitigated {
                            single_cuts.insert(cid.clone());
                        }
                    }
                }
            }
        }
    }

    (
        open,
        unmitigated,
        mitigating,
        single_cuts.into_iter().collect(),
    )
}

#[derive(Debug, Clone)]
struct CandidateInfo {
    id: String,
    blast_penalty: u32,
    effort_penalty: u32,
    reg_clauses: usize,
    /// Indices into `reachable_chains` covered by this control.
    covers_chains: Vec<usize>,
    risk_covered_bps: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CutCost {
    uncovered_risk_bps: u32,
    cut_cardinality: usize,
    blast_penalty: u32,
    effort_penalty: u32,
    neg_reg_clauses: isize,
}

fn blast_penalty_weight(blast: BlastRadius) -> u32 {
    match blast.level() {
        BlastRadiusLevel::Minimal => 1,
        BlastRadiusLevel::Low => 3,
        BlastRadiusLevel::Moderate => 10,
        BlastRadiusLevel::High => 30,
        BlastRadiusLevel::Extreme => 100,
    }
}

fn effort_penalty_weight(effort_score: u8) -> u32 {
    match effort_score {
        0..=25 => 1,
        26..=55 => 4,
        _ => 12,
    }
}

fn solve_minimum_control_cut(
    reachable_chains: &[&EvaluatedChain],
    control_map: &BTreeMap<&str, &Control>,
    opts: &AttackSimOptions,
) -> MinCutSolution {
    let total_reachable = reachable_chains.len();
    let total_risk: u32 = reachable_chains
        .iter()
        .fold(0u32, |acc, c| acc.saturating_add(c.risk_bps));

    if total_reachable == 0 {
        return MinCutSolution {
            solver_mode: String::from("exact_branch_and_bound"),
            selected_controls: Vec::new(),
            chains_severed: 0,
            chains_total_reachable: 0,
            residual_risk_bps: 0,
            eliminated_risk_bps: 0,
            total_blast_penalty: 0,
            total_effort_penalty: 0,
            regulatory_clauses_unlocked: 0,
            stepwise_roi_curve: vec![StepwiseRoiPoint {
                step: 0,
                applied_control_id: None,
                reachable_chains: 0,
                residual_risk_bps: 0,
                risk_eliminated_pct: 100,
            }],
        };
    }

    // Collect feasible candidate controls respecting optional --max-blast-radius.
    let mut cand_map: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (chain_idx, ch) in reachable_chains.iter().enumerate() {
        for cid in &ch.candidate_cuts {
            if let Some(max_blast) = opts.max_blast_radius {
                if let Some(ctrl) = control_map.get(cid.as_str()) {
                    if ctrl.blast_radius > max_blast {
                        continue;
                    }
                }
            }
            cand_map.entry(cid.clone()).or_default().push(chain_idx);
        }
    }

    let mut candidates: Vec<CandidateInfo> = cand_map
        .into_iter()
        .map(|(id, mut covers)| {
            covers.sort_unstable();
            covers.dedup();
            let ctrl = control_map.get(id.as_str()).copied();
            let blast_penalty = ctrl
                .map(|c| blast_penalty_weight(c.blast_radius))
                .unwrap_or(10);
            let effort_penalty = ctrl
                .map(|c| effort_penalty_weight(c.effort_score))
                .unwrap_or(4);
            let reg_clauses = ctrl.map(|c| c.regulations.len()).unwrap_or(0);
            let risk_covered_bps = covers.iter().fold(0u32, |acc, &ci| {
                acc.saturating_add(reachable_chains[ci].risk_bps)
            });
            CandidateInfo {
                id,
                blast_penalty,
                effort_penalty,
                reg_clauses,
                covers_chains: covers,
                risk_covered_bps,
            }
        })
        .collect();

    // Deterministic candidate ordering: highest risk covered, highest degree, lowest blast, id.
    candidates.sort_by(|a, b| {
        b.risk_covered_bps
            .cmp(&a.risk_covered_bps)
            .then_with(|| b.covers_chains.len().cmp(&a.covers_chains.len()))
            .then_with(|| a.blast_penalty.cmp(&b.blast_penalty))
            .then_with(|| a.effort_penalty.cmp(&b.effort_penalty))
            .then_with(|| a.id.cmp(&b.id))
    });

    // Identify chains that have at least one feasible candidate under --max-blast-radius.
    let mut coverable = vec![false; total_reachable];
    for cand in &candidates {
        for &ci in &cand.covers_chains {
            coverable[ci] = true;
        }
    }

    let budget = opts.cut_budget.unwrap_or(candidates.len());

    // Compute deterministic greedy upper bound first (also serves as fallback if budget/nodes hit).
    let greedy_indices = greedy_cover(reachable_chains, &candidates, &coverable, budget);
    let greedy_cost = eval_cut_cost(reachable_chains, &candidates, &greedy_indices);

    // Phase 1: Unit-clause reduction (when budget allows full cover of forced chains).
    let mut forced_indices: Vec<usize> = Vec::new();
    let mut covered_init = vec![false; total_reachable];
    if opts.cut_budget.is_none() {
        let mut changed = true;
        while changed {
            changed = false;
            for ci in 0..total_reachable {
                if !coverable[ci] || covered_init[ci] {
                    continue;
                }
                let mut hitting = Vec::new();
                for (idx, cand) in candidates.iter().enumerate() {
                    if !forced_indices.contains(&idx) && cand.covers_chains.contains(&ci) {
                        hitting.push(idx);
                    }
                }
                if hitting.len() == 1 {
                    let only = hitting[0];
                    forced_indices.push(only);
                    for &covered_ci in &candidates[only].covers_chains {
                        covered_init[covered_ci] = true;
                    }
                    changed = true;
                }
            }
        }
    }

    // Phase 2: Dominance pruning among remaining non-forced candidates.
    let active_candidates: Vec<usize> = (0..candidates.len())
        .filter(|idx| {
            !forced_indices.contains(idx)
                && candidates[*idx]
                    .covers_chains
                    .iter()
                    .any(|&ci| !covered_init[ci])
        })
        .collect();

    let mut pruned_candidates: Vec<usize> = Vec::new();
    for &i in &active_candidates {
        let rem_i: BTreeSet<usize> = candidates[i]
            .covers_chains
            .iter()
            .copied()
            .filter(|&ci| !covered_init[ci])
            .collect();
        let dominated = active_candidates.iter().any(|&j| {
            if j == i {
                return false;
            }
            let rem_j: BTreeSet<usize> = candidates[j]
                .covers_chains
                .iter()
                .copied()
                .filter(|&ci| !covered_init[ci])
                .collect();
            let is_subset = rem_i.is_subset(&rem_j);
            let strict_or_better = (rem_i.len() < rem_j.len()
                && candidates[j].blast_penalty <= candidates[i].blast_penalty
                && candidates[j].effort_penalty <= candidates[i].effort_penalty)
                || (rem_i == rem_j
                    && (
                        candidates[j].blast_penalty,
                        candidates[j].effort_penalty,
                        -(candidates[j].reg_clauses as isize),
                        &candidates[j].id,
                    ) < (
                        candidates[i].blast_penalty,
                        candidates[i].effort_penalty,
                        -(candidates[i].reg_clauses as isize),
                        &candidates[i].id,
                    ));
            is_subset && strict_or_better
        });
        if !dominated {
            pruned_candidates.push(i);
        }
    }

    // Phase 3: Exact Branch-and-Bound over pruned candidates.
    struct SearchState<'a> {
        chains: &'a [&'a EvaluatedChain],
        candidates: &'a [CandidateInfo],
        coverable: &'a [bool],
        pruned_pool: &'a [usize],
        budget: usize,
        best_indices: Vec<usize>,
        best_cost: CutCost,
        nodes_visited: usize,
        aborted_by_node_cap: bool,
    }

    fn dfs(state: &mut SearchState<'_>, chosen: &mut Vec<usize>, covered: &[bool]) {
        state.nodes_visited += 1;
        if state.nodes_visited > MAX_BRANCH_AND_BOUND_NODES {
            state.aborted_by_node_cap = true;
            return;
        }

        // Evaluate current solution (important when cut_budget < full cover!).
        let cur_cost = eval_cut_cost(state.chains, state.candidates, chosen);
        if cur_cost < state.best_cost {
            state.best_cost = cur_cost.clone();
            state.best_indices = chosen.clone();
        }

        // Count remaining coverable uncovered chains and max marginal degree.
        let mut uncovered_indices = Vec::new();
        for (ci, &is_cov) in covered.iter().enumerate() {
            if state.coverable[ci] && !is_cov {
                uncovered_indices.push(ci);
            }
        }
        if uncovered_indices.is_empty() || chosen.len() >= state.budget {
            return;
        }

        // Admissible lower bound on additional controls needed to reach 0 uncovered risk.
        if state.best_cost.uncovered_risk_bps == 0 {
            let max_deg = state
                .pruned_pool
                .iter()
                .filter(|idx| !chosen.contains(idx))
                .map(|&idx| {
                    state.candidates[idx]
                        .covers_chains
                        .iter()
                        .filter(|&&ci| !covered[ci])
                        .count()
                })
                .max()
                .unwrap_or(0);
            if max_deg == 0 {
                return;
            }
            let min_extra = uncovered_indices.len().div_ceil(max_deg);
            if chosen.len() + min_extra > state.best_cost.cut_cardinality
                || chosen.len() + min_extra > state.budget
            {
                return;
            }
        }

        // Pick uncovered chain with Minimum Remaining Values (smallest candidate set).
        let mut best_chain = uncovered_indices[0];
        let mut best_options: Vec<usize> = Vec::new();
        let mut min_opt_len = usize::MAX;

        for &ci in &uncovered_indices {
            let opts_for_ci: Vec<usize> = state
                .pruned_pool
                .iter()
                .copied()
                .filter(|&idx| {
                    !chosen.contains(&idx) && state.candidates[idx].covers_chains.contains(&ci)
                })
                .collect();
            if opts_for_ci.len() < min_opt_len {
                min_opt_len = opts_for_ci.len();
                best_chain = ci;
                best_options = opts_for_ci;
            }
        }

        let _ = best_chain;
        if best_options.is_empty() {
            return;
        }

        // Order branch choices by descending marginal risk covered, descending marginal degree, ascending blast.
        best_options.sort_by(|&a, &b| {
            let risk_a: u32 = state.candidates[a]
                .covers_chains
                .iter()
                .filter(|&&ci| !covered[ci])
                .fold(0u32, |acc, &ci| {
                    acc.saturating_add(state.chains[ci].risk_bps)
                });
            let risk_b: u32 = state.candidates[b]
                .covers_chains
                .iter()
                .filter(|&&ci| !covered[ci])
                .fold(0u32, |acc, &ci| {
                    acc.saturating_add(state.chains[ci].risk_bps)
                });
            risk_b
                .cmp(&risk_a)
                .then_with(|| {
                    state.candidates[a]
                        .blast_penalty
                        .cmp(&state.candidates[b].blast_penalty)
                })
                .then_with(|| state.candidates[a].id.cmp(&state.candidates[b].id))
        });

        for cand_idx in best_options {
            let mut next_covered = covered.to_vec();
            for &ci in &state.candidates[cand_idx].covers_chains {
                next_covered[ci] = true;
            }
            chosen.push(cand_idx);
            dfs(state, chosen, &next_covered);
            chosen.pop();
            if state.aborted_by_node_cap {
                return;
            }
        }
    }

    let mut search = SearchState {
        chains: reachable_chains,
        candidates: &candidates,
        coverable: &coverable,
        pruned_pool: &pruned_candidates,
        budget,
        best_indices: greedy_indices,
        best_cost: greedy_cost,
        nodes_visited: 0,
        aborted_by_node_cap: false,
    };

    if forced_indices.len() <= budget {
        let mut chosen = forced_indices;
        dfs(&mut search, &mut chosen, &covered_init);
    }

    let solver_mode = if search.aborted_by_node_cap {
        String::from("deterministic_greedy_fallback")
    } else {
        String::from("exact_branch_and_bound")
    };

    // Order selected controls by stepwise marginal ROI (chains severed -> risk eliminated -> lowest blast).
    let mut remaining_pool = search.best_indices;
    let mut covered_so_far = vec![false; total_reachable];
    let mut selected_controls: Vec<MinCutAction> = Vec::with_capacity(remaining_pool.len());
    let mut stepwise_roi_curve: Vec<StepwiseRoiPoint> =
        Vec::with_capacity(remaining_pool.len() + 1);
    stepwise_roi_curve.push(StepwiseRoiPoint {
        step: 0,
        applied_control_id: None,
        reachable_chains: total_reachable,
        residual_risk_bps: total_risk,
        risk_eliminated_pct: 0,
    });

    let mut total_blast_penalty = 0u32;
    let mut total_effort_penalty = 0u32;
    let mut reg_clauses_set: BTreeSet<(String, String)> = BTreeSet::new();
    let mut remaining_chains = total_reachable;
    let mut remaining_risk = total_risk;

    let mut rank = 0usize;
    while !remaining_pool.is_empty() {
        let mut best_pos = 0usize;
        let mut best_key = (0usize, 0u32, u32::MAX, String::new());
        for (pos, &cand_idx) in remaining_pool.iter().enumerate() {
            let cand = &candidates[cand_idx];
            let mut inc_chains = 0usize;
            let mut inc_risk = 0u32;
            for &ci in &cand.covers_chains {
                if !covered_so_far[ci] {
                    inc_chains += 1;
                    inc_risk = inc_risk.saturating_add(reachable_chains[ci].risk_bps);
                }
            }
            let key = (
                inc_chains,
                inc_risk,
                u32::MAX - cand.blast_penalty,
                cand.id.clone(),
            );
            if pos == 0
                || (key.0, key.1, key.2) > (best_key.0, best_key.1, best_key.2)
                || ((key.0, key.1, key.2) == (best_key.0, best_key.1, best_key.2)
                    && key.3 < best_key.3)
            {
                best_pos = pos;
                best_key = key;
            }
        }

        let cand_idx = remaining_pool.remove(best_pos);
        let cand = &candidates[cand_idx];
        rank += 1;

        let mut chains_severed_incrementally = Vec::new();
        let mut risk_reduction_bps = 0u32;
        for &ci in &cand.covers_chains {
            if !covered_so_far[ci] {
                covered_so_far[ci] = true;
                chains_severed_incrementally.push(reachable_chains[ci].chain_id.clone());
                risk_reduction_bps =
                    risk_reduction_bps.saturating_add(reachable_chains[ci].risk_bps);
            }
        }
        chains_severed_incrementally.sort();
        remaining_chains = remaining_chains.saturating_sub(chains_severed_incrementally.len());
        remaining_risk = remaining_risk.saturating_sub(risk_reduction_bps);

        let mut all_chains_severed: Vec<String> = cand
            .covers_chains
            .iter()
            .map(|&ci| reachable_chains[ci].chain_id.clone())
            .collect();
        all_chains_severed.sort();

        let ctrl = control_map.get(cand.id.as_str()).copied();
        let mut regs_adv: BTreeSet<String> = BTreeSet::new();
        if let Some(c) = ctrl {
            for r in &c.regulations {
                regs_adv.insert(r.regulation.slug().to_string());
                reg_clauses_set.insert((r.regulation.slug().to_string(), r.clause.clone()));
            }
        }

        total_blast_penalty = total_blast_penalty.saturating_add(cand.blast_penalty);
        total_effort_penalty = total_effort_penalty.saturating_add(cand.effort_penalty);

        selected_controls.push(MinCutAction {
            rank,
            control_id: cand.id.clone(),
            title: ctrl
                .map(|c| c.title.clone())
                .unwrap_or_else(|| cand.id.clone()),
            severity: ctrl.map(|c| c.severity).unwrap_or(Severity::High),
            blast_radius: ctrl
                .map(|c| c.blast_radius)
                .unwrap_or(BlastRadius::MODERATE),
            effort_score: ctrl.map(|c| c.effort_score).unwrap_or(25),
            chains_severed_incrementally,
            all_chains_severed,
            risk_reduction_bps,
            cumulative_chains_remaining: remaining_chains,
            cumulative_residual_risk_bps: remaining_risk,
            regulations_advanced: regs_adv.into_iter().collect(),
        });

        let eliminated = total_risk.saturating_sub(remaining_risk);
        let pct = if total_risk == 0 || eliminated >= total_risk {
            100
        } else {
            ((u64::from(eliminated) * 100) / u64::from(total_risk)).min(99) as u8
        };
        stepwise_roi_curve.push(StepwiseRoiPoint {
            step: rank,
            applied_control_id: Some(cand.id.clone()),
            reachable_chains: remaining_chains,
            residual_risk_bps: remaining_risk,
            risk_eliminated_pct: pct,
        });
    }

    let chains_severed = total_reachable.saturating_sub(remaining_chains);
    let eliminated_risk_bps = total_risk.saturating_sub(remaining_risk);

    MinCutSolution {
        solver_mode,
        selected_controls,
        chains_severed,
        chains_total_reachable: total_reachable,
        residual_risk_bps: remaining_risk,
        eliminated_risk_bps,
        total_blast_penalty,
        total_effort_penalty,
        regulatory_clauses_unlocked: reg_clauses_set.len(),
        stepwise_roi_curve,
    }
}

fn greedy_cover(
    chains: &[&EvaluatedChain],
    candidates: &[CandidateInfo],
    coverable: &[bool],
    budget: usize,
) -> Vec<usize> {
    let mut covered = vec![false; chains.len()];
    let mut chosen = Vec::new();

    while chosen.len() < budget {
        let mut best_idx: Option<usize> = None;
        let mut best_score = (0u32, 0usize, 0u32);
        for (idx, cand) in candidates.iter().enumerate() {
            if chosen.contains(&idx) {
                continue;
            }
            let mut gain_risk = 0u32;
            let mut gain_chains = 0usize;
            for &ci in &cand.covers_chains {
                if coverable[ci] && !covered[ci] {
                    gain_risk = gain_risk.saturating_add(chains[ci].risk_bps);
                    gain_chains += 1;
                }
            }
            if gain_chains == 0 {
                continue;
            }
            let score = (gain_risk, gain_chains, u32::MAX - cand.blast_penalty);
            if best_idx.is_none() || score > best_score {
                best_idx = Some(idx);
                best_score = score;
            }
        }
        let Some(pick) = best_idx else {
            break;
        };
        chosen.push(pick);
        for &ci in &candidates[pick].covers_chains {
            covered[ci] = true;
        }
    }
    chosen
}

fn eval_cut_cost(
    chains: &[&EvaluatedChain],
    candidates: &[CandidateInfo],
    chosen: &[usize],
) -> CutCost {
    let mut covered = vec![false; chains.len()];
    let mut blast = 0u32;
    let mut effort = 0u32;
    let mut regs = 0usize;

    for &idx in chosen {
        let cand = &candidates[idx];
        blast = blast.saturating_add(cand.blast_penalty);
        effort = effort.saturating_add(cand.effort_penalty);
        regs = regs.saturating_add(cand.reg_clauses);
        for &ci in &cand.covers_chains {
            covered[ci] = true;
        }
    }

    let mut uncovered_risk = 0u32;
    for (ci, ch) in chains.iter().enumerate() {
        if !covered[ci] {
            uncovered_risk = uncovered_risk.saturating_add(ch.risk_bps);
        }
    }

    CutCost {
        uncovered_risk_bps: uncovered_risk,
        cut_cardinality: chosen.len(),
        blast_penalty: blast,
        effort_penalty: effort,
        neg_reg_clauses: -(regs as isize),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assessment::assess_snapshot;
    use crate::control::Control;
    use crate::predicate::{FootprintPredicate, ProbePredicate};
    use crate::regulations::{RegulationId, RegulatoryRef};
    use crate::snapshot::{
        Architecture, CollectorMetadata, ObservedFact, ObservedValue, OsKind, ProbeMode,
        RedactionManifest, SystemFootprint, SystemSnapshot,
    };
    use crate::solver::SolverOptions;
    use crate::taxonomy::{ControlDomain, ExecutionPhase, HardeningProfile, HumanQuorumGate};
    use alloc::format;

    fn test_ctrl(id: &str, blast: u8, key: &str) -> Control {
        Control {
            id: id.to_string(),
            title: format!("Control {id}"),
            summary: String::from("test"),
            domain: ControlDomain::LinuxKernelKspp,
            compute_tiers: vec![ComputeTier::T3ContainerK8sCloud],
            min_profile: HardeningProfile::L1Baseline,
            severity: Severity::Critical,
            blast_radius: BlastRadius::new(blast),
            phase: ExecutionPhase::RuntimeAndWorkload,
            reversible: true,
            reboot_required: false,
            quorum_gate: HumanQuorumGate::None,
            effort_score: 20,
            depends_on: Vec::new(),
            applicability: FootprintPredicate::Always,
            conflicts: Vec::new(),
            regulations: vec![RegulatoryRef::mandatory(RegulationId::Nis2, "Art.21")],
            sources: Vec::new(),
            attack_tactics: Vec::new(),
            d3fend_categories: Vec::new(),
            kev_priority: true,
            probe: ProbePredicate::Eq {
                key: key.to_string(),
                value: ObservedValue::Bool(true),
            },
            expected_state: String::from("true"),
            remediations: Vec::new(),
            rollback_note: String::new(),
        }
    }

    #[test]
    fn exact_min_cut_picks_shared_low_blast_hub_control() {
        // Two reachable chains: Chain 1 cut by {C1(high blast), C2(low blast)}
        //                       Chain 2 cut by {C2(low blast), C3(low blast)}
        // Optimal exact cut MUST pick ONLY {C2} (cardinality 1)!
        let controls = vec![
            test_ctrl("SW-T-001", 80, "k1"),
            test_ctrl("SW-T-002", 10, "k2"),
            test_ctrl("SW-T-003", 10, "k3"),
        ];
        let fp = SystemFootprint::new(
            ComputeTier::T3ContainerK8sCloud,
            HardeningProfile::L2Hardened,
            OsKind::Linux,
            Architecture::X86_64,
        );
        let mut facts = BTreeMap::new();
        for k in ["k1", "k2", "k3"] {
            facts.insert(
                k.to_string(),
                ObservedFact::new(k, "test", ObservedValue::Bool(false)),
            );
        }
        let snap = SystemSnapshot::new_sealed(
            CollectorMetadata {
                collector_name: String::from("test"),
                collector_version: String::from("0.2.0"),
                probe_mode: ProbeMode::OfflineDirectory,
                target_label: String::from("t3-test"),
            },
            1_700_000_000,
            RedactionManifest::default(),
            fp,
            facts,
            None,
        )
        .unwrap();
        let report = assess_snapshot(&snap, &controls, &SolverOptions::default()).unwrap();

        let chains = vec![
            AttackChainSpec {
                id: String::from("ATK-1"),
                name: String::from("Chain 1"),
                summary: String::from("test chain 1"),
                applicable_tiers: vec![ComputeTier::T3ContainerK8sCloud],
                severity: Severity::Critical,
                risk_bps: 9000,
                cisa_kev: true,
                cve_refs: vec![String::from("CVE-2024-21626")],
                stages: vec![AttackStage {
                    stage_id: String::from("S1"),
                    order: 1,
                    title: String::from("Stage 1"),
                    technique_id: String::from("T1611"),
                    exploit_primitive: String::from("escape"),
                    open_if: StageCondition::AllUnmitigated {
                        controls: vec![String::from("SW-T-001"), String::from("SW-T-002")],
                    },
                    cut_controls: vec![String::from("SW-T-001"), String::from("SW-T-002")],
                }],
                terminal_impact: String::from("Root"),
            },
            AttackChainSpec {
                id: String::from("ATK-2"),
                name: String::from("Chain 2"),
                summary: String::from("test chain 2"),
                applicable_tiers: vec![ComputeTier::T3ContainerK8sCloud],
                severity: Severity::High,
                risk_bps: 7500,
                cisa_kev: false,
                cve_refs: vec![String::from("CVE-2025-1974")],
                stages: vec![AttackStage {
                    stage_id: String::from("S1"),
                    order: 1,
                    title: String::from("Stage 1"),
                    technique_id: String::from("T1190"),
                    exploit_primitive: String::from("webhook"),
                    open_if: StageCondition::AllUnmitigated {
                        controls: vec![String::from("SW-T-002"), String::from("SW-T-003")],
                    },
                    cut_controls: vec![String::from("SW-T-002"), String::from("SW-T-003")],
                }],
                terminal_impact: String::from("Cluster Admin"),
            },
        ];

        let sim = simulate_attack_paths(&report, &controls, &chains, &AttackSimOptions::default());
        assert_eq!(sim.reachable_chains_count, 2);
        assert_eq!(sim.min_cut.solver_mode, "exact_branch_and_bound");
        assert_eq!(sim.min_cut.selected_controls.len(), 1);
        assert_eq!(sim.min_cut.selected_controls[0].control_id, "SW-T-002");
        assert_eq!(sim.min_cut.chains_severed, 2);
        assert_eq!(sim.min_cut.residual_risk_bps, 0);
        assert_eq!(sim.min_cut.stepwise_roi_curve.len(), 2);
        assert_eq!(sim.min_cut.stepwise_roi_curve[1].risk_eliminated_pct, 100);

        let mm = build_metamorph_targets(&sim);
        assert_eq!(mm.targets.len(), 2);
    }
}
