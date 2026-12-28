//! Six-phase deterministic Conflict-Resolving DAG Solver (Phases 1 through 4:
//! applicability filtering, conflict & budget adaptation, compensating-control
//! auto-promotion, and priority Kahn topological sorting).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::control::{ConflictAction, Control, JustificationEntry, RemediationArtifact};
use crate::error::CoreError;
use crate::predicate::{describe_footprint_predicate, evaluate_footprint_predicate};
use crate::regulations::RegulationId;
use crate::snapshot::{ObservedFact, SystemFootprint};
use crate::taxonomy::{
    BlastRadius, ComputeTier, ControlDisposition, ControlDomain, ExecutionPhase, HardeningProfile,
    HumanQuorumGate, ResidualRisk, Severity, WorkloadTag,
};

/// Canonical `"SW-*"` compensating control IDs referenced by SHEARWALL's built-in Conflict-DAG
/// rules. Validated at test/compile time against the embedded `shearwall-kb` catalog to prevent
/// silent compensating-control lookup misses (`P0-1`).
pub const BUILTIN_COMPENSATING_IDS: &[&str] = &[
    "SW-MCU-008",
    "SW-BOOT-001",
    "SW-HPC-005",
    "SW-NET-001",
    "SW-NET-003",
    "SW-K8S-010",
    "SW-K8S-002",
    "SW-MAC-001",
    "SW-MAC-006",
    "SW-KRN-005",
    "SW-MAC-003",
    "SW-MAC-004",
    "SW-AIH-001",
    "SW-FS-004",
    "SW-IOT-003",
    "SW-IOT-004",
    "SW-MCU-004",
    "SW-HPC-001",
    "SW-HPC-002",
    "SW-HPC-003",
];

/// Configuration options controlling [`solve_playbook`] and [`crate::assess_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverOptions {
    /// Optional profile override replacing `footprint.profile`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_override: Option<HardeningProfile>,
    /// Optional regulatory filter (`--regulation <slug|all>`); empty means all applicable controls.
    #[serde(default)]
    pub regulation_filter: Vec<RegulationId>,
    /// Enables SHEARWALL's built-in Silicon-to-Supercluster conflict & budget intelligence
    /// alongside control-declared `conflicts` rules.
    #[serde(default = "default_true")]
    pub include_builtin_conflict_rules: bool,
    /// When `true`, returns [`CoreError::MissingDependency`] if a control references a missing prerequisite.
    #[serde(default)]
    pub fail_on_missing_dependency: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for SolverOptions {
    fn default() -> Self {
        Self {
            profile_override: None,
            regulation_filter: Vec::new(),
            include_builtin_conflict_rules: true,
            fail_on_missing_dependency: false,
        }
    }
}

/// One ordered executable step in a compiled [`HardeningPlaybook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookStep {
    /// Zero-based deterministic execution order assigned by Kahn priority topological sort.
    pub order_index: usize,
    /// Control identifier.
    pub control_id: String,
    /// Control title.
    pub title: String,
    /// Control domain.
    pub domain: ControlDomain,
    /// Execution phase.
    pub phase: ExecutionPhase,
    /// Risk severity.
    pub severity: Severity,
    /// Operational blast radius (`0..=100`).
    pub blast_radius: BlastRadius,
    /// Solver disposition (`Enforced`, `Adapted`, `DowngradedToAudit`, `GatedRequiresQuorum`, etc.).
    pub disposition: ControlDisposition,
    /// Required operator canary or human quorum gate.
    pub quorum_gate: HumanQuorumGate,
    /// Whether this step is reversible.
    pub reversible: bool,
    /// Whether this step requires a reboot.
    pub reboot_required: bool,
    /// Workload-safe adapted target state when `disposition == Adapted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapted_target: Option<String>,
    /// Control IDs that auto-promoted this step as a compensating defense.
    #[serde(default)]
    pub promoted_by: Vec<String>,
    /// Active dependency control IDs guaranteed to precede this step.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Concrete remediation artifacts.
    #[serde(default)]
    pub remediations: Vec<RemediationArtifact>,
    /// Rollback guidance or irreversibility warning.
    pub rollback_note: String,
}

/// Complete deterministic output of Phases 1 through 4 of the Conflict-DAG Solver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardeningPlaybook {
    /// Target compute tier.
    pub tier: ComputeTier,
    /// Effective hardening profile used for compilation.
    pub profile: HardeningProfile,
    /// Applied regulatory filter (empty indicates unrestricted scope).
    #[serde(default)]
    pub regulation_filter: Vec<RegulationId>,
    /// Topologically sorted, conflict-resolved execution steps.
    pub steps: Vec<PlaybookStep>,
    /// Complete auditable ledger of all adaptations, exclusions, waivers, and quorum gates.
    pub justifications: Vec<JustificationEntry>,
    /// Sorted IDs of controls excluded as `NotApplicable`.
    pub not_applicable_ids: Vec<String>,
    /// Sorted IDs of controls gated behind `RequiresHumanQuorum` / `IntentSeal/v1`.
    pub gated_quorum_ids: Vec<String>,
    /// Sum of blast-radius scores across active non-gated steps (capped at `u16::MAX`).
    pub cumulative_blast_radius: u16,
    /// Maximum blast radius among active steps.
    pub max_blast_radius: BlastRadius,
    /// Whether any active step requires a reboot.
    pub reboot_required: bool,
    /// Whether an SSH anti-lockout canary must guard execution.
    pub ssh_canary_required: bool,
}

#[derive(Debug, Clone)]
struct ActiveState {
    disposition: ControlDisposition,
    quorum_gate: HumanQuorumGate,
    adapted_target: Option<String>,
    justification: Option<JustificationEntry>,
    compensating_controls: Vec<String>,
    promoted_by: Vec<String>,
}

/// Runs Phases 1 through 4 of the deterministic Conflict-Resolving DAG Solver over `controls`.
///
/// - **Phase 1**: Filters controls by tier, profile, optional regulation scope, and footprint predicate.
/// - **Phase 2**: Detects workload, resource-budget, and irreversible hardware conflicts and computes adaptations.
/// - **Phase 3**: Auto-promotes compensating controls whenever primary controls are adapted or gated.
/// - **Phase 4**: Runs priority Kahn topological sort with cycle rejection and deterministic tie-breaking
///   by `(phase_order, blast_radius, -severity, id)`.
pub fn solve_playbook(
    footprint: &SystemFootprint,
    facts: &BTreeMap<String, ObservedFact>,
    controls: &[Control],
    options: &SolverOptions,
) -> Result<HardeningPlaybook, CoreError> {
    let effective_profile = options.profile_override.unwrap_or(footprint.profile);

    // Index catalog deterministically and reject duplicate IDs.
    let mut catalog: BTreeMap<&str, &Control> = BTreeMap::new();
    for ctrl in controls {
        if catalog.insert(ctrl.id.as_str(), ctrl).is_some() {
            return Err(CoreError::DuplicateControlId(ctrl.id.clone()));
        }
    }

    if options.fail_on_missing_dependency {
        for ctrl in controls {
            for dep in &ctrl.depends_on {
                if !catalog.contains_key(dep.as_str()) {
                    return Err(CoreError::MissingDependency {
                        control_id: ctrl.id.clone(),
                        depends_on: dep.clone(),
                    });
                }
            }
        }
    }

    // Phase 1: Applicability filtering.
    let mut active_map: BTreeMap<String, ActiveState> = BTreeMap::new();
    let mut not_applicable_justifications: BTreeMap<String, JustificationEntry> = BTreeMap::new();

    for ctrl in catalog.values() {
        if let Some(na_entry) =
            check_applicability(ctrl, footprint, facts, effective_profile, options)
        {
            not_applicable_justifications.insert(ctrl.id.clone(), na_entry);
            continue;
        }
        active_map.insert(
            ctrl.id.clone(),
            ActiveState {
                disposition: ControlDisposition::Enforced,
                quorum_gate: ctrl.quorum_gate,
                adapted_target: None,
                justification: None,
                compensating_controls: Vec::new(),
                promoted_by: Vec::new(),
            },
        );
    }

    // Phase 2: Conflict detection & automatic workload / budget / quorum adaptation.
    let mut ssh_canary_required = false;
    let initial_active_ids: Vec<String> = active_map.keys().cloned().collect();
    for id in &initial_active_ids {
        if let Some(ctrl) = catalog.get(id.as_str()) {
            let resolved = resolve_control_conflicts(
                ctrl,
                footprint,
                facts,
                &catalog,
                options.include_builtin_conflict_rules,
                &mut ssh_canary_required,
            );
            if let Some(state) = active_map.get_mut(id) {
                state.disposition = resolved.disposition;
                state.quorum_gate = resolved.quorum_gate;
                state.adapted_target = resolved.adapted_target;
                state.justification = resolved.justification;
                state.compensating_controls = resolved.compensating_controls;
            }
        }
    }

    // Phase 3: Compensating-control auto-promotion (fixed-point bounded over catalog size).
    let mut promotion_queue: Vec<(String, String)> = Vec::new();
    for (source_id, state) in &active_map {
        if matches!(
            state.disposition,
            ControlDisposition::Adapted
                | ControlDisposition::DowngradedToAudit
                | ControlDisposition::GatedRequiresQuorum
                | ControlDisposition::WaivedWithCompensation
        ) {
            for comp_id in &state.compensating_controls {
                promotion_queue.push((source_id.clone(), comp_id.clone()));
            }
        }
    }

    let mut visited_promotions: BTreeSet<(String, String)> = BTreeSet::new();
    while let Some((source_id, comp_id)) = promotion_queue.pop() {
        if !visited_promotions.insert((source_id.clone(), comp_id.clone())) {
            continue;
        }
        let Some(comp_ctrl) = catalog.get(comp_id.as_str()) else {
            continue;
        };
        // Never promote a compensating control outside the target footprint's compute tier.
        if !comp_ctrl.compute_tiers.is_empty() && !comp_ctrl.compute_tiers.contains(&footprint.tier)
        {
            continue;
        }
        if let Some(existing) = active_map.get_mut(&comp_id) {
            if !existing.promoted_by.contains(&source_id) {
                existing.promoted_by.push(source_id);
                existing.promoted_by.sort();
            }
            continue;
        }
        // Compensating control was previously excluded (e.g. lower profile); promote it now!
        not_applicable_justifications.remove(&comp_id);
        let mut resolved = resolve_control_conflicts(
            comp_ctrl,
            footprint,
            facts,
            &catalog,
            options.include_builtin_conflict_rules,
            &mut ssh_canary_required,
        );
        resolved.promoted_by.push(source_id);
        for chained in &resolved.compensating_controls {
            promotion_queue.push((comp_id.clone(), chained.clone()));
        }
        active_map.insert(comp_id, resolved);
    }

    // Phase 4: Deterministic Priority Kahn Topological Sort.
    // Tie-breaking key: (phase_order, blast_radius, -severity, id).
    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for id in active_map.keys() {
        in_degree.insert(id.as_str(), 0);
        dependents.insert(id.as_str(), Vec::new());
    }

    for id in active_map.keys() {
        if let Some(ctrl) = catalog.get(id.as_str()) {
            let mut unique_deps: BTreeSet<&str> = BTreeSet::new();
            for dep in &ctrl.depends_on {
                if active_map.contains_key(dep.as_str()) && unique_deps.insert(dep.as_str()) {
                    if let Some(deg) = in_degree.get_mut(id.as_str()) {
                        *deg += 1;
                    }
                    if let Some(list) = dependents.get_mut(dep.as_str()) {
                        list.push(id.as_str());
                    }
                }
            }
        }
    }

    let mut ready: BTreeSet<(u8, u8, u8, String)> = BTreeSet::new();
    for (&id, &deg) in &in_degree {
        if deg == 0 {
            if let Some(ctrl) = catalog.get(id) {
                ready.insert(priority_key(ctrl));
            }
        }
    }

    let mut ordered_ids: Vec<String> = Vec::with_capacity(active_map.len());
    while let Some((_, _, _, current_id)) = ready.pop_first() {
        ordered_ids.push(current_id.clone());
        if let Some(next_list) = dependents.get(current_id.as_str()) {
            for &next_id in next_list {
                if let Some(deg) = in_degree.get_mut(next_id) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        if let Some(ctrl) = catalog.get(next_id) {
                            ready.insert(priority_key(ctrl));
                        }
                    }
                }
            }
        }
    }

    if ordered_ids.len() != active_map.len() {
        let scheduled: BTreeSet<&str> = ordered_ids.iter().map(String::as_str).collect();
        let cycle_nodes: Vec<String> = active_map
            .keys()
            .filter(|id| !scheduled.contains(id.as_str()))
            .cloned()
            .collect();
        return Err(CoreError::DependencyCycle { nodes: cycle_nodes });
    }

    // Assemble deterministic PlaybookSteps & aggregate metadata.
    let mut steps: Vec<PlaybookStep> = Vec::with_capacity(ordered_ids.len());
    let mut justifications: Vec<JustificationEntry> = Vec::new();
    let mut gated_quorum_ids: Vec<String> = Vec::new();
    let mut cumulative_blast_radius: u16 = 0;
    let mut max_blast: u8 = 0;
    let mut reboot_required = false;

    for (idx, id) in ordered_ids.iter().enumerate() {
        let (Some(ctrl), Some(state)) = (catalog.get(id.as_str()), active_map.get(id)) else {
            continue;
        };

        let active_deps: Vec<String> = ctrl
            .depends_on
            .iter()
            .filter(|d| active_map.contains_key(d.as_str()))
            .cloned()
            .collect();

        if state.disposition == ControlDisposition::GatedRequiresQuorum {
            gated_quorum_ids.push(ctrl.id.clone());
        } else {
            cumulative_blast_radius =
                cumulative_blast_radius.saturating_add(u16::from(ctrl.blast_radius.score()));
        }

        if ctrl.blast_radius.score() > max_blast {
            max_blast = ctrl.blast_radius.score();
        }
        if ctrl.reboot_required {
            reboot_required = true;
        }
        if state.quorum_gate == HumanQuorumGate::OperatorCanary {
            ssh_canary_required = true;
        }
        if let Some(entry) = &state.justification {
            justifications.push(entry.clone());
        }

        steps.push(PlaybookStep {
            order_index: idx,
            control_id: ctrl.id.clone(),
            title: ctrl.title.clone(),
            domain: ctrl.domain,
            phase: ctrl.phase,
            severity: ctrl.severity,
            blast_radius: ctrl.blast_radius,
            disposition: state.disposition,
            quorum_gate: state.quorum_gate,
            reversible: ctrl.reversible,
            reboot_required: ctrl.reboot_required,
            adapted_target: state.adapted_target.clone(),
            promoted_by: state.promoted_by.clone(),
            depends_on: active_deps,
            remediations: ctrl.remediations.clone(),
            rollback_note: ctrl.rollback_note.clone(),
        });
    }

    let mut not_applicable_ids: Vec<String> =
        Vec::with_capacity(not_applicable_justifications.len());
    for (id, entry) in not_applicable_justifications {
        not_applicable_ids.push(id);
        justifications.push(entry);
    }
    gated_quorum_ids.sort();
    justifications.sort_by(|a, b| a.control_id.cmp(&b.control_id));

    Ok(HardeningPlaybook {
        tier: footprint.tier,
        profile: effective_profile,
        regulation_filter: options.regulation_filter.clone(),
        steps,
        justifications,
        not_applicable_ids,
        gated_quorum_ids,
        cumulative_blast_radius,
        max_blast_radius: BlastRadius::new(max_blast),
        reboot_required,
        ssh_canary_required,
    })
}

/// Priority tuple for Kahn topological sort: `(phase_order, blast_radius, -severity, id)`.
fn priority_key(ctrl: &Control) -> (u8, u8, u8, String) {
    (
        ctrl.phase.order(),
        ctrl.blast_radius.score(),
        u8::MAX.saturating_sub(ctrl.severity.rank()),
        ctrl.id.clone(),
    )
}

fn check_applicability(
    ctrl: &Control,
    footprint: &SystemFootprint,
    facts: &BTreeMap<String, ObservedFact>,
    effective_profile: HardeningProfile,
    options: &SolverOptions,
) -> Option<JustificationEntry> {
    if !ctrl.compute_tiers.contains(&footprint.tier) {
        let allowed: Vec<&str> = ctrl.compute_tiers.iter().map(|t| t.short_code()).collect();
        return Some(JustificationEntry {
            control_id: ctrl.id.clone(),
            disposition: ControlDisposition::NotApplicable,
            trigger_predicate: format!("tier == {}", footprint.tier.short_code()),
            technical_rationale: format!(
                "Control targets [{}], outside target compute tier {}",
                allowed.join(", "),
                footprint.tier.short_code()
            ),
            compensating_controls: Vec::new(),
            residual_risk: ResidualRisk::None,
        });
    }

    if !effective_profile.includes(ctrl.min_profile) {
        return Some(JustificationEntry {
            control_id: ctrl.id.clone(),
            disposition: ControlDisposition::NotApplicable,
            trigger_predicate: format!(
                "profile({}) < min_profile({})",
                effective_profile.slug(),
                ctrl.min_profile.slug()
            ),
            technical_rationale: format!(
                "Control activates at profile '{}' or higher; active profile is '{}'",
                ctrl.min_profile.slug(),
                effective_profile.slug()
            ),
            compensating_controls: Vec::new(),
            residual_risk: ResidualRisk::Low,
        });
    }

    if !options.regulation_filter.is_empty() {
        let matches_reg = ctrl
            .regulations
            .iter()
            .any(|r| options.regulation_filter.contains(&r.regulation));
        if !matches_reg {
            let scope: Vec<&str> = options.regulation_filter.iter().map(|r| r.slug()).collect();
            return Some(JustificationEntry {
                control_id: ctrl.id.clone(),
                disposition: ControlDisposition::NotApplicable,
                trigger_predicate: format!("regulation_filter in [{}]", scope.join(", ")),
                technical_rationale: format!(
                    "Control does not map to requested regulatory scope [{}]",
                    scope.join(", ")
                ),
                compensating_controls: Vec::new(),
                residual_risk: ResidualRisk::None,
            });
        }
    }

    if !evaluate_footprint_predicate(&ctrl.applicability, footprint, facts) {
        let desc = describe_footprint_predicate(&ctrl.applicability);
        return Some(JustificationEntry {
            control_id: ctrl.id.clone(),
            disposition: ControlDisposition::NotApplicable,
            trigger_predicate: desc.clone(),
            technical_rationale: format!(
                "Footprint applicability predicate '{desc}' evaluated false for target system"
            ),
            compensating_controls: Vec::new(),
            residual_risk: ResidualRisk::None,
        });
    }

    None
}

fn resolve_control_conflicts(
    ctrl: &Control,
    footprint: &SystemFootprint,
    facts: &BTreeMap<String, ObservedFact>,
    catalog: &BTreeMap<&str, &Control>,
    include_builtin: bool,
    ssh_canary_required: &mut bool,
) -> ActiveState {
    // Safety invariant 1: Irreversible hardware / SL5 quorum gate ALWAYS takes precedence
    // unless both allow_irreversible_fuses and has_human_quorum_seal are explicitly satisfied.
    if (!ctrl.reversible || ctrl.quorum_gate == HumanQuorumGate::RequiresHumanQuorum)
        && (!footprint.constraints.allow_irreversible_fuses
            || !footprint.constraints.has_human_quorum_seal)
    {
        let comp = find_compensating_candidates(
            ctrl,
            footprint.tier,
            catalog,
            &["SW-MCU-008", "SW-BOOT-001", "SW-HPC-005"],
        );
        return ActiveState {
            disposition: ControlDisposition::GatedRequiresQuorum,
            quorum_gate: HumanQuorumGate::RequiresHumanQuorum,
            adapted_target: Some(String::from(
                "Staged verification only; requires out-of-band human quorum / IntentSeal/v1 attestation before permanent hardware fuse or SL5 lock",
            )),
            justification: Some(JustificationEntry {
                control_id: ctrl.id.clone(),
                disposition: ControlDisposition::GatedRequiresQuorum,
                trigger_predicate: String::from(
                    "!reversible && (!allow_irreversible_fuses || !has_human_quorum_seal)",
                ),
                technical_rationale: String::from(
                    "Irreversible hardware fuse, JTAG/RDP2 lockout, or SL5 vault lock gated behind RequiresHumanQuorum (IntentSeal/v1) to prevent unrecoverable device bricking or lockout",
                ),
                compensating_controls: comp.clone(),
                residual_risk: ResidualRisk::Medium,
            }),
            compensating_controls: comp,
            promoted_by: Vec::new(),
        };
    }

    // Safety invariant 2: Active SSH anti-lockout guard on SSH/firewall controls.
    let mut effective_gate = ctrl.quorum_gate;
    if footprint.constraints.preserve_ssh_session && is_ssh_or_firewall_lockout_control(ctrl) {
        effective_gate = HumanQuorumGate::OperatorCanary;
        *ssh_canary_required = true;
    }

    // Declarative control-specific conflict rules.
    for rule in &ctrl.conflicts {
        if evaluate_footprint_predicate(&rule.when, footprint, facts) {
            return apply_conflict_action(
                ctrl,
                &rule.trigger_description,
                &rule.action,
                effective_gate,
            );
        }
    }

    // Built-in Silicon-to-Supercluster conflict intelligence.
    if include_builtin {
        if let Some(builtin) = resolve_builtin_conflict(ctrl, footprint, catalog, effective_gate) {
            return builtin;
        }
    }

    ActiveState {
        disposition: ControlDisposition::Enforced,
        quorum_gate: effective_gate,
        adapted_target: None,
        justification: None,
        compensating_controls: Vec::new(),
        promoted_by: Vec::new(),
    }
}

fn apply_conflict_action(
    ctrl: &Control,
    trigger: &str,
    action: &ConflictAction,
    base_gate: HumanQuorumGate,
) -> ActiveState {
    match action {
        ConflictAction::Adapt {
            adapted_target,
            technical_rationale,
            compensating_controls,
            residual_risk,
        } => ActiveState {
            disposition: ControlDisposition::Adapted,
            quorum_gate: base_gate,
            adapted_target: Some(adapted_target.clone()),
            justification: Some(JustificationEntry {
                control_id: ctrl.id.clone(),
                disposition: ControlDisposition::Adapted,
                trigger_predicate: trigger.to_string(),
                technical_rationale: technical_rationale.clone(),
                compensating_controls: compensating_controls.clone(),
                residual_risk: *residual_risk,
            }),
            compensating_controls: compensating_controls.clone(),
            promoted_by: Vec::new(),
        },
        ConflictAction::DowngradeToAudit {
            technical_rationale,
            compensating_controls,
            residual_risk,
        } => ActiveState {
            disposition: ControlDisposition::DowngradedToAudit,
            quorum_gate: base_gate,
            adapted_target: Some(String::from("Audit/monitor mode only")),
            justification: Some(JustificationEntry {
                control_id: ctrl.id.clone(),
                disposition: ControlDisposition::DowngradedToAudit,
                trigger_predicate: trigger.to_string(),
                technical_rationale: technical_rationale.clone(),
                compensating_controls: compensating_controls.clone(),
                residual_risk: *residual_risk,
            }),
            compensating_controls: compensating_controls.clone(),
            promoted_by: Vec::new(),
        },
        ConflictAction::SkipWithJustification {
            technical_rationale,
            compensating_controls,
            residual_risk,
        } => ActiveState {
            disposition: ControlDisposition::WaivedWithCompensation,
            quorum_gate: base_gate,
            adapted_target: Some(String::from("Waived with compensating controls")),
            justification: Some(JustificationEntry {
                control_id: ctrl.id.clone(),
                disposition: ControlDisposition::WaivedWithCompensation,
                trigger_predicate: trigger.to_string(),
                technical_rationale: technical_rationale.clone(),
                compensating_controls: compensating_controls.clone(),
                residual_risk: *residual_risk,
            }),
            compensating_controls: compensating_controls.clone(),
            promoted_by: Vec::new(),
        },
        ConflictAction::GateBehindQuorum {
            gate,
            technical_rationale,
            compensating_controls,
            residual_risk,
        } => ActiveState {
            disposition: ControlDisposition::GatedRequiresQuorum,
            quorum_gate: (*gate).max(base_gate),
            adapted_target: Some(String::from("Gated behind explicit human quorum")),
            justification: Some(JustificationEntry {
                control_id: ctrl.id.clone(),
                disposition: ControlDisposition::GatedRequiresQuorum,
                trigger_predicate: trigger.to_string(),
                technical_rationale: technical_rationale.clone(),
                compensating_controls: compensating_controls.clone(),
                residual_risk: *residual_risk,
            }),
            compensating_controls: compensating_controls.clone(),
            promoted_by: Vec::new(),
        },
    }
}

fn control_mentions(ctrl: &Control, needle_lower: &str) -> bool {
    if ctrl.id.to_ascii_lowercase().contains(needle_lower)
        || ctrl.title.to_ascii_lowercase().contains(needle_lower)
        || ctrl
            .expected_state
            .to_ascii_lowercase()
            .contains(needle_lower)
    {
        return true;
    }
    ctrl.remediations
        .iter()
        .any(|r| r.snippet.to_ascii_lowercase().contains(needle_lower))
}

fn is_ssh_or_firewall_lockout_control(ctrl: &Control) -> bool {
    control_mentions(ctrl, "sshd")
        || control_mentions(ctrl, "passwordauthentication")
        || control_mentions(ctrl, "nftables")
        || (ctrl.domain == ControlDomain::IdentityPamSsh && ctrl.blast_radius.score() >= 40)
}

fn find_compensating_candidates(
    ctrl: &Control,
    tier: ComputeTier,
    catalog: &BTreeMap<&str, &Control>,
    preferred_ids: &[&str],
) -> Vec<String> {
    let catalog_uses_sw_prefix = catalog.keys().any(|k| k.starts_with("SW-"));
    let tier_matches = |c: &Control| c.compute_tiers.is_empty() || c.compute_tiers.contains(&tier);
    let mut out = Vec::new();
    for &id in preferred_ids {
        if id != ctrl.id.as_str() {
            if let Some(candidate) = catalog.get(id) {
                if tier_matches(candidate) {
                    out.push(id.to_string());
                }
                continue;
            }
        }
        if !catalog_uses_sw_prefix {
            if let Some(short_id) = id.strip_prefix("SW-") {
                if short_id != ctrl.id.as_str() {
                    if let Some(candidate) = catalog.get(short_id) {
                        if tier_matches(candidate) {
                            out.push(short_id.to_string());
                        }
                    }
                }
            }
        }
    }
    out
}

fn resolve_builtin_conflict(
    ctrl: &Control,
    footprint: &SystemFootprint,
    catalog: &BTreeMap<&str, &Control>,
    base_gate: HumanQuorumGate,
) -> Option<ActiveState> {
    // 1. ip_forward = 0 vs Kubernetes / Docker / Cilium / WireGuard / EdgeRouterNat.
    if control_mentions(ctrl, "ip_forward")
        && footprint.has_any_workload(&[
            WorkloadTag::Kubernetes,
            WorkloadTag::Docker,
            WorkloadTag::Containerd,
            WorkloadTag::CiliumEbpf,
            WorkloadTag::WireGuard,
            WorkloadTag::EdgeRouterNat,
        ])
    {
        let comp = find_compensating_candidates(
            ctrl,
            footprint.tier,
            catalog,
            &["SW-NET-001", "SW-NET-003", "SW-K8S-010", "SW-K8S-002"],
        );
        return Some(ActiveState {
            disposition: ControlDisposition::Adapted,
            quorum_gate: base_gate,
            adapted_target: Some(String::from(
                "Preserve net.ipv4.ip_forward = 1; enforce net.ipv4.conf.all.rp_filter = 2, nftables forward default-drop, and Cilium/K8s NetworkPolicy",
            )),
            justification: Some(JustificationEntry {
                control_id: ctrl.id.clone(),
                disposition: ControlDisposition::Adapted,
                trigger_predicate: String::from(
                    "workload.any([kubernetes, docker, cilium_ebpf, wire_guard, edge_router_nat])",
                ),
                technical_rationale: String::from(
                    "Disabling IP forwarding breaks container CNI pod routing and WireGuard tunnels; adapted to retain ip_forward=1 with loose rp_filter=2, nftables forward drop, and explicit CNI NetworkPolicies",
                ),
                compensating_controls: comp.clone(),
                residual_risk: ResidualRisk::Low,
            }),
            compensating_controls: comp,
            promoted_by: Vec::new(),
        });
    }

    // 2. unprivileged_bpf_disabled vs BulkheadEbpfAgent / CiliumEbpf / UnprivilegedEbpfProfiler.
    if control_mentions(ctrl, "unprivileged_bpf_disabled")
        && footprint.has_any_workload(&[
            WorkloadTag::BulkheadEbpfAgent,
            WorkloadTag::CiliumEbpf,
            WorkloadTag::UnprivilegedEbpfProfiler,
        ])
    {
        let comp = find_compensating_candidates(
            ctrl,
            footprint.tier,
            catalog,
            &["SW-MAC-001", "SW-MAC-006", "SW-KRN-005"],
        );
        return Some(ActiveState {
            disposition: ControlDisposition::Adapted,
            quorum_gate: base_gate,
            adapted_target: Some(String::from(
                "Enforce kernel.unprivileged_bpf_disabled = 1; grant CAP_BPF and CAP_PERFMON exclusively to vetted Bulkhead/Cilium service units",
            )),
            justification: Some(JustificationEntry {
                control_id: ctrl.id.clone(),
                disposition: ControlDisposition::Adapted,
                trigger_predicate: String::from(
                    "workload.any([bulkhead_ebpf_agent, cilium_ebpf, unprivileged_ebpf_profiler])",
                ),
                technical_rationale: String::from(
                    "Retains host unprivileged_bpf_disabled=1 while scoping CAP_BPF/CAP_PERFMON strictly to privileged Bulkhead/Cilium eBPF agents without breaking CO-RE attachment",
                ),
                compensating_controls: comp.clone(),
                residual_risk: ResidualRisk::None,
            }),
            compensating_controls: comp,
            promoted_by: Vec::new(),
        });
    }

    // 3. MemoryDenyWriteExecute vs JIT / Wasm / LLM runtimes.
    if (control_mentions(ctrl, "memorydenywriteexecute") || control_mentions(ctrl, "mdwe"))
        && footprint.has_any_workload(&[
            WorkloadTag::JvmJit,
            WorkloadTag::NodeV8Jit,
            WorkloadTag::WasmRuntime,
            WorkloadTag::OllamaLlm,
            WorkloadTag::AsmieInferenceHost,
        ])
    {
        let comp = find_compensating_candidates(
            ctrl,
            footprint.tier,
            catalog,
            &["SW-MAC-003", "SW-MAC-004", "SW-AIH-001"],
        );
        return Some(ActiveState {
            disposition: ControlDisposition::Adapted,
            quorum_gate: base_gate,
            adapted_target: Some(String::from(
                "Exempt JIT/Wasm service unit from MemoryDenyWriteExecute=yes; enforce Landlock ABI v6 path/TCP/IPC ACLs, SystemCallFilter, and PrivateDevices=yes",
            )),
            justification: Some(JustificationEntry {
                control_id: ctrl.id.clone(),
                disposition: ControlDisposition::Adapted,
                trigger_predicate: String::from(
                    "workload.any([jvm_jit, node_v8_jit, wasm_runtime, ollama_llm, asmie_inference_host])",
                ),
                technical_rationale: String::from(
                    "Strict W^X MemoryDenyWriteExecute crashes JIT compilers and Wasm engines; exempted per-unit and compensated with Landlock sandboxing and seccomp syscall allowlists",
                ),
                compensating_controls: comp.clone(),
                residual_risk: ResidualRisk::Low,
            }),
            compensating_controls: comp,
            promoted_by: Vec::new(),
        });
    }

    // 4. /tmp noexec vs JVM JNI / CI build runners.
    if control_mentions(ctrl, "noexec")
        && control_mentions(ctrl, "/tmp")
        && footprint.has_any_workload(&[WorkloadTag::JvmJit, WorkloadTag::CiBuildRunner])
    {
        let comp = find_compensating_candidates(
            ctrl,
            footprint.tier,
            catalog,
            &["SW-MAC-001", "SW-FS-004"],
        );
        return Some(ActiveState {
            disposition: ControlDisposition::Adapted,
            quorum_gate: base_gate,
            adapted_target: Some(String::from(
                "Keep /tmp mounted nodev,nosuid,noexec; remap workload temp directory to mode-0700 AppArmor-confined /var/app/tmp",
            )),
            justification: Some(JustificationEntry {
                control_id: ctrl.id.clone(),
                disposition: ControlDisposition::Adapted,
                trigger_predicate: String::from("workload.any([jvm_jit, ci_build_runner])"),
                technical_rationale: String::from(
                    "Retains /tmp noexec globally while supplying a confined 0700 application temp mount so JNI libraries and package builds remain functional",
                ),
                compensating_controls: comp.clone(),
                residual_risk: ResidualRisk::Low,
            }),
            compensating_controls: comp,
            promoted_by: Vec::new(),
        });
    }

    // 5. Tier 0 MCU Flash/SRAM resource budget adaptation strictly scoped to RAM-sensitive
    // TLS/mbedTLS/lwIP buffer-sizing controls (NEVER excusing default passwords, plaintext HTTP,
    // CSRF/XSS, WPA3, or FragAttacks!).
    let is_sram_sensitive_mcu_buffer_ctrl = ctrl.id == "SW-IOT-006"
        || ctrl.id == "SW-IOT-007"
        || control_mentions(ctrl, "mbedtls")
        || (ctrl.domain == ControlDomain::McuRtosWifiWeb
            && (control_mentions(ctrl, "tls 1.3") || control_mentions(ctrl, "tls13")));
    if footprint.tier == ComputeTier::T0BareMetalMcu
        && (footprint.resource_budget.is_sram_constrained(512)
            || footprint.resource_budget.is_flash_constrained(4096))
        && is_sram_sensitive_mcu_buffer_ctrl
    {
        let comp = find_compensating_candidates(
            ctrl,
            footprint.tier,
            catalog,
            &["SW-IOT-003", "SW-IOT-004", "SW-MCU-004"],
        );
        return Some(ActiveState {
            disposition: ControlDisposition::Adapted,
            quorum_gate: base_gate,
            adapted_target: Some(String::from(
                "Adapt TLS 1.3 to ECDSA-P256 hardware offload, MBEDTLS_SSL_IN_CONTENT_LEN=4096, single TLS session, and SPKI certificate pinning within SRAM/Flash envelope",
            )),
            justification: Some(JustificationEntry {
                control_id: ctrl.id.clone(),
                disposition: ControlDisposition::Adapted,
                trigger_predicate: format!(
                    "tier == T0 && (sram_kib <= 512 || flash_kib <= 4096) [sram={:?}, flash={:?}]",
                    footprint.resource_budget.sram_kib, footprint.resource_budget.flash_kib
                ),
                technical_rationale: String::from(
                    "Default 16 KiB TLS I/O buffers and multi-session pools exhaust constrained MCU SRAM; adapted to 4 KiB mbedTLS content length, ECDSA-P256 HW crypto, and strict HTTP header/body caps",
                ),
                compensating_controls: comp.clone(),
                residual_risk: ResidualRisk::None,
            }),
            compensating_controls: comp,
            promoted_by: Vec::new(),
        });
    }

    // 6. Tier 5 Frontier GPU RDMA / IOMMU / MACsec reconciliation.
    if footprint.tier == ComputeTier::T5FrontierSupercluster
        && footprint.constraints.preserve_rdma_p2p
        && footprint.has_any_workload(&[
            WorkloadTag::NvidiaGpuCluster,
            WorkloadTag::InfiniBandRdma,
            WorkloadTag::RoceV2,
            WorkloadTag::GpudirectRdma,
            WorkloadTag::FrontierGpuTraining,
        ])
        && (control_mentions(ctrl, "iommu")
            || control_mentions(ctrl, "macsec")
            || control_mentions(ctrl, "roce"))
    {
        let comp = find_compensating_candidates(
            ctrl,
            footprint.tier,
            catalog,
            &["SW-HPC-001", "SW-HPC-002", "SW-HPC-003"],
        );
        return Some(ActiveState {
            disposition: ControlDisposition::Adapted,
            quorum_gate: base_gate,
            adapted_target: Some(String::from(
                "Use ConnectX-7/BlueField-3 hardware-offloaded RoCEv2 MACsec, InfiniBand PKey + GPU MIG fencing, and Slurm HBM scrub epilog to preserve GPUDirect RDMA bandwidth",
            )),
            justification: Some(JustificationEntry {
                control_id: ctrl.id.clone(),
                disposition: ControlDisposition::Adapted,
                trigger_predicate: String::from(
                    "tier == T5 && constraints.preserve_rdma_p2p && gpu_rdma_fabric",
                ),
                technical_rationale: String::from(
                    "Software-only packet encryption or naive IOMMU bounce buffers severely degrade all-reduce collectives; adapted to NIC-offloaded MACsec and hardware PKey/MIG tenant isolation",
                ),
                compensating_controls: comp.clone(),
                residual_risk: ResidualRisk::Low,
            }),
            compensating_controls: comp,
            promoted_by: Vec::new(),
        });
    }

    None
}
