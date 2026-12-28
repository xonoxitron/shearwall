//! Typed security control specification, conflict resolution rules,
//! remediation artifacts, and compensating-control justification ledger entries.

use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::predicate::{FootprintPredicate, ProbePredicate};
use crate::regulations::{RegulatoryRef, SourceRef};
use crate::taxonomy::{
    BlastRadius, ComputeTier, ControlDisposition, ControlDomain, ExecutionPhase, HardeningProfile,
    HumanQuorumGate, ResidualRisk, Severity,
};

/// Action executed by the Conflict-DAG solver when a [`ConflictRule`] triggers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConflictAction {
    /// Adapt the control target to preserve workload compatibility while promoting compensating controls.
    Adapt {
        /// Workload-safe adapted target configuration description.
        adapted_target: String,
        /// Auditable engineering rationale for the adaptation.
        technical_rationale: String,
        /// Control IDs automatically promoted as compensating defenses.
        #[serde(default)]
        compensating_controls: Vec<String>,
        /// Residual risk remaining after compensation.
        #[serde(default)]
        residual_risk: ResidualRisk,
    },
    /// Downgrade enforcement to audit-only monitoring.
    DowngradeToAudit {
        /// Auditable engineering rationale.
        technical_rationale: String,
        /// Compensating control IDs to promote.
        #[serde(default)]
        compensating_controls: Vec<String>,
        /// Residual risk level.
        #[serde(default)]
        residual_risk: ResidualRisk,
    },
    /// Waive the direct control with compensating controls and documented residual risk.
    SkipWithJustification {
        /// Auditable engineering rationale.
        technical_rationale: String,
        /// Compensating control IDs to promote.
        #[serde(default)]
        compensating_controls: Vec<String>,
        /// Residual risk level.
        #[serde(default)]
        residual_risk: ResidualRisk,
    },
    /// Gate the control behind explicit operator confirmation or human quorum (`IntentSeal/v1`).
    GateBehindQuorum {
        /// Required quorum gate level.
        gate: HumanQuorumGate,
        /// Auditable engineering rationale.
        technical_rationale: String,
        /// Optional compensating controls active while awaiting human quorum.
        #[serde(default)]
        compensating_controls: Vec<String>,
        /// Residual risk level.
        #[serde(default)]
        residual_risk: ResidualRisk,
    },
}

/// Declarative conflict resolution rule attached to a [`Control`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictRule {
    /// Stable conflict rule identifier (for example, `"k8s-ip-forward"`).
    pub id: String,
    /// Footprint predicate determining when this conflict fires.
    pub when: FootprintPredicate,
    /// Human-readable description of the conflict condition.
    pub trigger_description: String,
    /// Solver resolution action.
    pub action: ConflictAction,
}

/// Target-specific concrete remediation snippet emitted by `shearwall-emit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationArtifact {
    /// Target emitter format slug (for example, `"sysctl"`, `"sdkconfig"`, `"nftables"`, `"k8s"`).
    pub target_format: String,
    /// Concrete configuration snippet or policy fragment.
    pub snippet: String,
    /// Reversible rollback guidance for this target artifact.
    #[serde(default)]
    pub rollback_hint: String,
}

/// Auditable ledger entry emitted whenever a control is adapted, gated, waived, or excluded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JustificationEntry {
    /// Control identifier to which this justification applies.
    pub control_id: String,
    /// Solver disposition assigned to the control.
    pub disposition: ControlDisposition,
    /// Deterministic description of the trigger condition or predicate.
    pub trigger_predicate: String,
    /// Auditable engineering rationale explaining the decision.
    pub technical_rationale: String,
    /// Compensating control IDs linked to mitigate residual risk.
    #[serde(default)]
    pub compensating_controls: Vec<String>,
    /// Assessed residual risk after applying compensating controls.
    #[serde(default)]
    pub residual_risk: ResidualRisk,
}

/// Complete declarative hardening control in the SHEARWALL Silicon-to-Supercluster catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Control {
    /// Globally unique control identifier (for example, `"MCU-001"`, `"KRN-004"`, `"HPC-002"`).
    pub id: String,
    /// Concise action-oriented title.
    pub title: String,
    /// Technical security rationale explaining what attack class this control mitigates.
    pub summary: String,
    /// Control domain among the 18 technical domains.
    pub domain: ControlDomain,
    /// Compute continuum tiers (`T0..T5`) where this control is applicable.
    pub compute_tiers: Vec<ComputeTier>,
    /// Minimum hardening profile required to activate this control (`L1..L4`).
    pub min_profile: HardeningProfile,
    /// Risk severity weighting.
    pub severity: Severity,
    /// Operational blast radius (`0..=100`).
    pub blast_radius: BlastRadius,
    /// Deterministic execution phase in topological playbook ordering.
    pub phase: ExecutionPhase,
    /// Whether this change can be rolled back cleanly (`false` for eFuses, RDP2, permanent locks).
    pub reversible: bool,
    /// Whether applying this control requires a host/device reboot.
    pub reboot_required: bool,
    /// Required human quorum or operator canary gate.
    #[serde(default)]
    pub quorum_gate: HumanQuorumGate,
    /// Implementation effort score (`1..=100`, where lower means quicker win).
    #[serde(default = "default_effort")]
    pub effort_score: u8,
    /// Prerequisite control IDs that must execute before this control in the DAG.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Footprint applicability predicate evaluated during Solver Phase 1.
    #[serde(default)]
    pub applicability: FootprintPredicate,
    /// Workload and resource conflict resolution rules evaluated during Solver Phase 2.
    #[serde(default)]
    pub conflicts: Vec<ConflictRule>,
    /// Structured clause-level mappings across the 55 global regulations and standards.
    #[serde(default)]
    pub regulations: Vec<RegulatoryRef>,
    /// Primary technical literature, CVE, RFC, and security research citations.
    #[serde(default)]
    pub sources: Vec<SourceRef>,
    /// Parent MITRE ATT&CK tactics mitigated (concise set of 1-3 parent tactics).
    #[serde(default)]
    pub attack_tactics: Vec<String>,
    /// Parent MITRE D3FEND defensive categories (for example, `"Harden"`, `"Isolate"`).
    #[serde(default)]
    pub d3fend_categories: Vec<String>,
    /// Whether this control directly mitigates a CISA KEV active exploitation vector.
    #[serde(default)]
    pub kev_priority: bool,
    /// Offline deterministic probe predicate evaluated against `SystemSnapshot::facts`.
    pub probe: ProbePredicate,
    /// Human-readable description of the compliant target state.
    pub expected_state: String,
    /// Multi-format remediation snippets for `shearwall-emit`.
    #[serde(default)]
    pub remediations: Vec<RemediationArtifact>,
    /// Rollback guidance or irreversibility warning.
    #[serde(default)]
    pub rollback_note: String,
}

const fn default_effort() -> u8 {
    25
}

impl Control {
    /// Returns a bounded non-zero effort score (`1..=100`) safe for priority division.
    #[must_use]
    pub const fn normalized_effort(&self) -> u32 {
        if self.effort_score == 0 {
            1
        } else if self.effort_score > 100 {
            100
        } else {
            self.effort_score as u32
        }
    }
}
