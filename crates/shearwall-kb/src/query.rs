//! Search query builder, case-insensitive full-text matcher across controls and
//! primary literature citations, and knowledge-base summary statistics.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use shearwall_core::{
    ComputeTier, Control, ControlDomain, FootprintPredicate, HardeningProfile, HumanQuorumGate,
    ProbePredicate, RegulationId, Severity, SourceKind, WorkloadTag,
};

use crate::KnowledgeBase;

/// Structured filter query for [`KnowledgeBase::search`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchQuery {
    /// Case-insensitive text filter matched across control ID, title, rationale,
    /// attack primitive, remediation summary, artifact snippet, probe key,
    /// regulatory clauses, and referenced primary-source titles and venues.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Optional compute tier filter (`T0..T5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<ComputeTier>,
    /// Optional technical control domain filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<ControlDomain>,
    /// Optional global regulation or standard filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regulation: Option<RegulationId>,
    /// Optional severity filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// Optional workload tag filter (matches required/excluded workloads and conflict triggers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<WorkloadTag>,
}

impl SearchQuery {
    /// Creates an empty unrestricted search query matching all controls.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the case-insensitive free-text filter.
    #[must_use]
    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.text = Some(text.into());
        self
    }

    /// Restricts results to controls targeting `tier`.
    #[must_use]
    pub const fn with_tier(mut self, tier: ComputeTier) -> Self {
        self.tier = Some(tier);
        self
    }

    /// Restricts results to controls in `domain`.
    #[must_use]
    pub const fn with_domain(mut self, domain: ControlDomain) -> Self {
        self.domain = Some(domain);
        self
    }

    /// Restricts results to controls mapped to `regulation`.
    #[must_use]
    pub const fn with_regulation(mut self, regulation: RegulationId) -> Self {
        self.regulation = Some(regulation);
        self
    }

    /// Restricts results to controls with `severity`.
    #[must_use]
    pub const fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = Some(severity);
        self
    }

    /// Restricts results to controls referencing `workload`.
    #[must_use]
    pub const fn with_workload(mut self, workload: WorkloadTag) -> Self {
        self.workload = Some(workload);
        self
    }
}

/// Deterministic summary statistics for the embedded SHEARWALL knowledge base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbStats {
    /// Total number of validated hardening controls.
    pub total_controls: usize,
    /// Total number of distinct technical domains represented.
    pub total_domains: usize,
    /// Total number of built-in reference target profiles.
    pub total_profiles: usize,
    /// Total number of validated primary-literature sources.
    pub total_sources: usize,
    /// Total number of validated real-world multi-step exploit chains.
    pub total_attack_chains: usize,
    /// Control count applicable to each compute tier (`T0..T5`).
    pub controls_by_tier: BTreeMap<ComputeTier, usize>,
    /// Control count per technical domain.
    pub controls_by_domain: BTreeMap<ControlDomain, usize>,
    /// Control count per severity level.
    pub controls_by_severity: BTreeMap<Severity, usize>,
    /// Control count per minimum hardening profile (`L1..L4`).
    pub controls_by_profile: BTreeMap<HardeningProfile, usize>,
    /// Primary-literature source count grouped by [`SourceKind`].
    pub sources_by_kind: BTreeMap<SourceKind, usize>,
    /// Number of distinct regulations and technical standards mapped across the catalog.
    pub total_regulations_covered: usize,
    /// Number of controls mapped to each regulation or standard.
    pub controls_by_regulation: BTreeMap<RegulationId, usize>,
    /// Total number of individual control-to-clause regulatory mappings.
    pub total_clause_mappings: usize,
    /// Total number of declarative workload conflict adaptation rules across all controls.
    pub total_conflict_rules: usize,
    /// Number of controls declaring at least one workload conflict rule.
    pub controls_with_conflicts: usize,
    /// Number of irreversible controls (for example, MCU eFuses, RDP2, SL5 locks).
    pub irreversible_controls: usize,
    /// Number of controls gated behind human quorum approval.
    pub quorum_gated_controls: usize,
    /// Number of controls flagged for active SSH/remote anti-lockout canary protection.
    pub anti_lockout_controls: usize,
    /// Number of controls tagged with CISA KEV active exploitation priority.
    pub kev_priority_controls: usize,
    /// Compile-time baked `BLAKE3` digest of the embedded corpus.
    pub corpus_blake3: String,
    /// Compile-time baked `SHA-256` digest of the embedded corpus.
    pub corpus_sha256: String,
}

/// Executes a structured [`SearchQuery`] against `kb`.
pub(crate) fn run_search<'a>(kb: &'a KnowledgeBase, query: &SearchQuery) -> Vec<&'a Control> {
    let tokens: Vec<String> = query
        .text
        .as_deref()
        .map(|raw| {
            raw.split_whitespace()
                .map(|tok| tok.to_ascii_lowercase())
                .filter(|tok| !tok.is_empty())
                .collect()
        })
        .unwrap_or_default();

    kb.controls()
        .iter()
        .filter(|ctrl| {
            if let Some(tier) = query.tier {
                if !ctrl.compute_tiers.contains(&tier) {
                    return false;
                }
            }
            if let Some(domain) = query.domain {
                if ctrl.domain != domain {
                    return false;
                }
            }
            if let Some(reg) = query.regulation {
                if !ctrl.regulations.iter().any(|r| r.regulation == reg) {
                    return false;
                }
            }
            if let Some(sev) = query.severity {
                if ctrl.severity != sev {
                    return false;
                }
            }
            if let Some(wl) = query.workload {
                if !control_matches_workload(kb, ctrl, wl) {
                    return false;
                }
            }
            tokens.is_empty() || control_matches_tokens(kb, ctrl, &tokens)
        })
        .collect()
}

/// Computes deterministic [`KbStats`] for `kb`.
pub(crate) fn compute_stats(kb: &KnowledgeBase) -> KbStats {
    let mut domains_seen: BTreeSet<ControlDomain> = BTreeSet::new();
    let mut controls_by_tier: BTreeMap<ComputeTier, usize> = BTreeMap::new();
    let mut controls_by_domain: BTreeMap<ControlDomain, usize> = BTreeMap::new();
    let mut controls_by_severity: BTreeMap<Severity, usize> = BTreeMap::new();
    let mut controls_by_profile: BTreeMap<HardeningProfile, usize> = BTreeMap::new();
    let mut controls_by_regulation: BTreeMap<RegulationId, usize> = BTreeMap::new();
    let mut sources_by_kind: BTreeMap<SourceKind, usize> = BTreeMap::new();

    for &tier in ComputeTier::ALL {
        controls_by_tier.insert(tier, 0);
    }

    let mut total_clause_mappings = 0usize;
    let mut total_conflict_rules = 0usize;
    let mut controls_with_conflicts = 0usize;
    let mut irreversible_controls = 0usize;
    let mut quorum_gated_controls = 0usize;
    let mut anti_lockout_controls = 0usize;
    let mut kev_priority_controls = 0usize;

    for ctrl in kb.controls() {
        domains_seen.insert(ctrl.domain);
        *controls_by_domain.entry(ctrl.domain).or_insert(0) += 1;
        *controls_by_severity.entry(ctrl.severity).or_insert(0) += 1;
        *controls_by_profile.entry(ctrl.min_profile).or_insert(0) += 1;

        for &tier in &ctrl.compute_tiers {
            *controls_by_tier.entry(tier).or_insert(0) += 1;
        }

        let mut regs_in_ctrl: BTreeSet<RegulationId> = BTreeSet::new();
        for r in &ctrl.regulations {
            total_clause_mappings += 1;
            regs_in_ctrl.insert(r.regulation);
        }
        for reg in regs_in_ctrl {
            *controls_by_regulation.entry(reg).or_insert(0) += 1;
        }

        if !ctrl.conflicts.is_empty() {
            controls_with_conflicts += 1;
            total_conflict_rules += ctrl.conflicts.len();
        }
        if !ctrl.reversible {
            irreversible_controls += 1;
        }
        if ctrl.quorum_gate == HumanQuorumGate::RequiresHumanQuorum {
            quorum_gated_controls += 1;
        }
        if kb
            .control_metadata(&ctrl.id)
            .is_some_and(|meta| meta.anti_lockout)
        {
            anti_lockout_controls += 1;
        }
        if ctrl.kev_priority {
            kev_priority_controls += 1;
        }
    }

    for src in kb.sources() {
        *sources_by_kind.entry(src.kind).or_insert(0) += 1;
    }

    KbStats {
        total_controls: kb.controls().len(),
        total_domains: domains_seen.len(),
        total_profiles: kb.profiles().len(),
        total_sources: kb.sources().len(),
        total_attack_chains: kb.attack_chains().len(),
        controls_by_tier,
        controls_by_domain,
        controls_by_severity,
        controls_by_profile,
        sources_by_kind,
        total_regulations_covered: controls_by_regulation.len(),
        controls_by_regulation,
        total_clause_mappings,
        total_conflict_rules,
        controls_with_conflicts,
        irreversible_controls,
        quorum_gated_controls,
        anti_lockout_controls,
        kev_priority_controls,
        corpus_blake3: kb.corpus_blake3().to_string(),
        corpus_sha256: kb.corpus_sha256().to_string(),
    }
}

fn control_matches_workload(kb: &KnowledgeBase, ctrl: &Control, workload: WorkloadTag) -> bool {
    if let Some(meta) = kb.control_metadata(&ctrl.id) {
        if meta.workloads_required.contains(&workload)
            || meta.workloads_excluded.contains(&workload)
        {
            return true;
        }
    }
    if predicate_mentions_workload(&ctrl.applicability, workload) {
        return true;
    }
    ctrl.conflicts
        .iter()
        .any(|cf| predicate_mentions_workload(&cf.when, workload))
}

fn predicate_mentions_workload(predicate: &FootprintPredicate, workload: WorkloadTag) -> bool {
    match predicate {
        FootprintPredicate::HasWorkload { workload: w }
        | FootprintPredicate::MissingWorkload { workload: w } => *w == workload,
        FootprintPredicate::HasAnyWorkload { workloads } => workloads.contains(&workload),
        FootprintPredicate::All { predicates } | FootprintPredicate::Any { predicates } => {
            predicates
                .iter()
                .any(|p| predicate_mentions_workload(p, workload))
        }
        FootprintPredicate::Not { predicate } => predicate_mentions_workload(predicate, workload),
        _ => false,
    }
}

fn control_matches_tokens(kb: &KnowledgeBase, ctrl: &Control, tokens: &[String]) -> bool {
    let mut haystack = String::with_capacity(512);
    push_lower(&mut haystack, &ctrl.id);
    push_lower(&mut haystack, &ctrl.title);
    push_lower(&mut haystack, &ctrl.summary);
    push_lower(&mut haystack, &ctrl.expected_state);
    push_lower(&mut haystack, &ctrl.rollback_note);
    push_lower(&mut haystack, ctrl.domain.slug());
    push_lower(&mut haystack, ctrl.domain.display_name());
    push_probe_keys(&mut haystack, &ctrl.probe);

    for rem in &ctrl.remediations {
        push_lower(&mut haystack, &rem.target_format);
        push_lower(&mut haystack, &rem.snippet);
    }
    for reg in &ctrl.regulations {
        push_lower(&mut haystack, reg.regulation.slug());
        push_lower(&mut haystack, &reg.clause);
    }
    if let Some(meta) = kb.control_metadata(&ctrl.id) {
        push_lower(&mut haystack, &meta.rationale);
        push_lower(&mut haystack, &meta.attack_primitive);
        push_lower(&mut haystack, &meta.remediation_summary);
        push_lower(&mut haystack, &meta.artifact_snippet);
        push_lower(&mut haystack, &meta.verify_cmd);
        push_lower(&mut haystack, &meta.probe_key);
    }
    for src in &ctrl.sources {
        push_lower(&mut haystack, &src.id);
        push_lower(&mut haystack, &src.title);
        if let Some(authors) = &src.authors_or_org {
            push_lower(&mut haystack, authors);
        }
        if let Some(cve) = &src.cve {
            push_lower(&mut haystack, cve);
        }
        if let Some(smeta) = kb.source_metadata(&src.id) {
            push_lower(&mut haystack, &smeta.venue);
            push_lower(&mut haystack, &smeta.summary);
        }
    }

    tokens.iter().all(|tok| haystack.contains(tok.as_str()))
}

fn push_lower(buf: &mut String, text: &str) {
    if !text.is_empty() {
        buf.push(' ');
        buf.push_str(&text.to_ascii_lowercase());
    }
}

fn push_probe_keys(buf: &mut String, probe: &ProbePredicate) {
    match probe {
        ProbePredicate::Eq { key, .. }
        | ProbePredicate::Ne { key, .. }
        | ProbePredicate::Gte { key, .. }
        | ProbePredicate::Lte { key, .. }
        | ProbePredicate::SemverGte { key, .. }
        | ProbePredicate::Contains { key, .. }
        | ProbePredicate::NotContains { key, .. }
        | ProbePredicate::InSet { key, .. }
        | ProbePredicate::BitmaskAll { key, .. }
        | ProbePredicate::Exists { key }
        | ProbePredicate::Absent { key } => push_lower(buf, key),
        ProbePredicate::All { predicates } | ProbePredicate::Any { predicates } => {
            for p in predicates {
                push_probe_keys(buf, p);
            }
        }
        ProbePredicate::Not { predicate } => push_probe_keys(buf, predicate),
        ProbePredicate::ManualVerify { instruction } => push_lower(buf, instruction),
    }
}
