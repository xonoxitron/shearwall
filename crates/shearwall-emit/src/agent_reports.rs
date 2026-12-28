//! Target 18: AI-Agent continuous-hardening reports (`AgentReportJson`,
//! `HardeningPlanMd`, `AgentsMd`, `LlmsTxt`, and `SkillMd`).

use std::collections::BTreeMap;
use std::fmt::Write;

use serde::Serialize;
use shearwall_core::{
    Control, ControlAssessment, ControlDisposition, ExecutionPhase, HumanQuorumGate,
    JustificationEntry, SourceRef,
};

use crate::error::EmitError;
use crate::types::{EmitContext, EmitTarget, EmittedArtifact};
use crate::util::{
    disposition_label, format_bps_pct, format_unix_iso8601, index_controls, short_digest,
};

/// 18a. Emits the deterministic `shearwall.agent-report/v1` JSON report enabling any
/// autonomous AI agent to execute prioritized, anti-lockout-safe continuous hardening loops.
pub fn emit_agent_report_json(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    #[derive(Serialize)]
    struct RegCoverageDetail<'a> {
        regulation: &'static str,
        full_name: &'static str,
        status: &'static str,
        coverage_bps: u16,
        coverage_pct: u8,
        applicable_clauses: u32,
        covered_clauses: u32,
        compensated_clauses: u32,
        blocking_criticals: u32,
        missing_clauses: Vec<String>,
        top_remediation_ids: &'a [String],
    }

    #[derive(Serialize)]
    struct RegCoverageSection<'a> {
        covered: Vec<&'static str>,
        partially_covered: Vec<&'static str>,
        uncovered: Vec<&'static str>,
        not_applicable: Vec<&'static str>,
        details: Vec<RegCoverageDetail<'a>>,
    }

    #[derive(Serialize)]
    struct PriorityQueueItem<'a> {
        priority_rank: usize,
        control_id: &'a str,
        title: &'a str,
        domain: &'static str,
        severity: &'static str,
        risk_reduction: u32,
        effort_score: u8,
        priority_score: u32,
        phase: ExecutionPhase,
        observed: String,
        expected: &'a str,
        blast_radius: u8,
        requires_quorum: bool,
        anti_lockout: bool,
        artifact_kind: String,
        artifact_snippet: String,
        verify_cmd: String,
        rollback_cmd: String,
        clauses_closed: Vec<String>,
        source_refs: Vec<&'a SourceRef>,
    }

    #[derive(Serialize)]
    struct AgentReportV1<'a> {
        schema_version: &'static str,
        generated_at: String,
        tool_version: &'a str,
        snapshot_blake3: &'a str,
        snapshot_sha256: &'a str,
        kb_corpus_blake3: &'a str,
        tier: &'static str,
        profile: &'static str,
        posture_score: f64,
        posture_score_bps: u16,
        posture_score_pct: u8,
        grade: &'static str,
        ssh_canary_required: bool,
        reboot_required: bool,
        regulatory_coverage: RegCoverageSection<'a>,
        priority_queue: Vec<PriorityQueueItem<'a>>,
        conflict_adaptations: Vec<&'a JustificationEntry>,
        next_loop_command: String,
    }

    let ctrl_map = index_controls(ctx.controls);
    let assess_map: BTreeMap<&str, &ControlAssessment> = ctx
        .assessment
        .control_assessments
        .iter()
        .map(|a| (a.control_id.as_str(), a))
        .collect();

    let rc = &ctx.assessment.regulatory_coverage;
    let details: Vec<RegCoverageDetail<'_>> = rc
        .verdicts
        .values()
        .filter(|v| v.applicable_clauses > 0)
        .map(|v| RegCoverageDetail {
            regulation: v.regulation_id.slug(),
            full_name: v.regulation_id.metadata().full_name,
            status: match v.status {
                shearwall_core::CoverageStatus::Covered => "covered",
                shearwall_core::CoverageStatus::PartiallyCovered => "partially_covered",
                shearwall_core::CoverageStatus::Uncovered => "uncovered",
                shearwall_core::CoverageStatus::NotApplicable => "not_applicable",
            },
            coverage_bps: v.coverage_bps,
            coverage_pct: v.coverage_pct,
            applicable_clauses: v.applicable_clauses,
            covered_clauses: v.covered_clauses,
            compensated_clauses: v.compensated_clauses,
            blocking_criticals: v.blocking_criticals,
            missing_clauses: v.missing_clauses.iter().map(|m| m.clause.clone()).collect(),
            top_remediation_ids: &v.top_remediation_ids,
        })
        .collect();

    let regulatory_coverage = RegCoverageSection {
        covered: rc.covered.iter().map(|r| r.slug()).collect(),
        partially_covered: rc.partially_covered.iter().map(|r| r.slug()).collect(),
        uncovered: rc.uncovered.iter().map(|r| r.slug()).collect(),
        not_applicable: rc.not_applicable.iter().map(|r| r.slug()).collect(),
        details,
    };

    let priority_queue: Vec<PriorityQueueItem<'_>> = ctx
        .assessment
        .remediation_queue
        .iter()
        .map(|item| {
            let ctrl = ctrl_map.get(item.control_id.as_str()).copied();
            let ca = assess_map.get(item.control_id.as_str()).copied();

            let observed = ca
                .map(|a| a.observed_summary.clone())
                .unwrap_or_else(|| String::from("Evidence unavailable"));

            let requires_quorum = item.quorum_gate == HumanQuorumGate::RequiresHumanQuorum
                || ctrl.is_some_and(|c| !c.reversible);
            let anti_lockout = item.quorum_gate == HumanQuorumGate::OperatorCanary;

            let (artifact_kind, artifact_snippet, rollback_hint) = ctrl
                .and_then(|c| c.remediations.first())
                .map(|r| {
                    (
                        r.target_format.clone(),
                        r.snippet.clone(),
                        r.rollback_hint.clone(),
                    )
                })
                .unwrap_or_else(|| {
                    (
                        default_artifact_kind_for_tier(ctx.assessment.tier).to_string(),
                        item.expected_state.clone(),
                        String::new(),
                    )
                });

            let verify_cmd = build_verify_cmd(item.control_id.as_str(), ca, ctrl);
            let rollback_cmd = build_rollback_cmd(item.control_id.as_str(), ctrl, &rollback_hint);

            let mut clauses_closed: Vec<String> = ctrl
                .map(|c| {
                    c.regulations
                        .iter()
                        .map(|r| format!("{}:{}", r.regulation.slug(), r.clause))
                        .collect()
                })
                .unwrap_or_default();
            clauses_closed.sort();
            clauses_closed.dedup();

            let source_refs: Vec<&SourceRef> =
                ctrl.map(|c| c.sources.iter().collect()).unwrap_or_default();

            PriorityQueueItem {
                priority_rank: item.priority_rank,
                control_id: &item.control_id,
                title: &item.title,
                domain: item.domain.slug(),
                severity: item.severity.slug(),
                risk_reduction: item.risk_reduction,
                effort_score: item.effort_score,
                priority_score: item.priority_score,
                phase: item.phase,
                observed,
                expected: &item.expected_state,
                blast_radius: item.blast_radius.score(),
                requires_quorum,
                anti_lockout,
                artifact_kind,
                artifact_snippet,
                verify_cmd,
                rollback_cmd,
                clauses_closed,
                source_refs,
            }
        })
        .collect();

    let conflict_adaptations: Vec<&JustificationEntry> = ctx
        .assessment
        .justifications
        .iter()
        .filter(|j| j.disposition != ControlDisposition::NotApplicable)
        .collect();

    let next_loop_command = if let Some(top) = priority_queue.first() {
        format!(
            "shearwall explain {} && shearwall apply --dry-run && shearwall probe --out snapshot-next.json && shearwall diff snapshot-prev.json snapshot-next.json --fail-on-regression",
            top.control_id
        )
    } else {
        String::from(
            "shearwall probe --out snapshot-next.json && shearwall diff snapshot-prev.json snapshot-next.json --fail-on-regression",
        )
    };

    let report = AgentReportV1 {
        schema_version: "shearwall.agent-report/v1",
        generated_at: format_unix_iso8601(ctx.effective_timestamp()),
        tool_version: &ctx.tool_version,
        snapshot_blake3: &ctx.snapshot.blake3_digest,
        snapshot_sha256: &ctx.snapshot.sha256_digest,
        kb_corpus_blake3: &ctx.kb_corpus_blake3,
        tier: ctx.assessment.tier.slug(),
        profile: ctx.assessment.profile.slug(),
        posture_score: f64::from(ctx.assessment.overall_score_bps) / 100.0,
        posture_score_bps: ctx.assessment.overall_score_bps,
        posture_score_pct: ctx.assessment.overall_score_pct,
        grade: ctx.assessment.grade.as_str(),
        ssh_canary_required: ctx.assessment.playbook.ssh_canary_required,
        reboot_required: ctx.assessment.playbook.reboot_required,
        regulatory_coverage,
        priority_queue,
        conflict_adaptations,
        next_loop_command,
    };

    let json = serde_json::to_string_pretty(&report)?;
    Ok(EmittedArtifact::new(
        EmitTarget::AgentReportJson,
        "agent-report.json",
        None,
        "application/json",
        json,
    ))
}

/// 18b. Emits a tailored, phased `HARDENING_PLAN.md` execution playbook for this exact system.
pub fn emit_hardening_plan_md(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "# SHEARWALL Tailored Hardening Execution Plan");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **Target**: `{}` | **Tier**: `{}` | **Profile**: `{}`",
        ctx.snapshot.collector.target_label,
        ctx.assessment.tier.display_name(),
        ctx.assessment.profile.display_name()
    );
    let _ = writeln!(
        out,
        "- **Current Posture**: **{}** (`{}`) | **Open Gaps**: `{}` | **Blast Radius Sum**: `{}`",
        ctx.assessment.grade,
        format_bps_pct(ctx.assessment.overall_score_bps),
        ctx.assessment.remediation_queue.len(),
        ctx.assessment.playbook.cumulative_blast_radius
    );
    let _ = writeln!(
        out,
        "- **Safety Gates**: `ssh_canary_required={}` | `reboot_required={}` | `gated_quorum={}`",
        ctx.assessment.playbook.ssh_canary_required,
        ctx.assessment.playbook.reboot_required,
        ctx.assessment.playbook.gated_quorum_ids.len()
    );
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "## Prioritized Remediation Queue (Ranked by Risk Reduction / Effort)"
    );
    let _ = writeln!(out);
    if ctx.assessment.remediation_queue.is_empty() {
        let _ = writeln!(
            out,
            "All evaluated controls are currently compliant or safely adapted. Continue periodic drift verification with `shearwall diff`."
        );
    } else {
        for action in &ctx.assessment.remediation_queue {
            let gate_note = match action.quorum_gate {
                HumanQuorumGate::RequiresHumanQuorum => " [REQUIRES HUMAN QUORUM / IntentSeal/v1]",
                HumanQuorumGate::OperatorCanary => " [ANTI-LOCKOUT CANARY]",
                HumanQuorumGate::None => "",
            };
            let _ = writeln!(
                out,
                "### {}. `[{}]` {} ({}){gate_note}",
                action.priority_rank,
                action.control_id,
                action.title,
                action.severity.slug().to_ascii_uppercase()
            );
            let _ = writeln!(
                out,
                "- **Domain**: `{}` | **Phase**: `{:?}` | **Blast Radius**: `{}` | **Effort**: `{}` | **Priority Score**: `{}`",
                action.domain.display_name(),
                action.phase,
                action.blast_radius,
                action.effort_score,
                action.priority_score
            );
            let _ = writeln!(out, "- **Target State**: {}", action.expected_state);
            let _ = writeln!(out, "- **Quick Fix**: `{}`", action.quick_fix_summary);
            if !action.regulations_impacted.is_empty() {
                let slugs: Vec<&str> = action
                    .regulations_impacted
                    .iter()
                    .map(|r| r.slug())
                    .collect();
                let _ = writeln!(out, "- **Regulations Improved**: `{}`", slugs.join(", "));
            }
            let _ = writeln!(out);
        }
    }

    let _ = writeln!(out, "## Conflict-DAG Adaptations & Non-Breakage Guarantees");
    let _ = writeln!(out);
    let adapted: Vec<_> = ctx
        .assessment
        .justifications
        .iter()
        .filter(|j| j.disposition != ControlDisposition::NotApplicable)
        .collect();
    if adapted.is_empty() {
        let _ = writeln!(
            out,
            "_No workload conflicts required solver adaptation on this footprint._"
        );
    } else {
        for j in adapted {
            let _ = writeln!(
                out,
                "- **`{}` (`{}`)**: {} _(trigger: `{}`; compensating: `{}`)_",
                j.control_id,
                disposition_label(j.disposition),
                j.technical_rationale,
                j.trigger_predicate,
                if j.compensating_controls.is_empty() {
                    String::from("none")
                } else {
                    j.compensating_controls.join(", ")
                }
            );
        }
    }

    Ok(EmittedArtifact::new(
        EmitTarget::HardeningPlanMd,
        "HARDENING_PLAN.md",
        None,
        "text/markdown",
        out,
    ))
}

/// 18c. Emits a tailored drop-in `AGENTS.md` giving autonomous coding/SecOps agents strict
/// safety invariants, conflict rules, and continuous verification instructions for this target.
pub fn emit_agents_md(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let fp = &ctx.snapshot.footprint;
    let workloads: Vec<&str> = fp.workloads.iter().map(|w| w.slug()).collect();

    let mut out = String::with_capacity(3072);
    let _ = writeln!(
        out,
        "# AGENTS.md - SHEARWALL Autonomous Hardening Guardrails"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Target: `{}` | Tier: `{}` | Profile: `{}` | Current Grade: **{} ({})**",
        ctx.snapshot.collector.target_label,
        ctx.assessment.tier.short_code(),
        ctx.assessment.profile.slug(),
        ctx.assessment.grade,
        format_bps_pct(ctx.assessment.overall_score_bps)
    );
    let _ = writeln!(
        out,
        "Snapshot BLAKE3: `{}` | Detected Workloads: `{}`",
        short_digest(&ctx.snapshot.blake3_digest, 16),
        if workloads.is_empty() {
            String::from("none")
        } else {
            workloads.join(", ")
        }
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Mandatory Agent Safety Invariants");
    let _ = writeln!(out, "1. **Always Dry-Run First**: Run `shearwall apply --dry-run` and inspect blast radius before any mutation.");
    let _ = writeln!(out, "2. **Respect Human Quorum Gates**: NEVER execute irreversible controls (`eFuse`, `JTAG/RDP2`, `SL5 vault lock`) without a verified `IntentSeal/v1` human quorum.");
    let _ = writeln!(out, "3. **Preserve Remote Admin Access**: Keep SSH anti-lockout canary enabled (`preserve_ssh_session={}`); validate `sshd -t` and `nft -c -f` before reload.", fp.constraints.preserve_ssh_session);
    let _ = writeln!(out, "4. **Closed-Loop Verification**: After every change, execute `shearwall probe -> shearwall audit -> shearwall diff --fail-on-regression`.");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "## Active Footprint Conflict Constraints (Do Not Violate)"
    );
    let active_just: Vec<_> = ctx
        .assessment
        .justifications
        .iter()
        .filter(|j| j.disposition != ControlDisposition::NotApplicable)
        .collect();
    if active_just.is_empty() {
        let _ = writeln!(
            out,
            "- Standard baseline enforcement applies; no special workload exemptions active."
        );
    } else {
        for j in active_just {
            let _ = writeln!(
                out,
                "- `{}` (`{}`): {}",
                j.control_id,
                disposition_label(j.disposition),
                j.technical_rationale
            );
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Top Current Remediation Priorities");
    for action in ctx.assessment.remediation_queue.iter().take(8) {
        let _ = writeln!(
            out,
            "- #{}: `{}` ({}, blast={}, effort={}): {}",
            action.priority_rank,
            action.control_id,
            action.severity.slug(),
            action.blast_radius.score(),
            action.effort_score,
            action.title
        );
    }

    Ok(EmittedArtifact::new(
        EmitTarget::AgentsMd,
        "AGENTS.md",
        None,
        "text/markdown",
        out,
    ))
}

/// 18d. Emits a tailored `llms.txt` (`llmstxt.org`) concise index for this target's posture and gaps.
pub fn emit_llms_txt(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let rc = &ctx.assessment.regulatory_coverage;
    let covered: Vec<&str> = rc.covered.iter().map(|r| r.slug()).collect();
    let partial: Vec<&str> = rc.partially_covered.iter().map(|r| r.slug()).collect();
    let uncovered: Vec<&str> = rc.uncovered.iter().map(|r| r.slug()).collect();

    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# SHEARWALL Target Posture Index ({})",
        ctx.snapshot.collector.target_label
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "> Deterministic hardening snapshot `{}` ({}, {}, Grade {} / {}).",
        short_digest(&ctx.snapshot.blake3_digest, 16),
        ctx.assessment.tier.short_code(),
        ctx.assessment.profile.slug(),
        ctx.assessment.grade,
        format_bps_pct(ctx.assessment.overall_score_bps)
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Regulatory Coverage Summary");
    let _ = writeln!(
        out,
        "- Covered ({}): {}",
        covered.len(),
        if covered.is_empty() {
            String::from("none")
        } else {
            covered.join(", ")
        }
    );
    let _ = writeln!(
        out,
        "- Partially Covered ({}): {}",
        partial.len(),
        if partial.is_empty() {
            String::from("none")
        } else {
            partial.join(", ")
        }
    );
    let _ = writeln!(
        out,
        "- Uncovered ({}): {}",
        uncovered.len(),
        if uncovered.is_empty() {
            String::from("none")
        } else {
            uncovered.join(", ")
        }
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Top Priority Gaps");
    for action in ctx.assessment.remediation_queue.iter().take(10) {
        let _ = writeln!(
            out,
            "- [{}] {} ({}, blast {}): {}",
            action.control_id,
            action.title,
            action.severity.slug(),
            action.blast_radius.score(),
            action.expected_state
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Continuous Loop Commands");
    let _ = writeln!(out, "- `shearwall probe --out snapshot-next.json`");
    let _ = writeln!(
        out,
        "- `shearwall audit --snapshot snapshot-next.json --regulation all`"
    );
    let _ = writeln!(
        out,
        "- `shearwall diff snapshot-prev.json snapshot-next.json --fail-on-regression`"
    );

    Ok(EmittedArtifact::new(
        EmitTarget::LlmsTxt,
        "llms.txt",
        None,
        "text/plain",
        out,
    ))
}

/// 18e. Emits a tailored `SKILL.md` (`agentskills.io`) progressive-disclosure skill for this target.
pub fn emit_skill_md(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let tier = ctx.assessment.tier.short_code();
    let profile = ctx.assessment.profile.slug();
    let mut out = String::with_capacity(2560);
    let _ = writeln!(out, "---");
    let _ = writeln!(out, "name: shearwall-harden-{}", tier.to_ascii_lowercase());
    let _ = writeln!(
        out,
        "description: Deterministic SHEARWALL hardening workflow for {} ({}) target '{}' (Grade {}, {} open gaps).",
        tier,
        profile,
        ctx.snapshot.collector.target_label,
        ctx.assessment.grade,
        ctx.assessment.remediation_queue.len()
    );
    let _ = writeln!(out, "---");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "# SHEARWALL Target Hardening Skill ({tier} / {profile})"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Workflow");
    let _ = writeln!(out, "1. Capture a privacy-redacted baseline snapshot via MCP `probe_snapshot` or `shearwall probe`.");
    let _ = writeln!(out, "2. Evaluate global regulatory coverage (`assess_snapshot` / `regulatory_matrix`) and inspect `agent-report.json`.");
    let _ = writeln!(out, "3. Apply highest-leverage non-quorum remediations in dry-run mode first, verifying syntax and anti-lockout guards.");
    let _ = writeln!(
        out,
        "4. Re-probe and run `diff_snapshots` with regression gating enabled."
    );
    let _ = writeln!(out, "5. Export archival `dossier-html`, `rtm-csv`, `sarif`, `oscal`, and canonical `evidence-bundle` for independent offline verification (`verify-evidence`).");
    let _ = writeln!(out);
    let _ = writeln!(out, "## Immediate Gap Checklist");
    for action in ctx.assessment.remediation_queue.iter().take(6) {
        let _ = writeln!(
            out,
            "- [ ] `{}` ({}): {}",
            action.control_id,
            action.severity.slug(),
            action.title
        );
    }

    Ok(EmittedArtifact::new(
        EmitTarget::SkillMd,
        "SKILL.md",
        None,
        "text/markdown",
        out,
    ))
}

const fn default_artifact_kind_for_tier(tier: shearwall_core::ComputeTier) -> &'static str {
    match tier {
        shearwall_core::ComputeTier::T0BareMetalMcu => "sdkconfig",
        shearwall_core::ComputeTier::T1EmbeddedLinux => "sysctl",
        shearwall_core::ComputeTier::T2WorkstationServer => "sysctl",
        shearwall_core::ComputeTier::T3ContainerK8sCloud => "kubernetes",
        shearwall_core::ComputeTier::T4AiAgentMcpHost => "suite-policies",
        shearwall_core::ComputeTier::T5FrontierSupercluster => "redfish-slurm",
    }
}

fn build_verify_cmd(
    control_id: &str,
    ca: Option<&ControlAssessment>,
    ctrl: Option<&Control>,
) -> String {
    if let Some(assessment) = ca {
        if let Some(first_key) = assessment.checked_fact_keys.first() {
            if let Some(sysctl_key) = first_key.strip_prefix("sysctl.") {
                return format!("sysctl -n {sysctl_key}");
            }
            return format!("shearwall assess --control {control_id} --json");
        }
    }
    let _ = ctrl;
    format!("shearwall explain {control_id}")
}

fn build_rollback_cmd(control_id: &str, ctrl: Option<&Control>, rollback_hint: &str) -> String {
    if !rollback_hint.trim().is_empty() {
        return rollback_hint.to_string();
    }
    if let Some(c) = ctrl {
        if !c.rollback_note.trim().is_empty() {
            return c.rollback_note.clone();
        }
        if !c.reversible {
            return format!(
                "IRREVERSIBLE ({control_id}): hardware/quorum lock cannot be rolled back once committed"
            );
        }
    }
    String::from(
        "shearwall rollback --receipt <receipt.json> --journal <journal_dir> --root <root_dir>",
    )
}
