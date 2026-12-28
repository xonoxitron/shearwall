#![forbid(unsafe_code)]
//! `shearwall-emit`: Pure-Rust, deterministic 20-target hardening artifact compiler,
//! dual-audience Human + AI-Agent report generator, archival print-ready Technical
//! Assurance Dossier renderer, and enterprise compliance exporter (SARIF 2.1.0,
//! NIST OSCAL 1.1.2, RFC 8785 Evidence Bundle).
//!
//! All emitters are 100% offline, deterministic, free of `unsafe` code, and emit
//! zero external network or CDN references in HTML/SVG outputs.

pub mod agent_reports;
pub mod compliance;
pub mod diff_report;
pub mod error;
pub mod html_reports;
pub mod human_reports;
pub mod mcu;
pub mod suite;
pub mod system;
pub mod types;
pub mod util;

pub use agent_reports::{
    emit_agent_report_json, emit_agents_md, emit_hardening_plan_md, emit_llms_txt, emit_skill_md,
};
pub use compliance::{emit_evidence_bundle_json, emit_oscal_112, emit_sarif_210};
pub use diff_report::{emit_diff_ansi, emit_diff_json, emit_diff_markdown};
pub use error::EmitError;
pub use html_reports::{
    emit_attack_sim_html, emit_attack_sim_json, emit_dashboard_html, emit_dossier_html,
};
pub use human_reports::{
    emit_ansi_terminal_report, emit_markdown_audit_report, emit_rtm_csv, emit_rtm_json,
};
pub use mcu::{
    emit_esp_sdkconfig, emit_lwip_opts_h, emit_mbedtls_config_h, emit_mcu_hardening_policy_h,
    emit_zephyr_prj_conf,
};
pub use shearwall_core;
pub use suite::emit_suite_policies;
pub use system::{
    emit_ansible_playbook, emit_cloud_init, emit_dockerfile_diff, emit_kubernetes_manifest,
    emit_nftables_rules, emit_redfish_slurm_conf, emit_sshd_config, emit_sysctl_conf,
    emit_systemd_drop_in, emit_terraform_hcl,
};
pub use types::{EmitContext, EmitTarget, EmittedArtifact, EmittedFile};

/// Unified entry point dispatching any [`EmitTarget`] against an [`EmitContext`].
///
/// Temporal diff targets (`DiffMarkdown`, `DiffAnsi`, `DiffJson`) require
/// [`EmitContext::diff`] to be populated and otherwise return
/// [`EmitError::MissingRequiredContext`].
pub fn emit_artifact(
    target: EmitTarget,
    ctx: &EmitContext<'_>,
) -> Result<EmittedArtifact, EmitError> {
    match target {
        // A. Tier 0 Bare-Metal MCU & RTOS Emitters
        EmitTarget::EspSdkconfig => emit_esp_sdkconfig(ctx),
        EmitTarget::ZephyrPrjConf => emit_zephyr_prj_conf(ctx),
        EmitTarget::LwipOptsH => emit_lwip_opts_h(ctx),
        EmitTarget::MbedtlsConfigH => emit_mbedtls_config_h(ctx),
        EmitTarget::McuHardeningPolicyH => emit_mcu_hardening_policy_h(ctx),

        // B. Tiers 1-5 System, Container, Cloud, AI-Host & Frontier Farm Emitters
        EmitTarget::SysctlConf => emit_sysctl_conf(ctx),
        EmitTarget::SshdConfig => emit_sshd_config(ctx),
        EmitTarget::SystemdDropIn => emit_systemd_drop_in(ctx),
        EmitTarget::NftablesRules => emit_nftables_rules(ctx),
        EmitTarget::AnsiblePlaybook => emit_ansible_playbook(ctx),
        EmitTarget::CloudInit => emit_cloud_init(ctx),
        EmitTarget::DockerfileDiff => emit_dockerfile_diff(ctx),
        EmitTarget::KubernetesManifest => emit_kubernetes_manifest(ctx),
        EmitTarget::TerraformHcl => emit_terraform_hcl(ctx),
        EmitTarget::RedfishSlurmConf => emit_redfish_slurm_conf(ctx),
        EmitTarget::SuitePolicies => emit_suite_policies(ctx),

        // C1. Human Executive & Engineering Reports + Archival Dossier
        EmitTarget::AnsiTerminalReport => emit_ansi_terminal_report(ctx),
        EmitTarget::MarkdownAuditReport => emit_markdown_audit_report(ctx),
        EmitTarget::DashboardHtml => emit_dashboard_html(ctx),
        EmitTarget::DossierHtml => emit_dossier_html(ctx),
        EmitTarget::RtmCsv => emit_rtm_csv(ctx),
        EmitTarget::RtmJson => emit_rtm_json(ctx),

        // C2. AI-Agent Continuous-Hardening Reports
        EmitTarget::AgentReportJson => emit_agent_report_json(ctx),
        EmitTarget::HardeningPlanMd => emit_hardening_plan_md(ctx),
        EmitTarget::AgentsMd => emit_agents_md(ctx),
        EmitTarget::LlmsTxt => emit_llms_txt(ctx),
        EmitTarget::SkillMd => emit_skill_md(ctx),

        // C3. Enterprise Compliance Interchange
        EmitTarget::Sarif210 => emit_sarif_210(ctx),
        EmitTarget::Oscal112 => emit_oscal_112(ctx),
        EmitTarget::EvidenceBundleJson => emit_evidence_bundle_json(ctx),

        // C4. Temporal Diff Reports
        EmitTarget::DiffMarkdown => {
            let diff = ctx.diff.ok_or(EmitError::MissingRequiredContext {
                target: target.slug(),
                field: "diff",
            })?;
            emit_diff_markdown(diff)
        }
        EmitTarget::DiffAnsi => {
            let diff = ctx.diff.ok_or(EmitError::MissingRequiredContext {
                target: target.slug(),
                field: "diff",
            })?;
            emit_diff_ansi(diff, ctx.use_ansi_color)
        }
        EmitTarget::DiffJson => {
            let diff = ctx.diff.ok_or(EmitError::MissingRequiredContext {
                target: target.slug(),
                field: "diff",
            })?;
            emit_diff_json(diff)
        }

        // C5. Exploit-Chain Kill Graph & Exact Minimum Control Cut Reports
        EmitTarget::AttackSimHtml => {
            let sim = ctx.attack_sim.ok_or(EmitError::MissingRequiredContext {
                target: target.slug(),
                field: "attack_sim",
            })?;
            emit_attack_sim_html(ctx, sim)
        }
        EmitTarget::AttackSimJson => {
            let sim = ctx.attack_sim.ok_or(EmitError::MissingRequiredContext {
                target: target.slug(),
                field: "attack_sim",
            })?;
            emit_attack_sim_json(sim)
        }
    }
}
