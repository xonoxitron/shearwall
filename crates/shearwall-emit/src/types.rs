//! Core emitter types: [`EmitTarget`], [`EmitContext`], [`EmittedArtifact`], and [`EmittedFile`].

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use shearwall_core::canonical::{blake3_hex, sha256_hex};
use shearwall_core::{
    AssessmentReport, AttackSimReport, Control, EvidenceBundleV1, HardeningPlaybook, SnapshotDiff,
    SystemSnapshot,
};

use crate::error::EmitError;

/// All supported deterministic emitter targets across the 6-tier Silicon-to-Supercluster
/// continuum, dual-audience reports, technical assurance dossiers, compliance exports,
/// and temporal diffs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EmitTarget {
    // A. Tier 0 Bare-Metal MCU & RTOS Emitters (1-5)
    /// 1. ESP-IDF `sdkconfig.defaults` (Secure Boot v2, AES-XTS Flash Encryption, WPA3, TLS 1.3).
    EspSdkconfig,
    /// 2. Zephyr RTOS `prj.conf` (MCUboot signed OTA, MPU stack guard, TLS, TRNG).
    ZephyrPrjConf,
    /// 3. lwIP `lwipopts.h` (RFC 6528 TCP ISN randomization, SYN/frag/mempool anti-DoS caps).
    LwipOptsH,
    /// 4. mbedTLS `mbedtls_config.h` (TLS 1.3 AEAD-only, weak-crypto disable, SRAM-bounded).
    MbedtlsConfigH,
    /// 5. C99 `hardening_policy.h` (Host-pinning, CSRF, body cap, constant-time auth, glitch checks).
    McuHardeningPolicyH,

    // B. Tiers 1-5 System, Container, Cloud, AI-Host & Frontier Farm Emitters (6-16)
    /// 6. Linux `/etc/sysctl.d/99-shearwall.conf` (KSPP + workload-adapted conflict comments).
    SysctlConf,
    /// 7. OpenSSH `/etc/ssh/sshd_config.d/99-shearwall.conf` (PQ KEX, strict-kex, FIDO2, anti-lockout).
    SshdConfig,
    /// 8. Hardened `systemd` service drop-in (ProtectSystem, Landlock/seccomp, JIT-adapted MDWE).
    SystemdDropIn,
    /// 9. Default-deny `nftables.conf` ingress + egress allowlist + IMDS `169.254.169.254` block.
    NftablesRules,
    /// 10. Idempotent, tagged, check-mode-safe `shearwall-playbook.yml` Ansible playbook.
    AnsiblePlaybook,
    /// 11. Hardened `cloud-init.yaml` bootstrap specification.
    CloudInit,
    /// 12. Distroless, non-root, read-only, digest-pinned `Dockerfile` hardening diff.
    DockerfileDiff,
    /// 13. Kubernetes PSS Restricted + Cilium eBPF NetworkPolicy + Kyverno Cosign manifest.
    KubernetesManifest,
    /// 14. Terraform HCL guardrails (IMDSv2 hop-limit=1, KMS encryption, private endpoints, IAM boundary).
    TerraformHcl,
    /// 15. Tier 5 Frontier Farm bundle (`redfish_hardening.json`, `slurm_hardening.conf`, `opensm_pkeys.conf`, RAND SL3-SL5).
    RedfishSlurmConf,
    /// 16. Native 8-pillar `xonoxitron` suite policy bundle (`caplock.toml`, `bulkhead-hardening.toml`, `caisson-guard.csn`, `ironforge.toml`).
    SuitePolicies,

    // C1. Human Executive & Engineering Reports + Archival Dossier (17)
    /// 17a. Colored ANSI terminal posture dashboard with Regulatory Coverage Table.
    AnsiTerminalReport,
    /// 17b. Complete Markdown `AUDIT_REPORT.md`.
    MarkdownAuditReport,
    /// 17c. Standalone zero-JS, zero-CDN Dark/Light HTML + Inline SVG Posture Dashboard.
    DashboardHtml,
    /// 17d. Archival print-ready `@media print` zero-JS HTML+SVG Technical Assurance Dossier.
    DossierHtml,
    /// 17e. RFC 4180 CSV Clause-Level Requirements Traceability Matrix.
    RtmCsv,
    /// 17f. Machine-readable JSON Clause-Level Requirements Traceability Matrix.
    RtmJson,

    // C2. AI-Agent Continuous-Hardening Reports (18)
    /// 18a. Deterministic `shearwall.agent-report/v1` JSON continuous-hardening queue.
    AgentReportJson,
    /// 18b. Tailored `HARDENING_PLAN.md` phased remediation playbook.
    HardeningPlanMd,
    /// 18c. Tailored drop-in `AGENTS.md` operating invariants for coding agents.
    AgentsMd,
    /// 18d. Tailored `llms.txt` (`llmstxt.org`) concise agent index.
    LlmsTxt,
    /// 18e. Tailored `SKILL.md` (`agentskills.io`) progressive-disclosure agent skill.
    SkillMd,

    // C3. Enterprise Compliance Interchange (19)
    /// 19a. Strictly compliant OASIS SARIF 2.1.0 report.
    Sarif210,
    /// 19b. Strictly structured NIST OSCAL 1.1.2 Assessment Results JSON.
    Oscal112,
    /// 19c. Canonical RFC 8785 JCS `EvidenceBundleV1` JSON for offline `verify-evidence`.
    EvidenceBundleJson,

    // C4. Temporal Diff Reports (20)
    /// 20a. Temporal posture diff in Markdown format.
    DiffMarkdown,
    /// 20b. Temporal posture diff in colored ANSI terminal format.
    DiffAnsi,
    /// 20c. Temporal posture diff in structured JSON format.
    DiffJson,

    // C5. Exploit-Chain Kill Graph & Exact Minimum Control Cut Reports (21)
    /// 21a. Standalone zero-JS inline-SVG Exploit-Chain Kill Graph & Min-Cut ROI HTML report.
    AttackSimHtml,
    /// 21b. Machine-readable `shearwall.attack-sim/v1` JSON report.
    AttackSimJson,
}

impl EmitTarget {
    /// Complete ordered slice of every supported [`EmitTarget`].
    pub const ALL: &'static [Self] = &[
        Self::EspSdkconfig,
        Self::ZephyrPrjConf,
        Self::LwipOptsH,
        Self::MbedtlsConfigH,
        Self::McuHardeningPolicyH,
        Self::SysctlConf,
        Self::SshdConfig,
        Self::SystemdDropIn,
        Self::NftablesRules,
        Self::AnsiblePlaybook,
        Self::CloudInit,
        Self::DockerfileDiff,
        Self::KubernetesManifest,
        Self::TerraformHcl,
        Self::RedfishSlurmConf,
        Self::SuitePolicies,
        Self::AnsiTerminalReport,
        Self::MarkdownAuditReport,
        Self::DashboardHtml,
        Self::DossierHtml,
        Self::RtmCsv,
        Self::RtmJson,
        Self::AgentReportJson,
        Self::HardeningPlanMd,
        Self::AgentsMd,
        Self::LlmsTxt,
        Self::SkillMd,
        Self::Sarif210,
        Self::Oscal112,
        Self::EvidenceBundleJson,
        Self::DiffMarkdown,
        Self::DiffAnsi,
        Self::DiffJson,
        Self::AttackSimHtml,
        Self::AttackSimJson,
    ];

    /// Canonical kebab-case CLI slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::EspSdkconfig => "esp-sdkconfig",
            Self::ZephyrPrjConf => "zephyr-prj-conf",
            Self::LwipOptsH => "lwip-opts-h",
            Self::MbedtlsConfigH => "mbedtls-config-h",
            Self::McuHardeningPolicyH => "mcu-hardening-policy-h",
            Self::SysctlConf => "sysctl-conf",
            Self::SshdConfig => "sshd-config",
            Self::SystemdDropIn => "systemd-drop-in",
            Self::NftablesRules => "nftables-rules",
            Self::AnsiblePlaybook => "ansible-playbook",
            Self::CloudInit => "cloud-init",
            Self::DockerfileDiff => "dockerfile-diff",
            Self::KubernetesManifest => "kubernetes-manifest",
            Self::TerraformHcl => "terraform-hcl",
            Self::RedfishSlurmConf => "redfish-slurm-conf",
            Self::SuitePolicies => "suite-policies",
            Self::AnsiTerminalReport => "ansi-terminal-report",
            Self::MarkdownAuditReport => "markdown-audit-report",
            Self::DashboardHtml => "dashboard-html",
            Self::DossierHtml => "dossier-html",
            Self::RtmCsv => "rtm-csv",
            Self::RtmJson => "rtm-json",
            Self::AgentReportJson => "agent-report-json",
            Self::HardeningPlanMd => "hardening-plan-md",
            Self::AgentsMd => "agents-md",
            Self::LlmsTxt => "llms-txt",
            Self::SkillMd => "skill-md",
            Self::Sarif210 => "sarif-210",
            Self::Oscal112 => "oscal-112",
            Self::EvidenceBundleJson => "evidence-bundle-json",
            Self::DiffMarkdown => "diff-markdown",
            Self::DiffAnsi => "diff-ansi",
            Self::DiffJson => "diff-json",
            Self::AttackSimHtml => "attack-sim-html",
            Self::AttackSimJson => "attack-sim-json",
        }
    }

    /// Recommended output filename for this target.
    #[must_use]
    pub const fn default_filename(self) -> &'static str {
        match self {
            Self::EspSdkconfig => "sdkconfig.defaults",
            Self::ZephyrPrjConf => "prj.conf",
            Self::LwipOptsH => "lwipopts.h",
            Self::MbedtlsConfigH => "mbedtls_config.h",
            Self::McuHardeningPolicyH => "hardening_policy.h",
            Self::SysctlConf => "99-shearwall.conf",
            Self::SshdConfig => "99-shearwall.conf",
            Self::SystemdDropIn => "99-shearwall-hardening.conf",
            Self::NftablesRules => "nftables.conf",
            Self::AnsiblePlaybook => "shearwall-playbook.yml",
            Self::CloudInit => "cloud-init.yaml",
            Self::DockerfileDiff => "Dockerfile.shearwall.diff",
            Self::KubernetesManifest => "shearwall-k8s-hardening.yaml",
            Self::TerraformHcl => "shearwall_hardening.tf",
            Self::RedfishSlurmConf => "redfish-slurm-bundle.txt",
            Self::SuitePolicies => "xonoxitron-suite-policies.txt",
            Self::AnsiTerminalReport => "shearwall-posture.ansi",
            Self::MarkdownAuditReport => "AUDIT_REPORT.md",
            Self::DashboardHtml => "shearwall-dashboard.html",
            Self::DossierHtml => "shearwall-technical-dossier.html",
            Self::RtmCsv => "shearwall-rtm.csv",
            Self::RtmJson => "shearwall-rtm.json",
            Self::AgentReportJson => "agent-report.json",
            Self::HardeningPlanMd => "HARDENING_PLAN.md",
            Self::AgentsMd => "AGENTS.md",
            Self::LlmsTxt => "llms.txt",
            Self::SkillMd => "SKILL.md",
            Self::Sarif210 => "shearwall-audit.sarif.json",
            Self::Oscal112 => "shearwall-oscal-assessment-results.json",
            Self::EvidenceBundleJson => "shearwall-evidence-bundle.json",
            Self::DiffMarkdown => "SHEARWALL_DIFF.md",
            Self::DiffAnsi => "shearwall-diff.ansi",
            Self::DiffJson => "shearwall-diff.json",
            Self::AttackSimHtml => "shearwall-attack-sim.html",
            Self::AttackSimJson => "shearwall-attack-sim.json",
        }
    }

    /// Parses an [`EmitTarget`] from its canonical slug or CLI shorthand alias.
    pub fn from_slug(input: &str) -> Result<Self, EmitError> {
        let norm = input.trim().to_ascii_lowercase().replace('_', "-");
        match norm.as_str() {
            "esp-sdkconfig" | "sdkconfig" | "esp" => Ok(Self::EspSdkconfig),
            "zephyr-prj-conf" | "zephyr" | "prj-conf" => Ok(Self::ZephyrPrjConf),
            "lwip-opts-h" | "lwipopts" | "lwip" => Ok(Self::LwipOptsH),
            "mbedtls-config-h" | "mbedtls" => Ok(Self::MbedtlsConfigH),
            "mcu-hardening-policy-h" | "hardening-policy" | "mcu-policy" => {
                Ok(Self::McuHardeningPolicyH)
            }
            "sysctl-conf" | "sysctl" => Ok(Self::SysctlConf),
            "sshd-config" | "sshd" | "ssh" => Ok(Self::SshdConfig),
            "systemd-drop-in" | "systemd" => Ok(Self::SystemdDropIn),
            "nftables-rules" | "nftables" | "nft" => Ok(Self::NftablesRules),
            "ansible-playbook" | "ansible" => Ok(Self::AnsiblePlaybook),
            "cloud-init" | "cloudinit" => Ok(Self::CloudInit),
            "dockerfile-diff" | "dockerfile" => Ok(Self::DockerfileDiff),
            "kubernetes-manifest" | "kubernetes" | "k8s" => Ok(Self::KubernetesManifest),
            "terraform-hcl" | "terraform" | "tf" => Ok(Self::TerraformHcl),
            "redfish-slurm-conf" | "redfish-slurm" | "redfish" | "slurm" => {
                Ok(Self::RedfishSlurmConf)
            }
            "suite-policies" | "suite" => Ok(Self::SuitePolicies),
            "ansi-terminal-report" | "ansi" | "terminal" => Ok(Self::AnsiTerminalReport),
            "markdown-audit-report" | "markdown" | "audit-report" | "md" => {
                Ok(Self::MarkdownAuditReport)
            }
            "dashboard-html" | "html" | "dashboard" => Ok(Self::DashboardHtml),
            "dossier-html" | "dossier" => Ok(Self::DossierHtml),
            "rtm-csv" => Ok(Self::RtmCsv),
            "rtm-json" => Ok(Self::RtmJson),
            "agent-report-json" | "agent-report" | "agent-json" => Ok(Self::AgentReportJson),
            "hardening-plan-md" | "hardening-plan" => Ok(Self::HardeningPlanMd),
            "agents-md" | "agents" => Ok(Self::AgentsMd),
            "llms-txt" | "llms" => Ok(Self::LlmsTxt),
            "skill-md" | "skill" => Ok(Self::SkillMd),
            "sarif-210" | "sarif" | "sarif-2.1.0" => Ok(Self::Sarif210),
            "oscal-112" | "oscal" | "oscal-1.1.2" => Ok(Self::Oscal112),
            "evidence-bundle-json" | "evidence-bundle" | "evidence" => Ok(Self::EvidenceBundleJson),
            "diff-markdown" | "diff-md" => Ok(Self::DiffMarkdown),
            "diff-ansi" => Ok(Self::DiffAnsi),
            "diff-json" => Ok(Self::DiffJson),
            "attack-sim-html" | "attack-sim" | "kill-graph" => Ok(Self::AttackSimHtml),
            "attack-sim-json" => Ok(Self::AttackSimJson),
            _ => Err(EmitError::UnknownTarget(input.to_string())),
        }
    }
}

impl fmt::Display for EmitTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

impl FromStr for EmitTarget {
    type Err = EmitError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_slug(s)
    }
}

/// Immutable input bundle supplied to [`crate::emit_artifact`] and dedicated emitters.
#[derive(Debug, Clone)]
pub struct EmitContext<'a> {
    /// Sealed privacy-redacted system snapshot (footprint, provenance, observed facts).
    pub snapshot: &'a SystemSnapshot,
    /// Deterministic assessment report (scores, grade, verdicts, RTM, regulatory matrix, playbook).
    pub assessment: &'a AssessmentReport,
    /// Control catalog used for citations, remediation snippets, and rich metadata.
    pub controls: &'a [Control],
    /// Compile-time or caller-provided KB corpus BLAKE3 digest.
    pub kb_corpus_blake3: String,
    /// Optional pre-built [`EvidenceBundleV1`] for archival dossiers or evidence export.
    pub evidence_bundle: Option<&'a EvidenceBundleV1>,
    /// Optional temporal [`SnapshotDiff`] for archival dossiers and diff reports.
    pub diff: Option<&'a SnapshotDiff>,
    /// Optional [`AttackSimReport`] for Exploit-Chain Kill Graph & Min-Cut visualizers.
    pub attack_sim: Option<&'a AttackSimReport>,
    /// Optional systemd service unit name override for [`EmitTarget::SystemdDropIn`].
    pub service_name: Option<String>,
    /// Enables ANSI SGR colors in terminal report emitters (`true` by default).
    pub use_ansi_color: bool,
    /// Optional deterministic timestamp override (defaults to `snapshot.captured_at_unix`).
    pub generated_at_unix: Option<u64>,
    /// Tool version string stamped into reports, SARIF, and OSCAL metadata.
    pub tool_version: String,
}

impl<'a> EmitContext<'a> {
    /// Creates a new [`EmitContext`] with deterministic defaults.
    #[must_use]
    pub fn new(
        snapshot: &'a SystemSnapshot,
        assessment: &'a AssessmentReport,
        controls: &'a [Control],
    ) -> Self {
        Self {
            snapshot,
            assessment,
            controls,
            kb_corpus_blake3: shearwall_kb::KB_CORPUS_BLAKE3.to_string(),
            evidence_bundle: None,
            diff: None,
            attack_sim: None,
            service_name: None,
            use_ansi_color: true,
            generated_at_unix: None,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    /// Overrides the KB corpus BLAKE3 digest embedded in dossiers, OSCAL, and evidence bundles.
    #[must_use]
    pub fn with_kb_corpus_blake3(mut self, digest: impl Into<String>) -> Self {
        self.kb_corpus_blake3 = digest.into();
        self
    }

    /// Supplies a pre-built cryptographic [`EvidenceBundleV1`].
    #[must_use]
    pub const fn with_evidence_bundle(mut self, bundle: &'a EvidenceBundleV1) -> Self {
        self.evidence_bundle = Some(bundle);
        self
    }

    /// Supplies a temporal [`SnapshotDiff`] for archival dossiers and diff emitters.
    #[must_use]
    pub const fn with_diff(mut self, diff: &'a SnapshotDiff) -> Self {
        self.diff = Some(diff);
        self
    }

    /// Supplies an [`AttackSimReport`] for Kill-Graph HTML/JSON visualizers and dashboard cards.
    #[must_use]
    pub const fn with_attack_sim(mut self, sim: &'a AttackSimReport) -> Self {
        self.attack_sim = Some(sim);
        self
    }

    /// Overrides the target service unit name for `systemd` drop-in generation.
    #[must_use]
    pub fn with_service_name(mut self, service_name: impl Into<String>) -> Self {
        self.service_name = Some(service_name.into());
        self
    }

    /// Controls whether ANSI terminal reports include SGR color escape codes.
    #[must_use]
    pub const fn with_ansi_color(mut self, enabled: bool) -> Self {
        self.use_ansi_color = enabled;
        self
    }

    /// Overrides the deterministic UTC UNIX epoch timestamp stamped into reports.
    #[must_use]
    pub const fn with_generated_at_unix(mut self, unix_secs: u64) -> Self {
        self.generated_at_unix = Some(unix_secs);
        self
    }

    /// Overrides the tool version string embedded in SARIF, OSCAL, and report headers.
    #[must_use]
    pub fn with_tool_version(mut self, version: impl Into<String>) -> Self {
        self.tool_version = version.into();
        self
    }

    /// Returns the effective deterministic UNIX timestamp.
    #[must_use]
    pub const fn effective_timestamp(&self) -> u64 {
        match self.generated_at_unix {
            Some(ts) => ts,
            None => self.snapshot.captured_at_unix,
        }
    }

    /// Convenience accessor for the compiled [`HardeningPlaybook`].
    #[must_use]
    pub const fn playbook(&self) -> &'a HardeningPlaybook {
        &self.assessment.playbook
    }
}

/// A single named output file included in a multi-file emitter bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmittedFile {
    /// Relative filename (for example, `"caplock.toml"` or `"slurm_hardening.conf"`).
    pub filename: String,
    /// MIME media type.
    pub media_type: String,
    /// Deterministic UTF-8 file content.
    pub content: String,
    /// Lowercase hexadecimal BLAKE3 digest of `content`.
    pub blake3_digest: String,
}

impl EmittedFile {
    /// Constructs a new [`EmittedFile`] with automatically computed BLAKE3 digest.
    #[must_use]
    pub fn new(
        filename: impl Into<String>,
        media_type: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        let body = content.into();
        let digest = blake3_hex(body.as_bytes());
        Self {
            filename: filename.into(),
            media_type: media_type.into(),
            content: body,
            blake3_digest: digest,
        }
    }
}

/// Complete deterministic artifact returned by [`crate::emit_artifact`] and dedicated builders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmittedArtifact {
    /// Target emitter that generated this artifact.
    pub target: EmitTarget,
    /// Recommended primary filename.
    pub filename: String,
    /// Optional recommended installation path on target infrastructure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_path: Option<String>,
    /// MIME media type of `content`.
    pub media_type: String,
    /// Primary deterministic UTF-8 artifact content.
    pub content: String,
    /// Lowercase hexadecimal BLAKE3 digest of `content`.
    pub blake3_digest: String,
    /// Lowercase hexadecimal SHA-256 digest of `content`.
    pub sha256_digest: String,
    /// Companion files for multi-file bundle targets (e.g. `RedfishSlurmConf`, `SuitePolicies`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub companion_files: Vec<EmittedFile>,
    /// Non-fatal operational notices or conflict-adaptation warnings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl EmittedArtifact {
    /// Creates an [`EmittedArtifact`] and computes its `BLAKE3` and `SHA-256` digests.
    #[must_use]
    pub fn new(
        target: EmitTarget,
        filename: impl Into<String>,
        recommended_path: Option<String>,
        media_type: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        let body = content.into();
        let b3 = blake3_hex(body.as_bytes());
        let s256 = sha256_hex(body.as_bytes());
        Self {
            target,
            filename: filename.into(),
            recommended_path,
            media_type: media_type.into(),
            content: body,
            blake3_digest: b3,
            sha256_digest: s256,
            companion_files: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// Attaches companion files to this artifact.
    #[must_use]
    pub fn with_companions(mut self, files: Vec<EmittedFile>) -> Self {
        self.companion_files = files;
        self
    }

    /// Attaches operational warnings to this artifact.
    #[must_use]
    pub fn with_warnings(mut self, warnings: Vec<String>) -> Self {
        self.warnings = warnings;
        self
    }

    /// Looks up a named companion file by exact filename.
    #[must_use]
    pub fn file(&self, filename: &str) -> Option<&EmittedFile> {
        self.companion_files.iter().find(|f| f.filename == filename)
    }

    /// Returns all concrete files represented by this artifact (companion files if present,
    /// otherwise a single-element vector containing the primary file).
    #[must_use]
    pub fn all_files(&self) -> Vec<EmittedFile> {
        if !self.companion_files.is_empty() {
            return self.companion_files.clone();
        }
        vec![EmittedFile {
            filename: self.filename.clone(),
            media_type: self.media_type.clone(),
            content: self.content.clone(),
            blake3_digest: self.blake3_digest.clone(),
        }]
    }
}
