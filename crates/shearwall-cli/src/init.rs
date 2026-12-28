//! `shearwall init`: Zero-friction repository onboarding & CI/CD posture gate scaffolder.
//!
//! Auto-detects the repository's compute tier (`T0..T5`), writes a ready-to-commit
//! `shearwall.toml`, a 100% 40-char SHA-pinned `.github/workflows/shearwall-posture.yml`
//! (passing `SW-BLD-005` & `SW-BLD-006` out of the box!), an `AGENTS.md` hardening loop
//! section, and optionally starter 8-pillar suite policies (`--with-suite`).

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;
use shearwall_core::{assess_snapshot, ComputeTier, HardeningProfile, SolverOptions};
use shearwall_emit::{emit_artifact, EmitContext, EmitTarget};
use shearwall_kb::KnowledgeBase;
use shearwall_probe::{probe_target_dir, OfflineProbeOptions};

use crate::style::{green_bold, heading};
use crate::write_text_file;

/// Pinned official `actions/checkout` v4 commit SHA-40 (passes `SW-BLD-005`).
const ACTIONS_CHECKOUT_SHA40: &str = "11bd71901bbe5b1630ceea73d27597364c9af683";
/// Pinned official `github/codeql-action/upload-sarif` v3 commit SHA-40 (passes `SW-BLD-005`).
const CODEQL_UPLOAD_SARIF_SHA40: &str = "b5ebac60f50c2b93654128c6b98d8b7998f3f957";

/// Parameters controlling [`run_init`].
#[derive(Debug, Clone)]
pub struct InitParams {
    /// Target repository directory to scaffold (defaults to `.`).
    pub dir: PathBuf,
    /// Optional explicit compute tier (`None` = auto-detect from repo files).
    pub tier: Option<ComputeTier>,
    /// Hardening profile intensity (`L1..L4`).
    pub profile: HardeningProfile,
    /// Comma-separated required regulation slugs or `"all"`.
    pub regulations: String,
    /// Minimum posture score threshold enforced by CI workflow (`0..=100`).
    pub fail_under: u8,
    /// Also scaffold starter 8-pillar suite policies (`caplock.toml`, `bulkhead-hardening.toml`, `caisson-guard.csn`, `ironforge.toml`).
    pub with_suite: bool,
    /// Overwrite existing files if present.
    pub force: bool,
    /// Emit machine-readable JSON summary.
    pub as_json: bool,
    /// Enable ANSI terminal colors.
    pub color: bool,
}

/// Runs `shearwall init` and returns a concise summary (ANSI or JSON).
pub fn run_init(kb: &KnowledgeBase, params: &InitParams) -> Result<String, String> {
    if !params.dir.exists() {
        fs::create_dir_all(&params.dir).map_err(|e| {
            format!(
                "failed to create target directory '{}': {e}",
                params.dir.display()
            )
        })?;
    }

    let probe_opts = OfflineProbeOptions {
        profile: params.profile,
        tier_override: params.tier,
        ..OfflineProbeOptions::default()
    };
    let snap = probe_target_dir(&params.dir, &probe_opts).map_err(|e| e.to_string())?;
    let detected_tier = params.tier.unwrap_or(snap.footprint.tier);

    let mut written: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();

    // 1. shearwall.toml
    let toml_path = params.dir.join("shearwall.toml");
    let toml_content = build_shearwall_toml(detected_tier, params);
    write_if_allowed(
        &toml_path,
        &toml_content,
        params.force,
        &mut written,
        &mut skipped,
    )?;

    // 2. .github/workflows/shearwall-posture.yml (100% SHA-40 pinned + least-priv permissions)
    let wf_path = params
        .dir
        .join(".github")
        .join("workflows")
        .join("shearwall-posture.yml");
    let wf_content = build_github_workflow_yml(detected_tier, params);
    write_if_allowed(
        &wf_path,
        &wf_content,
        params.force,
        &mut written,
        &mut skipped,
    )?;

    // 3. AGENTS.md (create or leave intact unless --force)
    let agents_path = params.dir.join("AGENTS.md");
    let agents_content = build_agents_md_snippet(detected_tier, params);
    write_if_allowed(
        &agents_path,
        &agents_content,
        params.force,
        &mut written,
        &mut skipped,
    )?;

    // 4. Optional --with-suite starter policies
    if params.with_suite {
        let assess = assess_snapshot(&snap, kb.controls(), &SolverOptions::default())
            .map_err(|e| e.to_string())?;
        let ctx = EmitContext::new(&snap, &assess, kb.controls())
            .with_kb_corpus_blake3(kb.corpus_blake3())
            .with_ansi_color(false);
        let suite = emit_artifact(EmitTarget::SuitePolicies, &ctx).map_err(|e| e.to_string())?;
        let suite_dir = params.dir.join("security").join("suite");
        for f in suite.all_files() {
            let dest = suite_dir.join(&f.filename);
            write_if_allowed(&dest, &f.content, params.force, &mut written, &mut skipped)?;
        }
    }

    if params.as_json {
        let payload = json!({
            "schema_version": "shearwall.init/v1",
            "directory": params.dir.display().to_string(),
            "detected_tier": detected_tier.short_code(),
            "profile": params.profile.slug(),
            "regulations": params.regulations,
            "fail_under": params.fail_under,
            "files_written": written,
            "files_skipped": skipped,
        });
        return serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize init JSON: {e}"));
    }

    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "{}",
        heading(
            &format!(
                "SHEARWALL INIT COMPLETE  |  {}  |  {}",
                detected_tier.display_name(),
                params.profile.display_name()
            ),
            params.color
        )
    );
    let _ = writeln!(out, "  Directory    : {}", params.dir.display());
    let _ = writeln!(
        out,
        "  CI Gate      : --fail-under {} --regulation {} --fail-on-reachable-chain critical",
        params.fail_under, params.regulations
    );
    for p in &written {
        let _ = writeln!(out, "  {} {p}", green_bold("[WROTE]", params.color));
    }
    for p in &skipped {
        let _ = writeln!(out, "  [SKIP ] {p} (exists; pass --force to overwrite)");
    }
    let _ = writeln!(
        out,
        "\nNext steps:\n  1. shearwall assess --target-dir . --html shearwall-dashboard.html\n  2. shearwall attack-sim --target-dir . --out-html shearwall-attack-sim.html\n  3. git add shearwall.toml .github/workflows/shearwall-posture.yml AGENTS.md"
    );
    Ok(out)
}

fn write_if_allowed(
    path: &Path,
    content: &str,
    force: bool,
    written: &mut Vec<String>,
    skipped: &mut Vec<String>,
) -> Result<(), String> {
    if path.exists() && !force {
        skipped.push(path.display().to_string());
        return Ok(());
    }
    write_text_file(path, content)?;
    written.push(path.display().to_string());
    Ok(())
}

fn build_shearwall_toml(tier: ComputeTier, params: &InitParams) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "# SHEARWALL Repository Hardening & Regulatory Posture Policy"
    );
    let _ = writeln!(
        out,
        "# Generated by `shearwall init` (v{})",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(out, "schema_version = \"shearwall.config/v1\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "[target]");
    let _ = writeln!(out, "tier = \"{}\"", tier.short_code());
    let _ = writeln!(out, "profile = \"{}\"", params.profile.slug());
    let _ = writeln!(out, "redact = true");
    let _ = writeln!(out);
    let _ = writeln!(out, "[gates]");
    let _ = writeln!(out, "fail_under_pct = {}", params.fail_under);
    let _ = writeln!(out, "regulations = \"{}\"", params.regulations);
    let _ = writeln!(out, "fail_on_critical_blocker = true");
    let _ = writeln!(out, "fail_on_reachable_chain = \"critical\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "[artifacts]");
    let _ = writeln!(out, "dashboard_html = \"shearwall-dashboard.html\"");
    let _ = writeln!(out, "attack_sim_html = \"shearwall-attack-sim.html\"");
    let _ = writeln!(out, "sarif = \"shearwall.sarif\"");
    let _ = writeln!(out, "evidence_bundle = \"shearwall-evidence.json\"");
    out
}

fn build_github_workflow_yml(tier: ComputeTier, params: &InitParams) -> String {
    let reg = &params.regulations;
    let tier_code = tier.short_code();
    let profile_slug = params.profile.slug();
    let fail_under = params.fail_under;
    let ver = env!("CARGO_PKG_VERSION");

    format!(
        r#"name: SHEARWALL Security Posture & Exploit-Chain Gate

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  schedule:
    - cron: '0 6 * * 1'

permissions:
  contents: read
  security-events: write

concurrency:
  group: shearwall-posture-${{{{ github.ref }}}}
  cancel-in-progress: true

jobs:
  shearwall-posture:
    name: Posture, Regulations & Exploit-Chain Min-Cut
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - name: Checkout repository (pinned SHA-40, no persisted credentials)
        uses: actions/checkout@{ACTIONS_CHECKOUT_SHA40}
        with:
          persist-credentials: false

      - name: Install SHEARWALL v{ver} release binaries
        shell: bash
        run: |
          set -euo pipefail
          curl -fsSL "https://github.com/xonoxitron/shearwall/releases/download/v{ver}/shearwall-v{ver}-x86_64-unknown-linux-gnu.tar.gz" -o shearwall.tar.gz
          tar -xzf shearwall.tar.gz
          chmod +x shearwall shearwall-bridge
          sudo mv shearwall shearwall-bridge /usr/local/bin/

      - name: Run SHEARWALL Posture Assessment & SARIF Export
        shell: bash
        run: |
          set -euo pipefail
          shearwall assess \
            --target-dir . \
            --tier "{tier_code}" \
            --tier-profile "{profile_slug}" \
            --regulation "{reg}" \
            --sarif shearwall.sarif \
            --html shearwall-dashboard.html \
            --evidence-out shearwall-evidence.json \
            --fail-under {fail_under}

      - name: Run SHEARWALL Exploit-Chain Kill Graph & Exact Min-Cut Gate
        shell: bash
        run: |
          set -euo pipefail
          shearwall attack-sim \
            --target-dir . \
            --tier "{tier_code}" \
            --tier-profile "{profile_slug}" \
            --out-html shearwall-attack-sim.html \
            --fail-on-reachable critical

      - name: Upload SARIF 2.1.0 to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@{CODEQL_UPLOAD_SARIF_SHA40}
        with:
          sarif_file: shearwall.sarif
"#
    )
}

fn build_agents_md_snippet(tier: ComputeTier, params: &InitParams) -> String {
    format!(
        r#"# AGENTS.md - SHEARWALL Continuous Hardening Contract

This repository enforces deterministic hardening and regulatory posture checks via **SHEARWALL** (`tier = {}`, `profile = {}`).

## Mandatory Agent Workflow

1. **Before editing security-sensitive configs**:
   - Run `shearwall probe --target-dir . --out baseline.json`
   - Run `shearwall attack-sim --target-dir . --json` to compute the Exact Minimum Control Cut.
2. **Apply changes safely**:
   - Always preview via `shearwall apply --dry-run` before committing mutations.
   - Never bypass `--trusted-quorum-keys` or SSH anti-lockout canary gates.
3. **Verify zero regressions**:
   - Run `shearwall diff baseline.json . --fail-on-regression`
   - Run `shearwall-bridge --target-dir . --fail-under {} --fail-on-reachable-chain critical`
"#,
        tier.short_code(),
        params.profile.slug(),
        params.fail_under
    )
}
