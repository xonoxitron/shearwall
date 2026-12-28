# AGENTS.md: SHEARWALL Engineering & Autonomous Hardening Contract

This document defines the architectural invariants, safety boundaries, and mandatory verification gates for autonomous coding and infrastructure-hardening agents working with **SHEARWALL** (`v0.1.0`, `https://github.com/xonoxitron/shearwall`).

---

## 1. Non-Negotiable Engineering Invariants

1. **100% Offline, Synchronous, Zero-Runtime-LLM Pure Safe Rust:**
   - `#![forbid(unsafe_code)]` applies across all 7 workspace crates.
   - Never add `reqwest`, `hyper`, `tokio`, `openssl-sys`, `serde_yaml`, or `chrono`.
   - Zero probabilistic LLM calls or outbound sockets anywhere in the workspace.
2. **`#![no_std]` + `alloc` Core Preservation (`shearwall-core`):**
   - The 6-tier schema (`250` controls, `55` supported / `52` mapped regulations, `770` clause links), 6-phase Conflict-Resolving DAG solver (`54` conflict adaptation rules, `0` cycles), `RegulatoryCoverageMatrix`, temporal `diff_snapshots`, and Merkle `EvidenceBundleV1` verifier MUST build and pass all `20/20` tests with `--no-default-features` (and `wasm32` target compatibility).
   - Use deterministic `BTreeMap` / `BTreeSet`, RFC 8785 JCS (`ryu-js`), and integer/basis-point scoring where required for cross-architecture bit reproducibility.
   - Maintain compile-time `KB_CORPUS_BLAKE3` (`9da19aeb37dcdde12e477ce48189ec08a17f282b4b8ac2fcb23e29e023a9f436`) and `100%` `source_refs` resolution across all `202` primary sources.
3. **Zero-Breakage & Anti-Lockout Hardening Discipline:**
   - `shearwall probe`, `shearwall bridge`, `shearwall-bridge`, and `shearwall mcp` are strictly **read-only by default**.
   - `shearwall apply` MUST default strictly to `--dry-run`. Never apply live host changes without inspecting unified diffs, blast radius, and `PRE-SSH-001` active SSH protection first.
   - Never bypass `--confirm-irreversible` or `IntentSeal/v1` human quorum gates for `irreversible = true` controls (MCU eFuses, STM32 RDP2, TPM2 permanent locks, `auditd -e 2`, SL5 hardware seals).
4. **Privacy-Redacted Snapshots & Deterministic Offline Evidence:**
   - Keep `privacy_redacted: true` as the default for `shearwall.snapshot/v1` (do not emit raw hostnames, public IPs, MACs, usernames, or credentials unless `--no-redact` is explicitly passed for isolated local audits).
   - Keep `report.html` and `dossier-html` strictly zero-JS and zero-CDN (`0` `<script>` tags, `0` external URLs).
5. **Strict Repository Hygiene & Terminology Gates (`scripts/check_repo.py`):**
   - **ZERO `U+2014` em-dashes** in any text file across the repository.
   - **100% immutable 40-char commit SHA pins** on all GitHub Actions `uses:` lines, with minimal `permissions:` and `persist-credentials: false`.
   - **8/8 XML-valid, zero-CDN, regular-file SVGs** in `assets/` matching `scripts/gen_brand_assets.py --check`.
   - Maintain neutral engineering and independent assurance terminology across all code, TOML controls, reports, and documentation.

---

## 2. Autonomous Agent Closed-Loop Hardening Protocol

When operating SHEARWALL via CLI (`18` subcommands) or stdio MCP `2025-06-18` (`shearwall mcp --workspace-dir <DIR>` -- `16` tools, `32` resources + `4` templates, `5` prompts, `<= 16 MiB` frame cap, depth `<= 64`, `\u0000` ban):

1. **Discover & Baseline:** Run `probe_snapshot` (or `shearwall-bridge --json`) to obtain a privacy-redacted `shearwall.snapshot/v1` and `evaluate_regulatory_coverage` (`Covered`, `PartiallyCovered`, `Uncovered`, `NotApplicable` across all `55` regulations).
2. **Prioritize Without Breaking Workloads:** Call `assess_snapshot` + `next_hardening_actions` (or `synthesize_playbook`) to obtain conflict-adapted actions ordered by `(ExecutionPhase, BlastRadius, -Severity, ControlId)`.
3. **Simulate & Dry-Run First:** Call `simulate_conflict` and `plan_dry_run` before toggling sensitive workloads (`Kubernetes`, `BulkheadEbpfAgent`, `McuWifiWebServer`, `NvidiaGpuCluster`), and always inspect `--dry-run` diffs.
4. **Verify Progress & Zero Regressions:** After approved changes, re-probe and run `diff_snapshots` (`shearwall diff old.snap.json new.snap.json --fail-on-regression`).
5. **Produce Offline-Verifiable Proof:** Export via `export_artifact` (`33` `EmitTarget`s incl. `evidence-bundle`, `dossier-html`, `rtm-csv`, `oscal`, `sarif`) and confirm `verify_evidence` returns `valid = true` (`23.8 ms` offline Merkle verification).

---

## 3. Mandatory Verification Gates

Run all gates before finalizing any commit or release:

```bash
# 1. Brand SVG determinism & strict repository hygiene gate
python3 scripts/gen_brand_assets.py --check
python3 scripts/check_repo.py --strict-security

# 2. Rust formatting, strict Clippy, and rustdoc
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# 3. #![no_std] core check + tests (20/20 PASS)
cargo check -p shearwall-core --no-default-features --locked
cargo test -p shearwall-core --no-default-features --locked

# 4. Full workspace tests (90/90 PASS) & stripped LTO release binaries (5.6 MiB + 2.9 MiB)
cargo test --workspace --locked
cargo build --release --locked --bin shearwall --bin shearwall-bridge
```
