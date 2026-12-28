# Changelog

All notable changes to **SHEARWALL** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-28

### Added (Initial Silicon-to-Supercluster Dynamic Hardening Engine, Bridge & Regulatory Oracle)

- **Official `🧱 SHEARWALL` Visual Brand System & 8 Bespoke Vector SVGs (`assets/`, `scripts/gen_brand_assets.py`):**
  - Codified SHEARWALL's WCAG 2.1 AA/AAA Dark (`#090E12` Deep Titanium-Obsidian, `#111920` Bunker Slate, `#2DD4BF` Shield-Mint, `#34D399` Bastion Emerald, `#94A3B8` Titanium, `#F59E0B` Blast-Radius Amber) and Light (`#FFFFFF` Pure Porcelain, `#F4F7F6` Mineral Mist, `#0F766E`, `#047857`, `#475569`, `#B45309`) color system with zero external font fetches.
  - Shipped deterministic Python 3 stdlib SVG generator and 8 XML-validated regular-file vector SVGs (`shearwall-logo-{dark,light}.svg`, `shearwall-hero-{dark,light}.svg`, `shearwall-architecture-{dark,light}.svg`, `shearwall-continuum-dark.svg`, `shearwall-social-preview.svg`).
- **`#![no_std]` Core Conflict-DAG Solver & Target Regulatory Coverage Matrix (`crates/shearwall-core`):**
  - Implemented 6-tier `ComputeTier` (`T0` Bare-Metal MCU -> `T5` Frontier AI Supercluster), `55` global `RegulationId` mappings, `SystemSnapshot` (`shearwall.snapshot/v1`), 6-phase Conflict-Resolving DAG solver with compensating-control auto-promotion and `JustificationEntry` ledger, `RegulatoryCoverageMatrix` (`Covered`, `PartiallyCovered`, `Uncovered`, `NotApplicable`), Clause-Level RTM (`RtmRow`), temporal `diff_snapshots`, and deterministic dual-hash Merkle `EvidenceBundleV1` offline verification (`20/20` `#![no_std]` + `wasm32` tests PASS).
- **Compile-Time Validated Knowledge Base (`knowledge/`, `crates/shearwall-kb`):**
  - Embedded `250` cited controls across `18` domains (`T0: 36`, `T1: 99`, `T2: 125`, `T3: 175`, `T4: 176`, `T5: 173`), `202` primary sources (`41` papers, `51` writeups, `24` advisories, `79` standards, `4` RFCs, `3` kernel docs; `100%` `source_refs` resolution; cataloged in `docs/SOURCES.md`), `52` mapped (`55` supported) regulations (`770` clause links), `54` conflict rules across `40` controls, `10` built-in `T0..T5` profiles (`0` DAG cycles), and baked dual corpus digests (`KB_CORPUS_BLAKE3`: `9da19aeb37dcdde12e477ce48189ec08a17f282b4b8ac2fcb23e29e023a9f436`, `KB_CORPUS_SHA256`: `5cc65983bfccc805638db70f8eec1f7bad844acf7a356abf1667684a6cc4bb32`).
- **Universal Read-Only Probe, Target Regulatory Bridge & Atomic Transaction Engine (`crates/shearwall-probe`, `crates/shearwall-txn`):**
  - Live (Linux/macOS/Windows) and offline (MCU `sdkconfig`/`prj.conf`/`lwipopts.h`/`mbedtls_config.h`/ELF, K8s/Docker/Terraform, Redfish/Slurm) read-only introspection with default privacy redaction, standalone `shearwall-bridge` binary (`2.9 MiB`) + zero-install `sh`/`ps1`/`mcu-c` target collectors, `--dry-run` default apply, `21` anti-lockout controls with SSH canary, `14` quorum-gated / `4` irreversible hardware controls (`IntentSeal/v1`), Ed25519 `verify_strict` receipts, instant atomic rollback, and offline `verify-evidence`.
- **Dual-Audience Emitters, Archival Assurance & Native MCP `2025-06-18` Server (`crates/shearwall-emit`, `crates/shearwall-mcp`, `crates/shearwall-cli`):**
  - `33` deterministic `EmitTarget` compilers spanning MCU firmware configs/C headers, OS/K8s/Cloud/Redfish/Slurm configs, 8-pillar suite policies (`caplock.toml`, `bulkhead-hardening.toml`, `ironforge.toml`, `caisson-guard.csn`), zero-JS Dark/Light HTML+SVG dashboards, print-ready air-gapped `dossier-html`, `rtm-csv`/`rtm-json`, NIST OSCAL 1.1.2, OASIS SARIF 2.1.0, and `agent-report.json`.
  - Zero-external-dep stdio JSON-RPC 2.0 MCP `2025-06-18` server (`16` tools, `32` concrete resources + `4` URI templates, `5` prompts, dual NDJSON + LSP `Content-Length` `<= 16 MiB`, nesting guard `<= 64`, `\u0000` ban, canonical `--workspace-dir`), `18`-subcommand `shearwall` CLI (`5.6 MiB`), drop-in AI Agent Skill (`skills/shearwall/SKILL.md`), and 6 cross-repo synergy recipes (`docs/DREAM_TEAM_PLAYBOOKS.md`).
- **Hardened Supply-Chain CI/CD, Governance & Verified Release Benchmarks:**
  - `36/36` immutable 40-char Node-24 GitHub Action SHA pins, SLSA build provenance, weekly `cargo-audit` / `cargo-deny` / SARIF self-audit, multi-stage distroless non-root `Dockerfile`, and strict repo gate (`scripts/check_repo.py --strict-security`).
  - Workspace verification: **`90 / 90` tests PASS** (`shearwall-core`: 20, `shearwall-kb`: 14, `shearwall-probe`: 20, `shearwall-txn`: 13, `shearwall-emit`: 13, `shearwall-mcp`: 5, `shearwall-cli`: 5 E2E), `#![forbid(unsafe_code)]` (7/7 crates), `0` warnings across `fmt`/`clippy -D warnings`/`rustdoc`.
  - Live `--release` benchmarks (`linux/x86_64`): `380 us` p50 `T0` ESP32-S3 solve (`2,551 ops/s`), `756 us` p50 `T3` K8s+Cilium solve, `875 us` p50 250-control KB search, `955 us` p50 `T5` Frontier GPU solve, `1.6 ms` p50 `T0` 55-regulation assessment, `3.1 ms` p50 `T5` 55-regulation assessment, `12.5 ms` p50 zero-JS HTML+SVG dashboard + SARIF emit, and `23.8 ms` p50 independent offline Merkle re-verification (`250` verdicts + `529` RTM rows + 55-reg matrix).
