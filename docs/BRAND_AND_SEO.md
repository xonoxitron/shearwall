# SHEARWALL: Brand Identity, Visual System & GitHub SEO/SEM Playbook

This guide codifies the visual identity, Dark/Light WCAG-verified color system, bespoke vector SVG asset suite (`assets/`), GitHub metadata (`gh repo edit`), cross-repo 8-pillar `xonoxitron` suite positioning, and SEO/SEM strategy for **SHEARWALL** (`v0.1.0`, `https://github.com/xonoxitron/shearwall`).

---

## 1. Brand Thesis & Positioning

- **Canonical Name**: **SHEARWALL** (`S H E A R W A L L`) · Binaries: `shearwall` + `shearwall-bridge`
- **Canonical Suite Emoji**: `🧱`
- **Primary Tagline**: *Footprint-aware dynamic hardening, read-only probing & global regulatory compliance from bare-metal MCUs to frontier AI farms.*
- **Category Statement**: An offline, deterministic, zero-runtime-LLM, `#![forbid(unsafe_code)]` Rust hardening engine, read-only live/offline probe, drop-in target regulatory coverage bridge (`shearwall-bridge`, `2.9 MiB`), `#![no_std]` Conflict-Resolving DAG solver, compile-time validated `250`-control / `202`-source / `55`-regulation Knowledge Base, `33`-target configuration & assurance compiler, atomic anti-lockout transaction engine with Ed25519 receipts, and native stdio MCP `2025-06-18` server (`16` tools, `32` resources, `5` prompts) spanning the full **6-tier Silicon-to-Supercluster compute continuum (`T0` MCU WiFi web servers to `T5` frontier GPU farms)**.
- **Architectural Metaphor**: In structural engineering, a *shear wall* is the continuous reinforced steel-and-concrete core wall bracing an edifice from bedrock foundation (`T0` MCU silicon) through every intermediate floor (`T1` Embedded Linux -> `T2` OS/Servers -> `T3` Containers/K8s/Cloud -> `T4` AI/MCP Hosts) all the way to the skyscraper crown (`T5` Frontier AI Superclusters), absorbing lateral seismic and blast loads without collapsing the structure's working load. Alongside `🏗️ CAISSON` (deep pressurized LangSec foundation) and `⚓ BULKHEAD` (naval watertight eBPF containment), **`🧱 SHEARWALL`** supplies the continuous vertical hardening backbone of the `xonoxitron` suite.
- **Editorial Voice & Punctuation Standard**:
  - Empirical, structural-engineering directness: cite exact compute tiers (`T0..T5`), control counts (`250` controls, `18` domains, `202` primary sources, `55` supported / `52` mapped global regulations, `770` clause links, `54` conflict rules), `#![no_std]` deterministic solver guarantees, privacy-redacted BLAKE3+SHA-256 snapshots, clause-level Requirements Traceability Matrices (RTMs), and independent offline Merkle re-verification (`23.8 ms`).
  - Strict typography & assurance terminology gates enforced by `scripts/check_repo.py`: **zero `U+2014` em-dashes** and strictly neutral engineering/assurance language everywhere.

---

## 2. Official Dark & Light Color System (WCAG 2.1 AA/AAA Verified)

Unmistakable across all 8 `xonoxitron` pillars, anchored in **Deep Titanium-Obsidian + Shield-Mint / Armored Viridian + Bastion Emerald + Blast-Radius Amber**. Every foreground ink and semantic accent ratio below is mathematically verified for **WCAG 2.1 AA (`>= 4.50:1`)** or **AAA (`>= 7.00:1`)** on both `surface-0` (`bg0`) and `surface-1` (`bg1`):

| Token | Role | Dark Hex (RGB) | Dark WCAG (`bg0` / `bg1`) | Light Hex (RGB) | Light WCAG (`bg0` / `bg1`) | Usage |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `surface-0` | Deep Titanium-Obsidian / Pure Porcelain | `#090E12` `(9, 14, 18)` | Canvas | `#FFFFFF` `(255, 255, 255)` | Canvas | Primary SVG backdrop & HTML dashboard canvas |
| `surface-1` | Bunker Slate / Mineral Mist | `#111920` `(17, 25, 32)` | Panel | `#F4F7F6` `(244, 247, 246)` | Panel | Header rails, KPI docks, architecture cards |
| `surface-2` | Armored Bay / Control Fill | `#18232D` `(24, 35, 45)` | Control | `#E6EEEC` `(230, 238, 236)` | Control | Tier pills, regulation chips, version badge |
| `border-subtle` | Blueprint Hairline | `#1E2D38` `(30, 45, 56)` | Frame | `#CBD8D5` `(203, 216, 213)` | Frame | `1px` card borders, gridlines, dividers |
| `border-strong` | Structural Flange | `#304656` `(48, 70, 86)` | Accent frame | `#9DB3AE` `(157, 179, 174)` | Accent frame | Shearwall core silhouette, fiducial ticks |
| `text-primary` | Pure Frost / Carbon Ink | `#EDF4F2` `(237, 244, 242)` | `17.38:1` / `15.90:1` (AAA) | `#090E12` `(9, 14, 18)` | `19.39:1` / `17.99:1` (AAA) | Wordmark, headings, headline KPI values |
| `text-secondary` | Titanium Mist / Deep Slate | `#9BB2AF` `(155, 178, 175)` | `8.66:1` / `7.92:1` (AAA) | `#3D5250` `(61, 82, 80)` | `8.33:1` / `7.73:1` (AAA) | Subtitles, DAG annotations, evidence tables |
| `text-muted` | Telemetry Eyebrow | `#7A9390` `(122, 147, 144)` | `5.91:1` / `5.41:1` (AA+) | `#516966` `(81, 105, 102)` | `5.89:1` / `5.47:1` (AA+) | Eyebrows, axis ticks, column labels |
| `accent-shield-mint` | **Shearwall Shield-Mint** *(Primary)* | `#2DD4BF` `(45, 212, 191)` | `10.42:1` / `9.53:1` (AAA) | `#0F766E` `(15, 118, 110)` | `5.47:1` / `5.08:1` (AA+) | Structural core brace, DAG solver, MCP badges |
| `accent-emerald` | **Bastion Emerald** *(Signal)* | `#34D399` `(52, 211, 153)` | `10.08:1` / `9.23:1` (AAA) | `#047857` `(4, 120, 87)` | `5.48:1` / `5.09:1` (AA+) | Compliant pass, verified snapshot/receipt, safe Rust |
| `accent-titanium` | **Obsidian Titanium** *(Metal)* | `#94A3B8` `(148, 163, 184)` | `7.56:1` / `6.92:1` (AAA/AA+) | `#475569` `(71, 85, 105)` | `7.58:1` / `7.03:1` (AAA) | Tier badges, structural steel connectors, HW RoT |
| `accent-amber` | **Blast-Radius Amber** *(Caution)* | `#F59E0B` `(245, 158, 11)` | `9.03:1` / `8.26:1` (AAA) | `#B45309` `(180, 83, 9)` | `5.02:1` / `4.66:1` (AA) | Conflict adaptation, reboot/eFuse warnings, bridge oracle |
| `accent-crimson` | **Exposure Crimson** *(Critical)* | `#F87171` `(248, 113, 113)` | `7.01:1` / `6.41:1` (AAA/AA+) | `#B91C1C` `(185, 28, 28)` | `6.47:1` / `6.00:1` (AA+) | Critical audit failures, regressions, anti-lockout |

### `shields.io` Badge Palette (`style=flat-square`)

| Badge Role | `labelColor` | `color` | Applied Badges in `README.md` |
| :--- | :---: | :---: | :--- |
| **Live Workflow Status** | `090E12` | Dynamic (`34D399` pass) | `CI`, `Security Audit`, `Release` |
| **Primary Shield-Mint Accent** | `090E12` | `2DD4BF` | `Version v0.1.0`, `MCP 2025-06-18 (16 Tools)` |
| **Verified Safety & Scope** | `090E12` | `34D399` | `Core #![no_std]`, `Safety #![forbid(unsafe_code)]`, `Tests 90/90 Passed`, `KB 250 Controls · 55 Regs` |
| **Structural Metal / Governance** | `090E12` | `475569` | `Rust MSRV 1.86`, `License Apache-2.0`, `Runtime LLMs 0%` |

---

## 3. Typography & Offline Determinism Rules

Every vector SVG in `assets/` and every generated HTML dashboard/dossier (`report.html`, `dossier-html`) is strictly self-contained with **zero external `@import`, zero remote Google Fonts, and zero CDN scripts**:

- **Display / Geometric Sans Stack**:
  `'Inter','SF Pro Display',-apple-system,BlinkMacSystemFont,'Segoe UI','Nimbus Sans','Helvetica Neue','Liberation Sans','Noto Sans',sans-serif`
- **Tabular Monospace Stack**:
  `'JetBrains Mono','Noto Sans Mono','SFMono-Regular','Menlo','Consolas','Liberation Mono','DejaVu Sans Mono',monospace`
- **Numeric Discipline**: Uniform ASCII units (`us`, `ms`, `KiB`, `MiB`, `A+..F`) guarantee identical glyph widths across Linux, macOS, Windows, and headless renderers.

---

## 4. Bespoke Vector SVG Asset Inventory (`assets/`)

All 8 vector assets are generated deterministically by [gen_brand_assets.py](../scripts/gen_brand_assets.py) (Python 3 stdlib only), committed as **regular files** (zero symlinks), XML-validated with `xml.etree.ElementTree`, and gated by [check_repo.py](../scripts/check_repo.py) for zero remote URLs and zero `U+2014` em-dashes:

| # | Asset File | Dimensions | Format | Primary Usage |
| :-: | :--- | :---: | :---: | :--- |
| 1 | [`assets/shearwall-logo-dark.svg`](../assets/shearwall-logo-dark.svg) | `512 x 512` | Vector SVG | Dark Titanium-Obsidian armored shearwall shield emblem bracing `T0..T5` with Shield-Mint vertical spine |
| 2 | [`assets/shearwall-logo-light.svg`](../assets/shearwall-logo-light.svg) | `512 x 512` | Vector SVG | Light Pure Porcelain parity twin of the Shearwall emblem |
| 3 | [`assets/shearwall-hero-dark.svg`](../assets/shearwall-hero-dark.svg) | `1280 x 360` | Vector SVG | GitHub README `<picture>` hero banner (`prefers-color-scheme: dark`, Swiss telemetry rail + 5 KPI pills) |
| 4 | [`assets/shearwall-hero-light.svg`](../assets/shearwall-hero-light.svg) | `1280 x 360` | Vector SVG | GitHub README `<picture>` hero banner (`prefers-color-scheme: light`, Crisp Porcelain) |
| 5 | [`assets/shearwall-architecture-dark.svg`](../assets/shearwall-architecture-dark.svg) | `1200 x 560` | Vector SVG | GitHub README `<picture>` 3-column Probe/Bridge -> `#![no_std]` Conflict DAG TCB -> Dual-Audience Emitters schematic (`dark`) |
| 6 | [`assets/shearwall-architecture-light.svg`](../assets/shearwall-architecture-light.svg) | `1200 x 560` | Vector SVG | Light-mode parity twin of the Architecture schematic |
| 7 | [`assets/shearwall-continuum-dark.svg`](../assets/shearwall-continuum-dark.svg) | `1200 x 540` | Vector SVG | 6-tier Silicon-to-Supercluster (`T0` MCU WiFi Web Server -> `T5` Frontier GPU Farm) + 3-lane Conflict DAG Adaptation + 7-step Cryptographic Evidence Chain |
| 8 | [`assets/shearwall-social-preview.svg`](../assets/shearwall-social-preview.svg) | `1280 x 640` | Vector SVG | Exact 2:1 GitHub OpenGraph Social Preview master (`Settings -> General -> Social preview`) |

### Adaptive GitHub `<picture>` Embed Snippets

```html
<!-- Hero Banner (1280x360) -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/shearwall-hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/shearwall-hero-light.svg" />
  <img alt="SHEARWALL: Silicon-to-Supercluster Dynamic Hardening Engine, Probe and Global Regulatory Oracle" src="assets/shearwall-hero-dark.svg" width="100%" />
</picture>

<!-- Architecture Diagram (1200x560) -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/shearwall-architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/shearwall-architecture-light.svg" />
  <img alt="SHEARWALL Probe, Bridge, Conflict DAG and Dual-Audience Architecture" src="assets/shearwall-architecture-dark.svg" width="100%" />
</picture>

<!-- 6-Tier Continuum, Conflict DAG & Evidence Chain (1200x540) -->
<img alt="SHEARWALL 6-Tier Silicon-to-Supercluster Continuum, Conflict DAG and Cryptographic Evidence Chain" src="assets/shearwall-continuum-dark.svg" width="100%" />
```

---

## 5. GitHub Repository Metadata & 20 High-Intent SEO Topics

### Official GitHub Description (`247` characters, `<= 350` max)

```text
🧱 Silicon-to-supercluster dynamic hardening engine, read-only probe, 250-control KB & MCP server: #![no_std] conflict-DAG solver (MCU WiFi servers to RAND SL5 GPU farms), 55 global regulations, cryptographic snapshots, HTML/OSCAL/SARIF & rollback.
```

### Exact 20 GitHub Topics & Strategic Rationale

| # | Topic | Strategic Discoverability Rationale |
| :-: | :--- | :--- |
| 1 | `system-hardening` | Core category anchor for OS, firmware, cloud, and cluster hardening |
| 2 | `security-hardening` | High-volume defensive engineering search term |
| 3 | `cybersecurity` | Top-of-funnel security engineering discovery |
| 4 | `rust` | Pure-Rust `#![forbid(unsafe_code)]` + `#![no_std]` systems audience |
| 5 | `mcp` | Model Context Protocol (`2025-06-18`) AI-agent server discovery |
| 6 | `ai-security` | Autonomous AI agent host & frontier cluster security cohort |
| 7 | `cis-benchmarks` | Enterprise Linux/macOS/Windows/K8s/Cloud baseline search intent |
| 8 | `disa-stig` | Government, defense, and high-assurance compliance search |
| 9 | `oscal` | NIST OSCAL 1.1.2 machine-readable compliance automation |
| 10 | `sarif` | OASIS SARIF 2.1.0 GitHub Code Scanning & CI integration |
| 11 | `compliance` | Global regulatory crosswalk (`NIS2`, `DORA`, `GDPR`, `HIPAA`, `PCI-DSS`, `SOC2`, `ISO27001`) |
| 12 | `eu-cra` | EU Cyber Resilience Act 2027 (Regulation (EU) 2024/2847), EN 18031 & NIS2/EU AI Act |
| 13 | `embedded-security` | Tier 0/1 bare-metal MCU, RTOS, and embedded Linux hardening |
| 14 | `iot-security` | ESP32/STM32/Zephyr/FreeRTOS PSA Certified & ETSI EN 303 645 |
| 15 | `linux-security` | KSPP, systemd sandboxing, nftables, SELinux, AppArmor, Landlock |
| 16 | `kubernetes-security` | Tier 3 PSS Restricted, Cilium NetworkPolicies, container hardening |
| 17 | `confidential-computing` | Tier 5 Intel TDX, AMD SEV-SNP, NVIDIA Hopper/Blackwell CC |
| 18 | `gpu-security` | Frontier AI server farms, Slurm MIG, InfiniBand PKey, RAND SL3-SL5 |
| 19 | `mitre-d3fend` | Defensive technique taxonomy mapping across all 250 controls |
| 20 | `zero-trust` | End-to-end cryptographic posture, SPIFFE/SPIRE, anti-lockout TCB |

### One-Command GitHub Sync (`gh repo edit`)

```bash
gh repo edit xonoxitron/shearwall \
  --description "🧱 Silicon-to-supercluster dynamic hardening engine, read-only probe, 250-control KB & MCP server: #![no_std] conflict-DAG solver (MCU WiFi servers to RAND SL5 GPU farms), 55 global regulations, cryptographic snapshots, HTML/OSCAL/SARIF & rollback." \
  --add-topic system-hardening --add-topic security-hardening --add-topic cybersecurity \
  --add-topic rust --add-topic mcp --add-topic ai-security \
  --add-topic cis-benchmarks --add-topic disa-stig --add-topic oscal \
  --add-topic sarif --add-topic compliance --add-topic eu-cra \
  --add-topic embedded-security --add-topic iot-security --add-topic linux-security \
  --add-topic kubernetes-security --add-topic confidential-computing --add-topic gpu-security \
  --add-topic mitre-d3fend --add-topic zero-trust
```

### Social Preview Upload Checklist

1. Convert [`assets/shearwall-social-preview.svg`](../assets/shearwall-social-preview.svg) (`1280 x 640`) to PNG when uploading via **Settings -> General -> Social preview -> Edit -> Upload an image** (`cairosvg assets/shearwall-social-preview.svg -o /tmp/shearwall-social-preview.png`).
2. Verify **Private Vulnerability Reporting**, **Secret Scanning**, **Push Protection**, and **SLSA Attestations** are enabled.

---

## 6. SEO / SEM Keyword Clusters

| Cluster | High-Intent Search Queries | Primary Landing Targets |
| :--- | :--- | :--- |
| **Dynamic Hardening & Conflict DAG** | *footprint-aware linux hardening rust*, *conflict-resolving cis benchmark solver*, *zero-breakage kubernetes sysctl hardening*, *anti-lockout ssh hardening rollback* | `README.md`, `ARCHITECTURE.md` |
| **Target Regulatory Bridge & Compliance** | *target host regulatory coverage checker*, *eu cra annex i compliance matrix*, *en 18031 red cybersecurity hardening*, *nist oscal 1.1.2 assessment rust*, *clause traceability matrix csv* | `README.md`, `docs/GETTING_STARTED.md` |
| **Tier 0 MCU & Embedded Security** | *esp32-s3 sdkconfig security hardening*, *lwipopts.h mbedtls_config.h hardening*, *stm32 rdp2 secure boot checklist*, *psa certified etsi en 303 645 rust* | `README.md`, `docs/SOURCES.md` |
| **Frontier AI Supercluster & Confidential Compute** | *rand sl5 model weight security*, *nvidia hopper blackwell confidential computing hardening*, *slurm mig hbm scrub epilog*, *openbmc redfish hardening json* | `ARCHITECTURE.md`, `THREAT_MODEL.md` |
| **AI Agent & MCP Hardening** | *mcp 2025-06-18 security hardening server*, *landlock seccomp ollama vllm sandbox*, *ai agent continuous hardening loop*, *zero-js offline security dashboard html* | `skills/shearwall/SKILL.md`, `AGENTS.md`, `llms.txt` |

---

## 7. Cross-Repo 8-Pillar `xonoxitron` Suite Visual Harmony

| Pillar | Emoji & Repo | Accent Signature | Relationship to SHEARWALL |
| :-: | :--- | :--- | :--- |
| **0A** | ⚡ `xonoxitron/asmie` (`v0.5.0`) | Silicon Vermilion `#FF541F` | Bare-metal MCU-to-MoE AI substrate; hardened on T4 hosts by SHEARWALL Landlock/seccomp drop-ins |
| **0B** | 🎯 `xonoxitron/boresight` (`v0.6.0`) | Bore Vermilion `#FF622E` + Emerald `#5EC98B` | Offline threat intel & SARIF enricher; enriches SHEARWALL SARIF 2.1.0 posture findings with KEV/EPSS |
| **0C** | 💀 `xonoxitron/metamorph` (`v3.2.0`) | Ice Cyan `#67B7D1` | Authorized zero-day research; feeds Stage 9 purple-team ATT&CK/SARIF primitives into defensive synthesis |
| **1** | 🔥 `xonoxitron/ironforge` (`v0.4.0`) | Molten Orange `#FF5722` | Pre-deploy CI/build gate; exchanges SARIF 2.1.0, `ironforge.toml`, `BuildTrustBundle/v1` & `IntentSeal/v1` |
| **2** | 🏗️ `xonoxitron/caisson` (`v0.1.1`) | Copper-Brick `#E05A2B` + Wasm Cyan `#22D3EE` | Dual-lineage LangSec Wasm foundry; receives starter `.csn` guards synthesized from exposed T0-T4 probes |
| **3** | 🔐 `xonoxitron/caplock` (`v0.4.0`) | Electric Cyan `#00E5FF` + Violet `#7C4DFF` | Cross-OS L7 Biscuit/FIDES proxy; receives auto-synthesized `caplock.toml` egress & taint policies |
| **4** | ⚓ `xonoxitron/bulkhead` (`v0.4.0`) | Naval Amber `#FFB300` + Crimson `#FF3D00` | Linux eBPF CO-RE flight recorder; preserved by SHEARWALL Conflict DAG (`CAP_BPF` scoping) + `bulkhead-hardening.toml` |
| **5** | **🧱 `xonoxitron/shearwall`** (`v0.1.0`) | **Shield-Mint `#2DD4BF` + Bastion Emerald `#34D399` + Titanium `#94A3B8`** | Silicon-to-Supercluster hardening substrate, read-only probe, target bridge & 55-regulation oracle |

*(Standalone companion outside the 8-pillar suite: `🛡️` [`xonoxitron/bounty-report-studio`](https://github.com/xonoxitron/bounty-report-studio) `v1.3.0`, an independent offline Bug Bounty & Vulnerability Disclosure Workbench that natively ingests SHEARWALL OASIS SARIF 2.1.0 output.)*

---

## 8. Verified Headline Proof Points (`v0.1.0`, `--release`, `linux/x86_64`)

Safe to cite verbatim across GitHub Releases, conference decks, and launch announcements:

- **`90 / 90` workspace tests PASS** (`20/20` `#![no_std]` + `wasm32` `shearwall-core`, `14` `shearwall-kb`, `20` `shearwall-probe`, `13` `shearwall-txn`, `13` `shearwall-emit`, `5` `shearwall-mcp`, `5` `shearwall-cli` E2E), **`#![forbid(unsafe_code)]`** across `7/7` crates, `0` warnings across `rustfmt`, `clippy -D warnings`, and `rustdoc`, and **0 runtime LLMs**.
- **`250` compile-time validated controls across `18` domains**, **`202` primary sources** (`41` papers, `51` writeups, `24` advisories, `79` standards, `4` RFCs, `3` kernel docs), **`55` supported / `52` mapped global regulations (`770` clause links)**, **`54` conflict adaptation rules**, **`10` built-in `T0..T5` profiles**, **`33` `EmitTarget` compilers**, and **`16` MCP `2025-06-18` tools / `32` resources / `5` prompts**.
- **Stripped LTO binaries:** `shearwall` **`5.6 MiB`** (`5,867,448 B`) + standalone `shearwall-bridge` **`2.9 MiB`** (`2,973,616 B`).
- **Deterministic corpus root:** `KB_CORPUS_BLAKE3 = 9da19aeb37dcdde12e477ce48189ec08a17f282b4b8ac2fcb23e29e023a9f436`.
- **Measured `--release` latency (`shearwall bench`):** **`380 us`** p50 `T0` ESP32-S3 solve (`2,551 ops/s`), **`756 us`** p50 `T3` K8s+Cilium solve, **`955 us`** p50 `T5` Frontier GPU solve, **`1.6 ms`** p50 `T0` 55-regulation assessment, **`12.5 ms`** p50 zero-JS HTML+SVG dashboard + SARIF emit, and **`23.8 ms`** p50 full independent offline Merkle evidence re-verification (`250` verdicts + `529` RTM rows + 55-reg matrix).
