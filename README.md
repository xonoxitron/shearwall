<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/shearwall-hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/shearwall-hero-light.svg" />
  <img alt="SHEARWALL: Silicon-to-Supercluster Dynamic Hardening Engine, Read-Only Probe, Target Bridge and Global Regulatory Oracle" src="assets/shearwall-hero-dark.svg" width="100%" />
</picture>

<br/><br/>

<p>
  <a href="https://github.com/xonoxitron/shearwall/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/shearwall/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI&labelColor=090E12" alt="CI Status" /></a>
  <a href="https://github.com/xonoxitron/shearwall/actions/workflows/security-audit.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/shearwall/security-audit.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=Security%20Audit&labelColor=090E12" alt="Security Audit Status" /></a>
  <a href="https://github.com/xonoxitron/shearwall/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/shearwall/release.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=Release&labelColor=090E12" alt="Release Status" /></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Version-v0.1.0-2DD4BF?style=flat-square&labelColor=090E12" alt="Version v0.1.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-475569?style=flat-square&labelColor=090E12" alt="Apache-2.0 License" /></a>
  <a href="ARCHITECTURE.md"><img src="https://img.shields.io/badge/Rust-MSRV%201.86-475569?style=flat-square&logo=rust&logoColor=white&labelColor=090E12" alt="Rust MSRV 1.86" /></a>
  <a href="ARCHITECTURE.md"><img src="https://img.shields.io/badge/Core-%23!%5Bno__std%5D-34D399?style=flat-square&labelColor=090E12" alt="no_std Core Solver" /></a>
  <a href="THREAT_MODEL.md"><img src="https://img.shields.io/badge/Safety-%23!%5Bforbid(unsafe__code)%5D-34D399?style=flat-square&labelColor=090E12" alt="forbid(unsafe_code)" /></a>
  <a href="#measured-release-benchmarks-and-verification-v010"><img src="https://img.shields.io/badge/Tests-90%2F90%20Passed-34D399?style=flat-square&labelColor=090E12" alt="90/90 Workspace Tests Passed" /></a>
  <a href="skills/shearwall/SKILL.md"><img src="https://img.shields.io/badge/MCP-2025--06--18%20(16%20Tools)-2DD4BF?style=flat-square&labelColor=090E12" alt="MCP 2025-06-18" /></a>
  <a href="#55-global-regulatory--technical-crosswalk"><img src="https://img.shields.io/badge/KB-250%20Controls%20%C2%B7%2055%20Regs-34D399?style=flat-square&labelColor=090E12" alt="250 Controls and 55 Regulations" /></a>
  <a href="THREAT_MODEL.md"><img src="https://img.shields.io/badge/Runtime%20LLMs-0%25-475569?style=flat-square&labelColor=090E12" alt="Zero Runtime LLMs" /></a>
</p>

<p>
  <strong>Silicon-to-Supercluster Dynamic Hardening Engine · Read-Only Probe &amp; Target Regulatory Bridge · 250-Control / 55-Regulation KB · Zero-Dep MCP Server</strong><br/>
  <em>100% offline, deterministic, <code>#![forbid(unsafe_code)]</code> Pure-Rust hardening solver with a <code>#![no_std]</code> Conflict-Resolving DAG spanning <code>T0</code> bare-metal MCU WiFi web servers to <code>T5</code> frontier AI GPU superclusters, <code>202</code> primary literature citations, cryptographic snapshots, target regulatory coverage reporting, <code>33</code> native emitters, atomic anti-lockout rollback, and offline Merkle evidence verification.</em>
</p>

<p>
  <a href="#live-dual-tier-demo-and-target-bridge-output"><strong>Live Output</strong></a> ·
  <a href="#quickstart-and-continuous-hardening-loop"><strong>Quickstart</strong></a> ·
  <a href="#6-tier-silicon-to-supercluster-continuum"><strong>6-Tier Continuum</strong></a> ·
  <a href="#55-global-regulatory--technical-crosswalk"><strong>55 Regulations</strong></a> ·
  <a href="#architecture"><strong>Architecture</strong></a> ·
  <a href="#mcp-2025-06-18-and-ai-agent-integration"><strong>MCP &amp; AI Agents</strong></a> ·
  <a href="#measured-release-benchmarks-and-verification-v010"><strong>Benchmarks</strong></a> ·
  <a href="#unified-9-pillar-xonoxitron-cybersecurity-suite"><strong>9-Pillar Suite</strong></a> ·
  <a href="docs/DREAM_TEAM_PLAYBOOKS.md"><strong>Dream Team Playbooks</strong></a> ·
  <a href="docs/BRAND_AND_SEO.md"><strong>Brand &amp; SEO</strong></a> ·
  <a href="llms.txt"><strong><code>llms.txt</code></strong></a>
</p>

</div>

---

## Why SHEARWALL Exists

Static hardening scripts break real infrastructure. Running a generic Linux CIS script disables `ip_forward` on Kubernetes and WireGuard nodes, kills eBPF containment agents, locks out remote SSH operators, or breaks JIT and local LLM runtimes. Embedded engineers shipping bare-metal WiFi microcontrollers have no executable equivalent to CIS/STIG/OSCAL pipelines. Frontier AI datacenter operators reconciling RAND SL3-SL5 model-weight security with GPUDirect RDMA throughput have no deterministic compiler. And neither engineers nor autonomous AI agents have a single read-only probe and target bridge that tells them immediately **which of 55 global regulations are covered vs uncovered** in a host's live state, proves posture progress over time, and exports independently verifiable cryptographic evidence.

| Capability | Static CIS/STIG Scripts | Cloud SaaS CSPM | Ad-Hoc LLM Advice | **🧱 SHEARWALL** |
| :--- | :---: | :---: | :---: | :---: |
| **6-Tier Span (`T0` MCU -> `T5` GPU Supercluster)** | OS only | Cloud/K8s only | Unverified text | **All 6 tiers (`T0..T5`, `10` profiles)** |
| **Workload & RAM Conflict-DAG Resolution** | Breaks K8s/eBPF/SSH | Alert-only | Hallucination-prone | **`#![no_std]` Conflict DAG (`54` rules, `0` cycles)** |
| **Target Regulatory Bridge (`Covered` vs `Uncovered`)** | None | Partial SaaS rules | Non-deterministic | **`shearwall-bridge` (`2.9 MiB`) · `55` Regs (`770` clauses)** |
| **100% Offline, Privacy-Redacted Snapshots & `diff`** | None | Streams to cloud | Leaks context | **BLAKE3+SHA-256 `snapshot/v1` + `diff`** |
| **Dual-Audience Outputs (Human + AI + Native IaC)** | Text logs | Web console | Chat prose | **`33` `EmitTarget`s · Zero-JS HTML/Dossier · `16` MCP Tools** |
| **Anti-Lockout Canary & Ed25519 Atomic Rollback** | None | None | None | **`--dry-run` Default, `21` Anti-Lockout, `14` Quorum, Rollback** |
| **Offline Bit-Exact Evidence Re-Verification** | None | SaaS screenshots | None | **`verify-evidence` Dual Merkle Proof (`23.8 ms`)** |

---

## Live Dual-Tier Demo and Target Bridge Output

### 1. Real `--release` Output: `./target/release/shearwall demo`

```text
================================================================================
SHEARWALL LIVE DUAL-TIER SHOWCASE  |  TIER 0 MCU -> TIER 5 FRONTIER SUPERCLUSTER
================================================================================
Offline Pure-Rust Engine  |  KB: 250 controls, 202 sources, 55 regulations  |  BLAKE3: 9da19aeb37dcdde1

[SCENARIO 1] Tier 0: ESP32-S3 Bare-Metal / FreeRTOS Wi-Fi Web Server (512 KiB SRAM, EU CRA & EN 18031)
  Baseline : Grade F (50.19%) [########........]  |  Covered: 4  Partial: 2  Uncovered: 18
  Hardened : Grade A+ (100.00%) [################]  |  Covered: 24  Partial: 0  Uncovered: 0
  Progress : +4981 bps (+50%)  |  Newly Passed: 16  Newly Adapted: 0  Regressions: 0
  Conflict-DAG Adaptations & Quorum Gates:
    [ADAPT ] SW-MCU-010 -> Adapt TLS 1.3 to ECDSA-P256 hardware offload, MBEDTLS_SSL_IN_CONTENT_LEN=4096, SPKI pinning within SRAM/Flash envelope
    [QUORUM] SW-MCU-001 -> Staged verification only; requires out-of-band human quorum / IntentSeal/v1 attestation before permanent hardware fuse
  Newly Covered Regulations (20): eu-cra, en-18031, nis2, dora, gdpr, etsi-en-303-645, iso27001, soc2, nist-800-53, nist-ir-8259, fedramp, cmmc-2, iec-62443, iso-21434, psa-certified, uk-psti, openssf, slsa, mitre-d3fend, cisa-kev
  Evidence Bundle Offline Merkle Verification: VERIFIED  (BLAKE3: 8074bba87c59c0dc0afc8482)

[SCENARIO 2] Tier 5: Frontier AI GPU Supercluster & Weight Vault (H100/B200, GPUDirect RDMA, RAND SL4-SL5)
  Baseline : Grade F ( 0.00%) [................]  |  Covered: 0  Partial: 0  Uncovered: 41
  Hardened : Grade A+ (97.54%) [###############.]  |  Covered: 34  Partial: 1  Uncovered: 6
  Progress : +9754 bps (+97%)  |  Newly Passed: 124  Newly Adapted: 14  Regressions: 0
  Conflict-DAG Adaptations & Quorum Gates:
    [ADAPT ] SW-BOOT-007 -> iommu_pt_inside_single_tenant_pkey_mig
    [ADAPT ] SW-KRN-006  -> Enforce kernel.unprivileged_bpf_disabled = 1; grant CAP_BPF and CAP_PERFMON exclusively to vetted Bulkhead/Cilium service units
    [ADAPT ] SW-KRN-019  -> single_tenant_hardware_fenced_node
  Newly Covered Regulations (34): eu-cra, nis2, dora, gdpr, eu-ai-act, bsi-grundschutz, bsi-c5, soc2, nist-csf-2, nist-800-53, nist-800-190, nist-800-207, nist-ai-rmf, cis-controls-v8, fedramp, cmmc-2, pci-dss-4, hipaa, sox-itgc, nydfs-500, nerc-cip, nsa-cisa, csa-ccm-4, owasp-llm, owasp-agentic, spdm-ccc, uk-ncsc-caf, mas-trm, japan-nisc, india-cert-in, openssf, slsa, mitre-attack, cisa-kev
  Evidence Bundle Offline Merkle Verification: VERIFIED  (BLAKE3: 8cdf8c091214d12abe3957a6)
```

### 2. Real `--release` Output: `./target/release/shearwall-bridge --target-dir examples/fixtures/t0-esp32s3-hardened`

Drop **`shearwall-bridge`** (`2.9 MiB` standalone binary, or emit zero-install `sh`/`ps1`/`mcu-c` target collectors) onto any target to immediately report which of **55 global regulations** are `COVERED`, `PARTIAL`, `UNCOVERED`, or `N/A`:

```text
================================================================================
SHEARWALL TARGET REGULATORY COVERAGE BRIDGE  |  Tier 0: Bare-Metal MCU & RTOS  |  L2 Hardened
================================================================================
Target: host-90247684cd89  |  OS/Arch: FreeRtos/Xtensa  |  Facts: 30  |  Snapshot: e8108431dd5e43e4
Posture Grade: B (84.29%) [################....]  |  Privacy Redacted: true
Coverage Totals (55 evaluated): COVERED: 14  |  PARTIAL: 3  |  UNCOVERED: 7  |  N/A: 31

[COVERED] Regulations Satisfied in Current Target State (14)
  [OK] en-18031           [############] 100.00%  (14/14 clauses) (9 compensated)
  [OK] etsi-en-303-645    [############] 100.00%  (8/8 clauses)   (4 compensated)
  [OK] psa-certified      [############] 100.00%  (6/6 clauses)   (1 compensated)
  [OK] iec-62443          [############] 100.00%  (4/4 clauses)   (2 compensated)
  [OK] openssf            [############] 100.00%  (3/3 clauses)
  [OK] iso-21434          [############] 100.00%  (2/2 clauses)
  [OK] uk-psti            [############] 100.00%  (2/2 clauses)   (1 compensated)
  ... (+7 more covered: gdpr, bsi-grundschutz, nist-csf-2, nist-ir-8259, owasp-asvs, owasp-iot, mitre-d3fend)

[PARTIALLY COVERED] Regulations With Remaining Clause Gaps (3)
  [PART] eu-cra             [##########..] 86.66%  (13/15 clauses)  missing: [Annex I Part I §2(e), Annex I Part II §1 (SBOM) & §2 (VEX)]  fix: [SW-BLD-009, SW-BLD-010]
  [PART] nist-800-53        [#######.....] 60.00%  (3/5 clauses)    missing: [CM-3 / SR-3, SI-7(6)]  fix: [SW-BLD-006, SW-BLD-009]
  [PART] cisa-kev           [######......] 50.00%  (1/2 clauses)    missing: [CVE-2025-30066 CI Supply-Chain Defense]  fix: [SW-BLD-005]

[TOP PRIORITY REMEDIATIONS TO EXPAND REGULATORY COVERAGE]
  #1  SW-BLD-005   [CRITICAL | blast: 0] Pin All CI/CD Actions and Third-Party Plugins to Full 40-Char Commit SHAs  -> regs: [nis2, slsa, cisa-kev]
  #2  SW-BLD-006   [CRITICAL | blast:20] Enforce Least-Privilege CI Tokens, Short-Lived OIDC and Runner Egress Controls  -> regs: [iso27001, soc2, nist-800-53]
  #3  SW-BLD-009   [HIGH     | blast: 0] Sign Release Artifacts, Firmware and Containers via Sigstore/Cosign  -> regs: [eu-cra, nist-800-53, slsa]
```

---

## 6-Tier Silicon-to-Supercluster Continuum

<div align="center">
<img alt="SHEARWALL 6-Tier Silicon-to-Supercluster Continuum, Conflict-Resolving DAG and Cryptographic Evidence Chain" src="assets/shearwall-continuum-dark.svg" width="100%" />
</div>

| Tier | Platforms & Stacks | Controls Mapped | Native Hardening Artifacts Emitted (`33` `EmitTarget`s) |
| :-: | :--- | :---: | :--- |
| **T0** | **Bare-Metal MCU & RTOS** (`ESP32-S3/C6`, `STM32H7/U5`, `nRF54`, `RP2350`; FreeRTOS, Zephyr; lwIP, mbedTLS, MCUboot) | **36** | `sdkconfig.defaults`, `prj.conf`, `lwipopts.h`, `mbedtls_config.h`, `hardening_policy.h`, `caisson-guard.csn` |
| **T1** | **Embedded Linux & Edge** (Yocto, Buildroot, OpenWrt, Alpine Edge) | **99** | U-Boot verified boot, `dm-verity` / RO `fstab`, `nftables`, `sysctl.d`, `ansible`, `cloud-init` |
| **T2** | **Workstations & Servers** (Debian, Ubuntu, RHEL/Rocky/Alma, macOS, Windows, FreeBSD) | **125** | `sysctl.d`, `sshd_config.d`, `systemd` drop-ins, `nftables`, `ansible`, `cloud-init`, macOS/Win/BSD playbooks |
| **T3** | **Containers, Kubernetes & Cloud** (Docker, containerd, K8s, Cilium, AWS/GCP/Azure) | **175** | Hardened `Dockerfile`, K8s PSS `Namespace` + `NetworkPolicy`, Cilium policy, Terraform `.tf`, `bulkhead-hardening.toml` |
| **T4** | **AI-Agent, Local LLM & MCP Hosts** (`ASMIE`, `Ollama`, `vLLM`, `llama.cpp`, `Boresight`, MCP Servers) | **176** | `caplock.toml`, `systemd` Landlock v6 / seccomp drop-ins, `nftables` egress sinkhole, `AGENTS.md`, `SKILL.md` |
| **T5** | **Frontier AI Superclusters** (`H100`/`H200`/`B200`/`MI300X`, Slurm, InfiniBand, RoCEv2, OpenBMC, TDX/SEV-SNP/NVIDIA CC) | **173** | Redfish/OpenBMC JSON, `slurm-shearwall.conf` + GPU HBM scrub `epilog.sh`, IB `partitions.conf`, RDMA-safe `sysctl.d` |

---

## Quickstart and Continuous Hardening Loop

```bash
# Build both pure-Rust stripped LTO binaries (5.6 MiB shearwall + 2.9 MiB shearwall-bridge)
cargo build --release --locked --bin shearwall --bin shearwall-bridge

# 1. Verify environment, KB corpus BLAKE3 digest, and live read-only host probe
./target/release/shearwall doctor --json

# 2. Run dual-tier T0 ESP32-S3 MCU + T5 Frontier H100 Supercluster end-to-end showcase
./target/release/shearwall demo

# 3. Drop-in target regulatory coverage check across all 55 regulations (live or offline dir)
./target/release/shearwall-bridge --json
./target/release/shearwall-bridge --target-dir examples/fixtures/t0-esp32s3-hardened

# 4. Capture privacy-redacted BLAKE3+SHA-256 baseline snapshot & assess across all 55 regulations
./target/release/shearwall probe --out /tmp/s0.snap.json
./target/release/shearwall audit --snapshot /tmp/s0.snap.json --regulation all \
  --html /tmp/report.html --sarif /tmp/audit.sarif --oscal /tmp/oscal.json

# 5. Preview conflict-adapted plan & dry-run diffs (default --dry-run)
./target/release/shearwall plan --snapshot /tmp/s0.snap.json --json
./target/release/shearwall apply --snapshot /tmp/s0.snap.json --dry-run

# 6. Re-probe after hardening & prove posture progress with zero regressions
./target/release/shearwall probe --out /tmp/s1.snap.json
./target/release/shearwall diff /tmp/s0.snap.json /tmp/s1.snap.json --fail-on-regression

# 7. Export offline evidence bundle, print-ready dossier & Clause RTM CSV, then independently verify offline
./target/release/shearwall export --snapshot /tmp/s1.snap.json \
  --format evidence-bundle,dossier-html,rtm-csv --out-dir /tmp/assurance
./target/release/shearwall verify-evidence /tmp/assurance/evidence-bundle.json --json
```

See [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) for complete walkthroughs across all 6 tiers and [docs/DREAM_TEAM_PLAYBOOKS.md](docs/DREAM_TEAM_PLAYBOOKS.md) for 6 multi-pillar cross-repo recipes.

---

## Architecture

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/shearwall-architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/shearwall-architecture-light.svg" />
  <img alt="SHEARWALL Probe, Bridge, #![no_std] Conflict DAG, Atomic Transaction Engine and Dual-Audience Emitter Architecture" src="assets/shearwall-architecture-dark.svg" width="100%" />
</picture>
</div>

Full technical specifications, crate dependency topology, 6-phase Conflict-DAG math, and wire contracts live in [ARCHITECTURE.md](ARCHITECTURE.md) and [THREAT_MODEL.md](THREAT_MODEL.md).

---

## 18-Domain, 250-Control Compile-Time Validated Knowledge Base

Embedded directly via `crates/shearwall-kb/build.rs` with zero runtime files required (`KB_CORPUS_BLAKE3`: `9da19aeb37dcdde12e477ce48189ec08a17f282b4b8ac2fcb23e29e023a9f436`, `KB_CORPUS_SHA256`: `5cc65983bfccc805638db70f8eec1f7bad844acf7a356abf1667684a6cc4bb32`, `0` DAG cycles across `10/10` profiles, `100%` resolution across all **`202` primary sources** cataloged in [docs/SOURCES.md](docs/SOURCES.md)):

| Prefix | Domain | Controls | Prefix | Domain | Controls |
| :---: | :--- | :---: | :---: | :--- | :---: |
| `MCU` | MCU Hardware RoT & Firmware | **15** | `OCI` | Containers & OCI Runtimes | **14** |
| `IOT` | MCU RTOS, Wi-Fi & Embedded Web | **13** | `K8S` | Kubernetes & Service Mesh | **15** |
| `EMB` | Embedded Linux & Edge OTA | **12** | `CLD` | Cloud IAM, IMDS & VPC | **13** |
| `BOOT` | Platform Boot, UEFI & TPM2 | **12** | `APP` | Databases, Web & Proxies | **12** |
| `KRN` | Linux Kernel & KSPP | **20** | `OS` | macOS, Windows & FreeBSD | **15** |
| `FS` | Filesystem & Mount Isolation | **12** | `BLD` | Supply Chain & Compiler Hardening | **11** |
| `AUTH` | Identity, PAM & OpenSSH | **14** | `AIH` | AI-Agent, LLM & MCP Hosts | **18** |
| `NET` | Network, nftables & TLS | **13** | `BMC` | Frontier BMC, Silicon RoT & CC | **14** |
| `MAC` | MAC, LSM, Landlock & systemd | **13** | `HPC` | Frontier GPU Fabric & Weight Vault | **14** |

- **Safety & Adaptation Telemetry:** `54` workload/resource conflict adaptation rules across `40` controls · `21` anti-lockout guarded controls · `14` human-quorum (`IntentSeal/v1`) gated controls · `4` irreversible silicon/lock controls · `16` CISA KEV priority controls · `770` regulatory clause mappings across `52` mapped (`55` supported) regulations.

---

## 55 Global Regulatory & Technical Crosswalk

Filter any audit, bridge report, plan, diff, or export with `--regulation <slug|all>`:

| Jurisdiction / Category | Regulations & Technical Standards | CLI Slugs |
| :--- | :--- | :--- |
| **Global Governance** | ISO/IEC 27001:2022 & 27002:2022, SOC 2, NIST CSF 2.0 | `iso27001`, `iso27002`, `soc2`, `nist-csf-2` |
| **Global Technical** | NIST SP 800-53r5, SP 800-171r3, SP 800-190, SP 800-207, CIS Controls v8.1 & Benchmarks, CSA CCM v4, OWASP (ASVS/IoT/LLM/Agentic) | `nist-800-53`, `nist-800-171`, `nist-800-190`, `nist-800-207`, `cis-controls-v8`, `cis-benchmarks`, `csa-ccm-4`, `owasp-asvs`, `owasp-iot`, `owasp-llm`, `owasp-agentic` |
| **European Union** | NIS2 (EU 2022/2555), EU CRA (EU 2024/2847 Annex I), EN 18031-1/2/3 (RED), DORA, GDPR Art. 25/32, EU AI Act Art. 15 & GPAI | `nis2`, `eu-cra`, `en-18031`, `dora`, `gdpr`, `eu-ai-act` |
| **EU National & IoT** | ANSSI BP-028 / SecNumCloud, BSI IT-Grundschutz / C5 / TR-02102, ETSI EN 303 645 | `anssi-bp028`, `bsi-grundschutz`, `bsi-c5`, `etsi-en-303-645` |
| **US Federal & Sectoral** | FedRAMP High, CMMC 2.0, DISA STIG, NSA/CISA ZT, PCI-DSS v4.0.1, HIPAA, SOX ITGC, NYDFS 500, NERC CIP | `fedramp`, `cmmc-2`, `disa-stig`, `nsa-cisa`, `pci-dss-4`, `hipaa`, `sox-itgc`, `nydfs-500`, `nerc-cip` |
| **US IoT & Frontier AI** | NIST IR 8259/8425, NIST AI RMF 1.0, CISA KEV, RAND SL1-SL5 | `nist-ir-8259`, `nist-ir-8425`, `nist-ai-rmf`, `cisa-kev`, `rand-sl` |
| **Industrial, Auto & Silicon** | IEC 62443-4-2 SL1-SL4, ISO/SAE 21434, Arm PSA Certified L1-L4, DMTF SPDM/CCC | `iec-62443`, `iso-21434`, `psa-certified`, `spdm-ccc` |
| **UK, APAC & LATAM** | ASD Essential Eight & ISM, UK NCSC CAF / PSTI Act, MAS TRM, Japan NISC, India CERT-In, Brazil LGPD | `asd-essential-8`, `uk-ncsc-caf`, `uk-psti`, `mas-trm`, `japan-nisc`, `india-cert-in`, `brazil-lgpd` |
| **Kernel & Threat Baselines** | Linux KSPP, OpenSSF Compiler Hardening, SLSA v1.0, MITRE ATT&CK & D3FEND | `kspp`, `openssf`, `slsa`, `mitre-attack`, `mitre-d3fend` |

---

## MCP `2025-06-18` and AI Agent Integration

Drop `shearwall mcp` directly into **Claude Code**, **Cursor**, **Codex**, or **Antigravity** (zero external MCP dependencies, dual NDJSON + LSP `Content-Length` framing `<= 16 MiB`, nesting guard `<= 64`, `\u0000` ban, canonical `--workspace-dir` confinement, strictly read-only by default):

```json
{
  "mcpServers": {
    "shearwall": {
      "command": "shearwall",
      "args": ["mcp", "--workspace-dir", "/path/to/workspace"]
    }
  }
}
```

- **16 Tools:** `probe_snapshot`, `assess_snapshot`, `evaluate_regulatory_coverage`, `synthesize_playbook`, `diff_snapshots`, `next_hardening_actions`, `query_knowledge_base`, `explain_control`, `simulate_conflict`, `export_artifact` (all `33` `EmitTarget`s), `verify_evidence`, `emit_bridge_collector`, `parse_bridge_payload`, `plan_dry_run`, `list_profiles`, `kb_stats` (+ compatibility aliases `regulatory_matrix`, `next_actions`, `verify_receipt`, `fingerprint_host`).
- **32 Concrete Resources + 4 URI Templates:** `shearwall://kb/{stats,sources,domains/<slug>,control/<id>}`, `shearwall://profiles/<id>`, `shearwall://regulations[/<slug>]`, `shearwall://llms.txt`.
- **5 Prompts:** `harden-mcu-wifi`, `harden-linux-server`, `harden-k8s-cluster`, `harden-ai-mcp-host`, `harden-frontier-gpu-farm`.
- Installable AI Agent Skill: [skills/shearwall/SKILL.md](skills/shearwall/SKILL.md) · Coding-Agent Contracts: [AGENTS.md](AGENTS.md) & [llms.txt](llms.txt).

---

## Measured Release Benchmarks and Verification (`v0.1.0`)

Verified on `linux/x86_64` (`--release --locked`, thin LTO, stripped):

### Workspace Quality & Test Gates (`90 / 90` PASS)

| Gate | Result | Details |
| :--- | :---: | :--- |
| **`cargo test --workspace --locked`** | **90 / 90 PASS** | `shearwall-core`: 20 · `shearwall-kb`: 14 (incl. 1 doctest) · `shearwall-probe`: 20 · `shearwall-txn`: 13 · `shearwall-emit`: 13 · `shearwall-mcp`: 5 · `shearwall-cli`: 5 E2E binary suites |
| **`shearwall-core` `#![no_std]` & `wasm32`** | **20 / 20 PASS** | `cargo check/test -p shearwall-core --no-default-features --locked` |
| **Static Safety & Docs** | **0 Warnings** | `#![forbid(unsafe_code)]` (7/7 crates) · `cargo fmt --check` · `clippy -D warnings` · `RUSTDOCFLAGS="-D warnings" cargo doc` |
| **Repository Security Gate** | **0 Errors** | `scripts/check_repo.py --strict-security` (`36/36` 40-char Node-24 SHA pins, `8/8` XML-valid SVGs, `0` `U+2014`) |
| **Stripped LTO Binaries** | **`5.6 MiB` / `2.9 MiB`** | `target/release/shearwall` (`5,867,448 B`) · `target/release/shearwall-bridge` (`2,973,616 B`) |

### Deterministic Micro-Benchmarks (`./target/release/shearwall bench --iterations 50`)

| Benchmark Operation | p50 Latency | Avg Latency | Throughput | Scope |
| :--- | :---: | :---: | :---: | :--- |
| **`solve_playbook_t0_esp32s3`** | **`380 us`** | `391 us` | `2,551 ops/s` | Full 6-phase Conflict DAG (`T0` MCU SRAM + eFuse quorum) |
| **`solve_playbook_t3_k8s_cilium`** | **`756 us`** | `865 us` | `1,155 ops/s` | Full 6-phase Conflict DAG (`T3` K8s + Cilium + Bulkhead eBPF) |
| **`kb_search_250_controls`** | **`875 us`** | `921 us` | `1,085 ops/s` | Full-text & structured search across all `250` controls & `202` sources |
| **`solve_playbook_t5_frontier_gpu`** | **`955 us`** | `1,088 us` | `918 ops/s` | Full 6-phase Conflict DAG (`T5` H100/B200 RDMA + RAND SL4-SL5) |
| **`assess_and_55_reg_matrix_t0`** | **`1.6 ms`** | `1.8 ms` | `551 ops/s` | Snapshot scoring + Clause RTM + `55`-regulation coverage matrix (`T0`) |
| **`assess_and_55_reg_matrix_t5`** | **`3.1 ms`** | `3.2 ms` | `308 ops/s` | Snapshot scoring + Clause RTM + `55`-regulation coverage matrix (`T5`) |
| **`emit_dashboard_html_and_sarif`** | **`12.5 ms`** | `13.7 ms` | `72 ops/s` | Zero-JS Dark/Light HTML+SVG dashboard + OASIS SARIF 2.1.0 compile |
| **`evidence_merkle_reverify_offline`** | **`23.8 ms`** | `26.6 ms` | `37 ops/s` | Full independent offline re-solve (`250` verdicts + `529` RTM rows + dual Merkle) |

---

## Unified 9-Pillar `xonoxitron` Cybersecurity Suite

**`🧱 SHEARWALL`** is Pillar 5 of Matteo Pisani's (`@xonoxitron`) Unified 9-Pillar Cybersecurity Suite. Every pillar runs 100% standalone on Day 1 with zero functional overlap:

| Pillar | Emoji & Repository | Role in the Unified Suite |
| :-: | :--- | :--- |
| **0A** | ⚡ [`xonoxitron/asmie`](https://github.com/xonoxitron/asmie) | Bare-metal Assembly/C99 local LLM substrate (`2.9 KiB` MCU to `671B` MoE); hardened by SHEARWALL T4 Landlock/seccomp profiles |
| **0B** | 🎯 [`xonoxitron/boresight`](https://github.com/xonoxitron/boresight) | Offline threat intel, Int8 vectors & SARIF/SBOM enricher; enriches SHEARWALL SARIF 2.1.0 posture findings with KEV/EPSS |
| **0C** | 💀 [`xonoxitron/metamorph`](https://github.com/xonoxitron/metamorph) | Authorized autonomous zero-day research & PoV factory; feeds Stage 9 purple-team ATT&CK/SARIF primitives into defensive synthesis |
| **0D** | 🛡️ [`xonoxitron/bounty-report-studio`](https://github.com/xonoxitron/bounty-report-studio) | Zero-dep offline Bug Bounty & Vulnerability Disclosure Workbench (`v1.3.0`); ingests SHEARWALL SARIF 2.1.0 findings into redacted disclosure drafts |
| **1** | 🔥 [`xonoxitron/ironforge`](https://github.com/xonoxitron/ironforge) | Pre-deploy CI/build verifier (`context.lock`, Datalog `SBM/v1`, `ProofLock`, `BuildTrustBundle/v1`, `IntentSeal/v1`) |
| **2** | 🏗️ [`xonoxitron/caisson`](https://github.com/xonoxitron/caisson) | Split-plane dual-lineage LangSec foundry compiling signed `.bee` CVE shields & C7 zero-import WASI declassifiers |
| **3** | 🔐 [`xonoxitron/caplock`](https://github.com/xonoxitron/caplock) | Cross-OS L7 Biscuit capability, `FIDES` `(C,I)` taint & keyless LLM/MCP proxy consuming SHEARWALL `caplock.toml` |
| **4** | ⚓ [`xonoxitron/bulkhead`](https://github.com/xonoxitron/bulkhead) | Linux eBPF CO-RE flight recorder & Dinic min-cut containment preserved by SHEARWALL's Conflict DAG (`CAP_BPF` scoping) |
| **5** | **🧱 [`xonoxitron/shearwall`](https://github.com/xonoxitron/shearwall)** | **Silicon-to-Supercluster dynamic hardening engine, read-only probe, target bridge & 55-regulation oracle** |

> **Ready-to-Run Cross-Repo Configurations:** See [docs/DREAM_TEAM_PLAYBOOKS.md](docs/DREAM_TEAM_PLAYBOOKS.md) for 6 copy-paste-ready Dream Team playbooks combining all 9 pillars (and high-ROI subsets for AI/MCP workstations, Tier 0 MCU IoT shipping, Red-Team & disclosure pipelines, K8s/Frontier GPU farms, and continuous `shearwall-bridge` compliance loops).

---

## Governance & License

- **License:** [Apache License, Version 2.0](LICENSE)
- **Security Policy & Vulnerability Reporting:** [SECURITY.md](SECURITY.md)
- **Threat Model & Residual Risk Matrix:** [THREAT_MODEL.md](THREAT_MODEL.md)
- **Primary Literature Bibliography (`202` Sources):** [docs/SOURCES.md](docs/SOURCES.md)
- **Contributing & Code of Conduct:** [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Brand System & SEO Playbook:** [docs/BRAND_AND_SEO.md](docs/BRAND_AND_SEO.md)
