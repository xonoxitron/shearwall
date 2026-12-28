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
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Version-v0.2.0-2DD4BF?style=flat-square&labelColor=090E12" alt="Version v0.2.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-475569?style=flat-square&labelColor=090E12" alt="Apache-2.0 License" /></a>
  <a href="ARCHITECTURE.md"><img src="https://img.shields.io/badge/Rust-MSRV%201.86-475569?style=flat-square&logo=rust&logoColor=white&labelColor=090E12" alt="Rust MSRV 1.86" /></a>
  <a href="ARCHITECTURE.md"><img src="https://img.shields.io/badge/Core-%23!%5Bno__std%5D-34D399?style=flat-square&labelColor=090E12" alt="no_std Core Solver" /></a>
  <a href="THREAT_MODEL.md"><img src="https://img.shields.io/badge/Safety-%23!%5Bforbid(unsafe__code)%5D-34D399?style=flat-square&labelColor=090E12" alt="forbid(unsafe_code)" /></a>
  <a href="#measured-release-benchmarks-and-verification-v020"><img src="https://img.shields.io/badge/Tests-98%2F98%20Passed-34D399?style=flat-square&labelColor=090E12" alt="98/98 Workspace Tests Passed" /></a>
  <a href="skills/shearwall/SKILL.md"><img src="https://img.shields.io/badge/MCP-2025--11--25%20(17%20Tools)-2DD4BF?style=flat-square&labelColor=090E12" alt="MCP 2025-11-25 / 2025-06-18" /></a>
  <a href="#55-global-regulatory--technical-crosswalk"><img src="https://img.shields.io/badge/KB-312%20Controls%20%C2%B7%2055%2F55%20Regs-34D399?style=flat-square&labelColor=090E12" alt="312 Controls and 55/55 Mapped Regulations" /></a>
  <a href="THREAT_MODEL.md"><img src="https://img.shields.io/badge/Runtime%20LLMs-0%25-475569?style=flat-square&labelColor=090E12" alt="Zero Runtime LLMs" /></a>
</p>

<p>
  <strong>Silicon-to-Supercluster Dynamic Hardening Engine · Exploit-Chain Kill Graph &amp; Exact Min-Cut (<code>attack-sim</code>) · 312-Control / 55/55-Reg KB · Zero-Dep MCP Server</strong><br/>
  <em>100% offline, deterministic, <code>#![forbid(unsafe_code)]</code> Pure-Rust hardening solver with a <code>#![no_std]</code> Conflict-Resolving DAG &amp; Exact Minimum Control Cut spanning <code>T0</code> bare-metal MCU WiFi web servers to <code>T5</code> frontier AI GPU superclusters, <code>247</code> primary literature citations, <code>100%</code> KB probe coverage, CI exit-code target bridge, <code>35</code> native emitters (<code>4/4</code> live-verified suite parity), atomic anti-lockout rollback with <code>intentseal/v1</code>, and offline Merkle evidence verification.</em>
</p>

<p>
  <a href="#live-attack-sim-dual-tier-demo-and-target-bridge-output"><strong>Live Output</strong></a> ·
  <a href="#quickstart-and-continuous-hardening-loop"><strong>Quickstart</strong></a> ·
  <a href="#6-tier-silicon-to-supercluster-continuum"><strong>6-Tier Continuum</strong></a> ·
  <a href="#55-global-regulatory--technical-crosswalk"><strong>55/55 Regulations</strong></a> ·
  <a href="#architecture"><strong>Architecture</strong></a> ·
  <a href="#mcp-2025-11-25-and-ai-agent-integration"><strong>MCP &amp; AI Agents</strong></a> ·
  <a href="#measured-release-benchmarks-and-verification-v020"><strong>Benchmarks</strong></a> ·
  <a href="#unified-8-pillar-xonoxitron-cybersecurity-suite"><strong>8-Pillar Suite</strong></a> ·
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
| **6-Tier Span (`T0` MCU -> `T5` GPU Supercluster)** | OS only | Cloud/K8s only | Unverified text | **All 6 tiers (`T0..T5`, `10` profiles, `12` E2E fixtures)** |
| **Workload & RAM Conflict-DAG Resolution** | Breaks K8s/eBPF/SSH | Alert-only | Hallucination-prone | **`#![no_std]` Conflict DAG (`54` rules, `0` cycles, verified comps)** |
| **Exploit-Chain Kill Graph & Exact Min-Cut** | None | Static graphs | Hallucination-prone | **`#![no_std]` `attack-sim` (`14` chains, exact hitting-set ROI)** |
| **Target Regulatory Bridge (`Covered` vs `Uncovered`)** | None | Partial SaaS rules | Non-deterministic | **`shearwall-bridge` (`3.3 MiB`, CI exit `0/2/3/4`) · `55/55` Regs (`959` clauses)** |
| **100% Offline, Privacy-Redacted Snapshots & `diff`** | None | Streams to cloud | Leaks context | **BLAKE3+SHA-256 `snapshot/v1` + `100%` KB `probe_key` coverage** |
| **Dual-Audience Outputs (Human + AI + Native IaC)** | Text logs | Web console | Chat prose | **`35` `EmitTarget`s (4/4 live suite parity) · Zero-JS HTML · `17` MCP Tools** |
| **Anti-Lockout Canary & Ed25519 Atomic Rollback** | None | None | None | **`--dry-run` Default, `--trusted-quorum-keys` `intentseal/v1`, Rollback** |
| **Offline Bit-Exact Evidence Re-Verification** | None | SaaS screenshots | None | **`verify-evidence` Dual Merkle Proof (`29.5 ms`)** |

---

## Live Attack-Sim, Dual-Tier Demo and Target Bridge Output

### 1. Real `--release` Output: `shearwall attack-sim --target-dir examples/fixtures/t0-esp32s3-wifi-web`

Compute reachable multi-step exploit chains and the **Exact Minimum Control Cut** (smallest, lowest-blast-radius set of controls severing 100% of active compromise paths):

```text
================================================================================
SHEARWALL EXPLOIT-CHAIN KILL GRAPH & EXACT MINIMUM CONTROL CUT  |  Tier 0: Bare-Metal MCU & RTOS
================================================================================
Target   : host-7362eb8b2cf5  |  Snapshot: 53d86db1694f2160  |  Mode: strict-unverified (fail-closed)
Exposure : 2 / 2 REACHABLE (2 CRITICAL, 0 HIGH, 1 CISA KEV)  |  Total Reachable Risk: 18800 bps
Min-Cut  : 2 control(s) sever 2/2 chains (solver: exact_branch_and_bound, blast: 4, clauses unlocked: 9)

[1] EVALUATED MULTI-STEP EXPLOIT CHAINS
  [REACHABLE] ATK-T0-02 CRITICAL MCU SoftAP Default Admin -> HTTP Smuggling/RCE -> Persistent Unsigned OTA Implant (9600 bps) [KEV] (CVE-2020-24586, CVE-2020-12638)
      Path   : S1:T1078[OPEN] -> S2:T1190[OPEN] -> S3:T1542[OPEN]
      Impact : Persistent botnet firmware implant surviving device reboots across local Wi-Fi network  |  Cuts: [SW-IOT-009, SW-IOT-010, SW-IOT-011, SW-IOT-012, SW-MCU-006, SW-MCU-007]
  [REACHABLE] ATK-T0-01 CRITICAL ESP32 Voltage Glitch -> Flash Dump -> WiFi PSK & TLS Key Theft (9200 bps) (CVE-2019-15894, CVE-2019-17391)
      Path   : S1:EMB3D-TID-101[OPEN] -> S2:EMB3D-TID-204[OPEN] -> S3:T1552[OPEN]
      Impact : Full IoT fleet firmware IP, Wi-Fi credential, and device private key compromise  |  Cuts: [SW-IOT-001, SW-MCU-001, SW-MCU-002, SW-MCU-003, SW-MCU-008, SW-MCU-013]

[2] EXACT MINIMUM CONTROL CUT (STEPWISE RISK-COLLAPSE ROI)
  #1  SW-IOT-011   CRITICAL blast: 0 eff:25 | severs [ATK-T0-02] (-9600 bps -> 1 chains left)
      Enforce Unique Per-Device Credentials, Constant-Time Comparison and Lockout
  #2  SW-MCU-013   HIGH     blast:20 eff:25 | severs [ATK-T0-01] (-9200 bps -> 0 chains left)
      Encrypt Persistent Device Secrets in Hardware-Backed Keystore or NVS

  Stepwise ROI Curve:
    Step 0  (Baseline    ):  2 reachable chain(s) | residual 18800 bps |   0% risk eliminated
    Step 1  (SW-IOT-011  ):  1 reachable chain(s) | residual  9200 bps |  51% risk eliminated
    Step 2  (SW-MCU-013  ):  0 reachable chain(s) | residual     0 bps | 100% risk eliminated
```

### 2. Real `--release` Output: `./target/release/shearwall demo`

```text
================================================================================
SHEARWALL LIVE DUAL-TIER SHOWCASE  |  TIER 0 MCU -> TIER 5 FRONTIER SUPERCLUSTER
================================================================================
Offline Pure-Rust Engine  |  KB: 312 controls, 247 sources, 55 regulations  |  BLAKE3: 715174987b0633dd

[SCENARIO 1] Tier 0: ESP32-S3 Bare-Metal / FreeRTOS Wi-Fi Web Server (512 KiB SRAM, EU CRA & EN 18031)
  Baseline : Grade F (10.72%) [#...............]  |  Covered: 1  Partial: 1  Uncovered: 25
  Hardened : Grade A+ (100.00%) [################]  |  Covered: 27  Partial: 0  Uncovered: 0
  Progress : +8928 bps (+90%)  |  Newly Passed: 25  Newly Adapted: 4  Regressions: 0
  Conflict-DAG Adaptations & Quorum Gates:
    [ADAPT ] SW-MCU-010 -> Adapt TLS 1.3 to ECDSA-P256 hardware offload, MBEDTLS_SSL_IN_CONTENT_LEN=4096, SPKI pinning within SRAM/Flash envelope
    [QUORUM] SW-MCU-001 -> Staged verification only; requires out-of-band human quorum / IntentSeal/v1 attestation before permanent hardware fuse
  Newly Covered Regulations (26): eu-cra, en-18031, nis2, dora, gdpr, bsi-grundschutz, etsi-en-303-645, iso27001, iso27002, soc2, nist-800-53, nist-800-171, nist-ir-8259, nist-ir-8425, fedramp, cmmc-2, owasp-asvs, owasp-iot, iec-62443, iso-21434, psa-certified, uk-psti, openssf, slsa, mitre-d3fend, cisa-kev
  Evidence Bundle Offline Merkle Verification: VERIFIED  (BLAKE3: 2742d9d679cd55d6d931f4a4)

[SCENARIO 2] Tier 5: Frontier AI GPU Supercluster & Weight Vault (H100/B200, GPUDirect RDMA, RAND SL4-SL5)
  Baseline : Grade F ( 0.00%) [................]  |  Covered: 0  Partial: 0  Uncovered: 44
  Hardened : Grade A+ (100.00%) [################]  |  Covered: 44  Partial: 0  Uncovered: 0
  Progress : +10000 bps (+100%)  |  Newly Passed: 126  Newly Adapted: 15  Regressions: 0
  Conflict-DAG Adaptations & Quorum Gates:
    [ADAPT ] SW-BOOT-007 -> iommu_pt_inside_single_tenant_pkey_mig
    [ADAPT ] SW-KRN-006  -> Enforce kernel.unprivileged_bpf_disabled = 1; grant CAP_BPF and CAP_PERFMON exclusively to vetted Bulkhead/Cilium service units
    [ADAPT ] SW-KRN-019  -> single_tenant_hardware_fenced_node
  Newly Covered Regulations (44): eu-cra, nis2, dora, gdpr, eu-ai-act, anssi-bp028, bsi-grundschutz, bsi-c5, iso27001, iso27002, soc2, nist-csf-2, nist-800-53, nist-800-171, nist-800-190, nist-800-207, nist-ir-8425, nist-ai-rmf, cis-controls-v8, cis-benchmarks, disa-stig, fedramp, cmmc-2, pci-dss-4, hipaa, sox-itgc, nydfs-500, nerc-cip, nsa-cisa, csa-ccm-4, owasp-llm, owasp-agentic, spdm-ccc, uk-ncsc-caf, mas-trm, japan-nisc, india-cert-in, rand-sl, kspp, openssf, slsa, mitre-attack, mitre-d3fend, cisa-kev
  Evidence Bundle Offline Merkle Verification: VERIFIED  (BLAKE3: 8dcf37529f409e18fe0c0b0c)
```

### 3. Real `--release` Output: `./target/release/shearwall-bridge --target-dir examples/fixtures/t0-esp32s3-hardened`

Drop **`shearwall-bridge`** (`3.3 MiB` standalone binary, or emit zero-install `sh`/`macos-sh`/`ps1`/`mcu-c` target collectors) onto any target to enforce deterministic CI exit codes (`0/1/2/3/4`) and report **55/55 mapped global regulations**:

```text
================================================================================
SHEARWALL TARGET REGULATORY COVERAGE BRIDGE  |  Tier 0: Bare-Metal MCU & RTOS  |  L2 Hardened
================================================================================
Target: host-90247684cd89  |  OS/Arch: FreeRtos/Xtensa  |  Facts: 53  |  Snapshot: 163ad85fe3b94581
Posture Grade: A+ (100.00%) [####################]  |  Privacy Redacted: true
Coverage Totals (55 evaluated): COVERED: 27  |  PARTIAL: 0  |  UNCOVERED: 0  |  N/A: 28

[COVERED] Regulations Satisfied in Current Target State (27)
  [OK] eu-cra             [############] 100.00%  (15/15 clauses) (2 compensated)
  [OK] en-18031           [############] 100.00%  (14/14 clauses) (4 compensated)
  [OK] nist-ir-8425       [############] 100.00%  (15/15 clauses) (2 compensated)
  [OK] etsi-en-303-645    [############] 100.00%  (8/8 clauses)   (2 compensated)
  [OK] psa-certified      [############] 100.00%  (6/6 clauses)   (1 compensated)
  [OK] nist-800-53        [############] 100.00%  (5/5 clauses)   (2 compensated)
  [OK] iec-62443          [############] 100.00%  (4/4 clauses)   (1 compensated)
  [OK] iso27002           [############] 100.00%  (4/4 clauses)
  [OK] nist-800-171       [############] 100.00%  (3/3 clauses)
  ... (+18 more covered: nis2, dora, gdpr, bsi-grundschutz, iso27001, soc2, nist-csf-2, nist-ir-8259, fedramp, cmmc-2, owasp-asvs, owasp-iot, iso-21434, uk-psti, openssf, slsa, mitre-d3fend, cisa-kev)

[PARTIALLY COVERED] Regulations With Remaining Clause Gaps (0)  |  [UNCOVERED] (0)
```

---

## 6-Tier Silicon-to-Supercluster Continuum

<div align="center">
<img alt="SHEARWALL 6-Tier Silicon-to-Supercluster Continuum, Conflict-Resolving DAG and Cryptographic Evidence Chain" src="assets/shearwall-continuum-dark.svg" width="100%" />
</div>

| Tier | Platforms & Stacks | Controls Mapped | Native Hardening Artifacts Emitted (`35` `EmitTarget`s) |
| :-: | :--- | :---: | :--- |
| **T0** | **Bare-Metal MCU & RTOS** (`ESP32-S3/C6`, `STM32H7/U5`, `nRF54`, `RP2350`; FreeRTOS, Zephyr; lwIP, mbedTLS, MCUboot) | **37** | `sdkconfig.defaults`, `prj.conf`, `lwipopts.h`, `mbedtls_config.h`, `hardening_policy.h`, `caisson-guard.csn` |
| **T1** | **Embedded Linux & Edge** (Yocto, Buildroot, OpenWrt, Alpine Edge) | **100** | U-Boot verified boot, `dm-verity` / RO `fstab`, `nftables`, `sysctl.d`, `ansible`, `cloud-init` |
| **T2** | **Workstations & Servers** (Debian, Ubuntu, RHEL/Rocky/Alma, macOS, Windows, FreeBSD, Mobile, BGP/DNS/Email/PKI) | **186** | `sysctl.d`, `sshd_config.d`, `systemd` drop-ins, `nftables`, `ansible`, `cloud-init`, macOS/Win/BSD playbooks |
| **T3** | **Containers, Kubernetes & Cloud** (Docker, containerd, K8s, Cilium, AWS/GCP/Azure, Wasm/WASI, Modern Datastores) | **227** | Hardened `Dockerfile`, K8s PSS `Namespace` + `NetworkPolicy`, Cilium policy, Terraform `.tf`, `bulkhead-hardening.toml` |
| **T4** | **AI-Agent, Local LLM & MCP Hosts** (`ASMIE`, `Ollama`, `vLLM`, `llama.cpp`, `Boresight`, MCP Servers) | **201** | `caplock.toml`, `caisson-declassifier.csn`, `systemd` Landlock v6 / seccomp drop-ins, `nftables` egress sinkhole, `AGENTS.md`, `SKILL.md` |
| **T5** | **Frontier AI Superclusters** (`H100`/`H200`/`B200`/`MI300X`, Slurm, InfiniBand, RoCEv2, OpenBMC, TDX/SEV-SNP/NVIDIA CC) | **196** | Redfish/OpenBMC JSON, `slurm-shearwall.conf` + GPU HBM scrub `epilog.sh`, IB `partitions.conf`, RDMA-safe `sysctl.d` |

---

## Quickstart and Continuous Hardening Loop

```bash
# Build both pure-Rust stripped LTO binaries (6.3 MiB shearwall + 3.3 MiB shearwall-bridge)
cargo build --release --locked --bin shearwall --bin shearwall-bridge

# 0. One-command repo onboarding (shearwall.toml + SHA-40 pinned CI workflow + AGENTS.md)
./target/release/shearwall init --dir . --tier auto --regulations eu-cra,nis2 --fail-under 90 --with-suite

# 1. Verify environment, KB corpus BLAKE3 digest, and live read-only host probe
./target/release/shearwall doctor --json

# 2. Compute Exploit-Chain Kill Graph & Exact Minimum Control Cut (zero-JS inline-SVG HTML!)
./target/release/shearwall attack-sim --target-dir examples/fixtures/t0-esp32s3-wifi-web \
  --out-html /tmp/kill-graph.html --fail-on-reachable critical

# 3. Run dual-tier T0 ESP32-S3 MCU + T5 Frontier H100 Supercluster end-to-end showcase (both -> 100.00% A+)
./target/release/shearwall demo

# 4. Drop-in target regulatory coverage & CI exit-code gate across all 55/55 regulations
./target/release/shearwall-bridge --target-dir examples/fixtures/t0-esp32s3-hardened \
  --fail-under 95 --require-regulation eu-cra,en-18031,psa-certified \
  --fail-on-critical-blocker --fail-on-reachable-chain critical

# 5. Capture privacy-redacted BLAKE3+SHA-256 baseline snapshot & assess across all 55/55 regulations
./target/release/shearwall probe --out /tmp/s0.snap.json
./target/release/shearwall audit --snapshot /tmp/s0.snap.json --regulation all \
  --html /tmp/report.html --sarif /tmp/audit.sarif --oscal /tmp/oscal.json

# 6. Preview conflict-adapted plan & dry-run diffs (default --dry-run; --trusted-quorum-keys for irreversible)
./target/release/shearwall plan --snapshot /tmp/s0.snap.json --json
./target/release/shearwall apply --snapshot /tmp/s0.snap.json --dry-run

# 7. Re-probe after hardening & prove posture progress with zero regressions
./target/release/shearwall probe --out /tmp/s1.snap.json
./target/release/shearwall diff /tmp/s0.snap.json /tmp/s1.snap.json --fail-on-regression

# 8. Export offline evidence bundle, print-ready dossier & Clause RTM CSV, then independently verify offline
./target/release/shearwall export --snapshot /tmp/s1.snap.json \
  --format evidence-bundle,dossier-html,attack-sim-html,rtm-csv,suite --out-dir /tmp/assurance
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

## 22-Domain, 312-Control Compile-Time Validated Knowledge Base

Embedded directly via `crates/shearwall-kb/build.rs` with zero runtime files required (`KB_CORPUS_BLAKE3`: `715174987b0633ddf9713102a34287ef4623bf33576252c91fde93ad2df44e30`, `KB_CORPUS_SHA256`: `af3b4ad8a06b081f90c8ef1c2cabad63119e90ed469374909ccccab097767e14`, `0` DAG cycles across `10/10` profiles, `100%` resolution across all **`247` primary sources** cataloged in [docs/SOURCES.md](docs/SOURCES.md), **`312/312` (`100%`) KB `probe_key` coverage**):

| Prefix | Domain | Controls | Prefix | Domain | Controls |
| :---: | :--- | :---: | :---: | :--- | :---: |
| `MCU` | MCU Hardware RoT & Firmware | **15** | `CLD` | Cloud IAM, IMDS & VPC | **13** |
| `IOT` | MCU RTOS, Wi-Fi & Embedded Web | **13** | `APP` | Databases, Web & Proxies | **12** |
| `EMB` | Embedded Linux & Edge OTA | **12** | `OS` | macOS, Windows & FreeBSD | **15** |
| `BOOT` | Platform Boot, UEFI & TPM2 | **12** | `BLD` | Supply Chain & Compiler Hardening | **11** |
| `KRN` | Linux Kernel & KSPP | **20** | `AIH` | AI-Agent, LLM & MCP Hosts | **18** |
| `FS` | Filesystem & Mount Isolation | **12** | `BMC` | Frontier BMC, Silicon RoT & CC | **14** |
| `AUTH` | Identity, PAM & OpenSSH | **14** | `HPC` | Frontier GPU Fabric & Weight Vault | **14** |
| `NET` | Network, nftables & TLS | **13** | `MOB` | Mobile Endpoints (Android & iOS) | **10** |
| `MAC` | MAC, LSM, Landlock & systemd | **13** | `INF` | BGP, DNS, Email, PKI, HSM & Vault | **16** |
| `OCI` | Containers & OCI Runtimes | **14** | `CICD` | CI/CD Pipelines, SLSA L4 & Attestation | **12** |
| `K8S` | Kubernetes & Service Mesh | **15** | `WASM`/`DATA` | WebAssembly/WASI & Modern Datastores | **24** |

- **Safety, Exploit-Chain & Adaptation Telemetry:** `14` real-world multi-step exploit chains (`ATK-T0-01..ATK-T5-02`) · `54` workload/resource conflict adaptation rules across `40` controls · `21` anti-lockout guarded controls · `16` human-quorum (`intentseal/v1`) gated controls · `4` irreversible silicon/lock controls · `17` CISA KEV priority controls · `959` regulatory clause mappings across **`55 / 55` (100%) mapped global regulations**.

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

## MCP `2025-11-25` and AI Agent Integration

Drop `shearwall mcp` directly into **Claude Code**, **Cursor**, **Codex**, or **Antigravity** (negotiates MCP **`2025-11-25`** and **`2025-06-18`**, zero external MCP dependencies, dual NDJSON + LSP `Content-Length` framing `<= 16 MiB`, nesting guard `<= 64`, `\u0000` ban, canonical `--workspace-dir` confinement, strictly read-only by default):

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

- **Drop-In Multi-Pillar Suite Profiles (`< 128`-tool LLM API cap):** [`mcp-dream-team.json`](examples/mcp_clients/mcp-dream-team.json) (`67` tools across all 7 MCP-enabled suite pillars under `--profile core`; `81` with optional standalone `bounty-report-studio`), [`mcp-blue-team.json`](examples/mcp_clients/mcp-blue-team.json) (`55` tools: `45` Zero-LLM TCB + `10` read-only `boresight`), and [`mcp-red-team.json`](examples/mcp_clients/mcp-red-team.json) (`39` tools: `boresight` `core` + `metamorph` `core` + `shearwall` `attack-sim`; see [examples/mcp_clients/README.md](examples/mcp_clients/README.md)).

- **17 Tools:** `probe_snapshot`, `assess_snapshot`, `evaluate_regulatory_coverage`, `synthesize_playbook`, `simulate_attack_paths`, `diff_snapshots`, `next_hardening_actions`, `query_knowledge_base`, `explain_control`, `simulate_conflict`, `export_artifact` (all `35` `EmitTarget`s), `verify_evidence`, `emit_bridge_collector` (`sh`, `macos-sh`, `ps1`, `mcu-c`), `parse_bridge_payload`, `plan_dry_run`, `list_profiles`, `kb_stats` (+ compatibility aliases `attack_sim`, `regulatory_matrix`, `next_actions`, `verify_receipt`, `fingerprint_host`).
- **36 Concrete Resources + 4 URI Templates:** `shearwall://kb/{stats,sources,domains/<slug>,control/<id>}`, `shearwall://profiles/<id>`, `shearwall://regulations[/<slug>]`, `shearwall://llms.txt`.
- **5 Prompts:** `harden-mcu-wifi`, `harden-linux-server`, `harden-k8s-cluster`, `harden-ai-mcp-host`, `harden-frontier-gpu-farm`.
- Installable AI Agent Skill: [skills/shearwall/SKILL.md](skills/shearwall/SKILL.md) · Coding-Agent Contracts: [AGENTS.md](AGENTS.md) & [llms.txt](llms.txt).

---

## Measured Release Benchmarks and Verification (`v0.2.0`)

Verified on `linux/x86_64` (`--release --locked`, thin LTO, stripped):

### Workspace Quality & Test Gates (`98 / 98` PASS)

| Gate | Result | Details |
| :--- | :---: | :--- |
| **`cargo test --workspace --locked`** | **98 / 98 PASS** | `shearwall-core`: 22 · `shearwall-kb`: 14 (incl. 1 doctest) · `shearwall-probe`: 21 · `shearwall-txn`: 13 · `shearwall-emit`: 14 · `shearwall-mcp`: 8 (2 unit + 6 integration) · `shearwall-cli`: 6 E2E binary suites |
| **`shearwall-core` `#![no_std]` & `wasm32`** | **22 / 22 PASS** | `cargo check -p shearwall-core --no-default-features --target wasm32-unknown-unknown --locked` + `cargo test` |
| **4/4 Live Sibling Suite Parity** | **4 / 4 RC=0** | `scripts/verify_suite_parity.sh`: `caplock` PASS, `bulkheadd` `mode=enforce`, `caisson` Wasm+C++23+SBM/v1 0 findings, `ironforge lock+doctor` PASS |
| **Static Safety & Docs** | **0 Warnings** | `#![forbid(unsafe_code)]` (7/7 crates) · `cargo fmt --check` · `clippy -D warnings` · `RUSTDOCFLAGS="-D warnings" cargo doc` |
| **Repository Security Gate** | **0 Errors** | `scripts/check_repo.py --strict-security` (`100%` 40-char SHA pins, `8/8` XML-valid SVGs, `0` `U+2014`) |
| **Stripped LTO Binaries** | **`6.3 MiB` / `3.3 MiB`** | `target/release/shearwall` (`6,645,720 B`) · `target/release/shearwall-bridge` (`3,501,640 B`) |

### Deterministic Micro-Benchmarks (`./target/release/shearwall bench --iterations 50`)

| Benchmark Operation | p50 Latency | Avg Latency | Throughput | Scope |
| :--- | :---: | :---: | :---: | :--- |
| **`solve_playbook_t0_esp32s3`** | **`458 us`** | `471 us` | `2,121 ops/s` | Full 6-phase Conflict DAG (`T0` MCU SRAM + eFuse quorum) |
| **`solve_playbook_t3_k8s_cilium`** | **`877 us`** | `927 us` | `1,078 ops/s` | Full 6-phase Conflict DAG (`T3` K8s + Cilium + Bulkhead eBPF) |
| **`kb_search_312_controls`** | **`1,041 us`** | `1,102 us` | `907 ops/s` | Full-text & structured search across all `312` controls & `247` sources |
| **`solve_playbook_t5_frontier_gpu`** | **`1,090 us`** | `1,166 us` | `857 ops/s` | Full 6-phase Conflict DAG (`T5` H100/B200 RDMA + RAND SL4-SL5) |
| **`assess_and_55_reg_matrix_t0`** | **`2.0 ms`** | `2.1 ms` | `472 ops/s` | Snapshot scoring + Clause RTM + `55/55`-regulation coverage matrix (`T0`) |
| **`assess_and_55_reg_matrix_t5`** | **`3.7 ms`** | `3.8 ms` | `260 ops/s` | Snapshot scoring + Clause RTM + `55/55`-regulation coverage matrix (`T5`) |
| **`emit_dashboard_html_and_sarif`** | **`12.5 ms`** | `12.5 ms` | `80 ops/s` | Zero-JS Dark/Light HTML+SVG dashboard + OASIS SARIF 2.1.0 compile |
| **`evidence_merkle_reverify_offline`** | **`29.5 ms`** | `30.0 ms` | `33 ops/s` | Full independent offline re-solve (`312` KB verdicts + RTM + dual Merkle) |

---

## Unified 8-Pillar `xonoxitron` Cybersecurity Suite

**`🧱 SHEARWALL`** is Pillar 5 of Matteo Pisani's (`@xonoxitron`) Unified 8-Pillar Cybersecurity Suite. Every pillar runs 100% standalone on Day 1 with zero functional overlap:

| Pillar | Repository | Emoji | Tag / Release | Role in the Unified Suite |
| :---: | :--- | :---: | :---: | :--- |
| `0A` | [`ASMIE`](https://github.com/xonoxitron/asmie) | `⚡` | `v0.5.0` | Bare-metal Assembly/C99 LLM inference engine (2.9 KB MCU to 671B MoE); hardened by SHEARWALL T4 Landlock/seccomp profiles |
| `0B` | [`BORESIGHT`](https://github.com/xonoxitron/boresight) | `🎯` | `v0.7.0` | Offline threat intelligence, int8 vector search & SARIF enricher; enriches SHEARWALL SARIF 2.1.0 posture findings with KEV/EPSS |
| `0C` | [`METAMORPH`](https://github.com/xonoxitron/metamorph) | `💀` | `v3.4.0` | Autonomous zero-day research & PoV factory; feeds Stage 9 purple-team ATT&CK/SARIF primitives into defensive synthesis |
| `1` | [`IRONFORGE`](https://github.com/xonoxitron/ironforge) | `🔥` | `v0.5.0` | Pre-deploy build, TR39/MCP context.lock, Datalog SBM & ProofLock foundry (`BuildTrustBundle/v1`, `IntentSeal/v1`) |
| `2` | [`CAISSON`](https://github.com/xonoxitron/caisson) | `🏗️` | `v0.2.0` | Watertight LangSec parser & Wasm sandbox foundry (`.bee` & C7 WASI) |
| `3` | [`CAPLOCK`](https://github.com/xonoxitron/caplock) | `🔐` | `v0.5.0` | Cross-OS L7 Biscuit capability proxy, FIDES taint & keyless LLM/MCP broker consuming SHEARWALL `caplock.toml` |
| `4` | [`BULKHEAD`](https://github.com/xonoxitron/bulkhead) | `⚓` | `v0.5.0` | Linux eBPF CO-RE flight recorder, Dinic min-cut containment & RAM-KEV preserved by SHEARWALL's Conflict DAG (`CAP_BPF` scoping) |
| `5` | [**`SHEARWALL`**](https://github.com/xonoxitron/shearwall) *(this repository)* | `🧱` | `v0.2.0` | Silicon-to-Supercluster dynamic hardening engine, exploit-chain min-cut (`attack-sim`), live probe & `55/55` global compliance |

> **Ready-to-Run Cross-Repo Configurations:** See [docs/DREAM_TEAM_PLAYBOOKS.md](docs/DREAM_TEAM_PLAYBOOKS.md) and [examples/mcp_clients/README.md](examples/mcp_clients/README.md) for 6 copy-paste-ready Dream Team playbooks and drop-in multi-pillar MCP profiles (`67` / `55` / `39` tools, safely `< 128`) combining all 8 pillars (plus optional standalone `🛡️` [`bounty-report-studio`](https://github.com/xonoxitron/bounty-report-studio) `v1.4.0` outside the 8-pillar suite).

---

## Governance & License

- **License:** [Apache License, Version 2.0](LICENSE)
- **Security Policy & Vulnerability Reporting:** [SECURITY.md](SECURITY.md)
- **Threat Model & Residual Risk Matrix:** [THREAT_MODEL.md](THREAT_MODEL.md)
- **Primary Literature Bibliography (`247` Sources):** [docs/SOURCES.md](docs/SOURCES.md)
- **Contributing & Code of Conduct:** [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Brand System & SEO Playbook:** [docs/BRAND_AND_SEO.md](docs/BRAND_AND_SEO.md)
