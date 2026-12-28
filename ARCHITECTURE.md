# SHEARWALL Architecture

## 1. Design Philosophy & Core Invariants

**SHEARWALL** (`🧱`) is a **Silicon-to-Supercluster Dynamic Hardening Engine, Read-Only Probe, Target Regulatory Bridge, Exploit-Chain Kill-Graph Simulator, and Global Regulatory Oracle**. Instead of emitting brittle static hardening scripts that break Kubernetes pod routing, lock out remote SSH operators, disable eBPF containment agents, blow microcontroller SRAM budgets, or throttle GPUDirect RDMA fabrics, SHEARWALL models target systems explicitly across **6 compute tiers (`T0..T5`)** and compiles verified, conflict-adapted, rollback-safe configurations and independent cryptographic evidence bundles.

SHEARWALL obeys six non-negotiable architectural invariants:

1. **Zero Runtime LLMs & 100% Offline Execution:** Zero external HTTP clients (`reqwest`/`hyper`/`tokio` banned in `deny.toml`), zero cloud telemetry, and zero probabilistic LLM calls anywhere in the 7-crate workspace.
2. **100% Safe Pure-Rust TCB (`#![forbid(unsafe_code)]`):** Unsafe Rust is forbidden across every crate. Core constraint solving, regulatory coverage classification, exploit-chain Exact Minimum Control Cut (`attack-sim`), temporal diffing, and Merkle evidence verification live inside `#![no_std]` + `alloc` (`shearwall-core`, `wasm32-unknown-unknown` verified).
3. **Read-Only Probing & Target Regulatory Coverage Bridge (`shearwall-probe` + `shearwall-bridge`):** Live and offline target introspection never mutates target state, covers `312/312` (`100%`) KB `probe_key` selectors, redacts PII/hostnames/IPs/MACs/secrets by default, and immediately evaluates `RegulatoryCoverageMatrix` across **55/55** global regulations (`Covered`, `PartiallyCovered`, `Uncovered`, `NotApplicable`) with deterministic CI/CD exit codes (`0/1/2/3/4`).
4. **Zero-Breakage Conflict-Resolving DAG:** Every control declares explicit tier/workload predicates, resource-budget costs (`ram_kib`, `flash_kib`, `latency_us`), workload conflicts, and compensating controls, producing an auditable `JustificationEntry` whenever a control is `Adapted` or `NotApplicable` (crediting `Adapted` only when non-empty compensating controls are verified passing).
5. **Atomic Anti-Lockout Transactions & Fail-Closed Irreversible Hardware Gates (`shearwall-txn`):** Mutation defaults strictly to `--dry-run`; active SSH sessions are protected by `PRE-SSH-001` and timed dead-man canaries; irreversible silicon fuses (eFuse/RDP2/TPM2/SL5 locks) require explicit `--confirm-irreversible` and a quorum-verified `IntentSeal/v1` signed by a key in `--trusted-quorum-keys` (fail-closed by default); every commit signs an Ed25519 `verify_strict` receipt with instant transactional rollback.
6. **Bit-Exact Independent Offline Re-Verification (`verify-evidence`):** Every assessment can be packed into a self-contained `shearwall.evidence-bundle/v1` binding raw privacy-redacted observations, compile-time `KB_CORPUS_BLAKE3`, product/firmware/SBOM/VEX digests, clause-level RTM, and compensating-control ledger under dual BLAKE3 + SHA-256 Merkle roots that any independent reviewer can re-verify offline with zero live target access.

---

## 2. Silicon-to-Supercluster Topology & TCB Flow

```mermaid
flowchart LR
    subgraph TARGETS["6-Tier Compute Continuum (T0..T5)"]
        T0["T0 Bare-Metal MCU / RTOS (ESP32-S3, STM32U5, Zephyr, lwIP/mbedTLS)"]
        T12["T1 Edge Linux & T2 OS/Servers (Yocto, Debian/RHEL, macOS, Windows, Mobile)"]
        T34["T3 K8s/Cloud/CI & T4 AI/MCP Hosts (Cilium, Wasm/WASI, SLSA L4, Bulkhead, ASMIE, Caplock)"]
        T5["T5 Frontier AI Superclusters (H100/B200, TDX/CC, IB/RoCE, Slurm, Redfish)"]
    end

    subgraph PROBE["Read-Only Introspection & Target Bridge (312/312 Probe Coverage)"]
        PR["shearwall-probe (Live Linux/macOS/Win + Offline MCU/CI/DB/K8s/TF/Mobile/Wasm/Redfish/Slurm)"]
        BR["shearwall-bridge (Target Sub-Tool -> 55/55 Reg Matrix + Attack-Sim CI Exit Codes 0..4)"]
        SN["shearwall.snapshot/v1 (Privacy-Redacted · RFC 8785 JCS · BLAKE3 + SHA-256)"]
    end

    subgraph CORE["Pure-Rust Safe TCB (#![forbid(unsafe_code)], Zero Runtime LLMs)"]
        KB["shearwall-kb (build.rs Validated: 22 Domains, 312 Controls, 247 Sources, 55/55 Regs, 14 Chains)"]
        DAG["shearwall-core (#![no_std] 6-Phase Conflict DAG, Attack-Sim Exact Min-Cut, 55-Reg Matrix, Diff)"]
        TXN["shearwall-txn (--dry-run Default, SSH Canary, Fail-Closed IntentSeal/v1 Gate, Ed25519 Receipt)"]
    end

    subgraph OUTPUTS["Dual-Audience Reports, 35 Native Emitters & MCP"]
        EM["shearwall-emit (35 Targets: sdkconfig, C headers, sysctl, nftables, K8s, TF, Slurm, Redfish, 4/4 Suite)"]
        DOC["Human & Assurance (Zero-JS HTML+SVG Dashboard, attack-sim-html, dossier-html, rtm-csv, OSCAL, SARIF)"]
        AI["AI Agents (shearwall-mcp 2025-11-25/2025-06-18: 17 Tools, 36 Resources, 5 Prompts, agent-report.json)"]
    end

    T0 --> PR
    T12 --> PR
    T34 --> PR
    T5 --> PR
    PR --> SN
    PR --> BR
    BR --> DAG
    SN --> DAG
    KB --> DAG
    DAG --> TXN
    DAG --> EM
    DAG --> DOC
    DAG --> AI
    TXN --> DOC
```

---

## 3. Workspace Crate Dependency Graph (7 Crates, 2 Binaries)

```mermaid
flowchart TD
    CLI["shearwall-cli (bins: shearwall + shearwall-bridge; 20 subcommands incl. attack-sim & init)"]
    MCP["shearwall-mcp (Zero-Dep Stdio JSON-RPC 2.0 MCP 2025-11-25/2025-06-18; 17 Tools, 36 Resources)"]
    TXN["shearwall-txn (Dry-Run, SSH Canary, Fail-Closed IntentSeal/v1, Atomic Rollback, verify-evidence)"]
    EMIT["shearwall-emit (35 Deterministic Targets: MCU, OS, K8s, Slurm, Redfish, 4/4 Suite, Attack-Sim HTML, SARIF)"]
    PROBE["shearwall-probe (312/312 KB Probe Coverage: Live + Offline MCU/CI/DB/K8s/TF/Mobile/Wasm/Redfish/Slurm)"]
    KB["shearwall-kb (build.rs Validated 312-Control KB + 247 Sources + 14 Exploit Chains + KB_CORPUS_BLAKE3)"]
    CORE["shearwall-core (#![no_std] + alloc: Schema, Conflict DAG, Attack-Sim Min-Cut, 55-Reg Matrix, Diff, Merkle)"]

    CLI --> MCP
    CLI --> TXN
    CLI --> EMIT
    CLI --> PROBE
    CLI --> KB
    CLI --> CORE
    MCP --> TXN
    MCP --> EMIT
    MCP --> PROBE
    MCP --> KB
    MCP --> CORE
    TXN --> EMIT
    TXN --> CORE
    EMIT --> KB
    EMIT --> CORE
    PROBE --> KB
    PROBE --> CORE
    KB --> CORE
```

### TCB & Dependency Discipline

| Layer | Crates / Binaries | Hard Guarantees |
| :--- | :--- | :--- |
| **`#![no_std]` Solver Kernel** | `shearwall-core` | `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `wasm32-unknown-unknown` verified, deterministic `BTreeMap`/`BTreeSet`, Exact Min-Cut exploit-chain branch-and-bound solver, integer/basis-point scoring determinism, zero OS/FS/network deps |
| **Compile-Time KB & Provenance** | `shearwall-kb` | `build.rs` enforces zero duplicate IDs, zero dangling deps/conflicts/compensations/sources/attack-chain controls, zero global DAG cycles, 55/55 regulatory + 247 citation mappings, baked `KB_CORPUS_BLAKE3` + `KB_CORPUS_SHA256` |
| **Read-Only Telemetry Plane** | `shearwall-probe`, `shearwall-bridge` | `312/312` (`100%`) KB `probe_key` coverage, bounded reads (`<= 1 MiB`), `O_NOFOLLOW`, default privacy redaction, ELF `.note.gnu.property` CET/BTI/PAC parsing, RFC 8785 JCS + BLAKE3 + SHA-256 snapshot sealing, deterministic CI exit codes (`0/1/2/3/4`) |
| **Deterministic Compiler Plane** | `shearwall-emit` | `35` pure-Rust `EmitTarget`s; 4/4 live-verified sibling suite configs (`caplock.toml`, `bulkhead-hardening.toml`, `caisson-guard.csn`, `ironforge.toml`); zero `<script>` tags in `report.html` / `attack-sim.html` / `dossier-html`; RFC 4180 CSV sanitization; native YAML without `serde_yaml` |
| **Transactional & Cryptographic Plane** | `shearwall-txn` | `--dry-run` default, SSH dead-man canary, fail-closed `--trusted-quorum-keys` `intentseal/v1` gate, `ed25519-dalek 2.2` `verify_strict`, `Zeroizing` seeds, `OsRng` CSPRNG, `0o600` keys, atomic rollback, offline `verify-evidence` |
| **Agent & Operator Interfaces** | `shearwall-mcp`, `shearwall-cli` | Synchronous stdio JSON-RPC 2.0 (`16 MiB` cap, NUL escape ban, canonical `--workspace-dir` containment, read-only default); `20` CLI subcommands (`attack-sim`, `init`, `bridge`, `demo`, `verify-evidence`, ...) with global `--json` |

---

## 4. Deep Engine Specifications

### 4.1 Six-Phase Deterministic Conflict-Resolving DAG Solver (`shearwall-core`)

1. **Phase 1 - Applicability & Regulation Filtering:** Evaluates typed predicates over `ComputeTier`, `HardeningProfile`, `WorkloadTag[]`, and `--regulation <slug|all>`, recording explicit `NotApplicable` entries with technical rationale.
2. **Phase 2 - Resource-Envelope & Workload Conflict Adaptation:**
   - Tracks `ram_kib`, `flash_kib`, and `latency_us` budgets (`T0` MCU SRAM/ISR & `T5` GPU RDMA).
   - Adapts known real-world collisions deterministically:
     - **T0 ESP32/STM32 (`512 KiB SRAM`):** Adapts full TLS 1.3 cipher/buffer footprint to ECDSA-P256 + `MBEDTLS_SSL_IN_CONTENT_LEN=4096` + SPKI pinning and stages irreversible eFuse/JTAG locks (`L1-Dev -> L2-Prod`).
     - **T2/T3 Docker/K8s/Cilium/WireGuard:** Preserves `ip_forward=1`, promotes `nftables` forward default-drop + Cilium NetworkPolicies; adapts `unprivileged_bpf_disabled=1` + `CAP_BPF` scoping for `BulkheadEbpfAgent`; adapts `MemoryDenyWriteExecute` on JIT/Wasm/LLM units (`ASMIE`, JVM, V8) with Landlock ABI v6 + `SystemCallFilter`.
     - **T2/T4 Active SSH:** Auto-injects `PRE-SSH-001` (authorized key verification + active `$SSH_CONNECTION` CIDR allowlist + timed canary) ahead of `PasswordAuthentication no` and firewall default-drop.
     - **T5 Frontier GPU Farm (`preserve_rdma_p2p=true`):** Reconciles strict IOMMU/ACS + RoCEv2 MACsec + NVIDIA Hopper/Blackwell CC with GPUDirect RDMA latency via ConnectX-7/BlueField-3 hardware MACsec offload, InfiniBand PKey partitioning, MIG isolation, and Slurm HBM scrub epilogs.
3. **Phase 3 - Compensating-Control Auto-Promotion & Justification Ledger:** Automatically activates tier-compatible declared `compensating_controls[]` whenever a primary control is `Adapted` or `NotApplicable`, emitting structured `JustificationEntry { control_id, disposition, trigger_predicate, technical_rationale, compensating_controls, residual_risk }`. `Adapted` controls earn compliance credit only when their compensating controls are non-empty and verified passing.
4. **Phase 4 - Deterministic Priority Kahn Topological Sort:** Orders the ready queue by `(ExecutionPhase, BlastRadius, -Severity, ControlId)` and fails closed on any cycle.
5. **Phase 5 - Blast Radius, Irreversible Hardware Gate & Assessment:** Computes cumulative blast radius (`0..=100`), flags `reboot_required` and `irreversible` fuses, evaluates probe predicates (`Eq`, `Ne`, `Gte`, `Lte`, `SemverGte`, `Contains`, `NotContains`, `InSet`, `BitmaskAll`, `Exists`, `Absent`, `All`, `Any`) against `snapshot.facts`, outputs weighted domain scores (`0..=100`), letter grade (`A+..F`), prioritized `next_actions[]`, and Clause-Level RTM (`Vec<RtmRow>`).
6. **Phase 6 - `RegulatoryCoverageMatrix`, Exploit-Chain Kill Graph (`attack-sim`), Temporal Diff & Merkle Evidence Verification:**
   - `evaluate_regulatory_coverage`: Classifies every one of **55/55** mapped global regulations (`959` clause links) into `Covered`, `PartiallyCovered`, `Uncovered`, or `NotApplicable` with exact `applicable_clauses`, `covered_clauses`, `missing_clauses[]`, `compensated_clauses`, `coverage_pct`, `blocking_criticals`, and `top_remediation_ids`.
   - `simulate_attack_chains`: Evaluates all **14 real-world `T0..T5` exploit chains** (`knowledge/attack_chains.toml`), determines stage-by-stage reachability, computes the **Exact Minimum Control Cut** via deterministic `#![no_std]` weighted hitting-set branch-and-bound, produces a stepwise ROI curve, optionally boosts KEV risk via `--boresight-kev`, and exports `--export-metamorph-targets`.
   - `diff_snapshots`: Computes posture score delta, grade shift, newly remediated controls, configuration regressions (non-zero CI exit under `--fail-on-regression`), footprint deltas, and per-regulation progress.
   - `verify_evidence_bundle`: Independently recomputes `snapshot` digests, verifies `kb_corpus_blake3`, re-runs the deterministic solver and RTM generator over raw observations, and validates bit-exact BLAKE3 + SHA-256 Merkle roots (plus optional Ed25519 `verify_strict` signature).

### 4.2 Target Regulatory Coverage Bridge (`shearwall-bridge` & `shearwall bridge`)

Designed to run directly on a target host (as the standalone `shearwall-bridge` binary or via zero-install target collectors `sh`/`ps1`/`macos-sh`/`mcu-c` piping into `shearwall bridge`), the bridge performs a 100% read-only capture of the target's live state and immediately reports back:
- **Which regulations are Covered** in the target's current state (100% of applicable mandatory clauses satisfied or formally compensated).
- **Which regulations are Partially Covered or Uncovered**, pinpointing exact missing clauses, failing control IDs, blocking criticals, and top remediation actions ranked by risk reduction per unit effort.
- **Which regulations are Not Applicable** to the target's compute tier and workload footprint, with structured technical rationale.
- **Deterministic CI/CD Gate Exit Codes:** `0` = pass, `1` = runtime error, `2` = `--fail-under` posture threshold breached, `3` = `--require-regulation` gate breached, `4` = `--fail-on-critical-blocker` / `--fail-on-reachable-chain` gate breached. Supports `--summary-format exec|table|github-md` for native `$GITHUB_STEP_SUMMARY` tables.

### 4.3 Dual-Audience Emitters (`35` Deterministic `EmitTarget`s in `shearwall-emit`)

- **Tier 0 MCU:** `sdkconfig` (`sdkconfig.defaults`), `zephyr` (`prj.conf`), `c-headers` (`lwipopts.h`, `mbedtls_config.h`, `hardening_policy.h`)
- **Tier 1-2 OS:** `sysctl`, `sshd`, `systemd`, `nftables`, `ansible`, `cloud-init`
- **Tier 3 Cloud/K8s:** `k8s` (PSS Restricted `Namespace`, `NetworkPolicy`, `securityContext`), `dockerfile`, `terraform`
- **Tier 5 Frontier:** `redfish` (OpenBMC/iDRAC/iLO JSON + SPDM checklist), `slurm` (`slurm-shearwall.conf`, `cgroup.conf`, GPU HBM scrub `epilog.sh`, InfiniBand `partitions.conf`)
- **8-Pillar Suite (4/4 Live-Verified Sibling Schemas):** `suite` (`caplock.toml`, `bulkhead-hardening.toml`, `ironforge.toml`, `caisson-guard.csn`, `caisson-declassifier.csn`)
- **Human & Archival Technical Assurance:** `markdown` (`AUDIT_REPORT.md`, `HARDENING_PLAN.md`), `html` (zero-JS Dark/Light Interactive HTML+SVG Dashboard with Attack-Sim section), `attack-sim-html` (standalone zero-JS inline-SVG Exploit-Chain Kill Graph + Min-Cut Barrier + ROI Curve), `attack-sim-json`, `dossier-html` (print-ready `@media print` air-gapped Technical Assurance Dossier with provenance, Merkle chain, Attack-Sim Kill Graph, Clause RTM, Justification Ledger, Conflict DAG SVG, and temporal diff proof), `rtm-csv`, `rtm-json`
- **AI-Agent & Enterprise Compliance:** `agent-json` (`agent-report.json`), `agent-kit` (`AGENTS.md`, `SKILL.md`, `llms.txt`), `sarif` (OASIS SARIF 2.1.0), `oscal` (NIST OSCAL 1.1.2 Assessment Results), `evidence-bundle` (`shearwall.evidence-bundle/v1`)

### 4.4 Native Zero-External-Dep MCP `2025-11-25` / `2025-06-18` Server (`shearwall-mcp`)

Pure `std::io` synchronous stdio JSON-RPC 2.0 server (dual NDJSON + LSP `Content-Length` framing `<= 16 MiB`, nesting guard `<= 64`, `\u0000` escape ban, canonical `realpath` `--workspace-dir` containment, read-only default):
- **17 Tools:** `probe_snapshot`, `assess_snapshot`, `evaluate_regulatory_coverage`, `simulate_attack_paths`, `synthesize_playbook`, `diff_snapshots`, `next_hardening_actions`, `query_knowledge_base`, `explain_control`, `simulate_conflict`, `export_artifact`, `verify_evidence`, `emit_bridge_collector`, `parse_bridge_payload`, `plan_dry_run`, `list_profiles`, `kb_stats` (+ aliases `attack_sim`, `regulatory_matrix`, `next_actions`, `verify_receipt`, `fingerprint_host`).
- **36 Concrete Resources + 4 URI Templates:** `shearwall://kb/{stats,sources,domains/<slug>,control/<id>}`, `shearwall://profiles/<id>`, `shearwall://regulations[/<slug>]`, `shearwall://llms.txt`.
- **5 Prompts:** `harden-mcu-wifi`, `harden-linux-server`, `harden-k8s-cluster`, `harden-ai-mcp-host`, `harden-frontier-gpu-farm`.

---

## 5. Locked Cross-Suite Wire Contracts

| Contract | Exact Schema / Domain Separator | Direction |
| :--- | :--- | :--- |
| **`shearwall.snapshot/v1`** | `"shearwall.snapshot/v1"` · RFC 8785 JCS + `BLAKE3` + `SHA-256` | `shearwall-probe` / `shearwall-bridge` -> `shearwall-core` / Auditors / AI Agents |
| **`shearwall.evidence-bundle/v1`** | `"shearwall.evidence-bundle/v1"` · Dual Merkle Root (`BLAKE3` + `SHA-256`) | `shearwall-emit` -> Independent Offline Reviewer (`verify-evidence`) |
| **`shearwall.receipt/v1`** | `"shearwall.receipt/v1"` · `b"shearwall.receipt/v1\0"` · Ed25519 `verify_strict` | `shearwall-txn` -> Audit Ledger / `verify-receipt` / `rollback` |
| **`IntentSeal/v1`** | `"intentseal/v1"` · `b"intentseal/v1\0"` (canonical wire parity with `IRONFORGE` / `CAISSON` / `CAPLOCK`, fail-closed `--trusted-quorum-keys`) | Human Quorum -> `shearwall-txn` (Irreversible eFuse / SL5 hardware locks) |
| **OASIS SARIF 2.1.0 & NIST OSCAL 1.1.2** | `sarif-2.1.0` · `oscal-1.1.2` | `SHEARWALL` <-> `IRONFORGE`, `BORESIGHT`, `METAMORPH`, `BOUNTY-REPORT-STUDIO`, GitHub Code Scanning |
| **Suite Policy Bridges (4/4 Live-Verified)** | `caplock.toml`, `bulkhead-hardening.toml`, `ironforge.toml`, `caisson-guard.csn`, `caisson-declassifier.csn` | `SHEARWALL` -> `CAPLOCK`, `BULKHEAD`, `IRONFORGE`, `CAISSON` |

---

## 6. Unified 8-Pillar `xonoxitron` Cybersecurity Suite

**`🧱 SHEARWALL`** (Pillar 5) provides the Silicon-to-Supercluster hardening substrate, read-only probe, target regulatory bridge, exploit-chain simulator, and global compliance oracle beneath all 7 sibling pillars:

```mermaid
flowchart TB
    subgraph AI_OFF["Local AI Substrate, Offline Intel & Authorized Offense (Outside Zero-LLM Defense TCB)"]
        AS["0A ⚡ ASMIE (v0.5.0, MIT) - Bare-Metal Assembly/C99 LLM (2.9 KB MCU to 671B MoE)"]
        BS["0B 🎯 BORESIGHT (v0.7.0, MIT) - Offline Threat Intel, Int8 Vectors & SARIF Enricher"]
        MM["0C 💀 METAMORPH (v3.4.0, Apache-2.0) - Autonomous Zero-Day Research & PoV Factory"]
    end

    subgraph BUILD["Pre-Deploy Build & Out-of-Band LangSec Foundry (0 Runtime LLMs)"]
        IF["1 🔥 IRONFORGE (v0.5.0, Apache-2.0) - TR39/MCP context.lock, Datalog SBM/v1, ProofLock, BuildTrustBundle/v1"]
        CS["2 🏗️ CAISSON (v0.2.0, Apache-2.0) - Dual-Lineage LangSec Foundry (.bee CVE Shields & C7 WASI Declassifiers)"]
    end

    subgraph RUNTIME["Deterministic Runtime Containment Planes (0 Runtime LLMs, 0 Ring-0 Kmods)"]
        CL["3 🔐 CAPLOCK (v0.5.0, Apache-2.0) - Cross-OS L7 Biscuit, FIDES (C,I) Taint & Keyless LLM/MCP Broker"]
        BH["4 ⚓ BULKHEAD (v0.5.0, Apache-2.0) - Linux eBPF CO-RE Flight Recorder, Dinic Min-Cut, RAM-KEV & Forensics"]
    end

    subgraph SUBSTRATE["Silicon-to-Supercluster Hardening Substrate, Probe, Bridge & Regulatory Oracle (#![no_std] Core, 0 Runtime LLMs)"]
        SW["5 🧱 SHEARWALL (v0.2.0, Apache-2.0) - 6-Tier Probe/Bridge, 312-Control KB, 55/55 Regs, Attack-Sim Min-Cut, 35 Emitters, Atomic Txn & MCP"]
    end

    OP["Human Quorum (Out-of-Band FIDO2 / RFC 9591 FROST IntentSeal/v1)"]

    OP -->|"IntentSeal/v1 (Irreversible eFuse / SL5 Locks)"| SW
    OP -->|"IntentSeal/v1 (NO_AI_AUTHORED_SPECS)"| IF
    OP -->|"IntentSeal/v1 (FROST 2-of-3)"| CS
    OP -->|"IntentSeal/v1 (Hop-0 Mandate)"| CL

    SW <-->|"SARIF 2.1.0 / ironforge.toml / BuildTrustBundle/v1"| IF
    SW -->|"Starter .csn Embedded HTTP & C7 Declassifier Specs"| CS
    SW -->|"Auto-Synthesized caplock.toml Egress & FIDES Policy"| CL
    SW -->|"eBPF-Safe KSPP Flags & bulkhead-hardening.toml"| BH
    SW -->|"T4 Landlock/seccomp/Loopback Sandbox Profile"| AS
    SW <-->|"SARIF 2.1.0 Posture Findings & BORESIGHT KEV Feeds"| BS
    MM <-->|"Stage 9 Purple-Team Mitigations & Attack-Sim Targets"| SW
    CS -->|"Signed .bee & C7 WASI"| BH
    CS -->|"Signed C7 WASI"| CL
    IF -->|"BuildTrustBundle/v1"| CL
    IF -->|"BuildTrustBundle/v1"| BH
    CL <-->|"16B X-Caplock-Lineage / KillSignal/v1"| BH
```

### Hard Scope Exclusions (Anti-Creep Boundaries)

SHEARWALL explicitly refuses to expand into:
- A cloud SaaS CSPM collector streaming host telemetry or secrets to third-party servers.
- An autonomous runtime EDR/eBPF kill switch (belongs in `⚓ BULKHEAD`).
- An L7 MCP/LLM HTTP proxy or credential broker (belongs in `🔐 CAPLOCK`).
- A live compiler/Wasm shield foundry (belongs in `🏗️ CAISSON`).
- A vulnerability disclosure / bug bounty authoring workbench (belongs in standalone `🛡️ BOUNTY-REPORT-STUDIO` `v1.4.0`, an independent SARIF 2.1.0 consumer outside the 8-pillar suite).
- A legal-advice engine replacing qualified counsel; SHEARWALL delivers deterministic technical control mapping, verifiable clause traceability, and cryptographic engineering evidence.
