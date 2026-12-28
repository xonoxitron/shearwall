---
name: shearwall
description: Operate SHEARWALL v0.1.0 (offline Pure-Rust Silicon-to-Supercluster dynamic hardening engine, read-only live/offline probe, shearwall-bridge target regulatory coverage oracle, #![no_std] Conflict-DAG solver, 250-control / 202-source / 55-regulation KB, 33-target emitter, atomic anti-lockout rollback engine, and zero-dep stdio MCP 2025-06-18 server with 16 tools, 32 resources, and 5 prompts) across T0 bare-metal MCU WiFi servers through T5 frontier AI GPU superclusters.
---

# SHEARWALL: Agent Skill Reference (`v0.1.0`)

Use this skill when probing a live host or offline firmware/IaC directory, checking which of **35+ global regulations** are covered vs uncovered on a target system (`shearwall-bridge` / `regulatory_matrix`), resolving workload hardening conflicts without breaking production (`T0` MCU SRAM, `T3` K8s/Cilium/Bulkhead eBPF, `T4` AI/MCP hosts, `T5` H100/B200 RDMA/Slurm farms), running continuous `probe -> assess -> plan -> apply -> re-probe -> diff` loops, or producing independent offline-verifiable cryptographic evidence bundles (`verify-evidence`, `dossier-html`, `rtm-csv`, `OSCAL 1.1.2`, `SARIF 2.1.0`).

> **Zero-Breakage Safety Rule:** Never bypass `--dry-run` on live hosts without inspecting unified diffs, blast radius, and SSH anti-lockout guards first. Never execute `irreversible = true` hardware controls (MCU eFuse, STM32 RDP2, TPM2 permanent lock, `auditd -e 2`, SL5 vault seal) without explicit human confirmation (`--confirm-irreversible` / `IntentSeal/v1`).

---

## 1. Choose the Right Surface

| Surface | Entrypoint | Mutates Target? | Best For |
| :--- | :--- | :---: | :--- |
| **Stdio MCP** *(default for AI agents)* | `shearwall mcp --workspace-dir <DIR>` | No (read-only) | Claude Code, Cursor, Codex, Antigravity, Windsurf, Zed (`16` tools, `32` resources, `5` prompts) |
| **Target Regulatory Bridge** | `shearwall-bridge --json` or `shearwall bridge` | No (read-only) | Running directly on a target system to report which of `55` global regulations are Covered, Partially Covered, Uncovered, or N/A |
| **CLI (`shearwall`)** | `shearwall probe\|audit\|diff\|plan\|export\|apply\|rollback\|verify-evidence` | Only on explicit `apply --commit` | End-to-end continuous hardening loops, CI gates (`--fail-on-regression`), offline MCU/IaC/Redfish auditing, HTML/dossier/RTM/OSCAL/SARIF export |

---

## 2. Drop-In Stdio MCP `2025-06-18` Configuration

Works out of the box with **Claude Code**, **Cursor**, **Codex**, and **Antigravity** (zero network sockets, zero external deps):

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

### All 16 MCP Tools (`shearwall mcp`)

| # | Tool | Purpose |
| :-: | :--- | :--- |
| 1 | `probe_snapshot` | Capture a read-only, privacy-redacted BLAKE3+SHA-256 `shearwall.snapshot/v1` from live host or offline target directory |
| 2 | `assess_snapshot` | Score a snapshot across all applicable controls -> posture grade (`A+..F`), domain scores, Clause-Level RTM & gaps |
| 3 | `evaluate_regulatory_coverage` | Compute `RegulatoryCoverageMatrix` across all `55` regulations (`Covered`, `PartiallyCovered`, `Uncovered`, `NotApplicable`) *(alias: `regulatory_matrix`)* |
| 4 | `synthesize_playbook` | Run the 6-phase `#![no_std]` Conflict-DAG solver for a target profile or snapshot |
| 5 | `diff_snapshots` | Compare baseline vs current snapshot -> score delta, newly passed controls, regressions, and regulatory progress |
| 6 | `next_hardening_actions` | Return topologically sorted, conflict-adapted actions ranked by risk reduction with verify & rollback recipes *(alias: `next_actions`)* |
| 7 | `query_knowledge_base` | Search all `18` domains (`250` controls, `202` primary sources) by tier, domain, workload, severity, or regulation slug |
| 8 | `explain_control` | Inspect rationale, primary papers/CVEs (`sources.toml`), conflicts, compensating controls, probe spec, and rollback |
| 9 | `simulate_conflict` | What-if conflict simulation (e.g., adding `Kubernetes` + `BulkheadEbpfAgent` or tightening MCU SRAM to `512 KiB`) |
| 10 | `export_artifact` | Emit any of `33` `EmitTarget`s (`sdkconfig`, `c-headers`, `sysctl`, `nftables`, `k8s`, `slurm`, `redfish`, `html`, `dossier-html`, `rtm-csv`, `oscal`, `sarif`, `suite`) |
| 11 | `verify_evidence` | Independently re-verify a `shearwall.evidence-bundle/v1` Merkle chain and bit-exact score reproduction offline |
| 12 | `emit_bridge_collector` | Emit a zero-install read-only target collector (`sh`, `ps1`, or `mcu-c`) for remote target probing |
| 13 | `parse_bridge_payload` | Ingest a collector JSON payload and return a sealed `shearwall.snapshot/v1` + 55-regulation coverage matrix |
| 14 | `plan_dry_run` | Generate unified dry-run diffs, blast-radius analysis, and anti-lockout / quorum preflight checks |
| 15 | `list_profiles` | List all `10` built-in `T0..T5` Silicon-to-Supercluster reference target profiles |
| 16 | `kb_stats` | Inspect `KB_CORPUS_BLAKE3`, control counts per tier, domain distribution, and regulatory clause statistics |

### 32 MCP Resources (+ 4 URI Templates) & 5 Built-In Prompts

- **Resources & Templates:** `shearwall://kb/{stats,sources,domains/<slug>,control/<id>}`, `shearwall://profiles/<id>`, `shearwall://regulations[/<slug>]`, `shearwall://llms.txt`.
- **Prompts:** `harden-mcu-wifi`, `harden-linux-server`, `harden-k8s-cluster`, `harden-ai-mcp-host`, `harden-frontier-gpu-farm`.

---

## 3. Standard Agent Playbooks

### A. Target Regulatory Coverage Check (`shearwall-bridge`)

Run directly on a target host (or pass an offline snapshot) to answer immediately which global regulations are covered vs uncovered in its current state:

```bash
# Run drop-in read-only bridge binary on the target system
shearwall-bridge --json

# Or evaluate via the main CLI against a specific regulation or all 35+
shearwall bridge --regulation all --json
shearwall audit --snapshot baseline.snap.json --regulation cra,en-18031,nis2,iso27001 --json
```

### B. Autonomous Continuous Hardening Loop (`probe -> assess -> plan -> apply -> re-probe -> diff`)

1. Capture privacy-redacted baseline snapshot: `probe_snapshot` (or `shearwall probe --out s0.snap.json`).
2. Evaluate coverage & gaps: `regulatory_matrix` + `assess_snapshot` + `next_actions`.
3. Preview conflict-adapted plan safely (`--dry-run` is always default): `synthesize_playbook` / `export_artifact`.
4. Apply transactional step (human-approved for `apply --commit`; dead-man canary for SSH; `IntentSeal/v1` for irreversible hardware fuses).
5. Re-probe (`s1.snap.json`) and verify forward progress with zero regressions: `diff_snapshots` (`shearwall diff s0.snap.json s1.snap.json --fail-on-regression`).

### C. Tier 0 Bare-Metal MCU WiFi Web Server (`ESP32-S3` / `STM32U5`)

```bash
# Offline probe of MCU firmware directory (sdkconfig, lwipopts.h, mbedtls_config.h, ELF)
shearwall probe --target-dir ./firmware-esp32s3 --out mcu.snap.json
shearwall audit --snapshot mcu.snap.json --regulation cra,en-18031,psa,etsi-303-645 --html mcu-report.html
shearwall export --snapshot mcu.snap.json --format sdkconfig,c-headers,suite --out-dir ./hardened-mcu
```

### D. Tier 3-5 K8s, AI/MCP Host & Frontier GPU Supercluster

```bash
# Reconcile K8s + Cilium + Bulkhead eBPF without breaking pod routing or CO-RE probes
shearwall plan --profile t3-k8s-cilium-worker --regulation nis2,cis,soc2 --json

# Harden local ASMIE / vLLM / MCP host and synthesize caplock.toml + systemd Landlock drop-ins
shearwall export --profile t4-ai-agent-mcp-host --format systemd,nftables,suite --out-dir ./hardened-ai

# Reconcile Frontier H100/B200 RAND SL4-SL5 with GPUDirect RDMA, Slurm HBM scrub & Redfish BMC
shearwall export --profile t5-frontier-h100-sl4-cluster --format redfish,slurm,sysctl --out-dir ./hardened-hpc
```

### E. Independent Offline Technical Assurance Dossier & Merkle Re-Verification

```bash
# Export self-contained evidence bundle, print-ready zero-JS dossier, Clause RTM CSV, and OSCAL 1.1.2
shearwall export --snapshot mcu.snap.json \
  --product-version "2.4.1" --sbom-sha256 "<sha256>" \
  --format evidence-bundle,dossier-html,rtm-csv,oscal,sarif \
  --out-dir ./assurance-pack

# Independent reviewer re-verifies bit-exact score, KB digest, RTM, and Merkle chain offline
shearwall verify-evidence ./assurance-pack/evidence-bundle.json --json
```
