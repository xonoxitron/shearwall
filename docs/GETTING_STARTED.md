# Getting Started with SHEARWALL

This guide walks through installing, building, and operating **SHEARWALL** (`v0.1.0`) across all 6 compute tiers (`T0` MCU -> `T5` Frontier GPU Supercluster), running the drop-in **`shearwall-bridge`** target regulatory coverage tool, executing continuous `probe -> diff` loops, generating offline-verifiable evidence dossiers, and connecting AI agents over stdio MCP `2025-06-18`.

---

## 1. Prerequisites & Build

SHEARWALL is a 100% offline, synchronous Pure-Rust workspace (`#![forbid(unsafe_code)]`, Rust Edition 2021, MSRV `1.86`, zero runtime LLMs, zero C/FFI toolchain dependencies):

```bash
git clone https://github.com/xonoxitron/shearwall.git
cd shearwall

# Build both optimized binaries: `shearwall` and `shearwall-bridge`
cargo build --release --locked --bin shearwall --bin shearwall-bridge

# Verify build, KB corpus BLAKE3 digest, and local platform support
./target/release/shearwall doctor --json
```

### Containerized Execution (Hardened Distroless Non-Root)

```bash
docker build -t shearwall:0.1.0-local .
docker run --rm shearwall:0.1.0-local demo --json
```

---

## 2. Check Target Regulatory Coverage Immediately (`shearwall-bridge`)

Run `shearwall-bridge` directly on a target Linux/macOS/Windows host (read-only, privacy-redacted by default) to discover immediately which of **35+ global regulations** are `Covered`, `PartiallyCovered`, `Uncovered`, or `NotApplicable` in its current state:

```bash
# Human-readable ANSI regulatory coverage report
./target/release/shearwall-bridge

# Machine-readable JSON RegulatoryCoverageMatrix for CI or AI agents
./target/release/shearwall-bridge --json

# Scope to specific frameworks (EU CRA, EN 18031, NIS2, ISO 27001, SOC 2, RAND SL5)
./target/release/shearwall bridge --regulation cra,en-18031,nis2,iso27001,soc2,rand-sl5
```

---

## 3. Tier-by-Tier Hardening Walkthroughs (`T0..T5`)

### Tier 0: Bare-Metal MCU WiFi Web Server (`ESP32-S3` / `STM32U5`)

Probe an offline embedded firmware directory (`sdkconfig`, `prj.conf`, `lwipopts.h`, `mbedtls_config.h`, firmware ELF) without flashing hardware:

```bash
# 1. Offline probe -> privacy-redacted BLAKE3+SHA-256 snapshot
./target/release/shearwall probe --target-dir ./my-esp32-firmware --out /tmp/mcu-s0.snap.json

# 2. Assess against EU CRA Annex I, EN 18031, Arm PSA Certified & ETSI EN 303 645
./target/release/shearwall audit --snapshot /tmp/mcu-s0.snap.json \
  --regulation cra,en-18031,psa,etsi-303-645 \
  --html /tmp/mcu-report.html

# 3. Emit RAM-adapted firmware configs + starter CAISSON HTTP guard spec
./target/release/shearwall export --snapshot /tmp/mcu-s0.snap.json \
  --format sdkconfig,c-headers,suite \
  --out-dir /tmp/mcu-hardened
```

### Tier 2: Linux Server with SSH Anti-Lockout & Atomic Rollback

```bash
# 1. Capture live baseline snapshot
./target/release/shearwall probe --out /tmp/host-s0.snap.json

# 2. Always inspect dry-run diffs, blast radius, and PRE-SSH-001 guard first
./target/release/shearwall apply --snapshot /tmp/host-s0.snap.json --dry-run

# 3. Commit with Ed25519 receipt and dead-man SSH canary (only when ready)
./target/release/shearwall apply --snapshot /tmp/host-s0.snap.json --commit \
  --key /path/to/operator.key --receipt-out /tmp/txn-receipt.json

# 4. Offline receipt verification & instant transactional rollback if needed
./target/release/shearwall verify-receipt /tmp/txn-receipt.json --pubkey /path/to/operator.pub
./target/release/shearwall rollback <txn-id>
```

### Tier 3: Kubernetes + Cilium + `⚓ BULKHEAD` eBPF Node

```bash
# Conflict DAG preserves ip_forward=1 and CAP_BPF while auto-promoting nftables drop & Cilium NetPol
./target/release/shearwall plan --profile t3-k8s-cilium-worker --regulation nis2,cis,soc2
./target/release/shearwall export --profile t3-k8s-cilium-worker \
  --format sysctl,nftables,k8s,suite --out-dir /tmp/k8s-hardened
```

### Tier 4: Local AI Agent, `⚡ ASMIE` & MCP Host

```bash
# Emits systemd Landlock v6 / seccomp drop-ins, IMDS/egress sinkhole & caplock.toml
./target/release/shearwall export --profile t4-ai-agent-mcp-host \
  --format systemd,nftables,suite,agent-kit --out-dir /tmp/ai-host-hardened
```

### Tier 5: Frontier AI GPU Supercluster (`H100`/`B200`, RAND SL4-SL5)

```bash
# Reconciles IOMMU/ACS + RoCEv2 MACsec + NVIDIA CC with GPUDirect RDMA via HW MACsec + IB PKey
./target/release/shearwall export --profile t5-frontier-h100-sl4-cluster \
  --regulation rand-sl5,eu-ai-act,fedramp \
  --format redfish,slurm,sysctl,dossier-html --out-dir /tmp/sl4-cluster-hardened
```

---

## 4. Continuous Posture Drift Loop (`probe -> diff`)

```bash
# Compare before and after snapshots; fail CI if any control regresses
./target/release/shearwall diff /tmp/host-s0.snap.json /tmp/host-s1.snap.json --fail-on-regression
```

---

## 5. Independent Offline Technical Assurance & Evidence Re-Verification

Export a self-contained, air-gapped assurance package combining raw observations, `KB_CORPUS_BLAKE3`, product/firmware/SBOM/VEX digests, Clause-Level RTM, Compensating-Control Justification Ledger, and print-ready zero-JS HTML+SVG documentation:

```bash
./target/release/shearwall export --snapshot /tmp/mcu-s0.snap.json \
  --product-version "2.4.1" \
  --firmware-digest "sha256:..." \
  --sbom-sha256 "..." \
  --format evidence-bundle,dossier-html,rtm-csv,oscal,sarif \
  --out-dir /tmp/assurance-bundle

# Independent reviewer re-verifies bit-exact score, RTM, and Merkle roots 100% offline
./target/release/shearwall verify-evidence /tmp/assurance-bundle/evidence-bundle.json --json
```

---

## 6. Connect AI Coding & Security Agents via MCP `2025-06-18`

Add SHEARWALL to Claude Code, Cursor, Codex, or Antigravity (see [skills/shearwall/SKILL.md](../skills/shearwall/SKILL.md) for full tool, resource, and prompt documentation):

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

---

## 7. Next Step: Combine SHEARWALL with the 8-Pillar Dream Team

To combine `🧱 SHEARWALL` with `⚡ ASMIE`, `🎯 BORESIGHT`, `💀 METAMORPH`, `🔥 IRONFORGE`, `🏗️ CAISSON`, `🔐 CAPLOCK`, and `⚓ BULKHEAD` (either the full 8-pillar stack or targeted 3-to-5-tool subsets, plus optional external SARIF 2.1.0 consumers such as standalone `🛡️ Bounty Report Studio`), see [docs/DREAM_TEAM_PLAYBOOKS.md](DREAM_TEAM_PLAYBOOKS.md).
