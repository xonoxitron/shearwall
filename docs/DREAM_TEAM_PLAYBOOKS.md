# The `xonoxitron` 8-Pillar Dream Team Playbooks

> Copy-paste-ready, executable architectures and optimal configurations for combining all **8 `xonoxitron` cybersecurity suite pillars** -- or high-ROI subsets of them -- into a single, offline-first, cryptographically chained defense-and-assurance system.

Every pillar runs **100% standalone on Day 1** with zero functional overlap. When combined over their locked cross-suite wire contracts, they form a closed-loop **Silicon-to-Supercluster Dream Team** where local AI and authorized offensive intelligence remain strictly separated from the **zero-runtime-LLM, `#![forbid(unsafe_code)]` Pure-Rust Defense TCB** (`🔥 IRONFORGE`, `🏗️ CAISSON`, `🔐 CAPLOCK`, `⚓ BULKHEAD`, `🧱 SHEARWALL`).

---

## 1. Canonical 8-Pillar Roster & Locked Wire Contracts

| Pillar | Emoji & Project | Release | Trust Zone | Primary Role in the Dream Team |
| :-: | :--- | :---: | :--- | :--- |
| **0A** | ⚡ **`ASMIE`** | `v0.5.0` | Outside Zero-LLM TCB | Bare-metal Assembly/C99 local LLM substrate (`2.9 KiB` Cortex-M Nano to `671B` MoE; `9.2 us` 151K BPE, `25 us` XGrammar JSON, zero-malloc hot path) |
| **0B** | 🎯 **`BORESIGHT`** | `v0.7.0` | Outside Zero-LLM TCB | Offline threat intelligence, `Int8` vector search, KEV/EPSS/Nuclei SARIF enricher & `20`-tool (`10`-tool `--profile core`) read-only MCP server |
| **0C** | 💀 **`METAMORPH`** | `v3.4.0` | Outside Zero-LLM TCB | Authorized autonomous zero-day research, variant hunting, purple-team validation, PoV seed factory & `21`-tool (`12`-tool `--profile core`) MCP server |
| **1** | 🔥 **`IRONFORGE`** | `v0.5.0` | **Zero-LLM Pure-Rust TCB** | Pre-deploy CI/CD cleanroom (`context.lock`, TR39 defense, `N`-PR Datalog `SBM/v1`, `ProofLock`, CycloneDX 1.6 SBOM, `BuildTrustBundle/v1`, FROST `IntentSeal/v1`, `8`-tool MCP) |
| **2** | 🏗️ **`CAISSON`** | `v0.2.0` | **Zero-LLM Pure-Rust TCB** | Out-of-band split-plane dual-lineage LangSec foundry forging signed Envoy Proxy-Wasm `.bee` CVE shields, zero-import C7 WASI declassifiers & `7`-tool MCP |
| **3** | 🔐 **`CAPLOCK`** | `v0.5.0` | **Zero-LLM Pure-Rust TCB** | Cross-OS L7 Biscuit capability, `FIDES` `(C,I)` taint isolation, keyless LLM/MCP broker, `<50 ms` `EpochTree` kill & `6`-tool MCP |
| **4** | ⚓ **`BULKHEAD`** | `v0.5.0` | **Zero-LLM Pure-Rust TCB** | Linux eBPF CO-RE flight recorder (`64 B` `CausalEdge`), Dinic min-cut containment, `RAM-KEV` live memory audit, `.bee` watchdog, signed forensics & `7`-tool MCP |
| **5** | 🧱 **`SHEARWALL`** | `v0.2.0` | **Zero-LLM Pure-Rust TCB** | Silicon-to-Supercluster (`T0..T5`) dynamic hardening engine, `#![no_std]` Conflict DAG + Exploit-Chain Kill Graph (`attack-sim`, `14` chains, exact min-cut), read-only probe (`100%` KB coverage), `shearwall-bridge` CI exit gates, `312` controls / `22` domains / `55/55` regs, `35` emitters (4/4 live-verified suite parity!) & offline Merkle assurance |

### Shared Cryptographic & Wire Contracts (Zero Custom Glue Required)

| Wire / Artifact Contract | Producer(s) -> Consumer(s) | Security Guarantee |
| :--- | :--- | :--- |
| **OASIS SARIF 2.1.0** | `🧱 SHEARWALL`, `🔥 IRONFORGE`, `🏗️ CAISSON`, `💀 METAMORPH` -> `🎯 BORESIGHT` (`enrich`), GitHub Code Scanning, & optional external SARIF consumers (e.g., standalone `🛡️ Bounty Report Studio`) | Bi-directional finding exchange enriched with offline CISA KEV/EPSS and portable across standard SARIF 2.1.0 tools |
| **`IntentSeal/v1`** (`b"intentseal/v1\0"`) | Out-of-Band Human FROST 2-of-3 Quorum -> `🔥 IRONFORGE`, `🏗️ CAISSON`, `🔐 CAPLOCK`, `🧱 SHEARWALL` | Enforces `NO_AI_AUTHORED_SPECS` and gates irreversible silicon/SL5 hardware fuses (`eFuse`, `RDP2`, `TPM2`, vault locks) |
| **`BuildTrustBundle/v1`** (in-toto DSSE PAE) | `🔥 IRONFORGE` + `🏗️ CAISSON` -> `🔐 CAPLOCK`, `⚓ BULKHEAD`, `🧱 SHEARWALL` | Pins verified MCP tool trees, C7 WASI declassifier BLAKE3 roots, ELF Build-IDs, and SBOM digests |
| **`16 B` `X-Caplock-Lineage` + `KillSignal/v1`** | `🔐 CAPLOCK` <-> `⚓ BULKHEAD` (UDS NDJSON) | Correlates L7 MCP/LLM taint with kernel eBPF syscalls and triggers `<50 ms` subtree revocation |
| **`application/vnd.bulkhead.bee.v1+tar` & `CaissonDeclassifierManifest/v1`** | `🏗️ CAISSON` -> `⚓ BULKHEAD` (`.bee`, `ttl <= 14d`) & `🔐 CAPLOCK` (C7 zero-import WASI) | Pure Wasm MVP, `<= 50k` fuel, `0` WASI imports, `8/8` vacuity kill, `0`-bit dual-lineage parity |
| **Suite Policy Bridges** (`caplock.toml`, `bulkhead-hardening.toml`, `ironforge.toml`, `caisson-guard.csn`) | `🧱 SHEARWALL` (`export --format suite`) -> `🔐 CAPLOCK`, `⚓ BULKHEAD`, `🔥 IRONFORGE`, `🏗️ CAISSON` | Auto-synthesizes conflict-free hardening and runtime policies directly from probed target snapshots |
| **`shearwall.snapshot/v1` & `shearwall.evidence-bundle/v1`** | `🧱 SHEARWALL` / `shearwall-bridge` -> Auditors, CI Gates, MCP Agents (`verify-evidence`) | Privacy-redacted RFC 8785 JCS + BLAKE3 + SHA-256 Merkle chain binding raw observations, `KB_CORPUS_BLAKE3`, Clause RTM & Compensating Ledger |

### Quick Subset Selector Matrix

| If Your Mission Is... | Recommended Playbook | Pillars Activated |
| :--- | :--- | :--- |
| Full enterprise / sovereign defense-in-depth | **Playbook 1** (Full 8-Pillar Stack) | All 8 (`⚡ 🎯 💀 🔥 🏗️ 🔐 ⚓ 🧱`) |
| Securing developer & AI coding / MCP workstations | **Playbook 2** (AI Agent & MCP Fortress) | `🧱` + `🔐` + `⚓` + `⚡` + `🔥` |
| Shipping a Tier 0 MCU / WiFi IoT product (EU CRA / EN 18031) | **Playbook 3** (MCU Ship-Ready Defense) | `🧱` + `🏗️` + `⚡` (Nano) + `🔥` |
| Authorized bug bounty, red-teaming & verified disclosure | **Playbook 4** (Red-Team & Disclosure Factory) | `💀` + `🎯` + `⚡` + `🧱` *(+ optional external `🛡️` Bounty Report Studio)* |
| Production K8s clusters & Frontier AI GPU farms (RAND SL3-SL5) | **Playbook 5** (K8s & Frontier GPU Farm) | `🧱` + `🔥` + `🏗️` + `🔐` + `⚓` |
| Continuous zero-install regulatory coverage & autonomous remediation | **Playbook 6** (Continuous Bridge & MCP Loop) | `🧱` (`shearwall-bridge`) + `🎯` |

---

## 2. Playbook 1: The Full 8-Pillar Sovereign Defense Stack (All 8 Together)

**Goal:** Run the complete offline, air-gap-ready defense lifecycle across development, CI/CD, edge/L7/kernel runtime, bare-metal-to-GPU host hardening, threat intelligence, and authorized adversary simulation -- with **0 runtime LLMs in the deterministic defense TCB**.

```mermaid
flowchart TB
    subgraph ZONE_AI["Untrusted / Advisory Intelligence Plane (Outside Zero-LLM Defense TCB)"]
        AS["⚡ ASMIE v0.5.0 (Local LLM Sidecar :11434 + Nano MCU)"]
        BS["🎯 BORESIGHT v0.7.0 (Offline CTI, Int8 SIMD, KEV/EPSS Enricher)"]
        MM["💀 METAMORPH v3.4.0 (Authorized Zero-Day & Purple-Team PoVs)"]
    end

    subgraph ZONE_BUILD["Pre-Deploy Build & Out-of-Band LangSec Plane (Pure-Rust Safe TCB)"]
        IF["🔥 IRONFORGE v0.5.0 (context.lock, SBM/v1 Datalog, SBOM, BuildTrustBundle/v1)"]
        CS["🏗️ CAISSON v0.2.0 (Dual-Lineage Wasm MVP .bee Shields & C7 Declassifiers)"]
    end

    subgraph ZONE_RT["Runtime Containment & Hardening Plane (Pure-Rust Safe TCB)"]
        CL["🔐 CAPLOCK v0.5.0 (L7 Biscuit, FIDES Taint, Keyless MCP/LLM Broker)"]
        BH["⚓ BULKHEAD v0.5.0 (Linux eBPF CO-RE, Dinic Min-Cut, RAM-KEV, Forensics)"]
        SW["🧱 SHEARWALL v0.2.0 (T0..T5 Hardening DAG, Attack-Sim Min-Cut, Bridge, 55/55 Regs, Merkle Evidence)"]
    end

    QUORUM["Out-of-Band Human Quorum (RFC 9591 FROST 2-of-3 IntentSeal/v1)"]

    QUORUM -->|"IntentSeal/v1"| IF
    QUORUM -->|"IntentSeal/v1"| CS
    QUORUM -->|"IntentSeal/v1"| CL
    QUORUM -->|"IntentSeal/v1 (eFuse / SL5)"| SW

    AS --> BS
    AS --> MM
    BS <-->|"prior-art.v1"| MM
    MM -->|"SARIF 2.1.0 / PoV Seed"| IF
    MM -->|"Untrusted PoV Seed"| CS
    IF -->|"SARIF 2.1.0"| BS
    SW -->|"SARIF 2.1.0"| BS
    BS -->|"KEV Catalog"| BH

    SW -->|"caplock.toml / bulkhead-hardening.toml / ironforge.toml / .csn"| CL
    SW -->|"eBPF-Safe KSPP & CAP_BPF"| BH
    SW -->|"Starter .csn Guards"| CS
    SW -->|"ironforge.toml"| IF
    CS -->|"Signed .bee (ttl<=14d)"| BH
    CS -->|"Signed C7 WASI"| CL
    CS -->|"SBM/v1 + ProofLock"| IF
    IF -->|"BuildTrustBundle/v1"| CL
    IF -->|"BuildTrustBundle/v1"| BH
    CL <-->|"16B X-Caplock-Lineage / KillSignal/v1"| BH
```

### Optimal Production Configuration Matrix

| Pillar | Recommended Production Flags / Env | Why This Configuration Wins |
| :--- | :--- | :--- |
| ⚡ `ASMIE` | `threads=<physical_cores>`, `kv_dtype=i8`, `--repack`, `--adaptive-kv`, loopback `:11434` ONLY | Eliminates SMT sibling collapse, zero hot-path `malloc`, `9.2 us` BPE + `25 us` JSON grammar |
| 🎯 `BORESIGHT` | `BORESIGHT_OFFLINE=1`, `:ro` corpus + separate `BORESIGHT_STATE_DB`, `--fail-on kev` | Strict zero-egress guarantee; sub-4 ms Int8 SIMD enrichment without DB lock contention |
| 💀 `METAMORPH` | Isolated lab host, `--provider asmie`, `--strict` dossier validation, read-only `prior-art.v1` | Zero cloud prompt leakage; deterministic Stage 9 SARIF output never touches signing keys |
| 🔥 `IRONFORGE` | `verify --sarif --sbom-out`, `sbom --deterministic --verify`, `lock --verify`, FROST `IntentSeal/v1` | Blocks Unicode TR39/MCP rug pulls and cumulative `N`-PR privilege escalation before deploy |
| 🏗️ `CAISSON` | Plane-A Linux `unshare`/`prlimit` jail, `--ttl-days <= 14`, FROST 2-of-3 `IntentSeal/v1` | Zero native FTLC ELFs shipped; `0` WASI imports; `<= 50k` fuel; `8/8` vacuity killer |
| 🔐 `CAPLOCK` | `--bundle bundle.dsse.json`, Hard Context Split `!(C=SECRET && I=UNTRUSTED)`, keyless broker | LLM/MCP agents never see raw API keys or secrets; C7 WASI declassifiers sanitize external inputs |
| ⚓ `BULKHEAD` | `--live-proc --ram-kev`, `--max-collateral 0.05`, `shield verify` on `.bee` capsules | Detects live in-RAM KEV libraries, contains breakouts via Dinic min-cut, signs forensic bundles |
| 🧱 `SHEARWALL` | `shearwall init`, `attack-sim --boresight-kev --export-metamorph-targets`, `shearwall-bridge --fail-under 90 --fail-on-reachable-chain critical`, `apply --trusted-quorum-keys`, `verify-evidence` | Conflict DAG preserves K8s/eBPF/RDMA/MCU budgets, computes Exact Minimum Control Cut across `14` exploit chains, emits 4/4 live-verified suite configs, and proves `55/55` regulation coverage offline |

### End-to-End 8-Pillar Execution Pipeline

```bash
set -euo pipefail
export BORESIGHT_OFFLINE=1

# 1. [SHEARWALL] Probe host/repo, evaluate 55-regulation coverage, emit conflict-safe suite configs
shearwall-bridge --json > /tmp/bridge-coverage.json
shearwall probe --out /tmp/host-s0.snap.json
shearwall audit --snapshot /tmp/host-s0.snap.json --regulation all \
  --html /tmp/posture.html --sarif /tmp/shearwall.sarif --oscal /tmp/oscal.json
shearwall export --snapshot /tmp/host-s0.snap.json \
  --format sysctl,nftables,systemd,suite,evidence-bundle,dossier-html,rtm-csv \
  --out-dir /tmp/sw-out

# 2. [IRONFORGE] Run pre-deploy cleanroom + Datalog SBM/v1 + deterministic CycloneDX 1.6 SBOM
ironforge verify . --diff-base main --sarif /tmp/ironforge.sarif --sbom-out /tmp/sbom.cdx.json
ironforge sbom --verify /tmp/sbom.cdx.json

# 3. [CAISSON] Compile & verify starter LangSec guard (.csn emitted by SHEARWALL) under FROST quorum
caisson verify /tmp/sw-out/caisson-guard.csn --sarif /tmp/caisson.sarif

# 4. [BORESIGHT] Enrich SARIF with offline CISA KEV/EPSS & export offline KEV catalog for BULKHEAD
boresight enrich /tmp/shearwall.sarif --fail-on kev --sarif-out /tmp/enriched.sarif || true
boresight export --target bulkhead-kev-catalog > /tmp/boresight-kev.json

# 5. [CAPLOCK + BULKHEAD] Validate synthesized runtime policies & KEV-armed eBPF monitoring
caplock policy validate /tmp/sw-out/caplock.toml
bulkhead ram-kev --all --catalog /tmp/boresight-kev.json

# 6. [SHEARWALL] Preview hardening diffs, re-probe after commit, verify zero drift & offline Merkle bundle
shearwall apply --snapshot /tmp/host-s0.snap.json --dry-run
shearwall verify-evidence /tmp/sw-out/evidence-bundle.json --json
```

---

## 3. Playbook 2: Autonomous AI Coding & MCP Workstation

**Subset:** `🧱 SHEARWALL` + `🔐 CAPLOCK` + `⚓ BULKHEAD` + `⚡ ASMIE` + `🔥 IRONFORGE`

**Threat Neutralized:** MCP Tool Poisoning, Rug Pulls, Cross-Server Shadowing, Simon Willison's *Lethal Trifecta* (private data + untrusted content + exfiltration vector), local inference RCEs (`:11434` exposure), IDE/agent credential harvesting (`~/.ssh`, `~/.aws`, `~/.kube`), and TR39 Trojan-Source commits.

### Why This 5-Tool Subset Works Seamlessly

1. **`🧱 SHEARWALL` (`T4` Profile)** detects `AsmieInferenceHost`, `McpServer`, `CaplockL7Proxy`, and `BulkheadEbpfAgent` simultaneously in its Conflict DAG -- keeping `MemoryDenyWriteExecute` compatible with JIT/inference while auto-promoting **Landlock ABI v6** (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | SIGNAL`), `seccomp-bpf`, loopback-only `:11434` binding, IMDS/egress `nftables` sinkhole, and synthesizing **`caplock.toml`** + **`bulkhead-hardening.toml`**.
2. **`⚡ ASMIE v0.5.0`** runs local inference (`asmie_sidecar.py`) strictly on `127.0.0.1:11434` (zero cloud egress, `AsmieTokIndex` + `AsmieRadixCache` + XGrammar JSON bitset cache).
3. **`🔐 CAPLOCK`** wraps every MCP server (`caplock wrap`) and validates `mcp_config.json` (`caplock audit-mcp`), enforcing Hard Context Split (`FIDES` `(C,I)` taint) and keyless credential brokering.
4. **`⚓ BULKHEAD`** watches kernel syscalls via Linux eBPF CO-RE (`CAP_BPF`-scoped by SHEARWALL) and links `16 B` `X-Caplock-Lineage` tokens to trigger `<50 ms` subtree kills on unexpected secret reads or reverse shells.
5. **`🔥 IRONFORGE`** gates every agent-authored PR before merge (`context.lock`, TR39 Unicode check, MCP `tools/list` Merkle pinning, Datalog `SBM/v1`).

### Executable Workstation Hardening Sequence

```bash
# 1. Probe T4 AI/MCP workstation and emit Landlock/seccomp systemd drop-ins + caplock.toml + bulkhead-hardening.toml
shearwall probe --out /tmp/workstation-s0.snap.json
shearwall audit --snapshot /tmp/workstation-s0.snap.json --regulation owasp,eu-ai-act,nist-ai-rmf,cis --html /tmp/ai-host.html
shearwall export --profile t4-ai-agent-mcp-host \
  --format systemd,nftables,suite,agent-kit \
  --out-dir /tmp/t4-hardened

# 2. Audit MCP client config & validate SHEARWALL-synthesized CAPLOCK egress/taint policy
caplock audit-mcp --config ~/.config/mcp/servers.json
caplock policy validate /tmp/t4-hardened/caplock.toml

# 3. Verify agent workspace pre-commit hygiene (Unicode TR39, MCP pinning, Datalog SBM/v1)
ironforge doctor . --sarif /tmp/workstation-ironforge.sarif
ironforge verify . --diff-base main --sarif /tmp/workstation-pr.sarif

# 4. Run live eBPF process/memory monitoring alongside CAPLOCK lineage correlation
bulkhead watch --live-proc --ram-kev
```

### Drop-In Unified Multi-Pillar MCP Profiles (Safely Under the `128`-Tool LLM API Cap)

All 7 MCP-enabled suite pillars negotiate MCP **`2025-11-25`** (with automatic **`2025-06-18`** fallback) over synchronous stdio JSON-RPC 2.0. Ready-to-copy JSON configs live under [examples/mcp_clients/](../examples/mcp_clients/README.md):

| Drop-In Profile | Included MCP Servers (Exact Live Tool Counts) | Total Tools | Headroom (`< 128`) | Optional Add-Ons (Still `< 128`) |
| :--- | :--- | :---: | :---: | :--- |
| **[`mcp-dream-team.json`](../examples/mcp_clients/mcp-dream-team.json)** | `shearwall` (`17`) + `ironforge` (`8`) + `caisson` (`7`) + `caplock` (`6`) + `bulkhead` (`7`) + `boresight --profile core` (`10`) + `metamorph --profile core` (`12`) | **`67`** | `61` free | `+14` standalone `🛡️ bounty-report-studio` (`v1.4.0`) -> `81` tools; `+5` local `⚡ asmie` MCP -> `72` tools |
| **[`mcp-blue-team.json`](../examples/mcp_clients/mcp-blue-team.json)** | `shearwall` (`17`) + `ironforge` (`8`) + `caisson` (`7`) + `caplock` (`6`) + `bulkhead` (`7`) + `boresight --profile core` (`10`) | **`55`** | `73` free | `45` Pure-Rust Zero-LLM Defense TCB tools + `10` read-only offline CTI tools |
| **[`mcp-red-team.json`](../examples/mcp_clients/mcp-red-team.json)** | `boresight --profile core` (`10`) + `metamorph --profile core` (`12`) + `shearwall` (`17`, incl. `simulate_attack_paths` / `attack_sim`) | **`39`** | `89` free | Switch to `--profile full` (`20 + 21 + 17 = 58` tools; or `41` tools pure-offense without `shearwall`); `+14` standalone `🛡️ bounty-report-studio` -> `53` tools |

Example (`examples/mcp_clients/mcp-dream-team.json` -- **`67` tools**, Claude Code / Cursor / Codex / Antigravity):

```json
{
  "mcpServers": {
    "shearwall": {
      "command": "shearwall",
      "args": ["mcp", "--workspace-dir", "${workspaceFolder}"]
    },
    "ironforge": {
      "command": "ironforge",
      "args": ["mcp", "--root", "${workspaceFolder}"]
    },
    "caisson": {
      "command": "caisson",
      "args": ["mcp", "--workspace-root", "${workspaceFolder}"]
    },
    "caplock": {
      "command": "caplock",
      "args": ["mcp", "--workspace", "${workspaceFolder}"]
    },
    "bulkhead": {
      "command": "bulkhead",
      "args": ["mcp", "--workspace", "${workspaceFolder}"]
    },
    "boresight": {
      "command": "boresight",
      "args": ["mcp-stdio", "--readonly", "--profile", "core"],
      "env": { "BORESIGHT_OFFLINE": "1" }
    },
    "metamorph": {
      "command": "metamorph",
      "args": ["mcp", "--root", "${workspaceFolder}", "--profile", "core"]
    }
  }
}
```

---

## 4. Playbook 3: Bare-Metal MCU / WiFi IoT Product Ship-Ready Defense

**Subset:** `🧱 SHEARWALL` + `🏗️ CAISSON` + `⚡ ASMIE-NANO` + `🔥 IRONFORGE`

**Target:** `T0` `512 KiB` SRAM `ESP32-S3`/`C6`, `STM32H7`/`U5`, `nRF54`, or `RP2350` running FreeRTOS or Zephyr with a WiFi provisioning/control web server, signed OTA (`MCUboot`), and `<3 KiB` on-device AI (`ASMIE-NANO`).

**Assurance Scope:** EU Cyber Resilience Act (EU CRA Annex I), EN 18031-1/2/3 (RED Cybersecurity), IEC 62443-4-2, Arm PSA Certified L1-L3, ETSI EN 303 645, UK PSTI Act, and NIST IR 8259/8425.

### Why This 4-Tool Subset Works Seamlessly

1. **`🧱 SHEARWALL`** probes the firmware source/build tree **offline** (`sdkconfig`, `prj.conf`, `lwipopts.h`, `mbedtls_config.h`, ELF security headers) without flashing hardware. Its Conflict DAG respects the `512 KiB` SRAM ceiling (adapting TLS 1.3 to ECDSA-P256 + `MBEDTLS_SSL_IN_CONTENT_LEN=4096` + SPKI pinning), stages irreversible eFuse/RDP2 locks behind `RequiresHumanQuorum` / `IntentSeal/v1`, emits hardened `sdkconfig.defaults` + `lwipopts.h` + `mbedtls_config.h` + `hardening_policy.h` + a starter **`caisson-guard.csn`** HTTP framing guard, and exports a self-contained air-gapped **`dossier-html`** + **`rtm-csv`** + **`evidence-bundle`**.
2. **`🏗️ CAISSON`** compiles and verifies the embedded HTTP framing/Host-header/smuggling LangSec guard (`0` heap, `0` syscalls, acyclic stack `<= 16 KiB`, `O(n)` ReDoS-free regexes, `8/8` vacuity killer) for gateway/companion-proxy or portable safe C++23 integration.
3. **`⚡ ASMIE-NANO`** embeds freestanding `<3 KiB` `.text` / `1,528 B` SRAM zero-libc C99 inference directly on Cortex-M0+/M3/M4 without violating SHEARWALL's deterministic SRAM or zero-dynamic-allocation budgets.
4. **`🔥 IRONFORGE`** generates the deterministic CycloneDX 1.6 SBOM (`sbom_sha256`), verifies reproducible builds, and mints the FROST 2-of-3 `IntentSeal/v1` required before burning irreversible production eFuses / STM32 RDP Level 2.

### Executable MCU Release Assurance Pipeline

```bash
# 1. [IRONFORGE] Generate deterministic CycloneDX 1.6 SBOM & compute SHA-256 for CRA provenance
ironforge sbom ./firmware-repo --deterministic --out /tmp/mcu-sbom.cdx.json
SBOM_SHA=$(sha256sum /tmp/mcu-sbom.cdx.json | awk '{print $1}')
FW_SHA=$(sha256sum ./firmware-repo/build/app.elf | awk '{print $1}')

# 2. [SHEARWALL] Offline probe of ESP32-S3 / STM32 firmware tree -> sealed snapshot
shearwall probe --target-dir ./firmware-repo \
  --product-version "2.4.1" \
  --firmware-digest "sha256:${FW_SHA}" \
  --sbom-sha256 "${SBOM_SHA}" \
  --out /tmp/mcu-s0.snap.json

# 3. [SHEARWALL] Check exact EU CRA, EN 18031, PSA, IEC 62443 & ETSI EN 303 645 coverage
shearwall audit --snapshot /tmp/mcu-s0.snap.json \
  --regulation cra,en-18031,iec-62443,psa,etsi-303-645,uk-psti \
  --html /tmp/mcu-dashboard.html \
  --sarif /tmp/mcu-audit.sarif \
  --oscal /tmp/mcu-oscal.json

# 4. [SHEARWALL] Emit SRAM-adapted MCU configs, C headers, starter CAISSON spec & air-gapped dossier
shearwall export --snapshot /tmp/mcu-s0.snap.json \
  --format sdkconfig,c-headers,suite,evidence-bundle,dossier-html,rtm-csv \
  --out-dir /tmp/mcu-release-pack

# 5. [CAISSON] Statically verify the generated embedded HTTP framing guard spec (0 alloc, 0 syscall, <=16 KiB stack)
caisson compile /tmp/mcu-release-pack/caisson-guard.csn --out-dir /tmp/caisson-mcu
caisson verify /tmp/mcu-release-pack/caisson-guard.csn --sarif /tmp/caisson-mcu.sarif

# 6. [SHEARWALL] Independent offline reviewer verifies bit-exact Merkle evidence bundle with zero hardware access
shearwall verify-evidence /tmp/mcu-release-pack/evidence-bundle.json --json
```

---

## 5. Playbook 4: Autonomous Red-Team, Threat Intel & Verified Disclosure Factory

**Suite Subset:** `💀 METAMORPH` + `🎯 BORESIGHT` + `⚡ ASMIE` + `🧱 SHEARWALL` *(optionally paired over standard OASIS SARIF 2.1.0 with standalone `🛡️` [Bounty Report Studio](https://github.com/xonoxitron/bounty-report-studio) `v1.4.0`, an independent disclosure workbench outside the 8-pillar suite)*

**Goal:** Run 100% offline authorized security research and purple-team validation from prior-art intelligence through PoV discovery, CISA KEV/EPSS enrichment, optional redacted CVSS v4.0 disclosure drafting with cryptographic evidence manifests, and verified defensive hardening closure.

> **Authorized Use & TCB Boundary Rule:** Operate strictly on targets with explicit written authorization. `METAMORPH`, `BORESIGHT`, `ASMIE`, and optional external SARIF consumers such as standalone `🛡️ Bounty Report Studio` never hold production signing keys and never auto-commit host mutations without deterministic verification and human review.

### Executable Red-to-Blue Disclosure & Closure Pipeline

```bash
export BORESIGHT_OFFLINE=1

# 1. [BORESIGHT -> METAMORPH] Export offline prior-art intelligence dossier (zero cloud API calls)
boresight export --target metamorph --program target-scope > /tmp/boresight-prior-art.json
metamorph init /tmp/dossiers/engagement --name engagement --profile web
metamorph import-intel /tmp/dossiers/engagement --from-boresight /tmp/boresight-prior-art.json

# 2. [METAMORPH + ASMIE] Run local bare-metal LLM-assisted variant hunting & export validated SARIF 2.1.0
metamorph orchestrate ping --provider asmie --model local-qwen
metamorph validate /tmp/dossiers/engagement --strict
metamorph export /tmp/dossiers/engagement --target ironforge-sarif --out /tmp/metamorph-findings.sarif

# 3. [BORESIGHT] Enrich findings with offline HackerOne precedents, CISA KEV, FIRST EPSS & OWASP/SigmaHQ refs
boresight enrich /tmp/metamorph-findings.sarif --sarif-out /tmp/enriched-findings.sarif

# 4. [Optional External SARIF Consumer: Standalone 🛡️ Bounty Report Studio] Convert SARIF -> redacted disclosure + SHA-256 manifest
bounty-studio import-sarif /tmp/enriched-findings.sarif --all --redact -o /tmp/redacted-report.json
bounty-studio manifest /tmp/redacted-report.json --attach /tmp/enriched-findings.sarif --redact -o /tmp/evidence-manifest.json
bounty-studio manifest /tmp/redacted-report.json --verify /tmp/evidence-manifest.json

# 5. [SHEARWALL] Close the purple-team loop: probe defended host, synthesize mitigations & prove posture delta
shearwall probe --out /tmp/target-before.snap.json
shearwall plan --snapshot /tmp/target-before.snap.json --regulation owasp,cisa-kev,d3fend --json
# After approved remediation:
shearwall probe --out /tmp/target-after.snap.json
shearwall diff /tmp/target-before.snap.json /tmp/target-after.snap.json --fail-on-regression
```

---

## 6. Playbook 5: Production Kubernetes & Frontier GPU Server Farm (`T3..T5`)

**Subset:** `🧱 SHEARWALL` + `🔥 IRONFORGE` + `🏗️ CAISSON` + `🔐 CAPLOCK` + `⚓ BULKHEAD`

**Target:** Multi-tenant Kubernetes + Cilium clusters (`T3`) and Frontier AI GPU training/inference superclusters (`T5`: NVIDIA H100/H200/B200, Intel TDX / AMD SEV-SNP / NVIDIA CC, InfiniBand/RoCEv2, OpenBMC/Redfish, Slurm, Lustre/NVMe-oF/Ceph weight vaults under **RAND SL3-SL5**, **EU AI Act Art. 15 & GPAI**, **NIS2**, **FedRAMP High**, and **CIS K8s**).

### Why This 5-Tool Zero-LLM TCB Subset Is Unbreakable

- **Zero Workload Breakage:** Static CIS scripts disable `ip_forward` (breaking K8s pods/Cilium), set `unprivileged_bpf_disabled=2` (breaking `⚓ BULKHEAD` / Cilium CO-RE), or enforce software-only MACsec (collapsing GPUDirect RDMA). `🧱 SHEARWALL`'s Conflict DAG automatically adapts `ip_forward=1` + `nftables` default-drop + Cilium `NetworkPolicy`, `CAP_BPF` scoping, ConnectX-7/BlueField-3 HW MACsec offload + InfiniBand `PKey` partitioning + Slurm GPU HBM scrub epilogs + air-gapped OpenBMC Redfish JSON -- recording every adaptation in the Compensating-Control Justification Ledger.
- **Full Supply-Chain-to-Runtime Chain:** `🔥 IRONFORGE` signs `BuildTrustBundle/v1` (pinned container/model digests + SBOM); `🏗️ CAISSON` forges signed `<= 14d` `.bee` Envoy Proxy-Wasm virtual patches for disclosed CVEs (e.g. Ingress/TLS/HTTP smuggling); `🔐 CAPLOCK` enforces tenant/API Biscuit capability attenuation; `⚓ BULKHEAD` enforces kernel eBPF CO-RE telemetry, `RAM-KEV`, and Dinic min-cut containment with `<= 5%` CPU / `<= 10 ms` watchdog ceilings.

### Executable Cluster & GPU Supercluster Hardening Sequence

```bash
# 1. [SHEARWALL] Target bridge check across RAND SL5, EU AI Act, NIS2, FedRAMP High, CIS & DISA STIG
shearwall-bridge --json > /tmp/cluster-coverage.json
shearwall probe --out /tmp/gpu-node-s0.snap.json

# 2. [SHEARWALL] Emit RDMA-safe sysctl, K8s PSS Restricted + NetPol, Slurm HBM scrub, Redfish JSON & suite configs
shearwall export --profile t5-frontier-h100-sl4-cluster \
  --regulation rand-sl5,eu-ai-act,nis2,fedramp,cis \
  --format sysctl,nftables,k8s,redfish,slurm,suite,evidence-bundle,dossier-html,rtm-csv \
  --out-dir /tmp/t5-pack

# 3. [IRONFORGE] Produce signed BuildTrustBundle/v1 + deterministic CycloneDX 1.6 SBOM under FROST quorum
ironforge seal init --scheme frost --out /tmp/frost-seal.json --out-pubkey /tmp/frost.pub
ironforge sbom . --deterministic --out /tmp/cluster-sbom.cdx.json

# 4. [CAISSON -> BULKHEAD] Verify signed EnvoyWasm .bee edge shield before cluster admission
caisson verify-bee /tmp/edge-cve-shield.bee.tar --pubkey /tmp/publisher.pub
bulkhead shield verify /tmp/edge-cve-shield.manifest.json --payload /tmp/edge-cve-shield.wasm --pubkey /tmp/publisher.pub

# 5. [BULKHEAD + CAPLOCK] Validate runtime enforcement & simulate Dinic min-cut collateral bound (<= 5%)
caplock policy validate /tmp/t5-pack/caplock.toml
bulkhead mincut-sim --builtin-27s-breakout --max-collateral 0.05

# 6. [SHEARWALL] Gate irreversible SL5 hardware/vault locks behind IntentSeal/v1 & verify offline dossier
shearwall verify-evidence /tmp/t5-pack/evidence-bundle.json --json
```

---

## 7. Playbook 6: Continuous Zero-Install Regulatory Compliance & AI-Agent Remediation Loop

**Subset:** `🧱 SHEARWALL` (`shearwall` + `shearwall-bridge` + `shearwall mcp`) + `🎯 BORESIGHT`

**Goal:** Drop **`shearwall-bridge`** onto any target host (or pipe zero-install `sh`/`ps1`/`mcu-c` target collector output) to learn immediately **which of 55 global regulations are Covered vs Uncovered**, let an autonomous AI agent drive safe `--dry-run` remediation over stdio MCP `2025-11-25` / `2025-06-18`, prove zero regressions via `shearwall diff`, and emit archival, offline-verifiable compliance proof.

```mermaid
flowchart LR
    T["Target System (T0..T5)"] -->|"1. Read-Only Collect"| BR["shearwall-bridge (Covered vs Uncovered 55-Reg Matrix)"]
    BR -->|"2. Sealed snapshot/v1"| MCP["shearwall mcp (assess_snapshot + next_actions + simulate_conflict)"]
    MCP -->|"3. Safe --dry-run Plan"| OP["Human / CI Gate (apply --commit + SSH Canary + Ed25519 Receipt)"]
    OP -->|"4. Re-Probe & Diff"| DIFF["shearwall diff (--fail-on-regression)"]
    DIFF -->|"5. SARIF + Evidence Bundle"| ENR["🎯 BORESIGHT (Offline KEV/EPSS Enrichment)"]
    DIFF -->|"6. Offline Merkle Proof"| VFY["shearwall verify-evidence (Zero-JS dossier-html + rtm-csv + OSCAL 1.1.2)"]
```

### Executable Continuous Compliance Loop (CI / Cron / Autonomous Agent)

```bash
# Step 1: Drop-in target bridge tells back Covered, PartiallyCovered, Uncovered & N/A across 55 regulations
shearwall-bridge --json > /tmp/coverage-before.json

# Step 2: Capture canonical privacy-redacted baseline snapshot (safe to pass to AI agents or auditors)
shearwall probe --out /tmp/s0.snap.json

# Step 3: Export prioritized AI-agent remediation queue + human zero-JS dashboard + SARIF/OSCAL
shearwall audit --snapshot /tmp/s0.snap.json --regulation all \
  --html /tmp/dashboard-before.html \
  --sarif /tmp/gaps.sarif \
  --oscal /tmp/oscal-before.json
shearwall export --snapshot /tmp/s0.snap.json --format agent-json --out-dir /tmp/agent-queue

# Step 4: Prioritize actively exploited gaps offline via BORESIGHT (standard SARIF 2.1.0 output)
BORESIGHT_OFFLINE=1 boresight enrich /tmp/gaps.sarif --sarif-out /tmp/gaps-kev.sarif

# Step 5: Preview conflict-adapted plan (--dry-run default), apply approved controls with SSH canary & receipt
shearwall apply --snapshot /tmp/s0.snap.json --dry-run

# Step 6: Re-probe, verify strict forward posture progress (non-zero exit on any regression), export & verify offline evidence
shearwall probe --out /tmp/s1.snap.json
shearwall diff /tmp/s0.snap.json /tmp/s1.snap.json --fail-on-regression
shearwall export --snapshot /tmp/s1.snap.json \
  --format evidence-bundle,dossier-html,rtm-csv,oscal \
  --out-dir /tmp/assurance-final
shearwall verify-evidence /tmp/assurance-final/evidence-bundle.json --json
```

---

## 8. Golden Invariants Across Every Dream Team Combination

1. **Keep the Zero-LLM Defense TCB Airtight:** `⚡ ASMIE`, `🎯 BORESIGHT`, and `💀 METAMORPH` enrich intelligence and draft specifications -- they **never** sign `IntentSeal/v1`, bypass `🔥 IRONFORGE` / `🏗️ CAISSON` / `🧱 SHEARWALL` verification gates, or commit irreversible changes without human authority.
2. **Never Skip Privacy Redaction or `--dry-run`:** Always keep `privacy_redacted: true` in `shearwall.snapshot/v1`, `BORESIGHT_OFFLINE=1` in `boresight`, and `--dry-run` before any live `shearwall apply --commit`.
3. **Preserve Cryptographic Continuity End-to-End:** Bind `🔥 IRONFORGE` `sbom.cdx.json` SHA-256 directly into `🧱 SHEARWALL` `--sbom-sha256`, verify `🏗️ CAISSON` `.bee` / C7 manifests in `⚓ BULKHEAD` / `🔐 CAPLOCK`, and validate `🧱 SHEARWALL` `evidence-bundle.json` offline via `verify-evidence` so every link from source commit to hardened target is independently verifiable without cloud trust.

---

## Further Reading

- [README.md](../README.md) · [ARCHITECTURE.md](../ARCHITECTURE.md) · [THREAT_MODEL.md](../THREAT_MODEL.md)
- [docs/GETTING_STARTED.md](GETTING_STARTED.md) · [docs/SOURCES.md](SOURCES.md) · [docs/BRAND_AND_SEO.md](BRAND_AND_SEO.md)
- [skills/shearwall/SKILL.md](../skills/shearwall/SKILL.md) · [AGENTS.md](../AGENTS.md) · [llms.txt](../llms.txt)
