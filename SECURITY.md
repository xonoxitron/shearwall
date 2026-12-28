# Security Policy

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `0.2.x` (`main`) | Yes | Active current release security maintenance |
| `0.1.x` | No | Upgraded to `0.2.x` (security & schema fixes) |

## Scope of the SHEARWALL Trusted Computing Base (TCB)

Security vulnerabilities in any of the following components are treated as **Critical / High** priority:

- **`shearwall-core` (`#![no_std]` + `alloc`):** Conflict-DAG solver bypasses allowing contradictory controls, cycle panics, non-deterministic topological ordering, resource-budget overflow on Tier 0 MCUs, regulatory coverage misclassification in `RegulatoryCoverageMatrix`, or Merkle verification bypasses in `EvidenceBundleV1`.
- **`shearwall-kb`:** Compile-time validation bypasses (`build.rs`) permitting malformed control definitions, broken dependency/compensation references, tampered `KB_CORPUS_BLAKE3` digests, or broken citation mappings.
- **`shearwall-probe` & `shearwall-bridge`:** Read-only invariant violations (any unintended host mutation during probe/bridge execution), unbounded file reads (`> 1 MiB`), symlink traversal (`O_NOFOLLOW` bypass), privacy-redaction leaks of hostnames/IPs/MACs/secrets into `shearwall.snapshot/v1`, or digest mismatches.
- **`shearwall-emit`:** Injection vulnerabilities in emitted configuration artifacts (`sysctl.d`, `sshd_config.d`, `nftables`, `systemd`, `K8s`, `Terraform`, `Slurm`, `Redfish`, C headers `lwipopts.h`/`mbedtls_config.h`/`hardening_policy.h`), HTML/XSS injection or script execution in zero-JS `report.html` / `dossier-html` outputs, or CSV formula injection in `rtm-csv`.
- **`shearwall-txn`:** Failure of `--dry-run` default protection, SSH anti-lockout or dead-man canary bypass, execution of `irreversible = true` hardware controls (eFuse / RDP2 / TPM2 / SL5 locks) without `--confirm-irreversible` or verified `IntentSeal/v1`, Ed25519 `verify_strict` malleability or key-file permission (`!= 0o600`) leaks, symlink-overwrite vulnerabilities during atomic apply/rollback, or `verify-evidence` Merkle tampering acceptance.
- **`shearwall-mcp`:** Unauthenticated mutation when running in read-only mode, JSON-RPC frame cap (`1 MiB`) bypass, `\u0000` NUL-byte smuggling, or canonical `realpath` `--workspace-dir` containment escape.
- **`shearwall-cli`:** Arbitrary file overwrite, unsafe shell interpolation, or exit-code confusion masking policy/verification failures.

## Reporting a Vulnerability

**Do NOT open public GitHub issues for suspected security vulnerabilities.**

Please report vulnerabilities privately via:

1. **GitHub Private Vulnerability Reporting** *(preferred)*: [https://github.com/xonoxitron/shearwall/security/advisories/new](https://github.com/xonoxitron/shearwall/security/advisories/new)
2. **Direct Maintainer Contact:** Contact [`@xonoxitron`](https://github.com/xonoxitron) privately via GitHub.

Please include:

1. Affected crate(s), binary (`shearwall` or `shearwall-bridge`), commit SHA or version, and reproduction steps
2. Minimal proof-of-concept input (e.g., crafted snapshot JSON, offline target directory, `EvidenceBundleV1`, receipt JSON, or MCP JSON-RPC payload)
3. Assessed impact against [THREAT_MODEL.md](THREAT_MODEL.md)

## Response & EU CRA Disclosure SLAs

In alignment with **Regulation (EU) 2024/2847 (EU Cyber Resilience Act, Article 14)**:

- **Acknowledgment:** Within **24 hours** of receipt
- **Initial Triage & Severity Rating:** Within **72 hours**
- **Actively Exploited Vulnerability Early Warning:** Within **24 hours** to affected downstream consumers and applicable CSIRTs/ENISA where required
- **Coordinated Patch & Advisory:** Target **7-14 days** for Critical/High TCB flaws, accompanied by a deterministic regression test in the affected workspace crate
