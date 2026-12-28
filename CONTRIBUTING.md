# Contributing to SHEARWALL

Thank you for helping advance footprint-aware dynamic hardening, read-only system probing, and global regulatory assurance from bare-metal microcontrollers to frontier AI superclusters. Because **SHEARWALL** is a **security-critical Pure-Rust Trusted Computing Base (TCB)**, every contribution must uphold strict determinism, memory safety, zero-breakage verification, and cryptographic hygiene.

## Non-Negotiable Engineering Rules

1. **Zero Runtime LLMs & Zero Outbound Network Calls:** Never introduce probabilistic LLM calls, remote API clients (`reqwest`, `hyper`, `tokio`), or external telemetry into any crate in the workspace. Every solver decision, regulatory crosswalk, evidence re-verification, and emitted artifact must remain 100% offline and deterministic.
2. **100% Safe Rust (`#![forbid(unsafe_code)]`):** Unsafe Rust is forbidden workspace-wide. Avoid C/FFI-dependent crates (`openssl-sys`), deprecated or vulnerable YAML parsers (`serde_yaml`, RUSTSEC-2024-0320), and `chrono`. Use exact suite cryptographic pins (`blake3 1.8`, `sha2 0.10`, `ed25519-dalek 2.2` with `verify_strict`, `ryu-js 1.0`, `zeroize 1.8`).
3. **`#![no_std]` + `alloc` Preservation for `shearwall-core`:** The core solver, regulatory coverage matrix, temporal snapshot diff engine, and Merkle evidence verifier must compile and pass tests cleanly under `--no-default-features` so they remain embeddable across Tier 0/1 targets.
4. **Zero-Breakage & Anti-Lockout Discipline:** Any new hardening control touching networking, SSH, kernel BPF, container routing, MCU SRAM budgets, or RDMA fabrics must declare explicit `conflicts_with`, `compensating_controls`, `blast_radius`, and `irreversible` metadata, verified with negative conflict-adaptation unit tests.
5. **Primary Literature & Regulatory Grounding:** Every control added under `knowledge/` must cite at least one authoritative technical standard, at least one regulatory clause mapping, and verifiable primary source references in `knowledge/sources.toml`. Keep all documentation and control text in neutral engineering and independent assurance terminology.
6. **Canonical Determinism & Zero-JS Outputs:** Use `BTreeMap` / `BTreeSet` and RFC 8785 JCS for all hashed/signed JSON structures. HTML dashboards (`report.html`) and archival technical dossiers (`dossier-html`) must remain strictly zero-JS and zero-CDN.
7. **Strict Typography & Supply-Chain Hygiene:** Keep all repository text files free of `U+2014` em-dashes (`-` / `--` only), pin every GitHub Action `uses:` reference to an immutable 40-character commit SHA, and keep all brand SVGs XML-valid and reproducible via `scripts/gen_brand_assets.py`.

## Development Workflow

```bash
# Format all Rust code
cargo fmt --all

# Check formatting and strict Clippy lints (zero warnings)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Verify #![no_std] + alloc core crate
cargo check -p shearwall-core --no-default-features --locked
cargo test -p shearwall-core --no-default-features --locked

# Run full workspace test suite
cargo test --workspace --locked

# Verify rustdoc builds with zero warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# Run strict repository hygiene, SHA-pin, SVG, link, and terminology gate
python3 scripts/gen_brand_assets.py --check
python3 scripts/check_repo.py --strict-security
```

Or run the provided `Makefile` targets:

```bash
make all
make verify-nostd
make repo-gate
make audit
```

## Pull Request Process

1. Fork the repository and create a topic branch from `main`.
2. Keep changes scoped cleanly to the relevant crate(s) or `knowledge/` domain files; include unit and negative security tests covering both benign cases and conflict/tampering edge cases.
3. Update [CHANGELOG.md](CHANGELOG.md) under `[Unreleased]` for user-visible changes.
4. Ensure all CI gates (`ci.yml`, `security-audit.yml`, and `scripts/check_repo.py --strict-security`) pass before requesting review.
5. All contributions are licensed under the [Apache License, Version 2.0](LICENSE).
