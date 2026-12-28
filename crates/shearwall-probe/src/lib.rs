#![forbid(unsafe_code)]
//! `shearwall-probe`: Universal read-only live host fingerprinter, offline multi-tier
//! directory prober (`T0 MCU` through `T5 Frontier GPU Farm`), pure-Rust ELF binary
//! security inspector, privacy redaction engine, and zero-install bridge collectors.
//!
//! Every probe emits a privacy-redacted, canonical RFC 8785 JCS + `BLAKE3` + `SHA-256`
//! sealed [`shearwall_core::SystemSnapshot`].

pub mod bridge;
pub mod elf;
pub mod error;
pub mod live;
pub mod live_linux_deep;
pub mod offline;
pub mod parsers;
pub mod parsers_ci_supply_chain;
pub mod parsers_db_proxy;
pub mod parsers_infra_mobile_wasm;
pub mod redaction;

pub use bridge::{
    emit_bridge_collector, parse_bridge_payload, parse_bridge_payload_with_options,
    BridgeCollectorKind, BridgeParseOptions, BRIDGE_PAYLOAD_SCHEMA_VERSION,
};
pub use elf::{inspect_elf_bytes, is_elf_magic, ElfHardeningSummary, RelroLevel};
pub use error::ProbeError;
pub use live::{probe_live_host, LiveProbeOptions};
pub use offline::{probe_target_dir, OfflineProbeOptions};
pub use redaction::{contains_secret_indicator, RedactionConfig, Redactor};
pub use shearwall_core;
