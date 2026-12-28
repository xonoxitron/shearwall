#![forbid(unsafe_code)]
//! Shared CLI and target-bridge utilities powering both the `shearwall` flagship CLI
//! and the standalone `shearwall-bridge` target regulatory coverage oracle binary.

pub mod attack_sim;
pub mod bench;
pub mod bridge;
pub mod demo;
pub mod doctor;
pub mod init;
pub mod style;

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use rand::RngCore;
use shearwall_core::{
    parse_regulation_filter, ComputeTier, HardeningProfile, ProductProvenance, SolverOptions,
    SystemSnapshot,
};
use shearwall_kb::KnowledgeBase;
use shearwall_probe::{
    probe_live_host, probe_target_dir, LiveProbeOptions, OfflineProbeOptions, RedactionConfig,
};
use shearwall_txn::{signing_key_from_seed, verifying_key_from_hex, SigningKey, VerifyingKey};

/// Common snapshot acquisition parameters shared across CLI subcommands.
#[derive(Debug, Clone, Default)]
pub struct SnapshotLoadArgs {
    /// Explicit live host probe request.
    pub live: bool,
    /// Path to an existing sealed `shearwall.snapshot/v1` JSON file (or `-` for stdin).
    pub snapshot: Option<PathBuf>,
    /// Offline firmware, config, IaC, or BMC directory to probe read-only.
    pub target_dir: Option<PathBuf>,
    /// Built-in reference profile ID from `shearwall-kb`.
    pub profile: Option<String>,
    /// Optional explicit compute tier override (`t0..t5`).
    pub tier: Option<ComputeTier>,
    /// Hardening profile (`l1..l4`, defaults to `l2-hardened`).
    pub tier_profile: Option<HardeningProfile>,
    /// Privacy redaction toggle (`true` by default).
    pub redact: bool,
    /// Optional product, firmware, SBOM, and VEX provenance metadata.
    pub provenance: ProductProvenance,
    /// Optional parent snapshot BLAKE3 digest forming a posture timeline chain.
    pub parent_snapshot_blake3: Option<String>,
}

/// Loads or probes a cryptographically sealed [`SystemSnapshot`] from the selected source.
pub fn load_or_probe_snapshot(
    kb: &KnowledgeBase,
    args: &SnapshotLoadArgs,
) -> Result<SystemSnapshot, String> {
    let profile = args.tier_profile.unwrap_or(HardeningProfile::L2Hardened);

    if let Some(ref snap_path) = args.snapshot {
        let raw = read_text_or_stdin(snap_path)?;
        let mut snap: SystemSnapshot = serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse snapshot '{}': {e}", snap_path.display()))?;
        snap.verify_integrity()
            .map_err(|e| format!("snapshot integrity check failed: {e}"))?;
        if apply_provenance_override(&mut snap, &args.provenance) {
            snap.seal()
                .map_err(|e| format!("failed to re-seal snapshot after provenance merge: {e}"))?;
        }
        return Ok(snap);
    }

    if let Some(ref dir) = args.target_dir {
        let opts = OfflineProbeOptions {
            profile,
            tier_override: args.tier,
            network_exposure: None,
            redaction: RedactionConfig {
                enabled: args.redact,
                salt: None,
            },
            provenance: args.provenance.clone(),
            parent_snapshot_blake3: args.parent_snapshot_blake3.clone(),
            captured_at_unix: None,
        };
        return probe_target_dir(dir, &opts).map_err(|e| e.to_string());
    }

    if let Some(ref profile_id) = args.profile {
        let builtin = kb
            .profile_by_id(profile_id)
            .ok_or_else(|| format!("unknown built-in profile '{profile_id}'"))?;
        let mut snap = builtin.try_to_sample_snapshot().map_err(|e| {
            format!("failed to synthesize snapshot for profile '{profile_id}': {e}")
        })?;
        if let Some(p) = args.tier_profile {
            snap.footprint.profile = p;
            snap.seal()
                .map_err(|e| format!("failed to re-seal profile snapshot: {e}"))?;
        }
        if apply_provenance_override(&mut snap, &args.provenance) {
            snap.seal()
                .map_err(|e| format!("failed to re-seal profile snapshot: {e}"))?;
        }
        return Ok(snap);
    }

    // Default or explicit --live: strictly read-only live host probe.
    let opts = LiveProbeOptions {
        profile,
        tier_override: args.tier,
        network_exposure: None,
        redaction: RedactionConfig {
            enabled: args.redact,
            salt: None,
        },
        provenance: args.provenance.clone(),
        parent_snapshot_blake3: args.parent_snapshot_blake3.clone(),
        captured_at_unix: None,
        sysroot: None,
    };
    probe_live_host(&opts).map_err(|e| e.to_string())
}

/// Parses `--regulation` and `--tier-profile` CLI flags into [`SolverOptions`].
pub fn build_solver_options(
    regulation: Option<&str>,
    tier_profile: Option<&str>,
) -> Result<SolverOptions, String> {
    let profile_override = match tier_profile {
        Some(p) if !p.trim().is_empty() => {
            Some(HardeningProfile::from_slug(p).map_err(|e| e.to_string())?)
        }
        _ => None,
    };
    let regulation_filter = match regulation {
        Some(r)
            if !r.trim().is_empty() && !r.trim().eq_ignore_ascii_case("all") && r.trim() != "*" =>
        {
            parse_regulation_filter(r).map_err(|e| e.to_string())?
        }
        _ => Vec::new(),
    };

    Ok(SolverOptions {
        profile_override,
        regulation_filter,
        include_builtin_conflict_rules: true,
        fail_on_missing_dependency: false,
    })
}

/// Reads UTF-8 text from a file path, or from process `stdin` when `path == "-"`.
pub fn read_text_or_stdin(path: &Path) -> Result<String, String> {
    if path.as_os_str() == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        Ok(buf)
    } else {
        fs::read_to_string(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))
    }
}

/// Writes UTF-8 text to `path`, creating missing parent directories automatically.
pub fn write_text_file(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create parent directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
    }
    fs::write(path, content.as_bytes())
        .map_err(|e| format!("failed to write '{}': {e}", path.display()))
}

/// Loads a 32-byte Ed25519 signing key from a 64-hex-character file (or raw 32-byte file).
pub fn load_signing_key_file(path: &Path) -> Result<SigningKey, String> {
    let raw = fs::read(path)
        .map_err(|e| format!("failed to read signing key '{}': {e}", path.display()))?;
    if raw.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        return Ok(signing_key_from_seed(arr));
    }
    let text = String::from_utf8(raw)
        .map_err(|_| String::from("signing key file must be raw 32 bytes or 64-character hex"))?;
    let trimmed = text.trim();
    let seed = decode_hex_32(trimmed)?;
    Ok(signing_key_from_seed(seed))
}

/// Generates an ephemeral Ed25519 signing key using the cross-OS cryptographic RNG (`OsRng`)
/// supported identically on Linux, macOS, Windows, and FreeBSD (P1-12).
pub fn generate_ephemeral_signing_key() -> Result<SigningKey, String> {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.try_fill_bytes(&mut seed).map_err(|e| {
        format!(
            "OS cryptographic RNG failed ({e}); pass an explicit --key <file> with 64 hex chars"
        )
    })?;
    Ok(signing_key_from_seed(seed))
}

/// Loads an authorized operator Ed25519 quorum keyset from a file containing either:
/// - a JSON array of 64-hex-char public keys (`["<hex>", ...]`),
/// - a JSON object with a `"trusted_quorum_keys"` or `"keys"` array, or
/// - newline-delimited 64-hex-char public keys (ignoring `#` comment lines).
pub fn load_trusted_quorum_keys_file(path: &Path) -> Result<Vec<VerifyingKey>, String> {
    let raw = fs::read_to_string(path).map_err(|e| {
        format!(
            "failed to read --trusted-quorum-keys file '{}': {e}",
            path.display()
        )
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "trusted quorum keys file '{}' is empty",
            path.display()
        ));
    }

    let hex_keys: Vec<String> = if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let val: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "invalid JSON in --trusted-quorum-keys '{}': {e}",
                path.display()
            )
        })?;
        let arr = val
            .as_array()
            .or_else(|| val.get("trusted_quorum_keys").and_then(|v| v.as_array()))
            .or_else(|| val.get("keys").and_then(|v| v.as_array()))
            .ok_or_else(|| {
                String::from("JSON trusted quorum keys must be an array or contain 'keys'/'trusted_quorum_keys'")
            })?;
        arr.iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        trimmed
            .lines()
            .map(|l| l.split('#').next().unwrap_or(l).trim())
            .filter(|l| !l.is_empty())
            .map(|l| {
                // Support optional `key = "<hex>"` or bare `<hex>` lines.
                let rhs = l.split_once('=').map(|(_, r)| r.trim()).unwrap_or(l);
                rhs.trim_matches('"').trim_matches('\'').to_string()
            })
            .filter(|s| !s.is_empty())
            .collect()
    };

    if hex_keys.is_empty() {
        return Err(format!(
            "no Ed25519 verifying public keys found in '{}'",
            path.display()
        ));
    }

    let mut out = Vec::with_capacity(hex_keys.len());
    for h in &hex_keys {
        let vk = verifying_key_from_hex(h)
            .map_err(|e| format!("invalid Ed25519 public key in '{}': {e}", path.display()))?;
        out.push(vk);
    }
    Ok(out)
}

fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = hex_str.as_bytes();
    if bytes.len() != 64 {
        return Err(format!(
            "expected 64 hex characters (32 bytes) for Ed25519 seed, got {} chars",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    for (idx, pair) in bytes.chunks_exact(2).enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hexadecimal digit '{}'", b as char)),
    }
}

fn apply_provenance_override(snap: &mut SystemSnapshot, prov: &ProductProvenance) -> bool {
    let mut changed = false;
    if prov.product_name.is_some() {
        snap.footprint.provenance.product_name = prov.product_name.clone();
        changed = true;
    }
    if prov.product_version.is_some() {
        snap.footprint.provenance.product_version = prov.product_version.clone();
        changed = true;
    }
    if prov.firmware_digest.is_some() {
        snap.footprint.provenance.firmware_digest = prov.firmware_digest.clone();
        changed = true;
    }
    if prov.sbom_sha256.is_some() {
        snap.footprint.provenance.sbom_sha256 = prov.sbom_sha256.clone();
        changed = true;
    }
    if prov.vex_sha256.is_some() {
        snap.footprint.provenance.vex_sha256 = prov.vex_sha256.clone();
        changed = true;
    }
    if prov.release_tag.is_some() {
        snap.footprint.provenance.release_tag = prov.release_tag.clone();
        changed = true;
    }
    changed
}
