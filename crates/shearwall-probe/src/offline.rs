//! Universal offline multi-tier directory probe (`probe_target_dir`).
//!
//! Safely walks a target firmware, embedded Linux, server config, container/K8s/Terraform,
//! AI/MCP host, or frontier GPU cluster directory without executing target code,
//! auto-detects the compute tier (`T0..T5`), parses verifiable posture facts (including
//! pure-Rust ELF binary security headers), attaches [`ProductProvenance`], and returns a
//! privacy-redacted, dual-hash sealed [`SystemSnapshot`].

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use shearwall_core::{
    Architecture, CollectorMetadata, ComputeTier, HardeningProfile, NetworkExposure, ObservedFact,
    ObservedValue, OsKind, ProbeMode, ProductProvenance, SystemFootprint, SystemSnapshot,
    WorkloadTag,
};

use crate::elf::{inspect_elf_bytes, is_elf_magic, RelroLevel};
use crate::error::ProbeError;
use crate::live::current_unix_secs;
use crate::parsers::{
    parse_build_flags, parse_dockerfile, parse_embedded_linux_config, parse_esp_sdkconfig,
    parse_k8s_yaml, parse_lwipopts_h, parse_mbedtls_config_h, parse_mcp_json,
    parse_mcu_httpd_header, parse_nftables_conf, parse_opensm_conf, parse_redfish_bmc_json,
    parse_slurm_conf, parse_sshd_config, parse_suite_toml, parse_sysctl_conf, parse_systemd_unit,
    parse_terraform_hcl, parse_zephyr_prj_conf, record_fact,
};
use crate::parsers_ci_supply_chain::{
    parse_ai_host_policy, parse_github_actions_workflow, parse_gitlab_ci, parse_gpu_and_cc_config,
    parse_oci_and_k8s_control_plane, parse_supply_chain_artifact,
};
use crate::parsers_db_proxy::{
    parse_caisson_csn, parse_modern_datastore, parse_postgresql, parse_redis_valkey_memcached,
    parse_reverse_proxy,
};
use crate::parsers_infra_mobile_wasm::{
    parse_cross_os_and_host_policy, parse_frontier_storage_and_vault, parse_infra_core_pki,
    parse_mobile_config, parse_wasm_policy,
};
use crate::redaction::{RedactionConfig, Redactor};

const MAX_WALK_DEPTH: usize = 8;
const MAX_FILES_SCANNED: usize = 2048;
const MAX_TEXT_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ELF_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Options controlling [`probe_target_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineProbeOptions {
    /// Target hardening profile (`L1..L4`) attached to the probed footprint.
    pub profile: HardeningProfile,
    /// Optional explicit compute tier override; when `None`, auto-detected from target files.
    pub tier_override: Option<ComputeTier>,
    /// Optional network exposure classification.
    pub network_exposure: Option<NetworkExposure>,
    /// Privacy redaction settings (enabled by default).
    pub redaction: RedactionConfig,
    /// Optional product, firmware, SBOM, and VEX provenance bound into the snapshot.
    pub provenance: ProductProvenance,
    /// Optional prior snapshot BLAKE3 digest forming a posture timeline chain.
    pub parent_snapshot_blake3: Option<String>,
    /// Optional deterministic capture timestamp override (UNIX epoch seconds).
    pub captured_at_unix: Option<u64>,
}

impl Default for OfflineProbeOptions {
    fn default() -> Self {
        Self {
            profile: HardeningProfile::L2Hardened,
            tier_override: None,
            network_exposure: None,
            redaction: RedactionConfig::default(),
            provenance: ProductProvenance::default(),
            parent_snapshot_blake3: None,
            captured_at_unix: None,
        }
    }
}

/// Inspects an offline target directory across Tiers 0 through 5 and emits a sealed,
/// privacy-redacted [`SystemSnapshot`].
pub fn probe_target_dir(
    path: &Path,
    opts: &OfflineProbeOptions,
) -> Result<SystemSnapshot, ProbeError> {
    if !path.exists() {
        return Err(ProbeError::InvalidPath {
            path: path.to_path_buf(),
            reason: String::from("target path does not exist"),
        });
    }
    if !path.is_dir() {
        return Err(ProbeError::InvalidPath {
            path: path.to_path_buf(),
            reason: String::from("target path must be a directory"),
        });
    }

    let canonical_root = fs::canonicalize(path).map_err(|e| ProbeError::io(path, &e))?;
    let files = collect_files_safely(&canonical_root)?;

    let mut redactor = Redactor::new(opts.redaction.clone());
    let mut facts: BTreeMap<String, ObservedFact> = BTreeMap::new();
    let mut footprint = SystemFootprint::new(
        opts.tier_override
            .unwrap_or(ComputeTier::T2WorkstationServer),
        opts.profile,
        OsKind::Linux,
        Architecture::X86_64,
    );
    footprint.provenance = opts.provenance.clone();
    if let Some(exposure) = opts.network_exposure {
        footprint.network_exposure = exposure;
    }

    let mut tier_signals = TierSignals::default();

    for abs_path in &files {
        let rel = abs_path
            .strip_prefix(&canonical_root)
            .unwrap_or(abs_path)
            .to_string_lossy()
            .replace('\\', "/");
        let file_name = abs_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();

        // Check ELF binary candidates (including extensionless binaries!) by inspecting `\x7fELF` magic.
        if let Ok(mut f) = fs::File::open(abs_path) {
            let mut magic = [0u8; 4];
            if f.read_exact(&mut magic).is_ok() && is_elf_magic(&magic) {
                if let Ok(bytes) = read_capped_bytes(abs_path, MAX_ELF_FILE_BYTES) {
                    if let Ok(summary) = inspect_elf_bytes(&rel, &bytes) {
                        apply_elf_summary(
                            &rel,
                            &summary,
                            &mut footprint,
                            &mut facts,
                            &mut redactor,
                        );
                    }
                    continue;
                }
            }
        }

        let Ok(bytes) = read_capped_bytes(abs_path, MAX_TEXT_FILE_BYTES) else {
            continue;
        };
        // Skip binary blobs that are not recognized ELF artifacts.
        if bytes.iter().take(256).any(|&b| b == 0) {
            continue;
        }
        let content = String::from_utf8_lossy(&bytes);

        dispatch_offline_file(
            &rel,
            &file_name,
            &content,
            &mut footprint,
            &mut facts,
            &mut redactor,
            &mut tier_signals,
        );
    }

    if opts.tier_override.is_none() {
        footprint.tier = tier_signals.infer_tier(&footprint);
    }

    let raw_label = opts
        .provenance
        .product_name
        .as_deref()
        .or_else(|| path.file_name().and_then(|s| s.to_str()))
        .unwrap_or("offline-target");
    let target_label = if opts.provenance.product_name.is_some() {
        raw_label.to_string()
    } else {
        redactor.pseudonymize_host(raw_label)
    };

    let collector = CollectorMetadata {
        collector_name: String::from("shearwall-probe"),
        collector_version: String::from(env!("CARGO_PKG_VERSION")),
        probe_mode: ProbeMode::OfflineDirectory,
        target_label,
    };

    let captured_at = opts.captured_at_unix.unwrap_or_else(current_unix_secs);
    let snapshot = SystemSnapshot::new_sealed(
        collector,
        captured_at,
        redactor.into_manifest(),
        footprint,
        facts,
        opts.parent_snapshot_blake3.clone(),
    )?;

    Ok(snapshot)
}

#[derive(Default)]
struct TierSignals {
    t0_mcu: bool,
    t1_embedded: bool,
    t2_server: bool,
    t3_k8s_cloud: bool,
    t4_ai_mcp: bool,
    t5_frontier: bool,
}

impl TierSignals {
    fn infer_tier(&self, footprint: &SystemFootprint) -> ComputeTier {
        if self.t5_frontier {
            ComputeTier::T5FrontierSupercluster
        } else if self.t0_mcu {
            ComputeTier::T0BareMetalMcu
        } else if self.t4_ai_mcp {
            ComputeTier::T4AiAgentMcpHost
        } else if self.t3_k8s_cloud {
            ComputeTier::T3ContainerK8sCloud
        } else if self.t1_embedded {
            ComputeTier::T1EmbeddedLinux
        } else if self.t2_server {
            ComputeTier::T2WorkstationServer
        } else if footprint.has_any_workload(&[
            WorkloadTag::McuWifiWebServer,
            WorkloadTag::FreeRtos,
            WorkloadTag::Zephyr,
        ]) {
            ComputeTier::T0BareMetalMcu
        } else {
            ComputeTier::T2WorkstationServer
        }
    }
}

fn dispatch_offline_file(
    rel: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
    signals: &mut TierSignals,
) {
    let lower_name = file_name.to_ascii_lowercase();
    let lower_rel = rel.to_ascii_lowercase();

    // CI/CD & Supply Chain files (applicable across all tiers T0..T5)
    if lower_rel.contains(".github/workflows/")
        && (lower_name.ends_with(".yml") || lower_name.ends_with(".yaml"))
    {
        parse_github_actions_workflow(rel, content, footprint, facts, redactor);
        return;
    }
    if lower_name == ".gitlab-ci.yml" {
        parse_gitlab_ci(rel, content, footprint, facts, redactor);
        return;
    }
    if matches!(
        lower_name.as_str(),
        "cargo.lock"
            | "package-lock.json"
            | "go.sum"
            | "poetry.lock"
            | "uv.lock"
            | "ironforge.toml"
            | "codeowners"
            | "trust_root.json"
            | "sbom.json"
    ) || lower_name.ends_with(".cdx.json")
        || lower_name.ends_with(".spdx.json")
        || lower_name.ends_with(".intoto.jsonl")
        || lower_name.ends_with(".dsse.json")
        || (lower_name.ends_with(".json")
            && (lower_name.contains("vex")
                || lower_name.contains("sigstore")
                || lower_name.contains("cosign")
                || lower_name.contains("provenance")
                || lower_name.contains("repro")
                || lower_name.contains("branch-protection")
                || lower_name.contains("registry-policy")))
    {
        parse_supply_chain_artifact(rel, file_name, content, footprint, facts, redactor);
        return;
    }

    // Tier 0 MCU/RTOS files
    if lower_name == "sdkconfig" || lower_name.starts_with("sdkconfig.") {
        signals.t0_mcu = true;
        parse_esp_sdkconfig(rel, content, footprint, facts, redactor);
        return;
    }
    if lower_name == "prj.conf" || lower_name.contains("mcuboot") && lower_name.ends_with(".conf") {
        signals.t0_mcu = true;
        parse_zephyr_prj_conf(rel, content, footprint, facts, redactor);
        return;
    }
    if lower_name == "lwipopts.h" {
        signals.t0_mcu = true;
        parse_lwipopts_h(rel, content, footprint, facts, redactor);
        return;
    }
    if lower_name == "mbedtls_config.h" || lower_name == "mbedtls_user_config.h" {
        signals.t0_mcu = true;
        parse_mbedtls_config_h(rel, content, footprint, facts, redactor);
        return;
    }
    if lower_name == "httpd_cfg.h"
        || lower_name == "hardening_policy.h"
        || (lower_name.ends_with(".h") && content.contains("HTTPD_"))
    {
        signals.t0_mcu = true;
        parse_mcu_httpd_header(rel, content, footprint, facts, redactor);
        return;
    }
    if lower_name == "cmakelists.txt" || lower_name == "makefile" {
        parse_build_flags(rel, content, facts, redactor);
        return;
    }

    // Tier 1 Embedded Linux files
    if lower_name.contains("rauc")
        || lower_name.contains("uboot")
        || lower_name.ends_with(".its")
        || lower_name == "local.conf"
        || lower_name == ".config"
        || lower_rel.contains("etc/config/")
    {
        signals.t1_embedded = true;
        parse_embedded_linux_config(rel, file_name, content, footprint, facts, redactor);
        return;
    }

    // Tier 5 Frontier HPC/GPU/BMC/Storage/CC files
    if lower_name.ends_with(".json")
        && (lower_name.contains("redfish") || lower_name.contains("bmc"))
    {
        signals.t5_frontier = true;
        parse_redfish_bmc_json(rel, content, footprint, facts, redactor);
        return;
    }
    if lower_name == "slurm.conf" || lower_name == "cgroup.conf" {
        signals.t5_frontier = true;
        parse_slurm_conf(rel, content, footprint, facts, redactor);
        return;
    }
    if lower_name == "opensm.conf" || lower_name == "partitions.conf" {
        signals.t5_frontier = true;
        parse_opensm_conf(rel, content, footprint, facts, redactor);
        return;
    }
    if lower_name.contains("lustre")
        || lower_name.contains("nvmeof")
        || lower_name.contains("nvme-of")
        || lower_name.contains("ceph")
        || lower_name.contains("weight-vault")
        || lower_name.contains("audit-worm")
    {
        signals.t5_frontier = true;
        parse_frontier_storage_and_vault(rel, file_name, content, footprint, facts, redactor);
        return;
    }
    if lower_name.contains("nvidia")
        || lower_name.contains("container-toolkit")
        || lower_name.contains("fabricmanager")
        || (lower_name.ends_with(".json")
            && (lower_name.contains("gpu-attestation")
                || lower_name.contains("cc-attestation")
                || lower_name.contains("gpu-policy")))
    {
        if lower_name.contains("gpu") || lower_name.contains("fabricmanager") {
            signals.t5_frontier = true;
        }
        parse_gpu_and_cc_config(rel, file_name, content, footprint, facts, redactor);
        return;
    }

    // Tier 4 AI / MCP / Sibling suite files
    if lower_name.ends_with(".json") && lower_name.contains("mcp") {
        signals.t4_ai_mcp = true;
        parse_mcp_json(rel, content, footprint, facts, redactor);
        return;
    }
    if lower_name.ends_with(".json")
        && (lower_name.contains("ai-host") || lower_name.contains("agent-policy"))
    {
        signals.t4_ai_mcp = true;
        parse_ai_host_policy(rel, content, footprint, facts, redactor);
        return;
    }
    if lower_name.ends_with(".toml")
        && (lower_name.contains("caplock") || lower_name.contains("bulkhead"))
    {
        signals.t4_ai_mcp = true;
        parse_suite_toml(rel, file_name, content, footprint, facts, redactor);
        return;
    }
    if lower_name.ends_with(".csn") {
        parse_caisson_csn(rel, content, footprint, facts, redactor);
        return;
    }

    // Tier 3 Container / K8s / Terraform files
    if lower_name == "dockerfile"
        || lower_name.starts_with("dockerfile.")
        || lower_name == "containerfile"
    {
        signals.t3_k8s_cloud = true;
        parse_dockerfile(rel, content, footprint, facts, redactor);
        return;
    }
    if lower_name == "daemon.json"
        || lower_name == "oci-policy.json"
        || (lower_name == "config.toml"
            && (lower_rel.contains("containerd") || content.contains("containerd")))
    {
        signals.t3_k8s_cloud = true;
        parse_oci_and_k8s_control_plane(rel, file_name, content, footprint, facts, redactor);
        return;
    }
    if lower_name.ends_with(".yaml") || lower_name.ends_with(".yml") {
        if content.contains("apiVersion:") && content.contains("kind:") {
            signals.t3_k8s_cloud = true;
            parse_k8s_yaml(rel, content, footprint, facts, redactor);
            parse_oci_and_k8s_control_plane(rel, file_name, content, footprint, facts, redactor);
            return;
        }
        if lower_name.contains("kubelet")
            || lower_name.contains("apiserver")
            || lower_name.contains("etcd")
            || lower_name.contains("tetragon")
            || lower_name.contains("ingress")
        {
            signals.t3_k8s_cloud = true;
            parse_oci_and_k8s_control_plane(rel, file_name, content, footprint, facts, redactor);
            return;
        }
    }
    if lower_name.ends_with(".tf") {
        signals.t3_k8s_cloud = true;
        parse_terraform_hcl(rel, content, footprint, facts, redactor);
        return;
    }

    // Domain 15 & Domain 22 Databases, Reverse Proxies, Wasm, Mobile, Infra Core, Cross-OS
    if lower_name == "postgresql.conf" || lower_name == "pg_hba.conf" {
        parse_postgresql(rel, file_name, content, footprint, facts, redactor);
        return;
    }
    if lower_name == "redis.conf" || lower_name == "valkey.conf" || lower_name == "memcached.conf" {
        parse_redis_valkey_memcached(rel, file_name, content, footprint, facts, redactor);
        return;
    }
    if lower_name == "nginx.conf"
        || lower_name == "envoy.yaml"
        || lower_name == "haproxy.cfg"
        || lower_name == "caddyfile"
    {
        parse_reverse_proxy(rel, file_name, content, footprint, facts, redactor);
        return;
    }
    if lower_name == "my.cnf"
        || lower_name.contains("mongod")
        || lower_name == "server.properties"
        || lower_name.contains("kafka")
        || lower_name.contains("elasticsearch")
        || lower_name.contains("opensearch")
        || lower_name.contains("clickhouse")
        || lower_name.contains("rabbitmq")
        || lower_name.contains("nats.conf")
        || lower_name.contains("minio")
        || lower_name.contains("object-store")
        || lower_name.contains("s3-policy")
        || lower_name.contains("qdrant")
        || lower_name.contains("milvus")
        || lower_name.contains("vector-db")
        || lower_name.contains("graphql")
        || lower_name.contains("grpc")
        || lower_name.contains("backup-policy")
    {
        parse_modern_datastore(rel, file_name, content, footprint, facts, redactor);
        return;
    }
    if lower_name == "network_security_config.xml"
        || lower_name.contains("android-policy")
        || lower_name.contains("ios-mdm")
        || lower_name.contains("mobile-policy")
    {
        parse_mobile_config(rel, file_name, content, footprint, facts, redactor);
        return;
    }
    if matches!(
        lower_name.as_str(),
        "frr.conf"
            | "bird.conf"
            | "unbound.conf"
            | "named.conf"
            | "resolved.conf"
            | "main.cf"
            | "vault.hcl"
            | "openbao.hcl"
            | "chrony.conf"
    ) || lower_name.contains("dmarc")
        || lower_name.contains("mta-sts")
        || lower_name.contains("email-auth")
        || lower_name.contains("spire")
        || lower_name.contains("wireguard")
        || (lower_name.starts_with("wg") && lower_name.ends_with(".conf"))
        || lower_name.contains("macsec")
        || lower_name.contains("pki-hsm")
        || lower_name.contains("pqc-policy")
    {
        parse_infra_core_pki(rel, file_name, content, footprint, facts, redactor);
        return;
    }
    if lower_name.ends_with(".wit")
        || lower_name.contains("wasmtime")
        || lower_name.contains("wasm-policy")
    {
        parse_wasm_policy(rel, file_name, content, footprint, facts, redactor);
        return;
    }
    if lower_name.ends_with(".json")
        && (lower_name.contains("windows-policy")
            || lower_name.contains("macos-policy")
            || lower_name.contains("freebsd-policy")
            || lower_name.contains("boot-hardware")
            || lower_name.contains("host-security"))
    {
        parse_cross_os_and_host_policy(rel, file_name, content, footprint, facts, redactor);
        return;
    }

    // Tier 2 Host / Server files
    if lower_name == "sysctl.conf"
        || (lower_rel.contains("sysctl.d/") && lower_name.ends_with(".conf"))
    {
        signals.t2_server = true;
        parse_sysctl_conf(rel, content, facts, redactor);
        return;
    }
    if lower_name == "sshd_config"
        || (lower_rel.contains("sshd_config.d/") && lower_name.ends_with(".conf"))
    {
        signals.t2_server = true;
        parse_sshd_config(rel, content, footprint, facts, redactor);
        return;
    }
    if lower_name.ends_with(".service") {
        if lower_name.contains("ollama")
            || lower_name.contains("vllm")
            || lower_name.contains("asmie")
            || lower_name.contains("mcp")
        {
            signals.t4_ai_mcp = true;
        } else {
            signals.t2_server = true;
        }
        footprint.systemd_units.insert(file_name.to_string());
        parse_systemd_unit(rel, content, footprint, facts, redactor);
        return;
    }
    if lower_name.contains("nftables") && lower_name.ends_with(".conf") {
        signals.t2_server = true;
        parse_nftables_conf(rel, content, facts, redactor);
    }
}

fn apply_elf_summary(
    rel: &str,
    summary: &crate::elf::ElfHardeningSummary,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    if summary.arch != Architecture::Unknown {
        footprint.arch = summary.arch;
    }
    record_fact(
        facts,
        redactor,
        "elf.pie",
        rel,
        ObservedValue::Bool(summary.is_pie),
    );
    record_fact(
        facts,
        redactor,
        "elf.nx_stack",
        rel,
        ObservedValue::Bool(summary.nx_stack),
    );
    record_fact(
        facts,
        redactor,
        "elf.relro",
        rel,
        ObservedValue::Text(summary.relro.as_str().to_string()),
    );
    record_fact(
        facts,
        redactor,
        "elf.stack_canary",
        rel,
        ObservedValue::Bool(summary.stack_canary),
    );
    let full_relro_pie_nx = summary.is_pie && summary.nx_stack && summary.relro == RelroLevel::Full;
    record_fact(
        facts,
        redactor,
        "build.full_relro_pie_nx",
        rel,
        ObservedValue::Text(if full_relro_pie_nx {
            String::from("enforced")
        } else {
            String::from("incomplete")
        }),
    );
    if summary.hw_cfi_property {
        record_fact(
            facts,
            redactor,
            "build.hw_cfi_cet_pac_bti",
            rel,
            ObservedValue::Text(String::from("enforced")),
        );
    }
    if summary.stack_canary && summary.fortify_source {
        record_fact(
            facts,
            redactor,
            "build.openssf_stack_fortify_flags",
            rel,
            ObservedValue::Text(String::from("enforced")),
        );
    }
    if summary.dt_needed_count <= 4 {
        record_fact(
            facts,
            redactor,
            "supply_chain.vcs_builds_minimal_ldd",
            rel,
            ObservedValue::Text(String::from("verified")),
        );
    }
}

fn collect_files_safely(canonical_root: &Path) -> Result<Vec<PathBuf>, ProbeError> {
    let mut results = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(canonical_root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH || results.len() >= MAX_FILES_SCANNED {
            continue;
        }
        let entries = fs::read_dir(&dir).map_err(|e| ProbeError::io(&dir, &e))?;
        let mut children: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
        children.sort();

        for child in children {
            if results.len() >= MAX_FILES_SCANNED {
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            // Skip symlinks completely to prevent escaping canonical_root or loops.
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                let name = child.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if matches!(name, ".git" | "target" | "node_modules" | ".venv") {
                    continue;
                }
                stack.push((child, depth + 1));
            } else if meta.is_file() {
                results.push(child);
            }
        }
    }

    results.sort();
    Ok(results)
}

fn read_capped_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>, ProbeError> {
    let file = fs::File::open(path).map_err(|e| ProbeError::io(path, &e))?;
    let mut buf = Vec::new();
    file.take(max_bytes)
        .read_to_end(&mut buf)
        .map_err(|e| ProbeError::io(path, &e))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static OFFLINE_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct DirFixture(PathBuf);
    impl DirFixture {
        fn new(name: &str) -> Self {
            let n = OFFLINE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "shearwall_probe_offline_{}_{}_{}",
                name,
                std::process::id(),
                n
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn write(&self, rel: &str, content: &str) {
            let p = self.0.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(p, content).unwrap();
        }
    }
    impl Drop for DirFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn probes_tier0_esp32_and_attaches_provenance() {
        let dir = DirFixture::new("t0");
        dir.write(
            "sdkconfig",
            "CONFIG_IDF_TARGET=\"esp32s3\"\nCONFIG_SECURE_BOOT_V2_ENABLED=y\nCONFIG_SECURE_FLASH_ENC_ENABLED=y\nCONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y\nCONFIG_ESP_WIFI_WPA3_SAE_PWE_HASH_TO_ELEMENT=y\nCONFIG_ESP_WIFI_PMF_REQUIRED=y\n",
        );
        dir.write(
            "lwipopts.h",
            "#define LWIP_HOOK_TCP_ISN my_trng_isn\n#define IP_REASSEMBLY 0\n#define MEMP_NUM_TCP_PCB 8\n#define TCP_LISTEN_BACKLOG 1\n",
        );
        dir.write(
            "mbedtls_config.h",
            "#define MBEDTLS_SSL_PROTO_TLS1_3\n#define MBEDTLS_GCM_C\n#define MBEDTLS_SSL_IN_CONTENT_LEN 4096\n#define MBEDTLS_SSL_VERIFY_REQUIRED\n#define SHEARWALL_SPKI_PIN_REQUIRED\n#define MBEDTLS_PLATFORM_ZEROIZE_ALT\n",
        );

        let opts = OfflineProbeOptions {
            provenance: ProductProvenance {
                product_name: Some(String::from("esp32s3-sensor-gw")),
                product_version: Some(String::from("2.1.0")),
                firmware_digest: Some(String::from("sha256:deadbeef")),
                sbom_sha256: Some(String::from("abcd1234")),
                vex_sha256: None,
                release_tag: Some(String::from("v2.1.0")),
            },
            captured_at_unix: Some(1_700_000_500),
            ..OfflineProbeOptions::default()
        };

        let snap = probe_target_dir(&dir.0, &opts).unwrap();
        assert!(snap.verify_integrity().is_ok());
        assert_eq!(snap.footprint.tier, ComputeTier::T0BareMetalMcu);
        assert_eq!(snap.footprint.arch, Architecture::Xtensa);
        assert_eq!(snap.footprint.resource_budget.sram_kib, Some(512));
        assert_eq!(
            snap.footprint.provenance.product_version.as_deref(),
            Some("2.1.0")
        );
        assert_eq!(
            snap.facts
                .get("mcu.secure_boot_v2")
                .map(|f| f.value.display_value()),
            Some(String::from("enabled"))
        );
        assert_eq!(
            snap.facts
                .get("lwip.ip_reassembly")
                .map(|f| f.value.display_value()),
            Some(String::from("0"))
        );
        assert_eq!(
            snap.facts
                .get("mbedtls.tls13_aead_bounded")
                .map(|f| f.value.display_value()),
            Some(String::from("enabled"))
        );
    }

    #[test]
    fn rejects_nonexistent_directory() {
        let missing = PathBuf::from("/nonexistent/shearwall/probe/target/dir");
        assert!(matches!(
            probe_target_dir(&missing, &OfflineProbeOptions::default()),
            Err(ProbeError::InvalidPath { .. })
        ));
    }

    #[test]
    fn probes_zephyr_prj_conf_and_suite_configs_and_elf() {
        let dir = DirFixture::new("zephyr_suite");
        dir.write(
            "prj.conf",
            "CONFIG_BOOTLOADER_MCUBOOT=y\nCONFIG_MPU_STACK_GUARD=y\nCONFIG_ARM_TRUSTZONE_M=y\nCONFIG_BOOT_SIGNATURE_TYPE_ED25519=y\nCONFIG_MCUBOOT_DOWNGRADE_PREVENTION=y\nCONFIG_STACK_CANARIES=y\nCONFIG_ENTROPY_GENERATOR=y\nCONFIG_WATCHDOG=y\n",
        );
        dir.write(
            "caplock.toml",
            "fides = true\nkeyless_broker = true\nmarkdown_exfil = true\n",
        );
        dir.write("bulkhead.toml", "mode = \"enforcing\"\nbpfence = true\n");

        // Write a minimal ELF64 header with PIE + NX + Full RELRO.
        let mut elf = vec![0u8; 256];
        elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&0x6474_e551u32.to_le_bytes());
        elf[68..72].copy_from_slice(&6u32.to_le_bytes());
        fs::write(dir.0.join("firmware.elf"), &elf).unwrap();

        let snap = probe_target_dir(&dir.0, &OfflineProbeOptions::default()).unwrap();
        assert!(snap.verify_integrity().is_ok());
        assert_eq!(snap.footprint.tier, ComputeTier::T0BareMetalMcu);
        assert!(snap.footprint.has_workload(WorkloadTag::Zephyr));
        assert!(snap.footprint.has_workload(WorkloadTag::Mcuboot));
        assert!(snap.footprint.has_workload(WorkloadTag::CaplockL7Proxy));
        assert!(snap.footprint.has_workload(WorkloadTag::BulkheadEbpfAgent));
        assert_eq!(
            snap.facts.get("elf.pie").map(|f| f.value.display_value()),
            Some(String::from("true"))
        );
        assert_eq!(
            snap.facts
                .get("ai.caplock_fides_enforcing")
                .map(|f| f.value.display_value()),
            Some(String::from("true"))
        );
    }
}
