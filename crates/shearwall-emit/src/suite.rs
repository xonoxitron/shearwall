//! Target 16: Native 9-pillar `xonoxitron` suite policy generator.
//! Emits starter `caplock.toml`, `bulkhead-hardening.toml`, `caisson-guard.csn`,
//! and `ironforge.toml` policies tailored directly to the target `SystemSnapshot`.

use std::fmt::Write;

use shearwall_core::{ComputeTier, NetworkExposure, WorkloadTag};

use crate::error::EmitError;
use crate::types::{EmitContext, EmitTarget, EmittedArtifact, EmittedFile};
use crate::util::{format_unix_iso8601, short_digest};

/// Target 16: Emits tailored starter policies for the `xonoxitron` 9-pillar cybersecurity suite
/// (`caplock.toml`, `bulkhead-hardening.toml`, `caisson-guard.csn`, `ironforge.toml`).
pub fn emit_suite_policies(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let caplock = build_caplock_toml(ctx);
    let bulkhead = build_bulkhead_toml(ctx);
    let caisson = build_caisson_csn(ctx);
    let ironforge = build_ironforge_toml(ctx);

    let companions = vec![
        EmittedFile::new("caplock.toml", "application/toml", &caplock),
        EmittedFile::new("bulkhead-hardening.toml", "application/toml", &bulkhead),
        EmittedFile::new("caisson-guard.csn", "text/plain", &caisson),
        EmittedFile::new("ironforge.toml", "application/toml", &ironforge),
    ];

    let mut bundle = String::with_capacity(
        caplock.len() + bulkhead.len() + caisson.len() + ironforge.len() + 512,
    );
    let _ = writeln!(
        bundle,
        "# SHEARWALL 9-Pillar xonoxitron Suite Policy Bundle"
    );
    let _ = writeln!(
        bundle,
        "# Tier: {} | Profile: {} | Snapshot BLAKE3: {} | Generated: {}",
        ctx.assessment.tier.short_code(),
        ctx.assessment.profile.slug(),
        short_digest(&ctx.snapshot.blake3_digest, 16),
        format_unix_iso8601(ctx.effective_timestamp())
    );
    for file in &companions {
        let _ = writeln!(bundle);
        let _ = writeln!(
            bundle,
            "# === FILE: {} (blake3:{}) ===",
            file.filename,
            short_digest(&file.blake3_digest, 16)
        );
        bundle.push_str(&file.content);
        if !file.content.ends_with('\n') {
            bundle.push('\n');
        }
    }

    Ok(EmittedArtifact::new(
        EmitTarget::SuitePolicies,
        "xonoxitron-suite-policies.txt",
        None,
        "text/plain",
        bundle,
    )
    .with_companions(companions))
}

fn build_caplock_toml(ctx: &EmitContext<'_>) -> String {
    let fp = &ctx.snapshot.footprint;
    let airgapped = fp.network_exposure == NetworkExposure::Airgapped;
    let has_llm = fp.has_any_workload(&[
        WorkloadTag::AsmieInferenceHost,
        WorkloadTag::OllamaLlm,
        WorkloadTag::VllmInference,
    ]);
    let has_mcp = fp.has_workload(WorkloadTag::McpServer)
        || fp.has_workload(WorkloadTag::AutonomousCodingAgent);

    let mut out = String::with_capacity(2048);
    let _ = writeln!(out, "# CAPLOCK L7 Broker, Egress & FIDES Taint Policy");
    let _ = writeln!(
        out,
        "# Auto-synthesized by SHEARWALL from snapshot {} ({})",
        short_digest(&ctx.snapshot.blake3_digest, 16),
        fp.tier.short_code()
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "[broker]");
    let _ = writeln!(out, "schema_version = \"caplock.policy/v1\"");
    let _ = writeln!(out, "bind_addr = \"127.0.0.1:8787\"");
    let _ = writeln!(out, "require_biscuit_capability = true");
    let _ = writeln!(out, "inject_lineage_header = \"X-Caplock-Lineage\"");
    let _ = writeln!(out, "default_action = \"deny\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "[egress]");
    let _ = writeln!(
        out,
        "block_imds_ipv4 = [\"169.254.169.254/32\", \"169.254.170.2/32\"]"
    );
    let _ = writeln!(out, "block_imds_ipv6 = [\"fd00:ec2::254/128\"]");
    let _ = writeln!(out, "block_private_rfc1918_from_agents = true");
    if airgapped {
        let _ = writeln!(out, "mode = \"airgapped_deny_all\"");
        let _ = writeln!(out, "allow_domains = []");
    } else {
        let _ = writeln!(out, "mode = \"strict_allowlist\"");
        let _ = writeln!(out, "allow_domains = [\"127.0.0.1\"]");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "[fides_taint]");
    let _ = writeln!(out, "enforce_confidentiality_integrity = true");
    let _ = writeln!(out, "block_untrusted_tool_output_to_shell = true");
    let _ = writeln!(out, "require_intent_seal_for_irreversible = true");
    let _ = writeln!(out);
    let _ = writeln!(out, "[rate_limit_gcra]");
    let _ = writeln!(out, "requests_per_minute = 120");
    let _ = writeln!(out, "burst_capacity = 20");
    if has_llm || has_mcp {
        let _ = writeln!(out);
        let _ = writeln!(out, "[llm_mcp_broker]");
        let _ = writeln!(out, "keyless_upstream_credentials = true");
        let _ = writeln!(out, "pin_mcp_tools_list_digest = true");
        let _ = writeln!(out, "reject_prompt_injection_delimiters = true");
        if fp.has_workload(WorkloadTag::AsmieInferenceHost) {
            let _ = writeln!(out, "local_asmie_socket = \"/run/asmie/asmie.sock\"");
        }
        if fp.has_workload(WorkloadTag::OllamaLlm) {
            let _ = writeln!(out, "local_ollama_loopback = \"http://127.0.0.1:11434\"");
        }
    }
    out
}

fn build_bulkhead_toml(ctx: &EmitContext<'_>) -> String {
    let fp = &ctx.snapshot.footprint;
    let is_frontier = fp.tier == ComputeTier::T5FrontierSupercluster
        || fp.has_workload(WorkloadTag::ModelWeightVault)
        || fp.has_workload(WorkloadTag::NvidiaGpuCluster);
    let has_ebpf = fp.has_any_workload(&[WorkloadTag::BulkheadEbpfAgent, WorkloadTag::CiliumEbpf]);

    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# BULKHEAD eBPF CO-RE Containment & KSPP Alignment Policy"
    );
    let _ = writeln!(
        out,
        "# Auto-synthesized by SHEARWALL from snapshot {} ({})",
        short_digest(&ctx.snapshot.blake3_digest, 16),
        fp.tier.short_code()
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "[agent]");
    let _ = writeln!(out, "schema_version = \"bulkhead.hardening/v1\"");
    let _ = writeln!(out, "ring0_kmod = false");
    let _ = writeln!(out, "ebpf_core_required = true");
    let _ = writeln!(out, "require_bpf_lsm = {}", fp.has_lsm("bpf"));
    let _ = writeln!(out, "pin_config_blake3 = true");
    let _ = writeln!(out);
    let _ = writeln!(out, "[kspp_alignment]");
    let _ = writeln!(out, "unprivileged_bpf_disabled = 1");
    let _ = writeln!(out, "bpf_jit_harden = 2");
    let _ = writeln!(
        out,
        "scoped_capabilities = [\"CAP_BPF\", \"CAP_PERFMON\", \"CAP_SYS_RESOURCE\"]"
    );
    if has_ebpf {
        let _ = writeln!(
            out,
            "conflict_dag_note = \"Preserves privileged eBPF CO-RE attachment under CAP_BPF while blocking unprivileged bpf()\""
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "[containment]");
    let _ = writeln!(out, "min_cut_isolation = true");
    let _ = writeln!(out, "ram_kev_monitoring = true");
    let _ = writeln!(out, "kill_signal_protocol = \"KillSignal/v1\"");
    let _ = writeln!(out, "caplock_lineage_correlation = true");
    if is_frontier {
        let _ = writeln!(out);
        let _ = writeln!(out, "[frontier_rt9_weight_vault]");
        let _ = writeln!(out, "monitor_weight_mmap_reads = true");
        let _ = writeln!(out, "block_unauthorized_checkpoint_egress = true");
        let _ = writeln!(out, "enforce_gpu_hbm_epilog_verification = true");
        let _ = writeln!(out, "rand_sl_tier = \"SL4-SL5\"");
    }
    out
}

fn build_caisson_csn(ctx: &EmitContext<'_>) -> String {
    let fp = &ctx.snapshot.footprint;
    let target_protocol = if fp.tier == ComputeTier::T0BareMetalMcu
        || fp.has_workload(WorkloadTag::McuWifiWebServer)
    {
        "mcu-http1-strict"
    } else if fp.has_workload(WorkloadTag::McpServer) {
        "mcp-jsonrpc-2.0-strict"
    } else if fp.has_any_workload(&[WorkloadTag::Nginx, WorkloadTag::EnvoyProxy]) {
        "edge-http-proxy-strict"
    } else {
        "generic-ingress-guard"
    };
    let max_frame_bytes: u32 = if fp.tier == ComputeTier::T0BareMetalMcu {
        4096
    } else {
        1_048_576
    };

    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "// CAISSON LangSec Parser Shield Specification (caisson-guard.csn)"
    );
    let _ = writeln!(
        out,
        "// Auto-synthesized by SHEARWALL for tier {} (snapshot {})",
        fp.tier.short_code(),
        short_digest(&ctx.snapshot.blake3_digest, 16)
    );
    let _ = writeln!(out, "spec \"shearwall.{target_protocol}\" v1 {{");
    let _ = writeln!(out, "    lineage = \"C7-WASM-MVP-FTLC\";");
    let _ = writeln!(out, "    max_wasm_bytes = 65536;");
    let _ = writeln!(out, "    wasi_imports = 0;");
    let _ = writeln!(out, "    fail_mode = \"closed_drop\";");
    let _ = writeln!(out);
    let _ = writeln!(out, "    bounds {{");
    let _ = writeln!(out, "        max_frame_bytes = {max_frame_bytes};");
    let _ = writeln!(out, "        max_nesting_depth = 16;");
    let _ = writeln!(out, "        reject_nul_bytes = true;");
    let _ = writeln!(out, "        require_valid_utf8 = true;");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    if target_protocol == "mcu-http1-strict" {
        let _ = writeln!(out, "    http_guard {{");
        let _ = writeln!(out, "        allow_methods = [\"GET\", \"POST\"];");
        let _ = writeln!(out, "        max_uri_bytes = 128;");
        let _ = writeln!(out, "        max_header_count = 12;");
        let _ = writeln!(out, "        require_host_pin = true;");
        let _ = writeln!(out, "        reject_transfer_encoding_cl_smuggling = true;");
        let _ = writeln!(out, "    }}");
    } else if target_protocol == "mcp-jsonrpc-2.0-strict" {
        let _ = writeln!(out, "    jsonrpc_guard {{");
        let _ = writeln!(out, "        require_jsonrpc_version = \"2.0\";");
        let _ = writeln!(out, "        reject_escaped_nul = true;");
        let _ = writeln!(out, "        reject_duplicate_keys = true;");
        let _ = writeln!(out, "        enforce_canonical_realpath = true;");
        let _ = writeln!(out, "    }}");
    } else {
        let _ = writeln!(out, "    http_guard {{");
        let _ = writeln!(
            out,
            "        allow_methods = [\"GET\", \"HEAD\", \"POST\", \"PUT\", \"DELETE\"];"
        );
        let _ = writeln!(out, "        reject_transfer_encoding_cl_smuggling = true;");
        let _ = writeln!(out, "        reject_crlf_header_injection = true;");
        let _ = writeln!(out, "    }}");
    }
    let _ = writeln!(out, "}}");
    out
}

fn build_ironforge_toml(ctx: &EmitContext<'_>) -> String {
    let fp = &ctx.snapshot.footprint;
    let prov = &fp.provenance;
    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# IRONFORGE Build-Time Provenance, Compiler & CI Guard Policy"
    );
    let _ = writeln!(
        out,
        "# Auto-synthesized by SHEARWALL from snapshot {} ({})",
        short_digest(&ctx.snapshot.blake3_digest, 16),
        fp.tier.short_code()
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "[policy]");
    let _ = writeln!(out, "schema_version = \"ironforge.policy/v1\"");
    let _ = writeln!(out, "no_ai_authored_specs = true");
    let _ = writeln!(out, "require_intent_seal_quorum = \"frost-2-of-3\"");
    let _ = writeln!(
        out,
        "shearwall_kb_corpus_blake3 = \"{}\"",
        ctx.kb_corpus_blake3
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "[compiler_hardening]");
    let _ = writeln!(out, "rust_forbid_unsafe = true");
    let _ = writeln!(
        out,
        "c_cxx_flags = [\"-fstack-protector-strong\", \"-D_FORTIFY_SOURCE=3\", \"-fPIE\", \"-ftrivial-auto-var-init=zero\", \"-Wformat-security\"]"
    );
    let _ = writeln!(
        out,
        "linker_flags = [\"-Wl,-z,relro\", \"-Wl,-z,now\", \"-Wl,-z,noexecstack\"]"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "[ci_supply_chain]");
    let _ = writeln!(out, "require_40char_action_sha_pins = true");
    let _ = writeln!(out, "require_cyclonedx_sbom = true");
    let _ = writeln!(out, "require_openvex = true");
    let _ = writeln!(out, "tr39_confusable_scan = true");
    let _ = writeln!(out, "mcp_context_lock = true");
    let _ = writeln!(out, "export_sarif_210 = true");
    let _ = writeln!(out);
    let _ = writeln!(out, "[provenance_binding]");
    if let Some(name) = &prov.product_name {
        let _ = writeln!(out, "product_name = \"{}\"", name.replace('"', "\\\""));
    }
    if let Some(ver) = &prov.product_version {
        let _ = writeln!(out, "product_version = \"{}\"", ver.replace('"', "\\\""));
    }
    if let Some(fw) = &prov.firmware_digest {
        let _ = writeln!(out, "firmware_digest = \"{}\"", fw.replace('"', "\\\""));
    }
    if let Some(sbom) = &prov.sbom_sha256 {
        let _ = writeln!(out, "sbom_sha256 = \"{}\"", sbom.replace('"', "\\\""));
    }
    out
}
