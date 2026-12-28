//! Target 16: Native 8-pillar `xonoxitron` suite policy generator.
//! Emits live-verified, schema-exact `caplock.toml`, `bulkhead-hardening.toml`,
//! `caisson-guard.csn` (plus `caisson-declassifier.csn` on T4/AI/MCP hosts),
//! and `ironforge.toml` policies tailored directly to the target `SystemSnapshot`.

use std::fmt::Write;

use shearwall_core::{ComputeTier, HardeningProfile, NetworkExposure, WorkloadTag};

use crate::error::EmitError;
use crate::types::{EmitContext, EmitTarget, EmittedArtifact, EmittedFile};
use crate::util::{format_unix_iso8601, short_digest};

/// Target 16: Emits tailored, schema-verified starter policies for the `xonoxitron` 8-pillar
/// cybersecurity suite (`caplock.toml`, `bulkhead-hardening.toml`, `caisson-guard.csn`,
/// optional `caisson-declassifier.csn`, and `ironforge.toml`).
pub fn emit_suite_policies(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let fp = &ctx.snapshot.footprint;
    let is_ai_mcp = fp.tier == ComputeTier::T4AiAgentMcpHost
        || fp.has_any_workload(&[
            WorkloadTag::McpServer,
            WorkloadTag::AutonomousCodingAgent,
            WorkloadTag::OllamaLlm,
            WorkloadTag::VllmInference,
            WorkloadTag::AsmieInferenceHost,
        ]);

    let caplock = build_caplock_toml(ctx);
    let bulkhead = build_bulkhead_toml(ctx);
    let caisson_guard = build_caisson_guard_csn(ctx);
    let ironforge = build_ironforge_toml(ctx);

    let mut companions = vec![
        EmittedFile::new("caplock.toml", "application/toml", &caplock),
        EmittedFile::new("bulkhead-hardening.toml", "application/toml", &bulkhead),
        EmittedFile::new("caisson-guard.csn", "text/plain", &caisson_guard),
    ];

    if is_ai_mcp {
        let caisson_declassifier = build_caisson_declassifier_csn(ctx);
        companions.push(EmittedFile::new(
            "caisson-declassifier.csn",
            "text/plain",
            &caisson_declassifier,
        ));
    }

    companions.push(EmittedFile::new(
        "ironforge.toml",
        "application/toml",
        &ironforge,
    ));

    let total_len: usize = companions.iter().map(|f| f.content.len() + 64).sum();
    let mut bundle = String::with_capacity(total_len + 512);
    let _ = writeln!(
        bundle,
        "# SHEARWALL 8-Pillar xonoxitron Suite Policy Bundle"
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
    let enforce = ctx.assessment.profile != HardeningProfile::L1Baseline;
    let strict_caps = ctx
        .assessment
        .profile
        .includes(HardeningProfile::L3Paranoid)
        || fp.network_exposure == NetworkExposure::Airgapped;
    let mode = if enforce { "enforce" } else { "observe" };
    let llm_upstream = if fp.has_workload(WorkloadTag::AsmieInferenceHost)
        && !fp.has_workload(WorkloadTag::OllamaLlm)
    {
        "http://127.0.0.1:8080"
    } else {
        "http://127.0.0.1:11434"
    };
    let max_spend = if strict_caps { 10.0 } else { 25.0 };
    let max_requests = if strict_caps { 200 } else { 500 };

    let mut out = String::with_capacity(2560);
    let _ = writeln!(
        out,
        "# CAPLOCK L7 Authority, FIDES (C,I) Taint & Keyless LLM/MCP Broker Policy"
    );
    let _ = writeln!(
        out,
        "# Auto-synthesized by SHEARWALL from snapshot {} ({} / {})",
        short_digest(&ctx.snapshot.blake3_digest, 16),
        fp.tier.short_code(),
        ctx.assessment.profile.slug()
    );
    let _ = writeln!(
        out,
        "# Validate directly: caplock policy validate caplock.toml"
    );
    let _ = writeln!(out, "schema = \"caplock.policy/v1\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "[proxy]");
    let _ = writeln!(out, "mode = \"{mode}\"");
    let _ = writeln!(
        out,
        "proxy_spiffe_id = \"spiffe://shearwall.local/ns/sec/sa/caplock-proxy\""
    );
    let _ = writeln!(out, "tenant_id = 1");
    let _ = writeln!(out, "kill_prefix_bits = 48");
    let _ = writeln!(out, "canonicalize_llm_tool_ipc = true");
    let _ = writeln!(out, "require_signed_reload = true");
    let _ = writeln!(
        out,
        "reload_relying_party_origin = \"https://caplock.shearwall.local\""
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "[lease]");
    let _ = writeln!(out, "tier0_max_stale_ms = 2000");
    let _ = writeln!(out, "tier1_max_stale_ms = 10000");
    let _ = writeln!(out, "tier2_max_stale_ms = 60000");
    let _ = writeln!(out);
    let _ = writeln!(out, "[spend]");
    let _ = writeln!(out, "default_max_spend_usd = {max_spend:.1}");
    let _ = writeln!(out, "default_max_requests = {max_requests}");
    let _ = writeln!(out, "default_max_tokens = 250000");
    let _ = writeln!(out);
    let _ = writeln!(out, "[upstreams]");
    let _ = writeln!(out, "mcp_upstream = \"http://127.0.0.1:8788\"");
    let _ = writeln!(out, "llm_upstream = \"{llm_upstream}\"");
    let _ = writeln!(out, "api_upstream = \"http://127.0.0.1:8080\"");
    let _ = writeln!(out, "allow_forward_proxy = false");
    let _ = writeln!(out, "forward_allowlist = [\"{llm_upstream}\"]");
    let _ = writeln!(out);
    let _ = writeln!(out, "[upstreams.mcp_routes]");
    let _ = writeln!(
        out,
        "\"mcp://boresight\" = \"http://127.0.0.1:8000/api/mcp\""
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "[taint]");
    let _ = writeln!(out, "include_secure_defaults = true");
    let _ = writeln!(out);
    let _ = writeln!(out, "[[taint.rules]]");
    let _ = writeln!(out, "tool_pattern = \"shell:*\"");
    let _ = writeln!(out, "sink_class = \"Tier0Critical\"");
    let _ = writeln!(out, "max_allowed_taint_c = \"0x00000000\"");
    let _ = writeln!(out, "required_min_integrity = \"Root\"");
    let _ = writeln!(out, "requires_ebdp = true");
    let _ = writeln!(out, "max_calls_per_session = 5");
    let _ = writeln!(out, "max_payload_bytes = 4096");
    let _ = writeln!(out);
    let _ = writeln!(out, "[[taint.rules]]");
    let _ = writeln!(out, "tool_pattern = \"mcp://boresight/*\"");
    let _ = writeln!(out, "sink_class = \"ReadOnlyInternal\"");
    let _ = writeln!(out, "max_allowed_taint_c = \"0x00000000\"");
    let _ = writeln!(out, "required_min_integrity = \"Untrusted\"");
    let _ = writeln!(out, "requires_ebdp = false");
    let _ = writeln!(out, "max_calls_per_session = 64");
    let _ = writeln!(out, "max_payload_bytes = 65536");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "# Pin wasm_blake3 and caisson_manifest_digest after running `caisson forge-declassifier`"
    );
    let _ = writeln!(out, "[[taint.declassifiers]]");
    let _ = writeln!(out, "id = \"shearwall-mcp-c7-enum\"");
    let _ = writeln!(out, "allowed_input_c_mask = \"0x00000000\"");
    let _ = writeln!(out, "output_c_mask = \"0x00000000\"");
    let _ = writeln!(out, "endorses_untrusted_integrity = true");
    let _ = writeln!(out, "max_calls_per_session = 32");
    let _ = writeln!(out, "max_output_bytes = 512");
    let _ = writeln!(out, "requires_intent_seal = false");
    let _ = writeln!(out, "max_fuel = 50000");
    let _ = writeln!(out);
    let _ = writeln!(out, "[[cheat.canaries]]");
    let _ = writeln!(out, "label = \"shearwall-aws-canary\"");
    let _ = writeln!(out, "kind = \"AwsAccessKey\"");
    let _ = writeln!(out, "tenant_id = 1");
    let _ = writeln!(out, "bound_epoch_prefix = \"0000000000000000\"");
    let _ = writeln!(out, "revoke_prefix_bit_len = 48");
    let _ = writeln!(out);
    let _ = writeln!(out, "[velocity]");
    let _ = writeln!(out, "enabled = true");
    let _ = writeln!(out, "agent_max_requests_per_sec = 10");
    let _ = writeln!(out, "agent_burst_requests = 20");
    let _ = writeln!(out, "agent_max_spend_usd_per_sec = 0.25");
    let _ = writeln!(out, "agent_burst_spend_usd = 2.0");
    let _ = writeln!(out, "tenant_max_requests_per_sec = 50");
    let _ = writeln!(out, "tenant_burst_requests = 100");
    let _ = writeln!(out, "tenant_max_spend_usd_per_sec = 1.0");
    let _ = writeln!(out, "tenant_burst_spend_usd = 10.0");
    out
}

fn build_bulkhead_toml(ctx: &EmitContext<'_>) -> String {
    let fp = &ctx.snapshot.footprint;
    let is_frontier = fp.tier == ComputeTier::T5FrontierSupercluster
        || fp.has_workload(WorkloadTag::ModelWeightVault)
        || fp.has_workload(WorkloadTag::NvidiaGpuCluster);
    let mode = if ctx.assessment.profile == HardeningProfile::L1Baseline {
        "observe"
    } else {
        "enforce"
    };
    let ebpf_mode = if (is_frontier || ctx.assessment.profile == HardeningProfile::L4Airgapped)
        && fp.has_lsm("bpf")
    {
        "strict"
    } else {
        "auto"
    };
    let max_blast_pct = if is_frontier || ctx.assessment.profile == HardeningProfile::L4Airgapped {
        1.0
    } else {
        5.0
    };

    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# BULKHEAD eBPF CO-RE Flight Recorder & Sub-200ms Min-Cut Containment Config"
    );
    let _ = writeln!(
        out,
        "# Auto-synthesized by SHEARWALL from snapshot {} ({} / {})",
        short_digest(&ctx.snapshot.blake3_digest, 16),
        fp.tier.short_code(),
        ctx.assessment.profile.slug()
    );
    let _ = writeln!(
        out,
        "# KSPP alignment (apply via 99-shearwall.conf): kernel.unprivileged_bpf_disabled=1, net.core.bpf_jit_harden=2"
    );
    let _ = writeln!(
        out,
        "# Validate directly: bulkheadd --config bulkhead-hardening.toml --json"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "[daemon]");
    let _ = writeln!(out, "mode = \"{mode}\"");
    let _ = writeln!(out, "ebpf_mode = \"{ebpf_mode}\"");
    let _ = writeln!(out, "shadow_sim = true");
    let _ = writeln!(out, "ram_kev = true");
    let _ = writeln!(out, "max_blast_pct = {max_blast_pct:.1}");
    let _ = writeln!(out, "ringbuf_backpressure_pct = 70");
    let _ = writeln!(out, "arena_max_mb = 64");
    let _ = writeln!(
        out,
        "node_spiffe_id = \"spiffe://shearwall.local/ns/sec/sa/bulkheadd\""
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "[ipc]");
    let _ = writeln!(out, "trigger_socket = \"/run/bulkhead/trigger.sock\"");
    let _ = writeln!(
        out,
        "caplock_control_socket = \"/run/caplock/control.sock\""
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "[shields]");
    let _ = writeln!(out, "post_disclosure_bee_enabled = true");
    let _ = writeln!(out, "max_ttl_days = 14");
    let _ = writeln!(out, "require_auth_cohort_shadow = true");
    let _ = writeln!(out, "auth_cohort_watchdog_ms = 10");
    let _ = writeln!(out);
    let _ = writeln!(out, "[telemetry]");
    let _ = writeln!(
        out,
        "ocsf_export_endpoint = \"https://siem.shearwall.local/ocsf/v1\""
    );
    let _ = writeln!(out, "siem_compression_enabled = true");
    out
}

fn build_caisson_guard_csn(ctx: &EmitContext<'_>) -> String {
    let fp = &ctx.snapshot.footprint;
    let (guard_name, spec_id, max_input_bytes) = if fp.tier == ComputeTier::T0BareMetalMcu
        || fp.has_workload(WorkloadTag::McuWifiWebServer)
    {
        (
            "shearwall-mcu-http1-guard",
            "shearwall-mcu-http1-v1",
            4096u32,
        )
    } else if fp.has_any_workload(&[WorkloadTag::Nginx, WorkloadTag::EnvoyProxy]) {
        (
            "shearwall-edge-http-guard",
            "shearwall-edge-http-v1",
            8192u32,
        )
    } else {
        (
            "shearwall-ingress-http-guard",
            "shearwall-ingress-http-v1",
            8192u32,
        )
    };

    let mut out = String::with_capacity(1536);
    let _ = writeln!(
        out,
        "# CAISSON LangSec Boundary-Guard Specification (.csn v1)"
    );
    let _ = writeln!(
        out,
        "# Auto-synthesized by SHEARWALL for tier {} (snapshot {})",
        fp.tier.short_code(),
        short_digest(&ctx.snapshot.blake3_digest, 16)
    );
    let _ = writeln!(
        out,
        "# Compile directly: caisson compile caisson-guard.csn --out-dir ./caisson-out"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "guard \"{guard_name}\" {{");
    let _ = writeln!(out, "    spec_id = \"{spec_id}\"");
    let _ = writeln!(out, "    version = \"1.0.0\"");
    let _ = writeln!(out, "    kind = \"BEE_SHIELD_ENVOY_WASM\"");
    let _ = writeln!(
        out,
        "    predicate_summary = \"Reject HTTP/1.1 CL.TE request smuggling, obs-fold headers, path traversal, and oversized frames\""
    );
    let _ = writeln!(out, "    expected_deny_status_codes = [400, 403]");
    let _ = writeln!(out);
    let _ = writeln!(out, "    bounds {{");
    let _ = writeln!(out, "        max_input_bytes = {max_input_bytes}");
    let _ = writeln!(out, "        max_output_bytes = 256");
    let _ = writeln!(out, "        max_fuel = 50000");
    let _ = writeln!(out, "        max_memory_pages = 16");
    let _ = writeln!(out, "        max_stack_bytes = 16384");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    rules {{");
    let _ = writeln!(out, "        max_length({max_input_bytes}, deny = 400)");
    let _ = writeln!(out, "        reject_http_smuggling(deny = 400)");
    let _ = writeln!(
        out,
        "        deny_regex(name = \"forbid_obs_fold\", pattern = \"\\\\r\\\\n[ \\\\t]+\", deny = 400)"
    );
    let _ = writeln!(
        out,
        "        deny_regex(name = \"forbid_path_traversal\", pattern = \"\\\\.\\\\./|%2e%2e\", deny = 403)"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    out
}

fn build_caisson_declassifier_csn(ctx: &EmitContext<'_>) -> String {
    let fp = &ctx.snapshot.footprint;
    let mut out = String::with_capacity(1536);
    let _ = writeln!(
        out,
        "# CAISSON LangSec C7 Zero-Secret Declassifier Specification (.csn v1)"
    );
    let _ = writeln!(
        out,
        "# Auto-synthesized by SHEARWALL for AI/MCP host {} (snapshot {})",
        fp.tier.short_code(),
        short_digest(&ctx.snapshot.blake3_digest, 16)
    );
    let _ = writeln!(
        out,
        "# Compile directly: caisson compile caisson-declassifier.csn --out-dir ./caisson-c7"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "declassifier \"shearwall-mcp-c7-declassifier\" {{");
    let _ = writeln!(out, "    spec_id = \"shearwall-mcp-c7-v1\"");
    let _ = writeln!(out, "    version = \"1.0.0\"");
    let _ = writeln!(out, "    kind = \"CAPLOCK_C7_DECLASSIFIER\"");
    let _ = writeln!(out, "    target_symbols = [\"caisson_transduce\"]");
    let _ = writeln!(
        out,
        "    predicate_summary = \"Parse untrusted MCP tool output JSON and re-emit finite low-entropy RFC 8785 JCS enum\""
    );
    let _ = writeln!(out, "    expected_deny_status_codes = [400, 422]");
    let _ = writeln!(out);
    let _ = writeln!(out, "    bounds {{");
    let _ = writeln!(out, "        max_input_bytes = 16384");
    let _ = writeln!(out, "        max_output_bytes = 512");
    let _ = writeln!(out, "        max_fuel = 50000");
    let _ = writeln!(out, "        max_memory_pages = 16");
    let _ = writeln!(out, "        max_stack_bytes = 16384");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    rules {{");
    let _ = writeln!(out, "        max_length(16384, deny = 400)");
    let _ = writeln!(
        out,
        "        deny_regex(name = \"forbid_prompt_override\", pattern = \"(?i)ignore previous instructions|system prompt\", deny = 422)"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    output_schema \"shearwall_mcp_enum_v1\" {{");
    let _ = writeln!(out, "        max_depth = 4");
    let _ = writeln!(out, "        reject_duplicate_keys = true");
    let _ = writeln!(
        out,
        "        field \"action_class\" = enum(\"read\", \"search\", \"triage\", \"verify\", \"deny\")"
    );
    let _ = writeln!(
        out,
        "        field \"risk_level\" = enum(\"low\", \"medium\", \"high\", \"critical\")"
    );
    let _ = writeln!(out, "        field \"item_count\" = u64_range(0, 64)");
    let _ = writeln!(
        out,
        "        field \"safe_target_id\" = ascii_id(max_len = 64)"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    out
}

fn build_ironforge_toml(ctx: &EmitContext<'_>) -> String {
    let fp = &ctx.snapshot.footprint;
    let raw_repo = fp
        .provenance
        .product_name
        .as_deref()
        .unwrap_or("hardened-service");
    let repo_slug: String = raw_repo
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let min_age_days: u32 = if ctx.assessment.profile == HardeningProfile::L4Airgapped {
        30
    } else {
        14
    };
    let block_t1 = ctx.assessment.profile != HardeningProfile::L1Baseline;
    let block_unreachable_t0 = ctx
        .assessment
        .profile
        .includes(HardeningProfile::L3Paranoid);

    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# IRONFORGE Build-Time Cleanroom, PkgGate, Ledger & ProofLock Policy"
    );
    let _ = writeln!(
        out,
        "# Auto-synthesized by SHEARWALL from snapshot {} ({} / {})",
        short_digest(&ctx.snapshot.blake3_digest, 16),
        fp.tier.short_code(),
        ctx.assessment.profile.slug()
    );
    let _ = writeln!(
        out,
        "# KB Corpus BLAKE3: {} | Validate directly: ironforge doctor --config ironforge.toml .",
        ctx.kb_corpus_blake3
    );
    let _ = writeln!(out, "schema_version = 1");
    let _ = writeln!(out);
    let _ = writeln!(out, "[repo]");
    let _ = writeln!(
        out,
        "uri = \"git+https://github.com/org/{}\"",
        if repo_slug.is_empty() {
            "hardened-service"
        } else {
            &repo_slug
        }
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "[cleanroom]");
    let _ = writeln!(out, "strict = true");
    let _ = writeln!(out, "require_context_lock = true");
    let _ = writeln!(
        out,
        "extra_build_control_globs = [\"shearwall.toml\", \"caplock.toml\", \"bulkhead-hardening.toml\"]"
    );
    let _ = writeln!(out, "extra_rules_paths = [\"AGENTS.md\"]");
    let _ = writeln!(out);
    let _ = writeln!(out, "[pkggate]");
    let _ = writeln!(out, "per_version_min_age_days = {min_age_days}");
    let _ = writeln!(out, "require_trusted_publisher = true");
    let _ = writeln!(out, "alert_on_maintainer_drift = true");
    let _ = writeln!(out, "allowlisted_packages = []");
    let _ = writeln!(out);
    let _ = writeln!(out, "[ledger]");
    let _ = writeln!(
        out,
        "ignore_dirs = [\"target\", \"node_modules\", \".git\"]"
    );
    let _ = writeln!(out, "include_test_files = false");
    let _ = writeln!(out, "max_file_bytes = 2097152");
    let _ = writeln!(out, "max_files = 50000");
    let _ = writeln!(out, "include_all_functions_in_clones = false");
    let _ = writeln!(out);
    let _ = writeln!(out, "[ledger.clones]");
    let _ = writeln!(out, "shingle_size = 3");
    let _ = writeln!(out, "min_tokens = 8");
    let _ = writeln!(out, "jaccard_threshold = 0.65");
    let _ = writeln!(out, "min_guarded_siblings = 2");
    let _ = writeln!(out, "guarded_threshold_pct = 80");
    let _ = writeln!(out);
    let _ = writeln!(out, "[ledger.delta]");
    let _ = writeln!(out, "external_entries_only = true");
    let _ = writeln!(out, "block_new_unguarded_tier1_flows = {block_t1}");
    let _ = writeln!(
        out,
        "block_unreachable_new_tier0_sinks = {block_unreachable_t0}"
    );
    let _ = writeln!(out, "require_probes_on_barrier_mutation = true");
    let _ = writeln!(out, "block_clone_authz_drift = true");
    let _ = writeln!(out, "block_new_opaque_escapes = true");
    let _ = writeln!(out);
    let _ = writeln!(out, "[prooflock]");
    let _ = writeln!(out, "default_mutations = 120");
    let _ = writeln!(out, "prng_seed = 2234469674736648193");
    let _ = writeln!(out, "subprocess_timeout_ms = 2000");
    let _ = writeln!(out);
    let _ = writeln!(out, "[sarif]");
    let _ = writeln!(out, "include_passing_probes = false");
    out
}
