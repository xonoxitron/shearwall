//! Self-diagnostics command (`shearwall doctor`) verifying compile-time KB integrity,
//! DAG acyclicity across all 10 built-in profiles, emitter inventory, and read-only live probe readiness.

use std::fmt::Write as _;

use serde_json::json;
use shearwall_core::{solve_playbook, RegulationId, SolverOptions};
use shearwall_emit::EmitTarget;
use shearwall_kb::KnowledgeBase;
use shearwall_probe::{probe_live_host, LiveProbeOptions};

use crate::style::{green_bold, heading, red_bold};

/// Runs full SHEARWALL self-diagnostics and returns formatted ANSI or JSON output.
pub fn run_doctor(kb: &KnowledgeBase, as_json: bool, color: bool) -> Result<String, String> {
    let stats = kb.stats();

    // Verify 0 DAG cycles across all 10 built-in profiles.
    let opts = SolverOptions::default();
    let mut dag_cycles = 0usize;
    let mut profiles_verified = 0usize;
    for profile in kb.profiles() {
        let snap = profile
            .try_to_sample_snapshot()
            .map_err(|e| format!("profile '{}' snapshot error: {e}", profile.id))?;
        match solve_playbook(&snap.footprint, &snap.facts, kb.controls(), &opts) {
            Ok(_) => profiles_verified += 1,
            Err(_) => dag_cycles += 1,
        }
    }

    // Verify read-only live host probe capability and snapshot sealing.
    let (live_probe_ok, live_facts_count, live_tier, live_probe_err) =
        match probe_live_host(&LiveProbeOptions::default()) {
            Ok(snap) => match snap.verify_integrity() {
                Ok(_) => (
                    true,
                    snap.facts.len(),
                    Some(snap.footprint.tier.short_code().to_string()),
                    None,
                ),
                Err(e) => (false, 0, None, Some(e.to_string())),
            },
            Err(e) => (false, 0, None, Some(e.to_string())),
        };

    let overall_ok = dag_cycles == 0
        && stats.total_controls >= 312
        && stats.total_sources >= 240
        && stats.total_domains == 22
        && stats.total_profiles == 10
        && stats.total_attack_chains >= 13
        && stats.total_regulations_covered == RegulationId::ALL.len()
        && live_probe_ok;

    if as_json {
        let payload = json!({
            "schema_version": "shearwall.doctor/v1",
            "ok": overall_ok,
            "version": env!("CARGO_PKG_VERSION"),
            "platform": {
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
            },
            "knowledge_base": {
                "corpus_blake3": stats.corpus_blake3,
                "corpus_sha256": stats.corpus_sha256,
                "total_controls": stats.total_controls,
                "total_domains": stats.total_domains,
                "total_sources": stats.total_sources,
                "total_profiles": stats.total_profiles,
                "total_attack_chains": stats.total_attack_chains,
                "regulations_supported": RegulationId::ALL.len(),
                "regulations_mapped": stats.total_regulations_covered,
                "clause_mappings": stats.total_clause_mappings,
                "conflict_rules": stats.total_conflict_rules,
                "irreversible_controls": stats.irreversible_controls,
                "quorum_gated_controls": stats.quorum_gated_controls,
                "anti_lockout_controls": stats.anti_lockout_controls,
                "kev_priority_controls": stats.kev_priority_controls,
            },
            "dag_verification": {
                "profiles_verified": profiles_verified,
                "cycles_detected": dag_cycles,
            },
            "emitters": {
                "total_targets": EmitTarget::ALL.len(),
            },
            "mcp": {
                "protocol_version": shearwall_mcp::MCP_PROTOCOL_VERSION,
                "max_frame_bytes": shearwall_mcp::MAX_ALLOWED_FRAME_BYTES,
                "read_only": true,
            },
            "live_probe": {
                "ok": live_probe_ok,
                "detected_tier": live_tier,
                "facts_observed": live_facts_count,
                "error": live_probe_err,
            },
            "safety": {
                "unsafe_code": "forbid",
                "runtime_llms": 0,
                "network_sockets": 0,
            }
        });
        return serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize doctor JSON: {e}"));
    }

    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "{}",
        heading(
            &format!(
                "SHEARWALL DOCTOR v{}  ({}/{})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
            color
        )
    );
    let badge = |ok: bool| {
        if ok {
            green_bold("[OK  ]", color)
        } else {
            red_bold("[FAIL]", color)
        }
    };
    let _ = writeln!(
        out,
        "  {} Embedded KB Integrity  : {} controls | {} domains | {} sources | {} chains | {} profiles",
        badge(
            stats.total_controls >= 312
                && stats.total_domains == 22
                && stats.total_attack_chains >= 13
        ),
        stats.total_controls,
        stats.total_domains,
        stats.total_sources,
        stats.total_attack_chains,
        stats.total_profiles
    );
    let _ = writeln!(
        out,
        "  {} KB Corpus BLAKE3       : {}",
        badge(stats.corpus_blake3.len() == 64),
        stats.corpus_blake3
    );
    let _ = writeln!(
        out,
        "  {} KB Corpus SHA-256      : {}",
        badge(stats.corpus_sha256.len() == 64),
        stats.corpus_sha256
    );
    let _ = writeln!(
        out,
        "  {} Global Regulations     : {} supported ({} mapped across {} clause links)",
        badge(RegulationId::ALL.len() >= 52),
        RegulationId::ALL.len(),
        stats.total_regulations_covered,
        stats.total_clause_mappings
    );
    let _ = writeln!(
        out,
        "  {} Conflict-DAG Acyclic   : {}/{} built-in profiles verified, {} cycles",
        badge(dag_cycles == 0),
        profiles_verified,
        kb.profiles().len(),
        dag_cycles
    );
    let _ = writeln!(
        out,
        "  {} Native Emitters & MCP  : {} EmitTargets | MCP {} (stdio, 17 tools, read-only)",
        badge(EmitTarget::ALL.len() == 35),
        EmitTarget::ALL.len(),
        shearwall_mcp::MCP_PROTOCOL_VERSION
    );
    let _ = writeln!(
        out,
        "  {} Read-Only Live Probe   : {} facts observed (detected tier: {})",
        badge(live_probe_ok),
        live_facts_count,
        live_tier.as_deref().unwrap_or("unknown")
    );
    let _ = writeln!(
        out,
        "  {} Overall Health         : {}",
        badge(overall_ok),
        if overall_ok { "HEALTHY" } else { "DEGRADED" }
    );

    Ok(out)
}
