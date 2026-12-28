//! MCP `2025-11-25` / `2025-06-18` resource catalog, URI templates, and read-only resource resolver
//! (`shearwall://kb/stats`, `shearwall://kb/sources`, `shearwall://kb/domains/<slug>`,
//! `shearwall://profiles/<id>`, `shearwall://regulations`, and companion aliases).

use serde_json::{json, Value};
use shearwall_core::{ControlDomain, RegulationId};
use shearwall_kb::KnowledgeBase;

/// Returns the static list of concrete MCP resources returned by `resources/list`.
#[must_use]
pub fn list_resources(kb: &KnowledgeBase) -> Value {
    let mut resources = vec![
        json!({
            "uri": "shearwall://kb/stats",
            "name": "Knowledge Base Integrity & Statistics",
            "description": "Compile-time BLAKE3/SHA-256 digests and distribution counts across 312 controls, 22 domains, 247 sources, 55 regulations, 14 exploit chains, and 10 reference profiles.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "shearwall://kb/sources",
            "name": "Master Primary Literature & CVE Bibliography",
            "description": "Complete validated primary-source bibliography (academic papers, RFCs, standards, advisories, CVEs, and exploit writeups) linked to SHEARWALL controls.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "shearwall://regulations",
            "name": "Global 55-Regulation & Technical Standard Crosswalk",
            "description": "All 55 supported global regulations and technical standards with jurisdictions, statutory flags, applicable compute tiers, and mapped control counts.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "shearwall://llms.txt",
            "name": "SHEARWALL Agent Quick Index (llms.txt)",
            "description": "Concise machine-readable capability and operating invariant summary for autonomous security and coding agents.",
            "mimeType": "text/plain"
        }),
    ];

    for &domain in ControlDomain::ALL {
        let count = kb.controls_by_domain(domain).len();
        resources.push(json!({
            "uri": format!("shearwall://kb/domains/{}", domain.slug()),
            "name": format!("Domain: {}", domain.display_name()),
            "description": format!("All {count} validated hardening controls in domain '{}' ({}).", domain.slug(), domain.id_prefix()),
            "mimeType": "application/json"
        }));
    }

    for profile in kb.profiles() {
        resources.push(json!({
            "uri": format!("shearwall://profiles/{}", profile.id),
            "name": profile.title,
            "description": format!("{} ({} / {})", profile.description, profile.tier.short_code(), profile.profile.slug()),
            "mimeType": "application/json"
        }));
    }

    json!({ "resources": resources })
}

/// Returns parameterized MCP resource templates returned by `resources/templates/list`.
#[must_use]
pub fn list_resource_templates() -> Value {
    json!({
        "resourceTemplates": [
            {
                "uriTemplate": "shearwall://kb/domains/{slug}",
                "name": "Domain Control Catalog",
                "description": "Read all validated hardening controls belonging to a specific domain slug (e.g., mcu-hardware-root, linux-kernel-kspp, frontier-gpu-fabric-vault).",
                "mimeType": "application/json"
            },
            {
                "uriTemplate": "shearwall://kb/control/{id}",
                "name": "Single Hardening Control Specification",
                "description": "Read full control specification, attack primitive, verify/rollback commands, conflict rules, regulatory clauses, and primary literature citations.",
                "mimeType": "application/json"
            },
            {
                "uriTemplate": "shearwall://profiles/{id}",
                "name": "Built-In Reference Target Profile",
                "description": "Read one of the 10 built-in T0..T5 Silicon-to-Supercluster target reference profiles and its sealed sample snapshot.",
                "mimeType": "application/json"
            },
            {
                "uriTemplate": "shearwall://regulations/{slug}",
                "name": "Regulation Crosswalk Detail",
                "description": "Read metadata and all mapped SHEARWALL controls/clauses for one regulation slug (e.g., eu-cra, nis2, iso27001, rand-sl).",
                "mimeType": "application/json"
            }
        ]
    })
}

/// Reads an MCP resource by URI and returns the MCP `resources/read` `contents` response payload.
pub fn read_resource(kb: &KnowledgeBase, uri: &str) -> Result<Value, String> {
    let trimmed = uri.trim();
    if trimmed.contains('\0') {
        return Err(String::from("resource URI contains forbidden NUL byte"));
    }

    match trimmed {
        "shearwall://kb/stats" | "shearwall://kb/index" => {
            let stats = kb.stats();
            let text = serde_json::to_string_pretty(&stats)
                .map_err(|err| format!("failed to serialize kb stats: {err}"))?;
            Ok(resource_content(trimmed, "application/json", text))
        }
        "shearwall://kb/sources" => {
            let entries: Vec<Value> = kb
                .sources()
                .iter()
                .map(|src| {
                    let meta = kb.source_metadata(&src.id);
                    json!({
                        "id": src.id,
                        "kind": src.kind,
                        "title": src.title,
                        "authors_or_org": src.authors_or_org,
                        "year": src.year,
                        "url": src.url,
                        "cve": src.cve,
                        "venue": meta.map(|m| m.venue.as_str()),
                        "summary": meta.map(|m| m.summary.as_str()),
                        "tiers": meta.map(|m| &m.tiers),
                    })
                })
                .collect();
            let payload = json!({
                "total_sources": entries.len(),
                "corpus_blake3": kb.corpus_blake3(),
                "sources": entries,
            });
            let text = serde_json::to_string_pretty(&payload)
                .map_err(|err| format!("failed to serialize kb sources: {err}"))?;
            Ok(resource_content(trimmed, "application/json", text))
        }
        "shearwall://regulations" => {
            let regs: Vec<Value> = RegulationId::ALL
                .iter()
                .map(|&reg| {
                    let meta = reg.metadata();
                    let mapped = kb.controls_by_regulation(reg);
                    json!({
                        "id": reg,
                        "slug": meta.slug,
                        "full_name": meta.full_name,
                        "jurisdiction": meta.jurisdiction,
                        "statutory": meta.statutory,
                        "applicable_tiers": meta.applicable_tiers,
                        "mapped_controls_count": mapped.len(),
                    })
                })
                .collect();
            let payload = json!({
                "total_regulations": regs.len(),
                "regulations": regs,
            });
            let text = serde_json::to_string_pretty(&payload)
                .map_err(|err| format!("failed to serialize regulations: {err}"))?;
            Ok(resource_content(trimmed, "application/json", text))
        }
        "shearwall://llms.txt" => {
            let stats = kb.stats();
            let text = format!(
                "# SHEARWALL MCP Server (v{})\n\
                 # Silicon-to-Supercluster Dynamic Hardening Engine & Global Regulatory Oracle\n\n\
                 - Protocol: MCP 2025-11-25 / 2025-06-18 (synchronous stdio JSON-RPC 2.0, zero external deps)\n\
                 - Mode: Strictly read-only by default; atomic apply requires explicit CLI --commit\n\
                 - Knowledge Base: {} controls, {} domains, {} primary sources, {} regulations, {} built-in profiles\n\
                 - Corpus BLAKE3: {}\n\
                 - Corpus SHA-256: {}\n\
                 - Closed-Loop Workflow: probe_snapshot -> evaluate_regulatory_coverage -> assess_snapshot -> next_hardening_actions -> simulate_conflict -> export_artifact -> diff_snapshots -> verify_evidence\n",
                env!("CARGO_PKG_VERSION"),
                stats.total_controls,
                stats.total_domains,
                stats.total_sources,
                RegulationId::ALL.len(),
                stats.total_profiles,
                stats.corpus_blake3,
                stats.corpus_sha256,
            );
            Ok(resource_content(trimmed, "text/plain", text))
        }
        _ => {
            if let Some(slug) = trimmed
                .strip_prefix("shearwall://kb/domains/")
                .or_else(|| trimmed.strip_prefix("shearwall://kb/domain/"))
            {
                let domain = ControlDomain::from_slug(slug)
                    .map_err(|err| format!("unknown domain '{slug}': {err}"))?;
                let controls = kb.controls_by_domain(domain);
                let payload = json!({
                    "domain": domain,
                    "slug": domain.slug(),
                    "display_name": domain.display_name(),
                    "id_prefix": domain.id_prefix(),
                    "count": controls.len(),
                    "controls": controls,
                });
                let text = serde_json::to_string_pretty(&payload)
                    .map_err(|err| format!("failed to serialize domain controls: {err}"))?;
                return Ok(resource_content(trimmed, "application/json", text));
            }

            if let Some(control_id) = trimmed.strip_prefix("shearwall://kb/control/") {
                let ctrl = kb
                    .control_by_id(control_id)
                    .or_else(|| kb.control_by_id(&format!("SW-{control_id}")))
                    .ok_or_else(|| format!("unknown control ID '{control_id}'"))?;
                let meta = kb.control_metadata(&ctrl.id);
                let sources = kb.sources_for_control(ctrl);
                let payload = json!({
                    "control": ctrl,
                    "metadata": meta,
                    "primary_sources": sources,
                });
                let text = serde_json::to_string_pretty(&payload)
                    .map_err(|err| format!("failed to serialize control: {err}"))?;
                return Ok(resource_content(trimmed, "application/json", text));
            }

            if let Some(profile_id) = trimmed.strip_prefix("shearwall://profiles/") {
                let profile = kb
                    .profile_by_id(profile_id)
                    .ok_or_else(|| format!("unknown profile ID '{profile_id}'"))?;
                let sample_snapshot = profile
                    .try_to_sample_snapshot()
                    .map_err(|err| format!("failed to synthesize sample snapshot: {err}"))?;
                let payload = json!({
                    "profile": profile,
                    "sample_snapshot": sample_snapshot,
                });
                let text = serde_json::to_string_pretty(&payload)
                    .map_err(|err| format!("failed to serialize profile: {err}"))?;
                return Ok(resource_content(trimmed, "application/json", text));
            }

            if let Some(reg_slug) = trimmed.strip_prefix("shearwall://regulations/") {
                let reg = RegulationId::from_slug(reg_slug)
                    .map_err(|err| format!("unknown regulation '{reg_slug}': {err}"))?;
                let meta = reg.metadata();
                let controls: Vec<Value> = kb
                    .controls_by_regulation(reg)
                    .into_iter()
                    .map(|c| {
                        let clauses: Vec<&str> = c
                            .regulations
                            .iter()
                            .filter(|r| r.regulation == reg)
                            .map(|r| r.clause.as_str())
                            .collect();
                        json!({
                            "id": c.id,
                            "title": c.title,
                            "domain": c.domain,
                            "severity": c.severity,
                            "compute_tiers": c.compute_tiers,
                            "clauses": clauses,
                        })
                    })
                    .collect();
                let payload = json!({
                    "id": reg,
                    "slug": meta.slug,
                    "full_name": meta.full_name,
                    "jurisdiction": meta.jurisdiction,
                    "statutory": meta.statutory,
                    "applicable_tiers": meta.applicable_tiers,
                    "mapped_controls_count": controls.len(),
                    "controls": controls,
                });
                let text = serde_json::to_string_pretty(&payload)
                    .map_err(|err| format!("failed to serialize regulation detail: {err}"))?;
                return Ok(resource_content(trimmed, "application/json", text));
            }

            Err(format!("unknown resource URI: '{trimmed}'"))
        }
    }
}

fn resource_content(uri: &str, mime_type: &str, text: String) -> Value {
    json!({
        "contents": [
            {
                "uri": uri,
                "mimeType": mime_type,
                "text": text
            }
        ]
    })
}
