//! Target 19: Enterprise compliance interchange exports:
//! OASIS SARIF 2.1.0 (`Sarif210`), NIST OSCAL 1.1.2 Assessment Results (`Oscal112`),
//! and canonical RFC 8785 JCS `EvidenceBundleV1` JSON (`EvidenceBundleJson`).

use std::collections::BTreeMap;

use serde_json::{json, Value};
use shearwall_core::{
    build_evidence_bundle, canonical_json, ControlAssessment, ControlVerdict, Severity,
};

use crate::error::EmitError;
use crate::types::{EmitContext, EmitTarget, EmittedArtifact};
use crate::util::{
    collect_unique_sources, deterministic_uuid, disposition_label, format_bps_pct,
    format_unix_iso8601, index_controls, sarif_fingerprint,
};

/// 19a. Emits a strictly compliant OASIS SARIF 2.1.0 JSON report interoperable with
/// GitHub Code Scanning, `BORESIGHT`, `IRONFORGE`, and `BOUNTY-REPORT-STUDIO`.
pub fn emit_sarif_210(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let ctrl_map = index_controls(ctx.controls);
    let ts_iso = format_unix_iso8601(ctx.effective_timestamp());

    let mut rule_index_by_id: BTreeMap<&str, usize> = BTreeMap::new();
    let mut rules: Vec<Value> = Vec::with_capacity(ctx.assessment.control_assessments.len());

    for (idx, ca) in ctx.assessment.control_assessments.iter().enumerate() {
        rule_index_by_id.insert(ca.control_id.as_str(), idx);
        let ctrl = ctrl_map.get(ca.control_id.as_str()).copied();

        let reg_tags: Vec<String> = ca
            .regulations
            .iter()
            .map(|r| format!("{}:{}", r.regulation.slug(), r.clause))
            .collect();
        let mut tags = vec![
            String::from("security"),
            format!("tier:{}", ctx.assessment.tier.short_code()),
            format!("domain:{}", ca.domain.slug()),
        ];
        if let Some(c) = ctrl {
            for t in &c.attack_tactics {
                tags.push(format!("mitre-attack:{t}"));
            }
            for d in &c.d3fend_categories {
                tags.push(format!("mitre-d3fend:{d}"));
            }
            if c.kev_priority {
                tags.push(String::from("cisa-kev"));
            }
        }

        let summary = ctrl
            .map(|c| c.summary.as_str())
            .unwrap_or(&ca.expected_state);
        let help_md = ctrl
            .and_then(|c| c.remediations.first())
            .map(|r| {
                format!(
                    "**Expected State**: {}\n\n**Remediation ({})**:\n```\n{}\n```",
                    ca.expected_state, r.target_format, r.snippet
                )
            })
            .unwrap_or_else(|| format!("**Expected State**: {}", ca.expected_state));

        rules.push(json!({
            "id": ca.control_id,
            "name": ca.title,
            "shortDescription": { "text": ca.title },
            "fullDescription": { "text": summary },
            "help": {
                "text": ca.expected_state,
                "markdown": help_md
            },
            "defaultConfiguration": {
                "level": sarif_level_for_severity(ca.severity)
            },
            "properties": {
                "tags": tags,
                "security-severity": sarif_security_severity(ca.severity),
                "domain": ca.domain.slug(),
                "blastRadius": ca.blast_radius.score(),
                "regulations": reg_tags,
                "kevPriority": ctrl.is_some_and(|c| c.kev_priority)
            }
        }));
    }

    let mut results: Vec<Value> = Vec::new();
    for ca in &ctx.assessment.control_assessments {
        if !matches!(
            ca.verdict,
            ControlVerdict::Fail | ControlVerdict::Partial | ControlVerdict::ManualVerify
        ) {
            continue;
        }
        let level = match ca.verdict {
            ControlVerdict::Fail => sarif_level_for_severity(ca.severity),
            ControlVerdict::Partial => "warning",
            ControlVerdict::ManualVerify => "note",
            _ => "note",
        };
        let kind = match ca.verdict {
            ControlVerdict::ManualVerify => "review",
            _ => "fail",
        };
        let artifact_uri = ca
            .checked_fact_keys
            .first()
            .and_then(|k| ctx.snapshot.facts.get(k))
            .map(|f| f.source.clone())
            .unwrap_or_else(|| ctx.snapshot.collector.target_label.clone());

        let rule_idx = rule_index_by_id
            .get(ca.control_id.as_str())
            .copied()
            .unwrap_or(0);

        let reg_clauses: Vec<String> = ca
            .regulations
            .iter()
            .map(|r| format!("{}:{}", r.regulation.slug(), r.clause))
            .collect();

        results.push(json!({
            "ruleId": ca.control_id,
            "ruleIndex": rule_idx,
            "level": level,
            "kind": kind,
            "message": {
                "text": format!(
                    "[{}] {} | Observed: {} | Expected: {}",
                    ca.control_id, ca.title, ca.observed_summary, ca.expected_state
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": artifact_uri
                        }
                    },
                    "logicalLocations": [
                        {
                            "name": ca.domain.slug(),
                            "fullyQualifiedName": format!("shearwall/{}/{}", ctx.assessment.tier.slug(), ca.domain.slug()),
                            "kind": "module"
                        }
                    ]
                }
            ],
            "partialFingerprints": {
                "shearwallControlFingerprint/v1": sarif_fingerprint(
                    &ca.control_id,
                    ctx.assessment.tier.slug(),
                    &ca.expected_state
                )
            },
            "properties": {
                "verdict": format!("{:?}", ca.verdict),
                "disposition": disposition_label(ca.disposition),
                "severity": ca.severity.slug(),
                "blastRadius": ca.blast_radius.score(),
                "quorumGate": format!("{:?}", ca.quorum_gate),
                "regulations": reg_clauses,
                "evidenceDigests": ca.evidence_digests
            }
        }));
    }

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SHEARWALL",
                        "version": ctx.tool_version,
                        "semanticVersion": ctx.tool_version,
                        "informationUri": "https://github.com/xonoxitron/shearwall",
                        "rules": rules
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": true,
                        "endTimeUtc": ts_iso,
                        "properties": {
                            "snapshotBlake3": ctx.snapshot.blake3_digest,
                            "snapshotSha256": ctx.snapshot.sha256_digest,
                            "kbCorpusBlake3": ctx.kb_corpus_blake3,
                            "tier": ctx.assessment.tier.slug(),
                            "profile": ctx.assessment.profile.slug(),
                            "overallScoreBps": ctx.assessment.overall_score_bps,
                            "postureGrade": ctx.assessment.grade.as_str()
                        }
                    }
                ],
                "results": results,
                "properties": {
                    "coveredRegulations": ctx.assessment.regulatory_coverage.covered.iter().map(|r| r.slug()).collect::<Vec<_>>(),
                    "partiallyCoveredRegulations": ctx.assessment.regulatory_coverage.partially_covered.iter().map(|r| r.slug()).collect::<Vec<_>>(),
                    "uncoveredRegulations": ctx.assessment.regulatory_coverage.uncovered.iter().map(|r| r.slug()).collect::<Vec<_>>()
                }
            }
        ]
    });

    let content = serde_json::to_string_pretty(&sarif)?;
    Ok(EmittedArtifact::new(
        EmitTarget::Sarif210,
        "shearwall-audit.sarif.json",
        None,
        "application/sarif+json",
        content,
    ))
}

/// 19b. Emits a strictly structured NIST OSCAL 1.1.2 Assessment Results JSON document
/// containing `metadata`, `results`, `observations`, `findings`, `risks`, and `back-matter`
/// literature citations.
pub fn emit_oscal_112(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let ts_iso = format_unix_iso8601(ctx.effective_timestamp());
    let ctrl_map = index_controls(ctx.controls);
    let doc_uuid = deterministic_uuid(
        "oscal-assessment-results",
        &format!("{}:{}", ctx.snapshot.blake3_digest, ctx.kb_corpus_blake3),
    );
    let party_uuid = deterministic_uuid("oscal-party", "shearwall-deterministic-engine");
    let result_uuid = deterministic_uuid("oscal-result", &ctx.snapshot.blake3_digest);

    let mut reviewed_controls: Vec<Value> = Vec::new();
    let mut observations: Vec<Value> = Vec::new();
    let mut findings: Vec<Value> = Vec::new();
    let mut risks: Vec<Value> = Vec::new();

    for ca in &ctx.assessment.control_assessments {
        if ca.verdict == ControlVerdict::NotApplicable {
            continue;
        }
        reviewed_controls.push(json!({ "control-id": ca.control_id }));

        let obs_uuid = deterministic_uuid(
            "oscal-observation",
            &format!("{}:{}", ctx.snapshot.blake3_digest, ca.control_id),
        );
        let finding_uuid = deterministic_uuid(
            "oscal-finding",
            &format!("{}:{}", ctx.snapshot.blake3_digest, ca.control_id),
        );

        let relevant_evidence: Vec<Value> = ca
            .evidence_digests
            .iter()
            .map(|digest| {
                json!({
                    "href": format!("#evidence-{digest}"),
                    "description": format!("Observed fact BLAKE3 digest {digest} for {}", ca.control_id)
                })
            })
            .collect();

        let mut obs_obj = json!({
            "uuid": obs_uuid,
            "title": format!("Observed posture for {} ({})", ca.control_id, ca.title),
            "description": ca.observed_summary,
            "methods": ["EXAMINE", "TEST"],
            "types": ["finding"],
            "collected": ts_iso,
            "props": [
                { "name": "control-id", "value": ca.control_id },
                { "name": "domain", "value": ca.domain.slug() },
                { "name": "verdict", "value": format!("{:?}", ca.verdict) },
                { "name": "disposition", "value": disposition_label(ca.disposition) }
            ]
        });
        if !relevant_evidence.is_empty() {
            if let Some(map) = obs_obj.as_object_mut() {
                map.insert(
                    String::from("relevant-evidence"),
                    Value::Array(relevant_evidence),
                );
            }
        }
        observations.push(obs_obj);

        let status_state = if ca.verdict.is_compliant() {
            "satisfied"
        } else {
            "not-satisfied"
        };
        let status_reason = match ca.verdict {
            ControlVerdict::Pass => "pass",
            ControlVerdict::Adapted => "other",
            ControlVerdict::Fail => "fail",
            ControlVerdict::Partial => "fail",
            ControlVerdict::ManualVerify => "other",
            ControlVerdict::NotApplicable => "other",
        };

        let mut finding_props = vec![
            json!({ "name": "severity", "value": ca.severity.slug() }),
            json!({ "name": "blast-radius", "value": ca.blast_radius.score().to_string() }),
            json!({ "name": "disposition", "value": disposition_label(ca.disposition) }),
        ];
        if let Some(just) = &ca.justification {
            finding_props.push(json!({
                "name": "compensating-rationale",
                "value": just.technical_rationale
            }));
        }

        let mut finding_obj = json!({
            "uuid": finding_uuid,
            "title": ca.title,
            "description": format!("Expected: {} | Observed: {}", ca.expected_state, ca.observed_summary),
            "target": {
                "type": "objective-id",
                "target-id": ca.control_id,
                "status": {
                    "state": status_state,
                    "reason": status_reason
                }
            },
            "related-observations": [
                { "observation-uuid": obs_uuid }
            ],
            "props": finding_props
        });

        if !ca.verdict.is_compliant() {
            let risk_uuid = deterministic_uuid(
                "oscal-risk",
                &format!("{}:{}", ctx.snapshot.blake3_digest, ca.control_id),
            );
            if let Some(map) = finding_obj.as_object_mut() {
                map.insert(
                    String::from("associated-risks"),
                    json!([{ "risk-uuid": risk_uuid }]),
                );
            }
            let ctrl = ctrl_map.get(ca.control_id.as_str()).copied();
            let remediation_text = ctrl
                .and_then(|c| c.remediations.first())
                .map(|r| format!("[{}] {}", r.target_format, r.snippet))
                .unwrap_or_else(|| ca.expected_state.clone());

            risks.push(json!({
                "uuid": risk_uuid,
                "title": format!("Non-compliant control {}: {}", ca.control_id, ca.title),
                "description": ca.observed_summary,
                "statement": format!(
                    "Control {} ({}) evaluated as {:?} with blast radius {}/100.",
                    ca.control_id,
                    ca.severity.slug(),
                    ca.verdict,
                    ca.blast_radius.score()
                ),
                "status": "open",
                "characterizations": [
                    {
                        "origin": {
                            "actors": [
                                { "type": "tool", "actor-uuid": party_uuid }
                            ]
                        },
                        "facets": [
                            {
                                "name": "severity",
                                "system": "https://github.com/xonoxitron/shearwall",
                                "value": ca.severity.slug()
                            },
                            {
                                "name": "blast-radius",
                                "system": "https://github.com/xonoxitron/shearwall",
                                "value": ca.blast_radius.score().to_string()
                            }
                        ]
                    }
                ],
                "remediations": [
                    {
                        "uuid": deterministic_uuid("oscal-remediation", &ca.control_id),
                        "lifecycle": "planned",
                        "title": format!("Remediate {}", ca.control_id),
                        "description": remediation_text
                    }
                ]
            }));
        }

        findings.push(finding_obj);
    }

    let mut resources: Vec<Value> = Vec::new();
    // Snapshot provenance resource entry
    resources.push(json!({
        "uuid": deterministic_uuid("oscal-resource", &ctx.snapshot.blake3_digest),
        "title": format!("SHEARWALL Sealed System Snapshot ({})", ctx.snapshot.collector.target_label),
        "description": format!(
            "BLAKE3: {} | SHA-256: {} | KB Corpus BLAKE3: {}",
            ctx.snapshot.blake3_digest,
            ctx.snapshot.sha256_digest,
            ctx.kb_corpus_blake3
        ),
        "props": [
            { "name": "snapshot-blake3", "value": ctx.snapshot.blake3_digest },
            { "name": "snapshot-sha256", "value": ctx.snapshot.sha256_digest },
            { "name": "kb-corpus-blake3", "value": ctx.kb_corpus_blake3 }
        ]
    }));

    for src in collect_unique_sources(ctx) {
        let mut citation_parts = vec![src.title.clone()];
        if let Some(authors) = &src.authors_or_org {
            citation_parts.push(authors.clone());
        }
        if let Some(year) = src.year {
            citation_parts.push(year.to_string());
        }
        if let Some(cve) = &src.cve {
            citation_parts.push(cve.clone());
        }
        let mut res = json!({
            "uuid": deterministic_uuid("oscal-source", &src.id),
            "title": src.title,
            "citation": {
                "text": citation_parts.join(" | ")
            },
            "props": [
                { "name": "source-id", "value": src.id },
                { "name": "source-kind", "value": format!("{:?}", src.kind) }
            ]
        });
        if let Some(url) = &src.url {
            if let Some(map) = res.as_object_mut() {
                map.insert(String::from("rlinks"), json!([{ "href": url }]));
            }
        }
        resources.push(res);
    }

    let oscal = json!({
        "assessment-results": {
            "uuid": doc_uuid,
            "metadata": {
                "title": format!(
                    "SHEARWALL Hardening Assessment Results ({} / {})",
                    ctx.assessment.tier.short_code(),
                    ctx.assessment.profile.slug()
                ),
                "last-modified": ts_iso,
                "version": ctx.tool_version,
                "oscal-version": "1.1.2",
                "roles": [
                    {
                        "id": "assessor",
                        "title": "Deterministic Automated Hardening Assessor"
                    }
                ],
                "parties": [
                    {
                        "uuid": party_uuid,
                        "type": "organization",
                        "name": "SHEARWALL Deterministic Hardening Engine"
                    }
                ],
                "props": [
                    { "name": "tier", "value": ctx.assessment.tier.slug() },
                    { "name": "profile", "value": ctx.assessment.profile.slug() },
                    { "name": "snapshot-blake3", "value": ctx.snapshot.blake3_digest },
                    { "name": "snapshot-sha256", "value": ctx.snapshot.sha256_digest },
                    { "name": "kb-corpus-blake3", "value": ctx.kb_corpus_blake3 },
                    { "name": "overall-score-bps", "value": ctx.assessment.overall_score_bps.to_string() },
                    { "name": "posture-grade", "value": ctx.assessment.grade.as_str() }
                ]
            },
            "import-ap": {
                "href": "#shearwall-compiled-assessment-plan",
                "remarks": "Deterministic offline/live SHEARWALL Conflict-DAG assessment plan."
            },
            "results": [
                {
                    "uuid": result_uuid,
                    "title": format!(
                        "Posture Assessment Result: Grade {} ({})",
                        ctx.assessment.grade,
                        format_bps_pct(ctx.assessment.overall_score_bps)
                    ),
                    "description": format!(
                        "Evaluated {} controls across {} tier ({}); {} covered, {} partially covered, {} uncovered regulations.",
                        ctx.assessment.control_assessments.len(),
                        ctx.assessment.tier.short_code(),
                        ctx.assessment.profile.slug(),
                        ctx.assessment.regulatory_coverage.covered.len(),
                        ctx.assessment.regulatory_coverage.partially_covered.len(),
                        ctx.assessment.regulatory_coverage.uncovered.len()
                    ),
                    "start": ts_iso,
                    "end": ts_iso,
                    "reviewed-controls": {
                        "control-selections": [
                            {
                                "include-controls": reviewed_controls
                            }
                        ]
                    },
                    "observations": observations,
                    "findings": findings,
                    "risks": risks
                }
            ],
            "back-matter": {
                "resources": resources
            }
        }
    });

    let content = serde_json::to_string_pretty(&oscal)?;
    Ok(EmittedArtifact::new(
        EmitTarget::Oscal112,
        "shearwall-oscal-assessment-results.json",
        None,
        "application/json",
        content,
    ))
}

/// 19c. Emits a canonical RFC 8785 JCS [`shearwall_core::EvidenceBundleV1`] JSON document
/// ready for offline independent verification via `shearwall verify-evidence`.
pub fn emit_evidence_bundle_json(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let owned_bundle;
    let bundle = match ctx.evidence_bundle {
        Some(existing) => existing,
        None => {
            owned_bundle =
                build_evidence_bundle(&ctx.kb_corpus_blake3, ctx.snapshot.clone(), ctx.assessment)?;
            &owned_bundle
        }
    };

    let jcs = canonical_json(bundle)?;
    Ok(EmittedArtifact::new(
        EmitTarget::EvidenceBundleJson,
        "shearwall-evidence-bundle.json",
        None,
        "application/json",
        jcs,
    ))
}

const fn sarif_level_for_severity(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium | Severity::Low => "warning",
        Severity::Info => "note",
    }
}

const fn sarif_security_severity(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "9.5",
        Severity::High => "7.5",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "1.0",
    }
}

#[allow(dead_code)]
fn _ensure_assessment_type_visible(_: &ControlAssessment) {}
