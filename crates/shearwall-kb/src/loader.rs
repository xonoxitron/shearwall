//! Strict TOML parser, schema validator, and `shearwall-core` model compiler
//! for embedded domains, primary-source bibliography, and reference profiles.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use shearwall_core::{
    blake3_hex, sha256_hex, Architecture, ArtifactFormat, AttackChainSpec, AttackStage,
    BlastRadius, ComputeTier, ConflictAction, ConflictRule, Control, ControlDomain, ExecutionPhase,
    FootprintPredicate, HardeningProfile, HumanQuorumGate, ObservedValue, OsKind, ProbePredicate,
    RegulationId, RegulatoryRef, RegulatoryRequirementLevel, RemediationArtifact, ResidualRisk,
    Severity, SourceKind, SourceRef, StageCondition, WorkloadTag,
};

use crate::error::KbError;
use crate::profile::BuiltinProfile;

/// Rich sidecar metadata preserved from each control TOML entry alongside [`Control`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlMetadata {
    /// Globally unique control identifier.
    pub id: String,
    /// Relative source file under `knowledge/` (for example, `"domains/01_mcu_rtos_firmware.toml"`).
    pub source_file: String,
    /// Technical rationale explaining why this control is required.
    pub rationale: String,
    /// Concrete adversary technique or exploit class neutralized by this control.
    pub attack_primitive: String,
    /// Actionable remediation summary for operators and AI agents.
    pub remediation_summary: String,
    /// Native remediation artifact format slug (for example, `"esp_sdkconfig"`, `"sysctl"`).
    pub artifact_kind: String,
    /// Concrete remediation snippet text.
    pub artifact_snippet: String,
    /// Read-only verification command for manual or CI confirmation.
    pub verify_cmd: String,
    /// Rollback command or irreversibility note.
    pub rollback_cmd: String,
    /// Canonical probe fact key evaluated by this control.
    pub probe_key: String,
    /// Raw probe operator slug from the TOML corpus.
    pub probe_op: String,
    /// Raw expected probe target string from the TOML corpus.
    pub probe_expected: String,
    /// Workloads required for this control to apply.
    pub workloads_required: Vec<WorkloadTag>,
    /// Workloads that exclude this control from applying.
    pub workloads_excluded: Vec<WorkloadTag>,
    /// Whether this control requires active anti-lockout canary protection.
    pub anti_lockout: bool,
    /// Whether this control requires explicit human quorum approval.
    pub requires_quorum: bool,
    /// Ordered list of bibliographic source IDs referenced by this control.
    pub source_refs: Vec<String>,
}

/// Rich bibliographic sidecar metadata preserved from `knowledge/sources.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMetadata {
    /// Stable bibliographic identifier (for example, `"SRC-LIMITEDRESULTS-ESP32"`).
    pub id: String,
    /// Original TOML category label (`"paper"`, `"blog"`, `"book"`, `"standard"`, `"advisory"`, `"regulation"`).
    pub raw_kind: String,
    /// Publication venue, conference, standards body, or official journal.
    pub venue: String,
    /// Concise technical summary of the source's relevance to SHEARWALL controls.
    pub summary: String,
    /// Compute tiers covered by this primary source.
    pub tiers: Vec<ComputeTier>,
}

/// Complete validated knowledge-base payload produced by [`load_from_embedded`].
pub(crate) struct LoadedCorpus {
    pub controls: Vec<Control>,
    pub control_index: BTreeMap<String, usize>,
    pub control_meta: BTreeMap<String, ControlMetadata>,
    pub sources: Vec<SourceRef>,
    pub source_index: BTreeMap<String, usize>,
    pub source_meta: BTreeMap<String, SourceMetadata>,
    pub profiles: Vec<BuiltinProfile>,
    pub profile_index: BTreeMap<String, usize>,
    pub attack_chains: Vec<AttackChainSpec>,
    pub attack_chain_index: BTreeMap<String, usize>,
}

struct ParsedSources {
    sources: Vec<SourceRef>,
    index: BTreeMap<String, usize>,
    meta: BTreeMap<String, SourceMetadata>,
}

struct ParsedControls {
    controls: Vec<Control>,
    index: BTreeMap<String, usize>,
    meta: BTreeMap<String, ControlMetadata>,
}

struct ParsedProfiles {
    profiles: Vec<BuiltinProfile>,
    index: BTreeMap<String, usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSourcesFile {
    schema_version: String,
    sources: Vec<RawSource>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    id: String,
    kind: String,
    title: String,
    authors: String,
    year: u16,
    venue: String,
    url: String,
    summary: String,
    tiers: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDomainFile {
    domain: String,
    controls: Vec<RawControl>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawControl {
    id: String,
    title: String,
    domain: String,
    tiers: Vec<String>,
    profile: String,
    severity: String,
    blast_radius: String,
    effort: String,
    requires_quorum: bool,
    anti_lockout: bool,
    #[serde(default)]
    depends_on: Vec<String>,
    #[serde(default)]
    workloads_required: Vec<String>,
    #[serde(default)]
    workloads_excluded: Vec<String>,
    probe_key: String,
    probe_op: String,
    probe_expected: String,
    rationale: String,
    attack_primitive: String,
    remediation_summary: String,
    artifact_kind: String,
    artifact_snippet: String,
    verify_cmd: String,
    rollback_cmd: String,
    source_refs: Vec<String>,
    #[serde(default)]
    conflicts: Vec<RawConflict>,
    regulations: Vec<RawRegulation>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConflict {
    when_workload: String,
    action: String,
    adapted_value: String,
    rationale: String,
    #[serde(default)]
    compensating_controls: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRegulation {
    id: String,
    clause: String,
    level: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    id: String,
    title: String,
    tier: String,
    profile: String,
    description: String,
    os: String,
    arch: String,
    #[serde(default)]
    mcu_family: Option<String>,
    #[serde(default)]
    flash_kib: Option<u32>,
    #[serde(default)]
    sram_kib: Option<u32>,
    #[serde(default)]
    max_isr_latency_us: Option<u32>,
    #[serde(default)]
    workloads: Vec<String>,
    #[serde(default)]
    regulations: Vec<String>,
    #[serde(default)]
    sample_facts: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAttackChainsFile {
    schema_version: String,
    chains: Vec<RawAttackChain>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAttackChain {
    id: String,
    name: String,
    summary: String,
    applicable_tiers: Vec<String>,
    severity: String,
    risk_bps: u32,
    cisa_kev: bool,
    #[serde(default)]
    cve_refs: Vec<String>,
    terminal_impact: String,
    stages: Vec<RawAttackStage>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAttackStage {
    stage_id: String,
    order: u8,
    title: String,
    technique_id: String,
    exploit_primitive: String,
    condition_op: String,
    controls: Vec<String>,
    cut_controls: Vec<String>,
}

/// Computes canonical domain-separated corpus bytes matching `build.rs` byte-for-byte.
#[must_use]
pub fn canonical_corpus_bytes(
    domain_files: &[(&str, &str)],
    profile_files: &[(&str, &str)],
    sources_toml: &str,
    attack_chains_toml: &str,
) -> Vec<u8> {
    let mut all_files: BTreeMap<&str, String> = BTreeMap::new();
    for &(rel, content) in domain_files {
        all_files.insert(rel, content.replace("\r\n", "\n"));
    }
    for &(rel, content) in profile_files {
        all_files.insert(rel, content.replace("\r\n", "\n"));
    }
    all_files.insert("sources.toml", sources_toml.replace("\r\n", "\n"));
    all_files.insert(
        "attack_chains.toml",
        attack_chains_toml.replace("\r\n", "\n"),
    );

    let mut buf = Vec::new();
    buf.extend_from_slice(crate::KB_CORPUS_HASH_DOMAIN);
    for (rel_path, normalized_content) in &all_files {
        let path_bytes = rel_path.as_bytes();
        let content_bytes = normalized_content.as_bytes();
        buf.extend_from_slice(&(path_bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(path_bytes);
        buf.extend_from_slice(&(content_bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(content_bytes);
    }
    buf
}

/// Loads, parses, cross-references, and validates the complete embedded knowledge base.
pub(crate) fn load_from_embedded(
    domain_files: &[(&str, &str)],
    profile_files: &[(&str, &str)],
    sources_toml: &str,
    attack_chains_toml: &str,
    expected_blake3: &str,
    expected_sha256: &str,
) -> Result<LoadedCorpus, KbError> {
    // 1. Verify embedded corpus cryptographic integrity against compile-time baked digests.
    let canonical = canonical_corpus_bytes(
        domain_files,
        profile_files,
        sources_toml,
        attack_chains_toml,
    );
    let computed_b3 = blake3_hex(&canonical);
    if computed_b3 != expected_blake3 {
        return Err(KbError::CorpusIntegrityMismatch {
            algorithm: "blake3",
            expected: expected_blake3.to_string(),
            actual: computed_b3,
        });
    }
    let computed_s256 = sha256_hex(&canonical);
    if computed_s256 != expected_sha256 {
        return Err(KbError::CorpusIntegrityMismatch {
            algorithm: "sha256",
            expected: expected_sha256.to_string(),
            actual: computed_s256,
        });
    }

    // 2. Parse and validate all primary bibliography sources.
    let parsed_sources = parse_sources(sources_toml)?;

    // 3. Parse and validate all 22 domain control files against core types & sources.
    let parsed_controls =
        parse_domains(domain_files, &parsed_sources.sources, &parsed_sources.index)?;

    // 4. Parse and validate all 10 built-in reference profiles.
    let parsed_profiles = parse_profiles(profile_files)?;

    // 5. Parse and validate all exploit chains against the compiled control index.
    let (attack_chains, attack_chain_index) =
        parse_attack_chains(attack_chains_toml, &parsed_controls.index)?;

    Ok(LoadedCorpus {
        controls: parsed_controls.controls,
        control_index: parsed_controls.index,
        control_meta: parsed_controls.meta,
        sources: parsed_sources.sources,
        source_index: parsed_sources.index,
        source_meta: parsed_sources.meta,
        profiles: parsed_profiles.profiles,
        profile_index: parsed_profiles.index,
        attack_chains,
        attack_chain_index,
    })
}

fn parse_sources(sources_toml: &str) -> Result<ParsedSources, KbError> {
    let raw_file: RawSourcesFile =
        toml::from_str(sources_toml).map_err(|e| KbError::TomlParse {
            file: String::from("sources.toml"),
            message: e.to_string(),
        })?;

    if raw_file.schema_version.trim() != "shearwall.sources/v1" {
        return Err(KbError::InvalidSchema {
            file: String::from("sources.toml"),
            context: String::from("schema_version"),
            message: format!(
                "expected 'shearwall.sources/v1', found '{}'",
                raw_file.schema_version
            ),
        });
    }

    let mut sources = Vec::with_capacity(raw_file.sources.len());
    let mut source_index = BTreeMap::new();
    let mut source_meta = BTreeMap::new();

    for raw in raw_file.sources {
        let id = raw.id.trim().to_string();
        if id.is_empty() {
            return Err(KbError::InvalidSchema {
                file: String::from("sources.toml"),
                context: String::from("source.id"),
                message: String::from("source id must not be empty"),
            });
        }
        if source_index.contains_key(&id) {
            return Err(KbError::DuplicateSourceId(id));
        }
        if raw.title.trim().is_empty() || raw.url.trim().is_empty() {
            return Err(KbError::InvalidSchema {
                file: String::from("sources.toml"),
                context: id,
                message: String::from("source title and url must not be empty"),
            });
        }
        if raw.tiers.is_empty() {
            return Err(KbError::InvalidSchema {
                file: String::from("sources.toml"),
                context: id,
                message: String::from("source must specify at least one compute tier"),
            });
        }

        let mut tiers = Vec::with_capacity(raw.tiers.len());
        for t in &raw.tiers {
            tiers.push(ComputeTier::from_slug(t)?);
        }

        let kind = map_source_kind(&raw.kind, &id, &raw.venue)?;
        let cve = extract_first_cve(&raw.title).or_else(|| extract_first_cve(&raw.summary));

        let source_ref = SourceRef {
            id: id.clone(),
            kind,
            title: raw.title.trim().to_string(),
            authors_or_org: non_empty_opt(&raw.authors),
            year: Some(raw.year),
            url: non_empty_opt(&raw.url),
            cve,
        };
        let meta = SourceMetadata {
            id: id.clone(),
            raw_kind: raw.kind.trim().to_ascii_lowercase(),
            venue: raw.venue.trim().to_string(),
            summary: raw.summary.trim().to_string(),
            tiers,
        };

        let idx = sources.len();
        sources.push(source_ref);
        source_index.insert(id.clone(), idx);
        source_meta.insert(id, meta);
    }

    Ok(ParsedSources {
        sources,
        index: source_index,
        meta: source_meta,
    })
}

fn parse_domains(
    domain_files: &[(&str, &str)],
    sources: &[SourceRef],
    source_index: &BTreeMap<String, usize>,
) -> Result<ParsedControls, KbError> {
    let mut controls = Vec::new();
    let mut control_index: BTreeMap<String, usize> = BTreeMap::new();
    let mut control_meta: BTreeMap<String, ControlMetadata> = BTreeMap::new();
    let mut compensating_refs: Vec<(String, String)> = Vec::new();

    for &(rel_path, content) in domain_files {
        let raw_file: RawDomainFile = toml::from_str(content).map_err(|e| KbError::TomlParse {
            file: rel_path.to_string(),
            message: e.to_string(),
        })?;
        let file_domain = ControlDomain::from_slug(&raw_file.domain)?;

        for raw in raw_file.controls {
            let id = raw.id.trim().to_string();
            if id.is_empty() {
                return Err(KbError::InvalidSchema {
                    file: rel_path.to_string(),
                    context: String::from("control.id"),
                    message: String::from("control id must not be empty"),
                });
            }
            if control_index.contains_key(&id) {
                return Err(KbError::DuplicateControlId(id));
            }

            let domain = ControlDomain::from_slug(&raw.domain)?;
            if domain != file_domain {
                return Err(KbError::InvalidSchema {
                    file: rel_path.to_string(),
                    context: id,
                    message: format!(
                        "control domain '{}' does not match file domain '{}'",
                        raw.domain, raw_file.domain
                    ),
                });
            }

            if raw.tiers.is_empty() {
                return Err(KbError::InvalidSchema {
                    file: rel_path.to_string(),
                    context: id,
                    message: String::from("control must declare at least one compute tier"),
                });
            }
            let mut compute_tiers = Vec::with_capacity(raw.tiers.len());
            for tier_slug in &raw.tiers {
                let tier = ComputeTier::from_slug(tier_slug)?;
                if !compute_tiers.contains(&tier) {
                    compute_tiers.push(tier);
                }
            }

            let min_profile = HardeningProfile::from_slug(&raw.profile)?;
            let severity = Severity::from_slug(&raw.severity)?;
            let blast_radius = BlastRadius::from_slug(&raw.blast_radius)?;
            let effort_score = parse_effort_score(&raw.effort, rel_path, &id)?;
            let reversible = !raw.blast_radius.trim().eq_ignore_ascii_case("irreversible");
            let quorum_gate = if raw.requires_quorum || !reversible {
                HumanQuorumGate::RequiresHumanQuorum
            } else if raw.anti_lockout {
                HumanQuorumGate::OperatorCanary
            } else {
                HumanQuorumGate::None
            };
            let phase = derive_execution_phase(&id, domain, raw.anti_lockout, &raw.probe_key);
            let reboot_required = infer_reboot_required(
                domain,
                &raw.artifact_kind,
                &raw.remediation_summary,
                &raw.rollback_cmd,
            );

            let mut workloads_required = Vec::with_capacity(raw.workloads_required.len());
            for w in &raw.workloads_required {
                workloads_required.push(WorkloadTag::from_slug(w)?);
            }
            let mut workloads_excluded = Vec::with_capacity(raw.workloads_excluded.len());
            for w in &raw.workloads_excluded {
                workloads_excluded.push(WorkloadTag::from_slug(w)?);
            }

            let applicability = build_applicability_predicate(
                domain,
                &raw.probe_key,
                &workloads_required,
                &workloads_excluded,
            );

            // Resolve 100% of source_refs against sources.toml.
            if raw.source_refs.is_empty() {
                return Err(KbError::InvalidSchema {
                    file: rel_path.to_string(),
                    context: id,
                    message: String::from("control must cite at least one primary source"),
                });
            }
            let mut resolved_sources = Vec::with_capacity(raw.source_refs.len());
            for src_id in &raw.source_refs {
                let Some(&src_idx) = source_index.get(src_id.as_str()) else {
                    return Err(KbError::UnknownSourceRef {
                        control_id: id,
                        source_id: src_id.clone(),
                    });
                };
                if let Some(src_ref) = sources.get(src_idx) {
                    resolved_sources.push(src_ref.clone());
                }
            }

            // Parse regulatory clause mappings and extract ATT&CK / D3FEND / KEV metadata.
            if raw.regulations.is_empty() {
                return Err(KbError::InvalidSchema {
                    file: rel_path.to_string(),
                    context: id,
                    message: String::from("control must include at least one regulatory mapping"),
                });
            }
            let mut regulations = Vec::with_capacity(raw.regulations.len());
            let mut attack_tactics: Vec<String> = Vec::new();
            let mut d3fend_categories: Vec<String> = Vec::new();
            let mut kev_priority = false;

            for reg in &raw.regulations {
                let regulation = RegulationId::from_slug(&reg.id)?;
                let level = parse_requirement_level(&reg.level, rel_path, &id)?;
                let clause = reg.clause.trim().to_string();
                if clause.is_empty() {
                    return Err(KbError::InvalidSchema {
                        file: rel_path.to_string(),
                        context: id,
                        message: format!("empty clause for regulation '{}'", reg.id),
                    });
                }

                match regulation {
                    RegulationId::MitreAttack => {
                        if !attack_tactics.contains(&clause) {
                            attack_tactics.push(clause.clone());
                        }
                    }
                    RegulationId::MitreD3fend => {
                        if !d3fend_categories.contains(&clause) {
                            d3fend_categories.push(clause.clone());
                        }
                    }
                    RegulationId::CisaKev => {
                        kev_priority = true;
                    }
                    _ => {}
                }

                regulations.push(RegulatoryRef {
                    regulation,
                    clause,
                    clause_title: None,
                    level,
                });
            }

            // Build declarative conflict rules.
            let mut conflicts = Vec::with_capacity(raw.conflicts.len());
            for (cf_idx, cf) in raw.conflicts.into_iter().enumerate() {
                let workload = WorkloadTag::from_slug(&cf.when_workload)?;
                for comp_id in &cf.compensating_controls {
                    compensating_refs.push((id.clone(), comp_id.clone()));
                }
                let action = build_conflict_action(
                    &cf.action,
                    cf.adapted_value,
                    cf.rationale,
                    cf.compensating_controls,
                    rel_path,
                    &id,
                )?;
                conflicts.push(ConflictRule {
                    id: format!(
                        "{}-{}-{}",
                        id.to_ascii_lowercase(),
                        workload.slug(),
                        cf_idx + 1
                    ),
                    when: FootprintPredicate::HasWorkload { workload },
                    trigger_description: format!("workload.has({})", workload.slug()),
                    action,
                });
            }

            let probe = build_probe_predicate(
                &raw.probe_key,
                &raw.probe_op,
                &raw.probe_expected,
                rel_path,
                &id,
            )?;

            let expected_state = format!(
                "{} {} {} ({})",
                raw.probe_key.trim(),
                probe_op_symbol(&raw.probe_op),
                raw.probe_expected.trim(),
                raw.remediation_summary.trim()
            );

            // Validate artifact_kind against exhaustive typed ArtifactFormat enum (P1-8).
            let _validated_artifact_fmt =
                ArtifactFormat::from_slug(&raw.artifact_kind).map_err(|e| {
                    KbError::InvalidSchema {
                        file: rel_path.to_string(),
                        context: id.clone(),
                        message: e.to_string(),
                    }
                })?;

            let remediation = RemediationArtifact {
                target_format: raw.artifact_kind.trim().to_string(),
                snippet: raw.artifact_snippet.clone(),
                rollback_hint: raw.rollback_cmd.trim().to_string(),
            };

            let meta = ControlMetadata {
                id: id.clone(),
                source_file: rel_path.to_string(),
                rationale: raw.rationale.trim().to_string(),
                attack_primitive: raw.attack_primitive.trim().to_string(),
                remediation_summary: raw.remediation_summary.trim().to_string(),
                artifact_kind: raw.artifact_kind.trim().to_string(),
                artifact_snippet: raw.artifact_snippet,
                verify_cmd: raw.verify_cmd.trim().to_string(),
                rollback_cmd: raw.rollback_cmd.trim().to_string(),
                probe_key: raw.probe_key.trim().to_string(),
                probe_op: raw.probe_op.trim().to_ascii_lowercase(),
                probe_expected: raw.probe_expected.trim().to_string(),
                workloads_required,
                workloads_excluded,
                anti_lockout: raw.anti_lockout,
                requires_quorum: raw.requires_quorum,
                source_refs: raw.source_refs,
            };

            let control = Control {
                id: id.clone(),
                title: raw.title.trim().to_string(),
                summary: raw.rationale.trim().to_string(),
                domain,
                compute_tiers,
                min_profile,
                severity,
                blast_radius,
                phase,
                reversible,
                reboot_required,
                quorum_gate,
                effort_score,
                depends_on: raw.depends_on,
                applicability,
                conflicts,
                regulations,
                sources: resolved_sources,
                attack_tactics,
                d3fend_categories,
                kev_priority,
                probe,
                expected_state,
                remediations: vec![remediation],
                rollback_note: raw.rollback_cmd.trim().to_string(),
            };

            let idx = controls.len();
            controls.push(control);
            control_index.insert(id.clone(), idx);
            control_meta.insert(id, meta);
        }
    }

    // Validate 100% of depends_on exist and are acyclic via Kahn topological sort.
    for ctrl in &controls {
        for dep in &ctrl.depends_on {
            if !control_index.contains_key(dep.as_str()) {
                return Err(KbError::UnknownDependency {
                    control_id: ctrl.id.clone(),
                    depends_on: dep.clone(),
                });
            }
            if dep == &ctrl.id {
                return Err(KbError::DependencyCycle {
                    nodes: vec![ctrl.id.clone()],
                });
            }
        }
    }

    // Validate 100% of compensating_controls exist.
    for (ctrl_id, comp_id) in compensating_refs {
        if !control_index.contains_key(comp_id.as_str()) {
            return Err(KbError::UnknownCompensatingControl {
                control_id: ctrl_id,
                compensating_id: comp_id,
            });
        }
    }

    verify_dag_acyclic(&controls)?;

    Ok(ParsedControls {
        controls,
        index: control_index,
        meta: control_meta,
    })
}

fn parse_profiles(profile_files: &[(&str, &str)]) -> Result<ParsedProfiles, KbError> {
    let mut profiles = Vec::with_capacity(profile_files.len());
    let mut profile_index = BTreeMap::new();

    for &(rel_path, content) in profile_files {
        let raw: RawProfile = toml::from_str(content).map_err(|e| KbError::TomlParse {
            file: rel_path.to_string(),
            message: e.to_string(),
        })?;
        let id = raw.id.trim().to_string();
        if id.is_empty() {
            return Err(KbError::InvalidSchema {
                file: rel_path.to_string(),
                context: String::from("profile.id"),
                message: String::from("profile id must not be empty"),
            });
        }
        if profile_index.contains_key(&id) {
            return Err(KbError::DuplicateProfileId(id));
        }

        let tier = ComputeTier::from_slug(&raw.tier)?;
        let profile = HardeningProfile::from_slug(&raw.profile)?;
        let os = OsKind::from_slug(&raw.os);
        if os == OsKind::Unknown {
            return Err(KbError::InvalidSchema {
                file: rel_path.to_string(),
                context: id,
                message: format!("unknown os slug '{}'", raw.os),
            });
        }
        let arch = Architecture::from_slug(&raw.arch);
        if arch == Architecture::Unknown {
            return Err(KbError::InvalidSchema {
                file: rel_path.to_string(),
                context: id,
                message: format!("unknown arch slug '{}'", raw.arch),
            });
        }

        let mut workloads = BTreeSet::new();
        for w in &raw.workloads {
            workloads.insert(WorkloadTag::from_slug(w)?);
        }

        let mut regulations = Vec::with_capacity(raw.regulations.len());
        for r in &raw.regulations {
            let parsed = RegulationId::from_slug(r)?;
            if !regulations.contains(&parsed) {
                regulations.push(parsed);
            }
        }

        let built = BuiltinProfile {
            id: id.clone(),
            title: raw.title.trim().to_string(),
            tier,
            profile,
            description: raw.description.trim().to_string(),
            os,
            arch,
            mcu_family: raw.mcu_family,
            flash_kib: raw.flash_kib,
            sram_kib: raw.sram_kib,
            max_isr_latency_us: raw.max_isr_latency_us,
            workloads,
            regulations,
            sample_facts: raw.sample_facts,
        };

        let idx = profiles.len();
        profiles.push(built);
        profile_index.insert(id, idx);
    }

    Ok(ParsedProfiles {
        profiles,
        index: profile_index,
    })
}

fn verify_dag_acyclic(controls: &[Control]) -> Result<(), KbError> {
    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for ctrl in controls {
        in_degree.insert(ctrl.id.as_str(), 0);
        dependents.insert(ctrl.id.as_str(), Vec::new());
    }
    for ctrl in controls {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for dep in &ctrl.depends_on {
            if seen.insert(dep.as_str()) {
                if let Some(deg) = in_degree.get_mut(ctrl.id.as_str()) {
                    *deg += 1;
                }
                if let Some(list) = dependents.get_mut(dep.as_str()) {
                    list.push(ctrl.id.as_str());
                }
            }
        }
    }

    let mut ready: VecDeque<&str> = in_degree
        .iter()
        .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
        .collect();
    let mut visited = 0usize;

    while let Some(node) = ready.pop_front() {
        visited += 1;
        if let Some(next_nodes) = dependents.get(node) {
            for &next in next_nodes {
                if let Some(deg) = in_degree.get_mut(next) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.push_back(next);
                    }
                }
            }
        }
    }

    if visited != controls.len() {
        let nodes: Vec<String> = in_degree
            .into_iter()
            .filter_map(|(id, deg)| (deg > 0).then_some(id.to_string()))
            .collect();
        return Err(KbError::DependencyCycle { nodes });
    }
    Ok(())
}

/// Converts a raw string fact value into a deterministic typed [`ObservedValue`].
#[must_use]
pub(crate) fn parse_observed_value(raw: &str) -> ObservedValue {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("true") {
        ObservedValue::Bool(true)
    } else if trimmed.eq_ignore_ascii_case("false") {
        ObservedValue::Bool(false)
    } else if let Ok(v) = trimmed.parse::<i64>() {
        ObservedValue::Int(v)
    } else {
        ObservedValue::Text(trimmed.to_string())
    }
}

fn build_probe_predicate(
    key: &str,
    op: &str,
    expected: &str,
    file: &str,
    control_id: &str,
) -> Result<ProbePredicate, KbError> {
    let key = key.trim().to_string();
    let expected_trimmed = expected.trim();
    if key.is_empty() {
        return Err(KbError::InvalidSchema {
            file: file.to_string(),
            context: control_id.to_string(),
            message: String::from("probe_key must not be empty"),
        });
    }

    match op.trim().to_ascii_lowercase().as_str() {
        "eq" => Ok(ProbePredicate::Eq {
            key,
            value: parse_observed_value(expected_trimmed),
        }),
        "ne" => Ok(ProbePredicate::Ne {
            key,
            value: parse_observed_value(expected_trimmed),
        }),
        "gte" => build_gte_predicate(key, expected_trimmed, file, control_id),
        "lte" => build_lte_predicate(key, expected_trimmed, file, control_id),
        "contains" => Ok(ProbePredicate::Contains {
            key,
            needle: expected_trimmed.to_string(),
        }),
        "not_contains" => Ok(ProbePredicate::NotContains {
            key,
            needle: expected_trimmed.to_string(),
        }),
        "in_set" => {
            let values: Vec<String> = expected_trimmed
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if values.is_empty() {
                return Err(KbError::InvalidSchema {
                    file: file.to_string(),
                    context: control_id.to_string(),
                    message: String::from("in_set probe_expected must list at least one value"),
                });
            }
            Ok(ProbePredicate::InSet { key, values })
        }
        "bitmask_all" => {
            let stripped = expected_trimmed
                .strip_prefix("0x")
                .or_else(|| expected_trimmed.strip_prefix("0X"));
            let mask = match stripped {
                Some(hex_str) => u64::from_str_radix(hex_str, 16),
                None => expected_trimmed.parse::<u64>(),
            }
            .map_err(|_| KbError::InvalidSchema {
                file: file.to_string(),
                context: control_id.to_string(),
                message: format!("invalid bitmask_all value '{expected_trimmed}'"),
            })?;
            Ok(ProbePredicate::BitmaskAll { key, mask })
        }
        "exists" => Ok(ProbePredicate::Exists { key }),
        "absent" => Ok(ProbePredicate::Absent { key }),
        "manual" | "manual_verify" => Ok(ProbePredicate::ManualVerify {
            instruction: expected_trimmed.to_string(),
        }),
        other => Err(KbError::InvalidSchema {
            file: file.to_string(),
            context: control_id.to_string(),
            message: format!("unsupported probe_op '{other}'"),
        }),
    }
}

fn build_gte_predicate(
    key: String,
    expected: &str,
    file: &str,
    control_id: &str,
) -> Result<ProbePredicate, KbError> {
    if let Ok(value) = expected.parse::<i64>() {
        return Ok(ProbePredicate::Gte { key, value });
    }
    if let Some((major, minor, patch)) = parse_semver_triple(expected) {
        return Ok(ProbePredicate::SemverGte {
            key,
            major,
            minor,
            patch,
        });
    }
    Err(KbError::InvalidSchema {
        file: file.to_string(),
        context: control_id.to_string(),
        message: format!("invalid gte threshold '{expected}'"),
    })
}

fn build_lte_predicate(
    key: String,
    expected: &str,
    file: &str,
    control_id: &str,
) -> Result<ProbePredicate, KbError> {
    if let Ok(value) = expected.parse::<i64>() {
        return Ok(ProbePredicate::Lte { key, value });
    }
    // Support 1-decimal fixed-point ceilings such as systemd-analyze exposure score "2.0".
    if let Some((whole_str, frac_str)) = expected.split_once('.') {
        if frac_str.len() == 1 {
            if let (Ok(whole), Ok(frac)) = (whole_str.parse::<u32>(), frac_str.parse::<u32>()) {
                let tenths_max = whole.saturating_mul(10).saturating_add(frac);
                if tenths_max <= 100 {
                    let mut values = Vec::with_capacity((tenths_max as usize) + 1);
                    for t in 0..=tenths_max {
                        values.push(format!("{}.{}", t / 10, t % 10));
                    }
                    return Ok(ProbePredicate::Any {
                        predicates: vec![
                            ProbePredicate::Lte {
                                key: key.clone(),
                                value: i64::from(whole),
                            },
                            ProbePredicate::InSet { key, values },
                        ],
                    });
                }
            }
        }
    }
    Err(KbError::InvalidSchema {
        file: file.to_string(),
        context: control_id.to_string(),
        message: format!("invalid lte threshold '{expected}'"),
    })
}

fn parse_semver_triple(raw: &str) -> Option<(u32, u32, u32)> {
    let mut parts = raw.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn probe_op_symbol(op: &str) -> &'static str {
    match op.trim().to_ascii_lowercase().as_str() {
        "eq" => "==",
        "ne" => "!=",
        "gte" => ">=",
        "lte" => "<=",
        "contains" => "contains",
        "not_contains" => "excludes",
        "in_set" => "in",
        "bitmask_all" => "mask&",
        "exists" => "exists",
        "absent" => "absent",
        _ => "matches",
    }
}

fn build_applicability_predicate(
    domain: ControlDomain,
    probe_key: &str,
    workloads_required: &[WorkloadTag],
    workloads_excluded: &[WorkloadTag],
) -> FootprintPredicate {
    let mut clauses: Vec<FootprintPredicate> = Vec::new();

    if let Some(os_pred) = infer_os_applicability(domain, probe_key) {
        clauses.push(os_pred);
    }

    for &wl in workloads_required {
        clauses.push(FootprintPredicate::HasWorkload { workload: wl });
    }
    for &wl in workloads_excluded {
        clauses.push(FootprintPredicate::MissingWorkload { workload: wl });
    }

    match clauses.len() {
        0 => FootprintPredicate::Always,
        1 => clauses
            .into_iter()
            .next()
            .unwrap_or(FootprintPredicate::Always),
        _ => FootprintPredicate::All {
            predicates: clauses,
        },
    }
}

fn infer_os_applicability(domain: ControlDomain, probe_key: &str) -> Option<FootprintPredicate> {
    if probe_key.starts_with("windows.") {
        return Some(FootprintPredicate::OsIn {
            os_list: vec![OsKind::Windows],
        });
    }
    if probe_key.starts_with("macos.") {
        return Some(FootprintPredicate::OsIn {
            os_list: vec![OsKind::MacOs],
        });
    }
    if probe_key.starts_with("freebsd.") {
        return Some(FootprintPredicate::OsIn {
            os_list: vec![OsKind::FreeBsd],
        });
    }
    if probe_key.starts_with("linux_desktop.") {
        return Some(FootprintPredicate::OsIn {
            os_list: vec![OsKind::Linux],
        });
    }

    let linux_only = matches!(
        domain,
        ControlDomain::LinuxKernelKspp
            | ControlDomain::MacLsmSandboxing
            | ControlDomain::FilesystemMounts
    ) || probe_key.starts_with("sysctl.")
        || probe_key.starts_with("pam.")
        || probe_key.starts_with("auditd.")
        || probe_key.starts_with("firewall.nftables_")
        || probe_key.starts_with("uboot.")
        || probe_key.starts_with("embedded.")
        || probe_key.starts_with("ota.")
        || probe_key.starts_with("kernel.config.")
        || matches!(
            probe_key,
            "boot.grub_password_set"
                | "auth.polkit_dbus_restricted"
                | "auth.su_wheel_and_nologin"
                | "sudo.hardened_defaults"
        );

    if linux_only {
        Some(FootprintPredicate::OsIn {
            os_list: vec![OsKind::Linux],
        })
    } else {
        None
    }
}

fn build_conflict_action(
    raw_action: &str,
    adapted_value: String,
    rationale: String,
    compensating_controls: Vec<String>,
    file: &str,
    control_id: &str,
) -> Result<ConflictAction, KbError> {
    let action_norm = raw_action.trim().to_ascii_lowercase();
    match action_norm.as_str() {
        "adapt" => Ok(ConflictAction::Adapt {
            adapted_target: adapted_value.trim().to_string(),
            technical_rationale: rationale.trim().to_string(),
            compensating_controls,
            residual_risk: ResidualRisk::Low,
        }),
        "downgrade_to_audit" => Ok(ConflictAction::DowngradeToAudit {
            technical_rationale: rationale.trim().to_string(),
            compensating_controls,
            residual_risk: ResidualRisk::Low,
        }),
        "skip_with_compensation" | "skip_with_justification" => {
            let adapted_trimmed = adapted_value.trim();
            let technical_rationale = if adapted_trimmed.is_empty() {
                rationale.trim().to_string()
            } else {
                format!("{} (fallback mode: {adapted_trimmed})", rationale.trim())
            };
            Ok(ConflictAction::SkipWithJustification {
                technical_rationale,
                compensating_controls,
                residual_risk: ResidualRisk::Medium,
            })
        }
        "gate_behind_quorum" => Ok(ConflictAction::GateBehindQuorum {
            gate: HumanQuorumGate::RequiresHumanQuorum,
            technical_rationale: rationale.trim().to_string(),
            compensating_controls,
            residual_risk: ResidualRisk::Medium,
        }),
        other => Err(KbError::InvalidSchema {
            file: file.to_string(),
            context: control_id.to_string(),
            message: format!("unsupported conflict action '{other}'"),
        }),
    }
}

fn parse_effort_score(raw: &str, file: &str, control_id: &str) -> Result<u8, KbError> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "trivial" => Ok(10),
        "low" => Ok(25),
        "medium" | "moderate" => Ok(50),
        "high" => Ok(80),
        other => other
            .parse::<u8>()
            .map(|v| v.clamp(1, 100))
            .map_err(|_| KbError::InvalidSchema {
                file: file.to_string(),
                context: control_id.to_string(),
                message: format!("invalid effort level '{raw}'"),
            }),
    }
}

fn parse_requirement_level(
    raw: &str,
    file: &str,
    control_id: &str,
) -> Result<RegulatoryRequirementLevel, KbError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mandatory" | "required" => Ok(RegulatoryRequirementLevel::Mandatory),
        "recommended" => Ok(RegulatoryRequirementLevel::Recommended),
        "conditional" => Ok(RegulatoryRequirementLevel::Conditional),
        "informative" => Ok(RegulatoryRequirementLevel::Informative),
        other => Err(KbError::InvalidSchema {
            file: file.to_string(),
            context: control_id.to_string(),
            message: format!("invalid regulatory requirement level '{other}'"),
        }),
    }
}

fn derive_execution_phase(
    id: &str,
    domain: ControlDomain,
    anti_lockout: bool,
    probe_key: &str,
) -> ExecutionPhase {
    if id == "SW-AUTH-001" || probe_key == "ssh.anti_lockout_canary_verified" {
        return ExecutionPhase::PreFlightSafety;
    }
    if probe_key.starts_with("auditd.") || probe_key == "hpc.worm_insider_telemetry_active" {
        return ExecutionPhase::AuditAndVerification;
    }
    match domain {
        ControlDomain::McuHardwareRoot | ControlDomain::BootUefiTpm => {
            ExecutionPhase::HardwareRootAndBoot
        }
        ControlDomain::EmbeddedLinuxEdge => {
            if probe_key.starts_with("uboot.") || probe_key.starts_with("fs.root_") {
                ExecutionPhase::HardwareRootAndBoot
            } else if anti_lockout {
                ExecutionPhase::NetworkAndFirewall
            } else {
                ExecutionPhase::RuntimeAndWorkload
            }
        }
        ControlDomain::LinuxKernelKspp => ExecutionPhase::KernelAndMemory,
        ControlDomain::FilesystemMounts => ExecutionPhase::FilesystemAndMounts,
        ControlDomain::IdentityPamSsh => ExecutionPhase::IdentityAndAuth,
        ControlDomain::MacLsmSandboxing => ExecutionPhase::MacAndSandboxing,
        ControlDomain::NetworkFirewallTls | ControlDomain::McuRtosWifiWeb => {
            ExecutionPhase::NetworkAndFirewall
        }
        ControlDomain::ContainersOci
        | ControlDomain::Kubernetes
        | ControlDomain::CloudIamImds
        | ControlDomain::DatabasesWebProxies
        | ControlDomain::MacOsWindowsBsd
        | ControlDomain::SupplyChainCompiler
        | ControlDomain::AiAgentLlmMcp
        | ControlDomain::MobileEndpoints
        | ControlDomain::CicdSlsaSupplyChain
        | ControlDomain::WasmWasiDatastores => ExecutionPhase::RuntimeAndWorkload,
        ControlDomain::InfraBgpDnsEmailPki => ExecutionPhase::NetworkAndFirewall,
        ControlDomain::FrontierBmcCcHw | ControlDomain::FrontierGpuFabricVault => {
            ExecutionPhase::FabricAndCluster
        }
    }
}

fn parse_attack_chains(
    attack_chains_toml: &str,
    control_index: &BTreeMap<String, usize>,
) -> Result<(Vec<AttackChainSpec>, BTreeMap<String, usize>), KbError> {
    let raw_file: RawAttackChainsFile =
        toml::from_str(attack_chains_toml).map_err(|e| KbError::TomlParse {
            file: String::from("attack_chains.toml"),
            message: e.to_string(),
        })?;

    if raw_file.schema_version.trim() != "shearwall.attack-chains/v1" {
        return Err(KbError::InvalidSchema {
            file: String::from("attack_chains.toml"),
            context: String::from("schema_version"),
            message: format!(
                "expected 'shearwall.attack-chains/v1', found '{}'",
                raw_file.schema_version
            ),
        });
    }

    let mut chains = Vec::with_capacity(raw_file.chains.len());
    let mut index = BTreeMap::new();

    for raw in raw_file.chains {
        let id = raw.id.trim().to_string();
        if id.is_empty() || index.contains_key(&id) {
            return Err(KbError::InvalidSchema {
                file: String::from("attack_chains.toml"),
                context: id,
                message: String::from("attack chain id must be non-empty and unique"),
            });
        }
        let mut applicable_tiers = Vec::with_capacity(raw.applicable_tiers.len());
        for t in &raw.applicable_tiers {
            applicable_tiers.push(ComputeTier::from_slug(t)?);
        }
        let severity = Severity::from_slug(&raw.severity)?;

        let mut stages = Vec::with_capacity(raw.stages.len());
        for st in raw.stages {
            for cid in st.controls.iter().chain(st.cut_controls.iter()) {
                if !control_index.contains_key(cid.as_str()) {
                    return Err(KbError::InvalidSchema {
                        file: String::from("attack_chains.toml"),
                        context: id.clone(),
                        message: format!(
                            "stage '{}' references unknown control '{cid}'",
                            st.stage_id
                        ),
                    });
                }
            }
            let open_if = match st.condition_op.trim().to_ascii_lowercase().as_str() {
                "any_unmitigated" => StageCondition::AnyUnmitigated {
                    controls: st.controls,
                },
                "all_unmitigated" => StageCondition::AllUnmitigated {
                    controls: st.controls,
                },
                other => {
                    return Err(KbError::InvalidSchema {
                        file: String::from("attack_chains.toml"),
                        context: id.clone(),
                        message: format!("unsupported stage condition_op '{other}'"),
                    });
                }
            };
            stages.push(AttackStage {
                stage_id: st.stage_id,
                order: st.order,
                title: st.title,
                technique_id: st.technique_id,
                exploit_primitive: st.exploit_primitive,
                open_if,
                cut_controls: st.cut_controls,
            });
        }

        let pos = chains.len();
        chains.push(AttackChainSpec {
            id: id.clone(),
            name: raw.name,
            summary: raw.summary,
            applicable_tiers,
            severity,
            risk_bps: raw.risk_bps.clamp(100, 10_000),
            cisa_kev: raw.cisa_kev,
            cve_refs: raw.cve_refs,
            stages,
            terminal_impact: raw.terminal_impact,
        });
        index.insert(id, pos);
    }

    Ok((chains, index))
}

fn infer_reboot_required(
    domain: ControlDomain,
    artifact_kind: &str,
    remediation_summary: &str,
    rollback_cmd: &str,
) -> bool {
    let kind = artifact_kind.trim().to_ascii_lowercase();
    if matches!(
        kind.as_str(),
        "kernel_cmdline" | "grub" | "esp_sdkconfig" | "zephyr_prj_conf"
    ) {
        return true;
    }
    if matches!(
        domain,
        ControlDomain::McuHardwareRoot | ControlDomain::BootUefiTpm
    ) {
        return true;
    }
    let rem_lower = remediation_summary.to_ascii_lowercase();
    let rb_lower = rollback_cmd.to_ascii_lowercase();
    rem_lower.contains("reboot") || rb_lower.contains("reboot")
}

fn map_source_kind(raw_kind: &str, id: &str, venue: &str) -> Result<SourceKind, KbError> {
    let kind = raw_kind.trim().to_ascii_lowercase();
    let venue_lower = venue.to_ascii_lowercase();
    match kind.as_str() {
        "paper" => Ok(SourceKind::Paper),
        "cve" => Ok(SourceKind::Cve),
        "rfc" => Ok(SourceKind::Rfc),
        "advisory" => Ok(SourceKind::Advisory),
        "blog" | "writeup" | "book" => Ok(SourceKind::Writeup),
        "kernel_doc" => Ok(SourceKind::KernelDoc),
        "regulation" => Ok(SourceKind::Standard),
        "standard" => {
            if id.starts_with("SRC-RFC-") || venue.contains("RFC ") {
                Ok(SourceKind::Rfc)
            } else if venue_lower.contains("kernel.org")
                || venue_lower.contains("kernel documentation")
            {
                Ok(SourceKind::KernelDoc)
            } else {
                Ok(SourceKind::Standard)
            }
        }
        other => Err(KbError::InvalidSchema {
            file: String::from("sources.toml"),
            context: id.to_string(),
            message: format!("unsupported source kind '{other}'"),
        }),
    }
}

fn non_empty_opt(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Extracts the first `CVE-YYYY-NNNN+` token appearing in `text`, if any.
fn extract_first_cve(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 9 <= bytes.len() {
        if &bytes[i..i + 4] == b"CVE-" {
            let year_slice = &bytes[i + 4..i + 8];
            if year_slice.iter().all(u8::is_ascii_digit) && bytes.get(i + 8) == Some(&b'-') {
                let mut end = i + 9;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                if end - (i + 9) >= 4 {
                    if let Ok(cve_str) = std::str::from_utf8(&bytes[i..end]) {
                        return Some(cve_str.to_string());
                    }
                }
            }
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL_SOURCES: &str = r#"
schema_version = "shearwall.sources/v1"

[[sources]]
id = "SRC-TEST-1"
kind = "paper"
title = "Test Security Paper (CVE-2025-12345)"
authors = "Test Author"
year = 2025
venue = "USENIX Security 2025"
url = "https://example.org/paper"
summary = "Test source summary."
tiers = ["t2_workstation_server"]
"#;

    const MINIMAL_PROFILE: &str = r#"
id = "t2_test"
title = "Test Profile"
tier = "t2_workstation_server"
profile = "l1_baseline"
description = "Test profile."
os = "linux"
arch = "x86_64"
workloads = ["ssh_server"]
regulations = ["eu_cra"]

[sample_facts]
"test.flag" = "true"
"#;

    fn make_control(id: &str, deps: &str, src: &str, comp: &str) -> String {
        format!(
            r#"
[[controls]]
id = "{id}"
title = "Control {id}"
domain = "linux_kernel_kspp"
tiers = ["t2_workstation_server"]
profile = "l1_baseline"
severity = "high"
blast_radius = "low"
effort = "low"
requires_quorum = false
anti_lockout = false
depends_on = [{deps}]
workloads_required = []
workloads_excluded = []
probe_key = "sysctl.test.{id}"
probe_op = "eq"
probe_expected = "1"
rationale = "Rationale for {id}."
attack_primitive = "Attack class for {id}."
remediation_summary = "Remediation for {id}."
artifact_kind = "sysctl"
artifact_snippet = "test = 1"
verify_cmd = "sysctl -n test"
rollback_cmd = "sysctl -w test=0"
source_refs = ["{src}"]
{comp}
  [[controls.regulations]]
  id = "kspp"
  clause = "KSPP-1"
  level = "mandatory"
"#
        )
    }

    const MINIMAL_CHAINS: &str = r#"
schema_version = "shearwall.attack-chains/v1"

[[chains]]
id = "ATK-TEST-01"
name = "Test Chain"
summary = "Test chain"
applicable_tiers = ["t2_workstation_server"]
severity = "high"
risk_bps = 8000
cisa_kev = false
cve_refs = []
terminal_impact = "Test impact"

  [[chains.stages]]
  stage_id = "S1"
  order = 1
  title = "Stage 1"
  technique_id = "T1068"
  exploit_primitive = "Test exploit"
  condition_op = "all_unmitigated"
  controls = ["SW-TST-001"]
  cut_controls = ["SW-TST-001"]
"#;

    fn load_synthetic(domain_toml: &str, sources_toml: &str) -> Result<LoadedCorpus, KbError> {
        let domains = [("domains/test.toml", domain_toml)];
        let profiles = [("profiles/t2_test.toml", MINIMAL_PROFILE)];
        let canonical = canonical_corpus_bytes(&domains, &profiles, sources_toml, MINIMAL_CHAINS);
        let b3 = blake3_hex(&canonical);
        let s256 = sha256_hex(&canonical);
        load_from_embedded(
            &domains,
            &profiles,
            sources_toml,
            MINIMAL_CHAINS,
            &b3,
            &s256,
        )
    }

    #[test]
    fn rejects_corpus_digest_mismatch() {
        let domain_toml = format!(
            "domain = \"linux_kernel_kspp\"\n{}",
            make_control("SW-TST-001", "", "SRC-TEST-1", "")
        );
        let domains = [("domains/test.toml", domain_toml.as_str())];
        let profiles = [("profiles/t2_test.toml", MINIMAL_PROFILE)];
        let err = load_from_embedded(
            &domains,
            &profiles,
            MINIMAL_SOURCES,
            MINIMAL_CHAINS,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        assert!(matches!(
            err,
            Err(KbError::CorpusIntegrityMismatch {
                algorithm: "blake3",
                ..
            })
        ));
    }

    #[test]
    fn rejects_unknown_source_ref_and_missing_dependency() {
        let bad_src = format!(
            "domain = \"linux_kernel_kspp\"\n{}",
            make_control("SW-TST-001", "", "SRC-MISSING", "")
        );
        assert!(matches!(
            load_synthetic(&bad_src, MINIMAL_SOURCES),
            Err(KbError::UnknownSourceRef { .. })
        ));

        let bad_dep = format!(
            "domain = \"linux_kernel_kspp\"\n{}",
            make_control("SW-TST-001", "\"SW-TST-999\"", "SRC-TEST-1", "")
        );
        assert!(matches!(
            load_synthetic(&bad_dep, MINIMAL_SOURCES),
            Err(KbError::UnknownDependency { .. })
        ));
    }

    #[test]
    fn rejects_unknown_compensating_control_and_dependency_cycles() {
        let bad_comp_block = r#"
  [[controls.conflicts]]
  when_workload = "dev_workstation"
  action = "adapt"
  adapted_value = "dev_mode"
  rationale = "Test rationale."
  compensating_controls = ["SW-NO-SUCH-CTRL"]
"#;
        let bad_comp = format!(
            "domain = \"linux_kernel_kspp\"\n{}",
            make_control("SW-TST-001", "", "SRC-TEST-1", bad_comp_block)
        );
        assert!(matches!(
            load_synthetic(&bad_comp, MINIMAL_SOURCES),
            Err(KbError::UnknownCompensatingControl { .. })
        ));

        let cyclic = format!(
            "domain = \"linux_kernel_kspp\"\n{}\n{}",
            make_control("SW-CYC-001", "\"SW-CYC-002\"", "SRC-TEST-1", ""),
            make_control("SW-CYC-002", "\"SW-CYC-001\"", "SRC-TEST-1", "")
        );
        assert!(matches!(
            load_synthetic(&cyclic, MINIMAL_SOURCES),
            Err(KbError::DependencyCycle { .. })
        ));
    }

    #[test]
    fn rejects_duplicate_control_and_source_ids() {
        let dup_ctrl = format!(
            "domain = \"linux_kernel_kspp\"\n{}\n{}",
            make_control("SW-DUP-001", "", "SRC-TEST-1", ""),
            make_control("SW-DUP-001", "", "SRC-TEST-1", "")
        );
        assert!(matches!(
            load_synthetic(&dup_ctrl, MINIMAL_SOURCES),
            Err(KbError::DuplicateControlId(_))
        ));

        let dup_src = format!(
            "{MINIMAL_SOURCES}\n[[sources]]\nid = \"SRC-TEST-1\"\nkind = \"blog\"\ntitle = \"Dup\"\nauthors = \"A\"\nyear = 2025\nvenue = \"V\"\nurl = \"https://example.org\"\nsummary = \"S\"\ntiers = [\"t2_workstation_server\"]\n"
        );
        let ok_ctrl = format!(
            "domain = \"linux_kernel_kspp\"\n{}",
            make_control("SW-TST-001", "", "SRC-TEST-1", "")
        );
        assert!(matches!(
            load_synthetic(&ok_ctrl, &dup_src),
            Err(KbError::DuplicateSourceId(_))
        ));
    }

    #[test]
    fn extract_first_cve_parses_standard_ids() {
        assert_eq!(
            extract_first_cve("Advisory for CVE-2025-23266 and CVE-2024-0132"),
            Some(String::from("CVE-2025-23266"))
        );
        assert_eq!(extract_first_cve("No vulnerability ID here"), None);
    }
}
