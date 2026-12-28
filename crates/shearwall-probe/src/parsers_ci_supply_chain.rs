//! Pure-Rust parsers for CI/CD, SLSA L4 Supply Chain, SBOM/VEX/Sigstore/in-toto,
//! OCI/Container Runtimes, Kubernetes Control Plane, AI/Agent Host Governance, and
//! GPU / Confidential Computing (`TDX` / `SEV-SNP` / `NVIDIA CC` / `TEE-IO`) artifacts.

use std::collections::BTreeMap;

use serde_json::Value;
use shearwall_core::{ObservedFact, ObservedValue, SystemFootprint, TeeKind, WorkloadTag};

use crate::parsers::record_fact;
use crate::redaction::Redactor;

/// Returns `true` if `s` is an exact 40-character hexadecimal Git commit SHA.
fn is_sha40(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parses GitHub Actions workflow YAML files (`.github/workflows/*.yml` / `*.yaml`).
pub fn parse_github_actions_workflow(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::CiBuildRunner);
    let lower = content.to_ascii_lowercase();

    // 1. Check 100% 40-char SHA pinning for all third-party `uses:` references.
    let mut total_uses = 0usize;
    let mut pinned_uses = 0usize;
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or(raw).trim();
        let rest = line
            .strip_prefix("- uses:")
            .or_else(|| line.strip_prefix("uses:"));
        let Some(val) = rest else {
            continue;
        };
        let target = val.trim().trim_matches('"').trim_matches('\'');
        // Local relative actions (`./...`) and docker digests don't need git SHA pins.
        if target.starts_with("./") || target.starts_with(".\\") || target.is_empty() {
            continue;
        }
        total_uses += 1;
        if let Some((_, rev)) = target.rsplit_once('@') {
            if is_sha40(rev) || rev.starts_with("sha256:") {
                pinned_uses += 1;
            }
        }
    }
    if total_uses > 0 {
        let already_failed = facts
            .get("ci.actions_sha40_pinned")
            .is_some_and(|f| f.value.display_value() != "100_percent");
        let status = if pinned_uses == total_uses && !already_failed {
            "100_percent"
        } else {
            "unpinned_mutable_refs"
        };
        record_fact(
            facts,
            redactor,
            "ci.actions_sha40_pinned",
            source,
            ObservedValue::Text(String::from(status)),
        );
    }

    // 2. Least-privilege permissions + persist-credentials: false / OIDC.
    let has_permissions = lower.contains("permissions:");
    let has_write_all =
        lower.contains("permissions: write-all") || lower.contains("permissions:\n  write-all");
    let has_persist_false = lower.contains("persist-credentials: false");
    let has_oidc_or_ro = lower.contains("contents: read")
        || lower.contains("permissions: {}")
        || lower.contains("id-token: write");
    let least_priv = has_permissions && !has_write_all && (has_persist_false || has_oidc_or_ro);
    record_fact(
        facts,
        redactor,
        "ci.least_priv_oidc_egress",
        source,
        ObservedValue::Text(if least_priv {
            String::from("enforced")
        } else {
            String::from("overprivileged_or_missing")
        }),
    );

    // 3. Pwn-request prevention (`pull_request_target` with untrusted PR head checkout).
    let has_prt = lower.contains("pull_request_target");
    let checks_out_pr_head = lower.contains("github.event.pull_request.head.sha")
        || lower.contains("github.event.pull_request.head.ref");
    let prt_safe = !(has_prt && checks_out_pr_head);
    record_fact(
        facts,
        redactor,
        "cicd.no_pr_target_untrusted_checkout",
        source,
        ObservedValue::Text(if prt_safe {
            String::from("enforced")
        } else {
            String::from("vulnerable_pwn_request")
        }),
    );

    // 4. Ephemeral JIT runners (GitHub-hosted ubuntu-latest or explicit ephemeral/jit tag).
    let has_self_hosted = lower.contains("self-hosted");
    let has_ephemeral = lower.contains("ephemeral") || lower.contains("jit");
    let jit_ok = !has_self_hosted || has_ephemeral;
    record_fact(
        facts,
        redactor,
        "cicd.ephemeral_jit_runners",
        source,
        ObservedValue::Text(if jit_ok {
            String::from("enforced")
        } else {
            String::from("persistent_self_hosted")
        }),
    );

    // 5. Build egress firewall (step-security/harden-runner or explicit egress policy).
    if lower.contains("harden-runner")
        || lower.contains("egress-policy: block")
        || lower.contains("egress-policy: audit")
        || lower.contains("allowed-endpoints:")
    {
        let blocked =
            lower.contains("egress-policy: block") || lower.contains("allowed-endpoints:");
        record_fact(
            facts,
            redactor,
            "cicd.build_egress_firewall",
            source,
            ObservedValue::Text(if blocked {
                String::from("enforced")
            } else {
                String::from("audit_only")
            }),
        );
    }

    // 6. OIDC short-lived federation & secret scanning.
    if lower.contains("id-token: write") || lower.contains("aws-actions/configure-aws-credentials")
    {
        let no_long_lived = !lower.contains("aws_secret_access_key");
        record_fact(
            facts,
            redactor,
            "cicd.secret_push_protection_oidc",
            source,
            ObservedValue::Text(if no_long_lived {
                String::from("enforced")
            } else {
                String::from("static_secrets_detected")
            }),
        );
    }

    // 7. SLSA L3/L4 hermetic provenance & dual-builder verification hints.
    if lower.contains("slsa-framework/slsa-github-generator")
        || lower.contains("actions/attest-build-provenance")
        || lower.contains("slsa_level: 4")
    {
        let slsa_lvl = if lower.contains("hermetic") && lower.contains("two-party") {
            4i64
        } else {
            3i64
        };
        record_fact(
            facts,
            redactor,
            "supply_chain.slsa_level",
            source,
            ObservedValue::Int(slsa_lvl),
        );
        if slsa_lvl >= 4 {
            record_fact(
                facts,
                redactor,
                "cicd.slsa_l4_hermetic_two_party",
                source,
                ObservedValue::Text(String::from("enforced")),
            );
        }
    }
}

/// Parses `.gitlab-ci.yml` for `CI_JOB_TOKEN` scoping, protected variables, and ephemeral runners.
pub fn parse_gitlab_ci(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::GitLabCi);
    footprint.workloads.insert(WorkloadTag::CiBuildRunner);
    let lower = content.to_ascii_lowercase();

    let job_token_scoped = lower.contains("ci_job_token_allowlist")
        || lower.contains("id_tokens:")
        || (lower.contains("protected: true") && lower.contains("masked: true"));
    record_fact(
        facts,
        redactor,
        "cicd.gitlab_job_token_protected_vars",
        source,
        ObservedValue::Text(if job_token_scoped {
            String::from("enforced")
        } else {
            String::from("permissive")
        }),
    );

    if lower.contains("ephemeral")
        || lower.contains("kubernetes")
        || lower.contains("docker-autoscaler")
    {
        record_fact(
            facts,
            redactor,
            "cicd.ephemeral_jit_runners",
            source,
            ObservedValue::Text(String::from("enforced")),
        );
    }
    if lower.contains("egress_policy: block") || lower.contains("network_policy") {
        record_fact(
            facts,
            redactor,
            "cicd.build_egress_firewall",
            source,
            ObservedValue::Text(String::from("enforced")),
        );
    }
}

/// Parses SBOM (`*.cdx.json`, `*.spdx.json`), OpenVEX (`*.openvex.json`), Sigstore bundles
/// (`*.sigstore.json`), in-toto DSSE attestations (`*.intoto.jsonl`), and lockfiles.
pub fn parse_supply_chain_artifact(
    source: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let lower_name = file_name.to_ascii_lowercase();
    let lower = content.to_ascii_lowercase();

    // Lockfiles
    if matches!(
        lower_name.as_str(),
        "cargo.lock" | "package-lock.json" | "go.sum" | "poetry.lock" | "uv.lock"
    ) {
        record_fact(
            facts,
            redactor,
            "supply_chain.lockfile_present",
            source,
            ObservedValue::Bool(true),
        );
        update_lockfile_sbom_vex_composite(source, facts, redactor);
        return;
    }

    // CycloneDX or SPDX SBOM
    if lower_name.ends_with(".cdx.json")
        || lower_name.ends_with(".spdx.json")
        || lower_name == "sbom.json"
        || lower.contains("\"bomformat\": \"cyclonedx\"")
        || lower.contains("\"spdxversion\":")
    {
        let valid = serde_json::from_str::<Value>(content)
            .ok()
            .is_some_and(|v| {
                v.get("bomFormat").is_some()
                    || v.get("spdxVersion").is_some()
                    || v.get("components").is_some()
            });
        if valid {
            record_fact(
                facts,
                redactor,
                "supply_chain.sbom_present",
                source,
                ObservedValue::Bool(true),
            );
            record_fact(
                facts,
                redactor,
                "embedded.spdx_sbom_present",
                source,
                ObservedValue::Text(String::from("true")),
            );
            update_lockfile_sbom_vex_composite(source, facts, redactor);
        }
        return;
    }

    // OpenVEX / CSAF VEX document
    if lower_name.contains("vex") && lower_name.ends_with(".json") {
        let valid = serde_json::from_str::<Value>(content)
            .ok()
            .is_some_and(|v| v.get("statements").is_some() || v.get("@context").is_some());
        if valid {
            record_fact(
                facts,
                redactor,
                "supply_chain.vex_present",
                source,
                ObservedValue::Bool(true),
            );
            update_lockfile_sbom_vex_composite(source, facts, redactor);
        }
        return;
    }

    // Sigstore / Cosign bundle or trust root
    if lower_name.contains("sigstore")
        || lower_name.contains("cosign")
        || lower_name == "trust_root.json"
    {
        if let Ok(val) = serde_json::from_str::<Value>(content) {
            let has_bundle = val.get("verificationMaterial").is_some()
                || val.get("messageSignature").is_some()
                || val.get("dsseEnvelope").is_some()
                || val.get("cosign_verified").and_then(Value::as_bool) == Some(true);
            if has_bundle {
                record_fact(
                    facts,
                    redactor,
                    "supply_chain.cosign_signed",
                    source,
                    ObservedValue::Text(String::from("verified")),
                );
            }
            let has_trust_root = val.get("tlogs").is_some()
                || val.get("certificateAuthorities").is_some()
                || val.get("trustedRoot").is_some()
                || val.get("trust_root_pinned").and_then(Value::as_bool) == Some(true);
            if has_trust_root {
                record_fact(
                    facts,
                    redactor,
                    "cicd.sigstore_trust_root_pinned",
                    source,
                    ObservedValue::Text(String::from("enforced")),
                );
            }
        }
        return;
    }

    // in-toto DSSE / SLSA provenance
    if lower_name.ends_with(".intoto.jsonl")
        || lower_name.ends_with(".dsse.json")
        || lower_name.contains("provenance")
    {
        let first_line = content.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
        if let Ok(val) = serde_json::from_str::<Value>(first_line) {
            let is_dsse = val.get("payloadType").is_some() && val.get("signatures").is_some();
            let is_stmt = val.get("_type").is_some() && val.get("predicateType").is_some();
            if is_dsse || is_stmt {
                record_fact(
                    facts,
                    redactor,
                    "cicd.intoto_dsse_attestation",
                    source,
                    ObservedValue::Text(String::from("enforced")),
                );
                let slsa_level = val
                    .get("slsa_level")
                    .and_then(Value::as_i64)
                    .unwrap_or_else(|| {
                        if lower.contains("slsa.dev/provenance/v1") {
                            3
                        } else {
                            2
                        }
                    });
                record_fact(
                    facts,
                    redactor,
                    "supply_chain.slsa_level",
                    source,
                    ObservedValue::Int(slsa_level),
                );
                if slsa_level >= 4 || (lower.contains("hermetic") && lower.contains("two_party")) {
                    record_fact(
                        facts,
                        redactor,
                        "cicd.slsa_l4_hermetic_two_party",
                        source,
                        ObservedValue::Text(String::from("enforced")),
                    );
                }
            }
        }
        return;
    }

    // IRONFORGE build-time cleanroom & PkgGate policy
    if lower_name == "ironforge.toml" {
        footprint.workloads.insert(WorkloadTag::IronforgeCi);
        footprint.workloads.insert(WorkloadTag::CiBuildRunner);
        let pkggate_ok = lower.contains("[pkggate]")
            && lower.contains("require_trusted_publisher = true")
            && lower.contains("per_version_min_age_days");
        record_fact(
            facts,
            redactor,
            "cicd.pkggate_age_floor_no_hooks",
            source,
            ObservedValue::Text(if pkggate_ok {
                String::from("enforced")
            } else {
                String::from("disabled")
            }),
        );
        if lower.contains("strict = true") && lower.contains("require_context_lock = true") {
            record_fact(
                facts,
                redactor,
                "supply_chain.vcs_builds_minimal_ldd",
                source,
                ObservedValue::Text(String::from("verified")),
            );
        }
        return;
    }

    // CODEOWNERS / branch-protection / reproducible-build / registry-admission JSON policies
    if lower_name == "codeowners" {
        if content.lines().any(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#') && t.contains('@')
        }) {
            record_fact(
                facts,
                redactor,
                "cicd.signed_commits_codeowners",
                source,
                ObservedValue::Text(String::from("enforced")),
            );
        }
        return;
    }

    if let Ok(val) = serde_json::from_str::<Value>(content) {
        if lower_name.contains("repro") || lower_name.contains("attestation") {
            if val.get("bit_exact").and_then(Value::as_bool) == Some(true)
                || val
                    .get("reproducible_build_verified")
                    .and_then(Value::as_str)
                    == Some("bit_exact")
            {
                record_fact(
                    facts,
                    redactor,
                    "supply_chain.reproducible_build_verified",
                    source,
                    ObservedValue::Text(String::from("bit_exact")),
                );
            }
            if val.get("dual_builder_match").and_then(Value::as_bool) == Some(true) {
                record_fact(
                    facts,
                    redactor,
                    "cicd.reproducible_dual_builder",
                    source,
                    ObservedValue::Text(String::from("verified")),
                );
            }
            if val.get("vcs_builds_minimal_ldd").and_then(Value::as_bool) == Some(true) {
                record_fact(
                    facts,
                    redactor,
                    "supply_chain.vcs_builds_minimal_ldd",
                    source,
                    ObservedValue::Text(String::from("verified")),
                );
            }
            if val
                .get("slsa_l4_hermetic_two_party")
                .and_then(Value::as_bool)
                == Some(true)
            {
                record_fact(
                    facts,
                    redactor,
                    "cicd.slsa_l4_hermetic_two_party",
                    source,
                    ObservedValue::Text(String::from("enforced")),
                );
                record_fact(
                    facts,
                    redactor,
                    "supply_chain.slsa_level",
                    source,
                    ObservedValue::Int(4),
                );
            }
        }
        if lower_name.contains("registry") || lower_name.contains("branch") {
            if val.get("immutable_tags").and_then(Value::as_bool) == Some(true)
                && val.get("cosign_admission").and_then(Value::as_bool) == Some(true)
            {
                record_fact(
                    facts,
                    redactor,
                    "cicd.registry_immutable_admission",
                    source,
                    ObservedValue::Text(String::from("enforced")),
                );
                record_fact(
                    facts,
                    redactor,
                    "oci.image_signature_enforced",
                    source,
                    ObservedValue::Text(String::from("true")),
                );
            }
            if val.get("signed_commits").and_then(Value::as_bool) == Some(true)
                && val.get("codeowners_required").and_then(Value::as_bool) == Some(true)
            {
                record_fact(
                    facts,
                    redactor,
                    "cicd.signed_commits_codeowners",
                    source,
                    ObservedValue::Text(String::from("enforced")),
                );
            }
            if val.get("secret_push_protection").and_then(Value::as_bool) == Some(true) {
                record_fact(
                    facts,
                    redactor,
                    "cicd.secret_push_protection_oidc",
                    source,
                    ObservedValue::Text(String::from("enforced")),
                );
            }
        }
    }
}

fn update_lockfile_sbom_vex_composite(
    source: &str,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let has_lock = facts
        .get("supply_chain.lockfile_present")
        .is_some_and(|f| f.value == ObservedValue::Bool(true));
    let has_sbom = facts
        .get("supply_chain.sbom_present")
        .is_some_and(|f| f.value == ObservedValue::Bool(true));
    let has_vex = facts
        .get("supply_chain.vex_present")
        .is_some_and(|f| f.value == ObservedValue::Bool(true));
    if has_lock && has_sbom && has_vex {
        record_fact(
            facts,
            redactor,
            "supply_chain.lockfile_sbom_vex",
            source,
            ObservedValue::Text(String::from("enforced")),
        );
    }
}

/// Parses OCI / Docker / containerd / Kubernetes control-plane / Admission configs.
pub fn parse_oci_and_k8s_control_plane(
    source: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let lower_name = file_name.to_ascii_lowercase();
    let lower = content.to_ascii_lowercase();

    // Docker daemon.json / oci-policy.json
    if lower_name == "daemon.json" || lower_name == "oci-policy.json" {
        footprint.workloads.insert(WorkloadTag::Docker);
        if let Ok(val) = serde_json::from_str::<Value>(content) {
            if let Some(ver) = val.get("runc_version").and_then(Value::as_str) {
                record_fact(
                    facts,
                    redactor,
                    "oci.runc_version",
                    source,
                    ObservedValue::Text(ver.to_string()),
                );
            }
            let userns = val.get("userns-remap").is_some()
                || val.get("userns_enabled").and_then(Value::as_bool) == Some(true);
            record_fact(
                facts,
                redactor,
                "oci.userns_enabled",
                source,
                ObservedValue::Text(if userns {
                    String::from("true")
                } else {
                    String::from("false")
                }),
            );
            let mac = val.get("selinux-enabled").and_then(Value::as_bool) == Some(true)
                || val.get("apparmor_enforcing").and_then(Value::as_bool) == Some(true)
                || val.get("mac_enforcing").and_then(Value::as_bool) == Some(true);
            record_fact(
                facts,
                redactor,
                "oci.mac_enforcing",
                source,
                ObservedValue::Text(if mac {
                    String::from("true")
                } else {
                    String::from("false")
                }),
            );
            if let Some(rt) = val
                .get("default-runtime")
                .or_else(|| val.get("sandbox_runtime_class"))
                .and_then(Value::as_str)
            {
                record_fact(
                    facts,
                    redactor,
                    "oci.sandbox_runtime_class",
                    source,
                    ObservedValue::Text(rt.to_ascii_lowercase()),
                );
            }
            if val.get("image_signature_enforced").and_then(Value::as_bool) == Some(true) {
                record_fact(
                    facts,
                    redactor,
                    "oci.image_signature_enforced",
                    source,
                    ObservedValue::Text(String::from("true")),
                );
            }
            if let Some(cg) = val.get("cgroup_version").and_then(Value::as_str) {
                record_fact(
                    facts,
                    redactor,
                    "oci.cgroup_version",
                    source,
                    ObservedValue::Text(cg.to_string()),
                );
            }
        }
        return;
    }

    // containerd config.toml
    if lower_name == "config.toml" && (lower.contains("containerd") || lower.contains("runc")) {
        footprint.workloads.insert(WorkloadTag::Containerd);
        if lower.contains("enable_selinux = true") || lower.contains("disable_apparmor = false") {
            record_fact(
                facts,
                redactor,
                "oci.mac_enforcing",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
        for rt in [
            "gvisor",
            "kata-clh",
            "kata-fc",
            "kata-qemu-tdx",
            "kata-qemu-snp",
            "firecracker",
        ] {
            if lower.contains(rt) {
                record_fact(
                    facts,
                    redactor,
                    "oci.sandbox_runtime_class",
                    source,
                    ObservedValue::Text(String::from(rt)),
                );
                break;
            }
        }
        if lower.contains("userns") && lower.contains("true") {
            record_fact(
                facts,
                redactor,
                "oci.userns_enabled",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
        if let Some(pos) = lower.find("runc_version") {
            if let Some(rest) = content.get(pos..).and_then(|s| s.split('=').nth(1)) {
                let ver = rest
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                if !ver.is_empty() {
                    record_fact(
                        facts,
                        redactor,
                        "oci.runc_version",
                        source,
                        ObservedValue::Text(ver.to_string()),
                    );
                }
            }
        }
        return;
    }

    // Kubernetes Control Plane YAML manifests (apiserver, kubelet, etcd, kyverno, tetragon, ingress)
    if lower_name.ends_with(".yaml") || lower_name.ends_with(".yml") {
        if lower.contains("kube-apiserver") || lower_name.contains("apiserver") {
            footprint.workloads.insert(WorkloadTag::Kubernetes);
            footprint
                .workloads
                .insert(WorkloadTag::KubernetesControlPlane);
            let anon_false = lower.contains("--anonymous-auth=false");
            record_fact(
                facts,
                redactor,
                "k8s.apiserver_anonymous_auth",
                source,
                ObservedValue::Text(if anon_false {
                    String::from("false")
                } else {
                    String::from("true")
                }),
            );
            let kms_v2 = lower.contains("--encryption-provider-config") && lower.contains("kms");
            record_fact(
                facts,
                redactor,
                "k8s.etcd_kms_v2_enabled",
                source,
                ObservedValue::Text(if kms_v2 {
                    String::from("true")
                } else {
                    String::from("false")
                }),
            );
            let audit_on =
                lower.contains("--audit-policy-file=") && lower.contains("--audit-log-path=");
            record_fact(
                facts,
                redactor,
                "k8s.audit_policy_enabled",
                source,
                ObservedValue::Text(if audit_on {
                    String::from("true")
                } else {
                    String::from("false")
                }),
            );
            let priv_ep = lower.contains("endpoint-private-access=true")
                || lower.contains("private_endpoint: true")
                || !lower.contains("--advertise-address=0.0.0.0");
            record_fact(
                facts,
                redactor,
                "k8s.apiserver_private_endpoint",
                source,
                ObservedValue::Text(if priv_ep {
                    String::from("true")
                } else {
                    String::from("false")
                }),
            );
        }
        if lower.contains("kind: kubeletconfiguration") || lower_name.contains("kubelet") {
            footprint.workloads.insert(WorkloadTag::Kubernetes);
            let anon_false = lower.contains("enabled: false") && lower.contains("anonymous:")
                || lower.contains("--anonymous-auth=false");
            record_fact(
                facts,
                redactor,
                "k8s.kubelet_anonymous_auth",
                source,
                ObservedValue::Text(if anon_false {
                    String::from("false")
                } else {
                    String::from("true")
                }),
            );
        }
        if lower.contains("--client-cert-auth=true") || lower_name.contains("etcd") {
            footprint
                .workloads
                .insert(WorkloadTag::KubernetesControlPlane);
            let mtls = lower.contains("--client-cert-auth=true")
                && lower.contains("--peer-client-cert-auth=true");
            record_fact(
                facts,
                redactor,
                "k8s.etcd_mtls_enforced",
                source,
                ObservedValue::Text(if mtls {
                    String::from("true")
                } else {
                    String::from("false")
                }),
            );
        }
        if lower.contains("verifyimages:") || lower.contains("kind: clusterimagepolicy") {
            record_fact(
                facts,
                redactor,
                "oci.image_signature_enforced",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
        if lower.contains("kind: tracingpolicy") || lower.contains("tetragon") {
            let enforcing = lower.contains("sigkill") || lower.contains("override");
            record_fact(
                facts,
                redactor,
                "k8s.tetragon_enforcing",
                source,
                ObservedValue::Text(if enforcing {
                    String::from("true")
                } else {
                    String::from("false")
                }),
            );
            record_fact(
                facts,
                redactor,
                "k8s.ebpf_runtime_detection",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
        if lower.contains("falco") || lower.contains("bulkhead") {
            record_fact(
                facts,
                redactor,
                "k8s.ebpf_runtime_detection",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
        if lower.contains("spiffe://") && (lower.contains("mtls") || lower.contains("strict")) {
            footprint.workloads.insert(WorkloadTag::SpiffeSpire);
            record_fact(
                facts,
                redactor,
                "k8s.spiffe_spire_mtls",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
        if lower.contains("ingress-nginx") || lower_name.contains("ingress") {
            let isolated = lower.contains("allow-snippet-annotations: \"false\"")
                || lower.contains("validatingwebhook_isolated: true")
                || lower.contains("enable-annotation-validation: \"true\"");
            record_fact(
                facts,
                redactor,
                "k8s.ingress_webhook_isolated",
                source,
                ObservedValue::Text(if isolated {
                    String::from("true")
                } else {
                    String::from("false")
                }),
            );
        }
        if lower.contains("kind: runtimeclass") {
            for rt in [
                "gvisor",
                "kata-clh",
                "kata-fc",
                "kata-qemu-tdx",
                "kata-qemu-snp",
                "firecracker",
            ] {
                if lower.contains(rt) {
                    record_fact(
                        facts,
                        redactor,
                        "oci.sandbox_runtime_class",
                        source,
                        ObservedValue::Text(String::from(rt)),
                    );
                    break;
                }
            }
        }
        if lower.contains("kind: policy") && lower.contains("audit.k8s.io") {
            record_fact(
                facts,
                redactor,
                "k8s.audit_policy_enabled",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
    }
}

/// Parses AI Agent Host governance policies (`ai-host-policy.json`, `agent-policy.json`).
pub fn parse_ai_host_policy(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint
        .workloads
        .insert(WorkloadTag::AutonomousCodingAgent);
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return;
    };
    if let Some(b) = val.get("agent_configs_immutable").and_then(Value::as_bool) {
        record_fact(
            facts,
            redactor,
            "ai.agent_configs_immutable",
            source,
            ObservedValue::Text(if b { "true" } else { "false" }.to_string()),
        );
    }
    if let Some(b) = val.get("lethal_trifecta_broken").and_then(Value::as_bool) {
        record_fact(
            facts,
            redactor,
            "ai.lethal_trifecta_broken",
            source,
            ObservedValue::Text(if b { "true" } else { "false" }.to_string()),
        );
    }
    if let Some(b) = val
        .get("autonomy_and_rag_governed")
        .and_then(Value::as_bool)
    {
        record_fact(
            facts,
            redactor,
            "ai.autonomy_and_rag_governed",
            source,
            ObservedValue::Text(if b { "true" } else { "false" }.to_string()),
        );
    }
    if let Some(abi) = val.get("landlock_abi_version").and_then(Value::as_i64) {
        footprint.landlock_abi = Some(abi as u8);
        record_fact(
            facts,
            redactor,
            "ai.landlock_abi_v6_enforced",
            source,
            ObservedValue::Int(abi),
        );
        record_fact(
            facts,
            redactor,
            "mac.landlock_abi_version",
            source,
            ObservedValue::Int(abi),
        );
    }
}

/// Parses NVIDIA Container Toolkit TOML (`container-toolkit.toml`) and GPU/Confidential
/// Computing attestation JSON (`gpu-attestation.json`, `cc-attestation.json`, `fabricmanager.cfg`).
pub fn parse_gpu_and_cc_config(
    source: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::NvidiaGpuCluster);
    let lower_name = file_name.to_ascii_lowercase();
    let lower = content.to_ascii_lowercase();

    if lower_name.ends_with(".toml") || lower_name.contains("fabricmanager") {
        let cdi = lower.contains("mode = \"cdi\"") || lower.contains("cdi_enabled = true");
        if lower.contains("mode =") || lower.contains("cdi") {
            record_fact(
                facts,
                redactor,
                "gpu.cdi_mode_enabled",
                source,
                ObservedValue::Text(if cdi { "true" } else { "false" }.to_string()),
            );
        }
        if let Some(pos) = lower.find("toolkit_version") {
            if let Some(rhs) = content.get(pos..).and_then(|s| s.split('=').nth(1)) {
                let ver = rhs
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                if !ver.is_empty() {
                    record_fact(
                        facts,
                        redactor,
                        "gpu.nct_version",
                        source,
                        ObservedValue::Text(ver.to_string()),
                    );
                }
            }
        }
        if lower_name.contains("fabricmanager") || lower.contains("bind_interface_ip") {
            let isolated = lower.contains("127.0.0.1") && !lower.contains("0.0.0.0");
            record_fact(
                facts,
                redactor,
                "gpu.fabric_manager_isolated",
                source,
                ObservedValue::Text(if isolated { "true" } else { "false" }.to_string()),
            );
        }
        return;
    }

    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return;
    };
    if let Some(v) = val.get("nct_version").and_then(Value::as_str) {
        record_fact(
            facts,
            redactor,
            "gpu.nct_version",
            source,
            ObservedValue::Text(v.to_string()),
        );
    }
    let bool_map: &[(&str, &str)] = &[
        ("cdi_mode_enabled", "gpu.cdi_mode_enabled"),
        ("iommu_strict_and_acs", "gpu.iommu_strict_and_acs"),
        ("fabric_manager_isolated", "gpu.fabric_manager_isolated"),
        ("intel_tdx_tcb_current", "cc.intel_tdx_tcb_current"),
        ("amd_sev_snp_patched", "cc.amd_sev_snp_patched"),
        ("gpu_cc_mode_on_devtools_off", "gpu.cc_mode_on_devtools_off"),
        (
            "blackwell_tee_io_nvlink_enc",
            "gpu.blackwell_tee_io_nvlink_enc",
        ),
        (
            "composite_remote_attestation",
            "gpu.composite_remote_attestation",
        ),
        ("dimm_spd_locked_and_ecc", "cc.dimm_spd_locked_and_ecc"),
        (
            "rm_profiling_admin_only_bool",
            "gpu.rm_profiling_admin_only",
        ),
    ];
    for &(json_key, fact_key) in bool_map {
        if let Some(b) = val.get(json_key).and_then(Value::as_bool) {
            if json_key == "intel_tdx_tcb_current" && b {
                footprint.hardware_security.tee = TeeKind::IntelTdx;
            } else if json_key == "amd_sev_snp_patched" && b {
                footprint.hardware_security.tee = TeeKind::AmdSevSnp;
            } else if json_key == "gpu_cc_mode_on_devtools_off" && b {
                footprint.hardware_security.tee = TeeKind::NvidiaHopperCc;
            } else if json_key == "blackwell_tee_io_nvlink_enc" && b {
                footprint.hardware_security.tee = TeeKind::NvidiaBlackwellCc;
            }
            if fact_key == "gpu.rm_profiling_admin_only" {
                record_fact(
                    facts,
                    redactor,
                    fact_key,
                    source,
                    ObservedValue::Int(i64::from(b)),
                );
            } else {
                record_fact(
                    facts,
                    redactor,
                    fact_key,
                    source,
                    ObservedValue::Text(if b { "true" } else { "false" }.to_string()),
                );
            }
        }
    }
    if let Some(n) = val.get("rm_profiling_admin_only").and_then(Value::as_i64) {
        record_fact(
            facts,
            redactor,
            "gpu.rm_profiling_admin_only",
            source,
            ObservedValue::Int(n),
        );
    }
}
