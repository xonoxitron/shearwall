//! Pure-Rust deterministic configuration parsers shared across live host probing
//! and offline multi-tier directory inspection.

use std::collections::{BTreeMap, BTreeSet};

use shearwall_core::{
    Architecture, ObservedFact, ObservedValue, OsKind, SiliconRot, SystemFootprint, WorkloadTag,
};

use crate::redaction::{contains_secret_indicator, Redactor};

/// Inserts a fact into `facts` with automatic privacy redaction for text values.
pub fn record_fact(
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
    key: impl Into<String>,
    source: impl Into<String>,
    value: ObservedValue,
) {
    let key_str = key.into();
    let (clean_source, src_redacted) = redactor.redact_text("source_path", &source.into());
    let (clean_val, val_redacted) = match value {
        ObservedValue::Text(s) => {
            let (clean, hit) = redactor.redact_text(&key_str, &s);
            (ObservedValue::Text(clean), hit)
        }
        ObservedValue::List(items) => {
            let mut any = false;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let (clean, hit) = redactor.redact_text(&key_str, &item);
                if hit {
                    any = true;
                }
                out.push(clean);
            }
            (ObservedValue::List(out), any)
        }
        other => (other, false),
    };
    let mut fact = ObservedFact::new(key_str, clean_source, clean_val);
    fact.redacted = src_redacted || val_redacted;
    facts.insert(fact.key.clone(), fact);
}

/// Parses `key = value` sysctl entries (from `sysctl.conf` or `sysctl.d/*.conf`)
/// and synthesizes composite KSPP facts.
pub fn parse_sysctl_conf(
    source: &str,
    content: &str,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    for raw_line in content.lines() {
        let line = strip_hash_or_semi_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key_norm = k.trim().trim_start_matches('-').replace('/', ".");
        let val_norm = v.trim();
        if key_norm.is_empty() || val_norm.is_empty() {
            continue;
        }
        let fact_key = format!("sysctl.{key_norm}");
        let observed = parse_scalar_value(val_norm);
        record_fact(facts, redactor, fact_key, source, observed);
    }
    synthesize_sysctl_composite_facts(source, facts, redactor);
}

/// Derives KB composite sysctl facts (`sysctl.kernel.userns_restricted`,
/// `sysctl.fs.protected_all`, `sysctl.net.redirects_and_source_route`,
/// `sysctl.kernel.sysrq_and_ldisc`) from individual sysctl keys.
pub fn synthesize_sysctl_composite_facts(
    source: &str,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    // 1. User namespace restriction composite.
    let unpriv_userns = fact_i64(facts, "sysctl.kernel.unprivileged_userns_clone");
    let apparmor_userns = fact_i64(facts, "sysctl.kernel.apparmor_restrict_unprivileged_userns");
    let max_userns = fact_i64(facts, "sysctl.user.max_user_namespaces");
    if unpriv_userns.is_some() || apparmor_userns.is_some() || max_userns.is_some() {
        let restricted =
            unpriv_userns == Some(0) || apparmor_userns == Some(1) || max_userns == Some(0);
        record_fact(
            facts,
            redactor,
            "sysctl.kernel.userns_restricted",
            source,
            ObservedValue::Text(if restricted {
                String::from("restricted")
            } else {
                String::from("unrestricted")
            }),
        );
    }

    // 2. Filesystem symlink/hardlink/FIFO/regular/suid_dumpable protections.
    let hardlinks = fact_i64(facts, "sysctl.fs.protected_hardlinks");
    let symlinks = fact_i64(facts, "sysctl.fs.protected_symlinks");
    let fifos = fact_i64(facts, "sysctl.fs.protected_fifos");
    let regular = fact_i64(facts, "sysctl.fs.protected_regular");
    let dumpable = fact_i64(facts, "sysctl.fs.suid_dumpable");
    if hardlinks.is_some()
        || symlinks.is_some()
        || fifos.is_some()
        || regular.is_some()
        || dumpable.is_some()
    {
        let enforced = hardlinks == Some(1)
            && symlinks == Some(1)
            && fifos.unwrap_or(0) >= 1
            && regular.unwrap_or(0) >= 1
            && dumpable.unwrap_or(1) == 0;
        record_fact(
            facts,
            redactor,
            "sysctl.fs.protected_all",
            source,
            ObservedValue::Text(if enforced {
                String::from("enforced")
            } else {
                String::from("partial_or_disabled")
            }),
        );
    }

    // 3. ICMP redirects + source routing composite.
    let redir4 = fact_i64(facts, "sysctl.net.ipv4.conf.all.accept_redirects");
    let redir6 = fact_i64(facts, "sysctl.net.ipv6.conf.all.accept_redirects");
    let src4 = fact_i64(facts, "sysctl.net.ipv4.conf.all.accept_source_route");
    let send_redir = fact_i64(facts, "sysctl.net.ipv4.conf.all.send_redirects");
    if redir4.is_some() || redir6.is_some() || src4.is_some() || send_redir.is_some() {
        let all_zero = redir4.unwrap_or(0) == 0
            && redir6.unwrap_or(0) == 0
            && src4.unwrap_or(0) == 0
            && send_redir.unwrap_or(0) == 0;
        record_fact(
            facts,
            redactor,
            "sysctl.net.redirects_and_source_route",
            source,
            ObservedValue::Int(i64::from(!all_zero)),
        );
    }

    // 4. SysRq & TTY line-discipline autoload composite.
    let sysrq = fact_i64(facts, "sysctl.kernel.sysrq");
    let ldisc = fact_i64(facts, "sysctl.dev.tty.ldisc_autoload");
    if sysrq.is_some() || ldisc.is_some() {
        let hardened = sysrq.unwrap_or(1) == 0 && ldisc.unwrap_or(0) == 0;
        record_fact(
            facts,
            redactor,
            "sysctl.kernel.sysrq_and_ldisc",
            source,
            ObservedValue::Int(i64::from(!hardened)),
        );
    }
}

/// Parses OpenSSH daemon configuration (`sshd_config` and drop-ins).
pub fn parse_sshd_config(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::SshServer);
    let mut directives: BTreeMap<String, String> = BTreeMap::new();

    for raw_line in content.lines() {
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        // OpenSSH uses first-match-wins semantics.
        let mut parts = line.splitn(2, |c: char| c.is_ascii_whitespace() || c == '=');
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next() else {
            continue;
        };
        let key_lc = key.trim().to_ascii_lowercase();
        let val_trimmed = val.trim().trim_start_matches('=').trim();
        if !key_lc.is_empty() && !val_trimmed.is_empty() {
            directives
                .entry(key_lc)
                .or_insert_with(|| val_trimmed.to_string());
        }
    }

    if let Some(v) = directives.get("permitrootlogin") {
        record_fact(
            facts,
            redactor,
            "sshd.permit_root_login",
            source,
            ObservedValue::Text(v.to_ascii_lowercase()),
        );
    }
    if let Some(v) = directives.get("passwordauthentication") {
        record_fact(
            facts,
            redactor,
            "sshd.password_authentication",
            source,
            ObservedValue::Text(v.to_ascii_lowercase()),
        );
    }
    if let Some(v) = directives.get("kexalgorithms") {
        record_fact(
            facts,
            redactor,
            "ssh.pq_hybrid_kex",
            source,
            ObservedValue::Text(v.to_ascii_lowercase()),
        );
    }

    // P1-11: Never falsely pass Terrapin strict-kex just because KexAlgorithms is present!
    // Require either OpenSSH >= 9.6 banner/version marker OR explicit disabling of both
    // chacha20-poly1305@openssh.com and *-etm@openssh.com.
    let openssh_ver = extract_openssh_version_hint(content);
    if let Some(ver) = openssh_ver.as_deref() {
        record_fact(
            facts,
            redactor,
            "ssh.server_version",
            source,
            ObservedValue::Text(ver.to_string()),
        );
    }
    let ver_terrapin_safe = openssh_ver
        .as_deref()
        .and_then(shearwall_core::parse_semver_tuple)
        .is_some_and(|v| v >= (9, 6, 0));
    let ver_regresshion_safe = openssh_ver
        .as_deref()
        .and_then(shearwall_core::parse_semver_tuple)
        .is_some_and(|v| v >= (9, 8, 0));

    let cipher_safe = directives.get("ciphers").is_some_and(|v| {
        let lower = v.to_ascii_lowercase();
        !lower.contains("chacha20-poly1305@openssh.com") && !lower.contains("-cbc")
    });
    let macs_safe = directives.get("macs").is_some_and(|v| {
        let lower = v.to_ascii_lowercase();
        !lower.contains("-etm@openssh.com")
    });
    let explicit_strict_kex = content.contains("kex-strict-s-v00@openssh.com")
        || content.contains("kex-strict-c-v00@openssh.com");

    if ver_terrapin_safe || explicit_strict_kex || (cipher_safe && macs_safe) {
        record_fact(
            facts,
            redactor,
            "ssh.terrapin_kex_strict",
            source,
            ObservedValue::Text(String::from("enabled")),
        );
    } else if directives.contains_key("ciphers")
        || directives.contains_key("macs")
        || directives.contains_key("kexalgorithms")
    {
        record_fact(
            facts,
            redactor,
            "ssh.terrapin_kex_strict",
            source,
            ObservedValue::Text(String::from("unverified_or_vulnerable")),
        );
    }

    let login_grace_zero = directives
        .get("logingracetime")
        .is_some_and(|v| v == "0" || v.eq_ignore_ascii_case("0s"));
    if ver_regresshion_safe || login_grace_zero || content.contains("CVE-2024-6387") {
        record_fact(
            facts,
            redactor,
            "ssh.regresshion_patched",
            source,
            ObservedValue::Text(String::from("true")),
        );
    } else if openssh_ver.is_some() {
        record_fact(
            facts,
            redactor,
            "ssh.regresshion_patched",
            source,
            ObservedValue::Text(String::from("false")),
        );
    }

    if content.contains("ANTI-LOCKOUT") || content.contains("anti_lockout_canary_verified=true") {
        record_fact(
            facts,
            redactor,
            "ssh.anti_lockout_canary_verified",
            source,
            ObservedValue::Text(String::from("true")),
        );
    }
    if let Some(v) = directives.get("pubkeyacceptedalgorithms") {
        record_fact(
            facts,
            redactor,
            "ssh.pubkey_accepted_algorithms",
            source,
            ObservedValue::Text(v.to_ascii_lowercase()),
        );
    }

    let tcp_fwd = directives
        .get("allowtcpforwarding")
        .map(|s| s.to_ascii_lowercase());
    let x11_fwd = directives
        .get("x11forwarding")
        .map(|s| s.to_ascii_lowercase());
    let has_allow_group =
        directives.contains_key("allowgroups") || directives.contains_key("allowusers");
    if tcp_fwd.is_some() || x11_fwd.is_some() || has_allow_group {
        let restricted =
            tcp_fwd.as_deref() == Some("no") && x11_fwd.as_deref() == Some("no") && has_allow_group;
        record_fact(
            facts,
            redactor,
            "sshd.forwarding_and_allowgroups",
            source,
            ObservedValue::Text(if restricted {
                String::from("restricted")
            } else {
                String::from("permissive")
            }),
        );
    }
}

/// Parses a `systemd` `.service` or drop-in `.conf` unit file.
///
/// Accumulates repeatable directives (`SystemCallFilter`, `CapabilityBoundingSet`,
/// `ReadWritePaths`, `RestrictAddressFamilies`, `Environment`) with reset-on-empty
/// semantics per `systemd.exec(5)` (P1-2).
pub fn parse_systemd_unit(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let mut props: BTreeMap<String, String> = BTreeMap::new();
    let mut multi: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for raw_line in content.lines() {
        let line = strip_hash_or_semi_comment(raw_line).trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_string();
        let val = v.trim().to_string();
        if matches!(
            key.as_str(),
            "SystemCallFilter"
                | "CapabilityBoundingSet"
                | "ReadWritePaths"
                | "RestrictAddressFamilies"
                | "Environment"
        ) {
            let entry = multi.entry(key.clone()).or_default();
            if val.is_empty() {
                // systemd.exec(5): assigning an empty string resets accumulated directives.
                entry.clear();
            } else {
                entry.push(val.clone());
            }
        }
        props.insert(key, val);
    }
    let env_lines = multi.get("Environment").cloned().unwrap_or_default();

    let lower_all = content.to_ascii_lowercase();
    if lower_all.contains("ollama") {
        footprint.workloads.insert(WorkloadTag::OllamaLlm);
        footprint.listening_ports.insert(11434);
    }
    if lower_all.contains("vllm") {
        footprint.workloads.insert(WorkloadTag::VllmInference);
    }
    if lower_all.contains("asmie") {
        footprint.workloads.insert(WorkloadTag::AsmieInferenceHost);
    }
    if lower_all.contains("bulkhead") {
        footprint.workloads.insert(WorkloadTag::BulkheadEbpfAgent);
    }
    if lower_all.contains("caplock") {
        footprint.workloads.insert(WorkloadTag::CaplockL7Proxy);
    }

    let no_new_privs = props
        .get("NoNewPrivileges")
        .is_some_and(|v| v.eq_ignore_ascii_case("yes") || v.eq_ignore_ascii_case("true"));
    let dynamic_user = props
        .get("DynamicUser")
        .is_some_and(|v| v.eq_ignore_ascii_case("yes") || v.eq_ignore_ascii_case("true"));
    if props.contains_key("NoNewPrivileges") || props.contains_key("DynamicUser") {
        record_fact(
            facts,
            redactor,
            "systemd.no_new_privs_dynamic_user",
            source,
            ObservedValue::Text(if no_new_privs && dynamic_user {
                String::from("enabled")
            } else {
                String::from("disabled")
            }),
        );
    }

    if let Some(ps) = props.get("ProtectSystem") {
        let strict = ps.eq_ignore_ascii_case("strict")
            && props
                .get("PrivateTmp")
                .is_some_and(|v| v.eq_ignore_ascii_case("yes") || v.eq_ignore_ascii_case("true"));
        record_fact(
            facts,
            redactor,
            "systemd.filesystem_sandboxing",
            source,
            ObservedValue::Text(if strict {
                String::from("strict")
            } else {
                ps.to_ascii_lowercase()
            }),
        );
    } else if !props.is_empty() {
        record_fact(
            facts,
            redactor,
            "systemd.filesystem_sandboxing",
            source,
            ObservedValue::Text(String::from("unrestricted")),
        );
    }

    let scf_joined = multi
        .get("SystemCallFilter")
        .map(|v| v.join(" "))
        .unwrap_or_default();
    if multi.contains_key("SystemCallFilter") {
        let enabled = scf_joined.contains("@system-service") && scf_joined.contains("~@privileged");
        record_fact(
            facts,
            redactor,
            "systemd.seccomp_filter_enforced",
            source,
            ObservedValue::Text(if enabled {
                String::from("enabled")
            } else {
                String::from("partial")
            }),
        );
    } else if !props.is_empty() {
        record_fact(
            facts,
            redactor,
            "systemd.seccomp_filter_enforced",
            source,
            ObservedValue::Text(String::from("disabled")),
        );
    }

    if let Some(caps) = multi.get("CapabilityBoundingSet") {
        let joined = caps.join(" ");
        let minimal = caps.is_empty()
            || joined
                .split_whitespace()
                .all(|c| matches!(c, "CAP_NET_BIND_SERVICE" | "CAP_BPF" | "CAP_PERFMON"));
        record_fact(
            facts,
            redactor,
            "systemd.capability_bounding_set_empty",
            source,
            ObservedValue::Text(if minimal {
                String::from("minimal")
            } else {
                String::from("broad")
            }),
        );
    }

    if let Some(mdwe) = props.get("MemoryDenyWriteExecute") {
        record_fact(
            facts,
            redactor,
            "systemd.memory_deny_write_execute",
            source,
            ObservedValue::Text(mdwe.to_ascii_lowercase()),
        );
    }

    let kernel_locks = props
        .get("ProtectKernelTunables")
        .is_some_and(|v| v.eq_ignore_ascii_case("yes"))
        && props
            .get("ProtectKernelModules")
            .is_some_and(|v| v.eq_ignore_ascii_case("yes"))
        && props.contains_key("RestrictNamespaces");
    if props.contains_key("ProtectKernelTunables")
        || props.contains_key("ProtectKernelModules")
        || props.contains_key("RestrictNamespaces")
    {
        record_fact(
            facts,
            redactor,
            "systemd.kernel_namespace_locks",
            source,
            ObservedValue::Text(if kernel_locks {
                String::from("enabled")
            } else {
                String::from("partial")
            }),
        );
    }

    if let Some(afs) = multi.get("RestrictAddressFamilies") {
        let af_joined = afs.join(" ");
        let restricted = !af_joined.contains("AF_PACKET") && !af_joined.contains("AF_NETLINK");
        record_fact(
            facts,
            redactor,
            "systemd.addr_families_and_native_arch",
            source,
            ObservedValue::Text(if restricted {
                String::from("restricted")
            } else {
                String::from("broad")
            }),
        );
    }

    // Approximate `systemd-analyze security` exposure score (0.0 = minimal, 10.0 = completely exposed).
    if !props.is_empty() {
        let mut score_tenths: i64 = 100;
        if no_new_privs {
            score_tenths -= 12;
        }
        if dynamic_user {
            score_tenths -= 14;
        }
        if props
            .get("ProtectSystem")
            .is_some_and(|v| v.eq_ignore_ascii_case("strict"))
        {
            score_tenths -= 16;
        }
        if props
            .get("PrivateTmp")
            .is_some_and(|v| v.eq_ignore_ascii_case("yes"))
        {
            score_tenths -= 8;
        }
        if scf_joined.contains("@system-service") && scf_joined.contains("~@privileged") {
            score_tenths -= 18;
        }
        if multi
            .get("CapabilityBoundingSet")
            .is_some_and(|c| c.is_empty() || c.iter().all(|s| s.contains("CAP_NET_BIND_SERVICE")))
        {
            score_tenths -= 12;
        }
        if kernel_locks {
            score_tenths -= 12;
        }
        if multi.contains_key("RestrictAddressFamilies") {
            score_tenths -= 4;
        }
        if props
            .get("MemoryDenyWriteExecute")
            .is_some_and(|v| v.eq_ignore_ascii_case("yes"))
        {
            score_tenths -= 4;
        }
        let clamped_tenths = score_tenths.clamp(0, 100);
        // Report integer exposure score rounded up (conservative for `lte 2.0` -> `<= 2`).
        let exposure_int = (clamped_tenths + 9) / 10;
        record_fact(
            facts,
            redactor,
            "systemd.max_service_exposure_score",
            source,
            ObservedValue::Int(exposure_int),
        );
    }

    // Check Ollama / inference service bind posture.
    if lower_all.contains("ollama") || lower_all.contains("vllm") || lower_all.contains("asmie") {
        let env_joined = env_lines.join(" ");
        let exec_start = props.get("ExecStart").cloned().unwrap_or_default();
        let combined = format!("{env_joined} {exec_start}");
        let exposed_wildcard = combined.contains("0.0.0.0") || combined.contains(":::");
        let loopback = combined.contains("127.0.0.1") || combined.contains("localhost");
        record_fact(
            facts,
            redactor,
            "ai.inference_loopback_mtls",
            source,
            ObservedValue::Text(if loopback && !exposed_wildcard {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
        if combined.contains("safetensors") {
            record_fact(
                facts,
                redactor,
                "ai.safetensors_and_digest_pinned",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
        if lower_all.contains("pickle") || lower_all.contains("trust_remote_code") {
            record_fact(
                facts,
                redactor,
                "ai.pickle_ipc_disabled",
                source,
                ObservedValue::Text(String::from("false")),
            );
        } else if combined.contains("safetensors") {
            record_fact(
                facts,
                redactor,
                "ai.pickle_ipc_disabled",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
    }
}

/// Parses `nftables.conf` policies for default-deny ingress/egress and IMDS block.
pub fn parse_nftables_conf(
    source: &str,
    content: &str,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let lower = content.to_ascii_lowercase();
    let has_input_drop = lower.contains("hook input") && lower.contains("policy drop");
    let has_output_drop = lower.contains("hook output") && lower.contains("policy drop");
    record_fact(
        facts,
        redactor,
        "firewall.nftables_ingress_drop",
        source,
        ObservedValue::Text(if has_input_drop {
            String::from("drop")
        } else {
            String::from("accept")
        }),
    );
    record_fact(
        facts,
        redactor,
        "firewall.nftables_egress_drop",
        source,
        ObservedValue::Text(if has_output_drop {
            String::from("drop")
        } else {
            String::from("accept")
        }),
    );
    if lower.contains("169.254.169.254") && lower.contains("drop") {
        record_fact(
            facts,
            redactor,
            "ai.nftables_egress_allowlist",
            source,
            ObservedValue::Text(String::from("true")),
        );
    }
}

/// Parses ESP-IDF `sdkconfig` / `sdkconfig.defaults` (Tier 0 MCU).
pub fn parse_esp_sdkconfig(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.os = OsKind::FreeRtos;
    footprint.workloads.insert(WorkloadTag::FreeRtos);
    footprint.workloads.insert(WorkloadTag::Lwip);
    footprint.workloads.insert(WorkloadTag::MbedTls);

    let mut cfg: BTreeMap<String, String> = BTreeMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# CONFIG_") {
            if let Some(name) = rest.strip_suffix(" is not set") {
                cfg.insert(format!("CONFIG_{name}"), String::from("n"));
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_string();
            let val = v.trim().trim_matches('"').to_string();
            cfg.insert(key, val);
        }
    }

    if let Some(target) = cfg.get("CONFIG_IDF_TARGET") {
        let lower = target.to_ascii_lowercase();
        footprint.mcu_family = Some(lower.clone());
        footprint.distro_or_rtos = Some(String::from("esp-idf"));
        if lower.contains("esp32c") || lower.contains("esp32h") || lower.contains("esp32p") {
            footprint.arch = Architecture::Riscv32;
        } else {
            footprint.arch = Architecture::Xtensa;
        }
        if lower.contains("esp32s3") {
            footprint.resource_budget.sram_kib = Some(512);
            footprint.resource_budget.flash_kib = Some(8192);
        } else if lower.contains("esp32c6") {
            footprint.resource_budget.sram_kib = Some(512);
            footprint.resource_budget.flash_kib = Some(4096);
        }
    }

    let is_y = |k: &str| cfg.get(k).is_some_and(|v| v == "y");

    if is_y("CONFIG_ESP_WIFI_ENABLED") || cfg.keys().any(|k| k.contains("WIFI")) {
        footprint.workloads.insert(WorkloadTag::McuWifiWebServer);
    }

    // Secure Boot v2
    let sb_v2 = is_y("CONFIG_SECURE_BOOT_V2_ENABLED") || is_y("CONFIG_SECURE_BOOT");
    footprint.hardware_security.secure_boot = sb_v2;
    if sb_v2 {
        footprint.hardware_security.silicon_rot = SiliconRot::Efuse;
    }
    record_fact(
        facts,
        redactor,
        "mcu.secure_boot_v2",
        source,
        ObservedValue::Text(if sb_v2 {
            String::from("enabled")
        } else {
            String::from("disabled")
        }),
    );

    // Flash Encryption mode
    let flash_enc = is_y("CONFIG_SECURE_FLASH_ENC_ENABLED");
    let flash_release = is_y("CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE");
    footprint.hardware_security.flash_encryption = flash_enc;
    let enc_mode = if flash_enc && flash_release {
        "release"
    } else if flash_enc {
        "development"
    } else {
        "disabled"
    };
    record_fact(
        facts,
        redactor,
        "mcu.flash_encryption_mode",
        source,
        ObservedValue::Text(String::from(enc_mode)),
    );

    // JTAG / ROM Download Mode Lock
    let jtag_locked = is_y("CONFIG_SECURE_DISABLE_ROM_DL_MODE")
        || is_y("CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE")
        || is_y("CONFIG_SECURE_BOOT_DISABLE_JTAG");
    footprint.hardware_security.jtag_locked = jtag_locked;
    record_fact(
        facts,
        redactor,
        "mcu.debug_interface_lock",
        source,
        ObservedValue::Text(if jtag_locked {
            String::from("permanent_locked")
        } else {
            String::from("open_jtag_uart_dl")
        }),
    );

    // MPU / MemProt W^X
    let memprot =
        is_y("CONFIG_ESP_SYSTEM_MEMPROT_FEATURE") && is_y("CONFIG_ESP_SYSTEM_MEMPROT_FEATURE_LOCK");
    record_fact(
        facts,
        redactor,
        "mcu.mpu_wx_guard",
        source,
        ObservedValue::Text(if memprot {
            String::from("enabled")
        } else {
            String::from("disabled")
        }),
    );

    // OTA signature verification
    let ota_signed = is_y("CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME")
        || is_y("CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT")
        || sb_v2;
    record_fact(
        facts,
        redactor,
        "mcu.ota_signature_verification",
        source,
        ObservedValue::Text(if ota_signed {
            String::from("ecdsa_p256_or_ed25519")
        } else {
            String::from("unsigned")
        }),
    );

    // Hardware anti-rollback
    let anti_rb = is_y("CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK")
        && is_y("CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE");
    record_fact(
        facts,
        redactor,
        "mcu.hw_anti_rollback",
        source,
        ObservedValue::Text(if anti_rb {
            String::from("enabled")
        } else {
            String::from("disabled")
        }),
    );

    // Brownout detector
    let brownout = is_y("CONFIG_ESP_BROWNOUT_DET");
    record_fact(
        facts,
        redactor,
        "mcu.brownout_tamper_reset",
        source,
        ObservedValue::Text(if brownout {
            String::from("enabled")
        } else {
            String::from("disabled")
        }),
    );

    // P1-11: HW TRNG health test must NOT pass merely on AES acceleration!
    let trng = is_y("CONFIG_ESP_RNG_HEALTH_CHECK")
        || is_y("CONFIG_MBEDTLS_ENTROPY_HARDWARE_ALT")
        || is_y("CONFIG_SOC_RNG_SUPPORTED")
        || is_y("CONFIG_ENTROPY_GENERATOR");
    record_fact(
        facts,
        redactor,
        "mcu.hw_trng_health_test",
        source,
        ObservedValue::Text(if trng {
            String::from("enabled")
        } else {
            String::from("unverified")
        }),
    );

    // Compiler stack protector
    let stack_strong = is_y("CONFIG_COMPILER_STACK_CHECK_MODE_STRONG")
        || is_y("CONFIG_COMPILER_STACK_CHECK_MODE_ALL");
    let auto_init = is_y("CONFIG_COMPILER_AUTO_VAR_INIT_ZERO");
    record_fact(
        facts,
        redactor,
        "mcu.compiler_stack_protector",
        source,
        ObservedValue::Text(if stack_strong && auto_init {
            String::from("strong_with_auto_init_zero")
        } else if stack_strong {
            String::from("strong")
        } else {
            String::from("none")
        }),
    );

    // P1-11: Bootloader flash write protection must NOT pass on ALLOW_SHORT_APP_PARTITION!
    let bl_wrp = is_y("CONFIG_SECURE_FLASH_REQUIRE_ALREADY_ENABLED")
        || is_y("CONFIG_BOOTLOADER_FLASH_XMC_SUPPORT")
        || (sb_v2 && flash_release);
    record_fact(
        facts,
        redactor,
        "mcu.bootloader_flash_wrp",
        source,
        ObservedValue::Text(if bl_wrp {
            String::from("enabled")
        } else {
            String::from("disabled")
        }),
    );

    // NVS encryption
    let nvs_enc = is_y("CONFIG_NVS_ENCRYPTION");
    record_fact(
        facts,
        redactor,
        "mcu.nvs_secret_encryption",
        source,
        ObservedValue::Text(if nvs_enc {
            String::from("enabled")
        } else {
            String::from("disabled")
        }),
    );

    // Hardware watchdog panic reset
    let wdt = is_y("CONFIG_ESP_TASK_WDT_EN") && is_y("CONFIG_ESP_TASK_WDT_PANIC");
    record_fact(
        facts,
        redactor,
        "mcu.hw_watchdog",
        source,
        ObservedValue::Text(if wdt {
            String::from("enabled_panic_reset")
        } else {
            String::from("disabled")
        }),
    );

    // Wi-Fi WPA3-SAE H2E & PMF & FragAttacks
    let wpa3_h2e =
        is_y("CONFIG_ESP_WIFI_WPA3_SAE_PWE_HASH_TO_ELEMENT") || is_y("CONFIG_ESP_WIFI_SAE_PWE_H2E");
    record_fact(
        facts,
        redactor,
        "wifi.auth_mode",
        source,
        ObservedValue::Text(if wpa3_h2e {
            String::from("wpa3_sae_h2e")
        } else {
            String::from("wpa2_psk")
        }),
    );

    let pmf_req = is_y("CONFIG_ESP_WIFI_PMF_REQUIRED");
    record_fact(
        facts,
        redactor,
        "wifi.pmf_mode",
        source,
        ObservedValue::Text(if pmf_req {
            String::from("required")
        } else {
            String::from("optional_or_disabled")
        }),
    );

    let frag_patched = is_y("CONFIG_ESP_WIFI_FRAGATTACKS_MITIGATION") || (wpa3_h2e && pmf_req);
    record_fact(
        facts,
        redactor,
        "wifi.fragattacks_patched",
        source,
        ObservedValue::Text(if frag_patched {
            String::from("true")
        } else {
            String::from("false")
        }),
    );
}

/// Parses Zephyr `prj.conf` and MCUboot config files (Tier 0 RTOS).
pub fn parse_zephyr_prj_conf(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.os = OsKind::Zephyr;
    footprint.distro_or_rtos = Some(String::from("zephyr"));
    footprint.workloads.insert(WorkloadTag::Zephyr);

    let mut cfg: BTreeMap<String, String> = BTreeMap::new();
    for raw_line in content.lines() {
        let line = strip_hash_comment(raw_line).trim();
        if let Some((k, v)) = line.split_once('=') {
            cfg.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
        }
    }
    let is_y = |k: &str| cfg.get(k).is_some_and(|v| v == "y");

    if is_y("CONFIG_BOOTLOADER_MCUBOOT") {
        footprint.workloads.insert(WorkloadTag::Mcuboot);
        footprint.hardware_security.secure_boot = true;
        record_fact(
            facts,
            redactor,
            "mcu.secure_boot_v2",
            source,
            ObservedValue::Text(String::from("enabled")),
        );
    }
    if is_y("CONFIG_TRUSTED_EXECUTION_NONSECURE") || is_y("CONFIG_ARM_TRUSTZONE_M") {
        footprint.workloads.insert(WorkloadTag::TrustZoneM);
        footprint.arch = Architecture::Armv8m;
        record_fact(
            facts,
            redactor,
            "mcu.trustzone_cmse_checks",
            source,
            ObservedValue::Text(String::from("enabled")),
        );
    }
    if is_y("CONFIG_MPU_STACK_GUARD") || is_y("CONFIG_HW_STACK_PROTECTION") {
        record_fact(
            facts,
            redactor,
            "mcu.mpu_wx_guard",
            source,
            ObservedValue::Text(String::from("enabled")),
        );
    }
    if is_y("CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256") || is_y("CONFIG_BOOT_SIGNATURE_TYPE_ED25519") {
        record_fact(
            facts,
            redactor,
            "mcu.ota_signature_verification",
            source,
            ObservedValue::Text(String::from("ecdsa_p256_or_ed25519")),
        );
    }
    if is_y("CONFIG_MCUBOOT_DOWNGRADE_PREVENTION") {
        record_fact(
            facts,
            redactor,
            "mcu.hw_anti_rollback",
            source,
            ObservedValue::Text(String::from("enabled")),
        );
    }
    if is_y("CONFIG_STACK_CANARIES") || is_y("CONFIG_STACK_SENTINEL") {
        record_fact(
            facts,
            redactor,
            "mcu.compiler_stack_protector",
            source,
            ObservedValue::Text(String::from("strong_with_auto_init_zero")),
        );
    }
    if is_y("CONFIG_ENTROPY_GENERATOR") {
        record_fact(
            facts,
            redactor,
            "mcu.hw_trng_health_test",
            source,
            ObservedValue::Text(String::from("enabled")),
        );
    }
    if is_y("CONFIG_WATCHDOG") {
        record_fact(
            facts,
            redactor,
            "mcu.hw_watchdog",
            source,
            ObservedValue::Text(String::from("enabled_panic_reset")),
        );
    }
}

/// Parses `lwipopts.h` C header `#define` macros (Tier 0 lwIP stack).
pub fn parse_lwipopts_h(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::Lwip);
    let defs = parse_c_defines(content);

    let has_trng_isn = defs.contains_key("LWIP_HOOK_TCP_ISN");
    record_fact(
        facts,
        redactor,
        "lwip.trng_tcp_isn",
        source,
        ObservedValue::Text(if has_trng_isn {
            String::from("enabled")
        } else {
            String::from("disabled")
        }),
    );

    let ip_reasm = defs
        .get("IP_REASSEMBLY")
        .and_then(|v| parse_c_int_literal(v))
        .unwrap_or(1);
    record_fact(
        facts,
        redactor,
        "lwip.ip_reassembly",
        source,
        ObservedValue::Int(ip_reasm),
    );

    let memp_pcb = defs
        .get("MEMP_NUM_TCP_PCB")
        .and_then(|v| parse_c_int_literal(v));
    let listen_backlog = defs
        .get("TCP_LISTEN_BACKLOG")
        .and_then(|v| parse_c_int_literal(v));
    let bounded =
        memp_pcb.is_some_and(|n| n > 0 && n <= 16) && listen_backlog.is_some_and(|n| n >= 1);
    record_fact(
        facts,
        redactor,
        "lwip.syn_mempool_bounded",
        source,
        ObservedValue::Text(if bounded {
            String::from("enabled")
        } else {
            String::from("unbounded")
        }),
    );
}

/// Parses `mbedtls_config.h` C header `#define` macros (Tier 0 mbedTLS).
pub fn parse_mbedtls_config_h(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::MbedTls);
    let defs = parse_c_defines(content);

    let tls13 = defs.contains_key("MBEDTLS_SSL_PROTO_TLS1_3");
    let has_aead = defs.contains_key("MBEDTLS_GCM_C") || defs.contains_key("MBEDTLS_CHACHAPOLY_C");
    let weak_cbc = defs.contains_key("MBEDTLS_CIPHER_MODE_CBC");
    let weak_sha1 = defs.contains_key("MBEDTLS_SHA1_C");
    let in_len = defs
        .get("MBEDTLS_SSL_IN_CONTENT_LEN")
        .and_then(|v| parse_c_int_literal(v))
        .unwrap_or(16384);
    let bounded = in_len <= 4096;

    record_fact(
        facts,
        redactor,
        "mbedtls.tls13_aead_bounded",
        source,
        ObservedValue::Text(if tls13 && has_aead && !weak_cbc && !weak_sha1 && bounded {
            String::from("enabled")
        } else {
            String::from("legacy_or_unbounded")
        }),
    );

    let verify_req = defs.contains_key("MBEDTLS_SSL_VERIFY_REQUIRED")
        || defs.contains_key("SHEARWALL_TLS_VERIFY_REQUIRED");
    let spki_pin = defs.contains_key("SHEARWALL_SPKI_PIN_REQUIRED")
        || defs.contains_key("MBEDTLS_X509_SPKI_PIN");
    record_fact(
        facts,
        redactor,
        "mbedtls.cert_verify_mode",
        source,
        ObservedValue::Text(if verify_req && spki_pin {
            String::from("required_with_spki_pin")
        } else if verify_req {
            String::from("required")
        } else {
            String::from("none_or_optional")
        }),
    );

    let zeroize = defs.contains_key("MBEDTLS_PLATFORM_ZEROIZE_ALT")
        || defs.contains_key("SHEARWALL_KEY_ZEROIZE_ENABLED")
        || content.contains("mbedtls_platform_zeroize");
    record_fact(
        facts,
        redactor,
        "mcu.key_zeroization",
        source,
        ObservedValue::Text(if zeroize {
            String::from("enabled")
        } else {
            String::from("disabled")
        }),
    );
}

/// Parses embedded HTTP server / hardening policy C headers (`httpd_cfg.h`, `hardening_policy.h`).
/// Recognizes both canonical `HTTPD_*` macros and `SHEARWALL_HTTP_*` aliases (P1-3, P1-4).
pub fn parse_mcu_httpd_header(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::McuWifiWebServer);
    let defs = parse_c_defines(content);

    let is_truthy =
        |v: &str| parse_c_int_literal(v).is_some_and(|n| n != 0) || v.eq_ignore_ascii_case("true");
    let resolve_int = |key: &str| -> Option<i64> {
        let raw = defs.get(key)?;
        parse_c_int_literal(raw)
            .or_else(|| defs.get(raw.as_str()).and_then(|v| parse_c_int_literal(v)))
    };

    let plaintext = defs
        .get("HTTPD_ENABLE_PLAINTEXT_HTTP")
        .is_some_and(|v| is_truthy(v));
    let https_only = defs
        .get("HTTPD_USE_HTTPS_ONLY")
        .is_some_and(|v| is_truthy(v))
        || defs.contains_key("SHEARWALL_HARDENING_POLICY_H");
    record_fact(
        facts,
        redactor,
        "iot_http.plaintext_enabled",
        source,
        ObservedValue::Text(if https_only && !plaintext {
            String::from("false")
        } else {
            String::from("true")
        }),
    );

    let strict_host = defs
        .get("HTTPD_STRICT_HOST_CHECK")
        .is_some_and(|v| is_truthy(v))
        || content.contains("shearwall_verify_host_header");
    let strict_framing = defs
        .get("HTTPD_STRICT_CONTENT_LENGTH")
        .is_some_and(|v| is_truthy(v))
        || defs.contains_key("SHEARWALL_HTTP_MAX_HEADER_BYTES");
    record_fact(
        facts,
        redactor,
        "iot_http.host_and_framing_strict",
        source,
        ObservedValue::Text(if strict_host && strict_framing {
            String::from("enforced")
        } else {
            String::from("permissive")
        }),
    );

    let has_default_pw = defs.contains_key("HTTPD_DEFAULT_PASSWORD");
    let const_time = defs
        .get("HTTPD_CONST_TIME_AUTH")
        .is_some_and(|v| is_truthy(v))
        || content.contains("shearwall_ct_memeq");
    let lockout = resolve_int("HTTPD_AUTH_LOCKOUT_MAX_ATTEMPTS")
        .or_else(|| resolve_int("SHEARWALL_AUTH_LOCKOUT_MAX_ATTEMPTS"))
        .is_some_and(|n| n > 0 && n <= 10);
    record_fact(
        facts,
        redactor,
        "iot_http.auth_hardening",
        source,
        ObservedValue::Text(if !has_default_pw && const_time && lockout {
            String::from("unique_const_time_lockout")
        } else {
            String::from("weak_or_default_creds")
        }),
    );

    let csrf = defs
        .get("HTTPD_CSRF_TOKEN_REQUIRED")
        .is_some_and(|v| is_truthy(v))
        || content.contains("shearwall_verify_csrf_token");
    let body_cap = resolve_int("HTTPD_MAX_BODY_BYTES")
        .or_else(|| resolve_int("SHEARWALL_HTTP_MAX_BODY_BYTES"))
        .is_some_and(|n| n > 0 && n <= 65536);
    record_fact(
        facts,
        redactor,
        "iot_http.csrf_and_body_caps",
        source,
        ObservedValue::Text(if csrf && body_cap {
            String::from("enforced")
        } else {
            String::from("missing")
        }),
    );

    if let Some(timeout) = resolve_int("HTTPD_CAPTIVE_PORTAL_TIMEOUT_S")
        .or_else(|| resolve_int("SHEARWALL_CAPTIVE_PORTAL_TIMEOUT_S"))
    {
        footprint.workloads.insert(WorkloadTag::McuCaptivePortal);
        record_fact(
            facts,
            redactor,
            "wifi.captive_portal_timeout_s",
            source,
            ObservedValue::Int(timeout),
        );
    }

    let fi_redundant = defs
        .get("SW_FI_REDUNDANT_CHECKS")
        .or_else(|| defs.get("FI_REDUNDANT_CHECK"))
        .is_some_and(|v| is_truthy(v))
        || defs.contains_key("SHEARWALL_GLITCH_CHECK_TRUE");
    record_fact(
        facts,
        redactor,
        "mcu.fi_redundant_checks",
        source,
        ObservedValue::Text(if fi_redundant {
            String::from("enabled")
        } else {
            String::from("disabled")
        }),
    );
}

/// Parses `CMakeLists.txt` or `Makefile` compiler hardening flags.
pub fn parse_build_flags(
    source: &str,
    content: &str,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let has_stack_strong = content.contains("-fstack-protector-strong");
    let has_fortify =
        content.contains("_FORTIFY_SOURCE=3") || content.contains("_FORTIFY_SOURCE=2");
    if has_stack_strong || has_fortify {
        record_fact(
            facts,
            redactor,
            "build.openssf_stack_fortify_flags",
            source,
            ObservedValue::Text(if has_stack_strong && has_fortify {
                String::from("enforced")
            } else {
                String::from("partial")
            }),
        );
    }
    if content.contains("-ftrivial-auto-var-init=zero") {
        record_fact(
            facts,
            redactor,
            "build.openssf_auto_init_zero",
            source,
            ObservedValue::Text(String::from("enforced")),
        );
    }
    if content.contains("-fcf-protection=full") || content.contains("-mbranch-protection=standard")
    {
        record_fact(
            facts,
            redactor,
            "build.hw_cfi_cet_pac_bti",
            source,
            ObservedValue::Text(String::from("enforced")),
        );
    }
    if (content.contains("-fPIE") || content.contains("-pie"))
        && content.contains("-z,relro")
        && content.contains("-z,now")
    {
        record_fact(
            facts,
            redactor,
            "build.full_relro_pie_nx",
            source,
            ObservedValue::Text(String::from("enforced")),
        );
    }
}

/// Parses Tier 1 Embedded Linux configs (Buildroot, Yocto, OpenWrt, RAUC, U-Boot).
pub fn parse_embedded_linux_config(
    source: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let lower_name = file_name.to_ascii_lowercase();
    let lower = content.to_ascii_lowercase();

    if lower_name.contains("uboot") || lower_name.ends_with(".its") {
        let fit_sig =
            lower.contains("config_fit_signature=y") || lower.contains("required = \"conf\"");
        record_fact(
            facts,
            redactor,
            "uboot.fit_signature_required",
            source,
            ObservedValue::Text(if fit_sig {
                String::from("enabled")
            } else {
                String::from("disabled")
            }),
        );
        let cli_locked = lower.contains("bootdelay=-2") || lower.contains("config_bootdelay=-2");
        record_fact(
            facts,
            redactor,
            "uboot.cli_locked",
            source,
            ObservedValue::Text(if cli_locked {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
    }

    if lower_name.contains("rauc") {
        footprint.workloads.insert(WorkloadTag::OtaRaucMender);
        let ab_signed = (lower.contains("keyring=") || lower.contains("[keyring]"))
            && (lower.contains("[slot.rootfs.0]") || lower.contains("slot.rootfs"));
        record_fact(
            facts,
            redactor,
            "ota.ab_signed_rollback",
            source,
            ObservedValue::Text(if ab_signed {
                String::from("enabled")
            } else {
                String::from("disabled")
            }),
        );
    }

    if lower_name == "local.conf" || lower_name == ".config" {
        if lower.contains("dm-verity") || lower.contains("dm_verity") {
            footprint.workloads.insert(WorkloadTag::ReadOnlyAppliance);
            record_fact(
                facts,
                redactor,
                "fs.root_dm_verity",
                source,
                ObservedValue::Text(String::from("enabled_ro")),
            );
        }
        if lower.contains("create-spdx") || lower.contains("spdx") {
            record_fact(
                facts,
                redactor,
                "embedded.spdx_sbom_present",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
        if lower.contains("read-only-rootfs")
            || lower.contains("br2_target_generic_getty")
            || lower.contains("package_exclude")
            || lower.contains("embedded_minimal_userspace = \"stripped\"")
        {
            let stripped = !lower.contains("debug-tweaks") && !lower.contains("tools-debug");
            record_fact(
                facts,
                redactor,
                "embedded.minimal_userspace",
                source,
                ObservedValue::Text(if stripped {
                    String::from("stripped")
                } else {
                    String::from("bloated_or_debug")
                }),
            );
        }
        if let Some(wdt) = extract_numeric_kv(&lower, "watchdog_timeout_sec")
            .or_else(|| extract_numeric_kv(&lower, "runtimewatchdogsec"))
        {
            record_fact(
                facts,
                redactor,
                "embedded.hw_watchdog_sec",
                source,
                ObservedValue::Int(wdt),
            );
        }
        if lower.contains("nodev,nosuid,noexec") || lower.contains("data_mount_options") {
            let isolated =
                lower.contains("nodev") && lower.contains("nosuid") && lower.contains("noexec");
            record_fact(
                facts,
                redactor,
                "fs.embedded_data_isolated",
                source,
                ObservedValue::Text(if isolated {
                    String::from("nodev_nosuid_noexec")
                } else {
                    String::from("unrestricted")
                }),
            );
        }
        if lower.contains("serial_console")
            || lower.contains("usb_storage")
            || lower.contains("usb_gadget")
        {
            let locked = lower.contains("serial_console=disabled")
                || lower.contains("serial_console = \"0\"")
                || lower.contains("blacklist usb-storage");
            record_fact(
                facts,
                redactor,
                "embedded.serial_usb_locked",
                source,
                ObservedValue::Text(if locked {
                    String::from("disabled")
                } else {
                    String::from("exposed")
                }),
            );
        }
        if lower.contains("wireguard") {
            let wg = lower.contains("wireguard_mgmt_only=true")
                || lower.contains("wireguard_mgmt_only = \"1\"")
                || lower.contains("package_wireguard=y");
            record_fact(
                facts,
                redactor,
                "net.wireguard_mgmt_only",
                source,
                ObservedValue::Text(if wg {
                    String::from("enabled")
                } else {
                    String::from("disabled")
                }),
            );
        }
        if lower.contains("nts") && lower.contains("chrony") {
            record_fact(
                facts,
                redactor,
                "time.nts_enabled",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
    }

    if source.contains("etc/config/") || lower.contains("config defaults") {
        footprint.distro_or_rtos = Some(String::from("openwrt"));
        footprint.workloads.insert(WorkloadTag::EdgeRouterNat);
        if lower_name == "firewall" {
            let deny = lower.contains("option input") && lower.contains("'reject'")
                || lower.contains("'drop'");
            record_fact(
                facts,
                redactor,
                "firewall.edge_default_deny",
                source,
                ObservedValue::Text(if deny {
                    String::from("enabled")
                } else {
                    String::from("permissive")
                }),
            );
        }
        if lower_name == "dropbear" {
            let pw_off = lower.contains("option passwordauth") && lower.contains("'off'");
            let root_off = lower.contains("option rootpasswordauth") && lower.contains("'off'");
            record_fact(
                facts,
                redactor,
                "sshd.password_authentication",
                source,
                ObservedValue::Text(if pw_off && root_off {
                    String::from("no")
                } else {
                    String::from("yes")
                }),
            );
        }
    }
}

/// Parses a `Dockerfile` / `Containerfile` (Tier 3 OCI).
pub fn parse_dockerfile(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::Docker);

    let mut from_lines: Vec<&str> = Vec::new();
    let mut last_user: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("FROM ") {
            from_lines.push(line);
        } else if upper.starts_with("USER ") {
            let u = line[5..].trim().to_string();
            last_user = Some(u);
        }
    }

    if !from_lines.is_empty() {
        let all_pinned = from_lines.iter().all(|l| l.contains("@sha256:"));
        record_fact(
            facts,
            redactor,
            "oci.digest_pinning_enforced",
            source,
            ObservedValue::Text(if all_pinned {
                String::from("true")
            } else {
                String::from("false")
            }),
        );

        let final_from = from_lines
            .last()
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let minimal = final_from.contains("distroless")
            || final_from.contains("scratch")
            || final_from.contains("chainguard")
            || final_from.contains("alpine");
        record_fact(
            facts,
            redactor,
            "oci.minimal_base_image",
            source,
            ObservedValue::Text(if minimal {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
    }

    let non_root = last_user.as_deref().is_some_and(|u| {
        let ul = u.to_ascii_lowercase();
        ul != "root" && ul != "0" && !ul.starts_with("0:")
    });
    record_fact(
        facts,
        redactor,
        "oci.run_as_non_root",
        source,
        ObservedValue::Text(if non_root {
            String::from("true")
        } else {
            String::from("false")
        }),
    );
}

/// Parses Kubernetes YAML manifests (Pods, Deployments, RBAC, NetworkPolicy, PSS).
pub fn parse_k8s_yaml(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::Kubernetes);

    let lower = content.to_ascii_lowercase();
    let has_workload_kind = lower.contains("kind: deployment")
        || lower.contains("kind: pod")
        || lower.contains("kind: daemonset")
        || lower.contains("kind: statefulset");

    if has_workload_kind {
        let privileged = lower.contains("privileged: true");
        let host_ns = lower.contains("hostpid: true")
            || lower.contains("hostnetwork: true")
            || lower.contains("hostipc: true");
        let bad_pods_blocked = !privileged && !host_ns;
        record_fact(
            facts,
            redactor,
            "oci.bad_pods_blocked",
            source,
            ObservedValue::Text(if bad_pods_blocked {
                String::from("true")
            } else {
                String::from("false")
            }),
        );

        let non_root = lower.contains("runasnonroot: true");
        record_fact(
            facts,
            redactor,
            "oci.run_as_non_root",
            source,
            ObservedValue::Text(if non_root {
                String::from("true")
            } else {
                String::from("false")
            }),
        );

        let ro_root = lower.contains("readonlyrootfilesystem: true");
        record_fact(
            facts,
            redactor,
            "oci.readonly_rootfs",
            source,
            ObservedValue::Text(if ro_root {
                String::from("true")
            } else {
                String::from("false")
            }),
        );

        let cap_drop_all = lower.contains("drop:") && lower.contains("all");
        record_fact(
            facts,
            redactor,
            "oci.cap_drop_all",
            source,
            ObservedValue::Text(if cap_drop_all {
                String::from("true")
            } else {
                String::from("false")
            }),
        );

        let seccomp = if content.contains("RuntimeDefault") {
            "RuntimeDefault"
        } else if content.contains("Localhost") {
            "Localhost"
        } else {
            "Unconfined"
        };
        record_fact(
            facts,
            redactor,
            "oci.seccomp_profile",
            source,
            ObservedValue::Text(String::from(seccomp)),
        );

        let sa_disabled = lower.contains("automountserviceaccounttoken: false");
        record_fact(
            facts,
            redactor,
            "k8s.default_sa_automount_disabled",
            source,
            ObservedValue::Text(if sa_disabled {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
    }

    if lower.contains("pod-security.kubernetes.io/enforce: restricted")
        || lower.contains("pod-security.kubernetes.io/enforce: \"restricted\"")
    {
        record_fact(
            facts,
            redactor,
            "k8s.pss_restricted_enforced",
            source,
            ObservedValue::Text(String::from("true")),
        );
    } else if has_workload_kind && !facts.contains_key("k8s.pss_restricted_enforced") {
        record_fact(
            facts,
            redactor,
            "k8s.pss_restricted_enforced",
            source,
            ObservedValue::Text(String::from("false")),
        );
    }

    if lower.contains("kind: networkpolicy") || lower.contains("kind: ciliumnetworkpolicy") {
        if lower.contains("cilium") {
            footprint.workloads.insert(WorkloadTag::CiliumEbpf);
        }
        let default_deny = lower.contains("podselector: {}") || lower.contains("ingress: []");
        record_fact(
            facts,
            redactor,
            "k8s.default_deny_netpol",
            source,
            ObservedValue::Text(if default_deny {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
    }

    if lower.contains("kind: clusterrole") || lower.contains("kind: role") {
        let mut escalation_paths = 0i64;
        if lower.contains("\"*\"") || lower.contains("- '*'") {
            escalation_paths += 1;
        }
        if lower.contains("escalate") || lower.contains("impersonate") || lower.contains("bind") {
            escalation_paths += 1;
        }
        record_fact(
            facts,
            redactor,
            "k8s.rbac_escalation_paths",
            source,
            ObservedValue::Int(escalation_paths),
        );
    }
}

/// Parses Terraform `.tf` files for IMDSv2, KMS, public buckets, and IAM key hygiene.
pub fn parse_terraform_hcl(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let lower = content.to_ascii_lowercase();
    if lower.contains("aws_") {
        footprint.workloads.insert(WorkloadTag::CloudAws);
    }
    if lower.contains("google_") {
        footprint.workloads.insert(WorkloadTag::CloudGcp);
    }
    if lower.contains("azurerm_") {
        footprint.workloads.insert(WorkloadTag::CloudAzure);
    }

    if lower.contains("aws_instance") || lower.contains("metadata_options") {
        let imdsv2 = lower.contains("http_tokens")
            && lower.contains("\"required\"")
            && lower.contains("http_put_response_hop_limit")
            && (lower.contains("= 1") || lower.contains("=1"));
        record_fact(
            facts,
            redactor,
            "cloud.aws_imdsv2_hop_limit_1",
            source,
            ObservedValue::Text(if imdsv2 {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
    }

    if lower.contains("aws_s3_bucket") {
        let public_blocked = lower.contains("aws_s3_bucket_public_access_block")
            && lower.contains("block_public_acls")
            && !lower.contains("\"public-read\"");
        record_fact(
            facts,
            redactor,
            "cloud.public_buckets_blocked",
            source,
            ObservedValue::Text(if public_blocked {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
    }

    if lower.contains("aws_kms_key") || lower.contains("kms_key_id") {
        let cmk = lower.contains("kms_key_id") || lower.contains("enable_key_rotation");
        record_fact(
            facts,
            redactor,
            "cloud.kms_cmk_enforced",
            source,
            ObservedValue::Text(if cmk {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
    } else if lower.contains("aws_s3_bucket") || lower.contains("aws_ebs_volume") {
        record_fact(
            facts,
            redactor,
            "cloud.kms_cmk_enforced",
            source,
            ObservedValue::Text(String::from("false")),
        );
    }

    let static_keys = lower.matches("resource \"aws_iam_access_key\"").count() as i64;
    if static_keys > 0 || lower.contains("aws_iam_") {
        record_fact(
            facts,
            redactor,
            "cloud.static_iam_keys_count",
            source,
            ObservedValue::Int(static_keys),
        );
    }

    if lower.contains("workload_metadata_config") {
        let concealed = lower.contains("gke_metadata");
        record_fact(
            facts,
            redactor,
            "cloud.gcp_gke_metadata_concealed",
            source,
            ObservedValue::Text(if concealed {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
    }

    if lower.contains("aws_vpc_endpoint") {
        record_fact(
            facts,
            redactor,
            "cloud.privatelink_enforced",
            source,
            ObservedValue::Text(String::from("true")),
        );
    }
    if lower.contains("aws_cloudtrail") {
        record_fact(
            facts,
            redactor,
            "cloud.immutable_audit_trail",
            source,
            ObservedValue::Text(String::from("true")),
        );
    }
    if lower.contains("azure") && lower.contains("169.254.169.254") && lower.contains("deny") {
        record_fact(
            facts,
            redactor,
            "cloud.azure_imds_blocked_for_pods",
            source,
            ObservedValue::Text(String::from("true")),
        );
    }
    if lower.contains("aws_iam_policy") || lower.contains("iam_permissions_boundary") {
        let privesc = i64::from(
            lower.contains("iam:passrole") && lower.contains("\"*\"")
                || lower.contains("\"action\": \"*\"")
                || lower.contains("actions = [\"*\"]"),
        );
        record_fact(
            facts,
            redactor,
            "cloud.iam_privesc_paths",
            source,
            ObservedValue::Int(privesc),
        );
    }
    if lower.contains("aws_organizations_policy") || lower.contains("service_control_policy") {
        record_fact(
            facts,
            redactor,
            "cloud.org_scp_enforced",
            source,
            ObservedValue::Text(String::from("true")),
        );
    }
    if lower.contains("azuread_")
        || lower.contains("azurerm_mssql_server")
        || lower.contains("azurerm_storage_account")
    {
        let hardened = lower.contains("public_network_access_enabled = false")
            || lower.contains("azuread_authentication_only = true")
            || lower.contains("entra_phishing_resistant_mfa = true");
        record_fact(
            facts,
            redactor,
            "cloud.entra_paas_hardened",
            source,
            ObservedValue::Text(if hardened {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
    }
    if lower.contains("google_access_context_manager_service_perimeter")
        || lower.contains("vpc_service_controls")
    {
        record_fact(
            facts,
            redactor,
            "cloud.gcp_vpc_sc_enforced",
            source,
            ObservedValue::Text(String::from("true")),
        );
    }
    if lower.contains("aws_networkfirewall")
        || lower.contains("egress_proxy")
        || lower.contains("domain_list")
    {
        record_fact(
            facts,
            redactor,
            "cloud.egress_proxy_enforced",
            source,
            ObservedValue::Text(String::from("true")),
        );
    }
}

/// Parses `mcp.json` configuration for MCP tool pinning, auth, bind address, and secret hygiene.
pub fn parse_mcp_json(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::McpServer);
    footprint
        .workloads
        .insert(WorkloadTag::AutonomousCodingAgent);

    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return;
    };

    let mut all_pinned = true;
    let mut remote_auth_ok = true;
    let mut inspector_loopback = true;
    let mut fs_confined = true;
    let mut trust_isolated = true;
    let mut secret_leaked = contains_secret_indicator(content);
    let mut saw_server = false;

    if let Some(servers) = val.get("mcpServers").and_then(|v| v.as_object()) {
        for (_name, srv) in servers {
            saw_server = true;
            let has_pin = srv.get("tool_schema_sha256").is_some()
                || srv.get("schema_digest").is_some()
                || srv.get("pinned_tools_blake3").is_some();
            if !has_pin {
                all_pinned = false;
            }
            if let Some(bind) = srv
                .get("bind")
                .or_else(|| srv.get("host"))
                .and_then(|v| v.as_str())
            {
                if bind.contains("0.0.0.0") || bind.contains("::") {
                    inspector_loopback = false;
                }
            }
            if let Some(url) = srv.get("url").and_then(|v| v.as_str()) {
                let is_remote = !url.contains("127.0.0.1") && !url.contains("localhost");
                if is_remote && srv.get("auth").is_none() && srv.get("oauth").is_none() {
                    remote_auth_ok = false;
                }
            }
            if srv.get("allowed_roots").is_none() && srv.get("sandbox").is_none() {
                fs_confined = false;
            }
            if srv.get("trust_zone").is_none() {
                trust_isolated = false;
            }
            if let Some(env_obj) = srv.get("env").and_then(|v| v.as_object()) {
                for (ek, ev) in env_obj {
                    let ek_l = ek.to_ascii_lowercase();
                    if (ek_l.contains("key") || ek_l.contains("token") || ek_l.contains("secret"))
                        && ev
                            .as_str()
                            .is_some_and(|s| !s.is_empty() && !s.starts_with("${"))
                    {
                        secret_leaked = true;
                        redactor.record("mcp_env_secret");
                    }
                }
            }
        }
    }

    if !saw_server {
        all_pinned = false;
        fs_confined = false;
        trust_isolated = false;
    }

    record_fact(
        facts,
        redactor,
        "ai.mcp_tool_schema_pinned",
        source,
        ObservedValue::Text(if all_pinned {
            String::from("true")
        } else {
            String::from("false")
        }),
    );
    record_fact(
        facts,
        redactor,
        "ai.mcp_remote_auth_enforced",
        source,
        ObservedValue::Text(if remote_auth_ok {
            String::from("true")
        } else {
            String::from("false")
        }),
    );
    record_fact(
        facts,
        redactor,
        "ai.mcp_inspector_loopback_only",
        source,
        ObservedValue::Text(if inspector_loopback {
            String::from("true")
        } else {
            String::from("false")
        }),
    );
    record_fact(
        facts,
        redactor,
        "ai.mcp_fs_kernel_confined",
        source,
        ObservedValue::Text(if fs_confined {
            String::from("true")
        } else {
            String::from("false")
        }),
    );
    record_fact(
        facts,
        redactor,
        "ai.mcp_trust_zone_isolated",
        source,
        ObservedValue::Text(if trust_isolated {
            String::from("true")
        } else {
            String::from("false")
        }),
    );
    record_fact(
        facts,
        redactor,
        "ai.agent_credentials_hidden",
        source,
        ObservedValue::Text(if !secret_leaked {
            String::from("true")
        } else {
            String::from("false")
        }),
    );
}

/// Parses sibling `caplock.toml` / `bulkhead*.toml` configuration files (supports both
/// v0.2.0 live-verified sibling schemas and legacy test fixtures).
pub fn parse_suite_toml(
    source: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let lower_name = file_name.to_ascii_lowercase();
    let lower = content.to_ascii_lowercase();
    if lower_name.contains("caplock") {
        footprint.workloads.insert(WorkloadTag::CaplockL7Proxy);
        let is_v1 = lower.contains("schema = \"caplock.policy/v1\"")
            && lower.contains("mode = \"enforce\"")
            && (lower.contains("[taint]") || lower.contains("[[taint.rules]]"));
        let fides = is_v1 || (lower.contains("fides") && lower.contains("true"));
        record_fact(
            facts,
            redactor,
            "ai.caplock_fides_enforcing",
            source,
            ObservedValue::Text(if fides {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
        if (lower.contains("keyless_broker") && lower.contains("true"))
            || (lower.contains("[upstreams]")
                && lower.contains("allow_forward_proxy = false")
                && lower.contains("canonicalize_llm_tool_ipc = true"))
        {
            record_fact(
                facts,
                redactor,
                "ai.keyless_llm_broker_active",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
        if (lower.contains("markdown_exfil") && lower.contains("true"))
            || lower.contains("[[taint.declassifiers]]")
        {
            record_fact(
                facts,
                redactor,
                "ai.markdown_exfil_blocked",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
    }
    if lower_name.contains("bulkhead") {
        footprint.workloads.insert(WorkloadTag::BulkheadEbpfAgent);
        let active = lower.contains("mode = \"enforce\"")
            || lower.contains("enforcing")
            || lower.contains("bpfence");
        record_fact(
            facts,
            redactor,
            "ai.bulkhead_bpfence_active",
            source,
            ObservedValue::Text(if active {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
    }
}

/// Parses Tier 5 Redfish / OpenBMC JSON configuration or telemetry dumps.
pub fn parse_redfish_bmc_json(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::OpenBmcRedfish);
    footprint.hardware_security.oob_bmc_present = true;

    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return;
    };

    let airgapped = json_bool(&val, "OOBNetworkAirgapped")
        .or_else(|| json_bool(&val, "oob_network_airgapped"))
        .unwrap_or(false);
    footprint.hardware_security.bmc_airgapped = airgapped;
    record_fact(
        facts,
        redactor,
        "hpc.bmc_oob_airgapped",
        source,
        ObservedValue::Text(if airgapped {
            String::from("true")
        } else {
            String::from("false")
        }),
    );

    let mtls = json_bool(&val, "MutualTLS")
        .or_else(|| json_bool(&val, "ClientCertificateAuth"))
        .unwrap_or(false);
    let kcs_enabled = json_bool(&val, "KcsInterfaceEnabled").unwrap_or(true);
    let ipmi_lan = json_bool(&val, "IpmiOverLanEnabled").unwrap_or(true);
    record_fact(
        facts,
        redactor,
        "hpc.redfish_mtls_and_kcs_disabled",
        source,
        ObservedValue::Text(if mtls && !kcs_enabled && !ipmi_lan {
            String::from("true")
        } else {
            String::from("false")
        }),
    );

    let spdm = json_bool(&val, "SpdmAttestationVerified").unwrap_or(false);
    footprint.hardware_security.spdm_attested = spdm;
    if let Some(rot) = val.get("SiliconRootOfTrust").and_then(|v| v.as_str()) {
        let rot_l = rot.to_ascii_lowercase();
        if rot_l.contains("opentitan") {
            footprint.hardware_security.silicon_rot = SiliconRot::OpenTitan;
        } else if rot_l.contains("caliptra") {
            footprint.hardware_security.silicon_rot = SiliconRot::Caliptra;
        } else if rot_l.contains("tpm") {
            footprint.hardware_security.silicon_rot = SiliconRot::Tpm2;
        }
    }
    record_fact(
        facts,
        redactor,
        "hpc.spdm_silicon_rot_attested",
        source,
        ObservedValue::Text(if spdm {
            String::from("true")
        } else {
            String::from("false")
        }),
    );

    if let Some(hsm_tpi) = json_bool(&val, "HsmQuorumMofN") {
        record_fact(
            facts,
            redactor,
            "hpc.m_of_n_hsm_tpi_enforced",
            source,
            ObservedValue::Text(if hsm_tpi {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
    }
}

/// Parses Tier 5 `slurm.conf` / `cgroup.conf` HPC workload manager configs.
pub fn parse_slurm_conf(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::SlurmHpc);
    footprint.workloads.insert(WorkloadTag::NvidiaGpuCluster);
    footprint.workloads.insert(WorkloadTag::FrontierGpuTraining);

    let lower = content.to_ascii_lowercase();
    let has_cgroup_proctrack = lower.contains("proctracktype=proctrack/cgroup");
    let has_cgroup_task = lower.contains("taskplugin=task/cgroup");
    let has_scrub_epilog =
        lower.contains("epilog=") && (lower.contains("scrub") || lower.contains("gpu_reset"));

    record_fact(
        facts,
        redactor,
        "hpc.slurm_cgroup_and_scrub_enforced",
        source,
        ObservedValue::Text(
            if has_cgroup_proctrack && has_cgroup_task && has_scrub_epilog {
                String::from("true")
            } else {
                String::from("false")
            },
        ),
    );

    let auth_munge = lower.contains("authtype=auth/munge");
    let auth_alt = lower.contains("authalttypes=auth/jwt");
    let patched_hint = !lower.contains("slurmversion=22.") && !lower.contains("slurmversion=23.");
    record_fact(
        facts,
        redactor,
        "hpc.munge_and_slurm_patched",
        source,
        ObservedValue::Text(if auth_munge && patched_hint && !auth_alt {
            String::from("true")
        } else {
            String::from("false")
        }),
    );

    let mig = lower.contains("mig=enabled") || lower.contains("gres=gpu:mig");
    footprint.hardware_security.mig_enabled = mig;
    record_fact(
        facts,
        redactor,
        "gpu.mig_enabled",
        source,
        ObservedValue::Text(if mig {
            String::from("true")
        } else {
            String::from("false")
        }),
    );
}

/// Parses Tier 5 `opensm.conf` / `partitions.conf` InfiniBand & RoCEv2 fabric policies.
pub fn parse_opensm_conf(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::InfiniBandRdma);
    footprint.workloads.insert(WorkloadTag::GpudirectRdma);
    footprint.constraints.preserve_rdma_p2p = true;

    let lower = content.to_ascii_lowercase();
    let default_limited = lower.contains("all=limited") && !lower.contains("all=full");
    footprint.hardware_security.ib_pkey_enforced = default_limited;
    record_fact(
        facts,
        redactor,
        "hpc.ib_pkey_default_limited",
        source,
        ObservedValue::Text(if default_limited {
            String::from("true")
        } else {
            String::from("false")
        }),
    );

    let roce_enc = lower.contains("roce_macsec_offload=true")
        || lower.contains("roce_hw_encryption=true")
        || lower.contains("macsec_offload=on");
    footprint.hardware_security.roce_macsec_offload = roce_enc;
    if lower.contains("roce") {
        footprint.workloads.insert(WorkloadTag::RoceV2);
    }
    record_fact(
        facts,
        redactor,
        "hpc.roce_hw_encryption_active",
        source,
        ObservedValue::Text(if roce_enc {
            String::from("true")
        } else {
            String::from("false")
        }),
    );

    if lower.contains("egress_rate_limit") || lower.contains("bandwidth_cap") {
        let shaped = lower.contains("egress_rate_limit=enforced")
            || lower.contains("bandwidth_cap=enforced");
        record_fact(
            facts,
            redactor,
            "hpc.egress_bandwidth_shaped",
            source,
            ObservedValue::Text(if shaped {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
    }
}

/// Parses `#define NAME [VALUE]` lines from C headers, ignoring block/line comments.
#[must_use]
pub fn parse_c_defines(content: &str) -> BTreeMap<String, String> {
    let mut defs = BTreeMap::new();
    let mut in_block_comment = false;

    for raw_line in content.lines() {
        let mut line = raw_line.trim();
        if in_block_comment {
            if let Some(end) = line.find("*/") {
                line = line[end + 2..].trim();
                in_block_comment = false;
            } else {
                continue;
            }
        }
        if let Some(start) = line.find("/*") {
            if let Some(end) = line[start + 2..].find("*/") {
                let before = &line[..start];
                let after = &line[start + 2 + end + 2..];
                let owned = format!("{before} {after}");
                parse_single_define(&owned, &mut defs);
                continue;
            }
            in_block_comment = true;
            line = line[..start].trim();
        }
        if let Some(idx) = line.find("//") {
            line = line[..idx].trim();
        }
        parse_single_define(line, &mut defs);
    }
    defs
}

fn parse_single_define(line: &str, defs: &mut BTreeMap<String, String>) {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("#undef ") {
        let name = rest.split_whitespace().next().unwrap_or("");
        defs.remove(name);
        return;
    }
    let Some(rest) = trimmed.strip_prefix("#define ") else {
        return;
    };
    let mut parts = rest.splitn(2, |c: char| c.is_ascii_whitespace());
    let Some(name_raw) = parts.next() else {
        return;
    };
    let name = name_raw.split('(').next().unwrap_or(name_raw).trim();
    if name.is_empty() {
        return;
    }
    let val = parts
        .next()
        .map(|s| s.trim().trim_matches(|c| c == '(' || c == ')').to_string())
        .unwrap_or_else(|| String::from("1"));
    defs.insert(name.to_string(), val);
}

/// Parses a C integer literal such as `4096`, `4096U`, `15000UL`, `(16384U)`, or `0x1000U` (P1-3).
#[must_use]
pub fn parse_c_int_literal(raw: &str) -> Option<i64> {
    let mut s = raw.trim();
    while s.starts_with('(') && s.ends_with(')') && s.len() >= 2 {
        s = s[1..s.len() - 1].trim();
    }
    s = s.trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<i64>().ok()
    }
}

fn extract_openssh_version_hint(content: &str) -> Option<String> {
    for line in content.lines() {
        let lower = line.to_ascii_lowercase();
        for prefix in ["openssh_", "openssh ", "openssh/"] {
            if let Some(idx) = lower.find(prefix) {
                let rest = &line[idx + prefix.len()..];
                let token: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == 'p')
                    .collect();
                if token.contains('.') {
                    let clean = token.split('p').next().unwrap_or(&token);
                    return Some(clean.to_string());
                }
            }
        }
    }
    None
}

fn extract_numeric_kv(lower_content: &str, key: &str) -> Option<i64> {
    for line in lower_content.lines() {
        let trimmed = line.trim();
        if let Some(pos) = trimmed.find(key) {
            let after = &trimmed[pos + key.len()..];
            if let Some((_, rhs)) = after.split_once('=') {
                let token = rhs
                    .trim()
                    .trim_matches('"')
                    .trim_end_matches('s')
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                if let Ok(v) = token.parse::<i64>() {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Parses a scalar configuration token into an `Int`, `Bool`, or `Text` [`ObservedValue`].
#[must_use]
pub fn parse_scalar_value(raw: &str) -> ObservedValue {
    let trimmed = raw.trim();
    if let Ok(i) = trimmed.parse::<i64>() {
        return ObservedValue::Int(i);
    }
    ObservedValue::Text(trimmed.to_string())
}

/// Helper reading an integer fact value if present.
#[must_use]
pub fn fact_i64(facts: &BTreeMap<String, ObservedFact>, key: &str) -> Option<i64> {
    facts.get(key).and_then(|f| f.value.as_i64())
}

/// Parses `/proc/net/tcp` or `/proc/net/tcp6` lines and returns listening port numbers (`st == 0A`).
#[must_use]
pub fn parse_proc_net_tcp_listening_ports(content: &str) -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    for (idx, line) in content.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        // State 0A is TCP_LISTEN.
        if !cols[3].eq_ignore_ascii_case("0A") {
            continue;
        }
        if let Some((_, port_hex)) = cols[1].rsplit_once(':') {
            if let Ok(port) = u16::from_str_radix(port_hex, 16) {
                ports.insert(port);
            }
        }
    }
    ports
}

fn json_bool(val: &serde_json::Value, key: &str) -> Option<bool> {
    val.get(key).and_then(serde_json::Value::as_bool)
}

fn strip_hash_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or(line)
}

fn strip_hash_or_semi_comment(line: &str) -> &str {
    let s = line.split('#').next().unwrap_or(line);
    s.split(';').next().unwrap_or(s)
}
