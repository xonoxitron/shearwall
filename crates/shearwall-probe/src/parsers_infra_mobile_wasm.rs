//! Pure-Rust parsers for:
//! - Domain 19: Mobile Endpoints (`Android` / `iOS` / `MDM` / `network_security_config.xml`)
//! - Domain 20: Network Core & PKI (`BGP/RPKI`, `DNS/DNSSEC/DoT`, `SPF/DKIM/DMARC/MTA-STS/DANE`,
//!   `PKI/HSM/Vault/OpenBao`, `SPIFFE/SPIRE`, `Chrony NTS`, `PQC ML-KEM/ML-DSA`)
//! - Domain 22 (Wasm): `Wasmtime`/`WASI Preview 2`/`.wit` sandboxes
//! - Domain 18 (Frontier Storage & Vault): `Lustre`, `NVMe-oF`, `Ceph`, `Weight Vault`, `WORM Audit`
//! - Domain 10 & Host Offline Policies: Cross-OS (`Windows`, `macOS`, `FreeBSD`, `Linux Desktop`)
//!   and offline `boot-hardware.json` / `host-security.json` evidence files.

use std::collections::BTreeMap;

use serde_json::Value;
use shearwall_core::{ObservedFact, ObservedValue, OsKind, SystemFootprint, WorkloadTag};

use crate::parsers::record_fact;
use crate::redaction::Redactor;

/// Parses Domain 19 Mobile Endpoint configs (`android-policy.json`, `ios-mdm.plist`,
/// `network_security_config.xml`, `mobile-policy.json`).
pub fn parse_mobile_config(
    source: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let lower_name = file_name.to_ascii_lowercase();
    let lower = content.to_ascii_lowercase();

    if lower_name == "network_security_config.xml" {
        footprint.workloads.insert(WorkloadTag::MobileAndroid);
        let no_cleartext = lower.contains("cleartexttrafficpermitted=\"false\"");
        let ct_or_pin = lower.contains("pin-set") || lower.contains("certificate-transparency");
        let no_user_ca = !lower.contains("certificates src=\"user\"");
        record_fact(
            facts,
            redactor,
            "mobile.network_sec_config_ct",
            source,
            ObservedValue::Text(if no_cleartext && ct_or_pin && no_user_ca {
                String::from("enforced")
            } else {
                String::from("permissive")
            }),
        );
        return;
    }

    if lower_name.ends_with(".plist") && (lower_name.contains("ios") || lower_name.contains("mdm"))
    {
        footprint.os = OsKind::Ios;
        footprint.workloads.insert(WorkloadTag::MobileIos);
        if lower.contains("lockdownmode") || lower.contains("blastdoor") {
            record_fact(
                facts,
                redactor,
                "mobile.ios_lockdown_blastdoor",
                source,
                ObservedValue::Text(String::from("enabled")),
            );
        }
        if lower.contains("secureenclave")
            || lower.contains("ksecattraccessibleafterfirstunlockthisdeviceonly")
        {
            record_fact(
                facts,
                redactor,
                "mobile.ios_secure_enclave_keychain",
                source,
                ObservedValue::Text(String::from("enforced")),
            );
        }
        if lower.contains("supervised") && lower.contains("attestation") {
            record_fact(
                facts,
                redactor,
                "mobile.mdm_supervised_attest",
                source,
                ObservedValue::Text(String::from("enforced")),
            );
        }
        if lower.contains("alwaysonvpn") || lower.contains("dnssettings") {
            record_fact(
                facts,
                redactor,
                "mobile.always_on_vpn_encrypted_dns",
                source,
                ObservedValue::Text(String::from("enforced")),
            );
        }
        return;
    }

    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return;
    };
    if lower_name.contains("android") || val.get("android_avb2_rollback").is_some() {
        footprint.os = OsKind::Android;
        footprint.workloads.insert(WorkloadTag::MobileAndroid);
    }
    if lower_name.contains("ios") || val.get("ios_lockdown_blastdoor").is_some() {
        footprint.os = OsKind::Ios;
        footprint.workloads.insert(WorkloadTag::MobileIos);
    }

    let mapping: &[(&str, &str, &str)] = &[
        (
            "android_avb2_rollback",
            "mobile.android_avb2_rollback",
            "enforced",
        ),
        (
            "android_strongbox_keymint",
            "mobile.android_strongbox_keymint",
            "enforced",
        ),
        ("android_mte_scudo", "mobile.android_mte_scudo", "enabled"),
        (
            "android_selinux_work_profile",
            "mobile.android_selinux_work_profile",
            "enforced",
        ),
        (
            "network_sec_config_ct",
            "mobile.network_sec_config_ct",
            "enforced",
        ),
        (
            "ios_lockdown_blastdoor",
            "mobile.ios_lockdown_blastdoor",
            "enabled",
        ),
        (
            "ios_secure_enclave_keychain",
            "mobile.ios_secure_enclave_keychain",
            "enforced",
        ),
        (
            "mdm_supervised_attest",
            "mobile.mdm_supervised_attest",
            "enforced",
        ),
        (
            "passkey_fido2_enforced",
            "mobile.passkey_fido2_enforced",
            "enforced",
        ),
        (
            "always_on_vpn_encrypted_dns",
            "mobile.always_on_vpn_encrypted_dns",
            "enforced",
        ),
    ];
    for &(json_key, fact_key, ok_val) in mapping {
        if let Some(b) = val.get(json_key).and_then(Value::as_bool) {
            record_fact(
                facts,
                redactor,
                fact_key,
                source,
                ObservedValue::Text(if b { ok_val } else { "disabled" }.to_string()),
            );
        }
    }
}

/// Parses Domain 20 BGP, DNS, Email, PKI/HSM/Vault, SPIFFE/SPIRE, Chrony NTS, and PQC configs.
pub fn parse_infra_core_pki(
    source: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let lower_name = file_name.to_ascii_lowercase();
    let lower = content.to_ascii_lowercase();

    // BGP routers (`frr.conf`, `bird.conf`)
    if lower_name == "frr.conf" || lower_name == "bird.conf" {
        footprint.workloads.insert(WorkloadTag::BgpRouter);
        let rpki_drop = (lower.contains("rpki") || lower.contains("roa_check"))
            && (lower.contains("rpki invalid") || lower.contains("roa_invalid"))
            && (lower.contains("deny") || lower.contains("reject"));
        record_fact(
            facts,
            redactor,
            "infra.bgp_rpki_roa_rov",
            source,
            ObservedValue::Text(if rpki_drop { "enforced" } else { "disabled" }.to_string()),
        );
        record_fact(
            facts,
            redactor,
            "net.bgp_rpki_rov",
            source,
            ObservedValue::Text(
                if rpki_drop {
                    "drop_invalid"
                } else {
                    "disabled"
                }
                .to_string(),
            ),
        );
        let gtsm_max = (lower.contains("ttl-security") || lower.contains("ttl security"))
            && (lower.contains("maximum-prefix") || lower.contains("import limit"))
            && (lower.contains("tcp-ao") || lower.contains("password"));
        record_fact(
            facts,
            redactor,
            "infra.bgp_gtsm_tcp_ao_maxprefix",
            source,
            ObservedValue::Text(if gtsm_max { "enforced" } else { "partial" }.to_string()),
        );
        return;
    }

    // DNS resolvers (`unbound.conf`, `named.conf`, `resolved.conf`)
    if lower_name == "unbound.conf" || lower_name == "named.conf" || lower_name == "resolved.conf" {
        footprint.workloads.insert(WorkloadTag::DnsResolver);
        let dnssec_qname = (lower.contains("auto-trust-anchor-file")
            || lower.contains("dnssec-validation auto")
            || lower.contains("dnssec=yes"))
            && (lower.contains("qname-minimisation: yes")
                || lower.contains("qname-minimization strict")
                || lower.contains("dnsovertls=yes"));
        record_fact(
            facts,
            redactor,
            "infra.dns_dnssec_qname_min",
            source,
            ObservedValue::Text(if dnssec_qname { "enforced" } else { "partial" }.to_string()),
        );
        let dot = lower.contains("dnsovertls=yes")
            || lower.contains("tls-upstream: yes")
            || lower.contains("forward-tls-upstream: yes");
        record_fact(
            facts,
            redactor,
            "dns.dnssec_and_dot",
            source,
            ObservedValue::Text(
                if dnssec_qname && dot {
                    "enforced"
                } else {
                    "partial"
                }
                .to_string(),
            ),
        );
        return;
    }

    // Email authentication (`email-auth.json`, `dmarc.txt`, `mta-sts.txt`, `main.cf`)
    if lower_name == "main.cf"
        || lower_name.contains("dmarc")
        || lower_name.contains("mta-sts")
        || lower_name.contains("email-auth")
    {
        footprint.workloads.insert(WorkloadTag::MailServer);
        if lower.contains("v=dmarc1") && lower.contains("p=reject")
            || lower.contains("dmarc_reject\": true")
        {
            record_fact(
                facts,
                redactor,
                "infra.email_spf_dkim_dmarc_reject",
                source,
                ObservedValue::Text(String::from("enforced")),
            );
        }
        if lower.contains("mode: enforce") && lower.contains("version: stsv1")
            || lower.contains("mta_sts_dane\": true")
        {
            record_fact(
                facts,
                redactor,
                "infra.email_mta_sts_dane_tlsrpt",
                source,
                ObservedValue::Text(String::from("enforced")),
            );
        }
        if lower.contains("smtpd_relay_restrictions") && lower.contains("reject_unauth_destination")
            || lower.contains("open_relay_blocked\": true")
        {
            record_fact(
                facts,
                redactor,
                "infra.smtp_open_relay_and_bimi",
                source,
                ObservedValue::Text(String::from("enforced")),
            );
        }
        return;
    }

    // Vault / OpenBao (`vault.hcl`, `openbao.hcl`)
    if lower_name == "vault.hcl" || lower_name == "openbao.hcl" {
        footprint.workloads.insert(WorkloadTag::PkiHsmVault);
        let auto_unseal = lower.contains("seal \"pkcs11\"")
            || lower.contains("seal \"awskms\"")
            || lower.contains("seal \"gcpckms\"")
            || lower.contains("seal \"azurekeyvault\"");
        let mlock = !lower.contains("disable_mlock = true") || auto_unseal;
        record_fact(
            facts,
            redactor,
            "infra.vault_auto_unseal_dynamic_secrets",
            source,
            ObservedValue::Text(
                if auto_unseal && mlock {
                    "enforced"
                } else {
                    "manual_or_unhardened"
                }
                .to_string(),
            ),
        );
        let audit_fc = lower.contains("audit")
            && !lower.contains("allow_audit_log_prefixing = true")
            && lower.contains("tls_min_version = \"tls13\"");
        record_fact(
            facts,
            redactor,
            "infra.vault_audit_fail_closed",
            source,
            ObservedValue::Text(if audit_fc { "enforced" } else { "unverified" }.to_string()),
        );
        return;
    }

    // SPIFFE / SPIRE (`spire-server.conf`, `spire-agent.conf`)
    if lower_name.contains("spire") {
        footprint.workloads.insert(WorkloadTag::SpiffeSpire);
        let short_ttl = lower.contains("default_x509_svid_ttl")
            || lower.contains("svid_ttl = \"1h\"")
            || lower.contains("trust_domain");
        record_fact(
            facts,
            redactor,
            "infra.spiffe_short_lived_svid",
            source,
            ObservedValue::Text(if short_ttl { "enforced" } else { "default" }.to_string()),
        );
        record_fact(
            facts,
            redactor,
            "k8s.spiffe_spire_mtls",
            source,
            ObservedValue::Text(if short_ttl { "true" } else { "false" }.to_string()),
        );
        if lower.contains("tpm_devid") || lower.contains("spdm") || lower.contains("aws_iid") {
            record_fact(
                facts,
                redactor,
                "hpc.spiffe_hardware_attested",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
        return;
    }

    // Chrony NTS (`chrony.conf`)
    if lower_name == "chrony.conf" {
        let nts = lower.contains(" nts") && lower.contains("ntsdumpdir");
        record_fact(
            facts,
            redactor,
            "infra.ntp_nts_authenticated",
            source,
            ObservedValue::Text(if nts { "enforced" } else { "unauthenticated" }.to_string()),
        );
        record_fact(
            facts,
            redactor,
            "time.nts_enabled",
            source,
            ObservedValue::Text(if nts { "true" } else { "false" }.to_string()),
        );
        return;
    }

    // WireGuard / MACsec network files (`wg0.conf`, `wireguard.conf`, `macsec.conf`)
    if lower_name.contains("wireguard")
        || lower_name.starts_with("wg") && lower_name.ends_with(".conf")
    {
        if lower.contains("[interface]") && lower.contains("[peer]") {
            record_fact(
                facts,
                redactor,
                "net.east_west_l3_encrypted",
                source,
                ObservedValue::Text(String::from("wireguard_or_ipsec")),
            );
            record_fact(
                facts,
                redactor,
                "net.wireguard_mgmt_only",
                source,
                ObservedValue::Text(String::from("enabled")),
            );
        }
        return;
    }
    if lower_name.contains("macsec") {
        if lower.contains("gcm-aes-xpn-256") || lower.contains("gcm_aes_256") {
            record_fact(
                facts,
                redactor,
                "net.l2_macsec_enabled",
                source,
                ObservedValue::Text(String::from("gcm_aes_256")),
            );
        }
        return;
    }

    // PKI / HSM / PQC JSON policy files (`pki-hsm-policy.json`, `pqc-policy.json`)
    if let Ok(val) = serde_json::from_str::<Value>(content) {
        if lower_name.contains("pki") || lower_name.contains("hsm") || lower_name.contains("pqc") {
            footprint.workloads.insert(WorkloadTag::PkiHsmVault);
            let pairs: &[(&str, &str)] = &[
                ("acme_short_lived_caa", "infra.acme_short_lived_caa"),
                ("pki_offline_root_ca", "infra.pki_offline_root_ca"),
                ("hsm_fips140_3_l3_keys", "infra.hsm_fips140_3_l3_keys"),
                ("ct_monitoring_revocation", "infra.ct_monitoring_revocation"),
                ("pqc_hybrid_tls_mlkem", "infra.pqc_hybrid_tls_mlkem"),
                (
                    "pqc_mldsa_code_signing_ready",
                    "infra.pqc_mldsa_code_signing_ready",
                ),
                (
                    "vault_auto_unseal_dynamic_secrets",
                    "infra.vault_auto_unseal_dynamic_secrets",
                ),
                ("vault_audit_fail_closed", "infra.vault_audit_fail_closed"),
                ("spiffe_short_lived_svid", "infra.spiffe_short_lived_svid"),
                ("ntp_nts_authenticated", "infra.ntp_nts_authenticated"),
                ("bgp_rpki_roa_rov", "infra.bgp_rpki_roa_rov"),
                (
                    "bgp_gtsm_tcp_ao_maxprefix",
                    "infra.bgp_gtsm_tcp_ao_maxprefix",
                ),
                ("dns_dnssec_qname_min", "infra.dns_dnssec_qname_min"),
                (
                    "email_spf_dkim_dmarc_reject",
                    "infra.email_spf_dkim_dmarc_reject",
                ),
                (
                    "email_mta_sts_dane_tlsrpt",
                    "infra.email_mta_sts_dane_tlsrpt",
                ),
                ("smtp_open_relay_and_bimi", "infra.smtp_open_relay_and_bimi"),
            ];
            for &(jk, fk) in pairs {
                if let Some(b) = val.get(jk).and_then(Value::as_bool) {
                    record_fact(
                        facts,
                        redactor,
                        fk,
                        source,
                        ObservedValue::Text(if b { "enforced" } else { "disabled" }.to_string()),
                    );
                }
            }
        }
    }
}

/// Parses Domain 22 WebAssembly / WASI Preview 2 runtime policy files (`wasmtime.toml`,
/// `wasm-policy.toml`, `*.wit`).
pub fn parse_wasm_policy(
    source: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::WasmRuntime);
    let lower_name = file_name.to_ascii_lowercase();
    let lower = content.to_ascii_lowercase();

    if lower_name.ends_with(".wit") {
        let typed = lower.contains("interface ") && lower.contains("world ");
        record_fact(
            facts,
            redactor,
            "wasm.wit_typed_component_boundary",
            source,
            ObservedValue::Text(if typed { "enforced" } else { "untyped" }.to_string()),
        );
        return;
    }

    let checks: &[(&str, bool)] = &[
        (
            "wasm.fuel_and_epoch_interruption",
            lower.contains("consume_fuel = true") && lower.contains("epoch_interruption = true"),
        ),
        (
            "wasm.linear_memory_ceiling_guards",
            lower.contains("max_memory_size") && lower.contains("memory_guard_size"),
        ),
        (
            "wasm.wasi_preview2_capability_only",
            lower.contains("wasi_preview2 = true") && lower.contains("inherit_env = false"),
        ),
        (
            "wasm.zero_import_pure_transducer",
            lower.contains("zero_import_transducer = true"),
        ),
        (
            "wasm.wit_typed_component_boundary",
            lower.contains("component_model = true") || lower.contains("wit_strict = true"),
        ),
        (
            "wasm.spectre_bounds_mitigations",
            lower.contains("cranelift_spectre_mitigations = true")
                || lower.contains("memory_init_cow = true"),
        ),
        (
            "wasm.aot_signed_no_rwx_jit",
            lower.contains("aot_only = true") && lower.contains("allow_rwx_jit = false"),
        ),
        (
            "wasm.tenant_memory_zero_on_reuse",
            lower.contains("zero_memory_on_reuse = true")
                || lower.contains("pooling_memory_keep_resident = 0"),
        ),
    ];
    for &(fact_key, ok) in checks {
        if ok || lower.contains(fact_key.strip_prefix("wasm.").unwrap_or(fact_key)) {
            record_fact(
                facts,
                redactor,
                fact_key,
                source,
                ObservedValue::Text(if ok { "enforced" } else { "disabled" }.to_string()),
            );
        }
    }
}

/// Parses Domain 18 Frontier HPC storage, weight vault, and WORM audit policies
/// (`lustre.conf`, `nvmeof.conf`, `ceph.conf`, `weight-vault.json`, `audit-worm.conf`).
pub fn parse_frontier_storage_and_vault(
    source: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let lower_name = file_name.to_ascii_lowercase();
    let lower = content.to_ascii_lowercase();

    if lower_name.contains("lustre") {
        footprint.workloads.insert(WorkloadTag::ModelWeightVault);
        footprint.custom_tags.insert(String::from("lustre_storage"));
        let ok = lower.contains("ssk") && lower.contains("fscrypt");
        record_fact(
            facts,
            redactor,
            "hpc.lustre_ssk_fscrypt_enabled",
            source,
            ObservedValue::Text(if ok { "true" } else { "false" }.to_string()),
        );
        return;
    }
    if lower_name.contains("nvmeof") || lower_name.contains("nvme-of") {
        footprint.workloads.insert(WorkloadTag::ModelWeightVault);
        footprint.custom_tags.insert(String::from("nvmeof_storage"));
        let ok = lower.contains("tls") && lower.contains("dhchap");
        record_fact(
            facts,
            redactor,
            "hpc.nvmeof_tls13_dhchap",
            source,
            ObservedValue::Text(if ok { "true" } else { "false" }.to_string()),
        );
        return;
    }
    if lower_name.contains("ceph") {
        footprint.workloads.insert(WorkloadTag::ModelWeightVault);
        footprint.custom_tags.insert(String::from("ceph_storage"));
        let ok = lower.contains("ms_cluster_mode = secure")
            && (lower.contains("dmcrypt = true") || lower.contains("osd_dmcrypt"));
        record_fact(
            facts,
            redactor,
            "hpc.ceph_msgr2_secure_dmcrypt",
            source,
            ObservedValue::Text(if ok { "true" } else { "false" }.to_string()),
        );
        return;
    }
    if lower_name.contains("weight-vault") || lower_name.contains("audit-worm") {
        footprint.workloads.insert(WorkloadTag::ModelWeightVault);
        footprint.workloads.insert(WorkloadTag::FrontierGpuTraining);
        if let Ok(val) = serde_json::from_str::<Value>(content) {
            let map: &[(&str, &str)] = &[
                ("weight_vault_centralized", "hpc.weight_vault_centralized"),
                ("m_of_n_hsm_tpi_enforced", "hpc.m_of_n_hsm_tpi_enforced"),
                ("egress_bandwidth_shaped", "hpc.egress_bandwidth_shaped"),
                (
                    "sl5_airgap_supply_chain_verified",
                    "hpc.sl5_airgap_supply_chain_verified",
                ),
                ("spiffe_hardware_attested", "hpc.spiffe_hardware_attested"),
                (
                    "worm_insider_telemetry_active",
                    "hpc.worm_insider_telemetry_active",
                ),
                (
                    "lustre_ssk_fscrypt_enabled",
                    "hpc.lustre_ssk_fscrypt_enabled",
                ),
                ("nvmeof_tls13_dhchap", "hpc.nvmeof_tls13_dhchap"),
                ("ceph_msgr2_secure_dmcrypt", "hpc.ceph_msgr2_secure_dmcrypt"),
            ];
            for &(jk, fk) in map {
                if let Some(b) = val.get(jk).and_then(Value::as_bool) {
                    record_fact(
                        facts,
                        redactor,
                        fk,
                        source,
                        ObservedValue::Text(if b { "true" } else { "false" }.to_string()),
                    );
                }
            }
        } else if lower.contains("worm_immutable = true") {
            record_fact(
                facts,
                redactor,
                "hpc.worm_insider_telemetry_active",
                source,
                ObservedValue::Text(String::from("true")),
            );
        }
    }
}

/// Parses offline Cross-OS (`windows-policy.json`, `macos-policy.json`, `freebsd-policy.json`)
/// and host hardware/boot/security policy snapshots (`boot-hardware.json`, `host-security.json`).
pub fn parse_cross_os_and_host_policy(
    source: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let lower_name = file_name.to_ascii_lowercase();
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return;
    };

    if lower_name.contains("windows") {
        footprint.os = OsKind::Windows;
        footprint.custom_tags.insert(String::from("windows_ad"));
        let pairs: &[(&str, &str, &str)] = &[
            (
                "adcs_hardened",
                "windows.adcs.hardened",
                "strong_binding_no_esc",
            ),
            (
                "ad_kerberos_hardened",
                "windows.ad.kerberos_hardened",
                "aes256_no_unconstrained",
            ),
            (
                "vbs_hvci_credguard_ppl",
                "windows.vbs_hvci_credguard_ppl",
                "running",
            ),
            (
                "wdac_and_driver_blocklist",
                "windows.wdac_and_driver_blocklist",
                "enforced",
            ),
            (
                "powershell_clm_sbl",
                "windows.powershell_clm_sbl",
                "constrained_logged",
            ),
            (
                "ad_tier0_paw_silos",
                "windows.ad.tier0_paw_silos",
                "enforced",
            ),
            (
                "smb_ldap_epa_ntlm",
                "windows.smb_ldap_epa_ntlm",
                "signed_epa_ntlm_restricted",
            ),
            (
                "bitlocker_no_smbv1",
                "windows.bitlocker_no_smbv1",
                "enforced",
            ),
        ];
        apply_bool_text_map(&val, pairs, source, facts, redactor);
        return;
    }

    if lower_name.contains("macos") {
        footprint.os = OsKind::MacOs;
        let pairs: &[(&str, &str, &str)] = &[
            (
                "sip_ssv_amfi_gatekeeper",
                "macos.sip_ssv_amfi_gatekeeper",
                "enabled",
            ),
            (
                "filevault_and_alf",
                "macos.filevault_and_alf",
                "enabled_stealth",
            ),
            ("santa_and_tcc_mdm", "macos.santa_and_tcc_mdm", "enforced"),
            (
                "slap_flop_mitigated",
                "macos.slap_flop_mitigated",
                "patched_isolated",
            ),
        ];
        apply_bool_text_map(&val, pairs, source, facts, redactor);
        return;
    }

    if lower_name.contains("freebsd") {
        footprint.os = OsKind::FreeBsd;
        let pairs: &[(&str, &str, &str)] = &[
            (
                "vnet_jails_capsicum",
                "freebsd.vnet_jails_capsicum",
                "enforced",
            ),
            ("sysctl_hardened", "freebsd.sysctl_hardened", "enforced"),
        ];
        apply_bool_text_map(&val, pairs, source, facts, redactor);
        return;
    }

    // `boot-hardware.json` / `host-security.json`
    let pairs: &[(&str, &str, &str)] = &[
        (
            "uefi_secure_boot_pk",
            "boot.uefi_secure_boot_pk",
            "enabled_verified_pk",
        ),
        ("uefi_dbx_current", "boot.uefi_dbx_current", "up_to_date"),
        (
            "uefi_option_roms_disabled",
            "boot.uefi_option_roms_disabled",
            "true",
        ),
        (
            "silicon_rot_verified",
            "boot.silicon_rot_verified",
            "enabled",
        ),
        ("tpm2_pcr_pin", "boot.tpm2_pcr_pin", "pcr_and_pin"),
        ("tcg_tpm2_hmac", "kernel.config.tcg_tpm2_hmac", "y"),
        ("iommu_strict", "boot.iommu_strict", "enabled"),
        ("ecc_dram_rfm", "hw.ecc_dram_rfm", "enabled"),
        ("memory_encryption", "hw.memory_encryption", "enabled"),
        ("grub_password_set", "boot.grub_password_set", "true"),
        ("smm_csme_patched", "boot.smm_csme_patched", "true"),
        ("kcfi_rwx_cet", "kernel.config.kcfi_rwx_cet", "enabled"),
        (
            "legacy_modules_blacklisted",
            "modprobe.legacy_modules_blacklisted",
            "true",
        ),
        ("luks2_argon2id", "fs.luks2_argon2id", "enabled"),
        ("fscrypt_enabled", "fs.fscrypt_enabled", "enabled"),
        (
            "suid_filecaps_minimized",
            "fs.suid_filecaps_minimized",
            "minimal_allowlisted",
        ),
        (
            "hardened_malloc_active",
            "userspace.hardened_malloc_active",
            "enabled",
        ),
        ("fim_ima_or_aide", "fs.fim_ima_or_aide", "enabled"),
        (
            "faillock_enabled",
            "pam.faillock_enabled",
            "deny_5_unlock_900",
        ),
        (
            "pwquality_and_yescrypt",
            "pam.pwquality_and_yescrypt",
            "enforced",
        ),
        (
            "sudo_hardened_defaults",
            "sudo.hardened_defaults",
            "use_pty_logged_no_nopasswd_all",
        ),
        (
            "polkit_dbus_restricted",
            "auth.polkit_dbus_restricted",
            "hardened",
        ),
        (
            "su_wheel_and_nologin",
            "auth.su_wheel_and_nologin",
            "enforced",
        ),
        (
            "auditd_identity_rules_loaded",
            "auditd.identity_rules_loaded",
            "true",
        ),
        (
            "ebpf_audited_and_modules_locked",
            "kernel.ebpf_audited_and_modules_locked",
            "enforced",
        ),
        (
            "wayland_and_portals",
            "linux_desktop.wayland_and_portals",
            "wayland_strict_portals",
        ),
        (
            "umask_and_shadow_perms",
            "fs.umask_and_shadow_perms",
            "027_and_0600",
        ),
        ("lsm_enforcing", "mac.lsm_enforcing", "selinux_enforcing"),
        ("kernel_lockdown", "security.kernel_lockdown", "integrity"),
        (
            "branch_predictor_mitigated",
            "cpu.vuln.branch_predictor_mitigated",
            "mitigated",
        ),
        (
            "reg_gather_mitigated",
            "cpu.vuln.reg_gather_mitigated",
            "mitigated",
        ),
        ("cgroups_v2_quotas", "cgroups.v2_quotas_enforced", "enabled"),
        (
            "tls_min_version_and_ciphers",
            "tls.min_version_and_ciphers",
            "tls13_aead_pq",
        ),
        ("tls_hsts_caa_ct", "tls.hsts_caa_ct", "enforced"),
        ("dns_dnssec_and_dot", "dns.dnssec_and_dot", "enforced"),
        (
            "east_west_l3_encrypted",
            "net.east_west_l3_encrypted",
            "wireguard_or_ipsec",
        ),
        ("l2_macsec_enabled", "net.l2_macsec_enabled", "gcm_aes_256"),
        ("time_nts_enabled", "time.nts_enabled", "true"),
        (
            "cmdline_init_on_alloc_free",
            "cmdline.init_on_alloc_free",
            "1",
        ),
        (
            "cmdline_slab_nomerge_shuffle",
            "cmdline.slab_nomerge_shuffle",
            "enabled",
        ),
        (
            "cmdline_module_sig_and_kexec_disabled",
            "cmdline.module_sig_and_kexec_disabled",
            "enabled",
        ),
        (
            "cmdline_kstack_rand_vsyscall_none",
            "cmdline.kstack_rand_vsyscall_none",
            "enabled",
        ),
        ("cmdline_iommu", "cmdline.iommu", "strict"),
    ];
    apply_bool_text_map(&val, pairs, source, facts, redactor);

    if let Some(tb) = val
        .get("thunderbolt_security_level")
        .and_then(Value::as_str)
    {
        record_fact(
            facts,
            redactor,
            "boot.thunderbolt_security_level",
            source,
            ObservedValue::Text(tb.to_ascii_lowercase()),
        );
    }
    if let Some(im) = val.get("auditd_immutable_mode").and_then(Value::as_i64) {
        record_fact(
            facts,
            redactor,
            "auditd.immutable_mode",
            source,
            ObservedValue::Int(im),
        );
    }
    if let Some(abi) = val.get("landlock_abi_version").and_then(Value::as_i64) {
        footprint.landlock_abi = Some(abi as u8);
        record_fact(
            facts,
            redactor,
            "mac.landlock_abi_version",
            source,
            ObservedValue::Int(abi),
        );
        record_fact(
            facts,
            redactor,
            "ai.landlock_abi_v6_enforced",
            source,
            ObservedValue::Int(abi),
        );
    }
    if let Some(ksm) = val.get("kernel_ksm_run").and_then(Value::as_i64) {
        record_fact(
            facts,
            redactor,
            "kernel.ksm_run",
            source,
            ObservedValue::Int(ksm),
        );
    }
    if let Some(smt) = val.get("cpu_smt_control").and_then(Value::as_str) {
        record_fact(
            facts,
            redactor,
            "cpu.smt_control",
            source,
            ObservedValue::Text(smt.to_ascii_lowercase()),
        );
    }
    for (jk, fk) in [
        ("mount_tmp_options", "mount.tmp.options"),
        ("mount_var_tmp_options", "mount.var_tmp.options"),
        ("mount_dev_shm_options", "mount.dev_shm.options"),
        ("mount_home_options", "mount.home.options"),
    ] {
        if let Some(arr) = val.get(jk).and_then(Value::as_array) {
            let opts: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
            record_fact(facts, redactor, fk, source, ObservedValue::List(opts));
        }
    }
    if let Some(hp) = val.get("mount_proc_hidepid").and_then(Value::as_str) {
        record_fact(
            facts,
            redactor,
            "mount.proc.hidepid",
            source,
            ObservedValue::Text(hp.to_string()),
        );
    }
}

fn apply_bool_text_map(
    val: &Value,
    pairs: &[(&str, &str, &str)],
    source: &str,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    for &(json_key, fact_key, ok_val) in pairs {
        if let Some(b) = val.get(json_key).and_then(Value::as_bool) {
            let obs = if ok_val == "1" {
                ObservedValue::Int(i64::from(b))
            } else {
                ObservedValue::Text(if b { ok_val } else { "disabled" }.to_string())
            };
            record_fact(facts, redactor, fact_key, source, obs);
        } else if let Some(s) = val.get(json_key).and_then(Value::as_str) {
            record_fact(
                facts,
                redactor,
                fact_key,
                source,
                ObservedValue::Text(s.to_string()),
            );
        }
    }
}
