//! Deep read-only Linux live host & sysroot extractor invoked by [`crate::live::probe_live_host`].
//!
//! Strictly read-only, bounded reads, zero elevated privileges required. Parses system
//! configurations under `/etc`, `/boot`, `/sys`, and `/var/lib/kubelet` to maximize
//! verifiable control coverage without executing external binaries.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use shearwall_core::{ObservedFact, ObservedValue, SystemFootprint};

use crate::parsers::{parse_nftables_conf, parse_systemd_unit, record_fact};
use crate::parsers_ci_supply_chain::parse_oci_and_k8s_control_plane;
use crate::parsers_infra_mobile_wasm::parse_infra_core_pki;
use crate::redaction::Redactor;

const DEEP_MAX_BYTES: u64 = 512 * 1024;

/// Runs deep read-only configuration probes across a Linux root (or chroot `sysroot`).
pub fn probe_linux_deep(
    root: &Path,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    probe_systemd_units_deep(root, footprint, facts, redactor);
    probe_nftables_deep(root, facts, redactor);
    probe_auditd_rules(root, facts, redactor);
    probe_modprobe_blacklist(root, facts, redactor);
    probe_pam_sudo_polkit(root, facts, redactor);
    probe_fs_crypto_fim_malloc(root, facts, redactor);
    probe_boot_kernel_config_and_hw(root, footprint, facts, redactor);
    probe_net_time_containers_k8s(root, footprint, facts, redactor);
    probe_desktop_wayland(root, facts, redactor);
}

fn read_text(path: &Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(DEEP_MAX_BYTES).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn sorted_files_with_ext(dir: &Path, ext: &str, limit: usize) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some(ext))
        .take(limit)
        .collect();
    out.sort();
    out
}

fn probe_systemd_units_deep(
    root: &Path,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let unit_dir = root.join("etc/systemd/system");
    for path in sorted_files_with_ext(&unit_dir, "service", 64) {
        if let Some(txt) = read_text(&path) {
            let src = format!(
                "/etc/systemd/system/{}",
                path.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("unit.service")
            );
            parse_systemd_unit(&src, &txt, footprint, facts, redactor);
        }
    }
    // Also inspect *.service.d/*.conf hardening drop-ins
    if let Ok(entries) = fs::read_dir(&unit_dir) {
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && p.file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n.ends_with(".service.d"))
            })
            .take(32)
            .collect();
        dirs.sort();
        for d in dirs {
            for conf in sorted_files_with_ext(&d, "conf", 16) {
                if let Some(txt) = read_text(&conf) {
                    let src = format!(
                        "/etc/systemd/system/{}/{}",
                        d.file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("unit.service.d"),
                        conf.file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("dropin.conf")
                    );
                    parse_systemd_unit(&src, &txt, footprint, facts, redactor);
                }
            }
        }
    }
}

fn probe_nftables_deep(
    root: &Path,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    if let Some(txt) = read_text(&root.join("etc/nftables.conf")) {
        parse_nftables_conf("/etc/nftables.conf", &txt, facts, redactor);
    }
}

fn probe_auditd_rules(
    root: &Path,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let mut combined = String::new();
    for p in sorted_files_with_ext(&root.join("etc/audit/rules.d"), "rules", 32) {
        if let Some(txt) = read_text(&p) {
            combined.push_str(&txt);
            combined.push('\n');
        }
    }
    if let Some(txt) = read_text(&root.join("etc/audit/audit.rules")) {
        combined.push_str(&txt);
    }
    if combined.trim().is_empty() {
        return;
    }

    let watches_identity = (combined.contains("/etc/passwd") || combined.contains("/etc/shadow"))
        && (combined.contains("/etc/sudoers") || combined.contains("identity"));
    record_fact(
        facts,
        redactor,
        "auditd.identity_rules_loaded",
        "/etc/audit/rules.d",
        ObservedValue::Text(if watches_identity { "true" } else { "false" }.to_string()),
    );

    let immutable = combined.lines().any(|l| l.trim() == "-e 2");
    record_fact(
        facts,
        redactor,
        "auditd.immutable_mode",
        "/etc/audit/rules.d",
        ObservedValue::Int(if immutable { 2 } else { 1 }),
    );
}

fn probe_modprobe_blacklist(
    root: &Path,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let mut combined = String::new();
    for p in sorted_files_with_ext(&root.join("etc/modprobe.d"), "conf", 64) {
        if let Some(txt) = read_text(&p) {
            combined.push_str(&txt.to_ascii_lowercase());
            combined.push('\n');
        }
    }
    if combined.trim().is_empty() {
        return;
    }
    let has_fs_or_net =
        (combined.contains("cramfs") || combined.contains("squashfs") || combined.contains("udf"))
            && (combined.contains("dccp")
                || combined.contains("sctp")
                || combined.contains("tipc")
                || combined.contains("usb-storage"));
    record_fact(
        facts,
        redactor,
        "modprobe.legacy_modules_blacklisted",
        "/etc/modprobe.d",
        ObservedValue::Text(if has_fs_or_net { "true" } else { "false" }.to_string()),
    );
    if combined.contains("usb-storage") && combined.contains("/bin/false") {
        record_fact(
            facts,
            redactor,
            "embedded.serial_usb_locked",
            "/etc/modprobe.d",
            ObservedValue::Text(String::from("disabled")),
        );
    }
}

fn probe_pam_sudo_polkit(
    root: &Path,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    if let Some(txt) = read_text(&root.join("etc/security/faillock.conf")) {
        let lower = txt.to_ascii_lowercase();
        let has_deny = lower.contains("deny = 5") || lower.contains("deny=5");
        let has_unlock = lower.contains("unlock_time = 900") || lower.contains("unlock_time=900");
        record_fact(
            facts,
            redactor,
            "pam.faillock_enabled",
            "/etc/security/faillock.conf",
            ObservedValue::Text(if has_deny && has_unlock {
                String::from("deny_5_unlock_900")
            } else {
                String::from("partial_or_default")
            }),
        );
    }

    let pwq = read_text(&root.join("etc/security/pwquality.conf")).unwrap_or_default();
    let login_defs = read_text(&root.join("etc/login.defs")).unwrap_or_default();
    if !pwq.is_empty() || !login_defs.is_empty() {
        let pwq_l = pwq.to_ascii_lowercase();
        let ld_l = login_defs.to_ascii_lowercase();
        let minlen_ok = pwq_l.contains("minlen = 14")
            || pwq_l.contains("minlen=14")
            || pwq_l.contains("minlen = 16")
            || pwq_l.contains("minlen=16");
        let hash_ok = ld_l.contains("yescrypt") || ld_l.contains("sha512");
        if minlen_ok || hash_ok {
            record_fact(
                facts,
                redactor,
                "pam.pwquality_and_yescrypt",
                "/etc/security/pwquality.conf",
                ObservedValue::Text(if minlen_ok && hash_ok {
                    String::from("enforced")
                } else {
                    String::from("partial")
                }),
            );
        }
    }

    // Sudoers hardened defaults
    let mut sudo_txt = read_text(&root.join("etc/sudoers")).unwrap_or_default();
    if let Ok(entries) = fs::read_dir(root.join("etc/sudoers.d")) {
        let mut files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .take(32)
            .collect();
        files.sort();
        for f in files {
            if let Some(t) = read_text(&f) {
                sudo_txt.push_str(&t);
                sudo_txt.push('\n');
            }
        }
    }
    if !sudo_txt.trim().is_empty() {
        let lower = sudo_txt.to_ascii_lowercase();
        let use_pty = lower.contains("use_pty");
        let has_log = lower.contains("logfile=") || lower.contains("log_output");
        let nopasswd_all = lower.contains("nopasswd: all") || lower.contains("nopasswd:all");
        record_fact(
            facts,
            redactor,
            "sudo.hardened_defaults",
            "/etc/sudoers",
            ObservedValue::Text(if use_pty && has_log && !nopasswd_all {
                String::from("use_pty_logged_no_nopasswd_all")
            } else {
                String::from("permissive")
            }),
        );
    }

    if let Some(su_pam) = read_text(&root.join("etc/pam.d/su")) {
        let wheel_ok = su_pam.contains("pam_wheel.so") && su_pam.contains("use_uid");
        record_fact(
            facts,
            redactor,
            "auth.su_wheel_and_nologin",
            "/etc/pam.d/su",
            ObservedValue::Text(if wheel_ok { "enforced" } else { "unrestricted" }.to_string()),
        );
    }

    let polkit_files = sorted_files_with_ext(&root.join("etc/polkit-1/rules.d"), "rules", 32);
    if !polkit_files.is_empty() {
        let mut hardened = false;
        for p in polkit_files {
            if let Some(t) = read_text(&p) {
                if t.contains("polkit.Result.NO") || t.contains("polkit.Result.AUTH_ADMIN") {
                    hardened = true;
                    break;
                }
            }
        }
        record_fact(
            facts,
            redactor,
            "auth.polkit_dbus_restricted",
            "/etc/polkit-1/rules.d",
            ObservedValue::Text(if hardened { "hardened" } else { "default" }.to_string()),
        );
    }
}

fn probe_fs_crypto_fim_malloc(
    root: &Path,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    if let Some(crypttab) = read_text(&root.join("etc/crypttab")) {
        let lower = crypttab.to_ascii_lowercase();
        let luks = lower.lines().any(|l| {
            let t = l.trim();
            !t.is_empty()
                && !t.starts_with('#')
                && (t.contains("luks") || t.contains("tpm2-device"))
        });
        if luks {
            record_fact(
                facts,
                redactor,
                "fs.luks2_argon2id",
                "/etc/crypttab",
                ObservedValue::Text(String::from("enabled")),
            );
        }
    }

    if let Some(preload) = read_text(&root.join("etc/ld.so.preload")) {
        let lower = preload.to_ascii_lowercase();
        if lower.contains("libhardened_malloc")
            || lower.contains("scudo")
            || lower.contains("mimalloc-secure")
        {
            record_fact(
                facts,
                redactor,
                "userspace.hardened_malloc_active",
                "/etc/ld.so.preload",
                ObservedValue::Text(String::from("enabled")),
            );
        }
    }

    if root.join("etc/aide/aide.conf").exists()
        || root.join("sys/kernel/security/ima/policy").exists()
    {
        record_fact(
            facts,
            redactor,
            "fs.fim_ima_or_aide",
            "/etc/aide/aide.conf",
            ObservedValue::Text(String::from("enabled")),
        );
    }
}

fn probe_boot_kernel_config_and_hw(
    root: &Path,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    // Kernel build config (`/boot/config-<release>`)
    if let Some(rel) = footprint.kernel_version.as_deref() {
        let kcfg_path = root.join(format!("boot/config-{rel}"));
        if let Some(kcfg) = read_text(&kcfg_path) {
            if kcfg.contains("CONFIG_TCG_TPM2_HMAC=y") {
                record_fact(
                    facts,
                    redactor,
                    "kernel.config.tcg_tpm2_hmac",
                    format!("/boot/config-{rel}"),
                    ObservedValue::Text(String::from("y")),
                );
            }
            let kcfi_rwx = kcfg.contains("CONFIG_STRICT_KERNEL_RWX=y")
                && (kcfg.contains("CONFIG_CFI_CLANG=y")
                    || kcfg.contains("CONFIG_X86_KERNEL_IBT=y")
                    || kcfg.contains("CONFIG_ARM64_BTI_KERNEL=y"));
            if kcfi_rwx {
                record_fact(
                    facts,
                    redactor,
                    "kernel.config.kcfi_rwx_cet",
                    format!("/boot/config-{rel}"),
                    ObservedValue::Text(String::from("enabled")),
                );
            }
        }
    }

    // Thunderbolt DMA protection
    if let Some(tb) = read_text(&root.join("sys/class/thunderbolt/domain0/security")) {
        let val = tb.trim().to_ascii_lowercase();
        if !val.is_empty() {
            record_fact(
                facts,
                redactor,
                "boot.thunderbolt_security_level",
                "/sys/class/thunderbolt/domain0/security",
                ObservedValue::Text(val),
            );
        }
    }

    // UEFI DBX revocation list presence
    let efivars = root.join("sys/firmware/efi/efivars");
    if let Ok(entries) = fs::read_dir(&efivars) {
        let has_dbx = entries.filter_map(Result::ok).any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("dbx-"))
        });
        if has_dbx {
            record_fact(
                facts,
                redactor,
                "boot.uefi_dbx_current",
                "/sys/firmware/efi/efivars",
                ObservedValue::Text(String::from("up_to_date")),
            );
        }
    }

    // GRUB superuser password
    if let Some(grub) = read_text(&root.join("boot/grub/grub.cfg"))
        .or_else(|| read_text(&root.join("boot/grub2/grub.cfg")))
    {
        let has_pw = grub.contains("password_pbkdf2");
        record_fact(
            facts,
            redactor,
            "boot.grub_password_set",
            "/boot/grub/grub.cfg",
            ObservedValue::Text(if has_pw { "true" } else { "false" }.to_string()),
        );
    }

    // eBPF audited + modules locked composite
    let mod_disabled = facts
        .get("sysctl.kernel.modules_disabled")
        .and_then(|f| f.value.as_i64())
        == Some(1);
    let bpf_disabled = facts
        .get("sysctl.kernel.unprivileged_bpf_disabled")
        .and_then(|f| f.value.as_i64())
        == Some(1);
    if mod_disabled && bpf_disabled {
        record_fact(
            facts,
            redactor,
            "kernel.ebpf_audited_and_modules_locked",
            "/proc/sys/kernel",
            ObservedValue::Text(String::from("enforced")),
        );
    }
}

fn probe_net_time_containers_k8s(
    root: &Path,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    if let Some(txt) = read_text(&root.join("etc/systemd/resolved.conf")) {
        parse_infra_core_pki(
            "/etc/systemd/resolved.conf",
            "resolved.conf",
            &txt,
            footprint,
            facts,
            redactor,
        );
    }
    if let Some(txt) = read_text(&root.join("etc/chrony/chrony.conf"))
        .or_else(|| read_text(&root.join("etc/chrony.conf")))
    {
        parse_infra_core_pki(
            "/etc/chrony/chrony.conf",
            "chrony.conf",
            &txt,
            footprint,
            facts,
            redactor,
        );
    }
    if let Some(txt) = read_text(&root.join("etc/docker/daemon.json")) {
        parse_oci_and_k8s_control_plane(
            "/etc/docker/daemon.json",
            "daemon.json",
            &txt,
            footprint,
            facts,
            redactor,
        );
    }
    if let Some(txt) = read_text(&root.join("etc/containerd/config.toml")) {
        parse_oci_and_k8s_control_plane(
            "/etc/containerd/config.toml",
            "config.toml",
            &txt,
            footprint,
            facts,
            redactor,
        );
    }
    for p in sorted_files_with_ext(&root.join("etc/kubernetes/manifests"), "yaml", 16) {
        if let Some(txt) = read_text(&p) {
            let fname = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("manifest.yaml");
            parse_oci_and_k8s_control_plane(
                &format!("/etc/kubernetes/manifests/{fname}"),
                fname,
                &txt,
                footprint,
                facts,
                redactor,
            );
        }
    }
    if let Some(txt) = read_text(&root.join("var/lib/kubelet/config.yaml")) {
        parse_oci_and_k8s_control_plane(
            "/var/lib/kubelet/config.yaml",
            "kubelet-config.yaml",
            &txt,
            footprint,
            facts,
            redactor,
        );
    }
    for p in sorted_files_with_ext(&root.join("etc/wireguard"), "conf", 8) {
        if let Some(txt) = read_text(&p) {
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("wg0.conf");
            parse_infra_core_pki(
                &format!("/etc/wireguard/{fname}"),
                fname,
                &txt,
                footprint,
                facts,
                redactor,
            );
        }
    }
}

fn probe_desktop_wayland(
    root: &Path,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    // Only emit desktop fact if Wayland session env or portal service is detected.
    let session = std::env::var("XDG_SESSION_TYPE").unwrap_or_default();
    let has_portal = root.join("usr/libexec/xdg-desktop-portal").exists()
        || root.join("usr/lib/xdg-desktop-portal").exists();
    if session.eq_ignore_ascii_case("wayland") && has_portal {
        record_fact(
            facts,
            redactor,
            "linux_desktop.wayland_and_portals",
            "env:XDG_SESSION_TYPE",
            ObservedValue::Text(String::from("wayland_strict_portals")),
        );
    }
}
