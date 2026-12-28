//! Universal read-only live host fingerprinter (`probe_live_host`).
//!
//! Strictly read-only, zero elevated privileges required, bounded file reads,
//! graceful `unreadable_unprivileged` handling for privileged paths (such as
//! `/etc/shadow`), cross-OS support (`Linux`, `macOS`, `Windows`, `FreeBSD`),
//! automatic privacy redaction, and dual `BLAKE3` + `SHA-256` sealing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use shearwall_core::{
    Architecture, CollectorMetadata, ComputeTier, HardeningProfile, NetworkExposure, ObservedFact,
    ObservedValue, OsKind, ProbeMode, ProductProvenance, SiliconRot, SystemFootprint,
    SystemSnapshot, WorkloadTag,
};

use crate::error::ProbeError;
use crate::parsers::{
    parse_proc_net_tcp_listening_ports, parse_scalar_value, parse_sshd_config, record_fact,
    synthesize_sysctl_composite_facts,
};
use crate::redaction::{RedactionConfig, Redactor};

/// Maximum bytes read from any single live system pseudo-file or config file (512 KiB).
const MAX_READ_BYTES: u64 = 512 * 1024;

/// Collector name embedded in [`CollectorMetadata`].
const COLLECTOR_NAME: &str = "shearwall-probe";

/// Options controlling [`probe_live_host`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveProbeOptions {
    /// Target hardening profile (`L1..L4`) attached to the probed footprint.
    pub profile: HardeningProfile,
    /// Optional explicit compute tier override; if `None`, tier is auto-detected.
    pub tier_override: Option<ComputeTier>,
    /// Optional explicit network exposure classification.
    pub network_exposure: Option<NetworkExposure>,
    /// Privacy redaction settings (enabled by default).
    pub redaction: RedactionConfig,
    /// Optional product, firmware, SBOM, and VEX provenance bound into the snapshot.
    pub provenance: ProductProvenance,
    /// Optional prior snapshot BLAKE3 digest forming a posture timeline chain.
    pub parent_snapshot_blake3: Option<String>,
    /// Optional deterministic capture timestamp override (UNIX epoch seconds).
    pub captured_at_unix: Option<u64>,
    /// Optional alternate sysroot path (used for chroot inspection or cross-OS tests).
    pub sysroot: Option<PathBuf>,
}

impl Default for LiveProbeOptions {
    fn default() -> Self {
        Self {
            profile: HardeningProfile::L2Hardened,
            tier_override: None,
            network_exposure: None,
            redaction: RedactionConfig::default(),
            provenance: ProductProvenance::default(),
            parent_snapshot_blake3: None,
            captured_at_unix: None,
            sysroot: None,
        }
    }
}

/// Outcome of a bounded read-only file attempt.
#[derive(Debug)]
enum BoundedRead {
    Ok(String),
    PermissionDenied,
    NotFound,
    OtherError,
}

/// Performs a strictly read-only, unprivileged introspection of the local host
/// (or an explicit `sysroot`) and returns a privacy-redacted, cryptographically
/// sealed [`SystemSnapshot`].
pub fn probe_live_host(opts: &LiveProbeOptions) -> Result<SystemSnapshot, ProbeError> {
    let mut redactor = Redactor::new(opts.redaction.clone());
    let mut facts: BTreeMap<String, ObservedFact> = BTreeMap::new();

    let use_linux_probe = opts.sysroot.is_some() || cfg!(target_os = "linux");
    let os_kind = if opts.sysroot.is_some() {
        OsKind::Linux
    } else {
        detect_compile_os()
    };
    let arch = Architecture::from_slug(std::env::consts::ARCH);

    let mut footprint = SystemFootprint::new(
        opts.tier_override
            .unwrap_or(ComputeTier::T2WorkstationServer),
        opts.profile,
        os_kind,
        arch,
    );
    footprint.provenance = opts.provenance.clone();
    if let Some(exposure) = opts.network_exposure {
        footprint.network_exposure = exposure;
    }

    let raw_hostname = if use_linux_probe {
        let root = opts.sysroot.as_deref().unwrap_or_else(|| Path::new("/"));
        probe_linux_root(root, &mut footprint, &mut facts, &mut redactor)
    } else {
        probe_non_linux_host(os_kind, &mut footprint, &mut facts, &mut redactor)
    };

    // Detect active SSH session without leaking operator IP addresses.
    if let Ok(ssh_conn) = std::env::var("SSH_CONNECTION") {
        if !ssh_conn.trim().is_empty() {
            footprint.constraints.preserve_ssh_session = true;
            footprint.constraints.active_ssh_cidr = Some(redactor.redact_ssh_connection(&ssh_conn));
            footprint.workloads.insert(WorkloadTag::SshServer);
            record_fact(
                &mut facts,
                &mut redactor,
                "ssh.active_session_detected",
                "env:SSH_CONNECTION",
                ObservedValue::Bool(true),
            );
        }
    }

    if opts.tier_override.is_none() {
        footprint.tier = infer_live_compute_tier(&footprint);
    }

    let target_label = redactor.pseudonymize_host(&raw_hostname);
    let collector = CollectorMetadata {
        collector_name: String::from(COLLECTOR_NAME),
        collector_version: String::from(env!("CARGO_PKG_VERSION")),
        probe_mode: ProbeMode::LiveHost,
        target_label,
    };

    let captured_at = opts.captured_at_unix.unwrap_or_else(current_unix_secs);
    let snapshot = SystemSnapshot::new_sealed(
        collector,
        captured_at,
        redactor.into_manifest(),
        footprint,
        facts,
        opts.parent_snapshot_blake3.clone(),
    )?;

    Ok(snapshot)
}

fn probe_linux_root(
    root: &Path,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) -> String {
    let raw_host = match read_bounded(&root.join("proc/sys/kernel/hostname")) {
        BoundedRead::Ok(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => match read_bounded(&root.join("etc/hostname")) {
            BoundedRead::Ok(s) if !s.trim().is_empty() => s.trim().to_string(),
            _ => std::env::var("HOSTNAME").unwrap_or_else(|_| String::from("linux-host")),
        },
    };

    // 1. OS release & kernel release.
    if let BoundedRead::Ok(os_rel) = read_bounded(&root.join("etc/os-release")) {
        parse_os_release(&os_rel, footprint, facts, redactor);
    }
    if let BoundedRead::Ok(osrelease) = read_bounded(&root.join("proc/sys/kernel/osrelease")) {
        let ver = osrelease.trim().to_string();
        if !ver.is_empty() {
            footprint.kernel_version = Some(ver.clone());
            record_fact(
                facts,
                redactor,
                "os.kernel_version",
                "/proc/sys/kernel/osrelease",
                ObservedValue::Text(ver),
            );
        }
    }

    // 2. Key KSPP & network sysctls from /proc/sys/**.
    probe_linux_sysctls(root, facts, redactor);

    // 3. Kernel boot command line (/proc/cmdline).
    if let BoundedRead::Ok(cmdline) = read_bounded(&root.join("proc/cmdline")) {
        parse_proc_cmdline(&cmdline, footprint, facts, redactor);
    }

    // 4. LSM stack, lockdown, SELinux/AppArmor, and Landlock ABI.
    probe_linux_security_modules(root, footprint, facts, redactor);

    // 5. CPU vulnerabilities and SMT state.
    probe_cpu_vulnerabilities(root, footprint, facts, redactor);

    // 6. Filesystem mounts (/proc/mounts) and privileged path graceful check (/etc/shadow).
    probe_mounts_and_fs(root, facts, redactor);

    // 7. OpenSSH configuration (/etc/ssh/sshd_config + .d/*.conf).
    probe_sshd_files(root, footprint, facts, redactor);

    // 8. Listening TCP ports (/proc/net/tcp & /proc/net/tcp6).
    probe_listening_ports(root, footprint, facts, redactor);

    // 9. Cgroups v2 & KSM.
    if root.join("sys/fs/cgroup/cgroup.controllers").exists() {
        record_fact(
            facts,
            redactor,
            "oci.cgroup_version",
            "/sys/fs/cgroup/cgroup.controllers",
            ObservedValue::Text(String::from("cgroup2fs")),
        );
        if let BoundedRead::Ok(ctrls) = read_bounded(&root.join("sys/fs/cgroup/cgroup.controllers"))
        {
            let has_core = ctrls.contains("memory") && ctrls.contains("pids");
            record_fact(
                facts,
                redactor,
                "cgroups.v2_quotas_enforced",
                "/sys/fs/cgroup/cgroup.controllers",
                ObservedValue::Text(if has_core {
                    String::from("enabled")
                } else {
                    String::from("partial")
                }),
            );
        }
    }
    if let BoundedRead::Ok(ksm) = read_bounded(&root.join("sys/kernel/mm/ksm/run")) {
        record_fact(
            facts,
            redactor,
            "kernel.ksm_run",
            "/sys/kernel/mm/ksm/run",
            parse_scalar_value(&ksm),
        );
    }

    // 10. Container, VM, Cloud & WSL detection.
    probe_virtualization_and_containers(root, footprint, facts, redactor);

    // 11. Hardware indicators: TPM2, EFI/SecureBoot, IOMMU, GPU/NVIDIA, InfiniBand, IPMI/BMC.
    probe_hardware_indicators(root, footprint, facts, redactor);

    // 12. Active workloads & sibling xonoxitron suite detection.
    probe_processes_and_suite(root, footprint, facts, redactor);

    // 13. Deep read-only Linux configuration extraction (systemd, nftables, auditd, PAM, etc.).
    crate::live_linux_deep::probe_linux_deep(root, footprint, facts, redactor);

    raw_host
}

fn probe_linux_sysctls(
    root: &Path,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    const SYSCTLS: &[(&str, &str)] = &[
        (
            "proc/sys/kernel/io_uring_disabled",
            "sysctl.kernel.io_uring_disabled",
        ),
        (
            "proc/sys/kernel/unprivileged_bpf_disabled",
            "sysctl.kernel.unprivileged_bpf_disabled",
        ),
        (
            "proc/sys/net/core/bpf_jit_harden",
            "sysctl.net.core.bpf_jit_harden",
        ),
        (
            "proc/sys/kernel/kptr_restrict",
            "sysctl.kernel.kptr_restrict",
        ),
        (
            "proc/sys/kernel/dmesg_restrict",
            "sysctl.kernel.dmesg_restrict",
        ),
        (
            "proc/sys/kernel/perf_event_paranoid",
            "sysctl.kernel.perf_event_paranoid",
        ),
        (
            "proc/sys/kernel/yama/ptrace_scope",
            "sysctl.kernel.yama.ptrace_scope",
        ),
        (
            "proc/sys/kernel/unprivileged_userns_clone",
            "sysctl.kernel.unprivileged_userns_clone",
        ),
        (
            "proc/sys/kernel/apparmor_restrict_unprivileged_userns",
            "sysctl.kernel.apparmor_restrict_unprivileged_userns",
        ),
        (
            "proc/sys/user/max_user_namespaces",
            "sysctl.user.max_user_namespaces",
        ),
        (
            "proc/sys/vm/unprivileged_userfaultfd",
            "sysctl.vm.unprivileged_userfaultfd",
        ),
        (
            "proc/sys/kernel/randomize_va_space",
            "sysctl.kernel.randomize_va_space",
        ),
        ("proc/sys/kernel/sysrq", "sysctl.kernel.sysrq"),
        (
            "proc/sys/dev/tty/ldisc_autoload",
            "sysctl.dev.tty.ldisc_autoload",
        ),
        (
            "proc/sys/kernel/kexec_load_disabled",
            "sysctl.kernel.kexec_load_disabled",
        ),
        (
            "proc/sys/kernel/modules_disabled",
            "sysctl.kernel.modules_disabled",
        ),
        (
            "proc/sys/fs/protected_hardlinks",
            "sysctl.fs.protected_hardlinks",
        ),
        (
            "proc/sys/fs/protected_symlinks",
            "sysctl.fs.protected_symlinks",
        ),
        ("proc/sys/fs/protected_fifos", "sysctl.fs.protected_fifos"),
        (
            "proc/sys/fs/protected_regular",
            "sysctl.fs.protected_regular",
        ),
        ("proc/sys/fs/suid_dumpable", "sysctl.fs.suid_dumpable"),
        ("proc/sys/net/ipv4/ip_forward", "sysctl.net.ipv4.ip_forward"),
        (
            "proc/sys/net/ipv4/conf/all/rp_filter",
            "sysctl.net.ipv4.conf.all.rp_filter",
        ),
        (
            "proc/sys/net/ipv4/tcp_syncookies",
            "sysctl.net.ipv4.tcp_syncookies",
        ),
        (
            "proc/sys/net/ipv4/conf/all/accept_redirects",
            "sysctl.net.ipv4.conf.all.accept_redirects",
        ),
        (
            "proc/sys/net/ipv6/conf/all/accept_redirects",
            "sysctl.net.ipv6.conf.all.accept_redirects",
        ),
        (
            "proc/sys/net/ipv4/conf/all/send_redirects",
            "sysctl.net.ipv4.conf.all.send_redirects",
        ),
        (
            "proc/sys/net/ipv4/conf/all/accept_source_route",
            "sysctl.net.ipv4.conf.all.accept_source_route",
        ),
        (
            "proc/sys/net/ipv6/conf/all/accept_ra",
            "sysctl.net.ipv6.conf.all.accept_ra",
        ),
    ];

    for &(rel_path, fact_key) in SYSCTLS {
        let source = format!("/{rel_path}");
        match read_bounded(&root.join(rel_path)) {
            BoundedRead::Ok(val) => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    record_fact(
                        facts,
                        redactor,
                        fact_key,
                        source,
                        parse_scalar_value(trimmed),
                    );
                }
            }
            BoundedRead::PermissionDenied => {
                record_fact(
                    facts,
                    redactor,
                    fact_key,
                    source,
                    ObservedValue::Text(String::from("unreadable_unprivileged")),
                );
            }
            BoundedRead::NotFound | BoundedRead::OtherError => {}
        }
    }

    synthesize_sysctl_composite_facts("/proc/sys", facts, redactor);
}

fn parse_os_release(
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let mut id = None;
    let mut version_id = None;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if let Some((k, v)) = line.split_once('=') {
            let val = v.trim().trim_matches('"').to_string();
            match k.trim() {
                "ID" => id = Some(val),
                "VERSION_ID" => version_id = Some(val),
                _ => {}
            }
        }
    }
    if let Some(distro_id) = id {
        let combined = match version_id {
            Some(ver) if !ver.is_empty() => format!("{distro_id}-{ver}"),
            _ => distro_id.clone(),
        };
        footprint.distro_or_rtos = Some(combined.clone());
        record_fact(
            facts,
            redactor,
            "os.distro",
            "/etc/os-release",
            ObservedValue::Text(combined),
        );
        let lower = distro_id.to_ascii_lowercase();
        if matches!(lower.as_str(), "openwrt" | "buildroot" | "poky" | "yocto") {
            footprint.tier = ComputeTier::T1EmbeddedLinux;
        }
    }
}

fn parse_proc_cmdline(
    cmdline: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    for token in cmdline.split_whitespace() {
        if let Some((k, v)) = token.split_once('=') {
            params.insert(k.to_string(), v.to_string());
        } else {
            params.insert(token.to_string(), String::from("1"));
        }
    }

    if let Some(lockdown) = params.get("lockdown") {
        record_fact(
            facts,
            redactor,
            "cmdline.lockdown",
            "/proc/cmdline",
            ObservedValue::Text(lockdown.clone()),
        );
    }

    let init_alloc = params.get("init_on_alloc").map(String::as_str) == Some("1");
    let init_free = params.get("init_on_free").map(String::as_str) == Some("1");
    record_fact(
        facts,
        redactor,
        "cmdline.init_on_alloc_free",
        "/proc/cmdline",
        ObservedValue::Int(i64::from(init_alloc && init_free)),
    );

    let slab_nomerge = params.contains_key("slab_nomerge");
    let page_shuffle = params.get("page_alloc.shuffle").map(String::as_str) == Some("1");
    record_fact(
        facts,
        redactor,
        "cmdline.slab_nomerge_shuffle",
        "/proc/cmdline",
        ObservedValue::Text(if slab_nomerge && page_shuffle {
            String::from("enabled")
        } else if slab_nomerge {
            String::from("slab_nomerge_only")
        } else {
            String::from("disabled")
        }),
    );

    // P1-11: Reject iommu.passthrough=1 / iommu=pt from claiming strict IOMMU enforcement.
    let iommu_pt = params.get("iommu.passthrough").map(String::as_str) == Some("1")
        || params.get("iommu").map(String::as_str) == Some("pt");
    let iommu_on = !iommu_pt
        && (params.get("intel_iommu").map(String::as_str) == Some("on")
            || params.get("amd_iommu").map(String::as_str) == Some("on")
            || params.get("iommu").is_some_and(|v| v != "off"));
    let iommu_strict = !iommu_pt && params.get("iommu.strict").map(String::as_str) == Some("1");
    if iommu_on {
        footprint.hardware_security.iommu_enabled = true;
    }
    record_fact(
        facts,
        redactor,
        "cmdline.iommu",
        "/proc/cmdline",
        ObservedValue::Text(if iommu_on && iommu_strict {
            String::from("strict")
        } else if iommu_pt {
            String::from("passthrough")
        } else if iommu_on {
            String::from("enabled")
        } else {
            String::from("default")
        }),
    );

    if let Some(mit) = params.get("mitigations") {
        record_fact(
            facts,
            redactor,
            "cmdline.mitigations",
            "/proc/cmdline",
            ObservedValue::Text(mit.clone()),
        );
    }

    let mod_sig = params.contains_key("module.sig_enforce");
    let kexec_off = facts
        .get("sysctl.kernel.kexec_load_disabled")
        .and_then(|f| f.value.as_i64())
        == Some(1);
    record_fact(
        facts,
        redactor,
        "cmdline.module_sig_and_kexec_disabled",
        "/proc/cmdline",
        ObservedValue::Text(if mod_sig && kexec_off {
            String::from("enabled")
        } else {
            String::from("disabled")
        }),
    );

    let kstack = params.get("randomize_kstack_offset").map(String::as_str) == Some("on");
    let vsyscall_none = params.get("vsyscall").map(String::as_str) == Some("none");
    record_fact(
        facts,
        redactor,
        "cmdline.kstack_rand_vsyscall_none",
        "/proc/cmdline",
        ObservedValue::Text(if kstack && vsyscall_none {
            String::from("enabled")
        } else {
            String::from("partial_or_default")
        }),
    );

    if let Some(lsm_val) = params.get("lsm") {
        record_fact(
            facts,
            redactor,
            "cmdline.lsm",
            "/proc/cmdline",
            ObservedValue::Text(lsm_val.clone()),
        );
    }
}

fn probe_linux_security_modules(
    root: &Path,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    match read_bounded(&root.join("sys/kernel/security/lsm")) {
        BoundedRead::Ok(lsm_raw) => {
            let lsms: Vec<String> = lsm_raw
                .trim()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            for lsm in &lsms {
                footprint.active_lsms.insert(lsm.clone());
            }
            if lsms.iter().any(|s| s == "landlock") {
                // P1-11: Probe exact Landlock ABI if exposed, else infer strictly from kernel release.
                let abi =
                    match read_bounded(&root.join("sys/kernel/security/landlock/abi_version")) {
                        BoundedRead::Ok(s) => s.trim().parse::<u8>().ok(),
                        _ => None,
                    }
                    .or_else(|| {
                        footprint
                            .kernel_version
                            .as_deref()
                            .and_then(infer_landlock_abi_from_kernel)
                    })
                    .or(footprint.landlock_abi);
                if let Some(abi_ver) = abi {
                    footprint.landlock_abi = Some(abi_ver);
                    record_fact(
                        facts,
                        redactor,
                        "mac.landlock_abi_version",
                        "/sys/kernel/security/lsm",
                        ObservedValue::Int(i64::from(abi_ver)),
                    );
                    record_fact(
                        facts,
                        redactor,
                        "ai.landlock_abi_v6_enforced",
                        "/sys/kernel/security/lsm",
                        ObservedValue::Int(i64::from(abi_ver)),
                    );
                }
            }
            record_fact(
                facts,
                redactor,
                "security.active_lsms",
                "/sys/kernel/security/lsm",
                ObservedValue::List(lsms),
            );
        }
        BoundedRead::PermissionDenied => {
            record_fact(
                facts,
                redactor,
                "security.active_lsms",
                "/sys/kernel/security/lsm",
                ObservedValue::Text(String::from("unreadable_unprivileged")),
            );
        }
        BoundedRead::NotFound | BoundedRead::OtherError => {}
    }

    match read_bounded(&root.join("sys/kernel/security/lockdown")) {
        BoundedRead::Ok(lockdown_raw) => {
            let active = parse_bracketed_token(&lockdown_raw).unwrap_or("none");
            record_fact(
                facts,
                redactor,
                "security.kernel_lockdown",
                "/sys/kernel/security/lockdown",
                ObservedValue::Text(active.to_string()),
            );
        }
        BoundedRead::PermissionDenied => {
            record_fact(
                facts,
                redactor,
                "security.kernel_lockdown",
                "/sys/kernel/security/lockdown",
                ObservedValue::Text(String::from("unreadable_unprivileged")),
            );
        }
        BoundedRead::NotFound | BoundedRead::OtherError => {}
    }

    // SELinux or AppArmor enforcing status.
    let selinux_enforcing = matches!(
        read_bounded(&root.join("sys/fs/selinux/enforce")),
        BoundedRead::Ok(ref s) if s.trim() == "1"
    );
    let apparmor_enabled = matches!(
        read_bounded(&root.join("sys/module/apparmor/parameters/enabled")),
        BoundedRead::Ok(ref s) if s.trim().eq_ignore_ascii_case("y")
    );
    if selinux_enforcing {
        record_fact(
            facts,
            redactor,
            "mac.lsm_enforcing",
            "/sys/fs/selinux/enforce",
            ObservedValue::Text(String::from("selinux_enforcing")),
        );
    } else if apparmor_enabled {
        record_fact(
            facts,
            redactor,
            "mac.lsm_enforcing",
            "/sys/module/apparmor/parameters/enabled",
            ObservedValue::Text(String::from("apparmor_enforce")),
        );
    } else if !footprint.active_lsms.is_empty() {
        record_fact(
            facts,
            redactor,
            "mac.lsm_enforcing",
            "/sys/kernel/security/lsm",
            ObservedValue::Text(String::from("none")),
        );
    }
}

fn probe_cpu_vulnerabilities(
    root: &Path,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let vuln_dir = root.join("sys/devices/system/cpu/vulnerabilities");
    if let Ok(entries) = fs::read_dir(&vuln_dir) {
        let mut names: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        names.sort();

        let mut branch_ok = true;
        let mut saw_branch = false;
        let mut reg_ok = true;
        let mut saw_reg = false;

        for path in names {
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if let BoundedRead::Ok(status) = read_bounded(&path) {
                let clean = status.trim().to_string();
                footprint
                    .cpu_mitigations
                    .insert(name.to_string(), clean.clone());
                let lower = clean.to_ascii_lowercase();
                let vuln = lower.contains("vulnerable");
                if matches!(name, "spectre_v2" | "retbleed" | "spec_rstack_overflow") {
                    saw_branch = true;
                    if vuln {
                        branch_ok = false;
                    }
                }
                if matches!(
                    name,
                    "mds" | "gds" | "reg_file_data_sampling" | "mmio_stale_data"
                ) {
                    saw_reg = true;
                    if vuln {
                        reg_ok = false;
                    }
                }
                record_fact(
                    facts,
                    redactor,
                    format!("cpu.vuln.{name}"),
                    format!("/sys/devices/system/cpu/vulnerabilities/{name}"),
                    ObservedValue::Text(clean),
                );
            }
        }

        if saw_branch {
            record_fact(
                facts,
                redactor,
                "cpu.vuln.branch_predictor_mitigated",
                "/sys/devices/system/cpu/vulnerabilities",
                ObservedValue::Text(if branch_ok {
                    String::from("mitigated")
                } else {
                    String::from("vulnerable")
                }),
            );
        }
        if saw_reg {
            record_fact(
                facts,
                redactor,
                "cpu.vuln.reg_gather_mitigated",
                "/sys/devices/system/cpu/vulnerabilities",
                ObservedValue::Text(if reg_ok {
                    String::from("mitigated")
                } else {
                    String::from("vulnerable")
                }),
            );
        }
    }

    if let BoundedRead::Ok(smt) = read_bounded(&root.join("sys/devices/system/cpu/smt/control")) {
        record_fact(
            facts,
            redactor,
            "cpu.smt_control",
            "/sys/devices/system/cpu/smt/control",
            ObservedValue::Text(smt.trim().to_ascii_lowercase()),
        );
    }
}

fn probe_mounts_and_fs(
    root: &Path,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let mounts_content = match read_bounded(&root.join("proc/mounts")) {
        BoundedRead::Ok(s) => Some(s),
        _ => match read_bounded(&root.join("proc/self/mounts")) {
            BoundedRead::Ok(s) => Some(s),
            _ => None,
        },
    };

    if let Some(mounts) = mounts_content {
        for line in mounts.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            let dev = cols[0];
            let target = cols[1];
            let opts_str = cols[3];
            let opts_list: Vec<String> = opts_str.split(',').map(String::from).collect();

            match target {
                "/tmp" => {
                    record_fact(
                        facts,
                        redactor,
                        "mount.tmp.options",
                        "/proc/mounts",
                        ObservedValue::List(opts_list),
                    );
                }
                "/var/tmp" => {
                    record_fact(
                        facts,
                        redactor,
                        "mount.var_tmp.options",
                        "/proc/mounts",
                        ObservedValue::List(opts_list),
                    );
                }
                "/dev/shm" => {
                    record_fact(
                        facts,
                        redactor,
                        "mount.dev_shm.options",
                        "/proc/mounts",
                        ObservedValue::List(opts_list),
                    );
                }
                "/home" => {
                    record_fact(
                        facts,
                        redactor,
                        "mount.home.options",
                        "/proc/mounts",
                        ObservedValue::List(opts_list),
                    );
                }
                "/proc" => {
                    record_fact(
                        facts,
                        redactor,
                        "mount.proc.hidepid",
                        "/proc/mounts",
                        ObservedValue::Text(opts_str.to_string()),
                    );
                }
                "/" => {
                    let is_verity = dev.contains("verity") || dev.contains("/dev/dm-");
                    let is_ro = opts_list.iter().any(|o| o == "ro");
                    if is_verity && is_ro {
                        record_fact(
                            facts,
                            redactor,
                            "fs.root_dm_verity",
                            "/proc/mounts",
                            ObservedValue::Text(String::from("enabled_ro")),
                        );
                    }
                }
                _ => {}
            }
        }
    }

    // Privileged path read-only check: NEVER panic or error on PermissionDenied!
    // P1-11: Only emit `fs.umask_and_shadow_perms = 027_and_0600` when /etc/login.defs UMASK
    // is actually 027/077 AND /etc/shadow permissions are <= 0o640 (never blindly on EACCES!).
    let shadow_path = root.join("etc/shadow");
    let login_umask_ok = match read_bounded(&root.join("etc/login.defs")) {
        BoundedRead::Ok(txt) => txt.lines().any(|l| {
            let t = l.split('#').next().unwrap_or(l).trim();
            let mut toks = t.split_whitespace();
            toks.next().is_some_and(|k| k.eq_ignore_ascii_case("UMASK"))
                && toks
                    .next()
                    .is_some_and(|v| matches!(v, "027" | "0027" | "077" | "0077"))
        }),
        _ => false,
    };
    let shadow_mode_ok = shadow_permissions_safe(&shadow_path);
    match read_bounded(&shadow_path) {
        BoundedRead::PermissionDenied => {
            record_fact(
                facts,
                redactor,
                "fs.etc_shadow_access",
                "/etc/shadow",
                ObservedValue::Text(String::from("unreadable_unprivileged")),
            );
            if login_umask_ok && shadow_mode_ok {
                record_fact(
                    facts,
                    redactor,
                    "fs.umask_and_shadow_perms",
                    "/etc/login.defs+/etc/shadow",
                    ObservedValue::Text(String::from("027_and_0600")),
                );
            } else if root.join("etc/login.defs").exists() {
                record_fact(
                    facts,
                    redactor,
                    "fs.umask_and_shadow_perms",
                    "/etc/login.defs+/etc/shadow",
                    ObservedValue::Text(String::from("permissive_umask_or_perms")),
                );
            }
        }
        BoundedRead::Ok(_) => {
            // Never copy shadow contents into snapshot! Record metadata only.
            record_fact(
                facts,
                redactor,
                "fs.etc_shadow_access",
                "/etc/shadow",
                ObservedValue::Text(String::from("readable_by_current_uid")),
            );
            if login_umask_ok && shadow_mode_ok {
                record_fact(
                    facts,
                    redactor,
                    "fs.umask_and_shadow_perms",
                    "/etc/login.defs+/etc/shadow",
                    ObservedValue::Text(String::from("027_and_0600")),
                );
            }
        }
        BoundedRead::NotFound | BoundedRead::OtherError => {}
    }
}

fn probe_sshd_files(
    root: &Path,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let mut combined = String::new();
    let dropin_dir = root.join("etc/ssh/sshd_config.d");
    if let Ok(entries) = fs::read_dir(&dropin_dir) {
        let mut files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("conf"))
            .collect();
        files.sort();
        for p in files {
            if let BoundedRead::Ok(txt) = read_bounded(&p) {
                combined.push_str(&txt);
                combined.push('\n');
            }
        }
    }
    match read_bounded(&root.join("etc/ssh/sshd_config")) {
        BoundedRead::Ok(txt) => {
            combined.push_str(&txt);
            combined.push('\n');
        }
        BoundedRead::PermissionDenied => {
            record_fact(
                facts,
                redactor,
                "sshd.config_access",
                "/etc/ssh/sshd_config",
                ObservedValue::Text(String::from("unreadable_unprivileged")),
            );
        }
        BoundedRead::NotFound | BoundedRead::OtherError => {}
    }
    if !combined.trim().is_empty() {
        parse_sshd_config(
            "/etc/ssh/sshd_config",
            &combined,
            footprint,
            facts,
            redactor,
        );
    }
}

fn probe_listening_ports(
    root: &Path,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let mut ports: BTreeSet<u16> = BTreeSet::new();
    for rel in ["proc/net/tcp", "proc/net/tcp6"] {
        if let BoundedRead::Ok(txt) = read_bounded(&root.join(rel)) {
            ports.extend(parse_proc_net_tcp_listening_ports(&txt));
        }
    }
    if ports.is_empty() {
        return;
    }

    for &port in &ports {
        footprint.listening_ports.insert(port);
        match port {
            22 => {
                footprint.workloads.insert(WorkloadTag::SshServer);
            }
            80 | 443 => {
                footprint.workloads.insert(WorkloadTag::Nginx);
            }
            5432 => {
                footprint.workloads.insert(WorkloadTag::PostgreSql);
            }
            6379 => {
                footprint.workloads.insert(WorkloadTag::Redis);
            }
            2375 | 2376 => {
                footprint.workloads.insert(WorkloadTag::Docker);
            }
            2379 | 2380 | 6443 => {
                footprint
                    .workloads
                    .insert(WorkloadTag::KubernetesControlPlane);
                footprint.workloads.insert(WorkloadTag::Kubernetes);
            }
            10250 => {
                footprint.workloads.insert(WorkloadTag::Kubernetes);
            }
            11434 => {
                footprint.workloads.insert(WorkloadTag::OllamaLlm);
            }
            6274 | 6277 => {
                footprint.workloads.insert(WorkloadTag::McpServer);
            }
            8265 => {
                footprint.custom_tags.insert(String::from("ray_dashboard"));
            }
            _ => {}
        }
    }

    let port_strs: Vec<String> = ports.iter().map(u16::to_string).collect();
    record_fact(
        facts,
        redactor,
        "net.listening_ports",
        "/proc/net/tcp",
        ObservedValue::List(port_strs),
    );
}

fn probe_virtualization_and_containers(
    root: &Path,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let in_docker = root.join(".dockerenv").exists();
    let in_podman = root.join("run/.containerenv").exists();
    if in_docker {
        footprint.workloads.insert(WorkloadTag::Docker);
        record_fact(
            facts,
            redactor,
            "host.container_runtime",
            "/.dockerenv",
            ObservedValue::Text(String::from("docker")),
        );
    } else if in_podman {
        footprint.workloads.insert(WorkloadTag::Podman);
        record_fact(
            facts,
            redactor,
            "host.container_runtime",
            "/run/.containerenv",
            ObservedValue::Text(String::from("podman")),
        );
    }

    if let BoundedRead::Ok(ver) = read_bounded(&root.join("proc/version")) {
        let lower = ver.to_ascii_lowercase();
        if lower.contains("microsoft") || lower.contains("wsl") {
            record_fact(
                facts,
                redactor,
                "host.virtualization",
                "/proc/version",
                ObservedValue::Text(String::from("wsl")),
            );
        }
    }

    if let BoundedRead::Ok(product) = read_bounded(&root.join("sys/class/dmi/id/product_name")) {
        let trimmed = product.trim().to_string();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("amazon ec2") || lower.contains("aws") {
            footprint.workloads.insert(WorkloadTag::CloudAws);
        } else if lower.contains("google compute") {
            footprint.workloads.insert(WorkloadTag::CloudGcp);
        } else if lower.contains("virtual machine") && lower.contains("microsoft") {
            footprint.workloads.insert(WorkloadTag::CloudAzure);
        }
        if !trimmed.is_empty() {
            record_fact(
                facts,
                redactor,
                "host.dmi_product_name",
                "/sys/class/dmi/id/product_name",
                ObservedValue::Text(trimmed),
            );
        }
    }
}

fn probe_hardware_indicators(
    root: &Path,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    if root.join("sys/class/tpm/tpm0").exists() || root.join("dev/tpmrm0").exists() {
        footprint.hardware_security.tpm2_present = true;
        footprint.hardware_security.silicon_rot = SiliconRot::Tpm2;
        record_fact(
            facts,
            redactor,
            "hw.tpm2_present",
            "/sys/class/tpm/tpm0",
            ObservedValue::Bool(true),
        );
    }

    if root.join("sys/firmware/efi").exists() {
        record_fact(
            facts,
            redactor,
            "hw.efi_present",
            "/sys/firmware/efi",
            ObservedValue::Bool(true),
        );
        // Check standard SecureBoot EFI variable when readable.
        let sb_var =
            root.join("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
        if let Ok(bytes) = read_bounded_bytes(&sb_var, 64) {
            if bytes.len() >= 5 && bytes[4] == 1 {
                footprint.hardware_security.secure_boot = true;
                record_fact(
                    facts,
                    redactor,
                    "boot.uefi_secure_boot_pk",
                    "/sys/firmware/efi/efivars/SecureBoot",
                    ObservedValue::Text(String::from("enabled_verified_pk")),
                );
            }
        }
    }

    // P1-11: Do not claim `boot.iommu_strict = enabled` if /proc/cmdline explicitly disabled
    // strict DMA translation via `iommu.passthrough=1` or `iommu=pt`.
    let cmdline_iommu_pt = facts
        .get("cmdline.iommu")
        .is_some_and(|f| f.value.display_value() == "passthrough");
    if has_dir_entries(&root.join("sys/kernel/iommu_groups")) {
        if !cmdline_iommu_pt {
            footprint.hardware_security.iommu_enabled = true;
        }
        record_fact(
            facts,
            redactor,
            "boot.iommu_strict",
            "/sys/kernel/iommu_groups",
            ObservedValue::Text(if cmdline_iommu_pt {
                String::from("passthrough")
            } else {
                String::from("enabled")
            }),
        );
    }

    if has_dir_entries(&root.join("sys/class/infiniband")) {
        footprint.workloads.insert(WorkloadTag::InfiniBandRdma);
        footprint.workloads.insert(WorkloadTag::GpudirectRdma);
        footprint.constraints.preserve_rdma_p2p = true;
        record_fact(
            facts,
            redactor,
            "hw.infiniband_present",
            "/sys/class/infiniband",
            ObservedValue::Bool(true),
        );
    }

    if root.join("dev/nvidia0").exists() || root.join("proc/driver/nvidia/version").exists() {
        footprint.workloads.insert(WorkloadTag::NvidiaGpuCluster);
        record_fact(
            facts,
            redactor,
            "hw.nvidia_gpu_present",
            "/dev/nvidia0",
            ObservedValue::Bool(true),
        );
        if let BoundedRead::Ok(params) = read_bounded(&root.join("proc/driver/nvidia/params")) {
            for line in params.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim() == "RmProfilingAdminOnly" {
                        record_fact(
                            facts,
                            redactor,
                            "gpu.rm_profiling_admin_only",
                            "/proc/driver/nvidia/params",
                            parse_scalar_value(v),
                        );
                    }
                }
            }
        }
    }

    if root.join("dev/ipmi0").exists() {
        footprint.hardware_security.oob_bmc_present = true;
        footprint.workloads.insert(WorkloadTag::OpenBmcRedfish);
        record_fact(
            facts,
            redactor,
            "hw.ipmi_bmc_present",
            "/dev/ipmi0",
            ObservedValue::Bool(true),
        );
    }
}

fn probe_processes_and_suite(
    root: &Path,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let mut detected_names: BTreeSet<String> = BTreeSet::new();

    // Scan /proc/<pid>/comm cleanly (bounded to 4096 entries).
    if let Ok(entries) = fs::read_dir(root.join("proc")) {
        for entry in entries.filter_map(Result::ok).take(4096) {
            let name = entry.file_name();
            let Some(pid_str) = name.to_str() else {
                continue;
            };
            if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if let BoundedRead::Ok(comm) = read_bounded(&entry.path().join("comm")) {
                let c = comm.trim().to_ascii_lowercase();
                if !c.is_empty() {
                    detected_names.insert(c);
                }
            }
        }
    }

    // Also inspect systemd unit names in /etc/systemd/system.
    if let Ok(entries) = fs::read_dir(root.join("etc/systemd/system")) {
        for entry in entries.filter_map(Result::ok).take(512) {
            if let Some(unit) = entry.file_name().to_str() {
                if unit.ends_with(".service") {
                    footprint.systemd_units.insert(unit.to_string());
                    detected_names.insert(unit.trim_end_matches(".service").to_ascii_lowercase());
                }
            }
        }
    }

    // Sibling xonoxitron suite detection (processes, units, or /etc/<tool> directories).
    let suite_tools: &[(&str, WorkloadTag, &str)] = &[
        (
            "bulkhead",
            WorkloadTag::BulkheadEbpfAgent,
            "suite.bulkhead_detected",
        ),
        (
            "caplock",
            WorkloadTag::CaplockL7Proxy,
            "suite.caplock_detected",
        ),
        (
            "asmie",
            WorkloadTag::AsmieInferenceHost,
            "suite.asmie_detected",
        ),
        (
            "boresight",
            WorkloadTag::BoresightIntel,
            "suite.boresight_detected",
        ),
        (
            "caisson",
            WorkloadTag::CaissonLangSec,
            "suite.caisson_detected",
        ),
        (
            "ironforge",
            WorkloadTag::IronforgeCi,
            "suite.ironforge_detected",
        ),
    ];

    for &(tool, tag, fact_key) in suite_tools {
        let present =
            detected_names.iter().any(|n| n.contains(tool)) || root.join("etc").join(tool).exists();
        if present {
            footprint.workloads.insert(tag);
            record_fact(
                facts,
                redactor,
                fact_key,
                "/proc",
                ObservedValue::Bool(true),
            );
        }
    }

    // General runtime daemon detection.
    if detected_names.iter().any(|n| n.contains("containerd")) {
        footprint.workloads.insert(WorkloadTag::Containerd);
    }
    if detected_names.iter().any(|n| n.contains("dockerd")) {
        footprint.workloads.insert(WorkloadTag::Docker);
    }
    if detected_names.iter().any(|n| n.contains("kubelet")) {
        footprint.workloads.insert(WorkloadTag::Kubernetes);
    }
    if detected_names.iter().any(|n| n.contains("cilium")) {
        footprint.workloads.insert(WorkloadTag::CiliumEbpf);
    }
    if detected_names.iter().any(|n| n.contains("slurm")) {
        footprint.workloads.insert(WorkloadTag::SlurmHpc);
    }
    if detected_names.iter().any(|n| n.contains("ollama")) {
        footprint.workloads.insert(WorkloadTag::OllamaLlm);
    }
    if detected_names.iter().any(|n| n.contains("vllm")) {
        footprint.workloads.insert(WorkloadTag::VllmInference);
    }
}

fn probe_non_linux_host(
    os_kind: OsKind,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) -> String {
    let raw_host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| format!("{:?}-host", os_kind).to_ascii_lowercase());

    record_fact(
        facts,
        redactor,
        "os.family",
        "std::env::consts::OS",
        ObservedValue::Text(std::env::consts::OS.to_string()),
    );
    record_fact(
        facts,
        redactor,
        "os.arch",
        "std::env::consts::ARCH",
        ObservedValue::Text(std::env::consts::ARCH.to_string()),
    );

    if os_kind == OsKind::MacOs {
        footprint.distro_or_rtos = Some(String::from("macos"));
        let sys_ver = Path::new("/System/Library/CoreServices/SystemVersion.plist");
        if let BoundedRead::Ok(plist) = read_bounded(sys_ver) {
            if let Some(ver) = extract_plist_string(&plist, "ProductVersion") {
                footprint.distro_or_rtos = Some(format!("macos-{ver}"));
                record_fact(
                    facts,
                    redactor,
                    "os.distro",
                    "/System/Library/CoreServices/SystemVersion.plist",
                    ObservedValue::Text(format!("macos-{ver}")),
                );
            }
        }
        if let BoundedRead::Ok(sshd) = read_bounded(Path::new("/etc/ssh/sshd_config")) {
            parse_sshd_config("/etc/ssh/sshd_config", &sshd, footprint, facts, redactor);
        }
    } else if os_kind == OsKind::Windows {
        footprint.distro_or_rtos = Some(String::from("windows"));
        record_fact(
            facts,
            redactor,
            "os.distro",
            "std::env::consts::OS",
            ObservedValue::Text(String::from("windows")),
        );
    }

    raw_host
}

fn infer_live_compute_tier(footprint: &SystemFootprint) -> ComputeTier {
    if footprint.has_any_workload(&[
        WorkloadTag::FrontierGpuTraining,
        WorkloadTag::SlurmHpc,
        WorkloadTag::InfiniBandRdma,
        WorkloadTag::ModelWeightVault,
    ]) || (footprint.has_workload(WorkloadTag::NvidiaGpuCluster)
        && footprint.has_workload(WorkloadTag::OpenBmcRedfish))
    {
        return ComputeTier::T5FrontierSupercluster;
    }
    if footprint.has_any_workload(&[
        WorkloadTag::McpServer,
        WorkloadTag::OllamaLlm,
        WorkloadTag::VllmInference,
        WorkloadTag::AsmieInferenceHost,
        WorkloadTag::AutonomousCodingAgent,
    ]) {
        return ComputeTier::T4AiAgentMcpHost;
    }
    if footprint.has_any_workload(&[
        WorkloadTag::Kubernetes,
        WorkloadTag::KubernetesControlPlane,
        WorkloadTag::Docker,
        WorkloadTag::Containerd,
        WorkloadTag::Podman,
        WorkloadTag::CloudAws,
        WorkloadTag::CloudGcp,
        WorkloadTag::CloudAzure,
    ]) {
        return ComputeTier::T3ContainerK8sCloud;
    }
    if footprint.tier == ComputeTier::T1EmbeddedLinux {
        return ComputeTier::T1EmbeddedLinux;
    }
    ComputeTier::T2WorkstationServer
}

fn detect_compile_os() -> OsKind {
    if cfg!(target_os = "linux") {
        OsKind::Linux
    } else if cfg!(target_os = "macos") {
        OsKind::MacOs
    } else if cfg!(target_os = "windows") {
        OsKind::Windows
    } else if cfg!(target_os = "freebsd") {
        OsKind::FreeBsd
    } else {
        OsKind::Unknown
    }
}

fn read_bounded(path: &Path) -> BoundedRead {
    match read_bounded_bytes(path, MAX_READ_BYTES) {
        Ok(bytes) => BoundedRead::Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Err(err) => match err.kind() {
            io::ErrorKind::PermissionDenied => BoundedRead::PermissionDenied,
            io::ErrorKind::NotFound => BoundedRead::NotFound,
            _ => BoundedRead::OtherError,
        },
    }
}

fn read_bounded_bytes(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf)?;
    Ok(buf)
}

fn has_dir_entries(path: &Path) -> bool {
    fs::read_dir(path)
        .ok()
        .and_then(|mut it| it.next())
        .is_some()
}

fn infer_landlock_abi_from_kernel(kernel_ver: &str) -> Option<u8> {
    let (maj, min, _) = shearwall_core::parse_semver_tuple(kernel_ver)?;
    if (maj, min) >= (6, 12) {
        Some(6)
    } else if (maj, min) >= (6, 10) {
        Some(5)
    } else if (maj, min) >= (6, 7) {
        Some(4)
    } else if (maj, min) >= (6, 2) {
        Some(3)
    } else if (maj, min) >= (5, 19) {
        Some(2)
    } else if (maj, min) >= (5, 13) {
        Some(1)
    } else {
        None
    }
}

#[cfg(unix)]
fn shadow_permissions_safe(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| {
            let mode = m.permissions().mode() & 0o777;
            // Disallow any world access and any group write/exec (`0000`, `0400`, `0600`, `0640`).
            (mode & 0o037) == 0
        })
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn shadow_permissions_safe(_path: &Path) -> bool {
    false
}

fn parse_bracketed_token(s: &str) -> Option<&str> {
    let start = s.find('[')?;
    let end = s[start + 1..].find(']')?;
    Some(&s[start + 1..start + 1 + end])
}

fn extract_plist_string(plist: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let pos = plist.find(&needle)?;
    let rest = &plist[pos + needle.len()..];
    let s_start = rest.find("<string>")? + 8;
    let s_end = rest[s_start..].find("</string>")?;
    Some(rest[s_start..s_start + s_end].trim().to_string())
}

pub(crate) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "shearwall_probe_live_{}_{}_{}",
                tag,
                std::process::id(),
                n
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn write(&self, rel: &str, content: &str) {
            let p = self.0.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(p, content).unwrap();
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn live_host_probe_succeeds_and_seals_on_current_os() {
        let opts = LiveProbeOptions {
            captured_at_unix: Some(1_700_000_000),
            ..LiveProbeOptions::default()
        };
        let snap = probe_live_host(&opts).unwrap();
        assert!(snap.verify_integrity().is_ok());
        assert!(snap.redaction.enabled);
        assert!(snap.collector.target_label.starts_with("host-"));
    }

    #[test]
    fn synthetic_linux_sysroot_collects_kspp_ports_hw_and_suite() {
        let root = TempDirGuard::new("sysroot");
        root.write("proc/sys/kernel/hostname", "secret-corp-node-09.internal\n");
        root.write("proc/sys/kernel/osrelease", "6.12.10-hardened\n");
        root.write("etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n");
        root.write("proc/sys/kernel/io_uring_disabled", "2\n");
        root.write("proc/sys/kernel/unprivileged_bpf_disabled", "1\n");
        root.write("proc/sys/net/core/bpf_jit_harden", "2\n");
        root.write("proc/sys/kernel/kptr_restrict", "2\n");
        root.write("proc/sys/kernel/dmesg_restrict", "1\n");
        root.write("proc/sys/kernel/perf_event_paranoid", "3\n");
        root.write("proc/sys/kernel/yama/ptrace_scope", "2\n");
        root.write("proc/sys/kernel/unprivileged_userns_clone", "0\n");
        root.write("proc/sys/vm/unprivileged_userfaultfd", "0\n");
        root.write("proc/sys/net/ipv4/ip_forward", "0\n");
        root.write("proc/sys/net/ipv4/conf/all/rp_filter", "1\n");
        root.write("proc/sys/net/ipv4/tcp_syncookies", "1\n");
        root.write("proc/sys/net/ipv4/conf/all/accept_redirects", "0\n");
        root.write("proc/sys/kernel/randomize_va_space", "2\n");
        root.write(
            "proc/cmdline",
            "BOOT_IMAGE=/vmlinuz lockdown=integrity init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 intel_iommu=on iommu.strict=1 module.sig_enforce=1 lsm=landlock,lockdown,yama,apparmor,bpf\n",
        );
        root.write(
            "sys/kernel/security/lsm",
            "landlock,lockdown,yama,apparmor,bpf\n",
        );
        root.write(
            "sys/kernel/security/lockdown",
            "none [integrity] confidentiality\n",
        );
        root.write("sys/module/apparmor/parameters/enabled", "Y\n");
        root.write(
            "sys/devices/system/cpu/vulnerabilities/spectre_v2",
            "Mitigation: Enhanced / Automatic IBRS\n",
        );
        root.write("sys/devices/system/cpu/smt/control", "off\n");
        root.write(
            "proc/mounts",
            "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\nproc /proc proc rw,hidepid=2 0 0\n",
        );
        root.write(
            "etc/ssh/sshd_config",
            "PermitRootLogin no\nPasswordAuthentication no\nKexAlgorithms sntrup761x25519-sha512@openssh.com\nAllowTcpForwarding no\nX11Forwarding no\nAllowGroups wheel\n",
        );
        // Port 22 (0x0016) and 11434 (0x2CAA) listening
        root.write(
            "proc/net/tcp",
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 123\n   1: 0100007F:2CAA 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 124\n",
        );
        root.write("sys/fs/cgroup/cgroup.controllers", "cpu io memory pids\n");
        root.write("sys/class/tpm/tpm0/caps", "tpm2\n");
        root.write("sys/firmware/efi/fw_platform_size", "64\n");
        root.write("proc/101/comm", "bulkhead\n");
        root.write("proc/102/comm", "caplock\n");

        let opts = LiveProbeOptions {
            sysroot: Some(root.0.clone()),
            captured_at_unix: Some(1_700_000_123),
            ..LiveProbeOptions::default()
        };
        let snap = probe_live_host(&opts).unwrap();
        assert!(snap.verify_integrity().is_ok());

        // Redaction check: raw hostname must NOT leak anywhere in canonical JSON.
        let json = snap.to_canonical_json().unwrap();
        assert!(!json.contains("secret-corp-node-09"));

        assert_eq!(snap.footprint.tier, ComputeTier::T4AiAgentMcpHost);
        assert!(snap.footprint.has_workload(WorkloadTag::BulkheadEbpfAgent));
        assert!(snap.footprint.has_workload(WorkloadTag::CaplockL7Proxy));
        assert!(snap.footprint.has_workload(WorkloadTag::OllamaLlm));
        assert!(snap.footprint.listening_ports.contains(&22));
        assert!(snap.footprint.listening_ports.contains(&11434));
        assert!(snap.footprint.hardware_security.tpm2_present);
        assert!(snap.footprint.hardware_security.iommu_enabled);
        assert_eq!(
            snap.facts
                .get("sysctl.kernel.io_uring_disabled")
                .map(|f| f.value.display_value()),
            Some(String::from("2"))
        );
        assert_eq!(
            snap.facts
                .get("security.kernel_lockdown")
                .map(|f| f.value.display_value()),
            Some(String::from("integrity"))
        );
        assert_eq!(
            snap.facts
                .get("sshd.permit_root_login")
                .map(|f| f.value.display_value()),
            Some(String::from("no"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn privileged_etc_shadow_is_handled_gracefully_without_leaking_contents() {
        use std::os::unix::fs::PermissionsExt;

        let root = TempDirGuard::new("priv_shadow");
        root.write("etc/shadow", "root:$6$neverleakhash:19000:0:99999:7:::\n");
        let shadow_path = root.0.join("etc/shadow");
        let _ = fs::set_permissions(&shadow_path, fs::Permissions::from_mode(0o000));

        let snap = probe_live_host(&LiveProbeOptions {
            sysroot: Some(root.0.clone()),
            captured_at_unix: Some(1_700_000_200),
            ..LiveProbeOptions::default()
        })
        .unwrap();

        let _ = fs::set_permissions(&shadow_path, fs::Permissions::from_mode(0o600));
        assert!(snap.verify_integrity().is_ok());

        let access = snap
            .facts
            .get("fs.etc_shadow_access")
            .map(|f| f.value.display_value());
        assert!(matches!(
            access.as_deref(),
            Some("unreadable_unprivileged") | Some("readable_by_current_uid")
        ));

        let canon = snap.to_canonical_json().unwrap();
        assert!(!canon.contains("neverleakhash"));
    }
}
