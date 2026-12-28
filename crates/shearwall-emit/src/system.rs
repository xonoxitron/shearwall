//! Tiers 1-5 system, container, cloud, AI-host, and frontier supercluster emitters
//! (Targets 6 through 15).

use std::fmt::Write;

use serde_json::json;
use shearwall_core::{ControlDisposition, HardeningProfile, NetworkExposure, WorkloadTag};

use crate::error::EmitError;
use crate::types::{EmitContext, EmitTarget, EmittedArtifact, EmittedFile};
use crate::util::{
    collect_playbook_snippets, format_unix_iso8601, sanitize_unit_name, short_digest, yaml_quote,
};

/// Target 6: Emits `/etc/sysctl.d/99-shearwall.conf` combining Linux KSPP kernel self-protection
/// with Conflict-DAG workload adaptations and rationale comments.
pub fn emit_sysctl_conf(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let fp = &ctx.snapshot.footprint;
    let needs_ip_forward = fp.has_any_workload(&[
        WorkloadTag::Kubernetes,
        WorkloadTag::Docker,
        WorkloadTag::Containerd,
        WorkloadTag::CiliumEbpf,
        WorkloadTag::WireGuard,
        WorkloadTag::EdgeRouterNat,
    ]);
    let has_ebpf_agent = fp.has_any_workload(&[
        WorkloadTag::BulkheadEbpfAgent,
        WorkloadTag::CiliumEbpf,
        WorkloadTag::UnprivilegedEbpfProfiler,
    ]);
    let needs_userns = fp.has_any_workload(&[
        WorkloadTag::DockerRootless,
        WorkloadTag::Podman,
        WorkloadTag::KataFirecracker,
        WorkloadTag::Kubernetes,
    ]);
    let dev_host = fp.has_workload(WorkloadTag::DevWorkstation);
    let paranoid = ctx
        .assessment
        .profile
        .includes(HardeningProfile::L3Paranoid);

    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "# SHEARWALL Kernel & Network Hardening (/etc/sysctl.d/99-shearwall.conf)"
    );
    let _ = writeln!(
        out,
        "# Tier: {} | Profile: {} | Snapshot BLAKE3: {} | Generated: {}",
        fp.tier.short_code(),
        ctx.assessment.profile.slug(),
        short_digest(&ctx.snapshot.blake3_digest, 16),
        format_unix_iso8601(ctx.effective_timestamp())
    );
    let _ = writeln!(out, "# Apply safely: sysctl --system");
    let _ = writeln!(out);

    let _ = writeln!(out, "# 1. Linux KSPP Kernel Self-Protection");
    let _ = writeln!(out, "kernel.kptr_restrict = 2");
    let _ = writeln!(out, "kernel.dmesg_restrict = 1");
    let _ = writeln!(out, "kernel.perf_event_paranoid = 3");
    let _ = writeln!(out, "kernel.kexec_load_disabled = 1");
    let _ = writeln!(out, "kernel.sysrq = 0");
    let _ = writeln!(out, "kernel.randomize_va_space = 2");
    let _ = writeln!(out, "kernel.core_uses_pid = 1");
    let _ = writeln!(out, "kernel.io_uring_disabled = 2");
    if dev_host {
        let _ = writeln!(
            out,
            "# [CONFLICT-DAG ADAPTED] dev_workstation detected: ptrace_scope=1 allows parent-child debuggers"
        );
        let _ = writeln!(out, "kernel.yama.ptrace_scope = 1");
    } else {
        let _ = writeln!(out, "kernel.yama.ptrace_scope = 2");
    }
    let _ = writeln!(out, "vm.mmap_rnd_bits = 32");
    let _ = writeln!(out, "vm.mmap_rnd_compat_bits = 16");
    let _ = writeln!(out, "vm.unprivileged_userfaultfd = 0");
    let _ = writeln!(out, "fs.protected_hardlinks = 1");
    let _ = writeln!(out, "fs.protected_symlinks = 1");
    let _ = writeln!(out, "fs.protected_fifos = 2");
    let _ = writeln!(out, "fs.protected_regular = 2");
    let _ = writeln!(out, "fs.suid_dumpable = 0");
    let _ = writeln!(out);

    let _ = writeln!(out, "# 2. eBPF & User Namespaces (Workload-Adapted)");
    if has_ebpf_agent {
        let _ = writeln!(
            out,
            "# [CONFLICT-DAG ADAPTED] Bulkhead/Cilium eBPF agent detected: keep unprivileged_bpf_disabled=1"
        );
        let _ = writeln!(
            out,
            "# and grant CAP_BPF + CAP_PERFMON exclusively to vetted daemon systemd drop-ins."
        );
    }
    let _ = writeln!(out, "kernel.unprivileged_bpf_disabled = 1");
    let _ = writeln!(out, "net.core.bpf_jit_harden = 2");
    if needs_userns {
        let _ = writeln!(
            out,
            "# [CONFLICT-DAG ADAPTED] Rootless container/K8s workload detected: preserve user namespaces"
        );
        let _ = writeln!(
            out,
            "# with bounded namespace quota and AppArmor/Landlock unprivileged userns confinement."
        );
        let _ = writeln!(out, "kernel.unprivileged_userns_clone = 1");
        let _ = writeln!(out, "kernel.apparmor_restrict_unprivileged_userns = 1");
        let _ = writeln!(out, "user.max_user_namespaces = 15000");
    } else {
        let _ = writeln!(out, "kernel.unprivileged_userns_clone = 0");
        let _ = writeln!(out, "kernel.apparmor_restrict_unprivileged_userns = 1");
        if paranoid {
            let _ = writeln!(out, "user.max_user_namespaces = 0");
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "# 3. Network Stack Hardening & Routing Conflict Resolution"
    );
    if needs_ip_forward {
        let _ = writeln!(
            out,
            "# [CONFLICT-DAG ADAPTED] Container/K8s/Cilium/WireGuard routing active:"
        );
        let _ = writeln!(
            out,
            "# preserving ip_forward=1 and loose rp_filter=2; compensated by nftables forward default-drop & CNI policies."
        );
        let _ = writeln!(out, "net.ipv4.ip_forward = 1");
        let _ = writeln!(out, "net.ipv4.conf.all.rp_filter = 2");
        let _ = writeln!(out, "net.ipv4.conf.default.rp_filter = 2");
    } else {
        let _ = writeln!(out, "net.ipv4.ip_forward = 0");
        let _ = writeln!(out, "net.ipv6.conf.all.forwarding = 0");
        let _ = writeln!(out, "net.ipv4.conf.all.rp_filter = 1");
        let _ = writeln!(out, "net.ipv4.conf.default.rp_filter = 1");
    }
    let _ = writeln!(out, "net.ipv4.tcp_syncookies = 1");
    let _ = writeln!(out, "net.ipv4.tcp_rfc1337 = 1");
    let _ = writeln!(out, "net.ipv4.conf.all.accept_redirects = 0");
    let _ = writeln!(out, "net.ipv4.conf.default.accept_redirects = 0");
    let _ = writeln!(out, "net.ipv4.conf.all.secure_redirects = 0");
    let _ = writeln!(out, "net.ipv4.conf.all.send_redirects = 0");
    let _ = writeln!(out, "net.ipv4.conf.all.accept_source_route = 0");
    let _ = writeln!(out, "net.ipv4.conf.all.log_martians = 1");
    let _ = writeln!(out, "net.ipv4.icmp_echo_ignore_broadcasts = 1");
    let _ = writeln!(out, "net.ipv4.icmp_ignore_bogus_error_responses = 1");
    let _ = writeln!(out, "net.ipv6.conf.all.accept_redirects = 0");
    let _ = writeln!(out, "net.ipv6.conf.default.accept_redirects = 0");
    let _ = writeln!(out, "net.ipv6.conf.all.accept_source_route = 0");
    let _ = writeln!(out, "net.ipv6.conf.all.accept_ra = 0");

    let adapted: Vec<_> = ctx
        .assessment
        .justifications
        .iter()
        .filter(|j| j.disposition == ControlDisposition::Adapted)
        .collect();
    if !adapted.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "# 4. Active Solver Conflict-DAG Adaptation Ledger");
        for entry in adapted {
            let _ = writeln!(
                out,
                "# - [{}] ({}) {}",
                entry.control_id, entry.trigger_predicate, entry.technical_rationale
            );
        }
    }

    let snippets = collect_playbook_snippets(ctx, &["sysctl"]);
    if !snippets.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "# 5. Playbook Control-Specific Sysctl Snippets");
        for (step, rem) in snippets {
            let _ = writeln!(out, "# [{}] {}", step.control_id, step.title);
            let _ = writeln!(out, "{}", rem.snippet.trim());
        }
    }

    Ok(EmittedArtifact::new(
        EmitTarget::SysctlConf,
        "99-shearwall.conf",
        Some(String::from("/etc/sysctl.d/99-shearwall.conf")),
        "text/plain",
        out,
    ))
}

/// Target 7: Emits `/etc/ssh/sshd_config.d/99-shearwall.conf` with post-quantum hybrid KEX,
/// Terrapin strict-kex cipher/MAC hygiene, FIDO2 key support, and an anti-lockout header.
pub fn emit_sshd_config(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let fp = &ctx.snapshot.footprint;
    let active_cidr = fp
        .constraints
        .active_ssh_cidr
        .as_deref()
        .unwrap_or("UNSPECIFIED_ADMIN_CIDR");
    let mut warnings = Vec::new();
    if fp.constraints.preserve_ssh_session || ctx.assessment.playbook.ssh_canary_required {
        warnings.push(String::from(
            "SSH anti-lockout guard active: verify authorized_keys and run `sshd -t` before reload; keep an existing admin session open.",
        ));
    }

    let mut out = String::with_capacity(3072);
    let _ = writeln!(
        out,
        "# SHEARWALL OpenSSH Hardening Drop-In (/etc/ssh/sshd_config.d/99-shearwall.conf)"
    );
    let _ = writeln!(
        out,
        "# Tier: {} | Profile: {} | Snapshot BLAKE3: {} | Generated: {}",
        fp.tier.short_code(),
        ctx.assessment.profile.slug(),
        short_digest(&ctx.snapshot.blake3_digest, 16),
        format_unix_iso8601(ctx.effective_timestamp())
    );
    let _ = writeln!(out, "#");
    let _ = writeln!(out, "# === ANTI-LOCKOUT PRE-FLIGHT GUARD ===");
    let _ = writeln!(
        out,
        "# 1. Confirm non-root operator SSH public key exists in ~/.ssh/authorized_keys."
    );
    let _ = writeln!(
        out,
        "# 2. Active operator CIDR marker: {active_cidr} (preserve_ssh_session={}).",
        fp.constraints.preserve_ssh_session
    );
    let _ = writeln!(
        out,
        "# 3. Validate syntax before reload: sshd -t -f /etc/ssh/sshd_config"
    );
    let _ = writeln!(
        out,
        "# 4. Keep current SSH session open and verify a second login before closing."
    );
    let _ = writeln!(out, "# =====================================");
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "# 1. Post-Quantum Hybrid Key Exchange & Terrapin (CVE-2023-48795) Strict-KEX"
    );
    let _ = writeln!(
        out,
        "# OpenSSH >= 9.6 negotiates kex-strict-c-v00@openssh.com / kex-strict-s-v00@openssh.com automatically."
    );
    let _ = writeln!(
        out,
        "# Disable CBC and non-EtM modes to neutralize prefix-truncation (Terrapin) attacks."
    );
    let _ = writeln!(
        out,
        "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org"
    );
    let _ = writeln!(
        out,
        "Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,chacha20-poly1305@openssh.com"
    );
    let _ = writeln!(
        out,
        "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com"
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "# 2. Hardware FIDO2 Security Keys & Strong Host Keys");
    let _ = writeln!(
        out,
        "HostKeyAlgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com,rsa-sha2-512"
    );
    let _ = writeln!(
        out,
        "PubkeyAcceptedAlgorithms sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,ssh-ed25519"
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "# 3. Authentication & Root Lockout");
    let _ = writeln!(out, "PermitRootLogin no");
    let _ = writeln!(out, "PubkeyAuthentication yes");
    let _ = writeln!(out, "AuthenticationMethods publickey");
    let _ = writeln!(out, "PasswordAuthentication no");
    let _ = writeln!(out, "KbdInteractiveAuthentication no");
    let _ = writeln!(out, "ChallengeResponseAuthentication no");
    let _ = writeln!(out, "PermitEmptyPasswords no");
    let _ = writeln!(out, "HostbasedAuthentication no");
    let _ = writeln!(out, "IgnoreRhosts yes");
    let _ = writeln!(out, "UsePAM yes");
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "# 4. Session Bounds, Forwarding Prohibition & Verbose Audit"
    );
    let _ = writeln!(out, "MaxAuthTries 3");
    let _ = writeln!(out, "MaxSessions 2");
    let _ = writeln!(out, "MaxStartups 10:30:60");
    let _ = writeln!(out, "LoginGraceTime 30");
    let _ = writeln!(out, "ClientAliveInterval 300");
    let _ = writeln!(out, "ClientAliveCountMax 2");
    let _ = writeln!(out, "X11Forwarding no");
    let _ = writeln!(out, "AllowAgentForwarding no");
    let _ = writeln!(out, "AllowTcpForwarding no");
    let _ = writeln!(out, "PermitTunnel no");
    let _ = writeln!(out, "GatewayPorts no");
    let _ = writeln!(out, "PermitUserEnvironment no");
    let _ = writeln!(out, "DisableForwarding yes");
    let _ = writeln!(out, "AllowGroups ssh-users wheel");
    let _ = writeln!(out, "LogLevel VERBOSE");
    let _ = writeln!(out, "Subsystem sftp internal-sftp -f AUTHPRIV -l INFO");

    Ok(EmittedArtifact::new(
        EmitTarget::SshdConfig,
        "99-shearwall.conf",
        Some(String::from("/etc/ssh/sshd_config.d/99-shearwall.conf")),
        "text/plain",
        out,
    )
    .with_warnings(warnings))
}

/// Target 8: Emits a hardened `systemd` service drop-in with `ProtectSystem=strict`, `DynamicUser`,
/// `SystemCallFilter`, Landlock/seccomp guidance, and JIT-adapted `MemoryDenyWriteExecute`.
pub fn emit_systemd_drop_in(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let fp = &ctx.snapshot.footprint;
    let inferred_unit = if let Some(custom) = &ctx.service_name {
        sanitize_unit_name(custom, "shearwall-workload.service")
    } else if fp.has_workload(WorkloadTag::AsmieInferenceHost) {
        String::from("asmie.service")
    } else if fp.has_workload(WorkloadTag::OllamaLlm) {
        String::from("ollama.service")
    } else if fp.has_workload(WorkloadTag::BulkheadEbpfAgent) {
        String::from("bulkhead.service")
    } else if fp.has_workload(WorkloadTag::CaplockL7Proxy) {
        String::from("caplock.service")
    } else if fp.has_workload(WorkloadTag::Nginx) {
        String::from("nginx.service")
    } else {
        String::from("hardened-workload.service")
    };
    let unit_name = if inferred_unit.ends_with(".service") {
        inferred_unit
    } else {
        format!("{inferred_unit}.service")
    };

    let needs_jit = fp.has_any_workload(&[
        WorkloadTag::JvmJit,
        WorkloadTag::NodeV8Jit,
        WorkloadTag::WasmRuntime,
        WorkloadTag::OllamaLlm,
        WorkloadTag::AsmieInferenceHost,
    ]);
    let needs_ebpf_caps =
        fp.has_any_workload(&[WorkloadTag::BulkheadEbpfAgent, WorkloadTag::CiliumEbpf]);
    let landlock_abi = fp.landlock_abi.unwrap_or(0);

    let mut out = String::with_capacity(2560);
    let _ = writeln!(
        out,
        "# SHEARWALL systemd Service Sandbox Drop-In (/etc/systemd/system/{unit_name}.d/99-shearwall-hardening.conf)"
    );
    let _ = writeln!(
        out,
        "# Tier: {} | Profile: {} | Landlock ABI: {} | Snapshot BLAKE3: {}",
        fp.tier.short_code(),
        ctx.assessment.profile.slug(),
        landlock_abi,
        short_digest(&ctx.snapshot.blake3_digest, 16)
    );
    let _ = writeln!(out, "# Verify score: systemd-analyze security {unit_name}");
    let _ = writeln!(out);
    let _ = writeln!(out, "[Service]");
    let _ = writeln!(out, "ProtectSystem=strict");
    let _ = writeln!(out, "ProtectHome=yes");
    let _ = writeln!(out, "PrivateTmp=yes");
    let _ = writeln!(out, "PrivateDevices=yes");
    let _ = writeln!(out, "ProtectKernelTunables=yes");
    let _ = writeln!(out, "ProtectKernelModules=yes");
    let _ = writeln!(out, "ProtectKernelLogs=yes");
    let _ = writeln!(out, "ProtectControlGroups=yes");
    let _ = writeln!(out, "ProtectClock=yes");
    let _ = writeln!(out, "ProtectHostname=yes");
    let _ = writeln!(out, "ProtectProc=invisible");
    let _ = writeln!(out, "ProcSubset=pid");
    let _ = writeln!(out, "NoNewPrivileges=yes");
    let _ = writeln!(out, "LockPersonality=yes");
    let _ = writeln!(out, "RestrictRealtime=yes");
    let _ = writeln!(out, "RestrictSUIDSGID=yes");
    let _ = writeln!(out, "RestrictNamespaces=yes");
    let _ = writeln!(out, "UMask=0077");

    if needs_ebpf_caps {
        let _ = writeln!(
            out,
            "# [CONFLICT-DAG ADAPTED] eBPF CO-RE daemon: scoped CAP_BPF/CAP_PERFMON instead of DynamicUser"
        );
        let _ = writeln!(out, "DynamicUser=no");
        let _ = writeln!(
            out,
            "CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_SYS_RESOURCE"
        );
        let _ = writeln!(out, "AmbientCapabilities=CAP_BPF CAP_PERFMON");
    } else {
        let _ = writeln!(out, "DynamicUser=yes");
        let _ = writeln!(out, "PrivateUsers=yes");
        let _ = writeln!(out, "CapabilityBoundingSet=");
        let _ = writeln!(out, "AmbientCapabilities=");
    }

    if needs_jit {
        let _ = writeln!(
            out,
            "# [CONFLICT-DAG ADAPTED] JIT/Wasm/LLM workload detected: MemoryDenyWriteExecute exempted"
        );
        let _ = writeln!(
            out,
            "# Compensated by strict SystemCallFilter, ProtectSystem=strict, and Landlock LSM path/TCP/IPC ACLs."
        );
        let _ = writeln!(out, "MemoryDenyWriteExecute=no");
    } else {
        let _ = writeln!(out, "MemoryDenyWriteExecute=yes");
    }

    let _ = writeln!(out, "SystemCallArchitectures=native");
    let _ = writeln!(out, "SystemCallErrorNumber=EPERM");
    let _ = writeln!(out, "SystemCallFilter=@system-service");
    let _ = writeln!(
        out,
        "SystemCallFilter=~@privileged @resources @mount @reboot @swap @raw-io @module @debug @obsolete"
    );
    if fp.network_exposure == NetworkExposure::Airgapped {
        let _ = writeln!(out, "PrivateNetwork=yes");
        let _ = writeln!(out, "RestrictAddressFamilies=AF_UNIX");
    } else {
        let _ = writeln!(out, "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6");
        let _ = writeln!(
            out,
            "IPAddressDeny=169.254.169.254/32 169.254.170.2/32 fd00:ec2::254/128"
        );
    }
    if landlock_abi >= 4 {
        let _ = writeln!(
            out,
            "# Host supports Landlock ABI v{landlock_abi}: enforce TCP bind/connect and path rules inside service launcher."
        );
    }

    Ok(EmittedArtifact::new(
        EmitTarget::SystemdDropIn,
        "99-shearwall-hardening.conf",
        Some(format!(
            "/etc/systemd/system/{unit_name}.d/99-shearwall-hardening.conf"
        )),
        "text/plain",
        out,
    ))
}

/// Target 9: Emits a default-deny `nftables.conf` policy with ingress allowlist, egress allowlist,
/// SSH anti-lockout preservation, container forward adaptation, and Cloud IMDS `169.254.169.254` block.
pub fn emit_nftables_rules(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let fp = &ctx.snapshot.footprint;
    let airgapped = fp.network_exposure == NetworkExposure::Airgapped;
    let needs_forward = fp.has_any_workload(&[
        WorkloadTag::Kubernetes,
        WorkloadTag::Docker,
        WorkloadTag::Containerd,
        WorkloadTag::CiliumEbpf,
        WorkloadTag::WireGuard,
        WorkloadTag::EdgeRouterNat,
    ]);
    let has_ssh = fp.has_workload(WorkloadTag::SshServer) || fp.constraints.preserve_ssh_session;
    let ssh_cidr = fp.constraints.active_ssh_cidr.as_deref();
    let mut warnings = Vec::new();
    let validated_ssh_cidr = match ssh_cidr {
        Some(raw) if is_valid_nft_ipv4_cidr(raw) => Some(raw),
        Some(raw) => {
            warnings.push(format!(
                "Active SSH CIDR '{raw}' was privacy-redacted or non-CIDR; substituted safe RFC 1918 variable `define SSH_ADMIN_CIDR = 10.0.0.0/8` for valid `nft -c -f` syntax. Update SSH_ADMIN_CIDR before production load."
            ));
            None
        }
        None => None,
    };

    let mut out = String::with_capacity(3072);
    let _ = writeln!(out, "#!/usr/sbin/nft -f");
    let _ = writeln!(
        out,
        "# SHEARWALL Default-Deny Host Firewall (/etc/nftables.conf)"
    );
    let _ = writeln!(
        out,
        "# Tier: {} | Profile: {} | Exposure: {:?} | Snapshot BLAKE3: {}",
        fp.tier.short_code(),
        ctx.assessment.profile.slug(),
        fp.network_exposure,
        short_digest(&ctx.snapshot.blake3_digest, 16)
    );
    let _ = writeln!(
        out,
        "# Syntax check prior to load: nft -c -f /etc/nftables.conf"
    );
    if has_ssh && validated_ssh_cidr.is_none() && ssh_cidr.is_some() {
        let _ = writeln!(
            out,
            "# [PRIVACY-REDACTED CIDR] Replace SSH_ADMIN_CIDR with your actual admin management subnet:"
        );
        let _ = writeln!(out, "define SSH_ADMIN_CIDR = 10.0.0.0/8");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "table inet shearwall_guard");
    let _ = writeln!(out, "delete table inet shearwall_guard");
    let _ = writeln!(out);
    let _ = writeln!(out, "table inet shearwall_guard {{");
    let _ = writeln!(out, "    set imds_ipv4 {{");
    let _ = writeln!(out, "        type ipv4_addr;");
    let _ = writeln!(
        out,
        "        elements = {{ 169.254.169.254, 169.254.170.2 }}"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    set imds_ipv6 {{");
    let _ = writeln!(out, "        type ipv6_addr;");
    let _ = writeln!(out, "        elements = {{ fd00:ec2::254 }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    chain input {{");
    let _ = writeln!(
        out,
        "        type filter hook input priority 0; policy drop;"
    );
    let _ = writeln!(out, "        iif \"lo\" accept");
    let _ = writeln!(out, "        ct state invalid counter drop");
    let _ = writeln!(out, "        ct state established,related accept");
    let _ = writeln!(
        out,
        "        ip protocol icmp icmp type {{ echo-request, destination-unreachable, time-exceeded }} limit rate 10/second accept"
    );
    let _ = writeln!(
        out,
        "        ip6 nexthdr icmpv6 icmpv6 type {{ echo-request, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert }} limit rate 10/second accept"
    );
    if has_ssh {
        if let Some(cidr) = validated_ssh_cidr {
            let _ = writeln!(
                out,
                "        # [ANTI-LOCKOUT] Permit active administrator SSH CIDR"
            );
            let _ = writeln!(
                out,
                "        ip saddr {cidr} tcp dport 22 ct state new accept"
            );
        } else if ssh_cidr.is_some() {
            let _ = writeln!(
                out,
                "        # [ANTI-LOCKOUT] Snapshot SSH CIDR was privacy-redacted; using $SSH_ADMIN_CIDR placeholder"
            );
            let _ = writeln!(
                out,
                "        ip saddr $SSH_ADMIN_CIDR tcp dport 22 ct state new accept"
            );
        } else {
            let _ = writeln!(
                out,
                "        # [ANTI-LOCKOUT] Restrict SSH to management CIDR before production lock"
            );
            let _ = writeln!(
                out,
                "        tcp dport 22 ct state new limit rate 15/minute accept"
            );
        }
    }
    for &port in &fp.listening_ports {
        if port == 22 || port == 11434 {
            continue;
        }
        if matches!(port, 80 | 443 | 6443 | 8443) {
            let _ = writeln!(out, "        tcp dport {port} ct state new accept");
        }
    }
    let _ = writeln!(
        out,
        "        counter log prefix \"SHEARWALL-IN-DROP: \" drop"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    chain forward {{");
    let _ = writeln!(
        out,
        "        type filter hook forward priority 0; policy drop;"
    );
    if needs_forward {
        let _ = writeln!(
            out,
            "        # [CONFLICT-DAG ADAPTED] Container/K8s/WireGuard forward path preserved via CNI policies"
        );
        let _ = writeln!(out, "        ct state established,related accept");
        let _ = writeln!(
            out,
            "        iifname {{ \"cni0\", \"cilium_*\", \"wg0\", \"docker0\" }} accept"
        );
    }
    let _ = writeln!(
        out,
        "        counter log prefix \"SHEARWALL-FWD-DROP: \" drop"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    chain output {{");
    let _ = writeln!(
        out,
        "        type filter hook output priority 0; policy drop;"
    );
    let _ = writeln!(out, "        oif \"lo\" accept");
    let _ = writeln!(
        out,
        "        # Explicitly block Cloud Instance Metadata Service (IMDS) SSRF exfiltration"
    );
    let _ = writeln!(
        out,
        "        ip daddr @imds_ipv4 counter log prefix \"SHEARWALL-IMDS-BLOCK: \" drop"
    );
    let _ = writeln!(
        out,
        "        ip6 daddr @imds_ipv6 counter log prefix \"SHEARWALL-IMDS6-BLOCK: \" drop"
    );
    let _ = writeln!(out, "        ct state invalid counter drop");
    let _ = writeln!(out, "        ct state established,related accept");
    if airgapped {
        let _ = writeln!(
            out,
            "        # Air-gapped exposure mode: all non-loopback egress dropped by default"
        );
    } else {
        let _ = writeln!(
            out,
            "        # Explicit minimal egress allowlist (DNS, DoT, NTP, HTTPS)"
        );
        let _ = writeln!(out, "        udp dport {{ 53, 123 }} ct state new accept");
        let _ = writeln!(
            out,
            "        tcp dport {{ 53, 443, 853 }} ct state new accept"
        );
    }
    let _ = writeln!(
        out,
        "        counter log prefix \"SHEARWALL-OUT-DROP: \" drop"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");

    Ok(EmittedArtifact::new(
        EmitTarget::NftablesRules,
        "nftables.conf",
        Some(String::from("/etc/nftables.conf")),
        "text/plain",
        out,
    )
    .with_warnings(warnings))
}

fn is_valid_nft_ipv4_cidr(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("redacted") {
        return false;
    }
    let (ip_part, prefix_opt) = match trimmed.split_once('/') {
        Some((ip, pfx)) => (ip, Some(pfx)),
        None => (trimmed, None),
    };
    if ip_part.parse::<std::net::Ipv4Addr>().is_err() {
        return false;
    }
    if let Some(pfx) = prefix_opt {
        return pfx.parse::<u8>().is_ok_and(|n| n <= 32);
    }
    true
}

/// Target 10: Emits an idempotent, tagged, check-mode-safe Ansible playbook (`shearwall-playbook.yml`).
pub fn emit_ansible_playbook(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let sysctl = emit_sysctl_conf(ctx)?;
    let sshd = emit_sshd_config(ctx)?;
    let nft = emit_nftables_rules(ctx)?;

    let mut out = String::with_capacity(6144);
    let _ = writeln!(out, "---");
    let _ = writeln!(
        out,
        "# SHEARWALL Idempotent, Check-Mode-Safe Hardening Playbook (shearwall-playbook.yml)"
    );
    let _ = writeln!(
        out,
        "# Tier: {} | Profile: {} | Snapshot BLAKE3: {} | Generated: {}",
        ctx.assessment.tier.short_code(),
        ctx.assessment.profile.slug(),
        short_digest(&ctx.snapshot.blake3_digest, 16),
        format_unix_iso8601(ctx.effective_timestamp())
    );
    let _ = writeln!(
        out,
        "- name: {}",
        yaml_quote(&format!(
            "SHEARWALL {} ({}) Hardening Playbook",
            ctx.assessment.tier.short_code(),
            ctx.assessment.profile.slug()
        ))
    );
    let _ = writeln!(out, "  hosts: all");
    let _ = writeln!(out, "  become: true");
    let _ = writeln!(out, "  gather_facts: true");
    let _ = writeln!(out, "  vars:");
    let _ = writeln!(
        out,
        "    shearwall_snapshot_blake3: {}",
        yaml_quote(&ctx.snapshot.blake3_digest)
    );
    let _ = writeln!(
        out,
        "    shearwall_profile: {}",
        yaml_quote(ctx.assessment.profile.slug())
    );
    let _ = writeln!(out, "  tasks:");
    let _ = writeln!(
        out,
        "    - name: Pre-flight anti-lockout verification of operator SSH authorized_keys"
    );
    let _ = writeln!(out, "      ansible.builtin.stat:");
    let _ = writeln!(out, "        path: /home/operator/.ssh/authorized_keys");
    let _ = writeln!(out, "      register: shearwall_operator_keys");
    let _ = writeln!(out, "      check_mode: false");
    let _ = writeln!(out, "      tags: [shearwall, preflight, sshd]");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "    - name: Deploy KSPP and workload-adapted sysctl drop-in"
    );
    let _ = writeln!(out, "      ansible.builtin.copy:");
    let _ = writeln!(out, "        dest: /etc/sysctl.d/99-shearwall.conf");
    let _ = writeln!(out, "        owner: root");
    let _ = writeln!(out, "        group: root");
    let _ = writeln!(out, "        mode: \"0644\"");
    let _ = writeln!(out, "        content: |");
    for line in sysctl.content.lines() {
        let _ = writeln!(out, "          {line}");
    }
    let _ = writeln!(out, "      notify: Reload sysctl");
    let _ = writeln!(out, "      tags: [shearwall, sysctl, kernel]");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "    - name: Deploy hardened OpenSSH drop-in with syntax validation"
    );
    let _ = writeln!(out, "      ansible.builtin.copy:");
    let _ = writeln!(
        out,
        "        dest: /etc/ssh/sshd_config.d/99-shearwall.conf"
    );
    let _ = writeln!(out, "        owner: root");
    let _ = writeln!(out, "        group: root");
    let _ = writeln!(out, "        mode: \"0644\"");
    let _ = writeln!(out, "        validate: \"/usr/sbin/sshd -t -f %s\"");
    let _ = writeln!(out, "        content: |");
    for line in sshd.content.lines() {
        let _ = writeln!(out, "          {line}");
    }
    let _ = writeln!(out, "      notify: Reload sshd");
    let _ = writeln!(out, "      tags: [shearwall, sshd, auth]");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "    - name: Deploy default-deny nftables ruleset with IMDS block"
    );
    let _ = writeln!(out, "      ansible.builtin.copy:");
    let _ = writeln!(out, "        dest: /etc/nftables.conf");
    let _ = writeln!(out, "        owner: root");
    let _ = writeln!(out, "        group: root");
    let _ = writeln!(out, "        mode: \"0600\"");
    let _ = writeln!(out, "        validate: \"/usr/sbin/nft -c -f %s\"");
    let _ = writeln!(out, "        content: |");
    for line in nft.content.lines() {
        let _ = writeln!(out, "          {line}");
    }
    let _ = writeln!(out, "      notify: Reload nftables");
    let _ = writeln!(out, "      tags: [shearwall, nftables, firewall]");
    let _ = writeln!(out);
    let _ = writeln!(out, "  handlers:");
    let _ = writeln!(out, "    - name: Reload sysctl");
    let _ = writeln!(out, "      ansible.builtin.command: sysctl --system");
    let _ = writeln!(out, "      changed_when: true");
    let _ = writeln!(out, "    - name: Reload sshd");
    let _ = writeln!(out, "      ansible.builtin.service:");
    let _ = writeln!(out, "        name: ssh");
    let _ = writeln!(out, "        state: reloaded");
    let _ = writeln!(out, "    - name: Reload nftables");
    let _ = writeln!(out, "      ansible.builtin.service:");
    let _ = writeln!(out, "        name: nftables");
    let _ = writeln!(out, "        state: reloaded");

    Ok(EmittedArtifact::new(
        EmitTarget::AnsiblePlaybook,
        "shearwall-playbook.yml",
        Some(String::from("ansible/shearwall-playbook.yml")),
        "application/yaml",
        out,
    ))
}

/// Target 11: Emits a hardened `cloud-init.yaml` bootstrap specification embedding sysctl, sshd,
/// and nftables baselines from first boot.
pub fn emit_cloud_init(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let sysctl = emit_sysctl_conf(ctx)?;
    let sshd = emit_sshd_config(ctx)?;
    let nft = emit_nftables_rules(ctx)?;

    let mut out = String::with_capacity(6144);
    let _ = writeln!(out, "#cloud-config");
    let _ = writeln!(
        out,
        "# SHEARWALL Hardened Cloud-Init Bootstrap | Tier: {} | Profile: {} | Snapshot BLAKE3: {}",
        ctx.assessment.tier.short_code(),
        ctx.assessment.profile.slug(),
        short_digest(&ctx.snapshot.blake3_digest, 16)
    );
    let _ = writeln!(out, "package_update: true");
    let _ = writeln!(out, "package_upgrade: true");
    let _ = writeln!(out, "ssh_pwauth: false");
    let _ = writeln!(out, "disable_root: true");
    let _ = writeln!(out, "packages:");
    let _ = writeln!(out, "  - nftables");
    let _ = writeln!(out, "  - auditd");
    let _ = writeln!(out, "write_files:");
    let _ = writeln!(out, "  - path: /etc/sysctl.d/99-shearwall.conf");
    let _ = writeln!(out, "    owner: root:root");
    let _ = writeln!(out, "    permissions: \"0644\"");
    let _ = writeln!(out, "    content: |");
    for line in sysctl.content.lines() {
        let _ = writeln!(out, "      {line}");
    }
    let _ = writeln!(out, "  - path: /etc/ssh/sshd_config.d/99-shearwall.conf");
    let _ = writeln!(out, "    owner: root:root");
    let _ = writeln!(out, "    permissions: \"0644\"");
    let _ = writeln!(out, "    content: |");
    for line in sshd.content.lines() {
        let _ = writeln!(out, "      {line}");
    }
    let _ = writeln!(out, "  - path: /etc/nftables.conf");
    let _ = writeln!(out, "    owner: root:root");
    let _ = writeln!(out, "    permissions: \"0600\"");
    let _ = writeln!(out, "    content: |");
    for line in nft.content.lines() {
        let _ = writeln!(out, "      {line}");
    }
    let _ = writeln!(out, "runcmd:");
    let _ = writeln!(out, "  - [sysctl, --system]");
    let _ = writeln!(out, "  - [sshd, -t]");
    let _ = writeln!(out, "  - [systemctl, reload-or-restart, ssh]");
    let _ = writeln!(out, "  - [nft, -c, -f, /etc/nftables.conf]");
    let _ = writeln!(out, "  - [systemctl, enable, --now, nftables]");

    Ok(EmittedArtifact::new(
        EmitTarget::CloudInit,
        "cloud-init.yaml",
        Some(String::from("cloud-init.yaml")),
        "application/yaml",
        out,
    ))
}

/// Target 12: Emits a distroless, non-root, read-only, digest-pinned `Dockerfile` hardening diff.
pub fn emit_dockerfile_diff(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let product = ctx
        .snapshot
        .footprint
        .provenance
        .product_name
        .as_deref()
        .unwrap_or("workload");
    let version = ctx
        .snapshot
        .footprint
        .provenance
        .product_version
        .as_deref()
        .unwrap_or("0.1.0");

    let mut out = String::with_capacity(2560);
    let _ = writeln!(
        out,
        "# SHEARWALL Container Image Hardening Recommendations (Dockerfile.shearwall.diff)"
    );
    let _ = writeln!(
        out,
        "# Target: {product} ({version}) | Tier: {} | Profile: {} | Snapshot BLAKE3: {}",
        ctx.assessment.tier.short_code(),
        ctx.assessment.profile.slug(),
        short_digest(&ctx.snapshot.blake3_digest, 16)
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "--- a/Dockerfile");
    let _ = writeln!(out, "+++ b/Dockerfile.hardened");
    let _ = writeln!(out, "@@ -1,9 +1,22 @@");
    let _ = writeln!(out, "-FROM ubuntu:latest");
    let _ = writeln!(
        out,
        "-RUN apt-get update && apt-get install -y curl build-essential"
    );
    let _ = writeln!(out, "-COPY . /app");
    let _ = writeln!(out, "-WORKDIR /app");
    let _ = writeln!(out, "-CMD [\"/app/server\"]");
    let _ = writeln!(
        out,
        "+# Stage 1: Immutable SHA-256 digest-pinned build environment"
    );
    let _ = writeln!(
        out,
        "+FROM rust:1.86-slim-bookworm@sha256:0000000000000000000000000000000000000000000000000000000000000000 AS builder"
    );
    let _ = writeln!(out, "+WORKDIR /src");
    let _ = writeln!(out, "+COPY Cargo.toml Cargo.lock ./");
    let _ = writeln!(out, "+COPY src ./src");
    let _ = writeln!(out, "+RUN cargo build --release --locked");
    let _ = writeln!(out, "+");
    let _ = writeln!(
        out,
        "+# Stage 2: Minimal distroless runtime (zero shell, zero package manager, non-root)"
    );
    let _ = writeln!(
        out,
        "+FROM gcr.io/distroless/static-debian12:nonroot@sha256:0000000000000000000000000000000000000000000000000000000000000000"
    );
    let _ = writeln!(
        out,
        "+LABEL org.opencontainers.image.title=\"{product}\" org.opencontainers.image.version=\"{version}\""
    );
    let _ = writeln!(
        out,
        "+COPY --from=builder --chown=65532:65532 --chmod=0555 /src/target/release/app /usr/local/bin/app"
    );
    let _ = writeln!(out, "+USER 65532:65532");
    let _ = writeln!(out, "+STOPSIGNAL SIGTERM");
    let _ = writeln!(out, "+ENTRYPOINT [\"/usr/local/bin/app\"]");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "# Runtime Hardening Flags (Docker / Podman / containerd):"
    );
    let _ = writeln!(
        out,
        "# docker run --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --cap-drop=ALL --security-opt=no-new-privileges:true --user 65532:65532 <image@sha256:...>"
    );

    Ok(EmittedArtifact::new(
        EmitTarget::DockerfileDiff,
        "Dockerfile.shearwall.diff",
        Some(String::from("Dockerfile.shearwall.diff")),
        "text/x-diff",
        out,
    ))
}

/// Target 13: Emits a multi-document Kubernetes hardening manifest combining PSS `Restricted`
/// Namespace + Pod `securityContext`, Cilium eBPF `CiliumNetworkPolicy` (default-deny + IMDS block),
/// and a Kyverno Cosign signature verification `ClusterPolicy`.
pub fn emit_kubernetes_manifest(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let ns = sanitize_unit_name(
        ctx.snapshot
            .footprint
            .provenance
            .product_name
            .as_deref()
            .unwrap_or("shearwall-workloads"),
        "shearwall-workloads",
    );

    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "# SHEARWALL Kubernetes PSS Restricted + Cilium eBPF + Kyverno Cosign Manifest"
    );
    let _ = writeln!(
        out,
        "# Tier: {} | Profile: {} | Snapshot BLAKE3: {}",
        ctx.assessment.tier.short_code(),
        ctx.assessment.profile.slug(),
        short_digest(&ctx.snapshot.blake3_digest, 16)
    );
    let _ = writeln!(out, "---");
    let _ = writeln!(out, "apiVersion: v1");
    let _ = writeln!(out, "kind: Namespace");
    let _ = writeln!(out, "metadata:");
    let _ = writeln!(out, "  name: {ns}");
    let _ = writeln!(out, "  labels:");
    let _ = writeln!(out, "    pod-security.kubernetes.io/enforce: restricted");
    let _ = writeln!(
        out,
        "    pod-security.kubernetes.io/enforce-version: latest"
    );
    let _ = writeln!(out, "    pod-security.kubernetes.io/audit: restricted");
    let _ = writeln!(out, "    pod-security.kubernetes.io/warn: restricted");
    let _ = writeln!(out, "---");
    let _ = writeln!(out, "apiVersion: apps/v1");
    let _ = writeln!(out, "kind: Deployment");
    let _ = writeln!(out, "metadata:");
    let _ = writeln!(out, "  name: hardened-service");
    let _ = writeln!(out, "  namespace: {ns}");
    let _ = writeln!(out, "spec:");
    let _ = writeln!(out, "  replicas: 2");
    let _ = writeln!(out, "  selector:");
    let _ = writeln!(out, "    matchLabels:");
    let _ = writeln!(out, "      app.kubernetes.io/name: hardened-service");
    let _ = writeln!(out, "  template:");
    let _ = writeln!(out, "    metadata:");
    let _ = writeln!(out, "      labels:");
    let _ = writeln!(out, "        app.kubernetes.io/name: hardened-service");
    let _ = writeln!(out, "    spec:");
    let _ = writeln!(out, "      automountServiceAccountToken: false");
    let _ = writeln!(out, "      securityContext:");
    let _ = writeln!(out, "        runAsNonRoot: true");
    let _ = writeln!(out, "        runAsUser: 65532");
    let _ = writeln!(out, "        runAsGroup: 65532");
    let _ = writeln!(out, "        fsGroup: 65532");
    let _ = writeln!(out, "        seccompProfile:");
    let _ = writeln!(out, "          type: RuntimeDefault");
    let _ = writeln!(out, "      containers:");
    let _ = writeln!(out, "        - name: app");
    let _ = writeln!(
        out,
        "          image: ghcr.io/example/hardened-service@sha256:0000000000000000000000000000000000000000000000000000000000000000"
    );
    let _ = writeln!(out, "          securityContext:");
    let _ = writeln!(out, "            allowPrivilegeEscalation: false");
    let _ = writeln!(out, "            readOnlyRootFilesystem: true");
    let _ = writeln!(out, "            capabilities:");
    let _ = writeln!(out, "              drop:");
    let _ = writeln!(out, "                - ALL");
    let _ = writeln!(out, "          resources:");
    let _ = writeln!(out, "            limits:");
    let _ = writeln!(out, "              cpu: \"500m\"");
    let _ = writeln!(out, "              memory: \"256Mi\"");
    let _ = writeln!(out, "              ephemeral-storage: \"128Mi\"");
    let _ = writeln!(out, "            requests:");
    let _ = writeln!(out, "              cpu: \"100m\"");
    let _ = writeln!(out, "              memory: \"64Mi\"");
    let _ = writeln!(out, "---");
    let _ = writeln!(out, "apiVersion: cilium.io/v2");
    let _ = writeln!(out, "kind: CiliumNetworkPolicy");
    let _ = writeln!(out, "metadata:");
    let _ = writeln!(out, "  name: shearwall-default-deny-and-imds-block");
    let _ = writeln!(out, "  namespace: {ns}");
    let _ = writeln!(out, "spec:");
    let _ = writeln!(out, "  endpointSelector: {{}}");
    let _ = writeln!(out, "  ingress:");
    let _ = writeln!(out, "    - fromEndpoints:");
    let _ = writeln!(out, "        - matchLabels:");
    let _ = writeln!(
        out,
        "            app.kubernetes.io/part-of: ingress-gateway"
    );
    let _ = writeln!(out, "      toPorts:");
    let _ = writeln!(out, "        - ports:");
    let _ = writeln!(out, "            - port: \"8443\"");
    let _ = writeln!(out, "              protocol: TCP");
    let _ = writeln!(out, "  egress:");
    let _ = writeln!(out, "    - toEndpoints:");
    let _ = writeln!(out, "        - matchLabels:");
    let _ = writeln!(
        out,
        "            k8s:io.kubernetes.pod.namespace: kube-system"
    );
    let _ = writeln!(out, "            k8s-app: kube-dns");
    let _ = writeln!(out, "      toPorts:");
    let _ = writeln!(out, "        - ports:");
    let _ = writeln!(out, "            - port: \"53\"");
    let _ = writeln!(out, "              protocol: UDP");
    let _ = writeln!(out, "  egressDeny:");
    let _ = writeln!(out, "    - toCIDR:");
    let _ = writeln!(out, "        - 169.254.169.254/32");
    let _ = writeln!(out, "        - 169.254.170.2/32");
    let _ = writeln!(out, "        - fd00:ec2::254/128");
    let _ = writeln!(out, "---");
    let _ = writeln!(out, "apiVersion: kyverno.io/v1");
    let _ = writeln!(out, "kind: ClusterPolicy");
    let _ = writeln!(out, "metadata:");
    let _ = writeln!(out, "  name: shearwall-verify-cosign-images");
    let _ = writeln!(out, "spec:");
    let _ = writeln!(out, "  validationFailureAction: Enforce");
    let _ = writeln!(out, "  webhookTimeoutSeconds: 15");
    let _ = writeln!(out, "  rules:");
    let _ = writeln!(out, "    - name: verify-cosign-signature-and-digest");
    let _ = writeln!(out, "      match:");
    let _ = writeln!(out, "        any:");
    let _ = writeln!(out, "          - resources:");
    let _ = writeln!(out, "              kinds: [Pod]");
    let _ = writeln!(out, "              namespaces: [{ns}]");
    let _ = writeln!(out, "      verifyImages:");
    let _ = writeln!(out, "        - imageReferences: [\"ghcr.io/*\"]");
    let _ = writeln!(out, "          mutateDigest: true");
    let _ = writeln!(out, "          verifyDigest: true");
    let _ = writeln!(out, "          required: true");
    let _ = writeln!(out, "          attestors:");
    let _ = writeln!(out, "            - count: 1");
    let _ = writeln!(out, "              entries:");
    let _ = writeln!(out, "                - keyless:");
    let _ = writeln!(
        out,
        "                    issuer: \"https://token.actions.githubusercontent.com\""
    );
    let _ = writeln!(
        out,
        "                    subjectRegExp: \"^https://github.com/org/.+\""
    );
    let _ = writeln!(out, "                    rekor:");
    let _ = writeln!(
        out,
        "                      url: \"https://rekor.sigstore.dev\""
    );

    Ok(EmittedArtifact::new(
        EmitTarget::KubernetesManifest,
        "shearwall-k8s-hardening.yaml",
        Some(String::from("k8s/shearwall-k8s-hardening.yaml")),
        "application/yaml",
        out,
    ))
}

/// Target 14: Emits Terraform HCL infrastructure guardrails enforcing IMDSv2 (`hop_limit = 1`),
/// customer-managed KMS encryption, private VPC endpoints, and an IAM permissions boundary.
pub fn emit_terraform_hcl(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "# SHEARWALL Cloud Infrastructure Hardening Guardrails (shearwall_hardening.tf)"
    );
    let _ = writeln!(
        out,
        "# Tier: {} | Profile: {} | Snapshot BLAKE3: {} | Generated: {}",
        ctx.assessment.tier.short_code(),
        ctx.assessment.profile.slug(),
        short_digest(&ctx.snapshot.blake3_digest, 16),
        format_unix_iso8601(ctx.effective_timestamp())
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "variable \"vpc_id\" {{");
    let _ = writeln!(out, "  type        = string");
    let _ = writeln!(
        out,
        "  description = \"Target VPC identifier for private endpoints\""
    );
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "variable \"private_subnet_ids\" {{");
    let _ = writeln!(out, "  type        = list(string)");
    let _ = writeln!(
        out,
        "  description = \"Private subnet IDs hosting workload interfaces\""
    );
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "variable \"region\" {{");
    let _ = writeln!(out, "  type        = string");
    let _ = writeln!(out, "  default     = \"eu-central-1\"");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "# 1. Customer-Managed KMS Key & EBS Default Encryption"
    );
    let _ = writeln!(out, "resource \"aws_kms_key\" \"shearwall_cmk\" {{");
    let _ = writeln!(
        out,
        "  description             = \"SHEARWALL customer-managed encryption key\""
    );
    let _ = writeln!(out, "  enable_key_rotation     = true");
    let _ = writeln!(out, "  deletion_window_in_days = 30");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "resource \"aws_ebs_encryption_by_default\" \"enforced\" {{"
    );
    let _ = writeln!(out, "  enabled = true");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "resource \"aws_ebs_default_kms_key\" \"enforced\" {{");
    let _ = writeln!(out, "  key_arn = aws_kms_key.shearwall_cmk.arn");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "# 2. Compute Launch Template: Mandatory IMDSv2 with hop_limit = 1"
    );
    let _ = writeln!(
        out,
        "resource \"aws_launch_template\" \"shearwall_hardened_node\" {{"
    );
    let _ = writeln!(out, "  name_prefix = \"shearwall-hardened-\"");
    let _ = writeln!(out, "  metadata_options {{");
    let _ = writeln!(out, "    http_endpoint               = \"enabled\"");
    let _ = writeln!(out, "    http_tokens                 = \"required\"");
    let _ = writeln!(out, "    http_put_response_hop_limit = 1");
    let _ = writeln!(out, "    instance_metadata_tags      = \"disabled\"");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  block_device_mappings {{");
    let _ = writeln!(out, "    device_name = \"/dev/xvda\"");
    let _ = writeln!(out, "    ebs {{");
    let _ = writeln!(out, "      encrypted  = true");
    let _ = writeln!(out, "      kms_key_id = aws_kms_key.shearwall_cmk.arn");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "# 3. Private VPC Interface Endpoints (No Public Internet Traversal)"
    );
    let _ = writeln!(out, "resource \"aws_vpc_endpoint\" \"kms_private\" {{");
    let _ = writeln!(out, "  vpc_id              = var.vpc_id");
    let _ = writeln!(
        out,
        "  service_name        = \"com.amazonaws.${{var.region}}.kms\""
    );
    let _ = writeln!(out, "  vpc_endpoint_type   = \"Interface\"");
    let _ = writeln!(out, "  subnet_ids          = var.private_subnet_ids");
    let _ = writeln!(out, "  private_dns_enabled = true");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "resource \"aws_vpc_endpoint\" \"sts_private\" {{");
    let _ = writeln!(out, "  vpc_id              = var.vpc_id");
    let _ = writeln!(
        out,
        "  service_name        = \"com.amazonaws.${{var.region}}.sts\""
    );
    let _ = writeln!(out, "  vpc_endpoint_type   = \"Interface\"");
    let _ = writeln!(out, "  subnet_ids          = var.private_subnet_ids");
    let _ = writeln!(out, "  private_dns_enabled = true");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "# 4. IAM Permissions Boundary Guardrail");
    let _ = writeln!(out, "resource \"aws_iam_policy\" \"shearwall_boundary\" {{");
    let _ = writeln!(
        out,
        "  name        = \"shearwall-iam-permissions-boundary\""
    );
    let _ = writeln!(
        out,
        "  description = \"Blocks IMDSv1 downgrade, KMS disablement, and boundary removal\""
    );
    let _ = writeln!(out, "  policy = jsonencode({{");
    let _ = writeln!(out, "    Version = \"2012-10-17\"");
    let _ = writeln!(out, "    Statement = [");
    let _ = writeln!(out, "      {{");
    let _ = writeln!(out, "        Sid      = \"DenyImdsV1Downgrade\"");
    let _ = writeln!(out, "        Effect   = \"Deny\"");
    let _ = writeln!(
        out,
        "        Action   = [\"ec2:RunInstances\", \"ec2:ModifyInstanceMetadataOptions\"]"
    );
    let _ = writeln!(out, "        Resource = \"*\"");
    let _ = writeln!(out, "        Condition = {{");
    let _ = writeln!(out, "          StringNotEquals = {{");
    let _ = writeln!(out, "            \"ec2:MetadataHttpTokens\" = \"required\"");
    let _ = writeln!(out, "          }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "      }},");
    let _ = writeln!(out, "      {{");
    let _ = writeln!(out, "        Sid      = \"DenySecurityControlTampering\"");
    let _ = writeln!(out, "        Effect   = \"Deny\"");
    let _ = writeln!(out, "        Action   = [\"kms:DisableKey\", \"kms:ScheduleKeyDeletion\", \"iam:DeleteUserPermissionsBoundary\", \"iam:DeleteRolePermissionsBoundary\"]");
    let _ = writeln!(out, "        Resource = \"*\"");
    let _ = writeln!(out, "      }}");
    let _ = writeln!(out, "    ]");
    let _ = writeln!(out, "  }})");
    let _ = writeln!(out, "}}");

    Ok(EmittedArtifact::new(
        EmitTarget::TerraformHcl,
        "shearwall_hardening.tf",
        Some(String::from("terraform/shearwall_hardening.tf")),
        "text/plain",
        out,
    ))
}

/// Target 15: Emits the Tier 5 Frontier AI Supercluster hardening bundle containing
/// `redfish_hardening.json`, `slurm_hardening.conf`, `opensm_pkeys.conf`,
/// `slurm_hbm_scrub_epilog.sh`, and `rand_sl_egress_hsm_notes.md`.
pub fn emit_redfish_slurm_conf(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let fp = &ctx.snapshot.footprint;
    let hw = &fp.hardware_security;
    let preserve_rdma = fp.constraints.preserve_rdma_p2p;

    let redfish_json = serde_json::to_string_pretty(&json!({
        "schema_version": "shearwall.redfish-hardening/v1",
        "snapshot_blake3": ctx.snapshot.blake3_digest,
        "profile": ctx.assessment.profile.slug(),
        "oob_management_vlan": {
            "airgapped_required": true,
            "current_bmc_airgapped": hw.bmc_airgapped,
            "dedicated_bastion_only": true,
            "spdm_attestation_required": true,
            "current_spdm_attested": hw.spdm_attested
        },
        "ManagerNetworkProtocol": {
            "HTTPS": { "ProtocolEnabled": true, "Port": 443, "MinTlsVersion": "TLSv1.3" },
            "HTTP": { "ProtocolEnabled": false },
            "IPMI": { "ProtocolEnabled": false },
            "SSH": { "ProtocolEnabled": false },
            "SNMP": { "ProtocolEnabled": false },
            "VirtualMedia": { "ProtocolEnabled": false },
            "KVMIP": { "ProtocolEnabled": false }
        },
        "AccountService": {
            "MinPasswordLength": 20,
            "AccountLockoutThreshold": 5,
            "AccountLockoutDuration": 900,
            "AccountLockoutCounterResetAfter": 900,
            "StrictAccountTypes": true,
            "DisableDefaultVendorAccounts": true
        },
        "ComponentIntegrity": {
            "SPDMVersion": "1.2",
            "VerifyBootMeasurements": true,
            "SiliconRoT": format!("{:?}", hw.silicon_rot),
            "ConfidentialComputeMode": format!("{:?}", hw.tee)
        }
    }))?;

    let mut slurm = String::with_capacity(2048);
    let _ = writeln!(
        slurm,
        "# SHEARWALL Tier 5 Slurm GPU Tenant Isolation (slurm_hardening.conf)"
    );
    let _ = writeln!(
        slurm,
        "# Snapshot BLAKE3: {} | MIG Active: {} | RDMA P2P Preserved: {}",
        short_digest(&ctx.snapshot.blake3_digest, 16),
        hw.mig_enabled,
        preserve_rdma
    );
    let _ = writeln!(slurm, "AuthType=auth/munge");
    let _ = writeln!(slurm, "CredType=cred/munge");
    let _ = writeln!(slurm, "SlurmctldParameters=enable_configless");
    let _ = writeln!(slurm, "ProctrackType=proctrack/cgroup");
    let _ = writeln!(slurm, "TaskPlugin=task/cgroup,task/affinity");
    let _ = writeln!(slurm, "JobAcctGatherType=jobacct_gather/cgroup");
    let _ = writeln!(slurm, "SelectType=select/cons_tres");
    let _ = writeln!(slurm, "SelectTypeParameters=CR_Core_Memory");
    let _ = writeln!(slurm, "GresTypes=gpu");
    let _ = writeln!(slurm, "PrologFlags=Contain,Alloc");
    let _ = writeln!(
        slurm,
        "Epilog=/etc/slurm/epilog.d/99-shearwall-hbm-scrub.sh"
    );
    let _ = writeln!(
        slurm,
        "PrivateData=accounts,jobs,nodes,partitions,usage,users"
    );
    let _ = writeln!(slurm, "DisableRootJobs=YES");
    let _ = writeln!(slurm, "# cgroup.conf companion directives:");
    let _ = writeln!(slurm, "# ConstrainCores=yes");
    let _ = writeln!(slurm, "# ConstrainDevices=yes");
    let _ = writeln!(slurm, "# ConstrainRAMSpace=yes");
    let _ = writeln!(slurm, "# ConstrainSwapSpace=yes");

    let mut pkeys = String::with_capacity(1024);
    let _ = writeln!(
        pkeys,
        "# SHEARWALL Tier 5 InfiniBand OpenSM Partition Keys (opensm_pkeys.conf)"
    );
    let _ = writeln!(
        pkeys,
        "# Enforces hardware tenant fabric isolation across NDR/HDR InfiniBand HCAs"
    );
    let _ = writeln!(
        pkeys,
        "# Default management partition: limited membership for compute nodes"
    );
    let _ = writeln!(
        pkeys,
        "Default=0x7fff, ipoib, defmember=limited : ALL, SELF=full;"
    );
    let _ = writeln!(
        pkeys,
        "# Isolated Frontier Training Tenant A (full members strictly scoped)"
    );
    let _ = writeln!(pkeys, "TenantTrainA=0x8001, ipoib, rate=16, defmember=full : 0x0002c90300000001, 0x0002c90300000002;");
    let _ = writeln!(pkeys, "# Isolated Multi-Tenant Inference Partition B");
    let _ = writeln!(pkeys, "TenantInferB=0x8002, ipoib, rate=16, defmember=full : 0x0002c90300000011, 0x0002c90300000012;");
    let _ = writeln!(
        pkeys,
        "# Encrypted Model Weight Vault Storage Partition (strict storage GUIDs only)"
    );
    let _ = writeln!(pkeys, "WeightVault=0x8010, ipoib, rate=16, defmember=full : 0x0002c903000000f0, 0x0002c903000000f1;");

    let mut epilog = String::with_capacity(1024);
    let _ = writeln!(epilog, "#!/bin/sh");
    let _ = writeln!(
        epilog,
        "# SHEARWALL Post-Job GPU HBM Scrub & ECC Verification Epilog"
    );
    let _ = writeln!(epilog, "set -eu");
    let _ = writeln!(epilog, "if command -v nvidia-smi >/dev/null 2>&1; then");
    let _ = writeln!(
        epilog,
        "    # Verify zero lingering tenant processes on allocated GPUs"
    );
    let _ = writeln!(epilog, "    nvidia-smi --query-compute-apps=pid --format=csv,noheader | grep -q . && exit 1 || true");
    let _ = writeln!(
        epilog,
        "    # Reset MIG instances or trigger GPU memory scrub before returning node to pool"
    );
    let _ = writeln!(epilog, "    nvidia-smi --query-gpu=index,ecc.errors.uncorrected.volatile.total --format=csv,noheader");
    let _ = writeln!(epilog, "fi");

    let mut notes = String::with_capacity(2048);
    let _ = writeln!(
        notes,
        "# RAND SL3-SL5 Frontier Model Weight Protection & Fabric Notes"
    );
    let _ = writeln!(notes);
    let _ = writeln!(
        notes,
        "- **Snapshot BLAKE3**: `{}`",
        short_digest(&ctx.snapshot.blake3_digest, 16)
    );
    let _ = writeln!(notes, "- **Confidential Computing TEE**: `{:?}`", hw.tee);
    let _ = writeln!(notes, "- **Silicon Root of Trust**: `{:?}`", hw.silicon_rot);
    let _ = writeln!(
        notes,
        "- **RoCEv2 Hardware MACsec Offload**: `{}` (preserve_rdma_p2p=`{}`)",
        hw.roce_macsec_offload, preserve_rdma
    );
    let _ = writeln!(notes);
    let _ = writeln!(notes, "## Mandatory RAND SL3-SL5 Controls");
    let _ = writeln!(notes, "1. **Air-Gapped Egress Diode**: Block direct Internet egress from GPU training nodes; permit only attested artifact promotion through dual-control data diodes.");
    let _ = writeln!(notes, "2. **FIPS 140-3 Level 3 HSM Key Wrapping**: Wrap NVMe-oF/Lustre/Ceph model weight DEKs inside hardware HSMs bound to Intel TDX / AMD SEV-SNP / NVIDIA Hopper-Blackwell CC attestation quotes.");
    let _ = writeln!(notes, "3. **GPUDirect RDMA Conflict Reconciliation**: Use ConnectX-7/BlueField-3 NIC-offloaded RoCEv2 MACsec and InfiniBand PKey + MIG isolation instead of software packet encryption so all-reduce collective throughput stays intact.");
    let _ = writeln!(notes, "4. **Human Quorum (`IntentSeal/v1`)**: Require FROST 2-of-3 out-of-band human quorum approval for checkpoint export, BMC firmware unlock, or SL5 vault policy edits.");

    let companions = vec![
        EmittedFile::new("redfish_hardening.json", "application/json", &redfish_json),
        EmittedFile::new("slurm_hardening.conf", "text/plain", &slurm),
        EmittedFile::new("opensm_pkeys.conf", "text/plain", &pkeys),
        EmittedFile::new("slurm_hbm_scrub_epilog.sh", "text/x-shellscript", &epilog),
        EmittedFile::new("rand_sl_egress_hsm_notes.md", "text/markdown", &notes),
    ];

    let mut bundle = String::with_capacity(8192);
    let _ = writeln!(
        bundle,
        "# SHEARWALL Tier 5 Frontier Supercluster Hardening Bundle"
    );
    let _ = writeln!(
        bundle,
        "# Generated: {} | Snapshot BLAKE3: {}",
        format_unix_iso8601(ctx.effective_timestamp()),
        short_digest(&ctx.snapshot.blake3_digest, 16)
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
        EmitTarget::RedfishSlurmConf,
        "redfish-slurm-bundle.txt",
        None,
        "text/plain",
        bundle,
    )
    .with_companions(companions))
}
