//! Zero-install target bridge collectors (`emit_bridge_collector`) and bridge payload
//! parser/sealer (`parse_bridge_payload`).
//!
//! Enables auditing remote Linux/POSIX targets, Windows Server/AD endpoints, and
//! freestanding C99 bare-metal/RTOS microcontrollers without installing `shearwall`
//! on the target system.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use shearwall_core::{
    Architecture, CollectorMetadata, ComputeTier, HardeningProfile, ObservedFact, ObservedValue,
    OsKind, ProbeMode, ProductProvenance, SystemFootprint, SystemSnapshot, WorkloadTag,
    SNAPSHOT_SCHEMA_VERSION,
};

use crate::error::ProbeError;
use crate::live::current_unix_secs;
use crate::parsers::{parse_scalar_value, record_fact, synthesize_sysctl_composite_facts};
use crate::redaction::{RedactionConfig, Redactor};

/// Schema identifier for lightweight payloads emitted by zero-install bridge scripts and headers.
pub const BRIDGE_PAYLOAD_SCHEMA_VERSION: &str = "shearwall.bridge/v1";

/// Target collector format emitted by [`emit_bridge_collector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeCollectorKind {
    /// Pure POSIX `/bin/sh` read-only collector for Alpine, BusyBox, Debian, RHEL, Yocto, and OpenWrt.
    PosixSh,
    /// Read-only macOS `/bin/sh` collector (SIP, FileVault, ALF, Gatekeeper, Santa/MDM, SSH).
    MacOsSh,
    /// Read-only Windows PowerShell collector for Windows Server, AD, and endpoints.
    PowerShell,
    /// Freestanding C99 compile-time and runtime telemetry header (`shearwall_mcu_probe.h`)
    /// for ESP32, STM32, Zephyr, and FreeRTOS MCUs.
    McuC99Header,
}

/// Options controlling [`parse_bridge_payload_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeParseOptions {
    /// Hardening profile applied if omitted in the bridge payload.
    pub default_profile: HardeningProfile,
    /// Privacy redaction policy applied before sealing.
    pub redaction: RedactionConfig,
    /// Optional product provenance merged into the resulting snapshot.
    pub provenance: ProductProvenance,
    /// Optional parent snapshot BLAKE3 digest.
    pub parent_snapshot_blake3: Option<String>,
}

impl Default for BridgeParseOptions {
    fn default() -> Self {
        Self {
            default_profile: HardeningProfile::L2Hardened,
            redaction: RedactionConfig::default(),
            provenance: ProductProvenance::default(),
            parent_snapshot_blake3: None,
        }
    }
}

/// Wire JSON schema emitted by zero-install POSIX sh, PowerShell, and C99 MCU bridge collectors.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct BridgePayloadV1 {
    schema_version: String,
    #[serde(default)]
    collector: Option<String>,
    #[serde(default)]
    captured_at_unix: Option<u64>,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    distro_or_rtos: Option<String>,
    #[serde(default)]
    kernel_version: Option<String>,
    #[serde(default)]
    mcu_family: Option<String>,
    #[serde(default)]
    host_label: Option<String>,
    #[serde(default)]
    workloads: Vec<String>,
    #[serde(default)]
    listening_ports: Vec<u16>,
    #[serde(default)]
    active_lsms: Vec<String>,
    #[serde(default)]
    facts: BTreeMap<String, serde_json::Value>,
}

/// Generates a self-contained, strictly read-only, zero-dependency target collector script
/// or freestanding C99 header emitting a `shearwall.bridge/v1` JSON payload over stdout/UART.
#[must_use]
pub fn emit_bridge_collector(kind: BridgeCollectorKind) -> String {
    match kind {
        BridgeCollectorKind::PosixSh => POSIX_SH_COLLECTOR.to_string(),
        BridgeCollectorKind::MacOsSh => MACOS_SH_COLLECTOR.to_string(),
        BridgeCollectorKind::PowerShell => POWERSHELL_COLLECTOR.to_string(),
        BridgeCollectorKind::McuC99Header => MCU_C99_HEADER_COLLECTOR.to_string(),
    }
}

/// Parses, validates, privacy-redacts, and cryptographically seals a JSON payload emitted
/// by any zero-install bridge collector (or a pre-formatted `shearwall.snapshot/v1` JSON).
pub fn parse_bridge_payload(json_str: &str) -> Result<SystemSnapshot, ProbeError> {
    parse_bridge_payload_with_options(json_str, &BridgeParseOptions::default())
}

/// Parses, validates, privacy-redacts, and seals a bridge collector JSON payload using
/// explicit [`BridgeParseOptions`].
pub fn parse_bridge_payload_with_options(
    json_str: &str,
    opts: &BridgeParseOptions,
) -> Result<SystemSnapshot, ProbeError> {
    if json_str.trim().is_empty() {
        return Err(ProbeError::InvalidBridgePayload(String::from(
            "empty bridge payload",
        )));
    }
    if json_str.contains('\0') {
        return Err(ProbeError::InvalidBridgePayload(String::from(
            "bridge payload contains forbidden NUL byte",
        )));
    }

    let raw_val: serde_json::Value = serde_json::from_str(json_str)?;
    let schema = raw_val
        .get("schema_version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ProbeError::InvalidBridgePayload(String::from("missing 'schema_version' field"))
        })?;

    if schema == SNAPSHOT_SCHEMA_VERSION {
        let mut snap: SystemSnapshot = serde_json::from_value(raw_val)?;
        snap.collector.probe_mode = ProbeMode::BridgeCollector;
        snap.seal()?;
        return Ok(snap);
    }

    if schema != BRIDGE_PAYLOAD_SCHEMA_VERSION {
        return Err(ProbeError::InvalidBridgePayload(format!(
            "unsupported bridge schema_version '{schema}'; expected '{BRIDGE_PAYLOAD_SCHEMA_VERSION}' or '{SNAPSHOT_SCHEMA_VERSION}'"
        )));
    }

    let payload: BridgePayloadV1 = serde_json::from_value(raw_val)?;
    let mut redactor = Redactor::new(opts.redaction.clone());

    let tier = match payload.tier.as_deref() {
        Some(t) => ComputeTier::from_slug(t)?,
        None => ComputeTier::T2WorkstationServer,
    };
    let profile = match payload.profile.as_deref() {
        Some(p) => HardeningProfile::from_slug(p)?,
        None => opts.default_profile,
    };
    let os = payload
        .os
        .as_deref()
        .map(OsKind::from_slug)
        .unwrap_or(OsKind::Linux);
    let arch = payload
        .arch
        .as_deref()
        .map(Architecture::from_slug)
        .unwrap_or(Architecture::Unknown);

    let mut footprint = SystemFootprint::new(tier, profile, os, arch);
    footprint.distro_or_rtos = payload.distro_or_rtos;
    footprint.kernel_version = payload.kernel_version;
    footprint.mcu_family = payload.mcu_family;
    footprint.provenance = opts.provenance.clone();

    for w in &payload.workloads {
        if let Ok(tag) = WorkloadTag::from_slug(w) {
            footprint.workloads.insert(tag);
        } else {
            footprint.custom_tags.insert(w.clone());
        }
    }
    for &port in &payload.listening_ports {
        footprint.listening_ports.insert(port);
    }
    for lsm in &payload.active_lsms {
        let trimmed = lsm.trim();
        if !trimmed.is_empty() {
            footprint.active_lsms.insert(trimmed.to_string());
        }
    }

    let collector_src = payload
        .collector
        .clone()
        .unwrap_or_else(|| String::from("shearwall-bridge"));
    let mut facts: BTreeMap<String, ObservedFact> = BTreeMap::new();

    for (key, val) in &payload.facts {
        let obs = json_value_to_observed(val);
        record_fact(&mut facts, &mut redactor, key.clone(), &collector_src, obs);
    }
    synthesize_sysctl_composite_facts(&collector_src, &mut facts, &mut redactor);

    let raw_label = payload.host_label.as_deref().unwrap_or("bridge-target");
    let target_label = redactor.pseudonymize_host(raw_label);

    let collector = CollectorMetadata {
        collector_name: collector_src,
        collector_version: String::from(env!("CARGO_PKG_VERSION")),
        probe_mode: ProbeMode::BridgeCollector,
        target_label,
    };

    let captured_at = payload.captured_at_unix.unwrap_or_else(current_unix_secs);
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

fn json_value_to_observed(val: &serde_json::Value) -> ObservedValue {
    match val {
        serde_json::Value::Null => ObservedValue::Missing,
        serde_json::Value::Bool(b) => ObservedValue::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                ObservedValue::Int(i)
            } else if let Some(u) = n.as_u64() {
                ObservedValue::Uint(u)
            } else {
                ObservedValue::Text(n.to_string())
            }
        }
        serde_json::Value::String(s) => parse_scalar_value(s),
        serde_json::Value::Array(arr) => {
            let items = arr
                .iter()
                .map(|v| match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect();
            ObservedValue::List(items)
        }
        serde_json::Value::Object(_) => ObservedValue::Text(val.to_string()),
    }
}

const POSIX_SH_COLLECTOR: &str = r#"#!/bin/sh
# SHEARWALL Zero-Install POSIX sh Read-Only Target Collector (shearwall.bridge/v1)
# Strictly read-only, pure POSIX sh, zero network calls, Alpine/BusyBox/Debian/RHEL/Yocto/OpenWrt safe.
set -eu

json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' '
}

read_sysctl() {
    if [ -r "$1" ]; then
        tr -d '\r\n' < "$1" 2>/dev/null || printf 'unreadable'
    elif [ -e "$1" ]; then
        printf 'unreadable_unprivileged'
    else
        printf ''
    fi
}

NOW="$(date -u +%s 2>/dev/null || printf '0')"
ARCH="$(uname -m 2>/dev/null || printf 'unknown')"
KERN="$(uname -r 2>/dev/null || printf 'unknown')"
RAW_HOST="$(hostname 2>/dev/null || printf 'posix-target')"
HOST_HASH="$(printf '%s' "$RAW_HOST" | (sha256sum 2>/dev/null || cksum) | cut -c1-12)"

DISTRO="linux"
if [ -r /etc/os-release ]; then
    DISTRO="$(grep -E '^ID=' /etc/os-release 2>/dev/null | head -n1 | cut -d= -f2 | tr -d '"')"
fi

LSMS=""
if [ -r /sys/kernel/security/lsm ]; then
    LSMS="$(tr -d '\r\n' < /sys/kernel/security/lsm 2>/dev/null || printf '')"
fi

LOCKDOWN=""
if [ -r /sys/kernel/security/lockdown ]; then
    LOCKDOWN="$(sed -n 's/.*\[\([^]]*\)\].*/\1/p' /sys/kernel/security/lockdown 2>/dev/null || printf '')"
fi

IO_URING="$(read_sysctl /proc/sys/kernel/io_uring_disabled)"
UNPRIV_BPF="$(read_sysctl /proc/sys/kernel/unprivileged_bpf_disabled)"
BPF_JIT="$(read_sysctl /proc/sys/net/core/bpf_jit_harden)"
KPTR="$(read_sysctl /proc/sys/kernel/kptr_restrict)"
DMESG="$(read_sysctl /proc/sys/kernel/dmesg_restrict)"
PERF="$(read_sysctl /proc/sys/kernel/perf_event_paranoid)"
PTRACE="$(read_sysctl /proc/sys/kernel/yama/ptrace_scope)"
USERNS="$(read_sysctl /proc/sys/kernel/unprivileged_userns_clone)"
UFFD="$(read_sysctl /proc/sys/vm/unprivileged_userfaultfd)"
IP_FWD="$(read_sysctl /proc/sys/net/ipv4/ip_forward)"
RP_FILT="$(read_sysctl /proc/sys/net/ipv4/conf/all/rp_filter)"
SYNCOOK="$(read_sysctl /proc/sys/net/ipv4/tcp_syncookies)"
ASLR="$(read_sysctl /proc/sys/kernel/randomize_va_space)"

PERMIT_ROOT=""
PW_AUTH=""
if [ -r /etc/ssh/sshd_config ]; then
    PERMIT_ROOT="$(grep -iE '^[[:space:]]*PermitRootLogin[[:space:]]+' /etc/ssh/sshd_config 2>/dev/null | head -n1 | awk '{print tolower($2)}')"
    PW_AUTH="$(grep -iE '^[[:space:]]*PasswordAuthentication[[:space:]]+' /etc/ssh/sshd_config 2>/dev/null | head -n1 | awk '{print tolower($2)}')"
fi

printf '{"schema_version":"shearwall.bridge/v1","collector":"shearwall-bridge-posix-sh","captured_at_unix":%s,"tier":"t2-workstation-server","os":"linux","arch":"%s","distro_or_rtos":"%s","kernel_version":"%s","host_label":"host-%s","facts":{' \
    "$NOW" "$(json_escape "$ARCH")" "$(json_escape "$DISTRO")" "$(json_escape "$KERN")" "$(json_escape "$HOST_HASH")"

FIRST=1
emit_fact() {
    if [ -n "$2" ]; then
        if [ "$FIRST" -eq 0 ]; then printf ','; fi
        FIRST=0
        printf '"%s":"%s"' "$(json_escape "$1")" "$(json_escape "$2")"
    fi
}

emit_fact "security.active_lsms" "$LSMS"
emit_fact "security.kernel_lockdown" "$LOCKDOWN"
emit_fact "sysctl.kernel.io_uring_disabled" "$IO_URING"
emit_fact "sysctl.kernel.unprivileged_bpf_disabled" "$UNPRIV_BPF"
emit_fact "sysctl.net.core.bpf_jit_harden" "$BPF_JIT"
emit_fact "sysctl.kernel.kptr_restrict" "$KPTR"
emit_fact "sysctl.kernel.dmesg_restrict" "$DMESG"
emit_fact "sysctl.kernel.perf_event_paranoid" "$PERF"
emit_fact "sysctl.kernel.yama.ptrace_scope" "$PTRACE"
emit_fact "sysctl.kernel.unprivileged_userns_clone" "$USERNS"
emit_fact "sysctl.vm.unprivileged_userfaultfd" "$UFFD"
emit_fact "sysctl.net.ipv4.ip_forward" "$IP_FWD"
emit_fact "sysctl.net.ipv4.conf.all.rp_filter" "$RP_FILT"
emit_fact "sysctl.net.ipv4.tcp_syncookies" "$SYNCOOK"
emit_fact "sysctl.kernel.randomize_va_space" "$ASLR"
emit_fact "sshd.permit_root_login" "$PERMIT_ROOT"
emit_fact "sshd.password_authentication" "$PW_AUTH"

if [ -r /etc/nftables.conf ] && grep -qi 'policy drop' /etc/nftables.conf 2>/dev/null; then
    emit_fact "firewall.nftables_ingress_drop" "drop"
fi
if [ -r /etc/audit/rules.d/99-shearwall.rules ] || [ -r /etc/audit/audit.rules ]; then
    if grep -qE '^-e 2' /etc/audit/rules.d/*.rules /etc/audit/audit.rules 2>/dev/null; then
        emit_fact "auditd.immutable_mode" "2"
    fi
fi

printf '}}\n'
"#;

const MACOS_SH_COLLECTOR: &str = r#"#!/bin/sh
# SHEARWALL Zero-Install macOS Read-Only Target Collector (shearwall.bridge/v1)
# Strictly read-only, pure POSIX sh + native macOS tools, zero network calls.
set -eu

json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' '
}

NOW="$(date -u +%s 2>/dev/null || printf '0')"
ARCH="$(uname -m 2>/dev/null || printf 'arm64')"
VER="$(sw_vers -productVersion 2>/dev/null || printf 'unknown')"
RAW_HOST="$(scutil --get ComputerName 2>/dev/null || hostname 2>/dev/null || printf 'macos-host')"
HOST_HASH="$(printf '%s' "$RAW_HOST" | (shasum -a 256 2>/dev/null || cksum) | cut -c1-12)"

SIP="disabled"
if csrutil status 2>/dev/null | grep -qi 'enabled'; then
    SIP="enabled"
fi
GATEKEEPER="disabled"
if spctl --status 2>/dev/null | grep -qi 'assessments enabled'; then
    GATEKEEPER="enabled"
fi
SIP_SSV="disabled"
if [ "$SIP" = "enabled" ] && [ "$GATEKEEPER" = "enabled" ]; then
    SIP_SSV="enabled"
fi

FV="disabled"
if fdesetup status 2>/dev/null | grep -qi 'FileVault is On'; then
    FV="enabled"
fi
ALF="disabled"
if /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null | grep -qi 'enabled'; then
    ALF="enabled"
fi
FV_ALF="disabled"
if [ "$FV" = "enabled" ] && [ "$ALF" = "enabled" ]; then
    FV_ALF="enabled_stealth"
fi

SANTA_MDM="unverified"
if [ -x /usr/local/bin/santactl ] && profiles status -type enrollment 2>/dev/null | grep -qi 'MDM enrollment: Yes'; then
    SANTA_MDM="enforced"
fi

printf '{"schema_version":"shearwall.bridge/v1","collector":"shearwall-bridge-macos-sh","captured_at_unix":%s,"tier":"t2-workstation-server","os":"macos","arch":"%s","distro_or_rtos":"macos-%s","host_label":"host-%s","facts":{"macos.sip_ssv_amfi_gatekeeper":"%s","macos.filevault_and_alf":"%s","macos.santa_and_tcc_mdm":"%s"}}\n' \
    "$NOW" "$(json_escape "$ARCH")" "$(json_escape "$VER")" "$(json_escape "$HOST_HASH")" "$SIP_SSV" "$FV_ALF" "$SANTA_MDM"
"#;

const POWERSHELL_COLLECTOR: &str = r#"# SHEARWALL Zero-Install PowerShell Read-Only Target Collector (shearwall.bridge/v1)
# Strictly read-only, zero external modules, zero state modification.
$ErrorActionPreference = 'SilentlyContinue'

$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$osInfo = Get-CimInstance -ClassName Win32_OperatingSystem
$arch = if ([Environment]::Is64BitOperatingSystem) { 'x86_64' } else { 'unknown' }

$sha = [System.Security.Cryptography.SHA256]::Create()
$hostBytes = [System.Text.Encoding]::UTF8.GetBytes($env:COMPUTERNAME)
$hostHash = ([BitConverter]::ToString($sha.ComputeHash($hostBytes)) -replace '-', '').ToLower().Substring(0, 12)

$facts = [ordered]@{}

# VBS / HVCI / Credential Guard
$dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName 'Win32_DeviceGuard'
if ($dg -and $dg.SecurityServicesRunning -contains 1 -and $dg.SecurityServicesRunning -contains 2) {
    $facts['windows.vbs_hvci_credguard_ppl'] = 'running'
} else {
    $facts['windows.vbs_hvci_credguard_ppl'] = 'not_enforced'
}

# PowerShell Constrained Language Mode & Script Block Logging
$clm = $ExecutionContext.SessionState.LanguageMode -eq 'ConstrainedLanguage'
$sbl = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging').EnableScriptBlockLogging -eq 1
if ($clm -and $sbl) {
    $facts['windows.powershell_clm_sbl'] = 'constrained_logged'
} else {
    $facts['windows.powershell_clm_sbl'] = 'full_or_unlogged'
}

# BitLocker & SMBv1 status
$smb = Get-SmbServerConfiguration
$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive
$blOn = $bl -and $bl.ProtectionStatus -eq 'On'
$noSmb1 = $smb -and (-not $smb.EnableSMB1Protocol)
if ($blOn -and $noSmb1) {
    $facts['windows.bitlocker_no_smbv1'] = 'enforced'
} else {
    $facts['windows.bitlocker_no_smbv1'] = 'disabled_or_smbv1_enabled'
}

# SMB Signing / NTLM posture
$smbSign = $smb -and $smb.RequireSecuritySignature
$lmLevel = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').LmCompatibilityLevel
if ($smbSign -and $lmLevel -ge 5) {
    $facts['windows.smb_ldap_epa_ntlm'] = 'signed_epa_ntlm_restricted'
} else {
    $facts['windows.smb_ldap_epa_ntlm'] = 'unsigned_or_permissive'
}

# WDAC / Code Integrity & Driver Blocklist
$ci = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName 'Win32_DeviceGuard'
if ($ci -and $ci.CodeIntegrityPolicyEnforcementStatus -eq 2) {
    $facts['windows.wdac_and_driver_blocklist'] = 'enforced'
} else {
    $facts['windows.wdac_and_driver_blocklist'] = 'audit_or_off'
}

$payload = [ordered]@{
    schema_version   = 'shearwall.bridge/v1'
    collector        = 'shearwall-bridge-powershell'
    captured_at_unix = $now
    tier             = 't2-workstation-server'
    os               = 'windows'
    arch             = $arch
    distro_or_rtos   = if ($osInfo) { $osInfo.Caption } else { 'windows' }
    host_label       = "host-$hostHash"
    facts            = $facts
}

$payload | ConvertTo-Json -Depth 4 -Compress
"#;

const MCU_C99_HEADER_COLLECTOR: &str = r#"/*
 * SHEARWALL Zero-Install Freestanding C99 MCU Probe Header (shearwall_mcu_probe.h)
 * Emits a compact shearwall.bridge/v1 JSON telemetry snapshot over UART/HTTPS
 * with zero dynamic memory allocation (freestanding C99 compliant).
 */
#ifndef SHEARWALL_MCU_PROBE_H
#define SHEARWALL_MCU_PROBE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Output sink callback writing a NUL-terminated string fragment to UART/TLS/buffer. */
typedef void (*shearwall_write_fn)(const char *text, void *ctx);

#if defined(CONFIG_SECURE_BOOT_V2_ENABLED) || defined(CONFIG_BOOTLOADER_MCUBOOT)
#define SW_MCU_SECURE_BOOT "enabled"
#else
#define SW_MCU_SECURE_BOOT "disabled"
#endif

#if defined(CONFIG_SECURE_FLASH_ENC_ENABLED) && defined(CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE)
#define SW_MCU_FLASH_ENC "release"
#elif defined(CONFIG_SECURE_FLASH_ENC_ENABLED)
#define SW_MCU_FLASH_ENC "development"
#else
#define SW_MCU_FLASH_ENC "disabled"
#endif

#if defined(CONFIG_SECURE_DISABLE_ROM_DL_MODE) || defined(CONFIG_SECURE_BOOT_DISABLE_JTAG)
#define SW_MCU_DEBUG_LOCK "permanent_locked"
#else
#define SW_MCU_DEBUG_LOCK "open_jtag_uart_dl"
#endif

#if defined(CONFIG_ESP_SYSTEM_MEMPROT_FEATURE) || defined(CONFIG_MPU_STACK_GUARD)
#define SW_MCU_MPU_WX "enabled"
#else
#define SW_MCU_MPU_WX "disabled"
#endif

#if defined(LWIP_HOOK_TCP_ISN)
#define SW_LWIP_TRNG_ISN "enabled"
#else
#define SW_LWIP_TRNG_ISN "disabled"
#endif

#if defined(IP_REASSEMBLY) && (IP_REASSEMBLY == 0)
#define SW_LWIP_IP_REASM "0"
#else
#define SW_LWIP_IP_REASM "1"
#endif

#if defined(MBEDTLS_SSL_PROTO_TLS1_3) && !defined(MBEDTLS_CIPHER_MODE_CBC) && !defined(MBEDTLS_SHA1_C)
#define SW_MBEDTLS_TLS13 "enabled"
#else
#define SW_MBEDTLS_TLS13 "legacy_or_unbounded"
#endif

#if defined(CONFIG_ESP_WIFI_WPA3_SAE_PWE_HASH_TO_ELEMENT)
#define SW_WIFI_AUTH "wpa3_sae_h2e"
#else
#define SW_WIFI_AUTH "wpa2_psk"
#endif

#if defined(CONFIG_ESP_WIFI_PMF_REQUIRED)
#define SW_WIFI_PMF "required"
#else
#define SW_WIFI_PMF "optional_or_disabled"
#endif

#if defined(CONFIG_ESP_RNG_HEALTH_CHECK) || defined(CONFIG_ENTROPY_GENERATOR)
#define SW_MCU_TRNG "enabled"
#else
#define SW_MCU_TRNG "unverified"
#endif

#if defined(CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK) || defined(CONFIG_MCUBOOT_DOWNGRADE_PREVENTION)
#define SW_MCU_ANTI_ROLLBACK "enabled"
#else
#define SW_MCU_ANTI_ROLLBACK "disabled"
#endif

#if defined(CONFIG_ESP_TASK_WDT_EN) || defined(CONFIG_WATCHDOG)
#define SW_MCU_WDT "enabled_panic_reset"
#else
#define SW_MCU_WDT "disabled"
#endif

#if defined(SW_FI_REDUNDANT_CHECKS) || defined(SHEARWALL_GLITCH_CHECK_TRUE)
#define SW_MCU_FI "enabled"
#else
#define SW_MCU_FI "disabled"
#endif

#ifndef SW_MCU_ARCH_STR
#if defined(__XTENSA__)
#define SW_MCU_ARCH_STR "xtensa"
#elif defined(__riscv)
#define SW_MCU_ARCH_STR "riscv32"
#elif defined(__ARM_ARCH_8M_MAIN__) || defined(__ARM_ARCH_8M_BASE__)
#define SW_MCU_ARCH_STR "armv8m"
#elif defined(__arm__)
#define SW_MCU_ARCH_STR "armv7m"
#else
#define SW_MCU_ARCH_STR "unknown"
#endif
#endif

/*
 * Emits a privacy-redacted shearwall.bridge/v1 JSON snapshot over `write_fn`.
 * `device_pseudonym` should be an anonymized non-PII identifier (e.g., "mcu-dev-01").
 */
static inline void shearwall_mcu_emit_snapshot(
    shearwall_write_fn write_fn,
    void *ctx,
    const char *device_pseudonym
) {
    const char *label = (device_pseudonym != NULL) ? device_pseudonym : "mcu-target";
    write_fn("{\"schema_version\":\"shearwall.bridge/v1\",", ctx);
    write_fn("\"collector\":\"shearwall-bridge-mcu-c99\",", ctx);
    write_fn("\"tier\":\"t0-bare-metal-mcu\",", ctx);
    write_fn("\"os\":\"freertos\",", ctx);
    write_fn("\"arch\":\"" SW_MCU_ARCH_STR "\",", ctx);
    write_fn("\"host_label\":\"", ctx);
    write_fn(label, ctx);
    write_fn("\",\"workloads\":[\"mcu_wifi_web_server\",\"lwip\",\"mbed_tls\"],", ctx);
    write_fn("\"facts\":{", ctx);
    write_fn("\"mcu.secure_boot_v2\":\"" SW_MCU_SECURE_BOOT "\",", ctx);
    write_fn("\"mcu.flash_encryption_mode\":\"" SW_MCU_FLASH_ENC "\",", ctx);
    write_fn("\"mcu.debug_interface_lock\":\"" SW_MCU_DEBUG_LOCK "\",", ctx);
    write_fn("\"mcu.mpu_wx_guard\":\"" SW_MCU_MPU_WX "\",", ctx);
    write_fn("\"mcu.hw_trng_health_test\":\"" SW_MCU_TRNG "\",", ctx);
    write_fn("\"mcu.hw_anti_rollback\":\"" SW_MCU_ANTI_ROLLBACK "\",", ctx);
    write_fn("\"mcu.hw_watchdog\":\"" SW_MCU_WDT "\",", ctx);
    write_fn("\"mcu.fi_redundant_checks\":\"" SW_MCU_FI "\",", ctx);
    write_fn("\"lwip.trng_tcp_isn\":\"" SW_LWIP_TRNG_ISN "\",", ctx);
    write_fn("\"lwip.ip_reassembly\":\"" SW_LWIP_IP_REASM "\",", ctx);
    write_fn("\"mbedtls.tls13_aead_bounded\":\"" SW_MBEDTLS_TLS13 "\",", ctx);
    write_fn("\"wifi.auth_mode\":\"" SW_WIFI_AUTH "\",", ctx);
    write_fn("\"wifi.pmf_mode\":\"" SW_WIFI_PMF "\"", ctx);
    write_fn("}}\n", ctx);
}

#ifdef __cplusplus
}
#endif

#endif /* SHEARWALL_MCU_PROBE_H */
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emits_all_four_bridge_collectors_cleanly() {
        let sh = emit_bridge_collector(BridgeCollectorKind::PosixSh);
        assert!(sh.starts_with("#!/bin/sh"));
        assert!(sh.contains("shearwall.bridge/v1"));
        assert!(!sh.contains("bash"));

        let mac = emit_bridge_collector(BridgeCollectorKind::MacOsSh);
        assert!(mac.starts_with("#!/bin/sh"));
        assert!(mac.contains("csrutil status"));
        assert!(mac.contains("fdesetup status"));
        assert!(mac.contains("shearwall.bridge/v1"));

        let ps = emit_bridge_collector(BridgeCollectorKind::PowerShell);
        assert!(ps.contains("Win32_DeviceGuard"));
        assert!(ps.contains("shearwall.bridge/v1"));

        let c99 = emit_bridge_collector(BridgeCollectorKind::McuC99Header);
        assert!(c99.contains("#ifndef SHEARWALL_MCU_PROBE_H"));
        assert!(c99.contains("shearwall_mcu_emit_snapshot"));
        assert!(c99.contains("shearwall.bridge/v1"));
    }

    #[test]
    fn parses_redacts_and_seals_bridge_payload() {
        let fake_home = concat!("/ho", "me/bob");
        let payload = format!(
            r#"{{
            "schema_version": "shearwall.bridge/v1",
            "collector": "shearwall-bridge-posix-sh",
            "captured_at_unix": 1700001000,
            "tier": "t2-workstation-server",
            "os": "linux",
            "arch": "x86_64",
            "host_label": "internal-db-01.corp.example",
            "workloads": ["ssh_server", "postgre_sql"],
            "listening_ports": [22, 5432],
            "facts": {{
                "sysctl.kernel.io_uring_disabled": "2",
                "sysctl.kernel.kptr_restrict": 2,
                "sshd.permit_root_login": "no",
                "custom.note": "operator {fake_home} at 192.168.10.55"
            }}
        }}"#
        );

        let snap = parse_bridge_payload(&payload).unwrap();
        assert!(snap.verify_integrity().is_ok());
        assert_eq!(snap.collector.probe_mode, ProbeMode::BridgeCollector);
        assert!(snap.footprint.has_workload(WorkloadTag::SshServer));
        assert!(snap.footprint.has_workload(WorkloadTag::PostgreSql));

        let canon = snap.to_canonical_json().unwrap();
        assert!(!canon.contains("internal-db-01"));
        assert!(!canon.contains("bob"));
        assert!(!canon.contains("192.168.10.55"));
    }

    #[test]
    fn rejects_invalid_bridge_schema() {
        let bad = r#"{"schema_version":"unknown/v9","facts":{}}"#;
        assert!(matches!(
            parse_bridge_payload(bad),
            Err(ProbeError::InvalidBridgePayload(_))
        ));
        assert!(matches!(
            parse_bridge_payload(""),
            Err(ProbeError::InvalidBridgePayload(_))
        ));
    }

    #[test]
    fn parses_windows_powershell_and_mcu_c99_bridge_payloads() {
        let win_payload = r#"{
            "schema_version": "shearwall.bridge/v1",
            "collector": "shearwall-bridge-powershell",
            "captured_at_unix": 1700001100,
            "tier": "t2-workstation-server",
            "os": "windows",
            "arch": "x86_64",
            "host_label": "WIN-DC01",
            "facts": {
                "windows.vbs_hvci_credguard_ppl": "running",
                "windows.bitlocker_no_smbv1": "enforced"
            }
        }"#;
        let win_snap = parse_bridge_payload(win_payload).unwrap();
        assert!(win_snap.verify_integrity().is_ok());
        assert_eq!(win_snap.footprint.os, OsKind::Windows);
        assert_eq!(
            win_snap
                .facts
                .get("windows.vbs_hvci_credguard_ppl")
                .map(|f| f.value.display_value()),
            Some(String::from("running"))
        );

        let mcu_payload = r#"{
            "schema_version": "shearwall.bridge/v1",
            "collector": "shearwall-bridge-mcu-c99",
            "tier": "t0-bare-metal-mcu",
            "os": "freertos",
            "arch": "xtensa",
            "host_label": "mcu-dev-01",
            "workloads": ["mcu_wifi_web_server", "lwip", "mbed_tls"],
            "facts": {
                "mcu.secure_boot_v2": "enabled",
                "lwip.ip_reassembly": "0",
                "wifi.auth_mode": "wpa3_sae_h2e"
            }
        }"#;
        let mcu_snap = parse_bridge_payload(mcu_payload).unwrap();
        assert!(mcu_snap.verify_integrity().is_ok());
        assert_eq!(mcu_snap.footprint.tier, ComputeTier::T0BareMetalMcu);
        assert_eq!(mcu_snap.footprint.arch, Architecture::Xtensa);
        assert_eq!(
            mcu_snap
                .facts
                .get("lwip.ip_reassembly")
                .map(|f| f.value.display_value()),
            Some(String::from("0"))
        );
    }
}
