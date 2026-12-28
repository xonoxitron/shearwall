//! Six-tier Silicon-to-Supercluster compute continuum taxonomy, profiles,
//! domains, workloads, blast radius, and hardware resource budgets.

use alloc::string::ToString;
use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Six-tier Silicon-to-Supercluster compute continuum spanned by SHEARWALL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeTier {
    /// Tier 0: Bare-metal MCUs and RTOS targets (ESP32, STM32, nRF54, RP2350).
    T0BareMetalMcu,
    /// Tier 1: Embedded Linux, industrial SBCs, routers, and edge gateways.
    T1EmbeddedLinux,
    /// Tier 2: General-purpose workstations, laptops, and bare-metal/VM servers.
    T2WorkstationServer,
    /// Tier 3: Containers, Kubernetes clusters, service meshes, and cloud workloads.
    T3ContainerK8sCloud,
    /// Tier 4: Autonomous AI-agent hosts, local LLM inference nodes, and MCP servers.
    T4AiAgentMcpHost,
    /// Tier 5: Frontier GPU superclusters, InfiniBand/RoCEv2 fabrics, and weight vaults.
    T5FrontierSupercluster,
}

impl ComputeTier {
    /// Complete ordered list of all six compute tiers.
    pub const ALL: &'static [Self] = &[
        Self::T0BareMetalMcu,
        Self::T1EmbeddedLinux,
        Self::T2WorkstationServer,
        Self::T3ContainerK8sCloud,
        Self::T4AiAgentMcpHost,
        Self::T5FrontierSupercluster,
    ];

    /// Canonical CLI/JSON slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::T0BareMetalMcu => "t0-bare-metal-mcu",
            Self::T1EmbeddedLinux => "t1-embedded-linux",
            Self::T2WorkstationServer => "t2-workstation-server",
            Self::T3ContainerK8sCloud => "t3-container-k8s-cloud",
            Self::T4AiAgentMcpHost => "t4-ai-agent-mcp-host",
            Self::T5FrontierSupercluster => "t5-frontier-supercluster",
        }
    }

    /// Short canonical tier code (`T0` through `T5`).
    #[must_use]
    pub const fn short_code(self) -> &'static str {
        match self {
            Self::T0BareMetalMcu => "T0",
            Self::T1EmbeddedLinux => "T1",
            Self::T2WorkstationServer => "T2",
            Self::T3ContainerK8sCloud => "T3",
            Self::T4AiAgentMcpHost => "T4",
            Self::T5FrontierSupercluster => "T5",
        }
    }

    /// Human-readable tier name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::T0BareMetalMcu => "Tier 0: Bare-Metal MCU & RTOS",
            Self::T1EmbeddedLinux => "Tier 1: Embedded Linux & Edge Gateways",
            Self::T2WorkstationServer => "Tier 2: Workstations & General Servers",
            Self::T3ContainerK8sCloud => "Tier 3: Containers, Kubernetes & Cloud",
            Self::T4AiAgentMcpHost => "Tier 4: AI-Agent, LLM & MCP Hosts",
            Self::T5FrontierSupercluster => "Tier 5: Frontier AI Superclusters",
        }
    }

    /// Parses a tier from canonical slug, short code (`t0`..`t5`), or friendly alias.
    pub fn from_slug(input: &str) -> Result<Self, CoreError> {
        let normalized = input.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "t0" | "t0-mcu" | "t0-bare-metal-mcu" | "t0_bare_metal_mcu" | "mcu" | "rtos" => {
                Ok(Self::T0BareMetalMcu)
            }
            "t1" | "t1-embedded" | "t1-embedded-linux" | "t1_embedded_linux" | "embedded"
            | "edge" => Ok(Self::T1EmbeddedLinux),
            "t2"
            | "t2-host"
            | "t2-server"
            | "t2-workstation-server"
            | "t2_workstation_server"
            | "workstation"
            | "server"
            | "host" => Ok(Self::T2WorkstationServer),
            "t3"
            | "t3-cloud"
            | "t3-k8s"
            | "t3-container-k8s-cloud"
            | "t3_container_k8s_cloud"
            | "container"
            | "k8s"
            | "kubernetes"
            | "cloud" => Ok(Self::T3ContainerK8sCloud),
            "t4"
            | "t4-ai"
            | "t4-mcp"
            | "t4-ai-agent-mcp-host"
            | "t4_ai_agent_mcp_host"
            | "ai"
            | "mcp" => Ok(Self::T4AiAgentMcpHost),
            "t5"
            | "t5-frontier"
            | "t5-supercluster"
            | "t5-frontier-supercluster"
            | "t5_frontier_supercluster"
            | "frontier"
            | "supercluster"
            | "hpc" => Ok(Self::T5FrontierSupercluster),
            _ => Err(CoreError::UnknownComputeTier(input.to_string())),
        }
    }
}

impl fmt::Display for ComputeTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.short_code())
    }
}

impl FromStr for ComputeTier {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_slug(s)
    }
}

/// Progressive hardening intensity profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardeningProfile {
    /// Practical low-friction security baseline (`L1`).
    L1Baseline,
    /// Defense-in-depth hardened production posture (`L2`).
    L2Hardened,
    /// Maximum attack-surface reduction and strict isolation (`L3`).
    L3Paranoid,
    /// Air-gapped, high-assurance, or frontier vault posture (`L4`).
    L4Airgapped,
}

impl HardeningProfile {
    /// Ordered list of all four hardening profiles.
    pub const ALL: &'static [Self] = &[
        Self::L1Baseline,
        Self::L2Hardened,
        Self::L3Paranoid,
        Self::L4Airgapped,
    ];

    /// Numeric progression rank (`1..=4`).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::L1Baseline => 1,
            Self::L2Hardened => 2,
            Self::L3Paranoid => 3,
            Self::L4Airgapped => 4,
        }
    }

    /// Returns `true` when this profile includes controls requiring `min_profile`.
    #[must_use]
    pub const fn includes(self, min_profile: Self) -> bool {
        self.rank() >= min_profile.rank()
    }

    /// Canonical CLI slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::L1Baseline => "l1-baseline",
            Self::L2Hardened => "l2-hardened",
            Self::L3Paranoid => "l3-paranoid",
            Self::L4Airgapped => "l4-airgapped",
        }
    }

    /// Human-readable display label.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::L1Baseline => "L1 Baseline",
            Self::L2Hardened => "L2 Hardened",
            Self::L3Paranoid => "L3 Paranoid",
            Self::L4Airgapped => "L4 Airgapped",
        }
    }

    /// Parses a profile from canonical slug or shorthand (`l1`..`l4`).
    pub fn from_slug(input: &str) -> Result<Self, CoreError> {
        let normalized = input.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "l1" | "baseline" | "l1-baseline" | "l1_baseline" => Ok(Self::L1Baseline),
            "l2" | "hardened" | "l2-hardened" | "l2_hardened" => Ok(Self::L2Hardened),
            "l3" | "paranoid" | "l3-paranoid" | "l3_paranoid" => Ok(Self::L3Paranoid),
            "l4" | "airgapped" | "l4-airgapped" | "l4_airgapped" => Ok(Self::L4Airgapped),
            _ => Err(CoreError::UnknownProfile(input.to_string())),
        }
    }
}

impl fmt::Display for HardeningProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

impl FromStr for HardeningProfile {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_slug(s)
    }
}

/// Control security severity used for risk-weighted scoring and remediation ranking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational hardening signal.
    Info,
    /// Low-severity defense-in-depth improvement.
    Low,
    /// Medium-severity exposure reduction control.
    Medium,
    /// High-severity control blocking common privilege escalation or lateral movement.
    High,
    /// Critical control addressing severe compromise, unauthenticated RCE, or key exposure.
    Critical,
}

impl Severity {
    /// Monotonic rank (`0..=4`) where higher means more severe.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }

    /// Deterministic integer weight used in domain and overall posture scoring.
    #[must_use]
    pub const fn weight(self) -> u32 {
        match self {
            Self::Info => 5,
            Self::Low => 15,
            Self::Medium => 40,
            Self::High => 70,
            Self::Critical => 100,
        }
    }

    /// Canonical lowercase slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parses a severity label.
    pub fn from_slug(input: &str) -> Result<Self, CoreError> {
        match input.trim().to_ascii_lowercase().as_str() {
            "info" | "informational" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" | "med" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" | "crit" => Ok(Self::Critical),
            _ => Err(CoreError::UnknownSeverity(input.to_string())),
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

impl FromStr for Severity {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_slug(s)
    }
}

/// Qualitative operational blast-radius tier derived from a numeric [`BlastRadius`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlastRadiusLevel {
    /// Essentially zero operational impact (`0..=10`).
    Minimal,
    /// Minor configuration impact, easy live reload (`11..=30`).
    Low,
    /// Moderate impact; may affect networking, mounts, or specific workloads (`31..=60`).
    Moderate,
    /// High impact; reboot, service restart, or remote lockout risk (`61..=85`).
    High,
    /// Extreme or irreversible hardware/quorum impact (`86..=100`).
    Extreme,
}

/// Bounded operational disruption score (`0..=100`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BlastRadius(u8);

impl BlastRadius {
    /// Zero-impact score (`0`).
    pub const ZERO: Self = Self(0);
    /// Minimal-impact score (`10`).
    pub const MINIMAL: Self = Self(10);
    /// Low-impact score (`20`).
    pub const LOW: Self = Self(20);
    /// Moderate-impact score (`45`).
    pub const MODERATE: Self = Self(45);
    /// High-impact score (`75`).
    pub const HIGH: Self = Self(75);
    /// Extreme/irreversible score (`95`).
    pub const EXTREME: Self = Self(95);

    /// Creates a bounded `BlastRadius` clamped into `0..=100`.
    #[must_use]
    pub const fn new(score: u8) -> Self {
        if score > 100 {
            Self(100)
        } else {
            Self(score)
        }
    }

    /// Underlying bounded numeric score (`0..=100`).
    #[must_use]
    pub const fn score(self) -> u8 {
        self.0
    }

    /// Categorizes this numeric blast-radius score.
    #[must_use]
    pub const fn level(self) -> BlastRadiusLevel {
        match self.0 {
            0..=10 => BlastRadiusLevel::Minimal,
            11..=30 => BlastRadiusLevel::Low,
            31..=60 => BlastRadiusLevel::Moderate,
            61..=85 => BlastRadiusLevel::High,
            _ => BlastRadiusLevel::Extreme,
        }
    }

    /// Parses a blast-radius score from either a qualitative label (`none`, `low`, `medium`,
    /// `high`, `irreversible`) or a numeric `0..=100` string.
    pub fn from_slug(input: &str) -> Result<Self, CoreError> {
        let normalized = input.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "none" | "zero" => Ok(Self::ZERO),
            "minimal" => Ok(Self::MINIMAL),
            "low" => Ok(Self::LOW),
            "medium" | "moderate" => Ok(Self::MODERATE),
            "high" => Ok(Self::HIGH),
            "extreme" | "irreversible" | "critical" => Ok(Self::EXTREME),
            other => other.parse::<u8>().map(Self::new).map_err(|_| {
                CoreError::InvalidInput(alloc::format!("invalid blast_radius: '{input}'"))
            }),
        }
    }
}

impl From<u8> for BlastRadius {
    fn from(value: u8) -> Self {
        Self::new(value)
    }
}

impl fmt::Display for BlastRadius {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/100", self.0)
    }
}

/// All 22 technical control domains spanning the Silicon-to-Supercluster catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ControlDomain {
    /// 01: Bare-metal MCU hardware root of trust, secure boot, flash encryption, eFuses.
    McuHardwareRoot,
    /// 02: MCU RTOS, Wi-Fi WPA3, lwIP/mbedTLS, and embedded HTTP/captive portal hardening.
    McuRtosWifiWeb,
    /// 03: Embedded Linux, U-Boot FIT verified boot, dm-verity, and A/B OTA.
    EmbeddedLinuxEdge,
    /// 04: UEFI Secure Boot, TPM2 measured boot, GRUB lock, and LUKS2 encryption.
    BootUefiTpm,
    /// 05: Linux kernel self-protection (KSPP) sysctls, cmdline, and module controls.
    LinuxKernelKspp,
    /// 06: Filesystem partitioning, mount flags, hidepid, SUID/SGID, and IMA/AIDE.
    FilesystemMounts,
    /// 07: Identity, PAM, sudo, and OpenSSH cryptographic & anti-lockout hardening.
    IdentityPamSsh,
    /// 08: Network stack, nftables default-drop, DNSSEC/DoT, and TLS 1.3 hardening.
    NetworkFirewallTls,
    /// 09: MAC/LSM (SELinux/AppArmor/Landlock), seccomp-bpf, and systemd sandboxing.
    MacLsmSandboxing,
    /// 10: OCI container engines, rootless daemons, microVMs, and hardened images.
    ContainersOci,
    /// 11: Kubernetes control plane, PSS Restricted, Cilium/NetworkPolicies, and RBAC.
    Kubernetes,
    /// 12: Cloud IAM, IMDSv2/metadata concealment, KMS CMK, and VPC isolation.
    CloudIamImds,
    /// 13: Databases, reverse proxies, and web application runtime hardening.
    DatabasesWebProxies,
    /// 14: macOS, Windows, and FreeBSD endpoint security baselines.
    MacOsWindowsBsd,
    /// 15: Compiler flags (OpenSSF), reproducible builds, SBOM, and supply chain.
    SupplyChainCompiler,
    /// 16: Local AI-agent hosts, LLM inference sidecars, and MCP server isolation.
    AiAgentLlmMcp,
    /// 17: Frontier datacenter BMC/Redfish air-gap, SPDM, silicon RoT, and confidential computing.
    FrontierBmcCcHw,
    /// 18: Frontier GPU partitioning, InfiniBand/RoCEv2 fabric isolation, and weight vaults.
    FrontierGpuFabricVault,
    /// 19: Mobile hardened endpoints (Android AVB2/StrongBox/MTE, iOS Lockdown/Secure Enclave, MDM).
    MobileEndpoints,
    /// 20: Internet infrastructure (BGP RPKI, DNSSEC/DoT, Email DMARC/MTA-STS, PKI, HSM, Vault, PQC).
    InfraBgpDnsEmailPki,
    /// 21: CI/CD pipeline hardening, SLSA Build L4 hermetic attestation, and Sigstore/PkgGate supply chain.
    CicdSlsaSupplyChain,
    /// 22: WebAssembly/WASI capability sandboxing and modern datastores, streaming & API runtimes.
    WasmWasiDatastores,
}

impl ControlDomain {
    /// Complete ordered list of all 22 control domains.
    pub const ALL: &'static [Self] = &[
        Self::McuHardwareRoot,
        Self::McuRtosWifiWeb,
        Self::EmbeddedLinuxEdge,
        Self::BootUefiTpm,
        Self::LinuxKernelKspp,
        Self::FilesystemMounts,
        Self::IdentityPamSsh,
        Self::NetworkFirewallTls,
        Self::MacLsmSandboxing,
        Self::ContainersOci,
        Self::Kubernetes,
        Self::CloudIamImds,
        Self::DatabasesWebProxies,
        Self::MacOsWindowsBsd,
        Self::SupplyChainCompiler,
        Self::AiAgentLlmMcp,
        Self::FrontierBmcCcHw,
        Self::FrontierGpuFabricVault,
        Self::MobileEndpoints,
        Self::InfraBgpDnsEmailPki,
        Self::CicdSlsaSupplyChain,
        Self::WasmWasiDatastores,
    ];

    /// Canonical kebab-case slug matching `knowledge/*.toml` domain identifiers.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::McuHardwareRoot => "mcu-hardware-root",
            Self::McuRtosWifiWeb => "mcu-rtos-wifi-web",
            Self::EmbeddedLinuxEdge => "embedded-linux-edge",
            Self::BootUefiTpm => "boot-uefi-tpm",
            Self::LinuxKernelKspp => "linux-kernel-kspp",
            Self::FilesystemMounts => "filesystem-mounts",
            Self::IdentityPamSsh => "identity-pam-ssh",
            Self::NetworkFirewallTls => "network-firewall-tls",
            Self::MacLsmSandboxing => "mac-lsm-sandboxing",
            Self::ContainersOci => "containers-oci",
            Self::Kubernetes => "kubernetes",
            Self::CloudIamImds => "cloud-iam-imds",
            Self::DatabasesWebProxies => "databases-web-proxies",
            Self::MacOsWindowsBsd => "macos-windows-bsd",
            Self::SupplyChainCompiler => "supply-chain-compiler",
            Self::AiAgentLlmMcp => "ai-agent-llm-mcp",
            Self::FrontierBmcCcHw => "frontier-bmc-cc-hw",
            Self::FrontierGpuFabricVault => "frontier-gpu-fabric-vault",
            Self::MobileEndpoints => "mobile-endpoints",
            Self::InfraBgpDnsEmailPki => "infra-bgp-dns-email-pki",
            Self::CicdSlsaSupplyChain => "cicd-slsa-supply-chain",
            Self::WasmWasiDatastores => "wasm-wasi-datastores",
        }
    }

    /// Standard control ID prefix for this domain.
    #[must_use]
    pub const fn id_prefix(self) -> &'static str {
        match self {
            Self::McuHardwareRoot => "MCU",
            Self::McuRtosWifiWeb => "IOT",
            Self::EmbeddedLinuxEdge => "EMB",
            Self::BootUefiTpm => "BOOT",
            Self::LinuxKernelKspp => "KRN",
            Self::FilesystemMounts => "FS",
            Self::IdentityPamSsh => "AUTH",
            Self::NetworkFirewallTls => "NET",
            Self::MacLsmSandboxing => "MAC",
            Self::ContainersOci => "OCI",
            Self::Kubernetes => "K8S",
            Self::CloudIamImds => "CLD",
            Self::DatabasesWebProxies => "APP",
            Self::MacOsWindowsBsd => "OS",
            Self::SupplyChainCompiler => "BLD",
            Self::AiAgentLlmMcp => "AIH",
            Self::FrontierBmcCcHw => "BMC",
            Self::FrontierGpuFabricVault => "HPC",
            Self::MobileEndpoints => "MOB",
            Self::InfraBgpDnsEmailPki => "INF",
            Self::CicdSlsaSupplyChain => "CICD",
            Self::WasmWasiDatastores => "WASM",
        }
    }

    /// Human-readable domain title.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::McuHardwareRoot => "MCU Hardware RoT & Firmware",
            Self::McuRtosWifiWeb => "MCU RTOS, Wi-Fi & Embedded Web",
            Self::EmbeddedLinuxEdge => "Embedded Linux & Edge OTA",
            Self::BootUefiTpm => "Platform Boot, UEFI & TPM2",
            Self::LinuxKernelKspp => "Linux Kernel & KSPP",
            Self::FilesystemMounts => "Filesystem & Mount Isolation",
            Self::IdentityPamSsh => "Identity, PAM & OpenSSH",
            Self::NetworkFirewallTls => "Network, nftables & TLS",
            Self::MacLsmSandboxing => "MAC, LSM, Landlock & systemd",
            Self::ContainersOci => "Containers & OCI Runtimes",
            Self::Kubernetes => "Kubernetes & Service Mesh",
            Self::CloudIamImds => "Cloud IAM, IMDS & VPC",
            Self::DatabasesWebProxies => "Databases, Web & Proxies",
            Self::MacOsWindowsBsd => "macOS, Windows & FreeBSD",
            Self::SupplyChainCompiler => "Supply Chain & Compiler Hardening",
            Self::AiAgentLlmMcp => "AI-Agent, LLM & MCP Hosts",
            Self::FrontierBmcCcHw => "Frontier BMC, Silicon RoT & CC",
            Self::FrontierGpuFabricVault => "Frontier GPU Fabric & Weight Vault",
            Self::MobileEndpoints => "Mobile Endpoints (Android & iOS)",
            Self::InfraBgpDnsEmailPki => "BGP, DNS, Email, PKI, HSM & Vault",
            Self::CicdSlsaSupplyChain => "CI/CD Pipelines, SLSA L4 & Attestation",
            Self::WasmWasiDatastores => "WebAssembly/WASI & Modern Datastores",
        }
    }

    /// Parses a domain from canonical slug or alias.
    pub fn from_slug(input: &str) -> Result<Self, CoreError> {
        let normalized = input.trim().to_ascii_lowercase().replace('_', "-");
        match normalized.as_str() {
            "mcu-hardware-root" | "mcu-rtos-firmware" | "mcu" => Ok(Self::McuHardwareRoot),
            "mcu-rtos-wifi-web" | "mcu-wifi-web-iot" | "iot" => Ok(Self::McuRtosWifiWeb),
            "embedded-linux-edge" | "emb" => Ok(Self::EmbeddedLinuxEdge),
            "boot-uefi-tpm" | "boot-uefi-silicon-rot" | "boot" => Ok(Self::BootUefiTpm),
            "linux-kernel-kspp" | "krn" | "kernel" => Ok(Self::LinuxKernelKspp),
            "filesystem-mounts" | "fs" => Ok(Self::FilesystemMounts),
            "identity-pam-ssh" | "auth" | "ssh" => Ok(Self::IdentityPamSsh),
            "network-firewall-tls" | "network-tls-crypto" | "net" | "network" => {
                Ok(Self::NetworkFirewallTls)
            }
            "mac-lsm-sandboxing" | "mac-lsm-systemd" | "systemd-sandboxing" | "mac" | "sys" => {
                Ok(Self::MacLsmSandboxing)
            }
            "containers-oci" | "oci" | "containers" => Ok(Self::ContainersOci),
            "kubernetes" | "kubernetes-control-plane" | "k8s" => Ok(Self::Kubernetes),
            "cloud-iam-imds" | "cloud-iam-imds-vpc" | "cld" | "cloud" => Ok(Self::CloudIamImds),
            "databases-web-proxies" | "app" | "databases" => Ok(Self::DatabasesWebProxies),
            "macos-windows-bsd" | "windows-ad-macos-bsd" | "os" | "endpoints" => {
                Ok(Self::MacOsWindowsBsd)
            }
            "supply-chain-compiler" | "bld" | "compiler" => Ok(Self::SupplyChainCompiler),
            "ai-agent-llm-mcp" | "ai-agents-mcp-llm-hosts" | "aih" | "ai" | "mcp" => {
                Ok(Self::AiAgentLlmMcp)
            }
            "frontier-bmc-cc-hw" | "gpu-confidential-compute" | "bmc" | "cc" => {
                Ok(Self::FrontierBmcCcHw)
            }
            "frontier-gpu-fabric-vault" | "frontier-farms-rand-sl5" | "hpc" | "gpu" => {
                Ok(Self::FrontierGpuFabricVault)
            }
            "mobile-endpoints" | "mobile-android-ios" | "mob" | "mobile" => {
                Ok(Self::MobileEndpoints)
            }
            "infra-bgp-dns-email-pki"
            | "bgp-dns-email-pki-hsm"
            | "infra"
            | "inf"
            | "pki"
            | "bgp"
            | "email" => Ok(Self::InfraBgpDnsEmailPki),
            "cicd-slsa-supply-chain" | "cicd-slsa-l4-attestation" | "cicd" | "slsa" => {
                Ok(Self::CicdSlsaSupplyChain)
            }
            "wasm-wasi-datastores"
            | "wasm-wasi-and-datastores"
            | "wasm-wasi-modern-datastores"
            | "wasm"
            | "wasi"
            | "datastores"
            | "data" => Ok(Self::WasmWasiDatastores),
            _ => Err(CoreError::UnknownDomain(input.to_string())),
        }
    }
}

impl fmt::Display for ControlDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

impl FromStr for ControlDomain {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_slug(s)
    }
}

/// Detected or declared workload tags driving conflict-aware playbook adaptation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadTag {
    // Tier 0: MCU / RTOS
    /// Embedded Wi-Fi HTTP/HTTPS web server on an MCU.
    McuWifiWebServer,
    /// Captive portal Wi-Fi provisioning server on an MCU.
    McuCaptivePortal,
    /// BLE/MQTT IoT sensor or actuator workload.
    McuBleMqtt,
    /// FreeRTOS real-time kernel.
    FreeRtos,
    /// Zephyr RTOS kernel.
    Zephyr,
    /// Bare-metal superloop firmware without an RTOS.
    BareMetal,
    /// lwIP lightweight TCP/IP stack.
    Lwip,
    /// mbedTLS embedded TLS/crypto library.
    MbedTls,
    /// MCUboot signed anti-rollback bootloader.
    Mcuboot,
    /// Arm TrustZone-M / TF-M secure world isolation.
    TrustZoneM,
    /// Hard real-time ISR latency-critical loop.
    HardRealtimeIsr,
    /// Legacy Wi-Fi clients requiring WPA2/WPA3 transition compatibility.
    LegacyWifiClients,
    /// Development or bring-up silicon unit requiring temporary JTAG/unsigned flashing.
    DevDebugUnit,

    // Tier 1: Embedded Linux & Edge
    /// Embedded NAT router or packet-forwarding edge gateway.
    EdgeRouterNat,
    /// Industrial PLC/OT protocol gateway bridge.
    IndustrialPlcBridge,
    /// Immutable read-only embedded appliance.
    ReadOnlyAppliance,
    /// Dual-slot A/B RAUC or Mender OTA updater.
    OtaRaucMender,

    // Tier 2: General OS & Application Servers
    /// OpenSSH remote administration daemon.
    SshServer,
    /// NGINX HTTP/reverse-proxy server.
    Nginx,
    /// Envoy L7 proxy.
    EnvoyProxy,
    /// PostgreSQL database server.
    PostgreSql,
    /// Redis in-memory data store.
    Redis,
    /// JVM / HotSpot JIT runtime.
    JvmJit,
    /// V8 / Node.js JIT runtime.
    NodeV8Jit,
    /// WebAssembly runtime (Wasmtime / Wasmi / WasmEdge).
    WasmRuntime,
    /// Interactive developer workstation requiring local debuggers.
    DevWorkstation,
    /// CI/CD package build runner needing ephemeral compile execution.
    CiBuildRunner,
    /// Out-of-tree DKMS kernel modules (such as ZFS or unsigned drivers).
    ZfsDkms,
    /// Unprivileged eBPF profiling workload.
    UnprivilegedEbpfProfiler,

    // Tier 3: Containers, Kubernetes & Cloud
    /// Docker daemon container runtime.
    Docker,
    /// Rootless Docker daemon.
    DockerRootless,
    /// Podman rootless container engine.
    Podman,
    /// containerd OCI runtime.
    Containerd,
    /// Kubernetes worker node (kubelet + kube-proxy).
    Kubernetes,
    /// Kubernetes control plane (apiserver + etcd + controller-manager).
    KubernetesControlPlane,
    /// Cilium eBPF CNI and network policy engine.
    CiliumEbpf,
    /// WireGuard kernel VPN tunnel.
    WireGuard,
    /// Kata Containers or Firecracker microVM runtime.
    KataFirecracker,
    /// AWS EC2/EKS cloud host.
    CloudAws,
    /// Google Cloud GCE/GKE host.
    CloudGcp,
    /// Microsoft Azure VM/AKS host.
    CloudAzure,

    // Tier 4: AI-Agent / LLM Inference & Sibling Security Suite
    /// ASMIE bare-metal/local LLM inference host.
    AsmieInferenceHost,
    /// Ollama local model server.
    OllamaLlm,
    /// vLLM GPU inference engine.
    VllmInference,
    /// Model Context Protocol (MCP) tool server host.
    McpServer,
    /// Autonomous coding/SecOps AI agent runtime.
    AutonomousCodingAgent,
    /// BULKHEAD Linux eBPF CO-RE containment flight recorder.
    BulkheadEbpfAgent,
    /// CAPLOCK L7 Biscuit/FIDES proxy and LLM broker.
    CaplockL7Proxy,
    /// CAISSON LangSec Wasm/eBPF parser shield host.
    CaissonLangSec,
    /// IRONFORGE build-time provenance and CI policy runner.
    IronforgeCi,
    /// BORESIGHT offline threat intelligence service.
    BoresightIntel,
    /// METAMORPH authorized offensive research lab.
    MetamorphLab,

    // Tier 5: Frontier AI Superclusters
    /// NVIDIA Hopper/Blackwell GPU compute node.
    NvidiaGpuCluster,
    /// AMD Instinct GPU compute node.
    AmdGpuCluster,
    /// Frontier large-scale distributed GPU training job.
    FrontierGpuTraining,
    /// Multi-tenant GPU inference serving cluster.
    MultiTenantGpuInference,
    /// InfiniBand RDMA fabric node.
    InfiniBandRdma,
    /// RoCEv2 Ethernet RDMA fabric node.
    RoceV2,
    /// GPUDirect RDMA / NVLink peer-to-peer collective fabric.
    GpudirectRdma,
    /// Slurm HPC workload manager.
    SlurmHpc,
    /// OpenBMC / Redfish out-of-band management controller.
    OpenBmcRedfish,
    /// SPIFFE/SPIRE east-west workload identity plane.
    SpiffeSpire,
    /// High-assurance frontier model weight storage vault.
    ModelWeightVault,

    // Domains 19-22: Mobile, Internet Infra/PKI, CI/CD, Wasm/Datastores
    /// Android mobile endpoint (AOSP/GrapheneOS/MDM).
    MobileAndroid,
    /// Apple iOS/iPadOS mobile endpoint.
    MobileIos,
    /// BGP border router (FRR/BIRD).
    BgpRouter,
    /// Authoritative or recursive DNS resolver (BIND/Unbound/systemd-resolved).
    DnsResolver,
    /// Internet mail server (Postfix/Exim/MTA).
    MailServer,
    /// Private PKI, HSM, or HashiCorp Vault / OpenBao secrets engine.
    PkiHsmVault,
    /// GitLab CI/CD runner or pipeline environment.
    GitLabCi,
    /// MySQL / MariaDB relational database server.
    MySql,
    /// MongoDB document database server.
    MongoDb,
    /// Apache Kafka event streaming broker.
    Kafka,
    /// Elasticsearch / OpenSearch search cluster.
    Elasticsearch,
    /// ClickHouse analytical datastore.
    ClickHouse,
    /// Valkey or Memcached in-memory store.
    ValkeyMemcached,
    /// RabbitMQ AMQP or NATS message broker.
    AmqpNats,
    /// MinIO / S3-compatible object storage service.
    ObjectStoreS3,
    /// Vector database (Qdrant, Milvus, pgvector) backing RAG pipelines.
    VectorDb,
    /// Production GraphQL or gRPC API gateway.
    GraphQlGrpc,
}

impl WorkloadTag {
    /// Canonical snake_case slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::McuWifiWebServer => "mcu_wifi_web_server",
            Self::McuCaptivePortal => "mcu_captive_portal",
            Self::McuBleMqtt => "mcu_ble_mqtt",
            Self::FreeRtos => "free_rtos",
            Self::Zephyr => "zephyr",
            Self::BareMetal => "bare_metal",
            Self::Lwip => "lwip",
            Self::MbedTls => "mbed_tls",
            Self::Mcuboot => "mcuboot",
            Self::TrustZoneM => "trust_zone_m",
            Self::HardRealtimeIsr => "hard_realtime_isr",
            Self::LegacyWifiClients => "legacy_wifi_clients",
            Self::DevDebugUnit => "dev_debug_unit",
            Self::EdgeRouterNat => "edge_router_nat",
            Self::IndustrialPlcBridge => "industrial_plc_bridge",
            Self::ReadOnlyAppliance => "read_only_appliance",
            Self::OtaRaucMender => "ota_rauc_mender",
            Self::SshServer => "ssh_server",
            Self::Nginx => "nginx",
            Self::EnvoyProxy => "envoy_proxy",
            Self::PostgreSql => "postgre_sql",
            Self::Redis => "redis",
            Self::JvmJit => "jvm_jit",
            Self::NodeV8Jit => "node_v8_jit",
            Self::WasmRuntime => "wasm_runtime",
            Self::DevWorkstation => "dev_workstation",
            Self::CiBuildRunner => "ci_build_runner",
            Self::ZfsDkms => "zfs_dkms",
            Self::UnprivilegedEbpfProfiler => "unprivileged_ebpf_profiler",
            Self::Docker => "docker",
            Self::DockerRootless => "docker_rootless",
            Self::Podman => "podman",
            Self::Containerd => "containerd",
            Self::Kubernetes => "kubernetes",
            Self::KubernetesControlPlane => "kubernetes_control_plane",
            Self::CiliumEbpf => "cilium_ebpf",
            Self::WireGuard => "wire_guard",
            Self::KataFirecracker => "kata_firecracker",
            Self::CloudAws => "cloud_aws",
            Self::CloudGcp => "cloud_gcp",
            Self::CloudAzure => "cloud_azure",
            Self::AsmieInferenceHost => "asmie_inference_host",
            Self::OllamaLlm => "ollama_llm",
            Self::VllmInference => "vllm_inference",
            Self::McpServer => "mcp_server",
            Self::AutonomousCodingAgent => "autonomous_coding_agent",
            Self::BulkheadEbpfAgent => "bulkhead_ebpf_agent",
            Self::CaplockL7Proxy => "caplock_l7_proxy",
            Self::CaissonLangSec => "caisson_lang_sec",
            Self::IronforgeCi => "ironforge_ci",
            Self::BoresightIntel => "boresight_intel",
            Self::MetamorphLab => "metamorph_lab",
            Self::NvidiaGpuCluster => "nvidia_gpu_cluster",
            Self::AmdGpuCluster => "amd_gpu_cluster",
            Self::FrontierGpuTraining => "frontier_gpu_training",
            Self::MultiTenantGpuInference => "multi_tenant_gpu_inference",
            Self::InfiniBandRdma => "infini_band_rdma",
            Self::RoceV2 => "roce_v2",
            Self::GpudirectRdma => "gpudirect_rdma",
            Self::SlurmHpc => "slurm_hpc",
            Self::OpenBmcRedfish => "open_bmc_redfish",
            Self::SpiffeSpire => "spiffe_spire",
            Self::ModelWeightVault => "model_weight_vault",
            Self::MobileAndroid => "mobile_android",
            Self::MobileIos => "mobile_ios",
            Self::BgpRouter => "bgp_router",
            Self::DnsResolver => "dns_resolver",
            Self::MailServer => "mail_server",
            Self::PkiHsmVault => "pki_hsm_vault",
            Self::GitLabCi => "gitlab_ci",
            Self::MySql => "mysql",
            Self::MongoDb => "mongodb",
            Self::Kafka => "kafka",
            Self::Elasticsearch => "elasticsearch",
            Self::ClickHouse => "clickhouse",
            Self::ValkeyMemcached => "valkey_memcached",
            Self::AmqpNats => "amqp_nats",
            Self::ObjectStoreS3 => "object_store_s3",
            Self::VectorDb => "vector_db",
            Self::GraphQlGrpc => "graphql_grpc",
        }
    }

    /// Parses a workload tag from snake_case, kebab-case, or common alias.
    pub fn from_slug(input: &str) -> Result<Self, CoreError> {
        let normalized = input.trim().to_ascii_lowercase().replace('-', "_");
        match normalized.as_str() {
            "mcu_wifi_web_server" | "wifi_web_server" => Ok(Self::McuWifiWebServer),
            "mcu_captive_portal" | "captive_portal" => Ok(Self::McuCaptivePortal),
            "mcu_ble_mqtt" | "ble_mqtt" => Ok(Self::McuBleMqtt),
            "free_rtos" | "freertos" => Ok(Self::FreeRtos),
            "zephyr" => Ok(Self::Zephyr),
            "bare_metal" => Ok(Self::BareMetal),
            "lwip" => Ok(Self::Lwip),
            "mbed_tls" | "mbedtls" => Ok(Self::MbedTls),
            "mcuboot" => Ok(Self::Mcuboot),
            "trust_zone_m" | "trustzone_m" => Ok(Self::TrustZoneM),
            "hard_realtime_isr" | "realtime_isr" => Ok(Self::HardRealtimeIsr),
            "legacy_wifi_clients" => Ok(Self::LegacyWifiClients),
            "dev_debug_unit" | "dev_bringup" => Ok(Self::DevDebugUnit),
            "edge_router_nat" | "nat_router" => Ok(Self::EdgeRouterNat),
            "industrial_plc_bridge" => Ok(Self::IndustrialPlcBridge),
            "read_only_appliance" => Ok(Self::ReadOnlyAppliance),
            "ota_rauc_mender" => Ok(Self::OtaRaucMender),
            "ssh_server" | "sshd" | "openssh" => Ok(Self::SshServer),
            "nginx" => Ok(Self::Nginx),
            "envoy_proxy" | "envoy" => Ok(Self::EnvoyProxy),
            "postgre_sql" | "postgresql" | "postgres" => Ok(Self::PostgreSql),
            "redis" => Ok(Self::Redis),
            "jvm_jit" | "jvm" => Ok(Self::JvmJit),
            "node_v8_jit" | "nodejs" | "v8" => Ok(Self::NodeV8Jit),
            "wasm_runtime" | "wasm" => Ok(Self::WasmRuntime),
            "dev_workstation" => Ok(Self::DevWorkstation),
            "ci_build_runner" => Ok(Self::CiBuildRunner),
            "zfs_dkms" | "zfs" => Ok(Self::ZfsDkms),
            "unprivileged_ebpf_profiler" => Ok(Self::UnprivilegedEbpfProfiler),
            "docker" => Ok(Self::Docker),
            "docker_rootless" => Ok(Self::DockerRootless),
            "podman" => Ok(Self::Podman),
            "containerd" => Ok(Self::Containerd),
            "kubernetes" | "k8s" => Ok(Self::Kubernetes),
            "kubernetes_control_plane" | "k8s_control_plane" => Ok(Self::KubernetesControlPlane),
            "cilium_ebpf" | "cilium" => Ok(Self::CiliumEbpf),
            "wire_guard" | "wireguard" => Ok(Self::WireGuard),
            "kata_firecracker" => Ok(Self::KataFirecracker),
            "cloud_aws" | "aws" => Ok(Self::CloudAws),
            "cloud_gcp" | "gcp" => Ok(Self::CloudGcp),
            "cloud_azure" | "azure" => Ok(Self::CloudAzure),
            "asmie_inference_host" | "asmie" => Ok(Self::AsmieInferenceHost),
            "ollama_llm" | "ollama" => Ok(Self::OllamaLlm),
            "vllm_inference" | "vllm" => Ok(Self::VllmInference),
            "mcp_server" | "mcp" => Ok(Self::McpServer),
            "autonomous_coding_agent" => Ok(Self::AutonomousCodingAgent),
            "bulkhead_ebpf_agent" | "bulkhead" => Ok(Self::BulkheadEbpfAgent),
            "caplock_l7_proxy" | "caplock" => Ok(Self::CaplockL7Proxy),
            "caisson_lang_sec" | "caisson" => Ok(Self::CaissonLangSec),
            "ironforge_ci" | "ironforge" => Ok(Self::IronforgeCi),
            "boresight_intel" | "boresight" => Ok(Self::BoresightIntel),
            "metamorph_lab" | "metamorph" => Ok(Self::MetamorphLab),
            "nvidia_gpu_cluster" | "nvidia_gpu" => Ok(Self::NvidiaGpuCluster),
            "amd_gpu_cluster" | "amd_gpu" => Ok(Self::AmdGpuCluster),
            "frontier_gpu_training" => Ok(Self::FrontierGpuTraining),
            "multi_tenant_gpu_inference" => Ok(Self::MultiTenantGpuInference),
            "infini_band_rdma" | "infiniband" | "infiniband_rdma" => Ok(Self::InfiniBandRdma),
            "roce_v2" | "rocev2" => Ok(Self::RoceV2),
            "gpudirect_rdma" | "gpudirect" => Ok(Self::GpudirectRdma),
            "slurm_hpc" | "slurm" => Ok(Self::SlurmHpc),
            "open_bmc_redfish" | "openbmc" | "redfish" => Ok(Self::OpenBmcRedfish),
            "spiffe_spire" | "spiffe" | "spire" => Ok(Self::SpiffeSpire),
            "model_weight_vault" => Ok(Self::ModelWeightVault),
            "mobile_android" | "android" => Ok(Self::MobileAndroid),
            "mobile_ios" | "ios" => Ok(Self::MobileIos),
            "bgp_router" | "bgp" => Ok(Self::BgpRouter),
            "dns_resolver" | "dns" => Ok(Self::DnsResolver),
            "mail_server" | "smtp" | "email" => Ok(Self::MailServer),
            "pki_hsm_vault" | "vault" | "hsm" | "pki" => Ok(Self::PkiHsmVault),
            "gitlab_ci" | "gitlab" => Ok(Self::GitLabCi),
            "mysql" | "mariadb" => Ok(Self::MySql),
            "mongodb" | "mongo" => Ok(Self::MongoDb),
            "kafka" => Ok(Self::Kafka),
            "elasticsearch" | "opensearch" => Ok(Self::Elasticsearch),
            "clickhouse" => Ok(Self::ClickHouse),
            "valkey_memcached" | "valkey" | "memcached" => Ok(Self::ValkeyMemcached),
            "amqp_nats" | "rabbitmq" | "nats" => Ok(Self::AmqpNats),
            "object_store_s3" | "minio" | "s3" => Ok(Self::ObjectStoreS3),
            "vector_db" | "qdrant" | "milvus" => Ok(Self::VectorDb),
            "graphql_grpc" | "graphql" | "grpc" => Ok(Self::GraphQlGrpc),
            _ => Err(CoreError::UnknownWorkload(input.to_string())),
        }
    }
}

impl fmt::Display for WorkloadTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

impl FromStr for WorkloadTag {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_slug(s)
    }
}

/// Hardware resource and real-time latency envelope for Tier 0 MCU and Tier 5 HPC adaptation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResourceBudget {
    /// Available non-volatile Flash storage in KiB (for example, `4096` or `8192`).
    #[serde(default)]
    pub flash_kib: Option<u32>,
    /// Available SRAM / RAM in KiB (for example, `512` on ESP32-S3).
    #[serde(default)]
    pub sram_kib: Option<u32>,
    /// Maximum acceptable cold-boot latency in milliseconds.
    #[serde(default)]
    pub max_boot_latency_ms: Option<u32>,
    /// Maximum permitted hard real-time ISR latency ceiling in microseconds.
    #[serde(default)]
    pub max_isr_latency_us: Option<u32>,
    /// Maximum permitted throughput/latency overhead percentage (for example, `5` for RDMA).
    #[serde(default)]
    pub max_latency_overhead_pct: Option<u8>,
}

impl ResourceBudget {
    /// Returns `true` when SRAM is declared and strictly at or below `threshold_kib`.
    #[must_use]
    pub const fn is_sram_constrained(&self, threshold_kib: u32) -> bool {
        match self.sram_kib {
            Some(sram) => sram <= threshold_kib,
            None => false,
        }
    }

    /// Returns `true` when Flash is declared and strictly at or below `threshold_kib`.
    #[must_use]
    pub const fn is_flash_constrained(&self, threshold_kib: u32) -> bool {
        match self.flash_kib {
            Some(flash) => flash <= threshold_kib,
            None => false,
        }
    }

    /// Returns `true` when a hard real-time ISR latency budget at or below `threshold_us` is set.
    #[must_use]
    pub const fn is_isr_constrained(&self, threshold_us: u32) -> bool {
        match self.max_isr_latency_us {
            Some(isr) => isr <= threshold_us,
            None => false,
        }
    }
}

/// Deterministic execution phase used as the primary key in Kahn topological tie-breaking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionPhase {
    /// Phase 0: Pre-flight safety guards, SSH anti-lockout canaries, and backup checks.
    PreFlightSafety,
    /// Phase 1: Hardware Root of Trust, Secure Boot, UEFI, TPM2, and firmware fuses.
    HardwareRootAndBoot,
    /// Phase 2: Kernel self-protection (KSPP), memory safety, and boot parameters.
    KernelAndMemory,
    /// Phase 3: Filesystem partitioning, mount options, and integrity verification.
    FilesystemAndMounts,
    /// Phase 4: Identity, PAM, sudo, and remote administration authentication.
    IdentityAndAuth,
    /// Phase 5: MAC/LSM policies, Landlock, seccomp, and systemd service sandboxing.
    MacAndSandboxing,
    /// Phase 6: Firewalls (nftables), TLS/SSH crypto suites, and network isolation.
    NetworkAndFirewall,
    /// Phase 7: Containers, Kubernetes, cloud metadata, databases, and AI/MCP hosts.
    RuntimeAndWorkload,
    /// Phase 8: Frontier BMC/Redfish, GPU partitioning, RDMA fabrics, and weight vaults.
    FabricAndCluster,
    /// Phase 9: Audit logging, monitoring hooks, and final compliance verification.
    AuditAndVerification,
}

impl ExecutionPhase {
    /// Numeric execution phase order (`0..=9`).
    #[must_use]
    pub const fn order(self) -> u8 {
        match self {
            Self::PreFlightSafety => 0,
            Self::HardwareRootAndBoot => 1,
            Self::KernelAndMemory => 2,
            Self::FilesystemAndMounts => 3,
            Self::IdentityAndAuth => 4,
            Self::MacAndSandboxing => 5,
            Self::NetworkAndFirewall => 6,
            Self::RuntimeAndWorkload => 7,
            Self::FabricAndCluster => 8,
            Self::AuditAndVerification => 9,
        }
    }
}

/// Gate controlling whether a control requires operator confirmation or human quorum.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum HumanQuorumGate {
    /// Standard reversible control requiring no special quorum.
    #[default]
    None,
    /// Requires operator confirmation / dead-man rollback canary (e.g., SSH or firewall lock).
    OperatorCanary,
    /// Irreversible hardware or high-assurance lock (eFuse, JTAG lockout, RDP2, SL5 vault);
    /// requires explicit human quorum / `IntentSeal/v1` attestation before execution.
    RequiresHumanQuorum,
}

/// Residual risk remaining after a conflict adaptation or compensating control.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ResidualRisk {
    /// Zero residual risk after full enforcement or equivalent hardware offload.
    #[default]
    None,
    /// Low residual risk mitigated by compensating controls.
    Low,
    /// Medium residual risk requiring documented operator review.
    Medium,
    /// High residual risk when a strict control cannot be applied directly.
    High,
}

/// Solver disposition for a control against a concrete system footprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlDisposition {
    /// Enforced directly as specified without conflict modification.
    Enforced,
    /// Adapted automatically to preserve a detected workload or resource budget, with compensation.
    Adapted,
    /// Downgraded to audit/monitor mode due to an active operational constraint.
    DowngradedToAudit,
    /// Blocked behind an explicit human quorum / `IntentSeal/v1` gate (irreversible hardware fuse).
    GatedRequiresQuorum,
    /// Waived with documented compensating controls and explicit residual risk.
    WaivedWithCompensation,
    /// Excluded because tier, profile, regulation scope, or applicability predicate did not match.
    NotApplicable,
}

/// Typed, exhaustive remediation artifact format validated across `shearwall-kb` and `shearwall-txn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactFormat {
    /// Linux `sysctl` drop-in (`/etc/sysctl.d/99-shearwall.conf`).
    Sysctl,
    /// OpenSSH daemon drop-in (`/etc/ssh/sshd_config.d/99-shearwall.conf`).
    Sshd,
    /// Linux `nftables` firewall ruleset.
    Nftables,
    /// `systemd` service drop-in.
    Systemd,
    /// ESP-IDF `sdkconfig.defaults`.
    EspSdkconfig,
    /// Zephyr RTOS `prj.conf`.
    ZephyrPrjConf,
    /// lwIP `lwipopts.h` C header.
    LwipOptsH,
    /// mbedTLS `mbedtls_config.h` C header.
    MbedtlsConfigH,
    /// Embedded C99 hardening policy header (`hardening_policy.h`).
    CHeader,
    /// Kubernetes YAML security manifest.
    K8sManifest,
    /// Cilium eBPF NetworkPolicy / Tetragon TracingPolicy YAML.
    CiliumPolicy,
    /// Hardened OCI `Dockerfile`.
    Dockerfile,
    /// Terraform HCL cloud guardrail module.
    Terraform,
    /// OpenBMC / Redfish JSON hardening policy.
    RedfishJson,
    /// Slurm HPC workload manager configuration.
    SlurmConf,
    /// InfiniBand OpenSM partition configuration.
    IbOpensm,
    /// CAPLOCK L7 proxy policy (`caplock.toml`).
    CaplockToml,
    /// BULKHEAD eBPF daemon policy (`bulkhead-hardening.toml`).
    BulkheadToml,
    /// CAISSON LangSec parser guard specification (`caisson-guard.csn`).
    CaissonCsn,
    /// Ansible task/playbook YAML snippet.
    Ansible,
    /// Linux kernel boot command-line parameters (`grub`/`cmdline`).
    KernelCmdline,
    /// GRUB2 bootloader configuration.
    Grub,
    /// CI/CD workflow YAML (GitHub Actions / GitLab CI).
    CiWorkflow,
    /// Compiler/linker hardening flags (`CMakeLists.txt`/`Makefile`).
    CompilerFlags,
    /// macOS `defaults` / MDM configuration profile.
    MacosDefaults,
    /// Filesystem `/etc/fstab` mount hardening configuration.
    Mount,
    /// Linux PAM / `faillock` / `pwquality` configuration.
    Pam,
    /// Windows / Active Directory PowerShell hardening script.
    Powershell,
    /// SELinux / AppArmor MAC policy configuration.
    Selinux,
    /// Linux `auditd` immutable ruleset (`/etc/audit/rules.d/99-shearwall.rules`).
    Auditd,
    /// Mobile MDM / Android / iOS configuration profile.
    MobileMdm,
    /// BGP/RPKI, DNSSEC, and Email DMARC/MTA-STS infrastructure policy.
    BgpDnsEmail,
    /// PKI, HSM, and Vault/OpenBao configuration.
    VaultPki,
    /// WebAssembly / WASI runtime host sandbox configuration.
    WasmPolicy,
    /// Extended datastore / streaming / API runtime configuration.
    DatastoreConf,
}

impl ArtifactFormat {
    /// Parses any canonical KB `artifact_kind` slug or legacy emitter alias.
    pub fn from_slug(input: &str) -> Result<Self, CoreError> {
        let norm = input.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "sysctl" | "sysctl_conf" => Ok(Self::Sysctl),
            "sshd" | "sshd_config" => Ok(Self::Sshd),
            "nftables" | "nftables_rules" => Ok(Self::Nftables),
            "systemd" | "systemd_dropin" | "systemd_drop_in" => Ok(Self::Systemd),
            "sdkconfig" | "esp_sdkconfig" => Ok(Self::EspSdkconfig),
            "zephyr" | "zephyr_prj_conf" | "prj_conf" => Ok(Self::ZephyrPrjConf),
            "lwip" | "lwipopts" | "lwipopts_h" | "lwip_opts_h" => Ok(Self::LwipOptsH),
            "mbedtls" | "mbedtls_config" | "mbedtls_config_h" => Ok(Self::MbedtlsConfigH),
            "c_header" | "c_headers" | "hardening_policy" | "mcu_hardening_policy_h" => {
                Ok(Self::CHeader)
            }
            "k8s" | "k8s_manifest" | "kubernetes" | "kubernetes_manifest" => Ok(Self::K8sManifest),
            "cilium_policy" | "cilium" => Ok(Self::CiliumPolicy),
            "dockerfile" | "dockerfile_diff" => Ok(Self::Dockerfile),
            "terraform" | "terraform_hcl" | "tf" => Ok(Self::Terraform),
            "redfish" | "redfish_json" => Ok(Self::RedfishJson),
            "slurm" | "slurm_conf" => Ok(Self::SlurmConf),
            "opensm" | "infiniband" | "ib_opensm" => Ok(Self::IbOpensm),
            "caplock" | "caplock_toml" => Ok(Self::CaplockToml),
            "bulkhead" | "bulkhead_toml" => Ok(Self::BulkheadToml),
            "caisson" | "caisson_csn" => Ok(Self::CaissonCsn),
            "ansible" | "ansible_playbook" => Ok(Self::Ansible),
            "kernel_cmdline" | "cmdline" => Ok(Self::KernelCmdline),
            "grub" => Ok(Self::Grub),
            "ci_workflow" | "github_actions" | "gitlab_ci" => Ok(Self::CiWorkflow),
            "compiler_flags" | "cmake" => Ok(Self::CompilerFlags),
            "macos_defaults" | "macos" => Ok(Self::MacosDefaults),
            "mount" | "fstab" => Ok(Self::Mount),
            "pam" => Ok(Self::Pam),
            "powershell" | "ps1" => Ok(Self::Powershell),
            "selinux" | "apparmor" => Ok(Self::Selinux),
            "auditd" | "audit_rules" => Ok(Self::Auditd),
            "mobile_mdm" | "mobile_policy" => Ok(Self::MobileMdm),
            "bgp_dns_email" | "infra_conf" => Ok(Self::BgpDnsEmail),
            "vault_pki" | "pki_hsm" => Ok(Self::VaultPki),
            "wasm_policy" | "wasm" => Ok(Self::WasmPolicy),
            "datastore_conf" | "datastore" => Ok(Self::DatastoreConf),
            _ => Err(CoreError::InvalidInput(alloc::format!(
                "unknown artifact_kind '{input}'"
            ))),
        }
    }

    /// Returns the deterministic canonical relative path inside a scoped transaction root.
    #[must_use]
    pub const fn canonical_relative_path(self) -> &'static str {
        match self {
            Self::Sysctl => "etc/sysctl.d/99-shearwall.conf",
            Self::Sshd => "etc/ssh/sshd_config.d/99-shearwall.conf",
            Self::Nftables => "etc/nftables.d/99-shearwall.conf",
            Self::Systemd => "etc/systemd/system/99-shearwall.conf",
            Self::EspSdkconfig => "firmware/sdkconfig.defaults",
            Self::ZephyrPrjConf => "firmware/prj.conf",
            Self::LwipOptsH => "firmware/lwipopts.h",
            Self::MbedtlsConfigH => "firmware/mbedtls_config.h",
            Self::CHeader => "firmware/hardening_policy.h",
            Self::K8sManifest => "k8s/99-shearwall-policy.yaml",
            Self::CiliumPolicy => "k8s/99-shearwall-cilium-netpol.yaml",
            Self::Dockerfile => "container/Dockerfile.shearwall",
            Self::Terraform => "cloud/99-shearwall.tf",
            Self::RedfishJson => "hpc/redfish-hardening.json",
            Self::SlurmConf => "hpc/slurm-shearwall.conf",
            Self::IbOpensm => "hpc/opensm-partitions.conf",
            Self::CaplockToml => "suite/caplock.toml",
            Self::BulkheadToml => "suite/bulkhead-hardening.toml",
            Self::CaissonCsn => "suite/caisson-guard.csn",
            Self::Ansible => "ansible/99-shearwall-tasks.yml",
            Self::KernelCmdline => "etc/default/grub.d/99-shearwall-cmdline.cfg",
            Self::Grub => "etc/grub.d/99-shearwall.cfg",
            Self::CiWorkflow => ".github/workflows/shearwall-hardening.yml",
            Self::CompilerFlags => "build/shearwall-hardening-flags.cmake",
            Self::MacosDefaults => "macos/99-shearwall-defaults.sh",
            Self::Mount => "etc/fstab.d/99-shearwall.fstab",
            Self::Pam => "etc/security/99-shearwall-pam.conf",
            Self::Powershell => "windows/99-shearwall-hardening.ps1",
            Self::Selinux => "etc/selinux/99-shearwall-policy.conf",
            Self::Auditd => "etc/audit/rules.d/99-shearwall.rules",
            Self::MobileMdm => "mobile/99-shearwall-mdm-policy.json",
            Self::BgpDnsEmail => "infra/99-shearwall-bgp-dns-email.conf",
            Self::VaultPki => "infra/99-shearwall-vault-pki.hcl",
            Self::WasmPolicy => "wasm/99-shearwall-wasm-sandbox.toml",
            Self::DatastoreConf => "datastore/99-shearwall-datastore.conf",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_tiers_profiles_and_domains_roundtrip() {
        assert_eq!(ComputeTier::ALL.len(), 6);
        for &tier in ComputeTier::ALL {
            assert_eq!(ComputeTier::from_slug(tier.slug()).unwrap(), tier);
            assert_eq!(ComputeTier::from_slug(tier.short_code()).unwrap(), tier);
        }

        assert_eq!(HardeningProfile::ALL.len(), 4);
        for &prof in HardeningProfile::ALL {
            assert_eq!(HardeningProfile::from_slug(prof.slug()).unwrap(), prof);
        }
        assert!(HardeningProfile::L4Airgapped.includes(HardeningProfile::L1Baseline));
        assert!(!HardeningProfile::L1Baseline.includes(HardeningProfile::L3Paranoid));

        assert_eq!(ControlDomain::ALL.len(), 22);
        for &domain in ControlDomain::ALL {
            assert_eq!(ControlDomain::from_slug(domain.slug()).unwrap(), domain);
            assert!(!domain.id_prefix().is_empty());
            assert!(!domain.display_name().is_empty());
        }
    }

    #[test]
    fn blast_radius_clamps_and_classifies() {
        assert_eq!(BlastRadius::new(150).score(), 100);
        assert_eq!(BlastRadius::new(5).level(), BlastRadiusLevel::Minimal);
        assert_eq!(BlastRadius::new(25).level(), BlastRadiusLevel::Low);
        assert_eq!(BlastRadius::new(50).level(), BlastRadiusLevel::Moderate);
        assert_eq!(BlastRadius::new(75).level(), BlastRadiusLevel::High);
        assert_eq!(BlastRadius::new(95).level(), BlastRadiusLevel::Extreme);
    }

    #[test]
    fn workload_aliases_parse_cleanly() {
        let samples = [
            ("wifi_web_server", WorkloadTag::McuWifiWebServer),
            ("freertos", WorkloadTag::FreeRtos),
            ("k8s", WorkloadTag::Kubernetes),
            ("cilium", WorkloadTag::CiliumEbpf),
            ("wireguard", WorkloadTag::WireGuard),
            ("bulkhead", WorkloadTag::BulkheadEbpfAgent),
            ("caplock", WorkloadTag::CaplockL7Proxy),
            ("caisson", WorkloadTag::CaissonLangSec),
            ("ironforge", WorkloadTag::IronforgeCi),
            ("asmie", WorkloadTag::AsmieInferenceHost),
            ("infiniband", WorkloadTag::InfiniBandRdma),
            ("rocev2", WorkloadTag::RoceV2),
            ("openbmc", WorkloadTag::OpenBmcRedfish),
            ("slurm", WorkloadTag::SlurmHpc),
        ];
        for (alias, expected) in samples {
            assert_eq!(WorkloadTag::from_slug(alias).unwrap(), expected);
            assert_eq!(WorkloadTag::from_slug(expected.slug()).unwrap(), expected);
        }
    }
}
