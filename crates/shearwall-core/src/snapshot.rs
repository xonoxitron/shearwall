//! Portable, privacy-redacted, cryptographically sealed system footprint and
//! observation snapshot schema (`shearwall.snapshot/v1`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::canonical::{canonical_json, DualDigest};
use crate::error::CoreError;
use crate::taxonomy::{ComputeTier, HardeningProfile, ResourceBudget, WorkloadTag};

/// Canonical schema identifier for SHEARWALL portable system snapshots.
pub const SNAPSHOT_SCHEMA_VERSION: &str = "shearwall.snapshot/v1";

/// How a [`SystemSnapshot`] was collected.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ProbeMode {
    /// Read-only introspection of a live local host.
    #[default]
    LiveHost,
    /// Read-only inspection of an offline firmware, container, IaC, or BMC directory.
    OfflineDirectory,
    /// Synthesized from a declarative TOML/JSON footprint profile.
    DeclarativeProfile,
    /// Collected remotely via a drop-in `shearwall-bridge` target script or binary.
    BridgeCollector,
}

/// Network exposure boundary of the target system.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NetworkExposure {
    /// Completely disconnected from external networks.
    Airgapped,
    /// Internal corporate, VPC, or management VLAN only.
    #[default]
    InternalOnly,
    /// Local Wi-Fi / LAN segment accessible to nearby wireless clients.
    WifiLan,
    /// Directly reachable from the public Internet.
    InternetFacing,
}

/// Target processor instruction set architecture.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    /// Xtensa LX6/LX7 (for example, ESP32-S3).
    Xtensa,
    /// 32-bit RISC-V (for example, ESP32-C6, RP2350 RISC-V).
    Riscv32,
    /// 64-bit RISC-V.
    Riscv64,
    /// Arm Cortex-M4/M7 (for example, STM32H7).
    Armv7m,
    /// Arm Cortex-M33/M55 with TrustZone-M (for example, STM32U5, nRF54, RP2350).
    Armv8m,
    /// 64-bit x86 (`amd64`).
    #[default]
    X86_64,
    /// 64-bit Arm (`arm64`).
    Aarch64,
    /// Unidentified or unspecified architecture.
    Unknown,
}

impl Architecture {
    /// Parses an architecture from common target triples or hardware labels.
    #[must_use]
    pub fn from_slug(input: &str) -> Self {
        let s = input.trim().to_ascii_lowercase();
        if s.contains("xtensa") {
            Self::Xtensa
        } else if s.contains("riscv32") || s == "rv32" {
            Self::Riscv32
        } else if s.contains("riscv64") || s == "rv64" {
            Self::Riscv64
        } else if s.contains("armv7m") || s.contains("cortex-m4") || s.contains("cortex-m7") {
            Self::Armv7m
        } else if s.contains("armv8m") || s.contains("cortex-m33") || s.contains("cortex-m55") {
            Self::Armv8m
        } else if s.contains("x86_64") || s.contains("amd64") || s == "x64" {
            Self::X86_64
        } else if s.contains("aarch64") || s.contains("arm64") {
            Self::Aarch64
        } else {
            Self::Unknown
        }
    }
}

/// Target operating system or RTOS family.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum OsKind {
    /// Bare-metal firmware without an OS or RTOS.
    BareMetal,
    /// FreeRTOS real-time operating system.
    FreeRtos,
    /// Zephyr RTOS.
    Zephyr,
    /// Linux kernel (embedded, server, container, or HPC).
    #[default]
    Linux,
    /// Apple macOS.
    MacOs,
    /// Microsoft Windows.
    Windows,
    /// FreeBSD.
    FreeBsd,
    /// Android mobile OS (AOSP / GrapheneOS).
    Android,
    /// Apple iOS / iPadOS mobile OS.
    Ios,
    /// Unidentified operating system.
    Unknown,
}

impl OsKind {
    /// Parses an operating system or RTOS family from common slug labels.
    #[must_use]
    pub fn from_slug(input: &str) -> Self {
        let s = input.trim().to_ascii_lowercase().replace('-', "_");
        match s.as_str() {
            "bare_metal" | "baremetal" | "none" => Self::BareMetal,
            "freertos" | "free_rtos" | "esp_idf" => Self::FreeRtos,
            "zephyr" | "zephyr_rtos" => Self::Zephyr,
            "linux" | "ubuntu" | "debian" | "rhel" | "alpine" | "yocto" | "openwrt" => Self::Linux,
            "macos" | "darwin" | "osx" => Self::MacOs,
            "windows" | "win32" | "win64" => Self::Windows,
            "freebsd" | "bsd" => Self::FreeBsd,
            "android" | "aosp" | "grapheneos" => Self::Android,
            "ios" | "ipados" | "iphoneos" => Self::Ios,
            _ => Self::Unknown,
        }
    }
}

/// Hardware Trusted Execution Environment / Confidential Computing capability.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TeeKind {
    /// No hardware TEE detected.
    #[default]
    None,
    /// Arm TrustZone-M secure world isolation.
    TrustZoneM,
    /// Intel Trust Domain Extensions (TDX).
    IntelTdx,
    /// AMD SEV-SNP confidential virtual machines.
    AmdSevSnp,
    /// NVIDIA Hopper Confidential Computing.
    NvidiaHopperCc,
    /// NVIDIA Blackwell Confidential Computing.
    NvidiaBlackwellCc,
}

/// Immutable silicon Root of Trust mechanism.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SiliconRot {
    /// No hardware Root of Trust detected.
    #[default]
    None,
    /// One-time-programmable eFuse / OTP keys.
    Efuse,
    /// Arm PSA-RoT hardware root of trust.
    PsaRot,
    /// Discrete or firmware TPM 2.0.
    Tpm2,
    /// OpenTitan open-source silicon RoT.
    OpenTitan,
    /// CHIPS Alliance Caliptra silicon RoT.
    Caliptra,
}

/// Strongly-typed value recorded in a snapshot fact table for deterministic offline evaluation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum ObservedValue {
    /// Boolean flag.
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// Unsigned 64-bit integer.
    Uint(u64),
    /// Canonical string value.
    Text(String),
    /// Ordered list of string entries (for example, ciphers, mount options, or LSMs).
    List(Vec<String>),
    /// 64-bit hardware or kernel capability bitmask.
    Bitmask(u64),
    /// Explicitly probed key that was absent on the target.
    Missing,
}

impl ObservedValue {
    /// Attempts to interpret this value as an `i64` for numeric comparisons.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            Self::Uint(v) => i64::try_from(*v).ok(),
            Self::Bitmask(v) => i64::try_from(*v).ok(),
            Self::Bool(b) => Some(i64::from(*b)),
            Self::Text(s) => s.trim().parse::<i64>().ok(),
            Self::List(_) | Self::Missing => None,
        }
    }

    /// Attempts to interpret this value as a `u64` bitmask.
    #[must_use]
    pub fn as_bitmask(&self) -> Option<u64> {
        match self {
            Self::Bitmask(v) | Self::Uint(v) => Some(*v),
            Self::Int(v) => u64::try_from(*v).ok(),
            Self::Text(s) => {
                let trimmed = s.trim();
                if let Some(hex_str) = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                {
                    u64::from_str_radix(hex_str, 16).ok()
                } else {
                    trimmed.parse::<u64>().ok()
                }
            }
            Self::Bool(_) | Self::List(_) | Self::Missing => None,
        }
    }

    /// Formats the value deterministically as a human-readable string.
    #[must_use]
    pub fn display_value(&self) -> String {
        match self {
            Self::Bool(b) => b.to_string(),
            Self::Int(i) => i.to_string(),
            Self::Uint(u) => u.to_string(),
            Self::Text(s) => s.clone(),
            Self::List(items) => items.join(","),
            Self::Bitmask(mask) => alloc::format!("0x{mask:x}"),
            Self::Missing => String::from("<missing>"),
        }
    }
}

impl From<bool> for ObservedValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<i64> for ObservedValue {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<u64> for ObservedValue {
    fn from(v: u64) -> Self {
        Self::Uint(v)
    }
}

impl From<&str> for ObservedValue {
    fn from(v: &str) -> Self {
        Self::Text(v.to_string())
    }
}

impl From<String> for ObservedValue {
    fn from(v: String) -> Self {
        Self::Text(v)
    }
}

impl From<Vec<String>> for ObservedValue {
    fn from(v: Vec<String>) -> Self {
        Self::List(v)
    }
}

/// Single observed posture fact captured by a live, offline, or bridge probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedFact {
    /// Canonical dot-separated fact key (for example, `"sysctl.kernel.unprivileged_bpf_disabled"`).
    pub key: String,
    /// Origin path or probe source (for example, `"/proc/sys/kernel/unprivileged_bpf_disabled"`).
    pub source: String,
    /// Typed observed value.
    pub value: ObservedValue,
    /// Optional cryptographic digest of the raw underlying artifact or file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_digest: Option<String>,
    /// Whether sensitive substrings in this fact were redacted during capture.
    #[serde(default)]
    pub redacted: bool,
}

impl ObservedFact {
    /// Constructs a new non-redacted observed fact with an automatic BLAKE3 value digest.
    #[must_use]
    pub fn new(
        key: impl Into<String>,
        source: impl Into<String>,
        value: impl Into<ObservedValue>,
    ) -> Self {
        let key_str = key.into();
        let source_str = source.into();
        let val = value.into();
        let digest = crate::canonical::blake3_hex(
            alloc::format!("{key_str}={}", val.display_value()).as_bytes(),
        );
        Self {
            key: key_str,
            source: source_str,
            value: val,
            evidence_digest: Some(digest),
            redacted: false,
        }
    }
}

/// Product, firmware, SBOM, and VEX provenance bound into snapshots and evidence bundles.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProductProvenance {
    /// Product or target system name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    /// Product or firmware release version string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_version: Option<String>,
    /// Cryptographic digest of the target firmware binary, container image, or OS image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware_digest: Option<String>,
    /// SHA-256 digest of the CycloneDX/SPDX SBOM artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbom_sha256: Option<String>,
    /// SHA-256 digest of the OpenVEX/CSAF vulnerability exploitability document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vex_sha256: Option<String>,
    /// Optional VCS tag or release identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_tag: Option<String>,
}

/// Audit manifest documenting privacy redactions applied before sealing a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionManifest {
    /// Whether privacy redaction was enabled during collection.
    pub enabled: bool,
    /// Sorted list of field names or categories redacted.
    #[serde(default)]
    pub fields_redacted: BTreeSet<String>,
    /// Total count of values redacted or pseudonymized.
    #[serde(default)]
    pub redacted_count: u32,
    /// Redaction method identifier (for example, `"blake3-pseudonym"` or `"strip"`).
    pub strategy: String,
}

impl Default for RedactionManifest {
    fn default() -> Self {
        Self {
            enabled: true,
            fields_redacted: BTreeSet::new(),
            redacted_count: 0,
            strategy: String::from("blake3-pseudonym"),
        }
    }
}

/// Hardware, boot, silicon, GPU, and BMC security posture signals.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HardwareSecuritySignals {
    /// Verified/Secure Boot status (UEFI Secure Boot, ESP32 Secure Boot v2, U-Boot FIT).
    #[serde(default)]
    pub secure_boot: bool,
    /// Non-volatile storage or flash encryption status (AES-XTS, LUKS2, FileVault, BitLocker).
    #[serde(default)]
    pub flash_encryption: bool,
    /// Hardware debug interface lockout status (JTAG/SWD/RDP2 disabled).
    #[serde(default)]
    pub jtag_locked: bool,
    /// TPM 2.0 presence and readiness.
    #[serde(default)]
    pub tpm2_present: bool,
    /// IOMMU / VT-d / AMD-Vi DMA isolation active.
    #[serde(default)]
    pub iommu_enabled: bool,
    /// PCIe Access Control Services (ACS) isolation active.
    #[serde(default)]
    pub pcie_acs_enabled: bool,
    /// Out-of-band BMC (OpenBMC, iDRAC, iLO) present.
    #[serde(default)]
    pub oob_bmc_present: bool,
    /// Out-of-band BMC isolated on an air-gapped management VLAN.
    #[serde(default)]
    pub bmc_airgapped: bool,
    /// DMTF SPDM component firmware attestation verified.
    #[serde(default)]
    pub spdm_attested: bool,
    /// Active hardware Trusted Execution Environment / Confidential Computing mode.
    #[serde(default)]
    pub tee: TeeKind,
    /// Silicon Root of Trust mechanism.
    #[serde(default)]
    pub silicon_rot: SiliconRot,
    /// GPU Multi-Instance GPU (MIG) hardware partitioning active.
    #[serde(default)]
    pub mig_enabled: bool,
    /// InfiniBand Partition Key (PKey) fabric isolation enforced.
    #[serde(default)]
    pub ib_pkey_enforced: bool,
    /// Hardware-offloaded NIC MACsec available for RoCEv2 RDMA fabrics.
    #[serde(default)]
    pub roce_macsec_offload: bool,
}

/// Operational safety constraints honored by the Conflict-DAG solver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyConstraints {
    /// Whether irreversible hardware fuses (eFuse, RDP2, permanent OTP) may be proposed as active.
    #[serde(default)]
    pub allow_irreversible_fuses: bool,
    /// Whether controls requiring a system reboot may be scheduled immediately.
    #[serde(default = "default_true")]
    pub allow_reboot: bool,
    /// Whether an active SSH administration session must be protected against lockout.
    #[serde(default = "default_true")]
    pub preserve_ssh_session: bool,
    /// Whether GPUDirect RDMA / NVLink peer-to-peer collective bandwidth must be preserved.
    #[serde(default)]
    pub preserve_rdma_p2p: bool,
    /// Redacted CIDR or session marker for the active SSH operator connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_ssh_cidr: Option<String>,
    /// Whether an out-of-band human quorum / `IntentSeal/v1` approval has been verified.
    #[serde(default)]
    pub has_human_quorum_seal: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for SafetyConstraints {
    fn default() -> Self {
        Self {
            allow_irreversible_fuses: false,
            allow_reboot: true,
            preserve_ssh_session: true,
            preserve_rdma_p2p: false,
            active_ssh_cidr: None,
            has_human_quorum_seal: false,
        }
    }
}

/// Complete typed description of a target system across Tiers 0 through 5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemFootprint {
    /// Compute continuum tier (`T0..T5`).
    pub tier: ComputeTier,
    /// Desired hardening intensity profile (`L1..L4`).
    pub profile: HardeningProfile,
    /// Operating system or RTOS family.
    pub os: OsKind,
    /// CPU instruction set architecture.
    pub arch: Architecture,
    /// Kernel version string (for example, `"6.12.10"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_version: Option<String>,
    /// Linux distribution, OS release, or RTOS distribution (for example, `"ubuntu-24.04"`, `"esp-idf-5.3"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distro_or_rtos: Option<String>,
    /// MCU silicon family when targeting Tier 0 (for example, `"esp32-s3"`, `"stm32u5"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcu_family: Option<String>,
    /// Network exposure boundary.
    #[serde(default)]
    pub network_exposure: NetworkExposure,
    /// Active or declared workload tags.
    #[serde(default)]
    pub workloads: BTreeSet<WorkloadTag>,
    /// Active Linux Security Modules (for example, `"selinux"`, `"apparmor"`, `"landlock"`, `"bpf"`).
    #[serde(default)]
    pub active_lsms: BTreeSet<String>,
    /// Supported Landlock LSM ABI version (1..=6), if detected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landlock_abi: Option<u8>,
    /// Observed CPU vulnerability mitigation states keyed by vulnerability name.
    #[serde(default)]
    pub cpu_mitigations: BTreeMap<String, String>,
    /// Observed listening TCP/UDP ports.
    #[serde(default)]
    pub listening_ports: BTreeSet<u16>,
    /// Observed active systemd service units.
    #[serde(default)]
    pub systemd_units: BTreeSet<String>,
    /// Hardware, boot, silicon RoT, GPU, and BMC security signals.
    #[serde(default)]
    pub hardware_security: HardwareSecuritySignals,
    /// Resource and real-time latency constraints.
    #[serde(default)]
    pub resource_budget: ResourceBudget,
    /// Operational safety and anti-lockout constraints.
    #[serde(default)]
    pub constraints: SafetyConstraints,
    /// Product, firmware, SBOM, and VEX provenance digests.
    #[serde(default)]
    pub provenance: ProductProvenance,
    /// Optional user-defined classification tags.
    #[serde(default)]
    pub custom_tags: BTreeSet<String>,
}

impl SystemFootprint {
    /// Creates a minimal footprint for a specific tier, profile, OS, and architecture.
    #[must_use]
    pub fn new(
        tier: ComputeTier,
        profile: HardeningProfile,
        os: OsKind,
        arch: Architecture,
    ) -> Self {
        Self {
            tier,
            profile,
            os,
            arch,
            kernel_version: None,
            distro_or_rtos: None,
            mcu_family: None,
            network_exposure: NetworkExposure::InternalOnly,
            workloads: BTreeSet::new(),
            active_lsms: BTreeSet::new(),
            landlock_abi: None,
            cpu_mitigations: BTreeMap::new(),
            listening_ports: BTreeSet::new(),
            systemd_units: BTreeSet::new(),
            hardware_security: HardwareSecuritySignals::default(),
            resource_budget: ResourceBudget::default(),
            constraints: SafetyConstraints::default(),
            provenance: ProductProvenance::default(),
            custom_tags: BTreeSet::new(),
        }
    }

    /// Returns `true` if `tag` is present in the detected/declared workloads.
    #[must_use]
    pub fn has_workload(&self, tag: WorkloadTag) -> bool {
        self.workloads.contains(&tag)
    }

    /// Returns `true` if any tag in `tags` is present in the detected/declared workloads.
    #[must_use]
    pub fn has_any_workload(&self, tags: &[WorkloadTag]) -> bool {
        tags.iter().any(|t| self.workloads.contains(t))
    }

    /// Returns `true` if `lsm` is active (case-insensitive comparison).
    #[must_use]
    pub fn has_lsm(&self, lsm: &str) -> bool {
        let needle = lsm.to_ascii_lowercase();
        self.active_lsms
            .iter()
            .any(|entry| entry.to_ascii_lowercase() == needle)
    }
}

/// Collector metadata stored inside every [`SystemSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorMetadata {
    /// Collector engine name (for example, `"shearwall-probe"` or `"shearwall-bridge"`).
    pub collector_name: String,
    /// Collector version string.
    pub collector_version: String,
    /// Collection mode used to gather facts.
    pub probe_mode: ProbeMode,
    /// Redacted or anonymized target identifier.
    pub target_label: String,
}

impl Default for CollectorMetadata {
    fn default() -> Self {
        Self {
            collector_name: String::from("shearwall-core"),
            collector_version: String::from("0.1.0"),
            probe_mode: ProbeMode::DeclarativeProfile,
            target_label: String::from("redacted-target"),
        }
    }
}

/// Canonical unsigned projection of [`SystemSnapshot`] hashed during sealing and verification.
#[derive(Serialize)]
struct SnapshotSealPayload<'a> {
    schema_version: &'a str,
    collector: &'a CollectorMetadata,
    captured_at_unix: u64,
    redaction: &'a RedactionManifest,
    parent_snapshot_blake3: &'a Option<String>,
    footprint: &'a SystemFootprint,
    facts: &'a BTreeMap<String, ObservedFact>,
}

/// Cryptographically sealed, portable, privacy-redacted system snapshot (`shearwall.snapshot/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemSnapshot {
    /// Schema identifier (`"shearwall.snapshot/v1"`).
    pub schema_version: String,
    /// Metadata identifying the collector and probe mode.
    pub collector: CollectorMetadata,
    /// Deterministic UTC capture timestamp in UNIX epoch seconds.
    pub captured_at_unix: u64,
    /// Privacy redaction manifest.
    pub redaction: RedactionManifest,
    /// Optional BLAKE3 digest of the prior snapshot forming a posture history chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_snapshot_blake3: Option<String>,
    /// Detected or declared system footprint.
    pub footprint: SystemFootprint,
    /// Deterministic sorted map of observed posture facts keyed by canonical fact key.
    #[serde(default)]
    pub facts: BTreeMap<String, ObservedFact>,
    /// Canonical RFC 8785 JCS `BLAKE3` hex digest over the unsigned snapshot payload.
    pub blake3_digest: String,
    /// Canonical RFC 8785 JCS `SHA-256` hex digest over the unsigned snapshot payload.
    pub sha256_digest: String,
}

impl SystemSnapshot {
    /// Constructs an unsealed snapshot and immediately seals its `BLAKE3` and `SHA-256` digests.
    pub fn new_sealed(
        collector: CollectorMetadata,
        captured_at_unix: u64,
        redaction: RedactionManifest,
        footprint: SystemFootprint,
        facts: BTreeMap<String, ObservedFact>,
        parent_snapshot_blake3: Option<String>,
    ) -> Result<Self, CoreError> {
        let mut snap = Self {
            schema_version: String::from(SNAPSHOT_SCHEMA_VERSION),
            collector,
            captured_at_unix,
            redaction,
            parent_snapshot_blake3,
            footprint,
            facts,
            blake3_digest: String::new(),
            sha256_digest: String::new(),
        };
        snap.seal()?;
        Ok(snap)
    }

    /// Inserts or replaces an observed fact by its canonical key.
    pub fn insert_fact(&mut self, fact: ObservedFact) {
        self.facts.insert(fact.key.clone(), fact);
    }

    /// Computes canonical RFC 8785 JSON digests over the unsigned payload without mutating `self`.
    pub fn compute_payload_digest(&self) -> Result<DualDigest, CoreError> {
        let payload = SnapshotSealPayload {
            schema_version: &self.schema_version,
            collector: &self.collector,
            captured_at_unix: self.captured_at_unix,
            redaction: &self.redaction,
            parent_snapshot_blake3: &self.parent_snapshot_blake3,
            footprint: &self.footprint,
            facts: &self.facts,
        };
        DualDigest::of_canonical_json(&payload)
    }

    /// Recomputes and stores both `blake3_digest` and `sha256_digest`.
    pub fn seal(&mut self) -> Result<DualDigest, CoreError> {
        let digest = self.compute_payload_digest()?;
        self.blake3_digest = digest.blake3.clone();
        self.sha256_digest = digest.sha256.clone();
        Ok(digest)
    }

    /// Verifies schema version and recomputes both `BLAKE3` and `SHA-256` digests.
    pub fn verify_integrity(&self) -> Result<DualDigest, CoreError> {
        if self.schema_version != SNAPSHOT_SCHEMA_VERSION {
            return Err(CoreError::InvalidSchemaVersion {
                expected: String::from(SNAPSHOT_SCHEMA_VERSION),
                actual: self.schema_version.clone(),
            });
        }
        let computed = self.compute_payload_digest()?;
        if computed.blake3 != self.blake3_digest {
            return Err(CoreError::SnapshotIntegrityMismatch {
                algorithm: "blake3",
                expected: self.blake3_digest.clone(),
                actual: computed.blake3,
            });
        }
        if computed.sha256 != self.sha256_digest {
            return Err(CoreError::SnapshotIntegrityMismatch {
                algorithm: "sha256",
                expected: self.sha256_digest.clone(),
                actual: computed.sha256,
            });
        }
        Ok(computed)
    }

    /// Serializes the full snapshot into canonical RFC 8785 JCS JSON.
    pub fn to_canonical_json(&self) -> Result<String, CoreError> {
        canonical_json(self)
    }
}
