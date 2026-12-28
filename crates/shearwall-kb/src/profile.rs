//! Built-in Silicon-to-Supercluster reference profiles (`knowledge/profiles/*.toml`)
//! and deterministic sample snapshot synthesis for demos, CLI browsing, and testing.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use shearwall_core::{
    Architecture, CollectorMetadata, ComputeTier, HardeningProfile, HardwareSecuritySignals,
    NetworkExposure, ObservedFact, ObservedValue, OsKind, ProbeMode, RedactionManifest,
    RegulationId, ResourceBudget, SafetyConstraints, SiliconRot, SystemFootprint, SystemSnapshot,
    TeeKind, WorkloadTag, SNAPSHOT_SCHEMA_VERSION,
};

use crate::error::KbError;
use crate::loader::parse_observed_value;

/// Deterministic UTC epoch (`2025-01-01T00:00:00Z`) used for reproducible demo snapshots.
pub const DEFAULT_PROFILE_SNAPSHOT_EPOCH: u64 = 1_735_689_600;

/// Typed built-in reference system profile embedded from `knowledge/profiles/*.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinProfile {
    /// Stable profile identifier (for example, `"t0_esp32s3_wifi_web"`).
    pub id: String,
    /// Human-readable title describing the reference target.
    pub title: String,
    /// Compute continuum tier (`T0..T5`).
    pub tier: ComputeTier,
    /// Default target hardening intensity profile (`L1..L4`).
    pub profile: HardeningProfile,
    /// Detailed technical description of the target workload and constraints.
    pub description: String,
    /// Operating system or RTOS family.
    pub os: OsKind,
    /// Target CPU instruction set architecture.
    pub arch: Architecture,
    /// Optional MCU silicon family (for Tier 0 targets such as `"esp32-s3"` or `"stm32u5"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcu_family: Option<String>,
    /// Optional available Flash budget in KiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash_kib: Option<u32>,
    /// Optional available SRAM budget in KiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sram_kib: Option<u32>,
    /// Optional hard real-time ISR latency ceiling in microseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_isr_latency_us: Option<u32>,
    /// Active workload tags characterizing this profile.
    #[serde(default)]
    pub workloads: BTreeSet<WorkloadTag>,
    /// Primary regulatory and standards scope emphasized by this profile.
    #[serde(default)]
    pub regulations: Vec<RegulationId>,
    /// Realistic pre-hardening observed posture facts keyed by canonical probe key.
    #[serde(default)]
    pub sample_facts: BTreeMap<String, String>,
}

impl BuiltinProfile {
    /// Constructs a realistic [`SystemFootprint`] matching this reference profile.
    #[must_use]
    pub fn to_footprint(&self) -> SystemFootprint {
        let mut footprint = SystemFootprint::new(self.tier, self.profile, self.os, self.arch);
        footprint.mcu_family = self.mcu_family.clone();
        footprint.workloads = self.workloads.clone();
        footprint.network_exposure = infer_network_exposure(self);
        footprint.resource_budget = ResourceBudget {
            flash_kib: self.flash_kib,
            sram_kib: self.sram_kib,
            max_boot_latency_ms: None,
            max_isr_latency_us: self.max_isr_latency_us,
            max_latency_overhead_pct: if self.tier == ComputeTier::T5FrontierSupercluster {
                Some(5)
            } else {
                None
            },
        };
        footprint.constraints = SafetyConstraints {
            allow_irreversible_fuses: false,
            allow_reboot: true,
            preserve_ssh_session: self.workloads.contains(&WorkloadTag::SshServer),
            preserve_rdma_p2p: self.workloads.contains(&WorkloadTag::GpudirectRdma)
                || self.workloads.contains(&WorkloadTag::InfiniBandRdma)
                || self.workloads.contains(&WorkloadTag::RoceV2),
            active_ssh_cidr: None,
            has_human_quorum_seal: false,
        };
        footprint.hardware_security = infer_hardware_signals(self);

        if let Some(mac_val) = self.sample_facts.get("mac.lsm_enforcing") {
            let lower = mac_val.to_ascii_lowercase();
            if lower.contains("apparmor") {
                footprint.active_lsms.insert(String::from("apparmor"));
            }
            if lower.contains("selinux") {
                footprint.active_lsms.insert(String::from("selinux"));
            }
        }
        if let Some(abi_str) = self
            .sample_facts
            .get("mac.landlock_abi_version")
            .or_else(|| self.sample_facts.get("ai.landlock_abi_v6_enforced"))
        {
            if let Ok(abi) = abi_str.trim().parse::<u8>() {
                footprint.landlock_abi = Some(abi);
                footprint.active_lsms.insert(String::from("landlock"));
            }
        }

        footprint
    }

    /// Fallibly synthesizes a cryptographically sealed [`SystemSnapshot`] using
    /// [`DEFAULT_PROFILE_SNAPSHOT_EPOCH`].
    pub fn try_to_sample_snapshot(&self) -> Result<SystemSnapshot, KbError> {
        self.try_to_sample_snapshot_at(DEFAULT_PROFILE_SNAPSHOT_EPOCH)
    }

    /// Fallibly synthesizes a cryptographically sealed [`SystemSnapshot`] at `captured_at_unix`.
    pub fn try_to_sample_snapshot_at(
        &self,
        captured_at_unix: u64,
    ) -> Result<SystemSnapshot, KbError> {
        let footprint = self.to_footprint();
        let source_label = format!("profile:{}", self.id);
        let mut facts = BTreeMap::new();
        for (key, raw_val) in &self.sample_facts {
            let typed_val: ObservedValue = parse_observed_value(raw_val);
            facts.insert(
                key.clone(),
                ObservedFact::new(key.clone(), source_label.clone(), typed_val),
            );
        }

        let collector = CollectorMetadata {
            collector_name: String::from("shearwall-kb"),
            collector_version: String::from(env!("CARGO_PKG_VERSION")),
            probe_mode: ProbeMode::DeclarativeProfile,
            target_label: self.id.clone(),
        };

        let snapshot = SystemSnapshot::new_sealed(
            collector,
            captured_at_unix,
            RedactionManifest::default(),
            footprint,
            facts,
            None,
        )?;
        Ok(snapshot)
    }

    /// Synthesizes a cryptographically sealed realistic [`SystemSnapshot`] from this profile
    /// for `shearwall demo`, `shearwall profiles`, and deterministic testing.
    #[must_use]
    pub fn to_sample_snapshot(&self) -> SystemSnapshot {
        self.to_sample_snapshot_at(DEFAULT_PROFILE_SNAPSHOT_EPOCH)
    }

    /// Synthesizes a cryptographically sealed realistic [`SystemSnapshot`] at an explicit UNIX
    /// epoch timestamp without panicking.
    #[must_use]
    pub fn to_sample_snapshot_at(&self, captured_at_unix: u64) -> SystemSnapshot {
        match self.try_to_sample_snapshot_at(captured_at_unix) {
            Ok(snapshot) => snapshot,
            Err(_) => {
                // Struct fields contain zero floating-point values so RFC 8785 JCS sealing
                // cannot fail; return an explicit fallback snapshot to stay strictly panic-free.
                SystemSnapshot {
                    schema_version: String::from(SNAPSHOT_SCHEMA_VERSION),
                    collector: CollectorMetadata {
                        collector_name: String::from("shearwall-kb"),
                        collector_version: String::from(env!("CARGO_PKG_VERSION")),
                        probe_mode: ProbeMode::DeclarativeProfile,
                        target_label: self.id.clone(),
                    },
                    captured_at_unix,
                    redaction: RedactionManifest::default(),
                    parent_snapshot_blake3: None,
                    footprint: self.to_footprint(),
                    facts: BTreeMap::new(),
                    blake3_digest: String::new(),
                    sha256_digest: String::new(),
                }
            }
        }
    }
}

fn infer_network_exposure(profile: &BuiltinProfile) -> NetworkExposure {
    if profile.profile == HardeningProfile::L4Airgapped {
        return NetworkExposure::Airgapped;
    }
    if profile.workloads.contains(&WorkloadTag::McuWifiWebServer)
        || profile.workloads.contains(&WorkloadTag::McuCaptivePortal)
    {
        return NetworkExposure::WifiLan;
    }
    if profile.workloads.contains(&WorkloadTag::Nginx)
        || profile.workloads.contains(&WorkloadTag::EnvoyProxy)
    {
        return NetworkExposure::InternetFacing;
    }
    NetworkExposure::InternalOnly
}

fn infer_hardware_signals(profile: &BuiltinProfile) -> HardwareSecuritySignals {
    let fact_is = |key: &str, needle: &str| -> bool {
        profile
            .sample_facts
            .get(key)
            .is_some_and(|v| v.eq_ignore_ascii_case(needle))
    };

    let tee = if profile.workloads.contains(&WorkloadTag::TrustZoneM) {
        TeeKind::TrustZoneM
    } else if fact_is("gpu.blackwell_tee_io_nvlink_enc", "true") {
        TeeKind::NvidiaBlackwellCc
    } else if fact_is("gpu.cc_mode_on_devtools_off", "true") {
        TeeKind::NvidiaHopperCc
    } else if fact_is("cc.intel_tdx_tcb_current", "true") {
        TeeKind::IntelTdx
    } else if fact_is("cc.amd_sev_snp_patched", "true") {
        TeeKind::AmdSevSnp
    } else {
        TeeKind::None
    };

    let silicon_rot = if profile.tier == ComputeTier::T0BareMetalMcu {
        if profile.workloads.contains(&WorkloadTag::TrustZoneM) {
            SiliconRot::PsaRot
        } else {
            SiliconRot::Efuse
        }
    } else if profile.sample_facts.contains_key("boot.tpm2_pcr_pin") {
        SiliconRot::Tpm2
    } else if profile
        .sample_facts
        .contains_key("hpc.spdm_silicon_rot_attested")
    {
        SiliconRot::OpenTitan
    } else {
        SiliconRot::None
    };

    HardwareSecuritySignals {
        secure_boot: fact_is("mcu.secure_boot_v2", "enabled")
            || fact_is("boot.uefi_secure_boot_pk", "enabled_verified_pk"),
        flash_encryption: fact_is("mcu.flash_encryption_mode", "release")
            || fact_is("fs.luks2_argon2id", "enabled"),
        jtag_locked: fact_is("mcu.debug_interface_lock", "permanent_locked"),
        tpm2_present: profile.sample_facts.contains_key("boot.tpm2_pcr_pin"),
        iommu_enabled: fact_is("boot.iommu_strict", "enabled")
            || fact_is("gpu.iommu_strict_and_acs", "true"),
        pcie_acs_enabled: fact_is("gpu.iommu_strict_and_acs", "true"),
        oob_bmc_present: profile.workloads.contains(&WorkloadTag::OpenBmcRedfish),
        bmc_airgapped: fact_is("hpc.bmc_oob_airgapped", "true"),
        spdm_attested: fact_is("hpc.spdm_silicon_rot_attested", "true"),
        tee,
        silicon_rot,
        mig_enabled: fact_is("gpu.mig_enabled", "true"),
        ib_pkey_enforced: fact_is("hpc.ib_pkey_default_limited", "true"),
        roce_macsec_offload: fact_is("hpc.roce_hw_encryption_active", "true"),
    }
}
