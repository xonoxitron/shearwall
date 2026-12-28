//! Complete global regulatory, legal, and technical compliance crosswalk model
//! spanning 55 international regulations, standards, and defensive taxonomies.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::taxonomy::ComputeTier;

/// Canonical identifier for global statutory regulations, regional mandates,
/// and technical hardening standards mapped by SHEARWALL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RegulationId {
    // European Union & European National Standards
    /// EU Cyber Resilience Act (Regulation (EU) 2024/2847).
    EuCra,
    /// EN 18031-1/2/3 Radio Equipment Directive cybersecurity harmonized standards.
    En18031,
    /// EU NIS2 Directive (Directive (EU) 2022/2555).
    Nis2,
    /// EU Digital Operational Resilience Act (Regulation (EU) 2022/2554).
    Dora,
    /// EU General Data Protection Regulation (Regulation (EU) 2016/679, Art. 25 & 32).
    Gdpr,
    /// EU Artificial Intelligence Act (Regulation (EU) 2024/1689, Art. 15 & GPAI).
    EuAiAct,
    /// France ANSSI BP-028 GNU/Linux hardening and SecNumCloud recommendations.
    AnssiBp028,
    /// Germany BSI IT-Grundschutz modular security compendium.
    BsiGrundschutz,
    /// Germany BSI Cloud Computing Compliance Criteria Catalogue (C5).
    BsiC5,
    /// ETSI EN 303 645 cybersecurity baseline for consumer Internet of Things.
    EtsiEn303645,

    // Global Management & NIST Standards
    /// ISO/IEC 27001:2022 Information Security Management System Annex A.
    Iso27001,
    /// ISO/IEC 27002:2022 Information security controls reference guide.
    Iso27002,
    /// AICPA SOC 2 Trust Services Criteria (CC6, CC7, CC8).
    Soc2,
    /// NIST Cybersecurity Framework 2.0.
    NistCsf2,
    /// NIST SP 800-53 Rev 5 Security and Privacy Controls.
    Nist80053,
    /// NIST SP 800-171 Rev 3 Protecting Controlled Unclassified Information.
    Nist800171,
    /// NIST SP 800-190 Application Container Security Guide.
    Nist800190,
    /// NIST SP 800-207 Zero Trust Architecture.
    Nist800207,
    /// NIST IR 8259 Foundational Cybersecurity Activities for IoT Device Manufacturers.
    NistIr8259,
    /// NIST IR 8425 Profile of the IoT Core Baseline for Consumer IoT Products.
    NistIr8425,
    /// NIST AI Risk Management Framework (AI RMF 1.0).
    NistAiRmf,

    // Industry Benchmarks, US Federal & Sectoral Mandates
    /// CIS Critical Security Controls v8.1.
    CisControlsV8,
    /// CIS Benchmarks (OS, container, Kubernetes, cloud, database baselines).
    CisBenchmarks,
    /// DoD DISA Security Technical Implementation Guides (STIG).
    DisaStig,
    /// US FedRAMP Rev 5 cloud security authorization baseline.
    FedRamp,
    /// US DoD Cybersecurity Maturity Model Certification (CMMC 2.0).
    Cmmc2,
    /// Payment Card Industry Data Security Standard v4.0.1.
    PciDss4,
    /// US HIPAA Security Rule (45 CFR Part 164 Subpart C).
    Hipaa,
    /// Sarbanes-Oxley IT General Controls (SOX ITGC).
    SoxItgc,
    /// New York DFS 23 NYCRR Part 500 Cybersecurity Regulation.
    Nydfs500,
    /// North American Electric Reliability Corporation Critical Infrastructure Protection.
    NercCip,
    /// NSA/CISA Kubernetes, Zero Trust, and Infrastructure Hardening Guidance.
    NsaCisa,
    /// Cloud Security Alliance Cloud Controls Matrix v4.
    CsaCcm4,

    // OWASP Application, IoT, LLM & Agentic Security
    /// OWASP Application Security Verification Standard (ASVS).
    OwaspAsvs,
    /// OWASP IoT Security Verification Standard / Top 10.
    OwaspIot,
    /// OWASP Top 10 for Large Language Model Applications.
    OwaspLlm,
    /// OWASP Top 10 for Agentic Applications.
    OwaspAgentic,

    // Industrial, Automotive & Silicon Hardware Assurance
    /// IEC 62443-4-2 Industrial Automation and Control Systems component requirements.
    Iec62443,
    /// ISO/SAE 21434 Road Vehicles Cybersecurity Engineering.
    Iso21434,
    /// Arm PSA Certified Hardware Root of Trust assurance levels (L1-L4).
    PsaCertified,
    /// DMTF SPDM & Confidential Computing Consortium hardware attestation baselines.
    SpdmCcc,

    // Sovereign Regional Frameworks (UK, APAC, LATAM)
    /// Australian Signals Directorate (ASD) Essential Eight & ISM.
    AsdEssential8,
    /// UK NCSC Cyber Assessment Framework (CAF) & Cyber Essentials.
    UkNcscCaf,
    /// UK Product Security and Telecommunications Infrastructure (PSTI) Act.
    UkPsti,
    /// Monetary Authority of Singapore Technology Risk Management (MAS TRM) Guidelines.
    MasTrm,
    /// Japan NISC Cybersecurity Guidelines and Critical Infrastructure Standards.
    JapanNisc,
    /// India CERT-In Cybersecurity Directions (2022).
    IndiaCertIn,
    /// Brazil Lei Geral de Protecao de Dados (LGPD Art. 46).
    BrazilLgpd,

    // Frontier AI, Kernel, Supply-Chain & Threat Taxonomies
    /// RAND Securing AI Model Weights Security Levels (SL1-SL5).
    RandSl,
    /// Linux Kernel Self Protection Project (KSPP) recommendations.
    Kspp,
    /// OpenSSF Compiler & Supply-Chain Hardening Guides.
    OpenSsf,
    /// Supply-chain Levels for Software Artifacts (SLSA).
    Slsa,
    /// MITRE ATT&CK adversary tactics and techniques.
    MitreAttack,
    /// MITRE D3FEND defensive countermeasures knowledge graph.
    MitreD3fend,
    /// CISA Known Exploited Vulnerabilities (KEV) remediation prioritization.
    CisaKev,
}

/// Descriptive metadata for a [`RegulationId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegulationMetadata {
    /// Canonical regulation identifier.
    pub id: RegulationId,
    /// Canonical kebab-case CLI slug.
    pub slug: &'static str,
    /// Official full name.
    pub full_name: &'static str,
    /// Jurisdiction or issuing category.
    pub jurisdiction: &'static str,
    /// Compute tiers where this regulation normally applies.
    pub applicable_tiers: &'static [ComputeTier],
    /// Whether this entry is a legally binding statutory regulation (`true`) or technical standard (`false`).
    pub statutory: bool,
}

const TIERS_ALL: &[ComputeTier] = ComputeTier::ALL;
const TIERS_T0_T1: &[ComputeTier] = &[ComputeTier::T0BareMetalMcu, ComputeTier::T1EmbeddedLinux];
const TIERS_T0_T3: &[ComputeTier] = &[
    ComputeTier::T0BareMetalMcu,
    ComputeTier::T1EmbeddedLinux,
    ComputeTier::T2WorkstationServer,
    ComputeTier::T3ContainerK8sCloud,
];
const TIERS_T0_T4: &[ComputeTier] = &[
    ComputeTier::T0BareMetalMcu,
    ComputeTier::T1EmbeddedLinux,
    ComputeTier::T2WorkstationServer,
    ComputeTier::T3ContainerK8sCloud,
    ComputeTier::T4AiAgentMcpHost,
];
const TIERS_T1_T5: &[ComputeTier] = &[
    ComputeTier::T1EmbeddedLinux,
    ComputeTier::T2WorkstationServer,
    ComputeTier::T3ContainerK8sCloud,
    ComputeTier::T4AiAgentMcpHost,
    ComputeTier::T5FrontierSupercluster,
];
const TIERS_T2_T5: &[ComputeTier] = &[
    ComputeTier::T2WorkstationServer,
    ComputeTier::T3ContainerK8sCloud,
    ComputeTier::T4AiAgentMcpHost,
    ComputeTier::T5FrontierSupercluster,
];
const TIERS_T3_T5: &[ComputeTier] = &[
    ComputeTier::T3ContainerK8sCloud,
    ComputeTier::T4AiAgentMcpHost,
    ComputeTier::T5FrontierSupercluster,
];
const TIERS_T4_T5: &[ComputeTier] = &[
    ComputeTier::T4AiAgentMcpHost,
    ComputeTier::T5FrontierSupercluster,
];
const TIERS_T0_T1_T5: &[ComputeTier] = &[
    ComputeTier::T0BareMetalMcu,
    ComputeTier::T1EmbeddedLinux,
    ComputeTier::T5FrontierSupercluster,
];

impl RegulationId {
    /// Complete ordered list of all 55 supported global regulations and standards.
    pub const ALL: &'static [Self] = &[
        Self::EuCra,
        Self::En18031,
        Self::Nis2,
        Self::Dora,
        Self::Gdpr,
        Self::EuAiAct,
        Self::AnssiBp028,
        Self::BsiGrundschutz,
        Self::BsiC5,
        Self::EtsiEn303645,
        Self::Iso27001,
        Self::Iso27002,
        Self::Soc2,
        Self::NistCsf2,
        Self::Nist80053,
        Self::Nist800171,
        Self::Nist800190,
        Self::Nist800207,
        Self::NistIr8259,
        Self::NistIr8425,
        Self::NistAiRmf,
        Self::CisControlsV8,
        Self::CisBenchmarks,
        Self::DisaStig,
        Self::FedRamp,
        Self::Cmmc2,
        Self::PciDss4,
        Self::Hipaa,
        Self::SoxItgc,
        Self::Nydfs500,
        Self::NercCip,
        Self::NsaCisa,
        Self::CsaCcm4,
        Self::OwaspAsvs,
        Self::OwaspIot,
        Self::OwaspLlm,
        Self::OwaspAgentic,
        Self::Iec62443,
        Self::Iso21434,
        Self::PsaCertified,
        Self::SpdmCcc,
        Self::AsdEssential8,
        Self::UkNcscCaf,
        Self::UkPsti,
        Self::MasTrm,
        Self::JapanNisc,
        Self::IndiaCertIn,
        Self::BrazilLgpd,
        Self::RandSl,
        Self::Kspp,
        Self::OpenSsf,
        Self::Slsa,
        Self::MitreAttack,
        Self::MitreD3fend,
        Self::CisaKev,
    ];

    /// Canonical kebab-case CLI slug for this regulation.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        self.metadata().slug
    }

    /// Applicable compute tiers for this regulation.
    #[must_use]
    pub const fn applicable_tiers(self) -> &'static [ComputeTier] {
        self.metadata().applicable_tiers
    }

    /// Returns static descriptive metadata for this regulation.
    #[must_use]
    pub const fn metadata(self) -> RegulationMetadata {
        match self {
            Self::EuCra => RegulationMetadata {
                id: self,
                slug: "eu-cra",
                full_name: "EU Cyber Resilience Act (Regulation (EU) 2024/2847)",
                jurisdiction: "European Union",
                applicable_tiers: TIERS_ALL,
                statutory: true,
            },
            Self::En18031 => RegulationMetadata {
                id: self,
                slug: "en-18031",
                full_name: "EN 18031-1/2/3 RED Cybersecurity Harmonized Standards",
                jurisdiction: "European Union",
                applicable_tiers: TIERS_T0_T1,
                statutory: true,
            },
            Self::Nis2 => RegulationMetadata {
                id: self,
                slug: "nis2",
                full_name: "EU NIS2 Directive (Directive (EU) 2022/2555)",
                jurisdiction: "European Union",
                applicable_tiers: TIERS_T1_T5,
                statutory: true,
            },
            Self::Dora => RegulationMetadata {
                id: self,
                slug: "dora",
                full_name: "EU Digital Operational Resilience Act (Regulation (EU) 2022/2554)",
                jurisdiction: "European Union",
                applicable_tiers: TIERS_T2_T5,
                statutory: true,
            },
            Self::Gdpr => RegulationMetadata {
                id: self,
                slug: "gdpr",
                full_name: "EU GDPR (Regulation (EU) 2016/679, Art. 25 & 32)",
                jurisdiction: "European Union",
                applicable_tiers: TIERS_ALL,
                statutory: true,
            },
            Self::EuAiAct => RegulationMetadata {
                id: self,
                slug: "eu-ai-act",
                full_name: "EU AI Act (Regulation (EU) 2024/1689, Art. 15 & GPAI)",
                jurisdiction: "European Union",
                applicable_tiers: TIERS_T4_T5,
                statutory: true,
            },
            Self::AnssiBp028 => RegulationMetadata {
                id: self,
                slug: "anssi-bp028",
                full_name: "ANSSI BP-028 GNU/Linux & SecNumCloud Recommendations",
                jurisdiction: "France / EU",
                applicable_tiers: TIERS_T1_T5,
                statutory: false,
            },
            Self::BsiGrundschutz => RegulationMetadata {
                id: self,
                slug: "bsi-grundschutz",
                full_name: "BSI IT-Grundschutz & TR-02102 Compendium",
                jurisdiction: "Germany / EU",
                applicable_tiers: TIERS_T1_T5,
                statutory: false,
            },
            Self::BsiC5 => RegulationMetadata {
                id: self,
                slug: "bsi-c5",
                full_name: "BSI Cloud Computing Compliance Criteria Catalogue (C5)",
                jurisdiction: "Germany / EU",
                applicable_tiers: TIERS_T3_T5,
                statutory: false,
            },
            Self::EtsiEn303645 => RegulationMetadata {
                id: self,
                slug: "etsi-en-303-645",
                full_name: "ETSI EN 303 645 Cyber Security for Consumer IoT",
                jurisdiction: "Europe / Global IoT",
                applicable_tiers: TIERS_T0_T1,
                statutory: false,
            },
            Self::Iso27001 => RegulationMetadata {
                id: self,
                slug: "iso27001",
                full_name: "ISO/IEC 27001:2022 Annex A",
                jurisdiction: "Global",
                applicable_tiers: TIERS_ALL,
                statutory: false,
            },
            Self::Iso27002 => RegulationMetadata {
                id: self,
                slug: "iso27002",
                full_name: "ISO/IEC 27002:2022 Information Security Controls",
                jurisdiction: "Global",
                applicable_tiers: TIERS_ALL,
                statutory: false,
            },
            Self::Soc2 => RegulationMetadata {
                id: self,
                slug: "soc2",
                full_name: "AICPA SOC 2 Trust Services Criteria",
                jurisdiction: "Global",
                applicable_tiers: TIERS_T2_T5,
                statutory: false,
            },
            Self::NistCsf2 => RegulationMetadata {
                id: self,
                slug: "nist-csf-2",
                full_name: "NIST Cybersecurity Framework 2.0",
                jurisdiction: "Global / US",
                applicable_tiers: TIERS_ALL,
                statutory: false,
            },
            Self::Nist80053 => RegulationMetadata {
                id: self,
                slug: "nist-800-53",
                full_name: "NIST SP 800-53 Rev 5",
                jurisdiction: "US Federal / Global",
                applicable_tiers: TIERS_T1_T5,
                statutory: false,
            },
            Self::Nist800171 => RegulationMetadata {
                id: self,
                slug: "nist-800-171",
                full_name: "NIST SP 800-171 Rev 3 (CUI Protection)",
                jurisdiction: "US Federal / DIB",
                applicable_tiers: TIERS_T2_T5,
                statutory: false,
            },
            Self::Nist800190 => RegulationMetadata {
                id: self,
                slug: "nist-800-190",
                full_name: "NIST SP 800-190 Application Container Security Guide",
                jurisdiction: "US / Global",
                applicable_tiers: TIERS_T3_T5,
                statutory: false,
            },
            Self::Nist800207 => RegulationMetadata {
                id: self,
                slug: "nist-800-207",
                full_name: "NIST SP 800-207 Zero Trust Architecture",
                jurisdiction: "US / Global",
                applicable_tiers: TIERS_T2_T5,
                statutory: false,
            },
            Self::NistIr8259 => RegulationMetadata {
                id: self,
                slug: "nist-ir-8259",
                full_name: "NIST IR 8259 IoT Device Cybersecurity Capability Core Baseline",
                jurisdiction: "US / Global IoT",
                applicable_tiers: TIERS_T0_T1,
                statutory: false,
            },
            Self::NistIr8425 => RegulationMetadata {
                id: self,
                slug: "nist-ir-8425",
                full_name: "NIST IR 8425 Profile of the IoT Core Baseline",
                jurisdiction: "US / Global IoT",
                applicable_tiers: TIERS_T0_T1,
                statutory: false,
            },
            Self::NistAiRmf => RegulationMetadata {
                id: self,
                slug: "nist-ai-rmf",
                full_name: "NIST AI Risk Management Framework (AI RMF 1.0)",
                jurisdiction: "US / Global AI",
                applicable_tiers: TIERS_T4_T5,
                statutory: false,
            },
            Self::CisControlsV8 => RegulationMetadata {
                id: self,
                slug: "cis-controls-v8",
                full_name: "CIS Critical Security Controls v8.1",
                jurisdiction: "Global",
                applicable_tiers: TIERS_T1_T5,
                statutory: false,
            },
            Self::CisBenchmarks => RegulationMetadata {
                id: self,
                slug: "cis-benchmarks",
                full_name: "CIS Benchmarks (OS, Container, Kubernetes & Cloud)",
                jurisdiction: "Global",
                applicable_tiers: TIERS_T1_T5,
                statutory: false,
            },
            Self::DisaStig => RegulationMetadata {
                id: self,
                slug: "disa-stig",
                full_name: "DoD DISA Security Technical Implementation Guides",
                jurisdiction: "US DoD",
                applicable_tiers: TIERS_T2_T5,
                statutory: false,
            },
            Self::FedRamp => RegulationMetadata {
                id: self,
                slug: "fedramp",
                full_name: "FedRAMP Rev 5 High Baseline",
                jurisdiction: "US Federal",
                applicable_tiers: TIERS_T2_T5,
                statutory: true,
            },
            Self::Cmmc2 => RegulationMetadata {
                id: self,
                slug: "cmmc-2",
                full_name: "CMMC 2.0 (32 CFR Part 170)",
                jurisdiction: "US Defense Industrial Base",
                applicable_tiers: TIERS_T2_T5,
                statutory: true,
            },
            Self::PciDss4 => RegulationMetadata {
                id: self,
                slug: "pci-dss-4",
                full_name: "PCI-DSS v4.0.1",
                jurisdiction: "Global Payments",
                applicable_tiers: TIERS_T1_T5,
                statutory: false,
            },
            Self::Hipaa => RegulationMetadata {
                id: self,
                slug: "hipaa",
                full_name: "HIPAA Security Rule (45 CFR Part 164)",
                jurisdiction: "US Healthcare",
                applicable_tiers: TIERS_T2_T5,
                statutory: true,
            },
            Self::SoxItgc => RegulationMetadata {
                id: self,
                slug: "sox-itgc",
                full_name: "Sarbanes-Oxley Act IT General Controls (SOX ITGC)",
                jurisdiction: "US Financial",
                applicable_tiers: TIERS_T2_T5,
                statutory: true,
            },
            Self::Nydfs500 => RegulationMetadata {
                id: self,
                slug: "nydfs-500",
                full_name: "NYDFS 23 NYCRR Part 500",
                jurisdiction: "US Financial (NY)",
                applicable_tiers: TIERS_T2_T5,
                statutory: true,
            },
            Self::NercCip => RegulationMetadata {
                id: self,
                slug: "nerc-cip",
                full_name: "NERC CIP Critical Infrastructure Protection",
                jurisdiction: "North America Electric Grid",
                applicable_tiers: TIERS_T1_T5,
                statutory: true,
            },
            Self::NsaCisa => RegulationMetadata {
                id: self,
                slug: "nsa-cisa",
                full_name: "NSA/CISA Kubernetes & Zero Trust Hardening Guidance",
                jurisdiction: "US Federal",
                applicable_tiers: TIERS_T2_T5,
                statutory: false,
            },
            Self::CsaCcm4 => RegulationMetadata {
                id: self,
                slug: "csa-ccm-4",
                full_name: "CSA Cloud Controls Matrix v4",
                jurisdiction: "Global Cloud",
                applicable_tiers: TIERS_T3_T5,
                statutory: false,
            },
            Self::OwaspAsvs => RegulationMetadata {
                id: self,
                slug: "owasp-asvs",
                full_name: "OWASP Application Security Verification Standard",
                jurisdiction: "Global AppSec",
                applicable_tiers: TIERS_T0_T4,
                statutory: false,
            },
            Self::OwaspIot => RegulationMetadata {
                id: self,
                slug: "owasp-iot",
                full_name: "OWASP IoT Security Verification Standard",
                jurisdiction: "Global IoT",
                applicable_tiers: TIERS_T0_T1,
                statutory: false,
            },
            Self::OwaspLlm => RegulationMetadata {
                id: self,
                slug: "owasp-llm",
                full_name: "OWASP Top 10 for LLM Applications",
                jurisdiction: "Global AI",
                applicable_tiers: TIERS_T4_T5,
                statutory: false,
            },
            Self::OwaspAgentic => RegulationMetadata {
                id: self,
                slug: "owasp-agentic",
                full_name: "OWASP Top 10 for Agentic Applications",
                jurisdiction: "Global AI",
                applicable_tiers: TIERS_T4_T5,
                statutory: false,
            },
            Self::Iec62443 => RegulationMetadata {
                id: self,
                slug: "iec-62443",
                full_name: "IEC 62443-4-2 Industrial Component Security (SL1-SL4)",
                jurisdiction: "Global Industrial OT",
                applicable_tiers: TIERS_T0_T3,
                statutory: false,
            },
            Self::Iso21434 => RegulationMetadata {
                id: self,
                slug: "iso-21434",
                full_name: "ISO/SAE 21434 Automotive Cybersecurity Engineering",
                jurisdiction: "Global Automotive",
                applicable_tiers: TIERS_T0_T1,
                statutory: false,
            },
            Self::PsaCertified => RegulationMetadata {
                id: self,
                slug: "psa-certified",
                full_name: "Arm PSA Certified Hardware Root of Trust (L1-L4)",
                jurisdiction: "Global Silicon / IoT",
                applicable_tiers: TIERS_T0_T1,
                statutory: false,
            },
            Self::SpdmCcc => RegulationMetadata {
                id: self,
                slug: "spdm-ccc",
                full_name: "DMTF SPDM & Confidential Computing Consortium Baselines",
                jurisdiction: "Global Silicon / Cloud",
                applicable_tiers: TIERS_T0_T1_T5,
                statutory: false,
            },
            Self::AsdEssential8 => RegulationMetadata {
                id: self,
                slug: "asd-essential-8",
                full_name: "ASD Essential Eight & Australian ISM",
                jurisdiction: "Australia",
                applicable_tiers: TIERS_T2_T5,
                statutory: false,
            },
            Self::UkNcscCaf => RegulationMetadata {
                id: self,
                slug: "uk-ncsc-caf",
                full_name: "UK NCSC Cyber Assessment Framework & Cyber Essentials",
                jurisdiction: "United Kingdom",
                applicable_tiers: TIERS_T1_T5,
                statutory: false,
            },
            Self::UkPsti => RegulationMetadata {
                id: self,
                slug: "uk-psti",
                full_name: "UK Product Security and Telecommunications Infrastructure Act",
                jurisdiction: "United Kingdom",
                applicable_tiers: TIERS_T0_T1,
                statutory: true,
            },
            Self::MasTrm => RegulationMetadata {
                id: self,
                slug: "mas-trm",
                full_name: "MAS Technology Risk Management Guidelines",
                jurisdiction: "Singapore",
                applicable_tiers: TIERS_T2_T5,
                statutory: true,
            },
            Self::JapanNisc => RegulationMetadata {
                id: self,
                slug: "japan-nisc",
                full_name: "Japan NISC Critical Infrastructure Cybersecurity Guidelines",
                jurisdiction: "Japan",
                applicable_tiers: TIERS_T1_T5,
                statutory: false,
            },
            Self::IndiaCertIn => RegulationMetadata {
                id: self,
                slug: "india-cert-in",
                full_name: "India CERT-In Cybersecurity Directions",
                jurisdiction: "India",
                applicable_tiers: TIERS_T1_T5,
                statutory: true,
            },
            Self::BrazilLgpd => RegulationMetadata {
                id: self,
                slug: "brazil-lgpd",
                full_name: "Brazil LGPD (Law No. 13.709/2018, Art. 46)",
                jurisdiction: "Brazil",
                applicable_tiers: TIERS_ALL,
                statutory: true,
            },
            Self::RandSl => RegulationMetadata {
                id: self,
                slug: "rand-sl",
                full_name: "RAND Securing AI Model Weights (SL1-SL5)",
                jurisdiction: "Global Frontier AI",
                applicable_tiers: TIERS_T4_T5,
                statutory: false,
            },
            Self::Kspp => RegulationMetadata {
                id: self,
                slug: "kspp",
                full_name: "Linux Kernel Self Protection Project (KSPP)",
                jurisdiction: "Linux Kernel",
                applicable_tiers: TIERS_T1_T5,
                statutory: false,
            },
            Self::OpenSsf => RegulationMetadata {
                id: self,
                slug: "openssf",
                full_name: "OpenSSF Compiler & Supply-Chain Hardening Guides",
                jurisdiction: "Global Open Source",
                applicable_tiers: TIERS_ALL,
                statutory: false,
            },
            Self::Slsa => RegulationMetadata {
                id: self,
                slug: "slsa",
                full_name: "Supply-chain Levels for Software Artifacts (SLSA)",
                jurisdiction: "Global Supply Chain",
                applicable_tiers: TIERS_ALL,
                statutory: false,
            },
            Self::MitreAttack => RegulationMetadata {
                id: self,
                slug: "mitre-attack",
                full_name: "MITRE ATT&CK Adversary Tactics & Techniques",
                jurisdiction: "Global Threat Intel",
                applicable_tiers: TIERS_ALL,
                statutory: false,
            },
            Self::MitreD3fend => RegulationMetadata {
                id: self,
                slug: "mitre-d3fend",
                full_name: "MITRE D3FEND Defensive Countermeasures Matrix",
                jurisdiction: "Global Defense",
                applicable_tiers: TIERS_ALL,
                statutory: false,
            },
            Self::CisaKev => RegulationMetadata {
                id: self,
                slug: "cisa-kev",
                full_name: "CISA Known Exploited Vulnerabilities Catalog",
                jurisdiction: "US / Global Active Threat",
                applicable_tiers: TIERS_ALL,
                statutory: false,
            },
        }
    }

    /// Parses a single canonical regulation slug or direct alias.
    pub fn from_slug(input: &str) -> Result<Self, CoreError> {
        let normalized = input.trim().to_ascii_lowercase().replace('_', "-");
        match normalized.as_str() {
            "eu-cra" | "cra" => Ok(Self::EuCra),
            "en-18031" | "en18031" => Ok(Self::En18031),
            "nis2" | "eu-nis2" => Ok(Self::Nis2),
            "dora" | "eu-dora" => Ok(Self::Dora),
            "gdpr" | "eu-gdpr" => Ok(Self::Gdpr),
            "eu-ai-act" | "ai-act" => Ok(Self::EuAiAct),
            "anssi-bp028" | "anssi" | "anssi-bp-028" => Ok(Self::AnssiBp028),
            "bsi-grundschutz" | "bsi-tr-02102" => Ok(Self::BsiGrundschutz),
            "bsi-c5" | "c5" => Ok(Self::BsiC5),
            "etsi-en-303-645" | "etsi-303-645" | "en-303-645" => Ok(Self::EtsiEn303645),
            "iso27001" | "iso-27001" => Ok(Self::Iso27001),
            "iso27002" | "iso-27002" => Ok(Self::Iso27002),
            "soc2" | "soc-2" => Ok(Self::Soc2),
            "nist-csf-2" | "nist-csf" | "csf" => Ok(Self::NistCsf2),
            "nist-800-53" | "800-53" | "sp-800-53" => Ok(Self::Nist80053),
            "nist-800-171" | "800-171" | "sp-800-171" => Ok(Self::Nist800171),
            "nist-800-190" | "800-190" | "sp-800-190" => Ok(Self::Nist800190),
            "nist-800-207" | "800-207" | "sp-800-207" => Ok(Self::Nist800207),
            "nist-ir-8259" | "ir-8259" | "8259" => Ok(Self::NistIr8259),
            "nist-ir-8425" | "ir-8425" | "8425" => Ok(Self::NistIr8425),
            "nist-ai-rmf" | "ai-rmf" => Ok(Self::NistAiRmf),
            "cis-controls-v8" | "cis-v8" | "cis-controls" => Ok(Self::CisControlsV8),
            "cis-benchmarks" | "cis-bench" => Ok(Self::CisBenchmarks),
            "disa-stig" | "stig" => Ok(Self::DisaStig),
            "fedramp" | "fedramp-high" => Ok(Self::FedRamp),
            "cmmc-2" | "cmmc" => Ok(Self::Cmmc2),
            "pci-dss-4" | "pci-dss" | "pci" => Ok(Self::PciDss4),
            "hipaa" => Ok(Self::Hipaa),
            "sox-itgc" | "sox" => Ok(Self::SoxItgc),
            "nydfs-500" | "nydfs" => Ok(Self::Nydfs500),
            "nerc-cip" | "nerc" => Ok(Self::NercCip),
            "nsa-cisa" => Ok(Self::NsaCisa),
            "csa-ccm-4" | "csa-ccm" | "ccm" => Ok(Self::CsaCcm4),
            "owasp-asvs" | "asvs" => Ok(Self::OwaspAsvs),
            "owasp-iot" => Ok(Self::OwaspIot),
            "owasp-llm" => Ok(Self::OwaspLlm),
            "owasp-agentic" => Ok(Self::OwaspAgentic),
            "iec-62443" | "62443" => Ok(Self::Iec62443),
            "iso-21434" | "iso21434" | "21434" => Ok(Self::Iso21434),
            "psa-certified" | "psa" => Ok(Self::PsaCertified),
            "spdm-ccc" | "spdm" => Ok(Self::SpdmCcc),
            "asd-essential-8" | "essential-8" | "essential8" | "ism" => Ok(Self::AsdEssential8),
            "uk-ncsc-caf" | "uk-ncsc" | "ncsc" => Ok(Self::UkNcscCaf),
            "uk-psti" | "psti" => Ok(Self::UkPsti),
            "mas-trm" | "mas" => Ok(Self::MasTrm),
            "japan-nisc" | "nisc" => Ok(Self::JapanNisc),
            "india-cert-in" | "cert-in" => Ok(Self::IndiaCertIn),
            "brazil-lgpd" | "lgpd" => Ok(Self::BrazilLgpd),
            "rand-sl" | "rand-sl3" | "rand-sl4" | "rand-sl5" | "rand" => Ok(Self::RandSl),
            "kspp" | "linux-kspp" => Ok(Self::Kspp),
            "openssf" | "open-ssf" => Ok(Self::OpenSsf),
            "slsa" => Ok(Self::Slsa),
            "mitre-attack" | "attack" => Ok(Self::MitreAttack),
            "mitre-d3fend" | "d3fend" => Ok(Self::MitreD3fend),
            "cisa-kev" | "kev" => Ok(Self::CisaKev),
            _ => Err(CoreError::UnknownRegulation(input.to_string())),
        }
    }
}

impl fmt::Display for RegulationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

impl FromStr for RegulationId {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_slug(s)
    }
}

/// Parses a CLI `--regulation <slug|all>` expression (supporting `"all"`, comma-separated slugs,
/// and family shorthands such as `"cis"`, `"owasp"`, `"bsi"`, `"nist-iot"`, and `"iso"`).
pub fn parse_regulation_filter(input: &str) -> Result<Vec<RegulationId>, CoreError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CoreError::UnknownRegulation(String::new()));
    }

    let mut out: Vec<RegulationId> = Vec::new();
    for raw_part in trimmed.split(',') {
        let part = raw_part.trim().to_ascii_lowercase().replace('_', "-");
        if part.is_empty() {
            continue;
        }
        let expanded: Vec<RegulationId> = match part.as_str() {
            "all" | "*" => RegulationId::ALL.to_vec(),
            "cis" => vec![RegulationId::CisControlsV8, RegulationId::CisBenchmarks],
            "owasp" => vec![
                RegulationId::OwaspAsvs,
                RegulationId::OwaspIot,
                RegulationId::OwaspLlm,
                RegulationId::OwaspAgentic,
            ],
            "bsi" => vec![RegulationId::BsiGrundschutz, RegulationId::BsiC5],
            "nist-iot" => vec![RegulationId::NistIr8259, RegulationId::NistIr8425],
            "iso" => vec![RegulationId::Iso27001, RegulationId::Iso27002],
            _ => vec![RegulationId::from_slug(&part)?],
        };
        for reg in expanded {
            if !out.contains(&reg) {
                out.push(reg);
            }
        }
    }

    if out.is_empty() {
        return Err(CoreError::UnknownRegulation(input.to_string()));
    }
    Ok(out)
}

/// Normative strength of a mapped regulatory clause.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RegulatoryRequirementLevel {
    /// Mandatory statutory or normative clause required for full coverage.
    #[default]
    Mandatory,
    /// Strongly recommended best-practice clause.
    Recommended,
    /// Conditional clause applying when specific risk or feature conditions hold.
    Conditional,
    /// Informative cross-reference or defensive mapping.
    Informative,
}

/// Structured clause-level mapping linking a control to a specific global regulation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RegulatoryRef {
    /// Target regulation or technical standard.
    pub regulation: RegulationId,
    /// Exact article, annex, or control clause identifier (for example, `"Annex-I.1(2)(d)"`).
    pub clause: String,
    /// Optional human-readable clause title for Requirements Traceability Matrix export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clause_title: Option<String>,
    /// Normative requirement strength.
    #[serde(default)]
    pub level: RegulatoryRequirementLevel,
}

impl RegulatoryRef {
    /// Creates a mandatory regulatory clause reference.
    #[must_use]
    pub fn mandatory(regulation: RegulationId, clause: impl Into<String>) -> Self {
        Self {
            regulation,
            clause: clause.into(),
            clause_title: None,
            level: RegulatoryRequirementLevel::Mandatory,
        }
    }

    /// Attaches an explicit human-readable clause title.
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.clause_title = Some(title.into());
        self
    }

    /// Overrides the normative requirement level.
    #[must_use]
    pub const fn with_level(mut self, level: RegulatoryRequirementLevel) -> Self {
        self.level = level;
        self
    }
}

/// Primary literature or technical provenance category for a [`SourceRef`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// Peer-reviewed academic or security conference paper.
    Paper,
    /// CVE vulnerability record or KEV advisory.
    Cve,
    /// IETF RFC or formal protocol specification.
    Rfc,
    /// Official standard or statutory publication.
    Standard,
    /// Vendor or government security advisory.
    Advisory,
    /// Technical security research blog or exploit writeup.
    Writeup,
    /// Upstream kernel, OS, or silicon documentation.
    KernelDoc,
}

/// Primary technical citation linking a control to papers, CVEs, RFCs, or research writeups.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SourceRef {
    /// Stable bibliographic key matching `knowledge/sources.toml`.
    pub id: String,
    /// Kind of primary literature source.
    pub kind: SourceKind,
    /// Title of the paper, CVE, standard, or technical writeup.
    pub title: String,
    /// Authors or publishing organization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authors_or_org: Option<String>,
    /// Publication year, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub year: Option<u16>,
    /// Canonical reference URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Associated CVE identifier when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve: Option<String>,
}
