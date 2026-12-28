#![forbid(unsafe_code)]
//! Property-based invariants for `shearwall-core`:
//! permutation invariance of topological sorting, canonical JSON & snapshot digest
//! determinism, and exhaustive partition invariants for global regulatory coverage.

use std::collections::BTreeMap;

use proptest::prelude::*;
use shearwall_core::{
    assess_snapshot, canonical_json, solve_playbook, Architecture, BlastRadius, CollectorMetadata,
    ComputeTier, Control, ControlDomain, ExecutionPhase, FootprintPredicate, HardeningProfile,
    HumanQuorumGate, ObservedFact, ObservedValue, OsKind, ProbePredicate, RedactionManifest,
    RegulationId, RegulatoryRef, Severity, SolverOptions, SystemFootprint, SystemSnapshot,
};

fn synthetic_dag_controls() -> Vec<Control> {
    let specs = [
        (
            "C-01",
            ExecutionPhase::PreFlightSafety,
            5,
            Severity::High,
            vec![],
        ),
        (
            "C-02",
            ExecutionPhase::KernelAndMemory,
            10,
            Severity::Critical,
            vec!["C-01"],
        ),
        (
            "C-03",
            ExecutionPhase::KernelAndMemory,
            10,
            Severity::Medium,
            vec!["C-01"],
        ),
        (
            "C-04",
            ExecutionPhase::FilesystemAndMounts,
            20,
            Severity::High,
            vec!["C-02"],
        ),
        (
            "C-05",
            ExecutionPhase::NetworkAndFirewall,
            30,
            Severity::Critical,
            vec!["C-02", "C-03"],
        ),
        (
            "C-06",
            ExecutionPhase::AuditAndVerification,
            5,
            Severity::Low,
            vec!["C-04", "C-05"],
        ),
    ];
    let regs = [
        RegulationId::Iso27001,
        RegulationId::Nis2,
        RegulationId::EuCra,
        RegulationId::Soc2,
        RegulationId::CisControlsV8,
        RegulationId::Nist80053,
    ];
    specs
        .into_iter()
        .enumerate()
        .map(|(idx, (id, phase, blast, sev, deps))| Control {
            id: id.to_string(),
            title: format!("Control {id}"),
            summary: format!("Summary {id}"),
            domain: ControlDomain::LinuxKernelKspp,
            compute_tiers: vec![ComputeTier::T2WorkstationServer],
            min_profile: HardeningProfile::L1Baseline,
            severity: sev,
            blast_radius: BlastRadius::new(blast),
            phase,
            reversible: true,
            reboot_required: false,
            quorum_gate: HumanQuorumGate::None,
            effort_score: 15,
            depends_on: deps.into_iter().map(str::to_string).collect(),
            applicability: FootprintPredicate::Always,
            conflicts: Vec::new(),
            regulations: vec![RegulatoryRef::mandatory(regs[idx], format!("CL-{idx}"))],
            sources: Vec::new(),
            attack_tactics: Vec::new(),
            d3fend_categories: Vec::new(),
            kev_priority: false,
            probe: ProbePredicate::Eq {
                key: format!("fact.{idx}"),
                value: ObservedValue::Bool(true),
            },
            expected_state: format!("fact.{idx} == true"),
            remediations: Vec::new(),
            rollback_note: "revert".to_string(),
        })
        .collect()
}

proptest! {
    #[test]
    fn solver_order_is_invariant_under_control_input_permutation(
        perm in prop::collection::vec(0usize..6, 6..12)
    ) {
        let base = synthetic_dag_controls();
        let mut shuffled = base.clone();
        for (i, &p) in perm.iter().enumerate() {
            let a = i % shuffled.len();
            let b = p % shuffled.len();
            shuffled.swap(a, b);
        }

        let fp = SystemFootprint::new(
            ComputeTier::T2WorkstationServer,
            HardeningProfile::L2Hardened,
            OsKind::Linux,
            Architecture::X86_64,
        );
        let facts = BTreeMap::new();
        let opts = SolverOptions {
            include_builtin_conflict_rules: false,
            ..Default::default()
        };

        let pb1 = solve_playbook(&fp, &facts, &base, &opts).unwrap();
        let pb2 = solve_playbook(&fp, &facts, &shuffled, &opts).unwrap();

        prop_assert_eq!(&pb1, &pb2);
        prop_assert_eq!(canonical_json(&pb1).unwrap(), canonical_json(&pb2).unwrap());
    }

    #[test]
    fn snapshot_digests_are_invariant_under_fact_insertion_order(
        entries in prop::collection::vec(("[a-z][a-z0-9._]{1,12}", any::<i64>()), 1..15)
    ) {
        let fp = SystemFootprint::new(
            ComputeTier::T2WorkstationServer,
            HardeningProfile::L1Baseline,
            OsKind::Linux,
            Architecture::X86_64,
        );

        let mut map_fwd = BTreeMap::new();
        for (k, v) in &entries {
            map_fwd.insert(k.clone(), ObservedFact::new(k.clone(), "probe", ObservedValue::Int(*v)));
        }

        let mut map_rev = BTreeMap::new();
        // Insert in reverse order while preserving the final value for duplicate keys
        let unique: Vec<(String, i64)> = map_fwd
            .iter()
            .rev()
            .map(|(k, f)| (k.clone(), f.value.as_i64().unwrap_or(0)))
            .collect();
        for (k, v) in unique {
            map_rev.insert(k.clone(), ObservedFact::new(k, "probe", ObservedValue::Int(v)));
        }

        let s1 = SystemSnapshot::new_sealed(
            CollectorMetadata::default(),
            1_767_000_000,
            RedactionManifest::default(),
            fp.clone(),
            map_fwd,
            None,
        ).unwrap();
        let s2 = SystemSnapshot::new_sealed(
            CollectorMetadata::default(),
            1_767_000_000,
            RedactionManifest::default(),
            fp,
            map_rev,
            None,
        ).unwrap();

        prop_assert_eq!(s1.blake3_digest, s2.blake3_digest);
        prop_assert_eq!(s1.sha256_digest, s2.sha256_digest);
    }

    #[test]
    fn regulatory_coverage_matrix_always_partitions_all_55_regulations(
        bits in prop::array::uniform6(any::<bool>())
    ) {
        let controls = synthetic_dag_controls();
        let fp = SystemFootprint::new(
            ComputeTier::T2WorkstationServer,
            HardeningProfile::L2Hardened,
            OsKind::Linux,
            Architecture::X86_64,
        );
        let mut facts = BTreeMap::new();
        for (idx, val) in bits.into_iter().enumerate() {
            facts.insert(
                format!("fact.{idx}"),
                ObservedFact::new(format!("fact.{idx}"), "probe", ObservedValue::Bool(val)),
            );
        }
        let snap = SystemSnapshot::new_sealed(
            CollectorMetadata::default(),
            1_767_000_000,
            RedactionManifest::default(),
            fp,
            facts,
            None,
        ).unwrap();

        let report = assess_snapshot(&snap, &controls, &SolverOptions::default()).unwrap();
        let cov = &report.regulatory_coverage;

        prop_assert_eq!(cov.verdicts.len(), RegulationId::ALL.len());
        let total = cov.covered.len()
            + cov.partially_covered.len()
            + cov.uncovered.len()
            + cov.not_applicable.len();
        prop_assert_eq!(total, RegulationId::ALL.len());
        prop_assert!(report.overall_score_bps <= 10_000);
        prop_assert!(report.overall_score_pct <= 100);
    }
}
