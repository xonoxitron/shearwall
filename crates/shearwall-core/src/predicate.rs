//! Deterministic `#![no_std]` predicate ASTs for probe verification and
//! footprint applicability/conflict matching.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::snapshot::{
    Architecture, NetworkExposure, ObservedFact, ObservedValue, OsKind, SystemFootprint,
};
use crate::taxonomy::{ComputeTier, WorkloadTag};

/// Probe predicate evaluated offline against a snapshot's `facts` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ProbePredicate {
    /// Fact equals the expected typed value (or string-equivalent representation).
    Eq {
        /// Fact key to inspect.
        key: String,
        /// Expected value.
        value: ObservedValue,
    },
    /// Fact exists and does not equal the forbidden value.
    Ne {
        /// Fact key to inspect.
        key: String,
        /// Disallowed value.
        value: ObservedValue,
    },
    /// Numeric fact is greater than or equal to `value`.
    Gte {
        /// Fact key to inspect.
        key: String,
        /// Minimum inclusive numeric threshold.
        value: i64,
    },
    /// Numeric fact is less than or equal to `value`.
    Lte {
        /// Fact key to inspect.
        key: String,
        /// Maximum inclusive numeric threshold.
        value: i64,
    },
    /// Semantic version fact is greater than or equal to `(major, minor, patch)`.
    SemverGte {
        /// Fact key to inspect.
        key: String,
        /// Minimum inclusive major version.
        major: u32,
        /// Minimum inclusive minor version.
        minor: u32,
        /// Minimum inclusive patch version.
        patch: u32,
    },
    /// String or list fact contains `needle`.
    Contains {
        /// Fact key to inspect.
        key: String,
        /// Required substring or list element.
        needle: String,
    },
    /// String or list fact does not contain `needle`.
    NotContains {
        /// Fact key to inspect.
        key: String,
        /// Forbidden substring or list element.
        needle: String,
    },
    /// Stringified fact matches one of the allowed `values`.
    InSet {
        /// Fact key to inspect.
        key: String,
        /// Permitted string values.
        values: Vec<String>,
    },
    /// Bitmask fact has every bit in `mask` set (`(observed & mask) == mask`).
    BitmaskAll {
        /// Fact key to inspect.
        key: String,
        /// Required bitmask bits.
        mask: u64,
    },
    /// Fact key exists and is not [`ObservedValue::Missing`].
    Exists {
        /// Fact key to inspect.
        key: String,
    },
    /// Fact key is absent or explicitly [`ObservedValue::Missing`].
    Absent {
        /// Fact key to inspect.
        key: String,
    },
    /// All child predicates must match.
    All {
        /// Conjunction terms.
        predicates: Vec<ProbePredicate>,
    },
    /// At least one child predicate must match.
    Any {
        /// Disjunction terms.
        predicates: Vec<ProbePredicate>,
    },
    /// Logical negation of a child predicate.
    Not {
        /// Negated predicate.
        predicate: Box<ProbePredicate>,
    },
    /// Requires manual human or out-of-band hardware attestation.
    ManualVerify {
        /// Human-readable verification instruction.
        instruction: String,
    },
}

/// Deterministic result of evaluating a [`ProbePredicate`] against observed snapshot facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum PredicateOutcome {
    /// Predicate satisfied completely.
    Matched {
        /// Fact keys consulted during evaluation.
        checked_keys: Vec<String>,
        /// Concise evidence summary.
        detail: String,
    },
    /// Predicate failed against observed values.
    Failed {
        /// Fact keys consulted during evaluation.
        checked_keys: Vec<String>,
        /// Concise failure detail.
        detail: String,
    },
    /// Compound `All` predicate partially satisfied (`0 < passed < total`).
    Partial {
        /// Number of passing sub-predicates.
        passed_subchecks: u32,
        /// Total sub-predicates evaluated.
        total_subchecks: u32,
        /// Fact keys consulted during evaluation.
        checked_keys: Vec<String>,
        /// Concise partial-match summary.
        detail: String,
    },
    /// One or more required fact keys were not present in the snapshot.
    MissingEvidence {
        /// Missing fact keys.
        missing_keys: Vec<String>,
        /// Concise summary.
        detail: String,
    },
    /// Predicate explicitly requires manual or physical verification.
    ManualVerifyRequired {
        /// Verification instruction.
        instruction: String,
    },
}

impl PredicateOutcome {
    /// Returns all fact keys consulted during evaluation.
    #[must_use]
    pub fn checked_keys(&self) -> &[String] {
        match self {
            Self::Matched { checked_keys, .. }
            | Self::Failed { checked_keys, .. }
            | Self::Partial { checked_keys, .. } => checked_keys,
            Self::MissingEvidence { missing_keys, .. } => missing_keys,
            Self::ManualVerifyRequired { .. } => &[],
        }
    }

    /// Returns a concise summary string for reports.
    #[must_use]
    pub fn detail(&self) -> &str {
        match self {
            Self::Matched { detail, .. }
            | Self::Failed { detail, .. }
            | Self::Partial { detail, .. }
            | Self::MissingEvidence { detail, .. } => detail,
            Self::ManualVerifyRequired { instruction } => instruction,
        }
    }
}

fn fact_value<'a>(
    facts: &'a BTreeMap<String, ObservedFact>,
    key: &str,
) -> Option<&'a ObservedValue> {
    facts.get(key).and_then(|fact| match fact.value {
        ObservedValue::Missing => None,
        _ => Some(&fact.value),
    })
}

fn values_equal(observed: &ObservedValue, expected: &ObservedValue) -> bool {
    if observed == expected {
        return true;
    }
    match (observed.as_i64(), expected.as_i64()) {
        (Some(a), Some(b)) => a == b,
        _ => observed.display_value() == expected.display_value(),
    }
}

fn merge_unique_keys(target: &mut Vec<String>, keys: &[String]) {
    for key in keys {
        if !target.contains(key) {
            target.push(key.clone());
        }
    }
}

/// Parses a leading or embedded semantic version triple (`major.minor[.patch]`) ignoring
/// leading prefixes like `"v"` or `"OpenSSH_"` and trailing distro suffixes like `"p1+deb12u1"` or `"-rc1"`.
#[must_use]
pub fn parse_semver_tuple(raw: &str) -> Option<(u32, u32, u32)> {
    let bytes = raw.trim().as_bytes();
    let start = bytes.iter().position(u8::is_ascii_digit)?;
    let slice = &raw.trim()[start..];

    let mut nums = [0u32; 3];
    let mut count = 0usize;
    let mut cur = 0u32;
    let mut has_digit = false;

    for b in slice.bytes() {
        if b.is_ascii_digit() {
            cur = cur.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
            has_digit = true;
        } else if b == b'.' && has_digit && count < 2 {
            nums[count] = cur;
            count += 1;
            cur = 0;
            has_digit = false;
        } else {
            break;
        }
    }

    if has_digit {
        nums[count] = cur;
        count += 1;
    }

    // Require at least major.minor (2 numeric components) so arbitrary integers aren't misread
    // unless packed integer format (major*1_000_000 + minor*1_000 + patch) was explicitly supplied.
    if count >= 2 {
        Some((nums[0], nums[1], nums[2]))
    } else if count == 1 && nums[0] >= 1_000_000 {
        let major = nums[0] / 1_000_000;
        let minor = (nums[0] % 1_000_000) / 1_000;
        let patch = nums[0] % 1_000;
        Some((major, minor, patch))
    } else {
        None
    }
}

/// Evaluates a [`ProbePredicate`] deterministically against a snapshot fact map.
#[must_use]
pub fn evaluate_probe_predicate(
    predicate: &ProbePredicate,
    facts: &BTreeMap<String, ObservedFact>,
) -> PredicateOutcome {
    match predicate {
        ProbePredicate::Eq { key, value } => match fact_value(facts, key) {
            Some(obs) if values_equal(obs, value) => PredicateOutcome::Matched {
                checked_keys: vec![key.clone()],
                detail: format!("{key} == {}", obs.display_value()),
            },
            Some(obs) => PredicateOutcome::Failed {
                checked_keys: vec![key.clone()],
                detail: format!(
                    "{key} observed '{}', expected '{}'",
                    obs.display_value(),
                    value.display_value()
                ),
            },
            None => PredicateOutcome::MissingEvidence {
                missing_keys: vec![key.clone()],
                detail: format!("fact '{key}' not present in snapshot"),
            },
        },
        ProbePredicate::Ne { key, value } => match fact_value(facts, key) {
            Some(obs) if !values_equal(obs, value) => PredicateOutcome::Matched {
                checked_keys: vec![key.clone()],
                detail: format!(
                    "{key} observed '{}' != '{}'",
                    obs.display_value(),
                    value.display_value()
                ),
            },
            Some(obs) => PredicateOutcome::Failed {
                checked_keys: vec![key.clone()],
                detail: format!("{key} observed disallowed value '{}'", obs.display_value()),
            },
            None => PredicateOutcome::MissingEvidence {
                missing_keys: vec![key.clone()],
                detail: format!("fact '{key}' not present in snapshot"),
            },
        },
        ProbePredicate::Gte { key, value } => match fact_value(facts, key) {
            Some(obs) => match obs.as_i64() {
                Some(n) if n >= *value => PredicateOutcome::Matched {
                    checked_keys: vec![key.clone()],
                    detail: format!("{key} == {n} (>= {value})"),
                },
                Some(n) => PredicateOutcome::Failed {
                    checked_keys: vec![key.clone()],
                    detail: format!("{key} observed {n}, expected >= {value}"),
                },
                None => PredicateOutcome::Failed {
                    checked_keys: vec![key.clone()],
                    detail: format!(
                        "{key} value '{}' is not numeric (expected >= {value})",
                        obs.display_value()
                    ),
                },
            },
            None => PredicateOutcome::MissingEvidence {
                missing_keys: vec![key.clone()],
                detail: format!("fact '{key}' not present in snapshot"),
            },
        },
        ProbePredicate::Lte { key, value } => match fact_value(facts, key) {
            Some(obs) => match obs.as_i64() {
                Some(n) if n <= *value => PredicateOutcome::Matched {
                    checked_keys: vec![key.clone()],
                    detail: format!("{key} == {n} (<= {value})"),
                },
                Some(n) => PredicateOutcome::Failed {
                    checked_keys: vec![key.clone()],
                    detail: format!("{key} observed {n}, expected <= {value}"),
                },
                None => PredicateOutcome::Failed {
                    checked_keys: vec![key.clone()],
                    detail: format!(
                        "{key} value '{}' is not numeric (expected <= {value})",
                        obs.display_value()
                    ),
                },
            },
            None => PredicateOutcome::MissingEvidence {
                missing_keys: vec![key.clone()],
                detail: format!("fact '{key}' not present in snapshot"),
            },
        },
        ProbePredicate::SemverGte {
            key,
            major,
            minor,
            patch,
        } => match fact_value(facts, key) {
            Some(obs) => {
                let text = obs.display_value();
                match parse_semver_tuple(&text) {
                    Some(obs_ver) if obs_ver >= (*major, *minor, *patch) => {
                        PredicateOutcome::Matched {
                            checked_keys: vec![key.clone()],
                            detail: format!(
                                "{key} == '{text}' ({}.{}.{} >= {major}.{minor}.{patch})",
                                obs_ver.0, obs_ver.1, obs_ver.2
                            ),
                        }
                    }
                    Some(obs_ver) => PredicateOutcome::Failed {
                        checked_keys: vec![key.clone()],
                        detail: format!(
                            "{key} observed '{text}' ({}.{}.{}), expected >= {major}.{minor}.{patch}",
                            obs_ver.0, obs_ver.1, obs_ver.2
                        ),
                    },
                    None => PredicateOutcome::Failed {
                        checked_keys: vec![key.clone()],
                        detail: format!(
                            "{key} value '{text}' is not a valid semver (expected >= {major}.{minor}.{patch})"
                        ),
                    },
                }
            }
            None => PredicateOutcome::MissingEvidence {
                missing_keys: vec![key.clone()],
                detail: format!("fact '{key}' not present in snapshot"),
            },
        },
        ProbePredicate::Contains { key, needle } => match fact_value(facts, key) {
            Some(ObservedValue::List(items)) => {
                if items
                    .iter()
                    .any(|item| item == needle || item.contains(needle))
                {
                    PredicateOutcome::Matched {
                        checked_keys: vec![key.clone()],
                        detail: format!("{key} contains '{needle}'"),
                    }
                } else {
                    PredicateOutcome::Failed {
                        checked_keys: vec![key.clone()],
                        detail: format!("{key} does not contain '{needle}'"),
                    }
                }
            }
            Some(obs) => {
                let text = obs.display_value();
                if text.contains(needle) {
                    PredicateOutcome::Matched {
                        checked_keys: vec![key.clone()],
                        detail: format!("{key} contains '{needle}'"),
                    }
                } else {
                    PredicateOutcome::Failed {
                        checked_keys: vec![key.clone()],
                        detail: format!("{key} ('{text}') does not contain '{needle}'"),
                    }
                }
            }
            None => PredicateOutcome::MissingEvidence {
                missing_keys: vec![key.clone()],
                detail: format!("fact '{key}' not present in snapshot"),
            },
        },
        ProbePredicate::NotContains { key, needle } => match fact_value(facts, key) {
            Some(ObservedValue::List(items)) => {
                if items
                    .iter()
                    .any(|item| item == needle || item.contains(needle))
                {
                    PredicateOutcome::Failed {
                        checked_keys: vec![key.clone()],
                        detail: format!("{key} contains forbidden entry '{needle}'"),
                    }
                } else {
                    PredicateOutcome::Matched {
                        checked_keys: vec![key.clone()],
                        detail: format!("{key} excludes '{needle}'"),
                    }
                }
            }
            Some(obs) => {
                let text = obs.display_value();
                if text.contains(needle) {
                    PredicateOutcome::Failed {
                        checked_keys: vec![key.clone()],
                        detail: format!("{key} ('{text}') contains forbidden '{needle}'"),
                    }
                } else {
                    PredicateOutcome::Matched {
                        checked_keys: vec![key.clone()],
                        detail: format!("{key} excludes '{needle}'"),
                    }
                }
            }
            None => PredicateOutcome::MissingEvidence {
                missing_keys: vec![key.clone()],
                detail: format!("fact '{key}' not present in snapshot"),
            },
        },
        ProbePredicate::InSet { key, values } => match fact_value(facts, key) {
            Some(obs) => {
                let text = obs.display_value();
                if values.iter().any(|allowed| allowed == &text) {
                    PredicateOutcome::Matched {
                        checked_keys: vec![key.clone()],
                        detail: format!("{key} == '{text}' (in allowed set)"),
                    }
                } else {
                    PredicateOutcome::Failed {
                        checked_keys: vec![key.clone()],
                        detail: format!(
                            "{key} observed '{text}', expected one of [{}]",
                            values.join(", ")
                        ),
                    }
                }
            }
            None => PredicateOutcome::MissingEvidence {
                missing_keys: vec![key.clone()],
                detail: format!("fact '{key}' not present in snapshot"),
            },
        },
        ProbePredicate::BitmaskAll { key, mask } => match fact_value(facts, key) {
            Some(obs) => match obs.as_bitmask() {
                Some(bits) if (bits & *mask) == *mask => PredicateOutcome::Matched {
                    checked_keys: vec![key.clone()],
                    detail: format!("{key} (0x{bits:x}) satisfies bitmask 0x{mask:x}"),
                },
                Some(bits) => PredicateOutcome::Failed {
                    checked_keys: vec![key.clone()],
                    detail: format!(
                        "{key} observed 0x{bits:x}, missing mask bits 0x{:x}",
                        *mask & !bits
                    ),
                },
                None => PredicateOutcome::Failed {
                    checked_keys: vec![key.clone()],
                    detail: format!("{key} value '{}' is not a bitmask", obs.display_value()),
                },
            },
            None => PredicateOutcome::MissingEvidence {
                missing_keys: vec![key.clone()],
                detail: format!("fact '{key}' not present in snapshot"),
            },
        },
        ProbePredicate::Exists { key } => match fact_value(facts, key) {
            Some(obs) => PredicateOutcome::Matched {
                checked_keys: vec![key.clone()],
                detail: format!("{key} exists ('{}')", obs.display_value()),
            },
            None => PredicateOutcome::Failed {
                checked_keys: vec![key.clone()],
                detail: format!("required fact '{key}' is absent"),
            },
        },
        ProbePredicate::Absent { key } => match fact_value(facts, key) {
            None => PredicateOutcome::Matched {
                checked_keys: vec![key.clone()],
                detail: format!("{key} is absent as required"),
            },
            Some(obs) => PredicateOutcome::Failed {
                checked_keys: vec![key.clone()],
                detail: format!(
                    "fact '{key}' expected absent, observed '{}'",
                    obs.display_value()
                ),
            },
        },
        ProbePredicate::All { predicates } => {
            if predicates.is_empty() {
                return PredicateOutcome::Matched {
                    checked_keys: Vec::new(),
                    detail: String::from("vacuously satisfied"),
                };
            }
            let total = predicates.len() as u32;
            let mut passed = 0u32;
            let mut manual = 0u32;
            let mut missing_only = true;
            let mut checked = Vec::new();
            let mut missing = Vec::new();
            let mut details = Vec::new();

            for sub in predicates {
                let res = evaluate_probe_predicate(sub, facts);
                merge_unique_keys(&mut checked, res.checked_keys());
                match &res {
                    PredicateOutcome::Matched { detail, .. } => {
                        passed += 1;
                        missing_only = false;
                        details.push(detail.clone());
                    }
                    PredicateOutcome::Partial { detail, .. } => {
                        missing_only = false;
                        details.push(detail.clone());
                    }
                    PredicateOutcome::Failed { detail, .. } => {
                        missing_only = false;
                        details.push(detail.clone());
                    }
                    PredicateOutcome::MissingEvidence {
                        missing_keys,
                        detail,
                    } => {
                        merge_unique_keys(&mut missing, missing_keys);
                        details.push(detail.clone());
                    }
                    PredicateOutcome::ManualVerifyRequired { instruction } => {
                        manual += 1;
                        missing_only = false;
                        details.push(instruction.clone());
                    }
                }
            }

            if passed == total {
                PredicateOutcome::Matched {
                    checked_keys: checked,
                    detail: details.join("; "),
                }
            } else if manual > 0 && passed + manual == total {
                PredicateOutcome::ManualVerifyRequired {
                    instruction: details.join("; "),
                }
            } else if passed > 0 {
                PredicateOutcome::Partial {
                    passed_subchecks: passed,
                    total_subchecks: total,
                    checked_keys: checked,
                    detail: format!("{passed}/{total} checks passed: {}", details.join("; ")),
                }
            } else if missing_only && !missing.is_empty() {
                PredicateOutcome::MissingEvidence {
                    missing_keys: missing,
                    detail: details.join("; "),
                }
            } else {
                PredicateOutcome::Failed {
                    checked_keys: checked,
                    detail: details.join("; "),
                }
            }
        }
        ProbePredicate::Any { predicates } => {
            if predicates.is_empty() {
                return PredicateOutcome::Failed {
                    checked_keys: Vec::new(),
                    detail: String::from("empty disjunction cannot match"),
                };
            }
            let mut checked = Vec::new();
            let mut missing = Vec::new();
            let mut saw_failed = false;
            let mut saw_manual: Option<String> = None;
            let mut details = Vec::new();

            for sub in predicates {
                let res = evaluate_probe_predicate(sub, facts);
                merge_unique_keys(&mut checked, res.checked_keys());
                match res {
                    PredicateOutcome::Matched { detail, .. } => {
                        return PredicateOutcome::Matched {
                            checked_keys: checked,
                            detail,
                        };
                    }
                    PredicateOutcome::Failed { detail, .. }
                    | PredicateOutcome::Partial { detail, .. } => {
                        saw_failed = true;
                        details.push(detail);
                    }
                    PredicateOutcome::MissingEvidence {
                        missing_keys,
                        detail,
                    } => {
                        merge_unique_keys(&mut missing, &missing_keys);
                        details.push(detail);
                    }
                    PredicateOutcome::ManualVerifyRequired { instruction } => {
                        saw_manual = Some(instruction.clone());
                        details.push(instruction);
                    }
                }
            }

            if !saw_failed {
                if let Some(instruction) = saw_manual {
                    return PredicateOutcome::ManualVerifyRequired { instruction };
                }
                if !missing.is_empty() {
                    return PredicateOutcome::MissingEvidence {
                        missing_keys: missing,
                        detail: details.join(" | "),
                    };
                }
            }
            PredicateOutcome::Failed {
                checked_keys: checked,
                detail: details.join(" | "),
            }
        }
        ProbePredicate::Not { predicate } => match evaluate_probe_predicate(predicate, facts) {
            PredicateOutcome::Matched {
                checked_keys,
                detail,
            } => PredicateOutcome::Failed {
                checked_keys,
                detail: format!("negated predicate matched unexpectedly: {detail}"),
            },
            PredicateOutcome::Failed {
                checked_keys,
                detail,
            } => PredicateOutcome::Matched {
                checked_keys,
                detail: format!("negated condition held: {detail}"),
            },
            PredicateOutcome::Partial {
                checked_keys,
                detail,
                ..
            } => PredicateOutcome::Matched {
                checked_keys,
                detail: format!("negated compound condition did not fully match: {detail}"),
            },
            other => other,
        },
        ProbePredicate::ManualVerify { instruction } => PredicateOutcome::ManualVerifyRequired {
            instruction: instruction.clone(),
        },
    }
}

/// Footprint predicate evaluated against a [`SystemFootprint`] and snapshot facts for
/// applicability matching and conflict trigger detection.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FootprintPredicate {
    /// Always evaluates to `true`.
    #[default]
    Always,
    /// Target compute tier is in `tiers`.
    TierIn {
        /// Matching tiers.
        tiers: Vec<ComputeTier>,
    },
    /// Target OS/RTOS family is in `os_list`.
    OsIn {
        /// Matching OS families.
        os_list: Vec<OsKind>,
    },
    /// Target CPU architecture is in `archs`.
    ArchIn {
        /// Matching architectures.
        archs: Vec<Architecture>,
    },
    /// Target has the specified workload tag.
    HasWorkload {
        /// Required workload tag.
        workload: WorkloadTag,
    },
    /// Target has at least one workload tag from `workloads`.
    HasAnyWorkload {
        /// Candidate workload tags.
        workloads: Vec<WorkloadTag>,
    },
    /// Target does not have the specified workload tag.
    MissingWorkload {
        /// Excluded workload tag.
        workload: WorkloadTag,
    },
    /// Network exposure matches one of `exposures`.
    ExposureIn {
        /// Matching exposure levels.
        exposures: Vec<NetworkExposure>,
    },
    /// Target SRAM budget is declared and at or below `kib`.
    SramAtOrBelowKib {
        /// SRAM threshold in KiB.
        kib: u32,
    },
    /// Target Flash budget is declared and at or below `kib`.
    FlashAtOrBelowKib {
        /// Flash threshold in KiB.
        kib: u32,
    },
    /// Target hard real-time ISR latency ceiling is at or below `us`.
    IsrAtOrBelowUs {
        /// ISR latency ceiling in microseconds.
        us: u32,
    },
    /// Target has the named Linux Security Module active.
    HasLsm {
        /// LSM identifier (for example, `"apparmor"` or `"selinux"`).
        lsm: String,
    },
    /// Active SSH operator session must be preserved.
    PreserveSshSession,
    /// GPUDirect RDMA / peer-to-peer collective performance must be preserved.
    PreserveRdmaP2p,
    /// Irreversible hardware fuses are currently disallowed or lack quorum approval.
    IrreversibleFusesBlocked,
    /// Nested probe predicate matches the snapshot facts.
    FactMatches {
        /// Probe predicate to check.
        predicate: ProbePredicate,
    },
    /// All nested footprint predicates hold.
    All {
        /// Conjunction terms.
        predicates: Vec<FootprintPredicate>,
    },
    /// At least one nested footprint predicate holds.
    Any {
        /// Disjunction terms.
        predicates: Vec<FootprintPredicate>,
    },
    /// Logical negation of a nested footprint predicate.
    Not {
        /// Negated term.
        predicate: Box<FootprintPredicate>,
    },
}

/// Evaluates a [`FootprintPredicate`] deterministically against `footprint` and `facts`.
#[must_use]
pub fn evaluate_footprint_predicate(
    predicate: &FootprintPredicate,
    footprint: &SystemFootprint,
    facts: &BTreeMap<String, ObservedFact>,
) -> bool {
    match predicate {
        FootprintPredicate::Always => true,
        FootprintPredicate::TierIn { tiers } => tiers.contains(&footprint.tier),
        FootprintPredicate::OsIn { os_list } => os_list.contains(&footprint.os),
        FootprintPredicate::ArchIn { archs } => archs.contains(&footprint.arch),
        FootprintPredicate::HasWorkload { workload } => footprint.has_workload(*workload),
        FootprintPredicate::HasAnyWorkload { workloads } => footprint.has_any_workload(workloads),
        FootprintPredicate::MissingWorkload { workload } => !footprint.has_workload(*workload),
        FootprintPredicate::ExposureIn { exposures } => {
            exposures.contains(&footprint.network_exposure)
        }
        FootprintPredicate::SramAtOrBelowKib { kib } => {
            footprint.resource_budget.is_sram_constrained(*kib)
        }
        FootprintPredicate::FlashAtOrBelowKib { kib } => {
            footprint.resource_budget.is_flash_constrained(*kib)
        }
        FootprintPredicate::IsrAtOrBelowUs { us } => {
            footprint.resource_budget.is_isr_constrained(*us)
        }
        FootprintPredicate::HasLsm { lsm } => footprint.has_lsm(lsm),
        FootprintPredicate::PreserveSshSession => footprint.constraints.preserve_ssh_session,
        FootprintPredicate::PreserveRdmaP2p => footprint.constraints.preserve_rdma_p2p,
        FootprintPredicate::IrreversibleFusesBlocked => {
            !footprint.constraints.allow_irreversible_fuses
                || !footprint.constraints.has_human_quorum_seal
        }
        FootprintPredicate::FactMatches { predicate } => matches!(
            evaluate_probe_predicate(predicate, facts),
            PredicateOutcome::Matched { .. }
        ),
        FootprintPredicate::All { predicates } => predicates
            .iter()
            .all(|p| evaluate_footprint_predicate(p, footprint, facts)),
        FootprintPredicate::Any { predicates } => predicates
            .iter()
            .any(|p| evaluate_footprint_predicate(p, footprint, facts)),
        FootprintPredicate::Not { predicate } => {
            !evaluate_footprint_predicate(predicate, footprint, facts)
        }
    }
}

/// Concise helper label for formatting a [`FootprintPredicate`] inside justification logs.
#[must_use]
pub fn describe_footprint_predicate(predicate: &FootprintPredicate) -> String {
    match predicate {
        FootprintPredicate::Always => String::from("always"),
        FootprintPredicate::TierIn { tiers } => {
            let codes: Vec<&str> = tiers.iter().map(|t| t.short_code()).collect();
            format!("tier in [{}]", codes.join(", "))
        }
        FootprintPredicate::OsIn { os_list } => format!("os in {os_list:?}"),
        FootprintPredicate::ArchIn { archs } => format!("arch in {archs:?}"),
        FootprintPredicate::HasWorkload { workload } => {
            format!("workload.has({})", workload.slug())
        }
        FootprintPredicate::HasAnyWorkload { workloads } => {
            let names: Vec<&str> = workloads.iter().map(|w| w.slug()).collect();
            format!("workload.any([{}])", names.join(", "))
        }
        FootprintPredicate::MissingWorkload { workload } => {
            format!("!workload.has({})", workload.slug())
        }
        FootprintPredicate::ExposureIn { exposures } => format!("exposure in {exposures:?}"),
        FootprintPredicate::SramAtOrBelowKib { kib } => format!("sram_kib <= {kib}"),
        FootprintPredicate::FlashAtOrBelowKib { kib } => format!("flash_kib <= {kib}"),
        FootprintPredicate::IsrAtOrBelowUs { us } => format!("max_isr_latency_us <= {us}"),
        FootprintPredicate::HasLsm { lsm } => format!("lsm.has({lsm})"),
        FootprintPredicate::PreserveSshSession => String::from("constraints.preserve_ssh_session"),
        FootprintPredicate::PreserveRdmaP2p => String::from("constraints.preserve_rdma_p2p"),
        FootprintPredicate::IrreversibleFusesBlocked => {
            String::from("constraints.irreversible_fuses_blocked")
        }
        FootprintPredicate::FactMatches { .. } => String::from("fact_matches(...)"),
        FootprintPredicate::All { predicates } => {
            let parts: Vec<String> = predicates
                .iter()
                .map(describe_footprint_predicate)
                .collect();
            format!("({})", parts.join(" && "))
        }
        FootprintPredicate::Any { predicates } => {
            let parts: Vec<String> = predicates
                .iter()
                .map(describe_footprint_predicate)
                .collect();
            format!("({})", parts.join(" || "))
        }
        FootprintPredicate::Not { predicate } => {
            format!("!({})", describe_footprint_predicate(predicate))
        }
    }
}
