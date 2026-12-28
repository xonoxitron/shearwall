//! SSH anti-lockout canary guard (`SshCanaryGuard`) and irreversible hardware / SL5
//! human quorum token (`IntentSeal`).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use shearwall_core::{
    canonical_json, domain_digest, BlastRadiusLevel, ControlDisposition, ControlDomain,
    HardeningPlaybook, HumanQuorumGate, PlaybookStep,
};

use crate::error::TxnError;
use crate::path_guard::resolve_scoped_path;

/// Canonical suite-wide schema version for cryptographic human quorum approval tokens
/// aligned with `IRONFORGE`, `CAISSON`, and `CAPLOCK` (`Protocol #1: IntentSeal/v1`).
pub const INTENT_SEAL_SCHEMA_VERSION: &str = "intentseal/v1";

/// Canonical domain separator bound into every [`IntentSeal`] Ed25519 / FROST approval signature.
pub const INTENT_SEAL_DOMAIN: &[u8] = b"intentseal/v1\0";

/// Legacy v0.1 schema version accepted only for backward-compatible verification of archived seals.
pub const LEGACY_INTENT_SEAL_SCHEMA_VERSION: &str = "shearwall.intent-seal/v1";

/// Legacy v0.1 domain separator for backward-compatible verification of archived v0.1 seals.
pub const LEGACY_INTENT_SEAL_DOMAIN: &[u8] = b"shearwall.intent-seal/v1\0";

/// Minimum safe recovery window (seconds) for an active SSH dead-man rollback canary.
pub const MIN_CANARY_RECOVERY_WINDOW_SECS: u64 = 30;

/// Maximum permitted recovery window (seconds) for an active SSH dead-man rollback canary.
pub const MAX_CANARY_RECOVERY_WINDOW_SECS: u64 = 3600;

/// Operator-supplied SSH anti-lockout canary configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SshCanaryConfig {
    /// Explicit `--confirm-canary` confirmation from the operator after verifying key login.
    pub confirm_canary: bool,
    /// Optional active dead-man recovery window in seconds (`30..=3600`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_window_secs: Option<u64>,
    /// Optional verified backup SSH port distinct from port 22.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_ssh_port: Option<u16>,
    /// Optional relative path inside `root_dir` to an `authorized_keys` file to verify non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_keys_rel_path: Option<String>,
}

/// Evaluation outcome produced by [`SshCanaryGuard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshCanaryStatus {
    /// Whether any playbook step triggered the anti-lockout guard.
    pub guard_triggered: bool,
    /// Control IDs governed by the SSH anti-lockout guard.
    pub guarded_control_ids: Vec<String>,
    /// Concise status summary persisted into the signed transaction receipt.
    pub status_summary: String,
}

/// Guard preventing SSH or firewall commits from locking out remote operators.
pub struct SshCanaryGuard;

impl SshCanaryGuard {
    /// Returns `true` when `step` modifies SSH authentication or ingress firewall controls
    /// with remote lockout risk.
    #[must_use]
    pub fn is_anti_lockout_step(step: &PlaybookStep) -> bool {
        if step.quorum_gate == HumanQuorumGate::OperatorCanary {
            return true;
        }
        let title_l = step.title.to_ascii_lowercase();
        if title_l.contains("sshd")
            || title_l.contains("passwordauthentication")
            || title_l.contains("nftables")
            || title_l.contains("ssh")
        {
            return step.blast_radius.score() >= 30;
        }
        step.domain == ControlDomain::IdentityPamSsh && step.blast_radius.score() >= 40
    }

    /// Collects all anti-lockout control IDs in `playbook`.
    #[must_use]
    pub fn guarded_controls(playbook: &HardeningPlaybook) -> Vec<String> {
        let mut ids: Vec<String> = playbook
            .steps
            .iter()
            .filter(|s| Self::is_anti_lockout_step(s))
            .map(|s| s.control_id.clone())
            .collect();
        if playbook.ssh_canary_required && ids.is_empty() {
            ids.push(String::from("PLAYBOOK-SSH-CANARY"));
        }
        ids.sort();
        ids.dedup();
        ids
    }

    /// Evaluates `config` against `playbook` and `root_dir`, refusing commit unless an
    /// active recovery window or explicit `--confirm-canary` + backup/key check passes.
    pub fn evaluate(
        playbook: &HardeningPlaybook,
        config: &SshCanaryConfig,
        root_dir: &Path,
    ) -> Result<SshCanaryStatus, TxnError> {
        let guarded = Self::guarded_controls(playbook);
        if guarded.is_empty() {
            return Ok(SshCanaryStatus {
                guard_triggered: false,
                guarded_control_ids: Vec::new(),
                status_summary: String::from("not_required"),
            });
        }

        // Validate optional authorized_keys file inside root_dir if specified.
        let mut key_check_passed = false;
        if let Some(rel) = &config.authorized_keys_rel_path {
            let resolved = resolve_scoped_path(root_dir, rel)?;
            let contents =
                fs::read_to_string(&resolved).map_err(|e| TxnError::io(&resolved, &e))?;
            let has_key = contents.lines().any(|line| {
                let t = line.trim();
                !t.is_empty()
                    && !t.starts_with('#')
                    && (t.starts_with("ssh-ed25519 ")
                        || t.starts_with("sk-ssh-ed25519@openssh.com ")
                        || t.starts_with("ecdsa-sha2-")
                        || t.starts_with("ssh-rsa "))
            });
            if !has_key {
                return Err(TxnError::SshCanaryBlocked {
                    controls: guarded,
                    reason: format!(
                        "authorized_keys file '{rel}' contains no valid public key entries"
                    ),
                });
            }
            key_check_passed = true;
        }

        // Validate backup SSH port if specified.
        let backup_port_ok = match config.backup_ssh_port {
            Some(0) => {
                return Err(TxnError::SshCanaryBlocked {
                    controls: guarded,
                    reason: String::from("backup_ssh_port cannot be 0"),
                });
            }
            Some(22) => {
                return Err(TxnError::SshCanaryBlocked {
                    controls: guarded,
                    reason: String::from(
                        "backup_ssh_port must be distinct from primary SSH port 22",
                    ),
                });
            }
            Some(_) => true,
            None => false,
        };

        // Check active recovery window.
        let window_ok = match config.recovery_window_secs {
            Some(secs)
                if (MIN_CANARY_RECOVERY_WINDOW_SECS..=MAX_CANARY_RECOVERY_WINDOW_SECS)
                    .contains(&secs) =>
            {
                true
            }
            Some(secs) => {
                return Err(TxnError::SshCanaryBlocked {
                    controls: guarded,
                    reason: format!(
                        "recovery_window_secs={secs} outside safe range {MIN_CANARY_RECOVERY_WINDOW_SECS}..={MAX_CANARY_RECOVERY_WINDOW_SECS}"
                    ),
                });
            }
            None => false,
        };

        if window_ok {
            let secs = config.recovery_window_secs.unwrap_or(0);
            return Ok(SshCanaryStatus {
                guard_triggered: true,
                guarded_control_ids: guarded,
                status_summary: format!(
                    "recovery_window_active:{secs}s;keys={key_check_passed};backup_port={backup_port_ok}"
                ),
            });
        }

        if config.confirm_canary {
            return Ok(SshCanaryStatus {
                guard_triggered: true,
                guarded_control_ids: guarded,
                status_summary: format!(
                    "confirmed_canary;keys={key_check_passed};backup_port={backup_port_ok}"
                ),
            });
        }

        if backup_port_ok && key_check_passed {
            return Ok(SshCanaryStatus {
                guard_triggered: true,
                guarded_control_ids: guarded,
                status_summary: String::from("backup_port_and_keys_verified"),
            });
        }

        Err(TxnError::SshCanaryBlocked {
            controls: guarded,
            reason: String::from(
                "supply an active recovery_window_secs (30..=3600), --confirm-canary, or verified backup_ssh_port + authorized_keys",
            ),
        })
    }
}

/// Returns `true` when `step` requires a verified human quorum [`IntentSeal`]
/// (irreversible hardware fuse, extreme blast radius, or SL5 vault lock).
#[must_use]
pub fn is_quorum_required_step(step: &PlaybookStep) -> bool {
    !step.reversible
        || step.blast_radius.level() == BlastRadiusLevel::Extreme
        || step.quorum_gate == HumanQuorumGate::RequiresHumanQuorum
        || step.disposition == ControlDisposition::GatedRequiresQuorum
}

/// Collects all irreversible or quorum-gated control IDs in `playbook`.
#[must_use]
pub fn quorum_required_controls(playbook: &HardeningPlaybook) -> Vec<String> {
    let mut ids: Vec<String> = playbook
        .steps
        .iter()
        .filter(|s| is_quorum_required_step(s))
        .map(|s| s.control_id.clone())
        .collect();
    ids.extend(playbook.gated_quorum_ids.iter().cloned());
    ids.sort();
    ids.dedup();
    ids
}

/// Individual Ed25519 human approver attestation inside an [`IntentSeal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumApproval {
    /// Human operator or hardware key identifier (for example, `"approver-alpha"`).
    pub approver_id: String,
    /// Lowercase 64-character hex Ed25519 verifying public key.
    pub public_key_hex: String,
    /// Lowercase 128-character hex Ed25519 signature over the canonical seal signing payload.
    pub signature_ed25519: String,
}

/// Unsigned canonical payload signed by each quorum approver.
#[derive(Serialize)]
struct IntentSealSigningPayload<'a> {
    schema_version: &'a str,
    playbook_blake3: &'a str,
    approved_control_ids: &'a [String],
    threshold_m: u8,
    total_n: u8,
    issued_at_unix: u64,
    justification: &'a str,
}

/// Cryptographic M-of-N human quorum approval token (`intentseal/v1`)
/// required before committing irreversible hardware fuses, JTAG/RDP2 lockouts, or SL5 locks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentSeal {
    /// Schema identifier (`"intentseal/v1"`; accepts `"schema"` alias for suite interop).
    #[serde(alias = "schema")]
    pub schema_version: String,
    /// Canonical `BLAKE3` digest of the exact [`HardeningPlaybook`] being approved.
    pub playbook_blake3: String,
    /// Sorted list of irreversible / SL5 control IDs explicitly authorized.
    pub approved_control_ids: Vec<String>,
    /// Minimum distinct valid signatures required (`M`).
    pub threshold_m: u8,
    /// Total quorum size (`N`, must satisfy `1 <= M <= N`).
    pub total_n: u8,
    /// UTC issuance timestamp (UNIX epoch seconds).
    pub issued_at_unix: u64,
    /// Operator audit rationale for authorizing irreversible execution.
    pub justification: String,
    /// Optional suite `IntentSeal/v1` action type (`"SHEARWALL_IRREVERSIBLE_HARDENING"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_type: Option<String>,
    /// Optional suite `IntentSeal/v1` Rekor transparency log index (invariant to signing payload).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekor_log_index: Option<u64>,
    /// Collected Ed25519 approver signatures.
    pub approvals: Vec<QuorumApproval>,
}

impl IntentSeal {
    /// Constructs and signs a multi-approver [`IntentSeal`] from `(approver_id, &SigningKey)` pairs.
    pub fn create_signed(
        playbook_blake3: impl Into<String>,
        mut approved_control_ids: Vec<String>,
        threshold_m: u8,
        total_n: u8,
        issued_at_unix: u64,
        justification: impl Into<String>,
        signers: &[(&str, &SigningKey)],
    ) -> Result<Self, TxnError> {
        approved_control_ids.sort();
        approved_control_ids.dedup();
        if threshold_m == 0 || threshold_m > total_n {
            return Err(TxnError::QuorumRequired {
                controls: approved_control_ids,
                reason: format!("invalid quorum threshold {threshold_m}-of-{total_n}"),
            });
        }

        let mut seal = Self {
            schema_version: String::from(INTENT_SEAL_SCHEMA_VERSION),
            playbook_blake3: playbook_blake3.into(),
            approved_control_ids,
            threshold_m,
            total_n,
            issued_at_unix,
            justification: justification.into(),
            action_type: Some(String::from("SHEARWALL_IRREVERSIBLE_HARDENING")),
            rekor_log_index: None,
            approvals: Vec::with_capacity(signers.len()),
        };

        let msg = seal.signing_message()?;
        for &(approver_id, signing_key) in signers {
            let sig = signing_key.sign(&msg);
            let vk_hex = hex::encode(signing_key.verifying_key().to_bytes());
            seal.approvals.push(QuorumApproval {
                approver_id: approver_id.to_string(),
                public_key_hex: vk_hex,
                signature_ed25519: hex::encode(sig.to_bytes()),
            });
        }

        Ok(seal)
    }

    /// Computes the canonical BLAKE3 digest of this [`IntentSeal`] for receipt binding.
    pub fn canonical_blake3(&self) -> Result<String, TxnError> {
        let json = canonical_json(self)?;
        Ok(shearwall_core::blake3_hex(json.as_bytes()))
    }

    /// Verifies schema, playbook binding, control coverage, M-of-N distinct valid
    /// `Ed25519 verify_strict` signatures, and optional trusted approver key allowlist.
    pub fn verify(
        &self,
        expected_playbook_blake3: &str,
        required_controls: &[String],
        trusted_approver_keys: Option<&[VerifyingKey]>,
    ) -> Result<(), TxnError> {
        let domain = match self.schema_version.as_str() {
            INTENT_SEAL_SCHEMA_VERSION => INTENT_SEAL_DOMAIN,
            LEGACY_INTENT_SEAL_SCHEMA_VERSION => LEGACY_INTENT_SEAL_DOMAIN,
            other => {
                return Err(TxnError::QuorumRequired {
                    controls: required_controls.to_vec(),
                    reason: format!(
                        "invalid IntentSeal schema_version '{other}', expected '{INTENT_SEAL_SCHEMA_VERSION}'"
                    ),
                });
            }
        };
        if self.playbook_blake3 != expected_playbook_blake3 {
            return Err(TxnError::QuorumRequired {
                controls: required_controls.to_vec(),
                reason: String::from("IntentSeal playbook_blake3 does not match target playbook"),
            });
        }
        if self.threshold_m == 0 || self.threshold_m > self.total_n {
            return Err(TxnError::QuorumRequired {
                controls: required_controls.to_vec(),
                reason: format!(
                    "invalid quorum threshold {}-of-{}",
                    self.threshold_m, self.total_n
                ),
            });
        }

        let approved_set: BTreeSet<&str> = self
            .approved_control_ids
            .iter()
            .map(String::as_str)
            .collect();
        let missing: Vec<String> = required_controls
            .iter()
            .filter(|cid| !approved_set.contains(cid.as_str()))
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(TxnError::QuorumRequired {
                controls: missing,
                reason: String::from("IntentSeal does not cover all irreversible/quorum controls"),
            });
        }

        let trusted_hex: Option<BTreeSet<String>> = trusted_approver_keys.map(|keys| {
            keys.iter()
                .map(|k| hex::encode(k.to_bytes()))
                .collect::<BTreeSet<String>>()
        });

        let msg = self.signing_message_for_domain(domain)?;
        let mut distinct_valid_signers: BTreeSet<String> = BTreeSet::new();

        for approval in &self.approvals {
            let pk_bytes = hex::decode(&approval.public_key_hex).map_err(|e| {
                TxnError::SignatureVerificationFailed(format!(
                    "invalid approver public key hex: {e}"
                ))
            })?;
            let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
                TxnError::SignatureVerificationFailed(String::from(
                    "approver public key must be 32 bytes",
                ))
            })?;
            let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|e| {
                TxnError::SignatureVerificationFailed(format!("invalid Ed25519 public key: {e}"))
            })?;

            if let Some(allowed) = &trusted_hex {
                let normalized = hex::encode(vk.to_bytes());
                if !allowed.contains(&normalized) {
                    return Err(TxnError::SignatureVerificationFailed(format!(
                        "approver '{}' public key is not in trusted quorum keyset",
                        approval.approver_id
                    )));
                }
            }

            let sig_bytes = hex::decode(&approval.signature_ed25519).map_err(|e| {
                TxnError::SignatureVerificationFailed(format!("invalid signature hex: {e}"))
            })?;
            let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
                TxnError::SignatureVerificationFailed(String::from(
                    "Ed25519 signature must be 64 bytes",
                ))
            })?;
            let sig = Signature::from_bytes(&sig_arr);

            vk.verify_strict(&msg, &sig).map_err(|e| {
                TxnError::SignatureVerificationFailed(format!(
                    "IntentSeal signature failed verify_strict for '{}': {e}",
                    approval.approver_id
                ))
            })?;

            distinct_valid_signers.insert(hex::encode(vk.to_bytes()));
        }

        if distinct_valid_signers.len() < usize::from(self.threshold_m) {
            return Err(TxnError::QuorumRequired {
                controls: required_controls.to_vec(),
                reason: format!(
                    "IntentSeal has {} distinct valid signatures, requires threshold {}",
                    distinct_valid_signers.len(),
                    self.threshold_m
                ),
            });
        }

        Ok(())
    }

    fn signing_message(&self) -> Result<Vec<u8>, TxnError> {
        let domain = if self.schema_version == LEGACY_INTENT_SEAL_SCHEMA_VERSION {
            LEGACY_INTENT_SEAL_DOMAIN
        } else {
            INTENT_SEAL_DOMAIN
        };
        self.signing_message_for_domain(domain)
    }

    fn signing_message_for_domain(&self, domain: &[u8]) -> Result<Vec<u8>, TxnError> {
        let payload = IntentSealSigningPayload {
            schema_version: &self.schema_version,
            playbook_blake3: &self.playbook_blake3,
            approved_control_ids: &self.approved_control_ids,
            threshold_m: self.threshold_m,
            total_n: self.total_n,
            issued_at_unix: self.issued_at_unix,
            justification: &self.justification,
        };
        let canon = canonical_json(&payload)?;
        let digest = domain_digest(domain, &[canon.as_bytes()]);
        let mut msg = Vec::with_capacity(domain.len() + 128);
        msg.extend_from_slice(domain);
        msg.extend_from_slice(digest.blake3.as_bytes());
        msg.extend_from_slice(digest.sha256.as_bytes());
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shearwall_core::{
        BlastRadius, ComputeTier, ControlDomain, ExecutionPhase, HardeningProfile, Severity,
    };

    fn dummy_ssh_playbook() -> HardeningPlaybook {
        HardeningPlaybook {
            tier: ComputeTier::T2WorkstationServer,
            profile: HardeningProfile::L2Hardened,
            regulation_filter: Vec::new(),
            steps: vec![PlaybookStep {
                order_index: 0,
                control_id: String::from("SW-AUTH-007"),
                title: String::from("Disable sshd PasswordAuthentication"),
                domain: ControlDomain::IdentityPamSsh,
                phase: ExecutionPhase::IdentityAndAuth,
                severity: Severity::Critical,
                blast_radius: BlastRadius::HIGH,
                disposition: ControlDisposition::Enforced,
                quorum_gate: HumanQuorumGate::OperatorCanary,
                reversible: true,
                reboot_required: false,
                adapted_target: None,
                promoted_by: Vec::new(),
                depends_on: Vec::new(),
                remediations: Vec::new(),
                rollback_note: String::new(),
            }],
            justifications: Vec::new(),
            not_applicable_ids: Vec::new(),
            gated_quorum_ids: Vec::new(),
            cumulative_blast_radius: 75,
            max_blast_radius: BlastRadius::HIGH,
            reboot_required: false,
            ssh_canary_required: true,
        }
    }

    #[test]
    fn ssh_canary_rejects_invalid_backup_port_and_short_window() {
        let pb = dummy_ssh_playbook();
        let root = std::env::temp_dir();

        assert!(matches!(
            SshCanaryGuard::evaluate(
                &pb,
                &SshCanaryConfig {
                    backup_ssh_port: Some(22),
                    confirm_canary: true,
                    ..SshCanaryConfig::default()
                },
                &root,
            ),
            Err(TxnError::SshCanaryBlocked { .. })
        ));

        assert!(matches!(
            SshCanaryGuard::evaluate(
                &pb,
                &SshCanaryConfig {
                    recovery_window_secs: Some(5),
                    ..SshCanaryConfig::default()
                },
                &root,
            ),
            Err(TxnError::SshCanaryBlocked { .. })
        ));
    }

    #[test]
    fn intent_seal_rejects_duplicate_signer_and_untrusted_key() {
        let k1 = SigningKey::from_bytes(&[1u8; 32]);
        let k2 = SigningKey::from_bytes(&[2u8; 32]);
        let rogue = SigningKey::from_bytes(&[99u8; 32]);

        let dup_seal = IntentSeal::create_signed(
            "abc123",
            vec![String::from("SW-MCU-003")],
            2,
            2,
            1_700_000_000,
            "duplicate signer attempt",
            &[("ops-a", &k1), ("ops-b", &k1)],
        )
        .unwrap();
        assert!(matches!(
            dup_seal.verify("abc123", &[String::from("SW-MCU-003")], None),
            Err(TxnError::QuorumRequired { .. })
        ));

        let rogue_seal = IntentSeal::create_signed(
            "abc123",
            vec![String::from("SW-MCU-003")],
            2,
            2,
            1_700_000_000,
            "rogue key attempt",
            &[("ops-a", &k1), ("rogue", &rogue)],
        )
        .unwrap();
        assert!(matches!(
            rogue_seal.verify(
                "abc123",
                &[String::from("SW-MCU-003")],
                Some(&[k1.verifying_key(), k2.verifying_key()]),
            ),
            Err(TxnError::SignatureVerificationFailed(_))
        ));
    }
}
