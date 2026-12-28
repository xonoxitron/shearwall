//! Atomic hardening transaction engine (`TransactionEngine`), dry-run unified diffs,
//! rollback journal with dual `SHA-256` + `BLAKE3` pre-state digests, Ed25519 signed
//! receipts (`shearwall.receipt/v1`), and byte-exact transactional rollback.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use shearwall_core::{
    blake3_hex, canonical_json, domain_digest, sha256_hex, ArtifactFormat, BlastRadius,
    ControlDisposition, HardeningPlaybook,
};

use crate::canary::{quorum_required_controls, IntentSeal, SshCanaryConfig, SshCanaryGuard};
use crate::error::TxnError;
use crate::path_guard::{atomic_write_scoped, remove_scoped_file, resolve_scoped_path};

/// Canonical schema identifier for signed hardening transaction receipts.
pub const RECEIPT_SCHEMA_VERSION: &str = "shearwall.receipt/v1";

/// Domain separator bound into every Ed25519 transaction receipt signature.
pub const RECEIPT_SIGNING_DOMAIN: &[u8] = b"shearwall.receipt/v1\0";

/// Single planned configuration write produced from a [`HardeningPlaybook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedFileWrite {
    /// Target path strictly relative to `root_dir` (for example, `"etc/sysctl.d/99-shearwall.conf"`).
    pub relative_path: String,
    /// Control IDs contributing snippets to this file.
    pub control_ids: Vec<String>,
    /// Exact UTF-8 file contents to write atomically.
    pub content: String,
}

/// Before/after diff record for one target file computed during dry-run planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiffEntry {
    /// Target path strictly relative to `root_dir`.
    pub relative_path: String,
    /// Whether the target file existed prior to commit.
    pub existed_before: bool,
    /// Original file content if it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_content: Option<String>,
    /// Target post-hardening file content.
    pub after_content: String,
    /// Original `SHA-256` digest if the file existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_sha256: Option<String>,
    /// Target `SHA-256` digest.
    pub after_sha256: String,
    /// Deterministic unified diff (`--- before` / `+++ after`).
    pub unified_diff: String,
    /// Control IDs modifying this file.
    pub control_ids: Vec<String>,
}

/// Complete non-destructive dry-run preview returned by [`TransactionEngine::plan_dry_run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunDiff {
    /// Canonical `BLAKE3` digest of the planned [`HardeningPlaybook`].
    pub playbook_blake3: String,
    /// Number of executable steps in the playbook.
    pub total_steps: usize,
    /// Exact per-file diffs ordered deterministically by relative path.
    pub file_diffs: Vec<FileDiffEntry>,
    /// Control IDs flagged by the SSH anti-lockout canary guard.
    pub anti_lockout_controls: Vec<String>,
    /// Control IDs flagged as irreversible / requiring a verified human quorum [`IntentSeal`].
    pub quorum_required_controls: Vec<String>,
    /// Whether committing this playbook requires a reboot.
    pub reboot_required: bool,
    /// Highest operational blast radius across planned steps.
    pub max_blast_radius: BlastRadius,
}

/// Per-file cryptographic journal entry embedded inside [`SignedReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileJournalRecord {
    /// Target path strictly relative to `root_dir`.
    pub relative_path: String,
    /// Whether the target file existed before commit.
    pub existed_before: bool,
    /// Original file `SHA-256` hex digest (if `existed_before == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_sha256: Option<String>,
    /// Original file `BLAKE3` hex digest (if `existed_before == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_blake3: Option<String>,
    /// Post-commit file `SHA-256` hex digest.
    pub after_sha256: String,
    /// Post-commit file `BLAKE3` hex digest.
    pub after_blake3: String,
    /// Backup blob filename stored inside `<journal_dir>/<txn_id>/blobs/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_blob_name: Option<String>,
}

/// Options governing [`TransactionEngine::commit_transaction`].
#[derive(Debug, Clone, Default)]
pub struct CommitOptions {
    /// SSH anti-lockout canary guard parameters.
    pub ssh_canary: SshCanaryConfig,
    /// Optional human quorum [`IntentSeal`] authorizing irreversible or SL5 controls.
    pub intent_seal: Option<IntentSeal>,
    /// Mandatory pinned allowlist of trusted Ed25519 verifying keys for [`IntentSeal`] verification
    /// whenever irreversible or quorum-gated controls are committed (fail-closed P0-2 invariant).
    pub trusted_quorum_keys: Option<Vec<VerifyingKey>>,
    /// Explicitly permits self-embedded quorum keys ONLY for non-production sandbox testing;
    /// stamped visibly as `"insecure_dev"` inside the signed receipt.
    pub allow_insecure_dev_quorum: bool,
    /// Optional explicit planned writes overriding default remediation artifact path mapping.
    pub explicit_writes: Option<Vec<PlannedFileWrite>>,
    /// Optional deterministic commit timestamp (UNIX epoch seconds).
    pub committed_at_unix: Option<u64>,
}

/// Canonical unsigned payload hashed and signed for [`SignedReceipt`].
#[derive(Serialize)]
struct ReceiptSigningPayload<'a> {
    schema_version: &'a str,
    txn_id: &'a str,
    committed_at_unix: u64,
    playbook_blake3: &'a str,
    applied_control_ids: &'a [String],
    anti_lockout_guard_status: &'a str,
    quorum_seal_blake3: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quorum_trust_mode: Option<&'a str>,
    file_records: &'a [FileJournalRecord],
}

/// Cryptographically signed atomic hardening transaction receipt (`shearwall.receipt/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReceipt {
    /// Schema identifier (`"shearwall.receipt/v1"`).
    pub schema_version: String,
    /// Deterministic transaction identifier (`txn-<16hex>`).
    pub txn_id: String,
    /// UTC commit timestamp (UNIX epoch seconds).
    pub committed_at_unix: u64,
    /// Canonical `BLAKE3` digest of the committed [`HardeningPlaybook`].
    pub playbook_blake3: String,
    /// Sorted list of applied control IDs.
    pub applied_control_ids: Vec<String>,
    /// SSH anti-lockout guard evaluation status string.
    pub anti_lockout_guard_status: String,
    /// Optional canonical `BLAKE3` digest of the verified [`IntentSeal`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quorum_seal_blake3: Option<String>,
    /// Optional quorum trust verification mode (`"trusted_keyset"` or `"insecure_dev"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quorum_trust_mode: Option<String>,
    /// Per-file pre-state and post-state cryptographic hashes and backup blob references.
    pub file_records: Vec<FileJournalRecord>,
    /// Canonical RFC 8785 JCS `BLAKE3` digest over the unsigned receipt payload.
    pub payload_blake3: String,
    /// Canonical RFC 8785 JCS `SHA-256` digest over the unsigned receipt payload.
    pub payload_sha256: String,
    /// Lowercase 64-character hex Ed25519 public key of the receipt signer.
    pub signer_public_key_hex: String,
    /// Lowercase 128-character hex Ed25519 signature over domain + payload digests.
    pub signature_ed25519: String,
}

/// Summary returned by [`TransactionEngine::rollback_transaction`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackSummary {
    /// Rolled-back transaction identifier.
    pub txn_id: String,
    /// Pre-existing files restored byte-for-byte from verified journal blobs.
    pub restored_files: Vec<String>,
    /// Newly created files cleanly removed during rollback.
    pub removed_created_files: Vec<String>,
    /// Number of pre-state `SHA-256` + `BLAKE3` hash checks verified.
    pub verified_pre_state_hashes: usize,
    /// Confirmation that the Ed25519 receipt signature passed `verify_strict`.
    pub receipt_signature_valid: bool,
}

/// Atomic hardening transaction manager with SSH anti-lockout canary, irreversible
/// quorum gate, rollback journaling, and Ed25519 cryptographic receipts.
pub struct TransactionEngine;

impl TransactionEngine {
    /// Computes an exact, non-destructive [`DryRunDiff`] for `playbook` against `root_dir`,
    /// flagging every `anti_lockout` and `requires_quorum` control without modifying disk.
    pub fn plan_dry_run(
        playbook: &HardeningPlaybook,
        root_dir: &Path,
    ) -> Result<DryRunDiff, TxnError> {
        let writes = derive_planned_writes(playbook);
        Self::plan_dry_run_with_writes(playbook, root_dir, &writes)
    }

    /// Computes a [`DryRunDiff`] using caller-supplied [`PlannedFileWrite`] targets.
    pub fn plan_dry_run_with_writes(
        playbook: &HardeningPlaybook,
        root_dir: &Path,
        writes: &[PlannedFileWrite],
    ) -> Result<DryRunDiff, TxnError> {
        let playbook_blake3 = compute_playbook_blake3(playbook)?;
        let anti_lockout_controls = SshCanaryGuard::guarded_controls(playbook);
        let quorum_controls = quorum_required_controls(playbook);

        let mut file_diffs = Vec::with_capacity(writes.len());
        for write in writes {
            let resolved = resolve_scoped_path(root_dir, &write.relative_path)?;
            let (existed_before, before_content, before_sha256) = if resolved.exists() {
                let bytes = fs::read(&resolved).map_err(|e| TxnError::io(&resolved, &e))?;
                let digest = sha256_hex(&bytes);
                let text = String::from_utf8_lossy(&bytes).into_owned();
                (true, Some(text), Some(digest))
            } else {
                (false, None, None)
            };

            let after_sha256 = sha256_hex(write.content.as_bytes());
            let unified_diff = build_unified_diff(
                &write.relative_path,
                before_content.as_deref().unwrap_or(""),
                &write.content,
            );

            file_diffs.push(FileDiffEntry {
                relative_path: write.relative_path.clone(),
                existed_before,
                before_content,
                after_content: write.content.clone(),
                before_sha256,
                after_sha256,
                unified_diff,
                control_ids: write.control_ids.clone(),
            });
        }

        file_diffs.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

        Ok(DryRunDiff {
            playbook_blake3,
            total_steps: playbook.steps.len(),
            file_diffs,
            anti_lockout_controls,
            quorum_required_controls: quorum_controls,
            reboot_required: playbook.reboot_required,
            max_blast_radius: playbook.max_blast_radius,
        })
    }

    /// Atomically commits `playbook` within `root_dir`, writing a dual-hash rollback journal
    /// under `journal_dir`, enforcing SSH anti-lockout and quorum gates, and returning an
    /// Ed25519-signed [`SignedReceipt`].
    pub fn commit_transaction(
        playbook: &HardeningPlaybook,
        root_dir: &Path,
        journal_dir: &Path,
        opts: &CommitOptions,
        signing_key: &SigningKey,
    ) -> Result<SignedReceipt, TxnError> {
        let playbook_blake3 = compute_playbook_blake3(playbook)?;

        // 1. Enforce SSH anti-lockout canary guard.
        let canary_status = SshCanaryGuard::evaluate(playbook, &opts.ssh_canary, root_dir)?;

        // 2. Enforce irreversible hardware / SL5 human quorum gate (P0-2 fail-closed!).
        let required_quorum = quorum_required_controls(playbook);
        let (quorum_seal_blake3, quorum_trust_mode) = if !required_quorum.is_empty() {
            let Some(seal) = &opts.intent_seal else {
                return Err(TxnError::QuorumRequired {
                    controls: required_quorum,
                    reason: String::from(
                        "playbook contains irreversible or SL5 quorum controls; supply verified IntentSeal/v1",
                    ),
                });
            };
            let trusted_keys = opts
                .trusted_quorum_keys
                .as_deref()
                .filter(|keys| !keys.is_empty());
            if trusted_keys.is_none() && !opts.allow_insecure_dev_quorum {
                return Err(TxnError::QuorumRequired {
                    controls: required_quorum,
                    reason: String::from(
                        "refusing untrusted self-signed IntentSeal: supply --trusted-quorum-keys <FILE> (or explicit --insecure-dev-quorum for local sandbox tests)",
                    ),
                });
            }
            seal.verify(&playbook_blake3, &required_quorum, trusted_keys)?;
            let mode = if trusted_keys.is_some() {
                String::from("trusted_keyset")
            } else {
                String::from("insecure_dev")
            };
            (Some(seal.canonical_blake3()?), Some(mode))
        } else {
            (None, None)
        };

        // 3. Resolve all planned writes and pre-validate scoped paths before mutating disk.
        let writes = opts
            .explicit_writes
            .clone()
            .unwrap_or_else(|| derive_planned_writes(playbook));
        for write in &writes {
            let _ = resolve_scoped_path(root_dir, &write.relative_path)?;
        }

        let committed_at_unix = opts.committed_at_unix.unwrap_or_else(current_unix_secs);
        let txn_seed = domain_digest(
            b"shearwall.txn-id/v1\0",
            &[
                playbook_blake3.as_bytes(),
                &committed_at_unix.to_le_bytes(),
                &signing_key.verifying_key().to_bytes(),
            ],
        );
        let txn_id = format!("txn-{}", &txn_seed.blake3[..16]);

        let txn_journal_dir = journal_dir.join(&txn_id);
        let blobs_dir = txn_journal_dir.join("blobs");
        fs::create_dir_all(&blobs_dir).map_err(|e| TxnError::io(&blobs_dir, &e))?;

        // 4. Snapshot pre-state files with SHA-256 + BLAKE3 into journal blobs BEFORE writing.
        let mut file_records = Vec::with_capacity(writes.len());
        let mut applied_controls: Vec<String> = Vec::new();

        for (idx, write) in writes.iter().enumerate() {
            let target = resolve_scoped_path(root_dir, &write.relative_path)?;
            let (existed_before, before_sha256, before_blake3, backup_blob_name) =
                if target.exists() {
                    let orig_bytes = fs::read(&target).map_err(|e| TxnError::io(&target, &e))?;
                    let b_sha = sha256_hex(&orig_bytes);
                    let b_b3 = blake3_hex(&orig_bytes);
                    let blob_name = format!("blob_{idx:04}_{}.bak", &b_b3[..12]);
                    let blob_path = blobs_dir.join(&blob_name);
                    fs::write(&blob_path, &orig_bytes).map_err(|e| TxnError::io(&blob_path, &e))?;
                    (true, Some(b_sha), Some(b_b3), Some(blob_name))
                } else {
                    (false, None, None, None)
                };

            let after_bytes = write.content.as_bytes();
            let after_sha256 = sha256_hex(after_bytes);
            let after_blake3 = blake3_hex(after_bytes);

            file_records.push(FileJournalRecord {
                relative_path: write.relative_path.clone(),
                existed_before,
                before_sha256,
                before_blake3,
                after_sha256,
                after_blake3,
                backup_blob_name,
            });
            applied_controls.extend(write.control_ids.iter().cloned());
        }

        // 5. Commit every planned file atomically (temp-file + sync_all + rename).
        for write in &writes {
            let _ = atomic_write_scoped(root_dir, &write.relative_path, write.content.as_bytes())?;
        }

        applied_controls.sort();
        applied_controls.dedup();

        // 6. Sign canonical RFC 8785 JCS receipt payload with Ed25519.
        let unsigned = ReceiptSigningPayload {
            schema_version: RECEIPT_SCHEMA_VERSION,
            txn_id: &txn_id,
            committed_at_unix,
            playbook_blake3: &playbook_blake3,
            applied_control_ids: &applied_controls,
            anti_lockout_guard_status: &canary_status.status_summary,
            quorum_seal_blake3: &quorum_seal_blake3,
            quorum_trust_mode: quorum_trust_mode.as_deref(),
            file_records: &file_records,
        };
        let canon = canonical_json(&unsigned)?;
        let payload_blake3 = blake3_hex(canon.as_bytes());
        let payload_sha256 = sha256_hex(canon.as_bytes());

        let sig_msg = receipt_signing_message(&payload_blake3, &payload_sha256);
        let signature = signing_key.sign(&sig_msg);
        let signer_public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());

        let receipt = SignedReceipt {
            schema_version: String::from(RECEIPT_SCHEMA_VERSION),
            txn_id,
            committed_at_unix,
            playbook_blake3,
            applied_control_ids: applied_controls,
            anti_lockout_guard_status: canary_status.status_summary,
            quorum_seal_blake3,
            quorum_trust_mode,
            file_records,
            payload_blake3,
            payload_sha256,
            signer_public_key_hex,
            signature_ed25519: hex::encode(signature.to_bytes()),
        };

        let receipt_path = txn_journal_dir.join("receipt.json");
        let receipt_json = canonical_json(&receipt)?;
        fs::write(&receipt_path, receipt_json.as_bytes())
            .map_err(|e| TxnError::io(&receipt_path, &e))?;

        Ok(receipt)
    }

    /// Independently verifies a [`SignedReceipt`]'s schema, canonical `BLAKE3` + `SHA-256`
    /// payload digests, and `Ed25519 verify_strict` signature.
    pub fn verify_receipt(
        receipt: &SignedReceipt,
        expected_verifying_key: Option<&VerifyingKey>,
    ) -> Result<(), TxnError> {
        if receipt.schema_version != RECEIPT_SCHEMA_VERSION {
            return Err(TxnError::InvalidReceipt(format!(
                "invalid schema_version '{}', expected '{RECEIPT_SCHEMA_VERSION}'",
                receipt.schema_version
            )));
        }

        let unsigned = ReceiptSigningPayload {
            schema_version: &receipt.schema_version,
            txn_id: &receipt.txn_id,
            committed_at_unix: receipt.committed_at_unix,
            playbook_blake3: &receipt.playbook_blake3,
            applied_control_ids: &receipt.applied_control_ids,
            anti_lockout_guard_status: &receipt.anti_lockout_guard_status,
            quorum_seal_blake3: &receipt.quorum_seal_blake3,
            quorum_trust_mode: receipt.quorum_trust_mode.as_deref(),
            file_records: &receipt.file_records,
        };
        let canon = canonical_json(&unsigned)?;
        let recomputed_b3 = blake3_hex(canon.as_bytes());
        let recomputed_s256 = sha256_hex(canon.as_bytes());

        if recomputed_b3 != receipt.payload_blake3 {
            return Err(TxnError::HashMismatch {
                artifact: String::from("receipt.payload_blake3"),
                expected: receipt.payload_blake3.clone(),
                actual: recomputed_b3,
            });
        }
        if recomputed_s256 != receipt.payload_sha256 {
            return Err(TxnError::HashMismatch {
                artifact: String::from("receipt.payload_sha256"),
                expected: receipt.payload_sha256.clone(),
                actual: recomputed_s256,
            });
        }

        let embedded_pk_bytes = hex::decode(&receipt.signer_public_key_hex).map_err(|e| {
            TxnError::SignatureVerificationFailed(format!("invalid signer_public_key_hex: {e}"))
        })?;
        let embedded_pk_arr: [u8; 32] = embedded_pk_bytes.try_into().map_err(|_| {
            TxnError::SignatureVerificationFailed(String::from(
                "signer public key must be 32 bytes",
            ))
        })?;
        let embedded_vk = VerifyingKey::from_bytes(&embedded_pk_arr).map_err(|e| {
            TxnError::SignatureVerificationFailed(format!("malformed Ed25519 public key: {e}"))
        })?;

        let verify_vk = if let Some(expected_vk) = expected_verifying_key {
            if expected_vk.to_bytes() != embedded_vk.to_bytes() {
                return Err(TxnError::SignatureVerificationFailed(String::from(
                    "receipt signer_public_key_hex does not match expected verifying key",
                )));
            }
            expected_vk
        } else {
            &embedded_vk
        };

        let sig_bytes = hex::decode(&receipt.signature_ed25519).map_err(|e| {
            TxnError::SignatureVerificationFailed(format!("invalid signature_ed25519 hex: {e}"))
        })?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            TxnError::SignatureVerificationFailed(String::from(
                "Ed25519 signature must be 64 bytes",
            ))
        })?;
        let sig = Signature::from_bytes(&sig_arr);

        let sig_msg = receipt_signing_message(&receipt.payload_blake3, &receipt.payload_sha256);
        verify_vk.verify_strict(&sig_msg, &sig).map_err(|e| {
            TxnError::SignatureVerificationFailed(format!(
                "receipt Ed25519 verify_strict failed: {e}"
            ))
        })?;

        Ok(())
    }

    /// Verifies `receipt`'s Ed25519 signature and every pre-state backup blob's dual
    /// `SHA-256` + `BLAKE3` hashes, then atomically restores the exact byte-for-byte
    /// pre-transaction state inside `root_dir`.
    pub fn rollback_transaction(
        receipt: &SignedReceipt,
        journal_dir: &Path,
        root_dir: &Path,
        expected_verifying_key: Option<&VerifyingKey>,
    ) -> Result<RollbackSummary, TxnError> {
        Self::verify_receipt(receipt, expected_verifying_key)?;

        let blobs_dir = journal_dir.join(&receipt.txn_id).join("blobs");
        if !journal_dir.join(&receipt.txn_id).exists() {
            return Err(TxnError::JournalMissing(journal_dir.join(&receipt.txn_id)));
        }

        // Pre-verify ALL backup blobs BEFORE restoring any file (fail-closed atomicity).
        let mut verified_blobs: Vec<(&FileJournalRecord, Option<Vec<u8>>)> =
            Vec::with_capacity(receipt.file_records.len());
        let mut verified_count = 0usize;

        for rec in &receipt.file_records {
            let _ = resolve_scoped_path(root_dir, &rec.relative_path)?;
            if rec.existed_before {
                let Some(blob_name) = &rec.backup_blob_name else {
                    return Err(TxnError::InvalidReceipt(format!(
                        "missing backup_blob_name for pre-existing file '{}'",
                        rec.relative_path
                    )));
                };
                let blob_path = blobs_dir.join(blob_name);
                if !blob_path.exists() {
                    return Err(TxnError::JournalMissing(blob_path));
                }
                let bytes = fs::read(&blob_path).map_err(|e| TxnError::io(&blob_path, &e))?;
                let actual_sha = sha256_hex(&bytes);
                let actual_b3 = blake3_hex(&bytes);

                if let Some(expected_sha) = &rec.before_sha256 {
                    if &actual_sha != expected_sha {
                        return Err(TxnError::HashMismatch {
                            artifact: format!("backup:{blob_name}:sha256"),
                            expected: expected_sha.clone(),
                            actual: actual_sha,
                        });
                    }
                }
                if let Some(expected_b3) = &rec.before_blake3 {
                    if &actual_b3 != expected_b3 {
                        return Err(TxnError::HashMismatch {
                            artifact: format!("backup:{blob_name}:blake3"),
                            expected: expected_b3.clone(),
                            actual: actual_b3,
                        });
                    }
                }
                verified_count += 1;
                verified_blobs.push((rec, Some(bytes)));
            } else {
                verified_blobs.push((rec, None));
            }
        }

        let mut restored_files = Vec::new();
        let mut removed_created_files = Vec::new();

        for (rec, maybe_bytes) in verified_blobs {
            if let Some(orig_bytes) = maybe_bytes {
                let restored_path = atomic_write_scoped(root_dir, &rec.relative_path, &orig_bytes)?;
                // Verify restored file matches exact pre-state hash.
                let readback =
                    fs::read(&restored_path).map_err(|e| TxnError::io(&restored_path, &e))?;
                if let Some(expected_sha) = &rec.before_sha256 {
                    let rb_sha = sha256_hex(&readback);
                    if &rb_sha != expected_sha {
                        return Err(TxnError::HashMismatch {
                            artifact: format!("restored:{}", rec.relative_path),
                            expected: expected_sha.clone(),
                            actual: rb_sha,
                        });
                    }
                }
                restored_files.push(rec.relative_path.clone());
            } else if remove_scoped_file(root_dir, &rec.relative_path)? {
                removed_created_files.push(rec.relative_path.clone());
            }
        }

        Ok(RollbackSummary {
            txn_id: receipt.txn_id.clone(),
            restored_files,
            removed_created_files,
            verified_pre_state_hashes: verified_count,
            receipt_signature_valid: true,
        })
    }
}

/// Computes the canonical `BLAKE3` digest of a [`HardeningPlaybook`].
pub fn compute_playbook_blake3(playbook: &HardeningPlaybook) -> Result<String, TxnError> {
    let canon = canonical_json(playbook)?;
    Ok(blake3_hex(canon.as_bytes()))
}

/// Maps playbook remediation snippets into deterministic relative target file writes.
#[must_use]
pub fn derive_planned_writes(playbook: &HardeningPlaybook) -> Vec<PlannedFileWrite> {
    struct Bucket {
        control_ids: Vec<String>,
        lines: Vec<String>,
    }

    let mut buckets: BTreeMap<String, Bucket> = BTreeMap::new();

    for step in &playbook.steps {
        if step.disposition == ControlDisposition::NotApplicable {
            continue;
        }
        if step.remediations.is_empty() {
            continue;
        }
        for artifact in &step.remediations {
            let rel_path = map_format_to_relative_path(&artifact.target_format);
            let bucket = buckets.entry(rel_path).or_insert_with(|| Bucket {
                control_ids: Vec::new(),
                lines: vec![String::from(
                    "# Generated atomically by SHEARWALL TransactionEngine",
                )],
            });
            if !bucket.control_ids.contains(&step.control_id) {
                bucket.control_ids.push(step.control_id.clone());
            }
            bucket
                .lines
                .push(format!("# [{}] {}", step.control_id, step.title));
            bucket.lines.push(artifact.snippet.trim().to_string());
        }
    }

    buckets
        .into_iter()
        .map(|(relative_path, mut b)| {
            b.control_ids.sort();
            let mut content = b.lines.join("\n");
            if !content.ends_with('\n') {
                content.push('\n');
            }
            PlannedFileWrite {
                relative_path,
                control_ids: b.control_ids,
                content,
            }
        })
        .collect()
}

fn map_format_to_relative_path(target_format: &str) -> String {
    if let Ok(fmt) = ArtifactFormat::from_slug(target_format) {
        return fmt.canonical_relative_path().to_string();
    }
    let safe: String = target_format
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let slug = if safe.is_empty() {
        String::from("policy")
    } else {
        safe
    };
    format!("etc/shearwall/{slug}.conf")
}

fn receipt_signing_message(payload_blake3: &str, payload_sha256: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(RECEIPT_SIGNING_DOMAIN.len() + 128);
    msg.extend_from_slice(RECEIPT_SIGNING_DOMAIN);
    msg.extend_from_slice(payload_blake3.as_bytes());
    msg.extend_from_slice(payload_sha256.as_bytes());
    msg
}

fn build_unified_diff(rel_path: &str, before: &str, after: &str) -> String {
    let mut out = format!("--- a/{rel_path}\n+++ b/{rel_path}\n");
    let before_lines: Vec<&str> = before.lines().collect();
    let after_lines: Vec<&str> = after.lines().collect();
    if before_lines == after_lines {
        out.push_str("@@ no changes @@\n");
        return out;
    }
    out.push_str(&format!(
        "@@ -1,{} +1,{} @@\n",
        before_lines.len(),
        after_lines.len()
    ));
    for line in before_lines {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in after_lines {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shearwall_core::{
        ComputeTier, ControlDomain, ExecutionPhase, HardeningProfile, HumanQuorumGate,
        PlaybookStep, RemediationArtifact, Severity,
    };
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TXN_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct SandboxDir(PathBuf);
    impl SandboxDir {
        fn new(tag: &str) -> Self {
            let n = TXN_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "shearwall_txn_test_{}_{}_{}",
                tag,
                std::process::id(),
                n
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for SandboxDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct StepSpec<'a> {
        id: &'a str,
        title: &'a str,
        domain: ControlDomain,
        blast: u8,
        reversible: bool,
        gate: HumanQuorumGate,
        format: &'a str,
        snippet: &'a str,
    }

    fn make_step(spec: StepSpec<'_>) -> PlaybookStep {
        PlaybookStep {
            order_index: 0,
            control_id: spec.id.to_string(),
            title: spec.title.to_string(),
            domain: spec.domain,
            phase: ExecutionPhase::KernelAndMemory,
            severity: Severity::High,
            blast_radius: BlastRadius::new(spec.blast),
            disposition: if spec.gate == HumanQuorumGate::RequiresHumanQuorum {
                ControlDisposition::GatedRequiresQuorum
            } else {
                ControlDisposition::Enforced
            },
            quorum_gate: spec.gate,
            reversible: spec.reversible,
            reboot_required: false,
            adapted_target: None,
            promoted_by: Vec::new(),
            depends_on: Vec::new(),
            remediations: vec![RemediationArtifact {
                target_format: spec.format.to_string(),
                snippet: spec.snippet.to_string(),
                rollback_hint: String::from("restore backup"),
            }],
            rollback_note: String::from("restore backup"),
        }
    }

    fn make_playbook(steps: Vec<PlaybookStep>, ssh_canary_required: bool) -> HardeningPlaybook {
        let gated_quorum_ids: Vec<String> = steps
            .iter()
            .filter(|s| s.quorum_gate == HumanQuorumGate::RequiresHumanQuorum)
            .map(|s| s.control_id.clone())
            .collect();
        HardeningPlaybook {
            tier: ComputeTier::T2WorkstationServer,
            profile: HardeningProfile::L2Hardened,
            regulation_filter: Vec::new(),
            steps,
            justifications: Vec::new(),
            not_applicable_ids: Vec::new(),
            gated_quorum_ids,
            cumulative_blast_radius: 20,
            max_blast_radius: BlastRadius::LOW,
            reboot_required: false,
            ssh_canary_required,
        }
    }

    #[test]
    fn dry_run_commit_verify_and_exact_rollback_roundtrip() {
        let root = SandboxDir::new("root");
        let journal = SandboxDir::new("journal");
        let sysctl_dir = root.0.join("etc/sysctl.d");
        fs::create_dir_all(&sysctl_dir).unwrap();
        let original_bytes = b"kernel.kptr_restrict = 0\n";
        fs::write(sysctl_dir.join("99-shearwall.conf"), original_bytes).unwrap();

        let pb = make_playbook(
            vec![
                make_step(StepSpec {
                    id: "SW-KRN-008",
                    title: "Hide kernel pointers",
                    domain: ControlDomain::LinuxKernelKspp,
                    blast: 15,
                    reversible: true,
                    gate: HumanQuorumGate::None,
                    format: "sysctl",
                    snippet: "kernel.kptr_restrict = 2",
                }),
                make_step(StepSpec {
                    id: "SW-NET-001",
                    title: "Default drop ingress",
                    domain: ControlDomain::NetworkFirewallTls,
                    blast: 20,
                    reversible: true,
                    gate: HumanQuorumGate::None,
                    format: "nftables",
                    snippet: "table inet filter { chain input { policy drop; } }",
                }),
            ],
            false,
        );

        let diff = TransactionEngine::plan_dry_run(&pb, &root.0).unwrap();
        assert_eq!(diff.file_diffs.len(), 2);
        assert!(diff.anti_lockout_controls.is_empty());
        assert!(diff.quorum_required_controls.is_empty());

        let key = SigningKey::from_bytes(&[7u8; 32]);
        let receipt = TransactionEngine::commit_transaction(
            &pb,
            &root.0,
            &journal.0,
            &CommitOptions {
                committed_at_unix: Some(1_700_002_000),
                ..CommitOptions::default()
            },
            &key,
        )
        .unwrap();

        // Verify signed receipt with matching key and reject wrong key.
        assert!(TransactionEngine::verify_receipt(&receipt, Some(&key.verifying_key())).is_ok());
        let wrong_key = SigningKey::from_bytes(&[9u8; 32]);
        assert!(
            TransactionEngine::verify_receipt(&receipt, Some(&wrong_key.verifying_key())).is_err()
        );

        // Check files were written atomically.
        let after = fs::read_to_string(sysctl_dir.join("99-shearwall.conf")).unwrap();
        assert!(after.contains("kernel.kptr_restrict = 2"));
        assert!(root.0.join("etc/nftables.d/99-shearwall.conf").exists());

        // Rollback restores exact byte-for-byte original sysctl and removes created nftables file.
        let rb = TransactionEngine::rollback_transaction(
            &receipt,
            &journal.0,
            &root.0,
            Some(&key.verifying_key()),
        )
        .unwrap();
        assert!(rb.receipt_signature_valid);
        assert_eq!(rb.verified_pre_state_hashes, 1);
        assert_eq!(rb.restored_files, vec!["etc/sysctl.d/99-shearwall.conf"]);
        assert_eq!(
            rb.removed_created_files,
            vec!["etc/nftables.d/99-shearwall.conf"]
        );
        assert_eq!(
            fs::read(sysctl_dir.join("99-shearwall.conf")).unwrap(),
            original_bytes
        );
        assert!(!root.0.join("etc/nftables.d/99-shearwall.conf").exists());
    }

    #[test]
    fn ssh_canary_blocks_without_recovery_window_or_confirmation() {
        let root = SandboxDir::new("ssh_root");
        let journal = SandboxDir::new("ssh_journal");
        let pb = make_playbook(
            vec![make_step(StepSpec {
                id: "SW-AUTH-007",
                title: "Disable sshd PasswordAuthentication",
                domain: ControlDomain::IdentityPamSsh,
                blast: 65,
                reversible: true,
                gate: HumanQuorumGate::OperatorCanary,
                format: "sshd",
                snippet: "PasswordAuthentication no",
            })],
            true,
        );

        let key = SigningKey::from_bytes(&[11u8; 32]);
        let err = TransactionEngine::commit_transaction(
            &pb,
            &root.0,
            &journal.0,
            &CommitOptions::default(),
            &key,
        );
        assert!(matches!(err, Err(TxnError::SshCanaryBlocked { .. })));

        // Succeeds when recovery_window_secs is supplied.
        let ok = TransactionEngine::commit_transaction(
            &pb,
            &root.0,
            &journal.0,
            &CommitOptions {
                ssh_canary: SshCanaryConfig {
                    recovery_window_secs: Some(120),
                    ..SshCanaryConfig::default()
                },
                committed_at_unix: Some(1_700_002_100),
                ..CommitOptions::default()
            },
            &key,
        );
        assert!(ok.is_ok());
    }

    #[test]
    fn irreversible_step_blocks_until_verified_2_of_3_intent_seal() {
        let root = SandboxDir::new("quorum_root");
        let journal = SandboxDir::new("quorum_journal");
        let pb = make_playbook(
            vec![make_step(StepSpec {
                id: "SW-MCU-003",
                title: "Burn permanent eFuse JTAG lockout",
                domain: ControlDomain::McuHardwareRoot,
                blast: 95,
                reversible: false,
                gate: HumanQuorumGate::RequiresHumanQuorum,
                format: "sdkconfig",
                snippet: "CONFIG_SECURE_DISABLE_ROM_DL_MODE=y",
            })],
            false,
        );

        let txn_key = SigningKey::from_bytes(&[1u8; 32]);
        let blocked = TransactionEngine::commit_transaction(
            &pb,
            &root.0,
            &journal.0,
            &CommitOptions::default(),
            &txn_key,
        );
        assert!(matches!(blocked, Err(TxnError::QuorumRequired { .. })));

        let approver1 = SigningKey::from_bytes(&[2u8; 32]);
        let approver2 = SigningKey::from_bytes(&[3u8; 32]);
        let approver3 = SigningKey::from_bytes(&[4u8; 32]);
        let pb_hash = compute_playbook_blake3(&pb).unwrap();

        let seal = IntentSeal::create_signed(
            pb_hash,
            vec![String::from("SW-MCU-003")],
            2,
            3,
            1_700_002_200,
            "Production batch release sign-off",
            &[("sec-lead", &approver1), ("hw-lead", &approver2)],
        )
        .unwrap();

        let receipt = TransactionEngine::commit_transaction(
            &pb,
            &root.0,
            &journal.0,
            &CommitOptions {
                intent_seal: Some(seal),
                trusted_quorum_keys: Some(vec![
                    approver1.verifying_key(),
                    approver2.verifying_key(),
                    approver3.verifying_key(),
                ]),
                committed_at_unix: Some(1_700_002_201),
                ..CommitOptions::default()
            },
            &txn_key,
        )
        .unwrap();
        assert!(receipt.quorum_seal_blake3.is_some());
    }
}
