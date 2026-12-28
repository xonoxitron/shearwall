#![forbid(unsafe_code)]
//! `shearwall-txn`: Atomic hardening transaction engine, SSH anti-lockout canary guard,
//! irreversible hardware / SL5 human quorum token (`IntentSeal`), Ed25519 signed receipts
//! (`shearwall.receipt/v1`), byte-exact rollback journaling, and independent offline
//! cryptographic evidence bundle verification (`EvidenceVerifier`).

pub mod canary;
pub mod error;
pub mod evidence;
pub mod path_guard;
pub mod transaction;

pub use canary::{
    is_quorum_required_step, quorum_required_controls, IntentSeal, QuorumApproval, SshCanaryConfig,
    SshCanaryGuard, SshCanaryStatus, INTENT_SEAL_DOMAIN, INTENT_SEAL_SCHEMA_VERSION,
    MAX_CANARY_RECOVERY_WINDOW_SECS, MIN_CANARY_RECOVERY_WINDOW_SECS,
};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
pub use error::TxnError;
pub use evidence::{
    generate_signing_key_with_rng, signing_key_from_seed, verifying_key_from_hex,
    verifying_key_to_hex, EvidenceVerificationResult, EvidenceVerifier,
};
pub use path_guard::{atomic_write_scoped, remove_scoped_file, resolve_scoped_path};
pub use shearwall_core;
pub use transaction::{
    compute_playbook_blake3, derive_planned_writes, CommitOptions, DryRunDiff, FileDiffEntry,
    FileJournalRecord, PlannedFileWrite, RollbackSummary, SignedReceipt, TransactionEngine,
    RECEIPT_SCHEMA_VERSION, RECEIPT_SIGNING_DOMAIN,
};
