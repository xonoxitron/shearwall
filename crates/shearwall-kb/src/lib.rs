#![forbid(unsafe_code)]
//! `shearwall-kb`: Compile-time validated, embedded Silicon-to-Supercluster hardening
//! knowledge base, primary-literature bibliography, and built-in target reference profiles.
//!
//! All 29 TOML corpus files under `knowledge/` (`18` domains, `10` reference profiles, and
//! `1` master primary-sources bibliography) are verified and dual-hashed (`BLAKE3` + `SHA-256`)
//! at compile time by `build.rs` and compiled directly into the static binary via `include_str!`.
//! Zero external runtime files are required.

pub mod error;
pub mod loader;
pub mod profile;
pub mod query;

use std::collections::BTreeMap;
use std::sync::OnceLock;

pub use error::KbError;
pub use loader::{canonical_corpus_bytes, ControlMetadata, SourceMetadata};
pub use profile::{BuiltinProfile, DEFAULT_PROFILE_SNAPSHOT_EPOCH};
pub use query::{KbStats, SearchQuery};
pub use shearwall_core;

use shearwall_core::{
    AttackChainSpec, ComputeTier, Control, ControlDomain, RegulationId, SourceRef,
};

include!(concat!(env!("OUT_DIR"), "/embedded_kb.rs"));

static EMBEDDED_KB: OnceLock<Result<KnowledgeBase, KbError>> = OnceLock::new();

/// Validated, immutable, zero-external-file SHEARWALL hardening knowledge base.
pub struct KnowledgeBase {
    controls: Vec<Control>,
    control_index: BTreeMap<String, usize>,
    control_meta: BTreeMap<String, ControlMetadata>,
    sources: Vec<SourceRef>,
    source_index: BTreeMap<String, usize>,
    source_meta: BTreeMap<String, SourceMetadata>,
    profiles: Vec<BuiltinProfile>,
    profile_index: BTreeMap<String, usize>,
    attack_chains: Vec<AttackChainSpec>,
    attack_chain_index: BTreeMap<String, usize>,
}

impl KnowledgeBase {
    /// Returns a `&'static` reference to the lazily parsed and validated embedded knowledge base.
    ///
    /// Parsing and full referential/DAG validation run once per process via [`OnceLock`].
    ///
    /// # Example
    ///
    /// ```
    /// use shearwall_kb::{KnowledgeBase, SearchQuery};
    ///
    /// let kb = KnowledgeBase::embedded()?;
    /// assert_eq!(kb.controls().len(), 312);
    /// assert!(kb.sources().len() >= 245);
    /// assert_eq!(kb.profiles().len(), 10);
    /// assert!(kb.attack_chains().len() >= 13);
    /// assert!(!kb.search(&SearchQuery::new().with_text("ESP32")).is_empty());
    /// # Ok::<(), shearwall_kb::KbError>(())
    /// ```
    pub fn embedded() -> Result<&'static Self, KbError> {
        match EMBEDDED_KB.get_or_init(Self::load_embedded) {
            Ok(kb) => Ok(kb),
            Err(err) => Err(err.clone()),
        }
    }

    /// Parses and validates a fresh [`KnowledgeBase`] instance from the compile-time embedded corpus.
    pub fn load_embedded() -> Result<Self, KbError> {
        let loaded = loader::load_from_embedded(
            KB_DOMAIN_FILES,
            KB_PROFILE_FILES,
            KB_SOURCES_TOML,
            KB_ATTACK_CHAINS_TOML,
            KB_CORPUS_BLAKE3,
            KB_CORPUS_SHA256,
        )?;
        Ok(Self {
            controls: loaded.controls,
            control_index: loaded.control_index,
            control_meta: loaded.control_meta,
            sources: loaded.sources,
            source_index: loaded.source_index,
            source_meta: loaded.source_meta,
            profiles: loaded.profiles,
            profile_index: loaded.profile_index,
            attack_chains: loaded.attack_chains,
            attack_chain_index: loaded.attack_chain_index,
        })
    }

    /// Returns all compile-time validated real-world exploit chains (`knowledge/attack_chains.toml`).
    #[must_use]
    pub fn attack_chains(&self) -> &[AttackChainSpec] {
        &self.attack_chains
    }

    /// Looks up a single exploit chain by identifier (exact or case-insensitive).
    #[must_use]
    pub fn attack_chain_by_id(&self, id: &str) -> Option<&AttackChainSpec> {
        let trimmed = id.trim();
        if let Some(&idx) = self.attack_chain_index.get(trimmed) {
            return self.attack_chains.get(idx);
        }
        let upper = trimmed.to_ascii_uppercase();
        self.attack_chain_index
            .get(&upper)
            .and_then(|&idx| self.attack_chains.get(idx))
    }

    /// Returns the complete ordered slice of validated hardening controls.
    #[must_use]
    pub fn controls(&self) -> &[Control] {
        &self.controls
    }

    /// Looks up a single control by identifier (exact match first, then ASCII case-insensitive).
    #[must_use]
    pub fn control_by_id(&self, id: &str) -> Option<&Control> {
        let trimmed = id.trim();
        if let Some(&idx) = self.control_index.get(trimmed) {
            return self.controls.get(idx);
        }
        let upper = trimmed.to_ascii_uppercase();
        self.control_index
            .get(&upper)
            .and_then(|&idx| self.controls.get(idx))
    }

    /// Returns rich TOML sidecar metadata (attack primitive, verify command, snippet) for `id`.
    #[must_use]
    pub fn control_metadata(&self, id: &str) -> Option<&ControlMetadata> {
        let trimmed = id.trim();
        if let Some(meta) = self.control_meta.get(trimmed) {
            return Some(meta);
        }
        let upper = trimmed.to_ascii_uppercase();
        self.control_meta.get(&upper)
    }

    /// Returns all controls belonging to `domain` in catalog order.
    #[must_use]
    pub fn controls_by_domain(&self, domain: ControlDomain) -> Vec<&Control> {
        self.controls
            .iter()
            .filter(|c| c.domain == domain)
            .collect()
    }

    /// Returns all controls applicable to `tier` in catalog order.
    #[must_use]
    pub fn controls_by_tier(&self, tier: ComputeTier) -> Vec<&Control> {
        self.controls
            .iter()
            .filter(|c| c.compute_tiers.contains(&tier))
            .collect()
    }

    /// Returns all controls mapped to `regulation` in catalog order.
    #[must_use]
    pub fn controls_by_regulation(&self, regulation: RegulationId) -> Vec<&Control> {
        self.controls
            .iter()
            .filter(|c| c.regulations.iter().any(|r| r.regulation == regulation))
            .collect()
    }

    /// Returns the complete ordered slice of validated primary-literature sources.
    #[must_use]
    pub fn sources(&self) -> &[SourceRef] {
        &self.sources
    }

    /// Looks up a primary source by bibliographic identifier (exact or ASCII case-insensitive).
    #[must_use]
    pub fn source_by_id(&self, id: &str) -> Option<&SourceRef> {
        let trimmed = id.trim();
        if let Some(&idx) = self.source_index.get(trimmed) {
            return self.sources.get(idx);
        }
        let upper = trimmed.to_ascii_uppercase();
        self.source_index
            .get(&upper)
            .and_then(|&idx| self.sources.get(idx))
    }

    /// Returns rich bibliographic metadata (venue, summary, covered tiers) for `id`.
    #[must_use]
    pub fn source_metadata(&self, id: &str) -> Option<&SourceMetadata> {
        let trimmed = id.trim();
        if let Some(meta) = self.source_meta.get(trimmed) {
            return Some(meta);
        }
        let upper = trimmed.to_ascii_uppercase();
        self.source_meta.get(&upper)
    }

    /// Resolves all primary-literature [`SourceRef`] entries cited by `control`.
    #[must_use]
    pub fn sources_for_control(&self, control: &Control) -> Vec<&SourceRef> {
        control
            .sources
            .iter()
            .filter_map(|s| self.source_by_id(&s.id))
            .collect()
    }

    /// Returns all built-in Silicon-to-Supercluster reference profiles.
    #[must_use]
    pub fn profiles(&self) -> &[BuiltinProfile] {
        &self.profiles
    }

    /// Looks up a built-in reference profile by identifier (exact or ASCII case-insensitive).
    #[must_use]
    pub fn profile_by_id(&self, id: &str) -> Option<&BuiltinProfile> {
        let trimmed = id.trim();
        if let Some(&idx) = self.profile_index.get(trimmed) {
            return self.profiles.get(idx);
        }
        let lower = trimmed.to_ascii_lowercase().replace('-', "_");
        self.profile_index
            .get(&lower)
            .and_then(|&idx| self.profiles.get(idx))
    }

    /// Executes a structured multi-faceted search across controls and referenced literature.
    #[must_use]
    pub fn search(&self, query: &SearchQuery) -> Vec<&Control> {
        query::run_search(self, query)
    }

    /// Computes deterministic summary statistics across controls, sources, profiles, and regulations.
    #[must_use]
    pub fn stats(&self) -> KbStats {
        query::compute_stats(self)
    }

    /// Returns the compile-time baked `BLAKE3` hex digest of the embedded knowledge-base corpus.
    #[must_use]
    pub const fn corpus_blake3(&self) -> &'static str {
        KB_CORPUS_BLAKE3
    }

    /// Returns the compile-time baked `SHA-256` hex digest of the embedded knowledge-base corpus.
    #[must_use]
    pub const fn corpus_sha256(&self) -> &'static str {
        KB_CORPUS_SHA256
    }
}
