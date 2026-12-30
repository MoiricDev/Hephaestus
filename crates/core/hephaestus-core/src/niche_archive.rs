//! Pure `#![no_std]` four-niche donor archive for multi-parent phylogenetic splicing.
//!
//! Niche scores must come from a disjoint `train-archive-eval` split (never sealed validation
//! holdouts) and tainted hardware envelopes are rejected fail-closed before donor selection.

use crate::cas::BlobDigest;
use crate::decision_log::ChainError;
use crate::lineage_envelope::{EnvelopeTaintStatus, HardwareEnvelopeStamp};
use alloc::string::String;
use serde::{Deserialize, Serialize};

/// Orthogonal capability niches indexed for complementary donor selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NicheBucket {
    /// Syntactic minimal-pair discrimination (`BLiMP` margin / accuracy).
    SyntaxBlimp,
    /// Canonical relational binding accuracy without swapped-relation false positives.
    CanonicalRelation,
    /// Verified solved tasks per total machine Joule.
    JouleYield,
    /// Recovery speed and zero bad commits after silent mid-episode invariant drift.
    DriftRecovery,
}

impl NicheBucket {
    /// All four orthogonal niche buckets.
    pub const ALL: [Self; 4] = [
        Self::SyntaxBlimp,
        Self::CanonicalRelation,
        Self::JouleYield,
        Self::DriftRecovery,
    ];

    /// Canonical lowercase database and HTTP identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SyntaxBlimp => "syntax_blimp",
            Self::CanonicalRelation => "canonical_relation",
            Self::JouleYield => "joule_yield",
            Self::DriftRecovery => "drift_recovery",
        }
    }

    /// Parses a canonical niche bucket identifier.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "syntax_blimp" => Some(Self::SyntaxBlimp),
            "canonical_relation" => Some(Self::CanonicalRelation),
            "joule_yield" => Some(Self::JouleYield),
            "drift_recovery" => Some(Self::DriftRecovery),
            _ => None,
        }
    }
}

/// Candidate niche-archive record submitted after a clean `train-archive-eval` measurement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicheEntryRecord {
    /// Content digest of the indexed checkpoint or `<= 512 KiB` organ slab.
    pub artifact_digest: BlobDigest,
    /// Root `master_seed_sha256` digest identifying whether donors share a coordinate spine.
    pub master_seed_digest: BlobDigest,
    /// Orthogonal niche bucket scored by this record.
    pub niche: NicheBucket,
    /// Fixed-point score in basis points or scaled micro-units (higher is stronger).
    pub score_micro: i64,
    /// Digest of the disjoint `train-archive-eval` split used to compute `score_micro`.
    pub eval_split_digest: BlobDigest,
    /// Optional lineage edge digest linking this entry to canonical provenance.
    pub o11y_custody_uri: String,
    /// Explicit hardware envelope stamp verifying clean untainted scoring.
    pub hardware_envelope: HardwareEnvelopeStamp,
    /// Unix epoch timestamp in milliseconds when indexed.
    pub recorded_at_ms: u64,
}

/// Validates a [`NicheEntryRecord`], rejecting zero digests, empty custody URI, and tainted runs.
pub fn validate_niche_entry(entry: &NicheEntryRecord) -> Result<(), ChainError> {
    if entry.artifact_digest == BlobDigest::default() {
        return Err(ChainError::EmptyField {
            field: "artifact_digest",
        });
    }
    if entry.eval_split_digest == BlobDigest::default() {
        return Err(ChainError::EmptyField {
            field: "eval_split_digest",
        });
    }
    if entry.o11y_custody_uri.trim().is_empty() {
        return Err(ChainError::EmptyField {
            field: "o11y_custody_uri",
        });
    }
    if matches!(
        entry.hardware_envelope.evaluate_taint(),
        EnvelopeTaintStatus::ConfinedEnvelopeTainted { .. }
    ) {
        return Err(ChainError::InvalidMetadataJson {
            detail: String::from("ConfinedEnvelopeTainted: niche archive rejects tainted entries"),
        });
    }
    Ok(())
}

/// Selects the strongest clean donor inside `target_niche`, excluding `exclude_artifact`
/// (typically the host checkpoint). Breaks ties deterministically by smallest digest bytes.
#[must_use]
pub fn select_complementary_donor<'a>(
    entries: &'a [NicheEntryRecord],
    target_niche: NicheBucket,
    exclude_artifact: Option<BlobDigest>,
) -> Option<&'a NicheEntryRecord> {
    let mut best: Option<&'a NicheEntryRecord> = None;
    for entry in entries {
        if entry.niche != target_niche {
            continue;
        }
        if exclude_artifact == Some(entry.artifact_digest) {
            continue;
        }
        if entry.hardware_envelope.is_tainted() {
            continue;
        }
        let replace = match best {
            None => true,
            Some(cur) => {
                entry.score_micro > cur.score_micro
                    || (entry.score_micro == cur.score_micro
                        && entry.artifact_digest.as_bytes() < cur.artifact_digest.as_bytes())
            }
        };
        if replace {
            best = Some(entry);
        }
    }
    best
}
