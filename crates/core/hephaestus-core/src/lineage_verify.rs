//! Streaming `O(log N)`-memory hash-chain and MMR verifier for phylogenetic lineage edges.

use crate::cas::BlobDigest;
use crate::decision_log::ChainError;
use crate::lineage::{LineageEdgeRecord, compute_lineage_hash, validate_lineage_draft};
use crate::mmr::{bag_mmr_peaks, compute_append_nodes};
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

/// Incremental `O(log N)`-memory hash-chain and MMR verifier for lineage edges.
#[derive(Debug, Clone, Default)]
pub struct LineageChainVerifier {
    expected_seq: u64,
    expected_prev: BlobDigest,
    seen_ids: BTreeSet<String>,
    leaf_count: u64,
    peaks: Vec<BlobDigest>,
}

impl LineageChainVerifier {
    /// Creates a verifier starting at genesis (`seq = 0`, `GENESIS_HASH`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates the next sequential [`LineageEdgeRecord`].
    pub fn step(&mut self, rec: &LineageEdgeRecord) -> Result<(), ChainError> {
        self.step_with_options(rec, true)
    }

    /// Validates the next sequential [`LineageEdgeRecord`], optionally delegating uniqueness
    /// checks to a verified SQLite `UNIQUE` index.
    pub fn step_with_options(
        &mut self,
        rec: &LineageEdgeRecord,
        track_seen_ids: bool,
    ) -> Result<(), ChainError> {
        let idx = usize::try_from(self.expected_seq).unwrap_or(usize::MAX);
        if rec.seq != self.expected_seq {
            return Err(ChainError::NonMonotonicSeq {
                index: idx,
                expected: self.expected_seq,
                actual: rec.seq,
            });
        }
        if rec.prev_hash != self.expected_prev {
            return Err(ChainError::PrevHashMismatch { seq: rec.seq });
        }
        let draft = rec.as_draft();
        validate_lineage_draft(&draft)?;
        if track_seen_ids && !self.seen_ids.insert(rec.edge_id.clone()) {
            return Err(ChainError::DuplicateId {
                id: rec.edge_id.clone(),
            });
        }
        if rec.record_hash != compute_lineage_hash(rec.seq, rec.prev_hash, &draft) {
            return Err(ChainError::RecordHashMismatch { seq: rec.seq });
        }
        let out = compute_append_nodes(self.leaf_count, rec.record_hash, &self.peaks)
            .map_err(|_| ChainError::MmrRootMismatch { seq: rec.seq })?;
        self.peaks = out.next_peaks;
        self.leaf_count = self.leaf_count.saturating_add(1);
        if rec.mmr_root != bag_mmr_peaks(self.leaf_count, &self.peaks) {
            return Err(ChainError::MmrRootMismatch { seq: rec.seq });
        }
        self.expected_prev = rec.record_hash;
        self.expected_seq = self.expected_seq.saturating_add(1);
        Ok(())
    }

    /// Returns total verified lineage records processed so far.
    #[must_use]
    pub const fn verified_count(&self) -> u64 {
        self.expected_seq
    }
}

/// Verifies contiguous sequence numbers, `prev_hash` linkage, uniqueness, BLAKE3 digests, and MMR roots.
pub fn verify_lineage_chain(records: &[LineageEdgeRecord]) -> Result<(), ChainError> {
    let mut verifier = LineageChainVerifier::new();
    for rec in records {
        verifier.step(rec)?;
    }
    Ok(())
}
