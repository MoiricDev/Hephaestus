//! Hash-chained phylogenetic lineage DAG edges keyed by Jujutsu `(ChangeId, CommitId, OpId)`.

use crate::cas::BlobDigest;
use crate::decision_log::{ChainError, GENESIS_HASH, update_len_prefixed};
use crate::ids::{ChangeId, CommitId, OpId};
use crate::jcs::canonicalize_json;
use crate::mmr::Mmr;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Structural or experimental operation recorded on a phylogenetic lineage edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineageOpKind {
    /// Root baseline artifact introducing a lineage branch.
    Genesis,
    /// Identity-preserving addition of a new component (`W_out = 0` at step zero).
    Graft,
    /// Non-destructive causal lesion or clamp probe (`zero` or `mean`).
    ClampLesion,
    /// Cross-checkpoint component swap probe.
    OrganSwap,
    /// Promotion of a specialized component to shared spine custody.
    PromoteShared,
    /// Specialization of a component to a single role.
    Specialize,
    /// Pruning of a component failing held-out leave-one-out rent checks.
    Apoptosis,
    /// Transplant of a component from a donor artifact with interface stitching.
    Transplant,
    /// Standard training or optimization progression step.
    TrainStep,
    /// Multi-parent splice recombining primary host and complementary donor lineages.
    Splice,
    /// Bounded control-register programming (`<= 1,024` scalars, `< 16 KiB`).
    ProgramRegisters,
}

impl LineageOpKind {
    /// Canonical lowercase representation used in persistence and hashing.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Genesis => "genesis",
            Self::Graft => "graft",
            Self::ClampLesion => "clamp_lesion",
            Self::OrganSwap => "organ_swap",
            Self::PromoteShared => "promote_shared",
            Self::Specialize => "specialize",
            Self::Apoptosis => "apoptosis",
            Self::Transplant => "transplant",
            Self::TrainStep => "train_step",
            Self::Splice => "splice",
            Self::ProgramRegisters => "program_registers",
        }
    }

    /// Parses a canonical lineage operation kind string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "genesis" => Some(Self::Genesis),
            "graft" => Some(Self::Graft),
            "clamp_lesion" => Some(Self::ClampLesion),
            "organ_swap" => Some(Self::OrganSwap),
            "promote_shared" => Some(Self::PromoteShared),
            "specialize" => Some(Self::Specialize),
            "apoptosis" => Some(Self::Apoptosis),
            "transplant" => Some(Self::Transplant),
            "train_step" => Some(Self::TrainStep),
            "splice" => Some(Self::Splice),
            "program_registers" => Some(Self::ProgramRegisters),
            _ => None,
        }
    }
}

/// Evaluation verdict attached to a lineage edge transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineageVerdict {
    /// Accepted onto the shared champion trajectory.
    Promoted,
    /// Retained strictly for a role-specific specialization.
    Specialized,
    /// Removed after failing marginal cost or rent checks.
    Pruned,
    /// Rejected because measured deltas refuted the target hypothesis.
    Falsified,
}

impl LineageVerdict {
    /// Canonical lowercase representation used in persistence and hashing.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Promoted => "promoted",
            Self::Specialized => "specialized",
            Self::Pruned => "pruned",
            Self::Falsified => "falsified",
        }
    }

    /// Parses a canonical lineage verdict string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "promoted" => Some(Self::Promoted),
            "specialized" => Some(Self::Specialized),
            "pruned" => Some(Self::Pruned),
            "falsified" => Some(Self::Falsified),
            _ => None,
        }
    }
}

/// Unchained input payload used to append a new [`LineageEdgeRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageEdgeDraft {
    /// Unique edge identifier inside the repository lineage stream.
    pub edge_id: String,
    /// Parent artifact BLAKE3 digests (empty only for `genesis` edges).
    pub parent_digests: Vec<BlobDigest>,
    /// Resulting child artifact BLAKE3 digest.
    pub child_digest: BlobDigest,
    /// Associated Jujutsu `ChangeId`.
    pub change_id: ChangeId,
    /// Associated Jujutsu `CommitId`.
    pub commit_id: CommitId,
    /// Associated Jujutsu `OpId`.
    pub op_id: OpId,
    /// Structural or experimental operation kind.
    pub op_kind: LineageOpKind,
    /// Preregistered hypothesis identifier tested by this transition.
    pub hypothesis_id: String,
    /// Canonical RFC 8785 JSON object carrying paired delta metrics.
    pub paired_deltas_json: String,
    /// Outcome verdict for this edge.
    pub verdict: LineageVerdict,
    /// External observability custody URI referencing canonical telemetry.
    pub o11y_custody_uri: String,
    /// Residual finding or open anomaly fed back to the observation pool.
    pub residual: String,
    /// Injected monotonic/epoch timestamp in milliseconds.
    pub recorded_at_ms: u64,
}

/// Immutable, hash-chained phylogenetic lineage DAG edge committed to an MMR root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageEdgeRecord {
    /// Zero-based monotonic sequence number inside the repository lineage stream.
    pub seq: u64,
    /// Digest of the preceding [`LineageEdgeRecord`], or [`GENESIS_HASH`] when `seq == 0`.
    pub prev_hash: BlobDigest,
    /// Domain-separated canonical BLAKE3 digest over `seq`, `prev_hash`, and all fields.
    pub record_hash: BlobDigest,
    /// Merkle Mountain Range root digest covering `0..=seq`.
    #[serde(default)]
    pub mmr_root: BlobDigest,
    /// Unique edge identifier within the repository.
    pub edge_id: String,
    /// Parent artifact BLAKE3 digests.
    pub parent_digests: Vec<BlobDigest>,
    /// Child artifact BLAKE3 digest.
    pub child_digest: BlobDigest,
    /// Associated Jujutsu `ChangeId`.
    pub change_id: ChangeId,
    /// Associated Jujutsu `CommitId`.
    pub commit_id: CommitId,
    /// Associated Jujutsu `OpId`.
    pub op_id: OpId,
    /// Operation kind.
    pub op_kind: LineageOpKind,
    /// Hypothesis identifier.
    pub hypothesis_id: String,
    /// Canonicalized paired delta metrics JSON string.
    pub paired_deltas_json: String,
    /// Outcome verdict.
    pub verdict: LineageVerdict,
    /// External observability custody URI.
    pub o11y_custody_uri: String,
    /// Residual observation string.
    pub residual: String,
    /// Timestamp in milliseconds.
    pub recorded_at_ms: u64,
}

/// Query filter for phylogenetic lineage DAG lookups.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageFilter {
    /// Match a specific `hypothesis_id`.
    pub hypothesis_id: Option<String>,
    /// Match a specific [`LineageOpKind`].
    pub op_kind: Option<LineageOpKind>,
    /// Match a specific [`LineageVerdict`].
    pub verdict: Option<LineageVerdict>,
    /// Match a specific `child_digest`.
    pub child_digest: Option<BlobDigest>,
    /// Minimum inclusive sequence number (`seq >= since_seq`).
    #[serde(default)]
    pub since_seq: Option<u64>,
    /// Maximum number of records to return.
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Validates required fields and RFC 8785 JCS syntax for `paired_deltas_json`.
pub fn validate_lineage_draft(draft: &LineageEdgeDraft) -> Result<(), ChainError> {
    for (field, value) in [
        ("edge_id", draft.edge_id.as_str()),
        ("hypothesis_id", draft.hypothesis_id.as_str()),
        ("o11y_custody_uri", draft.o11y_custody_uri.as_str()),
        ("paired_deltas_json", draft.paired_deltas_json.as_str()),
    ] {
        if value.trim().is_empty() {
            return Err(ChainError::EmptyField { field });
        }
    }
    canonicalize_json(&draft.paired_deltas_json).map_err(|e| ChainError::InvalidMetadataJson {
        detail: e.to_string(),
    })?;
    if matches!(draft.op_kind, LineageOpKind::Splice) {
        let p = &draft.parent_digests;
        let dup = p.iter().enumerate().any(|(i, x)| p[i + 1..].contains(x));
        if p.len() < 2 || dup {
            return Err(ChainError::InvalidMetadataJson {
                detail: String::from("splice requires at least two distinct parent_digests"),
            });
        }
    }
    crate::lineage_envelope::enforce_clean_promotion_envelope(draft)?;
    Ok(())
}

/// Computes the domain-separated canonical BLAKE3 digest for a [`LineageEdgeRecord`].
#[must_use]
pub fn compute_lineage_hash(
    seq: u64,
    prev_hash: BlobDigest,
    draft: &LineageEdgeDraft,
) -> BlobDigest {
    let mut h = blake3::Hasher::new();
    h.update(b"hephaestus.lineage.v1\0");
    h.update(&seq.to_le_bytes());
    h.update(prev_hash.as_bytes());
    update_len_prefixed(&mut h, draft.edge_id.as_bytes());
    h.update(&(draft.parent_digests.len() as u64).to_le_bytes());
    for parent in &draft.parent_digests {
        h.update(parent.as_bytes());
    }
    h.update(draft.child_digest.as_bytes());
    update_len_prefixed(&mut h, draft.change_id.as_str().as_bytes());
    update_len_prefixed(&mut h, draft.commit_id.as_str().as_bytes());
    update_len_prefixed(&mut h, draft.op_id.as_str().as_bytes());
    update_len_prefixed(&mut h, draft.op_kind.as_str().as_bytes());
    update_len_prefixed(&mut h, draft.hypothesis_id.as_bytes());
    let canon = canonicalize_json(&draft.paired_deltas_json);
    let delta_bytes = canon
        .as_deref()
        .unwrap_or(draft.paired_deltas_json.as_str())
        .as_bytes();
    update_len_prefixed(&mut h, delta_bytes);
    update_len_prefixed(&mut h, draft.verdict.as_str().as_bytes());
    update_len_prefixed(&mut h, draft.o11y_custody_uri.as_bytes());
    update_len_prefixed(&mut h, draft.residual.as_bytes());
    h.update(&draft.recorded_at_ms.to_le_bytes());
    BlobDigest(*h.finalize().as_bytes())
}

impl LineageEdgeRecord {
    /// Extracts the underlying [`LineageEdgeDraft`] fields for hash verification.
    #[must_use]
    pub fn as_draft(&self) -> LineageEdgeDraft {
        LineageEdgeDraft {
            edge_id: self.edge_id.clone(),
            parent_digests: self.parent_digests.clone(),
            child_digest: self.child_digest,
            change_id: self.change_id.clone(),
            commit_id: self.commit_id.clone(),
            op_id: self.op_id.clone(),
            op_kind: self.op_kind,
            hypothesis_id: self.hypothesis_id.clone(),
            paired_deltas_json: self.paired_deltas_json.clone(),
            verdict: self.verdict,
            o11y_custody_uri: self.o11y_custody_uri.clone(),
            residual: self.residual.clone(),
            recorded_at_ms: self.recorded_at_ms,
        }
    }
}

/// Builds the Merkle Mountain Range over a slice of [`LineageEdgeRecord`] hashes.
#[must_use]
pub fn lineage_chain_mmr(records: &[LineageEdgeRecord]) -> Mmr {
    let mut mmr = Mmr::new();
    for rec in records {
        mmr.append(rec.record_hash);
    }
    mmr
}

/// Appends a validated, hash-chained [`LineageEdgeRecord`] onto an in-memory lineage slice.
pub fn append_lineage_in_memory(
    chain: &mut Vec<LineageEdgeRecord>,
    draft: LineageEdgeDraft,
) -> Result<LineageEdgeRecord, ChainError> {
    validate_lineage_draft(&draft)?;
    if chain.iter().any(|r| r.edge_id == draft.edge_id) {
        return Err(ChainError::DuplicateId { id: draft.edge_id });
    }
    let canonical_deltas = canonicalize_json(&draft.paired_deltas_json).map_err(|e| {
        ChainError::InvalidMetadataJson {
            detail: e.to_string(),
        }
    })?;
    let (seq, prev_hash) = match chain.last() {
        Some(last) => (last.seq.saturating_add(1), last.record_hash),
        None => (0, GENESIS_HASH),
    };
    let d = LineageEdgeDraft {
        paired_deltas_json: canonical_deltas,
        ..draft
    };
    let record_hash = compute_lineage_hash(seq, prev_hash, &d);
    let mut mmr = lineage_chain_mmr(chain);
    mmr.append(record_hash);
    let rec = LineageEdgeRecord {
        seq,
        prev_hash,
        record_hash,
        mmr_root: mmr.root(),
        edge_id: d.edge_id,
        parent_digests: d.parent_digests,
        child_digest: d.child_digest,
        change_id: d.change_id,
        commit_id: d.commit_id,
        op_id: d.op_id,
        op_kind: d.op_kind,
        hypothesis_id: d.hypothesis_id,
        paired_deltas_json: d.paired_deltas_json,
        verdict: d.verdict,
        o11y_custody_uri: d.o11y_custody_uri,
        residual: d.residual,
        recorded_at_ms: d.recorded_at_ms,
    };
    chain.push(rec.clone());
    Ok(rec)
}
