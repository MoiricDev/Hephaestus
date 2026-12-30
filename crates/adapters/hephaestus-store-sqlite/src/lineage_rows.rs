//! Row decoding helpers for SQLite phylogenetic lineage DAG queries.

use crate::schema::{blob_to_digest, json_err};
use hephaestus_core::{
    BlobDigest, ChangeId, CommitId, LineageEdgeRecord, LineageOpKind, LineageVerdict, OpId,
};
use hephaestus_store::StoreError;

pub(crate) type LineageRow = (
    i64,
    String,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    String,
    Vec<u8>,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
);

pub(crate) fn parse_lineage_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<LineageRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
        r.get(10)?,
        r.get(11)?,
        r.get(12)?,
        r.get(13)?,
        r.get(14)?,
        r.get(15)?,
        r.get(16)?,
    ))
}

pub(crate) fn decode_lineage_row(row: LineageRow) -> Result<LineageEdgeRecord, StoreError> {
    let (
        seq,
        edge_id,
        prev,
        rec_h,
        mmr_h,
        parents_json,
        child,
        ch,
        cm,
        op,
        kind_s,
        hyp,
        deltas,
        verdict_s,
        uri,
        residual,
        ts,
    ) = row;
    let parent_hex: Vec<String> = serde_json::from_str(&parents_json).map_err(json_err)?;
    let mut parent_digests = Vec::with_capacity(parent_hex.len());
    for h in parent_hex {
        parent_digests
            .push(BlobDigest::from_hex(&h).map_err(|e| StoreError::Backend(e.to_string()))?);
    }
    let op_kind = LineageOpKind::parse(&kind_s)
        .ok_or_else(|| StoreError::Backend(format!("unknown lineage op_kind `{kind_s}`")))?;
    let verdict = LineageVerdict::parse(&verdict_s)
        .ok_or_else(|| StoreError::Backend(format!("unknown lineage verdict `{verdict_s}`")))?;
    Ok(LineageEdgeRecord {
        seq: seq as u64,
        prev_hash: blob_to_digest(&prev, "lineage_edges.prev_hash")?,
        record_hash: blob_to_digest(&rec_h, "lineage_edges.record_hash")?,
        mmr_root: blob_to_digest(&mmr_h, "lineage_edges.mmr_root")?,
        edge_id,
        parent_digests,
        child_digest: blob_to_digest(&child, "lineage_edges.child_digest")?,
        change_id: ChangeId::parse(&ch)?,
        commit_id: CommitId::parse(&cm)?,
        op_id: OpId::parse(&op)?,
        op_kind,
        hypothesis_id: hyp,
        paired_deltas_json: deltas,
        verdict,
        o11y_custody_uri: uri,
        residual,
        recorded_at_ms: ts as u64,
    })
}
