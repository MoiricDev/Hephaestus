//! Synchronous SQLite phylogenetic lineage DAG storage, idempotent append, and MMR proofs.

use crate::lineage_rows::{decode_lineage_row, parse_lineage_row};
use crate::mmr_store::{append_mmr_in_tx, query_inclusion_proof_sync};
use crate::schema::{blob_to_digest, json_err, sqlite_err};
use hephaestus_core::{
    BlobDigest, DEFAULT_LOG_PAGE_LIMIT, GENESIS_HASH, IdempotencyKey, LineageChainVerifier,
    LineageEdgeDraft, LineageEdgeRecord, LineageFilter, MAX_LOG_PAGE_LIMIT, MmrProof, RepoId,
    StreamKind, canonicalize_json, compute_lineage_hash, validate_lineage_draft,
};
use hephaestus_store::StoreError;
use rusqlite::types::Value as SqlValue;
use rusqlite::{
    Connection, OptionalExtension, Transaction, TransactionBehavior, params, params_from_iter,
};

fn insert_lineage_in_tx(
    tx: &Transaction<'_>,
    repo_id: &RepoId,
    draft: LineageEdgeDraft,
) -> Result<LineageEdgeRecord, StoreError> {
    validate_lineage_draft(&draft)?;
    let canonical_deltas = canonicalize_json(&draft.paired_deltas_json)
        .map_err(|e| StoreError::InvalidInput(format!("invalid paired_deltas_json: {e}")))?;
    let dup: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM lineage_edges WHERE repo_id = ?1 AND edge_id = ?2 LIMIT 1",
            params![repo_id.as_str(), draft.edge_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    if dup.is_some() {
        return Err(StoreError::Conflict(format!(
            "lineage edge `{}` already exists in repo `{}`",
            draft.edge_id, repo_id
        )));
    }
    let head: Option<(i64, Vec<u8>)> = tx
        .query_row(
            "SELECT seq, record_hash FROM lineage_edges
             WHERE repo_id = ?1 ORDER BY seq DESC LIMIT 1",
            params![repo_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;
    let (seq, prev_hash) = match head {
        Some((last_seq, raw_hash)) => (
            (last_seq as u64).saturating_add(1),
            blob_to_digest(&raw_hash, "lineage_edges.record_hash")?,
        ),
        None => (0, GENESIS_HASH),
    };
    let d = LineageEdgeDraft {
        paired_deltas_json: canonical_deltas,
        ..draft
    };
    let record_hash = compute_lineage_hash(seq, prev_hash, &d);
    let mmr_root = append_mmr_in_tx(tx, repo_id, StreamKind::Lineage, seq, record_hash)?;
    let parent_hex: Vec<String> = d.parent_digests.iter().map(BlobDigest::to_hex).collect();
    let parents_json = serde_json::to_string(&parent_hex).map_err(json_err)?;

    tx.execute(
        "INSERT INTO lineage_edges
         (repo_id, seq, edge_id, prev_hash, record_hash, mmr_root, parent_digests_json,
          child_digest, change_id, commit_id, op_id, op_kind, hypothesis_id, paired_deltas_json,
          verdict, o11y_custody_uri, residual, recorded_at_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
        params![
            repo_id.as_str(),
            seq as i64,
            d.edge_id,
            prev_hash.as_bytes().as_slice(),
            record_hash.as_bytes().as_slice(),
            mmr_root.as_bytes().as_slice(),
            parents_json,
            d.child_digest.as_bytes().as_slice(),
            d.change_id.as_str(),
            d.commit_id.as_str(),
            d.op_id.as_str(),
            d.op_kind.as_str(),
            d.hypothesis_id,
            d.paired_deltas_json,
            d.verdict.as_str(),
            d.o11y_custody_uri,
            d.residual,
            d.recorded_at_ms as i64,
        ],
    )
    .map_err(sqlite_err)?;

    Ok(LineageEdgeRecord {
        seq,
        prev_hash,
        record_hash,
        mmr_root,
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
    })
}

pub(crate) fn append_lineage_sync(
    conn: &mut Connection,
    repo_id: &RepoId,
    draft: LineageEdgeDraft,
) -> Result<LineageEdgeRecord, StoreError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;
    let rec = insert_lineage_in_tx(&tx, repo_id, draft)?;
    tx.commit().map_err(sqlite_err)?;
    Ok(rec)
}

pub(crate) fn append_lineage_idempotent_sync(
    conn: &mut Connection,
    repo_id: &RepoId,
    draft: LineageEdgeDraft,
    key: &IdempotencyKey,
    now_ms: u64,
) -> Result<(LineageEdgeRecord, bool), StoreError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;
    let existing: Option<Vec<u8>> = tx
        .query_row(
            "SELECT ack_payload FROM idempotency_ledger
             WHERE repo_id = ?1 AND stream_kind = ?2 AND blake3_digest = ?3",
            params![
                key.repo_id.as_str(),
                key.stream_kind.as_str(),
                key.digest.as_bytes().as_slice(),
            ],
            |r| r.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    if let Some(prev) = existing {
        tx.commit().map_err(sqlite_err)?;
        let rec: LineageEdgeRecord = serde_json::from_slice(&prev).map_err(json_err)?;
        return Ok((rec, true));
    }
    let rec = insert_lineage_in_tx(&tx, repo_id, draft)?;
    let ack = serde_json::to_vec(&rec).map_err(json_err)?;
    tx.execute(
        "INSERT INTO idempotency_ledger
         (repo_id, stream_kind, blake3_digest, ack_payload, created_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            key.repo_id.as_str(),
            key.stream_kind.as_str(),
            key.digest.as_bytes().as_slice(),
            ack,
            now_ms as i64,
        ],
    )
    .map_err(sqlite_err)?;
    tx.commit().map_err(sqlite_err)?;
    Ok((rec, false))
}

pub(crate) fn query_lineage_sync(
    conn: &Connection,
    repo_id: &RepoId,
    filter: &LineageFilter,
) -> Result<Vec<LineageEdgeRecord>, StoreError> {
    let mut sql = String::from(
        "SELECT seq, edge_id, prev_hash, record_hash, mmr_root, parent_digests_json, child_digest,
                change_id, commit_id, op_id, op_kind, hypothesis_id, paired_deltas_json, verdict,
                o11y_custody_uri, residual, recorded_at_ms
         FROM lineage_edges WHERE repo_id = ?",
    );
    let mut bind: Vec<SqlValue> = vec![SqlValue::Text(repo_id.as_str().to_owned())];
    if let Some(hyp) = &filter.hypothesis_id {
        sql.push_str(" AND hypothesis_id = ?");
        bind.push(SqlValue::Text(hyp.clone()));
    }
    if let Some(kind) = filter.op_kind {
        sql.push_str(" AND op_kind = ?");
        bind.push(SqlValue::Text(kind.as_str().to_owned()));
    }
    if let Some(v) = filter.verdict {
        sql.push_str(" AND verdict = ?");
        bind.push(SqlValue::Text(v.as_str().to_owned()));
    }
    if let Some(cd) = &filter.child_digest {
        sql.push_str(" AND child_digest = ?");
        bind.push(SqlValue::Blob(cd.as_bytes().to_vec()));
    }
    if let Some(since_seq) = filter.since_seq {
        sql.push_str(" AND seq >= ?");
        bind.push(SqlValue::Integer(since_seq as i64));
    }
    let lim = filter
        .limit
        .unwrap_or(DEFAULT_LOG_PAGE_LIMIT)
        .min(MAX_LOG_PAGE_LIMIT);
    sql.push_str(" ORDER BY seq ASC LIMIT ?");
    bind.push(SqlValue::Integer(lim as i64));
    let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
    let rows = stmt
        .query_map(params_from_iter(bind), parse_lineage_row)
        .map_err(sqlite_err)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_lineage_row(row.map_err(sqlite_err)?)?);
    }
    Ok(out)
}

pub(crate) fn verify_lineage_sync(conn: &Connection, repo_id: &RepoId) -> Result<u64, StoreError> {
    let tx = conn.unchecked_transaction().map_err(sqlite_err)?;
    let (total, distinct): (i64, i64) = tx
        .query_row(
            "SELECT COUNT(*), COUNT(DISTINCT edge_id) FROM lineage_edges WHERE repo_id = ?1",
            params![repo_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(sqlite_err)?;
    if total != distinct {
        return Err(StoreError::ChainViolation(
            hephaestus_core::ChainError::DuplicateId {
                id: "duplicate edge_id in repository".into(),
            },
        ));
    }
    let mut verifier = LineageChainVerifier::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT seq, edge_id, prev_hash, record_hash, mmr_root, parent_digests_json, child_digest,
                        change_id, commit_id, op_id, op_kind, hypothesis_id, paired_deltas_json, verdict,
                        o11y_custody_uri, residual, recorded_at_ms
                 FROM lineage_edges WHERE repo_id = ?1 ORDER BY seq ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![repo_id.as_str()], parse_lineage_row)
            .map_err(sqlite_err)?;
        for row in rows {
            verifier.step_with_options(&decode_lineage_row(row.map_err(sqlite_err)?)?, false)?;
        }
    }
    Ok(verifier.verified_count())
}

pub(crate) fn lineage_inclusion_proof_sync(
    conn: &Connection,
    repo_id: &RepoId,
    seq: u64,
) -> Result<MmrProof, StoreError> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM lineage_edges WHERE repo_id = ?1",
            params![repo_id.as_str()],
            |r| r.get(0),
        )
        .map_err(sqlite_err)?;
    query_inclusion_proof_sync(conn, repo_id, StreamKind::Lineage, seq, count as u64)
}
