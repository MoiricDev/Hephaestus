//! Synchronous SQLite persistence for the four-niche complementary donor archive.

use crate::schema::{blob_to_digest, json_err, sqlite_err};
use hephaestus_core::{
    BlobDigest, HardwareEnvelopeStamp, NicheBucket, NicheEntryRecord, RepoId,
    select_complementary_donor, validate_niche_entry,
};
use hephaestus_store::StoreError;
use rusqlite::{Connection, TransactionBehavior, params};

type RawNicheRow = (Vec<u8>, String, Vec<u8>, i64, Vec<u8>, String, String, i64);

fn decode_niche_row(row: RawNicheRow) -> Result<NicheEntryRecord, StoreError> {
    let (art, niche_raw, master, score_micro, split, uri, env_json, recorded_ms) = row;
    let niche = NicheBucket::parse(&niche_raw)
        .ok_or_else(|| StoreError::Backend(format!("corrupt niche bucket `{niche_raw}`")))?;
    let hardware_envelope: HardwareEnvelopeStamp =
        serde_json::from_str(&env_json).map_err(json_err)?;
    Ok(NicheEntryRecord {
        artifact_digest: blob_to_digest(&art, "niche_entries.artifact_digest")?,
        master_seed_digest: blob_to_digest(&master, "niche_entries.master_seed_digest")?,
        niche,
        score_micro,
        eval_split_digest: blob_to_digest(&split, "niche_entries.eval_split_digest")?,
        o11y_custody_uri: uri,
        hardware_envelope,
        recorded_at_ms: recorded_ms as u64,
    })
}

pub(crate) fn upsert_niche_entry_sync(
    conn: &mut Connection,
    repo_id: &RepoId,
    entry: NicheEntryRecord,
) -> Result<NicheEntryRecord, StoreError> {
    validate_niche_entry(&entry)?;
    let env_json = serde_json::to_string(&entry.hardware_envelope).map_err(json_err)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;
    tx.execute(
        "INSERT INTO niche_entries
         (repo_id, artifact_digest, niche, master_seed_digest, score_micro, eval_split_digest,
          o11y_custody_uri, hardware_envelope_json, recorded_at_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
         ON CONFLICT(repo_id, artifact_digest, niche) DO UPDATE SET
             master_seed_digest = excluded.master_seed_digest,
             score_micro = excluded.score_micro,
             eval_split_digest = excluded.eval_split_digest,
             o11y_custody_uri = excluded.o11y_custody_uri,
             hardware_envelope_json = excluded.hardware_envelope_json,
             recorded_at_ms = excluded.recorded_at_ms",
        params![
            repo_id.as_str(),
            entry.artifact_digest.as_bytes().as_slice(),
            entry.niche.as_str(),
            entry.master_seed_digest.as_bytes().as_slice(),
            entry.score_micro,
            entry.eval_split_digest.as_bytes().as_slice(),
            entry.o11y_custody_uri,
            env_json,
            entry.recorded_at_ms as i64,
        ],
    )
    .map_err(sqlite_err)?;
    tx.commit().map_err(sqlite_err)?;
    Ok(entry)
}

pub(crate) fn query_niche_entries_sync(
    conn: &Connection,
    repo_id: &RepoId,
    niche: Option<NicheBucket>,
) -> Result<Vec<NicheEntryRecord>, StoreError> {
    let mut out = Vec::new();
    match niche {
        Some(b) => {
            let mut stmt = conn
                .prepare(
                    "SELECT artifact_digest, niche, master_seed_digest, score_micro,
                            eval_split_digest, o11y_custody_uri, hardware_envelope_json,
                            recorded_at_ms
                     FROM niche_entries
                     WHERE repo_id = ?1 AND niche = ?2
                     ORDER BY score_micro DESC, artifact_digest ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![repo_id.as_str(), b.as_str()], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                out.push(decode_niche_row(row.map_err(sqlite_err)?)?);
            }
        }
        None => {
            let mut stmt = conn
                .prepare(
                    "SELECT artifact_digest, niche, master_seed_digest, score_micro,
                            eval_split_digest, o11y_custody_uri, hardware_envelope_json,
                            recorded_at_ms
                     FROM niche_entries
                     WHERE repo_id = ?1
                     ORDER BY niche ASC, score_micro DESC, artifact_digest ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![repo_id.as_str()], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                out.push(decode_niche_row(row.map_err(sqlite_err)?)?);
            }
        }
    }
    Ok(out)
}

pub(crate) fn select_complementary_donor_sync(
    conn: &Connection,
    repo_id: &RepoId,
    niche: NicheBucket,
    exclude_artifact: Option<BlobDigest>,
) -> Result<Option<NicheEntryRecord>, StoreError> {
    let entries = query_niche_entries_sync(conn, repo_id, Some(niche))?;
    Ok(select_complementary_donor(&entries, niche, exclude_artifact).cloned())
}
