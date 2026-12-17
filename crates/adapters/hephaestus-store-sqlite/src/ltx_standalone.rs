//! Standalone Litestream `"LTX1"` SQLite WAL snapshot, verification, and atomic restore
//! for arbitrary SQLite databases (such as `Realms` `private.sqlite3` and `HexCore` ledgers).

use crate::ltx::{MAX_LTX_COMPRESSED_BYTES, MAX_LTX_DECOMPRESSED_BYTES};
use crate::schema::{io_err, query_page_size, sqlite_err};
use hephaestus_core::{
    BlobDigest, LTX_MAGIC, LtxDocument, decode_ltx, encode_snapshot_ltx, reconstruct_db_from_ltx,
};
use hephaestus_store::StoreError;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
static STANDALONE_STAGE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Summary metadata produced by standalone `"LTX1"` snapshot, verify, and restore operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneLtxSummary {
    /// SQLite page size in bytes (`512..=65536`, power of two).
    pub page_size: u32,
    /// Number of SQLite pages committed in the snapshot.
    pub page_count: u32,
    /// Snapshot transaction ID (`max_txid`).
    pub txid: u64,
    /// Uncompressed raw SQLite database size in bytes.
    pub raw_bytes: u64,
    /// Zstd-compressed `"LTX1"` payload size in bytes.
    pub compressed_bytes: u64,
    /// Lowercase hex SHA-256 of the raw SQLite database bytes.
    pub raw_sha256: String,
    /// Lowercase hex BLAKE3 of the raw SQLite database bytes.
    pub raw_blake3: String,
    /// Lowercase hex SHA-256 of the compressed `"LTX1"` artifact bytes.
    pub ltx_sha256: String,
    /// LTX rolling `post_apply_checksum`.
    pub post_apply_checksum: u64,
    /// LTX CRC-64/ISO `file_checksum`.
    pub file_checksum: u64,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn stage_path(parent: Option<&Path>) -> PathBuf {
    let seq = STANDALONE_STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = parent
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(std::env::temp_dir, Path::to_path_buf);
    root.join(format!(
        ".hephaestus-standalone-ltx-{}-{seq}.sqlite",
        std::process::id()
    ))
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u128::from(i64::MAX as u64)) as i64)
}

/// Reads a consistent hot-backup byte image of any SQLite database (WAL or rollback journal)
/// along with its `PRAGMA page_size`.
pub fn backup_sqlite_file_bytes(src_db: &Path) -> Result<(Vec<u8>, u32), StoreError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let src = Connection::open_with_flags(src_db, flags).map_err(sqlite_err)?;
    let _ = src.busy_timeout(Duration::from_secs(5));
    let page_size = query_page_size(&src)?;
    let stage = stage_path(src_db.parent());
    if let Some(parent) = stage.parent() {
        std::fs::create_dir_all(parent).map_err(io_err)?;
    }

    let res = (|| -> Result<Vec<u8>, StoreError> {
        let mut dst = Connection::open(&stage).map_err(sqlite_err)?;
        {
            let backup = rusqlite::backup::Backup::new(&src, &mut dst).map_err(sqlite_err)?;
            backup
                .run_to_completion(64, Duration::from_millis(1), None)
                .map_err(sqlite_err)?;
        }
        drop(dst);
        std::fs::read(&stage).map_err(io_err)
    })();
    let _ = std::fs::remove_file(&stage);
    Ok((res?, page_size))
}

/// Captures a consistent Litestream `"LTX1"` Zstd snapshot of any SQLite database file.
pub fn snapshot_sqlite_file_to_ltx_zstd(
    src_db: &Path,
    txid: u64,
) -> Result<(Vec<u8>, StandaloneLtxSummary), StoreError> {
    let (raw, page_size) = backup_sqlite_file_bytes(src_db)?;
    let created_ms = now_unix_ms();
    let (ltx_bytes, hdr, trailer) =
        encode_snapshot_ltx(&raw, page_size, txid.max(1), created_ms)
            .map_err(|e| StoreError::Backend(format!("encode standalone LTX1: {e}")))?;
    let compressed = zstd::bulk::compress(&ltx_bytes, 3)
        .map_err(|e| StoreError::Backend(format!("zstd compress LTX1: {e}")))?;

    let summary = StandaloneLtxSummary {
        page_size: hdr.page_size,
        page_count: hdr.commit,
        txid: hdr.max_txid,
        raw_bytes: raw.len() as u64,
        compressed_bytes: compressed.len() as u64,
        raw_sha256: sha256_hex(&raw),
        raw_blake3: BlobDigest::of(&raw).to_hex(),
        ltx_sha256: sha256_hex(&compressed),
        post_apply_checksum: trailer.post_apply_checksum,
        file_checksum: trailer.file_checksum,
    };
    Ok((compressed, summary))
}

fn decode_standalone_ltx(snapshot: &[u8]) -> Result<(LtxDocument, Vec<u8>), StoreError> {
    if snapshot.len() > MAX_LTX_COMPRESSED_BYTES {
        return Err(StoreError::InvalidInput(format!(
            "LTX1 compressed snapshot exceeds limit of {MAX_LTX_COMPRESSED_BYTES} bytes"
        )));
    }
    let ltx_bytes = if snapshot.starts_with(&ZSTD_MAGIC) {
        let dec = zstd::stream::Decoder::new(snapshot)
            .map_err(|e| StoreError::InvalidInput(format!("LTX1 zstd init failed: {e}")))?;
        let mut out = Vec::new();
        dec.take((MAX_LTX_DECOMPRESSED_BYTES as u64) + 1)
            .read_to_end(&mut out)
            .map_err(|e| StoreError::InvalidInput(format!("LTX1 zstd decode failed: {e}")))?;
        if out.len() > MAX_LTX_DECOMPRESSED_BYTES {
            return Err(StoreError::InvalidInput(format!(
                "LTX1 decompressed snapshot exceeds limit of {MAX_LTX_DECOMPRESSED_BYTES} bytes"
            )));
        }
        out
    } else if snapshot.starts_with(LTX_MAGIC) {
        if snapshot.len() > MAX_LTX_DECOMPRESSED_BYTES {
            return Err(StoreError::InvalidInput(format!(
                "LTX1 snapshot exceeds limit of {MAX_LTX_DECOMPRESSED_BYTES} bytes"
            )));
        }
        snapshot.to_vec()
    } else {
        return Err(StoreError::InvalidInput(
            "corrupt LTX1 snapshot header or magic mismatch".into(),
        ));
    };

    let doc = decode_ltx(&ltx_bytes)
        .map_err(|e| StoreError::InvalidInput(format!("LTX1 decode failed: {e}")))?;
    if doc.header.min_txid != 1 {
        return Err(StoreError::InvalidInput(format!(
            "LTX1 full snapshot requires min_txid == 1, got {}",
            doc.header.min_txid
        )));
    }
    let max_pages = (MAX_LTX_DECOMPRESSED_BYTES / (doc.header.page_size as usize)) as u32;
    if doc.header.commit > max_pages {
        return Err(StoreError::InvalidInput(format!(
            "LTX1 page count {} exceeds limit {max_pages}",
            doc.header.commit
        )));
    }
    let raw = reconstruct_db_from_ltx(&doc)
        .map_err(|e| StoreError::InvalidInput(format!("LTX1 reconstruct failed: {e}")))?;
    Ok((doc, raw))
}

/// Verifies a standalone `"LTX1"` Zstd snapshot (CRC-64/ISO, `post_apply_checksum`, and optional
/// constant-time SHA-256 check).
pub fn verify_ltx_snapshot_zstd(
    snapshot: &[u8],
    expected_sha256: Option<&str>,
) -> Result<StandaloneLtxSummary, StoreError> {
    let (doc, raw) = decode_standalone_ltx(snapshot)?;
    let raw_sha256 = sha256_hex(&raw);
    if let Some(expected) = expected_sha256
        && !ct_eq_hex(&raw_sha256, &expected.to_ascii_lowercase())
    {
        return Err(StoreError::InvalidInput(
            "LTX1 snapshot SHA-256 digest mismatch".into(),
        ));
    }
    Ok(StandaloneLtxSummary {
        page_size: doc.header.page_size,
        page_count: doc.header.commit,
        txid: doc.header.max_txid,
        raw_bytes: raw.len() as u64,
        compressed_bytes: snapshot.len() as u64,
        raw_sha256,
        raw_blake3: BlobDigest::of(&raw).to_hex(),
        ltx_sha256: sha256_hex(snapshot),
        post_apply_checksum: doc.trailer.post_apply_checksum,
        file_checksum: doc.trailer.file_checksum,
    })
}

/// Restores a standalone `"LTX1"` Zstd snapshot atomically with `fsync` and validates the restored
/// SQLite file with `PRAGMA quick_check`.
pub fn restore_sqlite_file_from_ltx_zstd(
    snapshot: &[u8],
    dest_db: &Path,
    expected_sha256: Option<&str>,
) -> Result<StandaloneLtxSummary, StoreError> {
    let (doc, raw) = decode_standalone_ltx(snapshot)?;
    let raw_sha256 = sha256_hex(&raw);
    if let Some(expected) = expected_sha256
        && !ct_eq_hex(&raw_sha256, &expected.to_ascii_lowercase())
    {
        return Err(StoreError::InvalidInput(
            "LTX1 snapshot SHA-256 digest mismatch".into(),
        ));
    }

    let parent_dir = dest_db
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent_dir).map_err(io_err)?;
    let tmp = stage_path(Some(parent_dir));
    {
        let mut f = File::create(&tmp).map_err(io_err)?;
        f.write_all(&raw).map_err(io_err)?;
        f.sync_all().map_err(io_err)?;
    }

    let _ = std::fs::remove_file(format!("{}-wal", dest_db.display()));
    let _ = std::fs::remove_file(format!("{}-shm", dest_db.display()));
    std::fs::rename(&tmp, dest_db).map_err(io_err)?;
    if let Ok(dir_handle) = File::open(parent_dir) {
        let _ = dir_handle.sync_all();
    }

    let check_conn = Connection::open_with_flags(
        dest_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(sqlite_err)?;
    let check: String = check_conn
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .map_err(sqlite_err)?;
    if check != "ok" {
        return Err(StoreError::Backend(format!(
            "restored SQLite quick_check failed: {check}"
        )));
    }

    Ok(StandaloneLtxSummary {
        page_size: doc.header.page_size,
        page_count: doc.header.commit,
        txid: doc.header.max_txid,
        raw_bytes: raw.len() as u64,
        compressed_bytes: snapshot.len() as u64,
        raw_sha256,
        raw_blake3: BlobDigest::of(&raw).to_hex(),
        ltx_sha256: sha256_hex(snapshot),
        post_apply_checksum: doc.trailer.post_apply_checksum,
        file_checksum: doc.trailer.file_checksum,
    })
}
