//! `hephaestus db {snapshot, replicate, restore, verify}` Litestream `"LTX1"` SQLite WAL CLI.

use crate::io_guard::{
    CliError, MAX_BINARY_LTX_BYTES, parse_flag_token, parse_u64_flag, read_bounded_input,
    reject_if_fifo, require_value,
};
use hephaestus_store_sqlite::{
    backup_sqlite_file_bytes, restore_sqlite_file_from_ltx_zstd, snapshot_sqlite_file_to_ltx_zstd,
    verify_ltx_snapshot_zstd,
};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

fn atomic_write_bytes(dest: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| CliError::Operational(format!("create parent dir: {e}")))?;
    }
    let tmp = dest.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut f = File::create(&tmp)
            .map_err(|e| CliError::Operational(format!("create temp output: {e}")))?;
        f.write_all(bytes)
            .map_err(|e| CliError::Operational(format!("write temp output: {e}")))?;
        f.sync_all()
            .map_err(|e| CliError::Operational(format!("fsync temp output: {e}")))?;
    }
    std::fs::rename(&tmp, dest)
        .map_err(|e| CliError::Operational(format!("rename output: {e}")))?;
    Ok(())
}

pub(crate) fn run(args: &[String]) -> Result<(), CliError> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(CliError::Operational(
            "Usage: hephaestus db <snapshot|replicate|restore|verify> [options]".into(),
        ));
    };
    match sub.as_str() {
        "snapshot" => run_snapshot(rest),
        "replicate" => run_replicate(rest),
        "restore" => run_restore(rest),
        "verify" => run_verify(rest),
        other => Err(CliError::Operational(format!(
            "unknown db subcommand `{other}`"
        ))),
    }
}

fn run_snapshot(args: &[String]) -> Result<(), CliError> {
    let mut db: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut txid: u64 = 1;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--db" => db = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--out" => out = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--txid" => txid = parse_u64_flag(flag, require_value(flag, inline, &mut iter)?)?,
            other => {
                return Err(CliError::Operational(format!(
                    "unknown db snapshot flag `{other}`"
                )));
            }
        }
    }
    let db = db.ok_or_else(|| CliError::Operational("--db is required".into()))?;
    let out = out.ok_or_else(|| CliError::Operational("--out is required".into()))?;
    reject_if_fifo(&db)?;
    let (compressed, summary) = snapshot_sqlite_file_to_ltx_zstd(&db, txid)
        .map_err(|e| CliError::Operational(format!("db snapshot failed: {e}")))?;
    atomic_write_bytes(&out, &compressed)?;

    println!(
        "{}",
        json!({
            "ok": true,
            "out": out.display().to_string(),
            "txid": summary.txid,
            "page_size": summary.page_size,
            "page_count": summary.page_count,
            "raw_bytes": summary.raw_bytes,
            "compressed_bytes": summary.compressed_bytes,
            "raw_sha256": summary.raw_sha256,
            "raw_blake3": summary.raw_blake3,
            "ltx_sha256": summary.ltx_sha256,
        })
    );
    Ok(())
}

fn run_replicate(args: &[String]) -> Result<(), CliError> {
    let mut db: Option<PathBuf> = None;
    let mut replica_dir: Option<PathBuf> = None;
    let mut txid: u64 = 1;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--db" => db = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--replica-dir" => {
                replica_dir = Some(PathBuf::from(require_value(flag, inline, &mut iter)?));
            }
            "--txid" => txid = parse_u64_flag(flag, require_value(flag, inline, &mut iter)?)?,
            other => {
                return Err(CliError::Operational(format!(
                    "unknown db replicate flag `{other}`"
                )));
            }
        }
    }
    let db = db.ok_or_else(|| CliError::Operational("--db is required".into()))?;
    let replica_dir =
        replica_dir.ok_or_else(|| CliError::Operational("--replica-dir is required".into()))?;
    reject_if_fifo(&db)?;
    std::fs::create_dir_all(&replica_dir)
        .map_err(|e| CliError::Operational(format!("create replica dir: {e}")))?;

    let (compressed, summary) = snapshot_sqlite_file_to_ltx_zstd(&db, txid)
        .map_err(|e| CliError::Operational(format!("db replicate failed: {e}")))?;
    let short_sha = &summary.raw_sha256[..16];
    let snap_name = format!("tx-{:012}-{short_sha}.ltx.zst", summary.txid);
    let snap_path = replica_dir.join(&snap_name);
    atomic_write_bytes(&snap_path, &compressed)?;

    let manifest = json!({
        "txid": summary.txid,
        "snapshot_file": snap_name,
        "snapshot_path": snap_path.display().to_string(),
        "raw_sha256": summary.raw_sha256,
        "raw_blake3": summary.raw_blake3,
        "ltx_sha256": summary.ltx_sha256,
        "page_size": summary.page_size,
        "page_count": summary.page_count,
        "compressed_bytes": summary.compressed_bytes,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| CliError::Operational(format!("serialize replica manifest: {e}")))?;
    atomic_write_bytes(&replica_dir.join("latest.json"), &manifest_bytes)?;

    println!(
        "{}",
        json!({
            "ok": true,
            "snapshot_path": snap_path.display().to_string(),
            "txid": summary.txid,
            "raw_sha256": summary.raw_sha256,
            "ltx_sha256": summary.ltx_sha256,
            "compressed_bytes": summary.compressed_bytes,
        })
    );
    Ok(())
}

fn run_restore(args: &[String]) -> Result<(), CliError> {
    let mut input: Option<String> = None;
    let mut out: Option<PathBuf> = None;
    let mut expected_sha256: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--in" => input = Some(require_value(flag, inline, &mut iter)?.to_owned()),
            "--out" => out = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--expected-sha256" => {
                expected_sha256 = Some(require_value(flag, inline, &mut iter)?.to_owned());
            }
            other => {
                return Err(CliError::Operational(format!(
                    "unknown db restore flag `{other}`"
                )));
            }
        }
    }
    let input = input.ok_or_else(|| CliError::Operational("--in is required".into()))?;
    let out = out.ok_or_else(|| CliError::Operational("--out is required".into()))?;
    let bytes = read_bounded_input(&input, MAX_BINARY_LTX_BYTES)?;
    let summary = restore_sqlite_file_from_ltx_zstd(&bytes, &out, expected_sha256.as_deref())
        .map_err(|e| CliError::Validation(format!("db restore failed: {e}")))?;

    println!(
        "{}",
        json!({
            "ok": true,
            "restored": out.display().to_string(),
            "txid": summary.txid,
            "page_size": summary.page_size,
            "page_count": summary.page_count,
            "raw_sha256": summary.raw_sha256,
            "raw_blake3": summary.raw_blake3,
        })
    );
    Ok(())
}

fn run_verify(args: &[String]) -> Result<(), CliError> {
    let mut input: Option<String> = None;
    let mut db: Option<PathBuf> = None;
    let mut expected_sha256: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--in" => input = Some(require_value(flag, inline, &mut iter)?.to_owned()),
            "--db" => db = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--expected-sha256" => {
                expected_sha256 = Some(require_value(flag, inline, &mut iter)?.to_owned());
            }
            other => {
                return Err(CliError::Operational(format!(
                    "unknown db verify flag `{other}`"
                )));
            }
        }
    }
    let input = input.ok_or_else(|| CliError::Operational("--in is required".into()))?;
    let bytes = read_bounded_input(&input, MAX_BINARY_LTX_BYTES)?;
    let summary = verify_ltx_snapshot_zstd(&bytes, expected_sha256.as_deref())
        .map_err(|e| CliError::Validation(format!("db verify failed: {e}")))?;

    let mut sha256_match = true;
    if let Some(live_db) = db {
        reject_if_fifo(&live_db)?;
        let (raw, _) = backup_sqlite_file_bytes(&live_db)
            .map_err(|e| CliError::Operational(format!("read live db for verify: {e}")))?;
        let live_sha = hex::encode(Sha256::digest(&raw));
        if live_sha != summary.raw_sha256 {
            return Err(CliError::Validation(
                "live SQLite SHA-256 does not match LTX1 snapshot".into(),
            ));
        }
        sha256_match = true;
    }

    println!(
        "{}",
        json!({
            "ok": true,
            "sha256_match": sha256_match,
            "txid": summary.txid,
            "page_size": summary.page_size,
            "page_count": summary.page_count,
            "raw_sha256": summary.raw_sha256,
            "ltx_sha256": summary.ltx_sha256,
        })
    );
    Ok(())
}
