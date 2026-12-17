#![forbid(unsafe_code)]
//! Frozen black-box verifier oracle for `hephaestus db` Litestream `"LTX1"`
//! SQLite WAL snapshot, replicate, restore, and SHA-256 round-trip integrity.

use rusqlite::{Connection, params};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(prefix: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "hephaestus-w16-{prefix}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hephaestus"))
        .args(args)
        .output()
        .expect("spawn hephaestus binary")
}

fn parse_json_stdout(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout ({e}): stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn seed_realms_private_db(db_path: &Path) {
    let conn = Connection::open(db_path).expect("open realms private.sqlite3");
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE realm_entries (
             id INTEGER PRIMARY KEY,
             namespace TEXT NOT NULL,
             payload BLOB NOT NULL,
             updated_ms INTEGER NOT NULL
         );
         CREATE TABLE hexcore_sessions (
             session_id TEXT PRIMARY KEY,
             status TEXT NOT NULL,
             turn_count INTEGER NOT NULL
         );",
    )
    .expect("create realms tables");
    for i in 1..=25i64 {
        conn.execute(
            "INSERT INTO realm_entries (id, namespace, payload, updated_ms) VALUES (?1, ?2, ?3, ?4)",
            params![
                i,
                format!("realm/private/{i}"),
                vec![(i as u8).wrapping_mul(7); 512],
                1_760_000_000_000i64 + i
            ],
        )
        .expect("insert realm entry");
    }
    conn.execute(
        "INSERT INTO hexcore_sessions (session_id, status, turn_count) VALUES (?1, ?2, ?3)",
        params!["sess-w16-001", "sealed", 12i64],
    )
    .expect("insert hexcore session");
}

#[test]
fn db_ltx1_snapshot_replicate_restore_verify_and_tamper_reject() {
    let base = temp_dir("db-ltx");
    let src_db = base.join("private.sqlite3");
    let snap_path = base.join("private.ltx.zst");
    let restored_db = base.join("restored.sqlite3");
    let replica_dir = base.join("replicas");
    let replicated_restore = base.join("restored-from-replica.sqlite3");

    seed_realms_private_db(&src_db);

    // 1. Snapshot Realms private.sqlite3 to LTX1 Zstd
    let snap_out = run_cli(&[
        "db",
        "snapshot",
        "--db",
        src_db.to_str().expect("utf8"),
        "--out",
        snap_path.to_str().expect("utf8"),
        "--txid",
        "1",
    ]);
    assert!(
        snap_out.status.success(),
        "db snapshot failed: {}",
        String::from_utf8_lossy(&snap_out.stderr)
    );
    let snap_json = parse_json_stdout(&snap_out);
    let raw_sha256 = snap_json["raw_sha256"]
        .as_str()
        .expect("raw_sha256")
        .to_owned();
    assert_eq!(raw_sha256.len(), 64);
    assert!(snap_json["page_count"].as_u64().unwrap_or(0) >= 2);

    // 2. Verify snapshot against live DB and expected SHA-256
    let ver_out = run_cli(&[
        "db",
        "verify",
        "--in",
        snap_path.to_str().expect("utf8"),
        "--db",
        src_db.to_str().expect("utf8"),
        "--expected-sha256",
        &raw_sha256,
    ]);
    assert!(
        ver_out.status.success(),
        "db verify failed: {}",
        String::from_utf8_lossy(&ver_out.stderr)
    );
    let ver_json = parse_json_stdout(&ver_out);
    assert_eq!(ver_json["ok"], Value::Bool(true));
    assert_eq!(ver_json["sha256_match"], Value::Bool(true));

    // 3. Restore snapshot and check row-for-row parity
    let res_out = run_cli(&[
        "db",
        "restore",
        "--in",
        snap_path.to_str().expect("utf8"),
        "--out",
        restored_db.to_str().expect("utf8"),
        "--expected-sha256",
        &raw_sha256,
    ]);
    assert!(
        res_out.status.success(),
        "db restore failed: {}",
        String::from_utf8_lossy(&res_out.stderr)
    );
    let restored_conn = Connection::open(&restored_db).expect("open restored db");
    let count: i64 = restored_conn
        .query_row("SELECT COUNT(*) FROM realm_entries", [], |r| r.get(0))
        .expect("count realm_entries");
    assert_eq!(count, 25);
    let sess_turns: i64 = restored_conn
        .query_row(
            "SELECT turn_count FROM hexcore_sessions WHERE session_id = 'sess-w16-001'",
            [],
            |r| r.get(0),
        )
        .expect("query hexcore_sessions");
    assert_eq!(sess_turns, 12);

    // 4. Tamper detection: flip 1 byte in snapshot
    let mut tampered = fs::read(&snap_path).expect("read snapshot");
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    let tampered_path = base.join("tampered.ltx.zst");
    fs::write(&tampered_path, &tampered).expect("write tampered snapshot");
    let bad_ver = run_cli(&[
        "db",
        "verify",
        "--in",
        tampered_path.to_str().expect("utf8"),
    ]);
    assert!(
        !bad_ver.status.success(),
        "tampered LTX1 snapshot must be rejected"
    );

    // 5. Replicate into replica directory and restore from manifest target
    let rep_out = run_cli(&[
        "db",
        "replicate",
        "--db",
        src_db.to_str().expect("utf8"),
        "--replica-dir",
        replica_dir.to_str().expect("utf8"),
        "--txid",
        "2",
    ]);
    assert!(
        rep_out.status.success(),
        "db replicate failed: {}",
        String::from_utf8_lossy(&rep_out.stderr)
    );
    let rep_json = parse_json_stdout(&rep_out);
    let rep_snap = rep_json["snapshot_path"].as_str().expect("snapshot_path");
    let rep_sha = rep_json["raw_sha256"].as_str().expect("rep raw_sha256");
    let rep_restore = run_cli(&[
        "db",
        "restore",
        "--in",
        rep_snap,
        "--out",
        replicated_restore.to_str().expect("utf8"),
        "--expected-sha256",
        rep_sha,
    ]);
    assert!(rep_restore.status.success());

    let _ = fs::remove_dir_all(&base);
}
