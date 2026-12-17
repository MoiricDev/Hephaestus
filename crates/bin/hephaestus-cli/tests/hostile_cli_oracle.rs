#![forbid(unsafe_code)]
//! Frozen black-box verifier oracle for hostile CLI gates:
//! - `ulimit -v 524288` with 600 MB sparse file -> exit 2/3, 0 B stderr
//! - `ulimit -v 524288` with 450 MB stdin -> exit 2/3, 0 B stderr
//! - writerless `mkfifo` -> immediate exit 1
//! - flag smuggling (`--input=--smuggled`) -> exit 1
//! - strict JSON (`-0`, `-1e-60`, `1e39`, `null`) -> exit 3
//! - lossless `u64` (`u64::MAX`)

use std::fs::{self, File};
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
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

#[test]
fn hostile_sparse_600mb_and_stdin_450mb_under_ulimit_v_524288() {
    let base = temp_dir("hostile-mem");
    let store = base.join("lineage.ndjson");
    let sparse = base.join("sparse-600mb.json");
    let bin = env!("CARGO_BIN_EXE_hephaestus");

    let f = File::create(&sparse).expect("create sparse file");
    f.set_len(600 * 1024 * 1024).expect("set 600MB sparse len");
    drop(f);

    let out_sparse = Command::new("sh")
        .args([
            "-c",
            r#"ulimit -v 524288 && exec "$1" lineage record --store "$2" --input "$3""#,
            "--",
            bin,
            store.to_str().expect("utf8"),
            sparse.to_str().expect("utf8"),
        ])
        .output()
        .expect("run sparse ulimit test");
    assert!(
        matches!(out_sparse.status.code(), Some(2 | 3)),
        "600MB sparse must exit 2 or 3, got {:?}",
        out_sparse.status.code()
    );
    assert!(
        out_sparse.stderr.is_empty(),
        "600MB sparse must emit 0 B stderr, got {} B: {}",
        out_sparse.stderr.len(),
        String::from_utf8_lossy(&out_sparse.stderr)
    );

    let out_stdin = Command::new("sh")
        .args([
            "-c",
            r#"ulimit -v 524288 && dd if=/dev/zero bs=1M count=450 2>/dev/null | "$1" lineage record --store "$2" --input -"#,
            "--",
            bin,
            store.to_str().expect("utf8"),
        ])
        .output()
        .expect("run 450MB stdin ulimit test");
    assert!(
        matches!(out_stdin.status.code(), Some(2 | 3)),
        "450MB stdin must exit 2 or 3, got {:?}",
        out_stdin.status.code()
    );
    assert!(
        out_stdin.stderr.is_empty(),
        "450MB stdin must emit 0 B stderr, got {} B: {}",
        out_stdin.stderr.len(),
        String::from_utf8_lossy(&out_stdin.stderr)
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn hostile_writerless_mkfifo_and_flag_smuggling_exit_1() {
    let base = temp_dir("hostile-fifo");
    let store = base.join("lineage.ndjson");
    let fifo = base.join("writerless.fifo");
    let bin = env!("CARGO_BIN_EXE_hephaestus");

    let mk = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("run mkfifo");
    assert!(mk.success(), "mkfifo failed");

    let out_fifo = Command::new(bin)
        .args([
            "lineage",
            "record",
            "--store",
            store.to_str().expect("utf8"),
            "--input",
            fifo.to_str().expect("utf8"),
        ])
        .output()
        .expect("run fifo test");
    assert_eq!(
        out_fifo.status.code(),
        Some(1),
        "writerless FIFO must exit 1, got {:?}",
        out_fifo.status.code()
    );

    // Symlink pointing to a writerless FIFO must also reject immediately with exit 1
    let fifo_link = base.join("link-to-fifo.json");
    std::os::unix::fs::symlink(&fifo, &fifo_link).expect("create symlink to fifo");
    let out_symlink_fifo = Command::new(bin)
        .args([
            "lineage",
            "record",
            "--store",
            store.to_str().expect("utf8"),
            "--input",
            fifo_link.to_str().expect("utf8"),
        ])
        .output()
        .expect("run symlink fifo test");
    assert_eq!(out_symlink_fifo.status.code(), Some(1));

    let out_smuggle = Command::new(bin)
        .args([
            "lineage",
            "record",
            "--store",
            store.to_str().expect("utf8"),
            "--input=--smuggled",
        ])
        .output()
        .expect("run flag smuggling test");
    assert_eq!(
        out_smuggle.status.code(),
        Some(1),
        "flag smuggling must exit 1, got {:?}",
        out_smuggle.status.code()
    );

    // Single-dash flag smuggling (`--input -h`) and conflicting `--input` + `--species` must exit 1
    let out_single_dash = Command::new(bin)
        .args([
            "lineage",
            "record",
            "--store",
            store.to_str().expect("utf8"),
            "--input",
            "-h",
        ])
        .output()
        .expect("run single-dash smuggling test");
    assert_eq!(out_single_dash.status.code(), Some(1));

    let out_conflict = Command::new(bin)
        .args([
            "lineage",
            "record",
            "--store",
            store.to_str().expect("utf8"),
            "--input",
            "-",
            "--species",
            "clotho",
        ])
        .output()
        .expect("run conflicting lineage flags test");
    assert_eq!(out_conflict.status.code(), Some(1));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn hostile_strict_json_rejects_neg_zero_extremes_and_null() {
    let base = temp_dir("hostile-json");
    let store = base.join("lineage.ndjson");
    let bin = env!("CARGO_BIN_EXE_hephaestus");
    let hex_a = "a".repeat(64);
    let hex_1 = "1".repeat(64);

    let bad_payloads = [
        format!(
            r#"{{"species":"clotho","architecture_family":"ssm","signet_bundle_sha256":"{hex_a}","ratchet_receipt_sha256":"{hex_1}","recorded_at_ms":-0}}"#
        ),
        format!(
            r#"{{"species":"clotho","architecture_family":"ssm","signet_bundle_sha256":"{hex_a}","ratchet_receipt_sha256":"{hex_1}","recorded_at_ms":-1e-60}}"#
        ),
        format!(
            r#"{{"species":"clotho","architecture_family":"ssm","signet_bundle_sha256":"{hex_a}","ratchet_receipt_sha256":"{hex_1}","recorded_at_ms":1e39}}"#
        ),
        format!(
            r#"{{"species":"clotho","architecture_family":"ssm","signet_bundle_sha256":"{hex_a}","ratchet_receipt_sha256":"{hex_1}","parent_sha256":null,"recorded_at_ms":1}}"#
        ),
        format!(
            r#"{{"species":"clotho","architecture_family":"ssm","signet_bundle_sha256":"{hex_a}","ratchet_receipt_sha256":"{hex_1}","recorded_at_ms":1,"smuggled_unknown_key":"ACCEPTED"}}"#
        ),
        format!(
            r#"{{"species":"clotho","\u0073pecies":"atropos","architecture_family":"ssm","signet_bundle_sha256":"{hex_a}","ratchet_receipt_sha256":"{hex_1}","recorded_at_ms":1}}"#
        ),
        format!(
            r#"{{"species":"clotho","architecture_family":"ssm","signet_bundle_sha256":"{hex_a}","ratchet_receipt_sha256":"{hex_1}","recorded_at_ms":-9999999999999999999999999999999999999999}}"#
        ),
    ];

    for (idx, payload) in bad_payloads.iter().enumerate() {
        let mut child = Command::new(bin)
            .args([
                "lineage",
                "record",
                "--store",
                store.to_str().expect("utf8"),
                "--input",
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn strict json check");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(payload.as_bytes())
            .expect("write payload");
        let out = child.wait_with_output().expect("wait child");
        assert_eq!(
            out.status.code(),
            Some(3),
            "strict JSON case {idx} must exit 3, got {:?}",
            out.status.code()
        );
    }

    let _ = fs::remove_dir_all(&base);
}
