#![forbid(unsafe_code)]
//! Frozen black-box verifier oracle for `hephaestus lineage` (Clotho/Lachesis/Atropos DAG)
//! and `hephaestus capabilities --format json`.

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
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

#[test]
fn capabilities_manifest_and_lineage_dag_verify() {
    // 1. Capabilities manifest
    let caps_out = run_cli(&["capabilities", "--format", "json"]);
    assert!(
        caps_out.status.success(),
        "capabilities failed: {}",
        String::from_utf8_lossy(&caps_out.stderr)
    );
    let caps = parse_json_stdout(&caps_out);
    assert_eq!(caps["service"].as_str(), Some("hephaestus"));
    assert_eq!(
        caps["repository"].as_str(),
        Some("https://github.com/MoiricDev/Hephaestus")
    );
    let species = caps["lineage_species"].as_array().expect("lineage_species");
    assert!(species.iter().any(|v| v == "clotho"));
    assert!(species.iter().any(|v| v == "lachesis"));
    assert!(species.iter().any(|v| v == "atropos"));

    // 2. Lineage DAG: Clotho -> Lachesis -> Atropos
    let base = temp_dir("lineage");
    let store = base.join("lineage.ndjson");
    let store_str = store.to_str().expect("utf8");

    let clotho_in = base.join("clotho.json");
    fs::write(
        &clotho_in,
        format!(
            r#"{{"species":"clotho","architecture_family":"sparse-ssm-dense-head","signet_bundle_sha256":"{}","ratchet_receipt_sha256":"{}","recorded_at_ms":18446744073709551615}}"#,
            "a".repeat(64),
            "1".repeat(64)
        ),
    )
    .expect("write clotho input");

    let r1 = run_cli(&[
        "lineage",
        "record",
        "--store",
        store_str,
        "--input",
        clotho_in.to_str().expect("utf8"),
    ]);
    assert!(
        r1.status.success(),
        "clotho record failed: {}",
        String::from_utf8_lossy(&r1.stderr)
    );
    let n1 = parse_json_stdout(&r1);
    let n1_sha = n1["node_sha256"].as_str().expect("n1 sha").to_owned();
    assert_eq!(n1["recorded_at_ms"].as_u64(), Some(u64::MAX));

    let r2 = run_cli(&[
        "lineage",
        "record",
        "--store",
        store_str,
        "--species",
        "lachesis",
        "--architecture-family",
        "gated-linear-attention",
        "--signet-bundle-sha256",
        &"b".repeat(64),
        "--parent-sha256",
        &n1_sha,
        "--ratchet-receipt-sha256",
        &"2".repeat(64),
        "--recorded-at-ms",
        "9007199254740993",
    ]);
    assert!(
        r2.status.success(),
        "lachesis record failed: {}",
        String::from_utf8_lossy(&r2.stderr)
    );
    let n2 = parse_json_stdout(&r2);
    let n2_sha = n2["node_sha256"].as_str().expect("n2 sha").to_owned();
    assert_eq!(n2["recorded_at_ms"].as_u64(), Some(9_007_199_254_740_993));

    let r3 = run_cli(&[
        "lineage",
        "record",
        "--store",
        store_str,
        "--species",
        "atropos",
        "--architecture-family",
        "distilled-edge-quant",
        "--signet-bundle-sha256",
        &"c".repeat(64),
        "--parent-sha256",
        &n2_sha,
        "--ratchet-receipt-sha256",
        &"3".repeat(64),
        "--recorded-at-ms",
        "1765993942000",
    ]);
    assert!(r3.status.success());

    // 3. Reject marketing version number in architecture_family
    let bad_ver = run_cli(&[
        "lineage",
        "record",
        "--store",
        store_str,
        "--species",
        "clotho",
        "--architecture-family",
        "clotho-v2.0-alpha.1",
        "--signet-bundle-sha256",
        &"d".repeat(64),
        "--ratchet-receipt-sha256",
        &"4".repeat(64),
        "--recorded-at-ms",
        "1000",
    ]);
    assert_eq!(bad_ver.status.code(), Some(3));

    // 4. Show & verify DAG
    let show = run_cli(&["lineage", "show", "--store", store_str]);
    assert!(show.status.success());
    let show_json = parse_json_stdout(&show);
    let nodes = show_json["nodes"].as_array().expect("nodes array");
    assert_eq!(nodes.len(), 3);
    assert_eq!(nodes[0]["recorded_at_ms"].as_u64(), Some(u64::MAX));

    let ver = run_cli(&["lineage", "verify", "--store", store_str]);
    assert!(ver.status.success());
    let ver_json = parse_json_stdout(&ver);
    assert_eq!(ver_json["ok"], Value::Bool(true));
    assert_eq!(ver_json["node_count"].as_u64(), Some(3));
    assert_eq!(ver_json["root_count"].as_u64(), Some(1));
    assert_eq!(ver_json["leaf_count"].as_u64(), Some(1));

    // 5. Tamper with ledger and confirm verify rejects
    let tampered = fs::read_to_string(&store)
        .expect("read store")
        .replace("distilled-edge-quant", "tampered-family");
    fs::write(&store, tampered).expect("write tampered store");
    let bad_dag = run_cli(&["lineage", "verify", "--store", store_str]);
    assert_eq!(bad_dag.status.code(), Some(3));

    let _ = fs::remove_dir_all(&base);
}
