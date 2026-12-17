#![forbid(unsafe_code)]
//! Frozen black-box verifier oracle for `hephaestus repo` VCS commands,
//! `GRNB0002` CAS persistence, and pre-commit secret scrubbing.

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

fn write_file(root: &Path, rel: &str, content: &[u8]) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&p, content).expect("write fixture file");
}

#[test]
fn repo_roundtrip_commit_diff_branch_checkout_and_secret_scrub() {
    let base = temp_dir("repo-vcs");
    let repo_dir = base.join("vault");
    let checkout_dir = base.join("checkout-v1");
    let repo_str = repo_dir.to_str().expect("utf8 path");

    // 1. Init repository
    let out = run_cli(&["repo", "init", "--repo", repo_str, "--bookmark", "main"]);
    assert!(
        out.status.success(),
        "repo init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let init_json = parse_json_stdout(&out);
    assert_eq!(init_json["ok"], Value::Bool(true));

    // 2. Write private knowledge & code files and check status
    write_file(&repo_dir, "notes/design.md", b"# Private Vault Notes\n");
    write_file(
        &repo_dir,
        "code/engine.rs",
        b"pub fn answer() -> u64 { 42 }\n",
    );

    let status_out = run_cli(&["repo", "status", "--repo", repo_str]);
    assert!(status_out.status.success());
    let status_json = parse_json_stdout(&status_out);
    let untracked = status_json["untracked"]
        .as_array()
        .expect("untracked array");
    assert!(untracked.iter().any(|v| v == "notes/design.md"));
    assert!(untracked.iter().any(|v| v == "code/engine.rs"));

    // 3. First commit
    let c1_out = run_cli(&[
        "repo",
        "commit",
        "--repo",
        repo_str,
        "--bookmark",
        "main",
        "--message",
        "initial vault snapshot",
    ]);
    assert!(
        c1_out.status.success(),
        "first commit failed: {}",
        String::from_utf8_lossy(&c1_out.stderr)
    );
    let c1_json = parse_json_stdout(&c1_out);
    let c1_id = c1_json["commit_id"].as_str().expect("commit_id").to_owned();
    assert_eq!(c1_json["files_written"].as_u64(), Some(2));
    assert!(c1_json["cas_chunks"].as_u64().unwrap_or(0) >= 2);

    // 4. Secret-scrubbing pre-commit gate must reject raw keys/tokens without leaking them
    let fake_pem = [
        "-----BEGIN ",
        "OPENSSH ",
        "PRIVATE KEY-----\n",
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n",
        "-----END ",
        "OPENSSH ",
        "PRIVATE KEY-----\n",
    ]
    .concat();
    let fake_pat = ["ghp_", "99887766554433221100aabbccddeeff1234"].concat();
    write_file(
        &repo_dir,
        "secrets/leak.txt",
        format!("{fake_pem}\nTOKEN={fake_pat}\n").as_bytes(),
    );

    let blocked = run_cli(&[
        "repo",
        "commit",
        "--repo",
        repo_str,
        "--bookmark",
        "main",
        "--message",
        "should be blocked",
    ]);
    assert_eq!(
        blocked.status.code(),
        Some(3),
        "secret commit must exit 3, got {:?}: stderr={}",
        blocked.status.code(),
        String::from_utf8_lossy(&blocked.stderr)
    );
    let combined_out = format!(
        "{}{}",
        String::from_utf8_lossy(&blocked.stdout),
        String::from_utf8_lossy(&blocked.stderr)
    );
    assert!(
        !combined_out.contains(&fake_pat),
        "secret gate must never echo raw token"
    );
    fs::remove_file(repo_dir.join("secrets/leak.txt")).expect("remove secret fixture");
    let _ = fs::remove_dir(repo_dir.join("secrets"));

    // 5. Second clean commit modifying one file and adding another
    write_file(
        &repo_dir,
        "notes/design.md",
        b"# Private Vault Notes\nUpdated revision.\n",
    );
    write_file(&repo_dir, "notes/second.md", b"Second note.\n");

    let c2_out = run_cli(&[
        "repo",
        "commit",
        "--repo",
        repo_str,
        "--bookmark",
        "main",
        "--message",
        "second vault snapshot",
    ]);
    assert!(c2_out.status.success());
    let c2_json = parse_json_stdout(&c2_out);
    let c2_id = c2_json["commit_id"]
        .as_str()
        .expect("c2 commit_id")
        .to_owned();
    assert_ne!(c1_id, c2_id);

    // 6. Log must show exactly 2 commits
    let log_out = run_cli(&[
        "repo",
        "log",
        "--repo",
        repo_str,
        "--bookmark",
        "main",
        "--limit",
        "10",
    ]);
    assert!(log_out.status.success());
    let log_json = parse_json_stdout(&log_out);
    let commits = log_json["commits"].as_array().expect("commits array");
    assert_eq!(commits.len(), 2);
    assert_eq!(commits[0]["commit_id"].as_str(), Some(c2_id.as_str()));
    assert_eq!(commits[1]["commit_id"].as_str(), Some(c1_id.as_str()));

    // 7. Diff between c1 and c2
    let diff_out = run_cli(&[
        "repo", "diff", "--repo", repo_str, "--from", &c1_id, "--to", &c2_id,
    ]);
    assert!(diff_out.status.success());
    let diff_json = parse_json_stdout(&diff_out);
    let entries = diff_json["entries"].as_array().expect("diff entries");
    assert!(
        entries
            .iter()
            .any(|e| e["path"] == "notes/design.md" && e["status"] == "modified")
    );
    assert!(
        entries
            .iter()
            .any(|e| e["path"] == "notes/second.md" && e["status"] == "added")
    );

    // 8. Branch creation and listing
    let br_create = run_cli(&[
        "repo", "branch", "--repo", repo_str, "--create", "baseline", "--target", &c1_id,
    ]);
    assert!(br_create.status.success());
    let br_list = run_cli(&["repo", "branch", "--repo", repo_str, "--list"]);
    assert!(br_list.status.success());
    let br_json = parse_json_stdout(&br_list);
    assert_eq!(
        br_json["branches"]["baseline"].as_str(),
        Some(c1_id.as_str())
    );
    assert_eq!(br_json["branches"]["main"].as_str(), Some(c2_id.as_str()));

    // 9. Checkout baseline branch to fresh directory
    let co_out = run_cli(&[
        "repo",
        "checkout",
        "--repo",
        repo_str,
        "--rev",
        "baseline",
        "--out",
        checkout_dir.to_str().expect("checkout utf8"),
    ]);
    assert!(
        co_out.status.success(),
        "checkout failed: {}",
        String::from_utf8_lossy(&co_out.stderr)
    );
    assert_eq!(
        fs::read(checkout_dir.join("notes/design.md")).expect("read checked out file"),
        b"# Private Vault Notes\n"
    );
    assert!(!checkout_dir.join("notes/second.md").exists());

    // 10. File deletion must commit cleanly, appear in diff, and never resurrect on checkout
    fs::remove_file(repo_dir.join("notes/second.md")).expect("delete second.md");
    let c3_out = run_cli(&[
        "repo",
        "commit",
        "--repo",
        repo_str,
        "--bookmark",
        "main",
        "--message",
        "delete second note",
    ]);
    assert!(c3_out.status.success());
    let c3_id = parse_json_stdout(&c3_out)["commit_id"]
        .as_str()
        .expect("c3 commit_id")
        .to_owned();
    let st3 = parse_json_stdout(&run_cli(&["repo", "status", "--repo", repo_str]));
    assert!(
        st3["deleted"].as_array().expect("deleted").is_empty(),
        "deleted file must not remain pending after commit"
    );
    let diff23 = parse_json_stdout(&run_cli(&[
        "repo", "diff", "--repo", repo_str, "--from", &c2_id, "--to", &c3_id,
    ]));
    assert!(
        diff23["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|e| e["path"] == "notes/second.md" && e["status"] == "deleted")
    );
    let co_del = base.join("checkout-deleted");
    let co_del_str = co_del.to_str().expect("utf8");
    assert!(
        run_cli(&[
            "repo", "checkout", "--repo", repo_str, "--rev", "main", "--out", co_del_str
        ])
        .status
        .success()
    );
    assert!(!co_del.join("notes/second.md").exists());

    // 11. JSON/YAML colon secrets (sk-, fw_, Bearer JWT) must be blocked with exit 3
    let json_secret = format!(
        r#"{{"api_key": "{}live-99887766554433221100aabbccddeeff", "fw": "{}3Z99887766554433221100aabbccdd", "auth": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig1234567890"}}"#,
        "sk-", "fw_"
    );
    write_file(&repo_dir, "config.json", json_secret.as_bytes());
    let blocked_json = run_cli(&[
        "repo",
        "commit",
        "--repo",
        repo_str,
        "--bookmark",
        "main",
        "--message",
        "blocked json secret",
    ]);
    assert_eq!(blocked_json.status.code(), Some(3));
    fs::remove_file(repo_dir.join("config.json")).expect("remove config.json");

    // 12. Mutually exclusive / incomplete branch flags must exit 1
    assert_eq!(
        run_cli(&["repo", "branch", "--repo", repo_str, "--target", &c1_id])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        run_cli(&[
            "repo", "branch", "--repo", repo_str, "--list", "--create", "bad", "--target", &c1_id
        ])
        .status
        .code(),
        Some(1)
    );

    // 13. `.hephaestus` CAS is authoritative: removing it must cause checkout to fail
    fs::remove_dir_all(repo_dir.join(".hephaestus")).expect("remove .hephaestus CAS");
    let co_missing = base.join("checkout-missing-cas");
    let co_m_str = co_missing.to_str().expect("utf8");
    assert!(
        !run_cli(&[
            "repo", "checkout", "--repo", repo_str, "--rev", "main", "--out", co_m_str
        ])
        .status
        .success()
    );

    let _ = fs::remove_dir_all(&base);
}
