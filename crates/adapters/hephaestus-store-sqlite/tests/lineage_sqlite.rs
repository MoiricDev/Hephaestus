//! SQLite lineage edge persistence, idempotent append, MMR inclusion proof, and LTX1 round-trip.

use hephaestus_core::{
    BlobDigest, ChangeId, CommitId, IdempotencyKey, LineageEdgeDraft, LineageFilter, LineageOpKind,
    LineageVerdict, OpId, RepoId, StreamKind, verify_inclusion_proof,
};
use hephaestus_store::{CatalogStore, LogStore};
use hephaestus_store_sqlite::{SqliteStore, restore_ltx_snapshot_zstd};

fn ch(tag: u8) -> ChangeId {
    ChangeId::parse(&std::iter::repeat_n((b'k' + (tag % 10)) as char, 32).collect::<String>())
        .expect("change id")
}

fn hex64(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

#[tokio::test]
async fn sqlite_lineage_chain_mmr_proof_and_ltx_restore() {
    let dir = std::env::temp_dir().join(format!("hep-lineage-sqlite-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db_path = dir.join("catalog.sqlite");
    let store = SqliteStore::open(&db_path).expect("open sqlite");
    let repo = RepoId::parse("moirai").expect("repo");

    let d0 = BlobDigest::of(b"spine-v0");
    let d1 = BlobDigest::of(b"organ-graft");
    let draft0 = LineageEdgeDraft {
        edge_id: "edge-000".into(),
        parent_digests: vec![],
        child_digest: d0,
        change_id: ch(0),
        commit_id: CommitId::parse(&hex64('a')).expect("cm"),
        op_id: OpId::parse(&hex64('1')).expect("op"),
        op_kind: LineageOpKind::Genesis,
        hypothesis_id: "H-00".into(),
        paired_deltas_json: r#"{"delta_vram_bytes":0,"delta_val_nll_ci95":[0.0,0.0]}"#.into(),
        verdict: LineageVerdict::Promoted,
        o11y_custody_uri: "fabrico11y://canonical/823".into(),
        residual: "baseline".into(),
        recorded_at_ms: 1000,
    };
    let key0 = IdempotencyKey {
        repo_id: repo.clone(),
        stream_kind: StreamKind::Lineage,
        digest: BlobDigest::of(b"draft0"),
    };
    let (e0, dup0) = store
        .append_lineage_idempotent(&repo, draft0.clone(), &key0, 1000)
        .await
        .expect("append e0");
    assert!(!dup0);
    let (e0_replay, dup0_replay) = store
        .append_lineage_idempotent(&repo, draft0, &key0, 1001)
        .await
        .expect("replay e0");
    assert!(dup0_replay);
    assert_eq!(e0.record_hash, e0_replay.record_hash);

    let e1 = store
        .append_lineage(
            &repo,
            LineageEdgeDraft {
                edge_id: "edge-001".into(),
                parent_digests: vec![d0],
                child_digest: d1,
                change_id: ch(1),
                commit_id: CommitId::parse(&hex64('b')).expect("cm"),
                op_id: OpId::parse(&hex64('2')).expect("op"),
                op_kind: LineageOpKind::Graft,
                hypothesis_id: "H-01".into(),
                paired_deltas_json: r#"{"delta_val_nll_ci95":[-0.03,-0.01]}"#.into(),
                verdict: LineageVerdict::Specialized,
                o11y_custody_uri: "fabrico11y://canonical/845".into(),
                residual: "role-specific gain".into(),
                recorded_at_ms: 2000,
            },
        )
        .await
        .expect("append e1");

    assert_eq!(store.verify_lineage(&repo).await.expect("verify"), 2);
    let filtered = store
        .query_lineage(
            &repo,
            &LineageFilter {
                hypothesis_id: Some("H-01".into()),
                ..LineageFilter::default()
            },
        )
        .await
        .expect("query");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].edge_id, "edge-001");

    let proof = store
        .lineage_inclusion_proof(&repo, 0)
        .await
        .expect("proof");
    assert!(verify_inclusion_proof(&proof, e0.record_hash, e1.mmr_root));

    let stats = store.stats().await.expect("stats");
    assert_eq!(stats.lineage_count, 2);

    let ltx = store.export_ltx_snapshot_zstd().await.expect("export ltx");
    let restored_path = dir.join("restored.sqlite");
    let restored = restore_ltx_snapshot_zstd(&ltx, &restored_path).expect("restore ltx");
    assert_eq!(
        restored
            .verify_lineage(&repo)
            .await
            .expect("verify restored"),
        2
    );
    let _ = std::fs::remove_dir_all(&dir);
}
