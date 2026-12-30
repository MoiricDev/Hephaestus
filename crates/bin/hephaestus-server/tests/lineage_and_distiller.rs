//! End-to-end IPv6 HTTP/1.1 + QUIC lineage DAG, MMR proof, distiller, and sub-checkpoint test.

use hephaestus_core::{
    BlobDigest, ChangeId, CommitId, DistillFormat, LineageEdgeDraft, LineageOpKind, LineageVerdict,
    MmrProof, OpId, RepoId, verify_inclusion_proof,
};
use hephaestus_jj::JjRepoService;
use hephaestus_server::{
    HephaestusEngine, HttpAuthMode, HttpBridgeConfig, QuicRequest, QuicResponse,
    build_http_router_with_config,
};
use hephaestus_store_object::{
    NoopWebhookSink, ObjectStoreBackend, ObjectStoreConfig, PackedCasEngine,
};
use hephaestus_store_sqlite::SqliteStore;
use std::sync::Arc;
use tokio::net::TcpListener;

fn ch(tag: u8) -> ChangeId {
    ChangeId::parse(&std::iter::repeat_n((b'k' + (tag % 10)) as char, 32).collect::<String>())
        .expect("change id")
}

fn hex64(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

#[tokio::test]
async fn ipv6_http_and_quic_lineage_distill_and_subcheckpoint_round_trip() {
    let dir = std::env::temp_dir().join(format!("hep-srv-lineage-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    let sqlite = SqliteStore::open(dir.join("catalog.sqlite")).expect("sqlite");
    let objects = Arc::new(
        ObjectStoreBackend::from_config(&ObjectStoreConfig::LocalFs {
            root: dir.join("objects"),
            prefix: String::new(),
        })
        .expect("localfs"),
    );
    let cas = PackedCasEngine::new(Arc::new(sqlite.clone()), objects, 1024 * 1024);
    let jj = JjRepoService::new("Hephaestus Test", "test@example.invalid").expect("jj");
    let engine = Arc::new(HephaestusEngine::new(
        sqlite,
        cas,
        Arc::new(NoopWebhookSink),
        jj,
        None,
    ));

    let listener = TcpListener::bind("[::1]:0").await.expect("bind ipv6");
    let addr = listener.local_addr().expect("addr");
    let router = build_http_router_with_config(
        Arc::clone(&engine),
        HttpBridgeConfig {
            auth: HttpAuthMode::AllowUnauthenticatedLoopback,
            ..HttpBridgeConfig::default()
        },
    );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://{addr}");
    let d0 = BlobDigest::of(b"spine-base");
    let draft = LineageEdgeDraft {
        edge_id: "edge-000".into(),
        parent_digests: vec![],
        child_digest: d0,
        change_id: ch(0),
        commit_id: CommitId::parse(&hex64('a')).expect("cm"),
        op_id: OpId::parse(&hex64('1')).expect("op"),
        op_kind: LineageOpKind::Genesis,
        hypothesis_id: "H-00".into(),
        paired_deltas_json: r#"{"delta_val_nll_ci95":[-0.50,-0.48]}"#.into(),
        verdict: LineageVerdict::Promoted,
        o11y_custody_uri: "fabrico11y://canonical/845".into(),
        residual: "baseline established".into(),
        recorded_at_ms: 1000,
    };

    let post_res: serde_json::Value = client
        .post(format!("{base}/v1/lineage"))
        .json(&serde_json::json!({ "repo_id": "moirai", "draft": draft }))
        .send()
        .await
        .expect("post lineage")
        .json()
        .await
        .expect("json");
    assert_eq!(post_res["deduplicated"], false);
    let rec: hephaestus_core::LineageEdgeRecord =
        serde_json::from_value(post_res["record"].clone()).expect("decode record");
    let rec_hash = rec.record_hash;
    let mmr_root = rec.mmr_root;

    let verify_res: serde_json::Value = client
        .get(format!("{base}/v1/lineage/moirai/verify"))
        .send()
        .await
        .expect("verify")
        .json()
        .await
        .expect("json");
    assert_eq!(verify_res["verified_count"], 1);
    assert_eq!(verify_res["mmr_root"], mmr_root.to_hex());

    let proof: MmrProof = client
        .get(format!("{base}/v1/lineage/moirai/proof/0"))
        .send()
        .await
        .expect("proof")
        .json()
        .await
        .expect("proof json");
    assert!(verify_inclusion_proof(&proof, rec_hash, mmr_root));

    let distill = client
        .get(format!("{base}/v1/lineage/moirai/distill?format=tldr"))
        .send()
        .await
        .expect("distill");
    let elapsed_us: u64 = distill
        .headers()
        .get("x-hephaestus-distill-us")
        .expect("elapsed header")
        .to_str()
        .expect("str")
        .parse()
        .expect("u64");
    assert!(elapsed_us < 50_000, "distill took {elapsed_us} us");
    let body = distill.text().await.expect("text");
    assert!(body.contains("edge-000"));
    assert!(!body.contains('!'));

    let mut payload = vec![0u8; 4096 + 128 * 1024];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i * 53 + 7) & 0xFF) as u8;
    }
    let put_sc: hephaestus_store_object::SubCheckpointPutSummary = client
        .post(format!("{base}/v1/subcheckpoints?header_len=4096"))
        .body(payload.clone())
        .send()
        .await
        .expect("put subckpt")
        .json()
        .await
        .expect("json");
    let mh = put_sc.manifest_digest.to_hex();
    let slice = client
        .get(format!(
            "{base}/v1/subcheckpoints/{mh}/slice?offset=4096&len=8192"
        ))
        .send()
        .await
        .expect("get slice")
        .bytes()
        .await
        .expect("bytes");
    assert_eq!(hephaestus_server::MAX_HTTP_BODY_BYTES, 256 * 1024 * 1024);
    assert_eq!(slice.as_ref(), &payload[4096..12288]);

    // Single-streamer lease pauses background bundling and shipping.
    let lease_on: serde_json::Value = client
        .post(format!("{base}/v1/streamer-lease"))
        .json(&serde_json::json!({ "active": true }))
        .send()
        .await
        .expect("lease on")
        .json()
        .await
        .expect("lease json");
    assert_eq!(lease_on["background_bundling_paused"], true);
    let lease_get: serde_json::Value = client
        .get(format!("{base}/v1/streamer-lease"))
        .send()
        .await
        .expect("lease get")
        .json()
        .await
        .expect("lease get json");
    assert_eq!(lease_get["active"], true);
    let lease_off: serde_json::Value = client
        .post(format!("{base}/v1/streamer-lease"))
        .json(&serde_json::json!({ "active": false }))
        .send()
        .await
        .expect("lease off")
        .json()
        .await
        .expect("lease off json");
    assert_eq!(lease_off["background_bundling_paused"], false);

    // QUIC handler parity
    let q_resp = engine
        .handle_quic(QuicRequest::DistillLineage {
            repo_id: RepoId::parse("moirai").expect("repo"),
            format: DistillFormat::Faq,
        })
        .await;
    match q_resp {
        QuicResponse::Distilled {
            markdown,
            elapsed_us,
            ..
        } => {
            assert!(elapsed_us < 50_000);
            assert!(markdown.contains("moirai"));
        }
        other => panic!("unexpected QUIC response: {other:?}"),
    }

    srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
