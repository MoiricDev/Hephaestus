//! HTTP/1.1 routes for phylogenetic lineage DAG, deterministic Markdown distillation,
//! and Bao-verified sub-checkpoint slice hydration.

use crate::error_map::sanitize_bad_request;
use crate::http::HttpBridgeState;
use crate::http_git::map_store_err as map_err;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use hephaestus_core::{
    BlobDigest, DistillFormat, LineageEdgeDraft, LineageFilter, LineageOpKind, LineageVerdict,
    NicheBucket, NicheEntryRecord, RepoId,
};
use serde::Deserialize;

#[derive(Deserialize)]
pub(crate) struct LineageAppendBody {
    pub(crate) repo_id: String,
    pub(crate) draft: LineageEdgeDraft,
}

#[derive(Deserialize)]
pub(crate) struct LineageQueryParams {
    pub(crate) hypothesis_id: Option<String>,
    pub(crate) op_kind: Option<LineageOpKind>,
    pub(crate) verdict: Option<LineageVerdict>,
    pub(crate) child_digest: Option<String>,
    pub(crate) since_seq: Option<u64>,
    pub(crate) limit: Option<usize>,
}

#[derive(Deserialize)]
pub(crate) struct DistillParams {
    pub(crate) format: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct SubCheckpointPutParams {
    pub(crate) header_len: Option<usize>,
}

#[derive(Deserialize)]
pub(crate) struct SliceParams {
    pub(crate) offset: u64,
    pub(crate) len: u64,
}

#[derive(Deserialize)]
pub(crate) struct StreamerLeaseBody {
    pub(crate) active: bool,
}

#[derive(Deserialize)]
pub(crate) struct NicheQueryParams {
    pub(crate) niche: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct DonorQueryParams {
    pub(crate) niche: String,
    pub(crate) exclude: Option<String>,
}

pub(crate) fn lineage_routes() -> Router<HttpBridgeState> {
    Router::new()
        .route("/v1/lineage", post(append_lineage))
        .route("/v1/lineage/{repo}", get(query_lineage))
        .route("/v1/lineage/{repo}/verify", get(verify_lineage))
        .route("/v1/lineage/{repo}/proof/{seq}", get(lineage_proof))
        .route("/v1/lineage/{repo}/distill", get(distill_lineage))
        .route(
            "/v1/lineage/{repo}/niches",
            get(query_niches).post(upsert_niche),
        )
        .route("/v1/lineage/{repo}/niches/donor", get(get_niche_donor))
        .route("/v1/subcheckpoints", post(put_subcheckpoint))
        .route(
            "/v1/subcheckpoints/{manifest_hash}/slice",
            get(get_subcheckpoint_slice),
        )
        .route(
            "/v1/streamer-lease",
            get(get_streamer_lease).post(post_streamer_lease),
        )
}

async fn append_lineage(
    State(state): State<HttpBridgeState>,
    Json(body): Json<LineageAppendBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let repo_id = RepoId::parse(&body.repo_id)
        .map_err(|e| sanitize_bad_request("invalid repository identifier", &e.to_string()))?;
    let (record, deduplicated) = state
        .eng
        .append_lineage_idempotent(&repo_id, body.draft)
        .await
        .map_err(map_err)?;
    Ok(Json(
        serde_json::json!({ "record": record, "deduplicated": deduplicated }),
    ))
}

async fn query_lineage(
    State(state): State<HttpBridgeState>,
    Path(repo): Path<String>,
    Query(q): Query<LineageQueryParams>,
) -> Result<Json<Vec<hephaestus_core::LineageEdgeRecord>>, (StatusCode, String)> {
    let repo_id = RepoId::parse(&repo)
        .map_err(|e| sanitize_bad_request("invalid repository identifier", &e.to_string()))?;
    let child_digest = q
        .child_digest
        .as_deref()
        .map(BlobDigest::from_hex)
        .transpose()
        .map_err(|e| sanitize_bad_request("invalid child_digest", &e.to_string()))?;
    let filter = LineageFilter {
        hypothesis_id: q.hypothesis_id,
        op_kind: q.op_kind,
        verdict: q.verdict,
        child_digest,
        since_seq: q.since_seq,
        limit: q.limit,
    };
    state
        .eng
        .query_lineage(&repo_id, &filter)
        .await
        .map(Json)
        .map_err(map_err)
}

async fn verify_lineage(
    State(state): State<HttpBridgeState>,
    Path(repo): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let repo_id = RepoId::parse(&repo)
        .map_err(|e| sanitize_bad_request("invalid repository identifier", &e.to_string()))?;
    let verified_count = state.eng.verify_lineage(&repo_id).await.map_err(map_err)?;
    let filter = LineageFilter {
        since_seq: verified_count.checked_sub(1),
        limit: Some(1),
        ..LineageFilter::default()
    };
    let mmr_root = state
        .eng
        .query_lineage(&repo_id, &filter)
        .await
        .map_err(map_err)?
        .last()
        .map_or_else(|| BlobDigest::default().to_hex(), |e| e.mmr_root.to_hex());
    Ok(Json(serde_json::json!({
        "verified_count": verified_count,
        "mmr_root": mmr_root,
    })))
}

async fn lineage_proof(
    State(state): State<HttpBridgeState>,
    Path((repo, seq)): Path<(String, u64)>,
) -> Result<Json<hephaestus_core::MmrProof>, (StatusCode, String)> {
    let repo_id = RepoId::parse(&repo)
        .map_err(|e| sanitize_bad_request("invalid repository identifier", &e.to_string()))?;
    state
        .eng
        .lineage_inclusion_proof(&repo_id, seq)
        .await
        .map(Json)
        .map_err(map_err)
}

async fn distill_lineage(
    State(state): State<HttpBridgeState>,
    Path(repo): Path<String>,
    Query(q): Query<DistillParams>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let repo_id = RepoId::parse(&repo)
        .map_err(|e| sanitize_bad_request("invalid repository identifier", &e.to_string()))?;
    let fmt_raw = q.format.as_deref().unwrap_or("tldr");
    let format = DistillFormat::parse(fmt_raw).ok_or_else(|| {
        sanitize_bad_request(
            "invalid distill format (expected tldr|faq|writeup)",
            fmt_raw,
        )
    })?;
    let (markdown, elapsed_us, mmr_root) = state
        .eng
        .distill_lineage(&repo_id, format)
        .await
        .map_err(map_err)?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/markdown; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&elapsed_us.to_string()) {
        headers.insert("x-hephaestus-distill-us", v);
    }
    if let Ok(v) = HeaderValue::from_str(&mmr_root) {
        headers.insert("x-hephaestus-mmr-root", v);
    }
    Ok((headers, markdown))
}

async fn put_subcheckpoint(
    State(state): State<HttpBridgeState>,
    Query(q): Query<SubCheckpointPutParams>,
    body: Bytes,
) -> Result<Json<hephaestus_store_object::SubCheckpointPutSummary>, (StatusCode, String)> {
    state
        .eng
        .put_subcheckpoint_bytes(&body, q.header_len.unwrap_or(0))
        .await
        .map(Json)
        .map_err(map_err)
}

async fn get_subcheckpoint_slice(
    State(state): State<HttpBridgeState>,
    Path(manifest_hash): Path<String>,
    Query(q): Query<SliceParams>,
) -> Result<Bytes, (StatusCode, String)> {
    state
        .eng
        .get_subcheckpoint_slice_hex(&manifest_hash, q.offset, q.len)
        .await
        .map(Bytes::from)
        .map_err(map_err)
}

async fn get_streamer_lease(State(state): State<HttpBridgeState>) -> Json<serde_json::Value> {
    let paused = state.eng.is_background_bundling_paused();
    Json(serde_json::json!({ "active": paused, "background_bundling_paused": paused }))
}

async fn post_streamer_lease(
    State(state): State<HttpBridgeState>,
    Json(body): Json<StreamerLeaseBody>,
) -> Json<serde_json::Value> {
    let paused = state.eng.set_background_bundling_paused(body.active);
    Json(serde_json::json!({ "active": paused, "background_bundling_paused": paused }))
}

async fn upsert_niche(
    State(state): State<HttpBridgeState>,
    Path(repo): Path<String>,
    Json(entry): Json<NicheEntryRecord>,
) -> Result<Json<NicheEntryRecord>, (StatusCode, String)> {
    let repo_id = RepoId::parse(&repo)
        .map_err(|e| sanitize_bad_request("invalid repository identifier", &e.to_string()))?;
    state
        .eng
        .upsert_niche_entry(&repo_id, entry)
        .await
        .map(Json)
        .map_err(map_err)
}

async fn query_niches(
    State(state): State<HttpBridgeState>,
    Path(repo): Path<String>,
    Query(q): Query<NicheQueryParams>,
) -> Result<Json<Vec<NicheEntryRecord>>, (StatusCode, String)> {
    let repo_id = RepoId::parse(&repo)
        .map_err(|e| sanitize_bad_request("invalid repository identifier", &e.to_string()))?;
    let niche = q
        .niche
        .as_deref()
        .map(|raw| {
            NicheBucket::parse(raw).ok_or_else(|| sanitize_bad_request("invalid niche bucket", raw))
        })
        .transpose()?;
    state
        .eng
        .query_niche_entries(&repo_id, niche)
        .await
        .map(Json)
        .map_err(map_err)
}

async fn get_niche_donor(
    State(state): State<HttpBridgeState>,
    Path(repo): Path<String>,
    Query(q): Query<DonorQueryParams>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let repo_id = RepoId::parse(&repo)
        .map_err(|e| sanitize_bad_request("invalid repository identifier", &e.to_string()))?;
    let niche = NicheBucket::parse(&q.niche)
        .ok_or_else(|| sanitize_bad_request("invalid niche bucket", &q.niche))?;
    let exclude = q
        .exclude
        .as_deref()
        .map(BlobDigest::from_hex)
        .transpose()
        .map_err(|e| sanitize_bad_request("invalid exclude digest", &e.to_string()))?;
    let donor = state
        .eng
        .select_complementary_donor(&repo_id, niche, exclude)
        .await
        .map_err(map_err)?;
    Ok(Json(serde_json::json!({ "donor": donor })))
}
