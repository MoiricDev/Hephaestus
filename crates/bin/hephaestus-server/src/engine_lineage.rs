//! Lineage DAG, deterministic Markdown distillation, and sub-checkpoint CAS methods on [`HephaestusEngine`].

use crate::engine::HephaestusEngine;
use hephaestus_core::{
    BlobDigest, DistillFormat, IdempotencyKey, LineageEdgeDraft, LineageEdgeRecord, LineageFilter,
    MmrProof, NicheBucket, NicheEntryRecord, ObservationFilter, RepoId, StreamKind,
    distill_lineage_markdown,
};
use hephaestus_store::{LogStore, StoreError};
use hephaestus_store_object::{
    SubCheckpointPutSummary, fetch_verified_subcheckpoint_slice, put_subcheckpoint,
};
use std::sync::atomic::Ordering;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u128::from(u64::MAX)) as u64)
}

impl HephaestusEngine {
    /// Atomically appends a phylogenetic lineage edge inside a single `BEGIN IMMEDIATE` transaction.
    pub async fn append_lineage_idempotent(
        &self,
        repo_id: &RepoId,
        draft: LineageEdgeDraft,
    ) -> Result<(LineageEdgeRecord, bool), StoreError> {
        let raw =
            serde_json::to_vec(&draft).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let key = IdempotencyKey {
            repo_id: repo_id.clone(),
            stream_kind: StreamKind::Lineage,
            digest: BlobDigest::of(&raw),
        };
        self.sqlite()
            .append_lineage_idempotent(repo_id, draft, &key, now_unix_ms())
            .await
    }

    /// Queries phylogenetic lineage edges matching `filter` for `repo_id`.
    pub async fn query_lineage(
        &self,
        repo_id: &RepoId,
        filter: &LineageFilter,
    ) -> Result<Vec<LineageEdgeRecord>, StoreError> {
        self.sqlite().query_lineage(repo_id, filter).await
    }

    /// Verifies `repo_id`'s lineage hash chain and MMR roots.
    pub async fn verify_lineage(&self, repo_id: &RepoId) -> Result<u64, StoreError> {
        self.sqlite().verify_lineage(repo_id).await
    }

    /// Returns an `O(log N)` MMR inclusion proof for lineage edge `seq` in `repo_id`.
    pub async fn lineage_inclusion_proof(
        &self,
        repo_id: &RepoId,
        seq: u64,
    ) -> Result<MmrProof, StoreError> {
        self.sqlite().lineage_inclusion_proof(repo_id, seq).await
    }

    /// Deterministically compiles decisions, observations, and lineage edges into Markdown,
    /// returning `(markdown, elapsed_us, mmr_root_hex)`.
    pub async fn distill_lineage(
        &self,
        repo_id: &RepoId,
        format: DistillFormat,
    ) -> Result<(String, u64, String), StoreError> {
        let started = Instant::now();
        let decisions = self
            .query_decisions(repo_id, None, None, Some(1000))
            .await?;
        let obs_filter = ObservationFilter {
            limit: Some(1000),
            ..ObservationFilter::default()
        };
        let observations = self.query_observations(repo_id, &obs_filter).await?;
        let lin_filter = LineageFilter {
            limit: Some(1000),
            ..LineageFilter::default()
        };
        let edges = self.query_lineage(repo_id, &lin_filter).await?;
        let markdown = distill_lineage_markdown(repo_id, format, &decisions, &observations, &edges);
        let mmr_root_hex = edges
            .last()
            .map_or_else(|| BlobDigest::default().to_hex(), |e| e.mmr_root.to_hex());
        let elapsed_us = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
        Ok((markdown, elapsed_us, mmr_root_hex))
    }

    /// Stores a sub-checkpoint artifact deduplicated through FastCDC (`8/32/128 KiB`) and Bao.
    pub async fn put_subcheckpoint_bytes(
        &self,
        bytes: &[u8],
        header_len: usize,
    ) -> Result<SubCheckpointPutSummary, StoreError> {
        put_subcheckpoint(self.cas(), bytes, header_len).await
    }

    /// Hydrates and Bao-verifies an exact byte slice from a stored sub-checkpoint manifest.
    pub async fn get_subcheckpoint_slice_hex(
        &self,
        manifest_hex: &str,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, StoreError> {
        let digest = BlobDigest::from_hex(manifest_hex)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        fetch_verified_subcheckpoint_slice(self.cas(), &digest, offset, len).await
    }

    /// Updates background bundling pause state for single-streamer UMC isolation.
    #[must_use]
    pub fn set_background_bundling_paused(&self, paused: bool) -> bool {
        self.background_bundling_paused
            .swap(paused, Ordering::AcqRel);
        paused
    }

    /// Returns whether background bundling and periodic `"LTX1"` shipping are paused.
    #[must_use]
    pub fn is_background_bundling_paused(&self) -> bool {
        self.background_bundling_paused.load(Ordering::Acquire)
    }

    /// Upserts a validated clean [`NicheEntryRecord`] into the four-niche donor archive.
    pub async fn upsert_niche_entry(
        &self,
        repo_id: &RepoId,
        entry: NicheEntryRecord,
    ) -> Result<NicheEntryRecord, StoreError> {
        self.sqlite().upsert_niche_entry(repo_id, entry).await
    }

    /// Queries niche archive entries for `repo_id`, optionally filtered to one [`NicheBucket`].
    pub async fn query_niche_entries(
        &self,
        repo_id: &RepoId,
        niche: Option<NicheBucket>,
    ) -> Result<Vec<NicheEntryRecord>, StoreError> {
        self.sqlite().query_niche_entries(repo_id, niche).await
    }

    /// Selects the highest-scoring clean complementary donor for `niche`.
    pub async fn select_complementary_donor(
        &self,
        repo_id: &RepoId,
        niche: NicheBucket,
        exclude: Option<BlobDigest>,
    ) -> Result<Option<NicheEntryRecord>, StoreError> {
        self.sqlite()
            .select_complementary_donor(repo_id, niche, exclude)
            .await
    }
}
