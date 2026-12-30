//! Sub-checkpoint deduplication over FastCDC (`8/32/128 KiB`), `GRNB0002` CAS, and Bao slices.

use crate::cas_engine::PackedCasEngine;
use hephaestus_core::{
    BAO_CHUNK_LEN, BAO_PARENT_LEN, BlobDigest, FastCdcConfig, INLINE_BLOB_THRESHOLD,
    chunk_bytes_with_config, encode_outboard, verify_and_decode_slice,
};
use hephaestus_store::StoreError;
use serde::{Deserialize, Serialize};

/// Reference to one content-defined chunk stored in [`PackedCasEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRef {
    /// Byte offset inside the reconstructed artifact payload.
    pub offset: u64,
    /// Uncompressed chunk byte length.
    pub len: u32,
    /// BLAKE3 digest keying this chunk in inline/packed CAS.
    pub digest: BlobDigest,
}

/// Content-addressed manifest binding an optional inline header, Bao outboard, and FastCDC chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkedArtifactManifest {
    /// Whole-artifact BLAKE3 digest across all bytes.
    pub whole_blake3: BlobDigest,
    /// Total byte length of the artifact.
    pub total_len: u64,
    /// 32-byte Bao Merkle root digest over `1 KiB` chunks.
    pub bao_root: BlobDigest,
    /// BLAKE3 digest of the stored Bao outboard blob.
    pub outboard_digest: BlobDigest,
    /// Optional inline header digest (`<= 8 KiB`, for example `SGNTAMAL` or `SGNTCAPS`).
    pub inline_header_digest: Option<BlobDigest>,
    /// Ordered FastCDC (`8/32/128 KiB`) chunk references.
    pub chunks: Vec<ChunkRef>,
}

/// Summary returned after storing a chunked artifact and deduplicating unchanged chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubCheckpointPutSummary {
    /// BLAKE3 digest of the serialized [`ChunkedArtifactManifest`] stored inline in SQLite WAL.
    pub manifest_digest: BlobDigest,
    /// Whole-artifact digest committed in the manifest.
    pub whole_blake3: BlobDigest,
    /// Bao Merkle root digest committed in the manifest.
    pub bao_root: BlobDigest,
    /// Total chunks referenced by the manifest.
    pub total_chunks: usize,
    /// Chunks already present in CAS before this upload.
    pub deduplicated_chunks: usize,
    /// Uncompressed bytes newly written into CAS.
    pub unique_bytes_written: u64,
    /// Uncompressed bytes reused from existing CAS chunks.
    pub deduplicated_bytes: u64,
}

fn bao_chunk_count(total_len: u64) -> u64 {
    if total_len == 0 {
        1
    } else {
        total_len.div_ceil(BAO_CHUNK_LEN as u64)
    }
}

fn bao_left_chunks(chunks: u64) -> u64 {
    1u64 << (u64::BITS - 1 - (chunks - 1).leading_zeros())
}

struct RegionExtractor<'a> {
    outboard: &'a [u8],
    cursor: usize,
    region: &'a [u8],
    region_start: u64,
    total_len: u64,
    start_chunk: u64,
    end_chunk: u64,
    out: Vec<u8>,
}

impl RegionExtractor<'_> {
    fn walk(&mut self, first_chunk: u64, chunks: u64) -> Result<(), StoreError> {
        if chunks == 1 {
            let abs = first_chunk * (BAO_CHUNK_LEN as u64);
            let len = self.total_len.saturating_sub(abs).min(BAO_CHUNK_LEN as u64) as usize;
            let rel = usize::try_from(abs.saturating_sub(self.region_start))
                .map_err(|_| StoreError::Backend("bao region offset overflow".into()))?;
            let slice = self
                .region
                .get(rel..rel + len)
                .ok_or_else(|| StoreError::Backend("bao region truncated".into()))?;
            self.out.extend_from_slice(slice);
            return Ok(());
        }
        let next = self
            .cursor
            .checked_add(BAO_PARENT_LEN)
            .ok_or_else(|| StoreError::Backend("bao outboard overflow".into()))?;
        let parent = self
            .outboard
            .get(self.cursor..next)
            .ok_or_else(|| StoreError::Backend("bao outboard truncated".into()))?;
        self.cursor = next;
        self.out.extend_from_slice(parent);
        let left_c = bao_left_chunks(chunks);
        let right_c = chunks - left_c;
        if first_chunk < self.end_chunk && first_chunk + left_c > self.start_chunk {
            self.walk(first_chunk, left_c)?;
        } else {
            self.cursor = self
                .cursor
                .checked_add((left_c.saturating_sub(1) as usize) * BAO_PARENT_LEN)
                .ok_or_else(|| StoreError::Backend("bao skip overflow".into()))?;
        }
        let r_first = first_chunk + left_c;
        if r_first < self.end_chunk && r_first + right_c > self.start_chunk {
            self.walk(r_first, right_c)?;
        } else {
            self.cursor = self
                .cursor
                .checked_add((right_c.saturating_sub(1) as usize) * BAO_PARENT_LEN)
                .ok_or_else(|| StoreError::Backend("bao skip overflow".into()))?;
        }
        Ok(())
    }
}

/// Stores an artifact using `<= 8 KiB` inline headers, `8/32/128 KiB` FastCDC chunks,
/// and a Bao Merkle outboard so unchanged spines incur zero duplicate packed bytes.
pub async fn put_subcheckpoint(
    cas: &PackedCasEngine,
    bytes: &[u8],
    header_len: usize,
) -> Result<SubCheckpointPutSummary, StoreError> {
    if header_len > INLINE_BLOB_THRESHOLD || header_len > bytes.len() {
        return Err(StoreError::InvalidInput(format!(
            "header_len {header_len} exceeds inline threshold {INLINE_BLOB_THRESHOLD} or payload len {}",
            bytes.len()
        )));
    }
    let whole_blake3 = BlobDigest::of(bytes);
    let bao = encode_outboard(bytes);
    let outboard_digest = cas.put_blob(bao.outboard, false).await?;

    let mut chunks = Vec::new();
    let mut dedup_chunks = 0usize;
    let mut unique_bytes = 0u64;
    let mut dedup_bytes = 0u64;

    let inline_header_digest = if header_len > 0 {
        let hdr = &bytes[..header_len];
        let dig = BlobDigest::of(hdr);
        if cas.catalog().contains_blob(&dig).await? {
            dedup_chunks += 1;
            dedup_bytes += hdr.len() as u64;
        } else {
            cas.catalog().put_inline(&dig, hdr).await?;
            unique_bytes += hdr.len() as u64;
        }
        chunks.push(ChunkRef {
            offset: 0,
            len: hdr.len() as u32,
            digest: dig,
        });
        Some(dig)
    } else {
        None
    };

    let body = &bytes[header_len..];
    for ch in chunk_bytes_with_config(body, FastCdcConfig::default()) {
        if cas.catalog().contains_blob(&ch.hash).await? {
            dedup_chunks += 1;
            dedup_bytes += ch.len as u64;
        } else {
            let slice = body[ch.offset..ch.offset + ch.len].to_vec();
            let _ = cas.put_blob(slice, ch.len > INLINE_BLOB_THRESHOLD).await?;
            unique_bytes += ch.len as u64;
        }
        chunks.push(ChunkRef {
            offset: (header_len + ch.offset) as u64,
            len: ch.len as u32,
            digest: ch.hash,
        });
    }
    let _ = cas.flush_bundle().await?;

    let manifest = ChunkedArtifactManifest {
        whole_blake3,
        total_len: bytes.len() as u64,
        bao_root: bao.root,
        outboard_digest,
        inline_header_digest,
        chunks,
    };
    let manifest_bytes = serde_json::to_vec(&manifest)
        .map_err(|e| StoreError::Serialization(format!("manifest json: {e}")))?;
    let manifest_digest = BlobDigest::of(&manifest_bytes);
    cas.catalog()
        .put_inline(&manifest_digest, &manifest_bytes)
        .await?;

    Ok(SubCheckpointPutSummary {
        manifest_digest,
        whole_blake3,
        bao_root: bao.root,
        total_chunks: manifest.chunks.len(),
        deduplicated_chunks: dedup_chunks,
        unique_bytes_written: unique_bytes,
        deduplicated_bytes: dedup_bytes,
    })
}

/// Loads a [`ChunkedArtifactManifest`] stored inline in SQLite WAL.
pub async fn load_subcheckpoint_manifest(
    cas: &PackedCasEngine,
    manifest_digest: &BlobDigest,
) -> Result<Option<ChunkedArtifactManifest>, StoreError> {
    let Some(raw) = cas.get_blob(manifest_digest).await? else {
        return Ok(None);
    };
    let manifest: ChunkedArtifactManifest = serde_json::from_slice(&raw)
        .map_err(|e| StoreError::Serialization(format!("manifest decode: {e}")))?;
    Ok(Some(manifest))
}

/// Hydrates and Bao-verifies an exact byte range `[offset..offset + len)` without fetching the full blob.
pub async fn fetch_verified_subcheckpoint_slice(
    cas: &PackedCasEngine,
    manifest_digest: &BlobDigest,
    offset: u64,
    len: u64,
) -> Result<Vec<u8>, StoreError> {
    let manifest = load_subcheckpoint_manifest(cas, manifest_digest)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("manifest {manifest_digest} not found")))?;
    let end = offset
        .checked_add(len)
        .ok_or_else(|| StoreError::InvalidInput("slice range overflow".into()))?;
    if end > manifest.total_len {
        return Err(StoreError::InvalidInput(format!(
            "slice [{offset}..{end}) exceeds total_len {}",
            manifest.total_len
        )));
    }
    let chunk_sz = BAO_CHUNK_LEN as u64;
    let start_chunk = if len == 0 {
        (offset / chunk_sz).min(bao_chunk_count(manifest.total_len) - 1)
    } else {
        offset / chunk_sz
    };
    let end_chunk = if len == 0 {
        start_chunk + 1
    } else {
        end.div_ceil(chunk_sz)
    };
    let aligned_start = start_chunk * chunk_sz;
    let aligned_end = (end_chunk * chunk_sz).min(manifest.total_len);
    let mut region = vec![0u8; (aligned_end - aligned_start) as usize];
    for ch in &manifest.chunks {
        let ov_start = ch.offset.max(aligned_start);
        let ov_end = (ch.offset + u64::from(ch.len)).min(aligned_end);
        if ov_start >= ov_end {
            continue;
        }
        let chunk_bytes = cas
            .get_blob(&ch.digest)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("missing chunk {}", ch.digest)))?;
        let s = (ov_start - ch.offset) as usize;
        let d = (ov_start - aligned_start) as usize;
        let n = (ov_end - ov_start) as usize;
        region[d..d + n].copy_from_slice(&chunk_bytes[s..s + n]);
    }
    let outboard = cas
        .get_blob(&manifest.outboard_digest)
        .await?
        .ok_or_else(|| StoreError::NotFound("missing bao outboard".into()))?;
    let mut ext = RegionExtractor {
        outboard: &outboard,
        cursor: 8,
        region: &region,
        region_start: aligned_start,
        total_len: manifest.total_len,
        start_chunk,
        end_chunk,
        out: manifest.total_len.to_le_bytes().to_vec(),
    };
    ext.walk(0, bao_chunk_count(manifest.total_len))?;
    if ext.cursor != outboard.len() {
        return Err(StoreError::Backend("bao outboard length mismatch".into()));
    }
    verify_and_decode_slice(&ext.out, &manifest.bao_root, offset, len)
        .map_err(|e| StoreError::Backend(format!("bao verify: {e}")))
}
