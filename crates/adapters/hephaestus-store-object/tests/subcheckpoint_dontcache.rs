//! Sub-checkpoint FastCDC deduplication, Bao slice verification, and `RWF_DONTCACHE` tests.

use hephaestus_core::{BlobDigest, IdempotencyKey, RepoId, SealedBundle};
use hephaestus_store::{
    BlobLocation, BoxFuture, CatalogStats, CatalogStore, CommitRef, IdempotentReceipt,
    ObjectBackend, StoreError,
};
use hephaestus_store_object::{
    ObjectStoreBackend, ObjectStoreConfig, PackedCasEngine, fetch_verified_subcheckpoint_slice,
    put_subcheckpoint,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

type PackedEntry = (String, String, u64, u32);

#[derive(Default)]
struct MemCatalog {
    inline: Mutex<HashMap<[u8; 32], Vec<u8>>>,
    packed: Mutex<HashMap<[u8; 32], PackedEntry>>,
}

impl CatalogStore for MemCatalog {
    fn put_inline<'a>(
        &'a self,
        d: &'a BlobDigest,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.inline.lock().unwrap().insert(d.0, data.to_vec());
            Ok(())
        })
    }

    fn contains_blob<'a>(&'a self, d: &'a BlobDigest) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            Ok(self.inline.lock().unwrap().contains_key(&d.0)
                || self.packed.lock().unwrap().contains_key(&d.0))
        })
    }

    fn lookup_blob<'a>(
        &'a self,
        d: &'a BlobDigest,
    ) -> BoxFuture<'a, Result<Option<BlobLocation>, StoreError>> {
        Box::pin(async move {
            if let Some(b) = self.inline.lock().unwrap().get(&d.0).cloned() {
                return Ok(Some(BlobLocation::Inline(b)));
            }
            Ok(self.packed.lock().unwrap().get(&d.0).cloned().map(
                |(object_id, bundle_id, byte_offset, byte_len)| BlobLocation::Packed {
                    object_id,
                    bundle_id,
                    byte_offset,
                    byte_len,
                },
            ))
        })
    }

    fn record_bundle<'a>(
        &'a self,
        b: &'a SealedBundle,
        oid: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let mut map = self.packed.lock().unwrap();
            for e in &b.entries {
                map.insert(
                    e.blake3_hash,
                    (
                        oid.to_owned(),
                        b.bundle_id.clone(),
                        e.byte_offset,
                        e.byte_len,
                    ),
                );
            }
            Ok(())
        })
    }

    fn check_idempotent<'a>(
        &'a self,
        _key: &'a IdempotencyKey,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StoreError>> {
        Box::pin(async move { Ok(None) })
    }

    fn record_idempotent<'a>(
        &'a self,
        _key: &'a IdempotencyKey,
        ack: &'a [u8],
        _now_ms: u64,
    ) -> BoxFuture<'a, Result<IdempotentReceipt, StoreError>> {
        Box::pin(async move {
            Ok(IdempotentReceipt {
                already_applied: false,
                ack_payload: ack.to_vec(),
            })
        })
    }

    fn upsert_ref<'a>(&'a self, _r: &'a CommitRef) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move { Ok(()) })
    }

    fn list_refs<'a>(
        &'a self,
        _repo: &'a RepoId,
    ) -> BoxFuture<'a, Result<Vec<CommitRef>, StoreError>> {
        Box::pin(async move { Ok(Vec::new()) })
    }

    fn stats(&self) -> BoxFuture<'_, Result<CatalogStats, StoreError>> {
        Box::pin(async move {
            Ok(CatalogStats {
                inline_count: self.inline.lock().unwrap().len() as u64,
                packed_count: self.packed.lock().unwrap().len() as u64,
                ..CatalogStats::default()
            })
        })
    }

    fn checkpoint_wal(&self) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move { Ok(()) })
    }

    fn export_ltx_snapshot_zstd(&self) -> BoxFuture<'_, Result<Vec<u8>, StoreError>> {
        Box::pin(async move { Ok(Vec::new()) })
    }
}

#[tokio::test]
async fn subcheckpoint_deduplicates_unchanged_spine_and_verifies_bao_slice() {
    let catalog = Arc::new(MemCatalog::default());
    let objects = Arc::new(
        ObjectStoreBackend::from_config(&ObjectStoreConfig::Memory {
            prefix: String::new(),
        })
        .expect("mem store"),
    );
    let cas = PackedCasEngine::new(catalog, objects, 1024 * 1024);

    let mut base = vec![0u8; 4096 + 512 * 1024 + 64 * 1024];
    for (i, b) in base.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(131).wrapping_add(i >> 7)) & 0xFF) as u8;
    }
    let s1 = put_subcheckpoint(&cas, &base, 4096)
        .await
        .expect("put base");
    assert_eq!(s1.deduplicated_bytes, 0);
    assert_eq!(s1.unique_bytes_written, base.len() as u64);

    let mut variant = base.clone();
    for b in &mut variant[base.len() - 4096..] {
        *b ^= 0x5A;
    }
    let s2 = put_subcheckpoint(&cas, &variant, 4096)
        .await
        .expect("put variant");
    assert!(s2.deduplicated_bytes > (400 * 1024));
    assert!(s2.unique_bytes_written < (200 * 1024));

    let slice = fetch_verified_subcheckpoint_slice(
        &cas,
        &s2.manifest_digest,
        base.len() as u64 - 4096,
        4096,
    )
    .await
    .expect("bao slice");
    assert_eq!(slice, &variant[base.len() - 4096..]);

    let missing = fetch_verified_subcheckpoint_slice(&cas, &BlobDigest::of(b"nope"), 0, 16).await;
    assert!(missing.is_err());
}

#[tokio::test]
async fn localfs_large_bundle_round_trips_via_dontcache_path() {
    let dir = std::env::temp_dir().join(format!("hep-dontcache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let backend = ObjectStoreBackend::from_config(&ObjectStoreConfig::LocalFs {
        root: dir.clone(),
        prefix: String::new(),
    })
    .expect("localfs");
    let payload: Vec<u8> = (0..(1024 * 1024 + 4096))
        .map(|i| ((i * 37 + 11) & 0xFF) as u8)
        .collect();
    let put = backend
        .put_bundle("bundle-large.bin", payload.clone())
        .await
        .expect("put large");
    let got = backend.get_bundle(&put.object_id).await.expect("get large");
    assert_eq!(got, payload);
    let _ = std::fs::remove_dir_all(&dir);
}
