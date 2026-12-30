#![forbid(unsafe_code)]
//! Object storage adapters (`object_store` + native-IPv6 Google Drive), packed CAS engine,
//! and outbound push webhook sink.

mod cas_engine;
mod drive_client;
mod drive_http;
mod drive_ops;
pub mod io_dontcache;
mod object_adapter;
pub mod subcheckpoint_cas;
mod webhook;

pub use cas_engine::PackedCasEngine;
pub use drive_client::GoogleDriveStore;
pub use drive_http::{
    DRIVE_CHUNK_ALIGNMENT, DRIVE_UPLOAD_CHUNK_BYTES, DriveHttpClient, GOOGLE_DRIVE_BASE_URL,
};
pub use drive_ops::{DriveBundleEntry, DriveHttpError};
pub use io_dontcache::{
    DONTCACHE_THRESHOLD_BYTES, read_file_dontcache, read_range_dontcache, write_at_dontcache,
    write_file_dontcache,
};
pub use object_adapter::{ObjectStoreBackend, ObjectStoreConfig};
pub use subcheckpoint_cas::{
    ChunkRef, ChunkedArtifactManifest, SubCheckpointPutSummary, fetch_verified_subcheckpoint_slice,
    load_subcheckpoint_manifest, put_subcheckpoint,
};
pub use webhook::{HttpWebhookSink, NoopWebhookSink};
