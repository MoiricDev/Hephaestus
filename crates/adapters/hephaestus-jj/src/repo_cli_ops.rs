//! High-level VCS operations (`log`, `diff`, `branch`, `checkout`) on [`JjRepoService`].

use crate::repo_ops::{JjRepoService, jj_err};
use hephaestus_core::BlobDigest;
use hephaestus_store::StoreError;
use jj_lib::object_id::ObjectId as _;
use jj_lib::op_store::RefTarget;
use jj_lib::ref_name::RefName;
use jj_lib::repo::Repo as _;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Component, Path};

/// Summary of a single commit returned by [`JjRepoService::log_commits`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JjCommitSummary {
    /// Jujutsu `CommitId` hex string.
    pub commit_id: String,
    /// Jujutsu `ChangeId` hex string.
    pub change_id: String,
    /// Commit description message.
    pub description: String,
    /// Parent commit ID hex strings.
    pub parents: Vec<String>,
    /// Committer timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Local bookmarks pointing at this commit.
    pub bookmarks: Vec<String>,
}

/// Deterministic file diff entry between two revisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JjDiffEntry {
    /// Repository-relative file path.
    pub path: String,
    /// Change status (`added`, `modified`, or `deleted`).
    pub status: String,
    /// BLAKE3 hex digest in the base revision, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_blake3: Option<String>,
    /// BLAKE3 hex digest in the target revision, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_blake3: Option<String>,
    /// File byte length in the base revision.
    pub old_bytes: usize,
    /// File byte length in the target revision.
    pub new_bytes: usize,
}

fn resolve_rev_to_commit_id(
    repo: &jj_lib::repo::ReadonlyRepo,
    rev: &str,
) -> Result<jj_lib::backend::CommitId, StoreError> {
    let bm = RefName::new(rev);
    if let Some(cid) = repo.view().get_local_bookmark(bm).adds().flatten().next() {
        return Ok(cid.clone());
    }
    let raw = hex::decode(rev)
        .map_err(|_| StoreError::InvalidInput(format!("unknown bookmark or commit hex `{rev}`")))?;
    let cid = jj_lib::backend::CommitId::from_bytes(&raw);
    let _ = repo
        .store()
        .get_commit(&cid)
        .map_err(|e| jj_err("resolve commit", e))?;
    Ok(cid)
}

fn validate_safe_rel_path(rel: &str) -> Result<(), StoreError> {
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(StoreError::InvalidInput(format!(
            "refusing absolute checkout path `{rel}`"
        )));
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(StoreError::InvalidInput(format!(
                "refusing traversal checkout path `{rel}`"
            )));
        }
    }
    Ok(())
}

impl JjRepoService {
    /// Replaces the full tree with `input.files` (recording deletions of omitted paths),
    /// moves `input.bookmark`, and commits the transaction.
    pub async fn commit_worktree_snapshot(
        &self,
        root: &Path,
        input: &crate::repo_ops::JjCommitInput,
    ) -> Result<crate::repo_ops::JjCommitResult, StoreError> {
        self.commit_tree_with_mode(root, input, true).await
    }

    /// Lists all local bookmarks mapped to their target `CommitId` hex string.
    pub async fn list_bookmarks(
        &self,
        root: &Path,
    ) -> Result<BTreeMap<String, String>, StoreError> {
        let svc = self.clone();
        let root_buf = root.to_path_buf();
        tokio::task::spawn_blocking(move || {
            futures::executor::block_on(async {
                let repo = svc.load_repo_local(&root_buf).await?;
                let mut out = BTreeMap::new();
                for (name, target) in repo.view().local_bookmarks() {
                    if let Some(cid) = target.adds().flatten().next() {
                        out.insert(name.as_str().to_owned(), cid.hex());
                    }
                }
                Ok(out)
            })
        })
        .await
        .map_err(|e| jj_err("join list_bookmarks", e))?
    }

    /// Creates or moves a local bookmark to `target_rev` (bookmark name or commit hex).
    pub async fn set_bookmark(
        &self,
        root: &Path,
        bookmark: &str,
        target_rev: &str,
    ) -> Result<String, StoreError> {
        let svc = self.clone();
        let root_buf = root.to_path_buf();
        let bm_owned = bookmark.to_owned();
        let rev_owned = target_rev.to_owned();
        tokio::task::spawn_blocking(move || {
            futures::executor::block_on(async {
                let repo = svc.load_repo_local(&root_buf).await?;
                let cid = resolve_rev_to_commit_id(&repo, &rev_owned)?;
                let mut tx = repo.start_transaction();
                tx.repo_mut().set_local_bookmark_target(
                    RefName::new(&bm_owned),
                    RefTarget::normal(cid.clone()),
                );
                let _ = tx
                    .commit(format!("set bookmark {bm_owned}"))
                    .await
                    .map_err(|e| jj_err("commit bookmark tx", e))?;
                Ok(cid.hex())
            })
        })
        .await
        .map_err(|e| jj_err("join set_bookmark", e))?
    }

    /// Walks commit history starting from `bookmark` (or all local bookmarks) up to `limit` commits.
    pub async fn log_commits(
        &self,
        root: &Path,
        bookmark: Option<&str>,
        limit: usize,
    ) -> Result<Vec<JjCommitSummary>, StoreError> {
        let svc = self.clone();
        let root_buf = root.to_path_buf();
        let bm_owned = bookmark.map(str::to_owned);
        tokio::task::spawn_blocking(move || {
            futures::executor::block_on(svc.log_commits_inner(
                &root_buf,
                bm_owned.as_deref(),
                limit,
            ))
        })
        .await
        .map_err(|e| jj_err("join log_commits", e))?
    }

    async fn log_commits_inner(
        &self,
        root: &Path,
        bookmark: Option<&str>,
        limit: usize,
    ) -> Result<Vec<JjCommitSummary>, StoreError> {
        let repo = self.load_repo_local(root).await?;
        let root_id = repo.store().root_commit_id().clone();
        let mut bm_by_commit: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, target) in repo.view().local_bookmarks() {
            if let Some(cid) = target.adds().flatten().next() {
                bm_by_commit
                    .entry(cid.hex())
                    .or_default()
                    .push(name.as_str().to_owned());
            }
        }

        let mut queue = VecDeque::new();
        if let Some(bm) = bookmark {
            let cid = resolve_rev_to_commit_id(&repo, bm)?;
            queue.push_back(cid);
        } else {
            for (_, target) in repo.view().local_bookmarks() {
                if let Some(cid) = target.adds().flatten().next() {
                    queue.push_back(cid.clone());
                }
            }
        }

        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        while let Some(cid) = queue.pop_front() {
            if out.len() >= limit {
                break;
            }
            if cid == root_id || !seen.insert(cid.hex()) {
                continue;
            }
            let commit = repo
                .store()
                .get_commit(&cid)
                .map_err(|e| jj_err("get commit", e))?;
            let parents: Vec<String> = commit
                .parent_ids()
                .iter()
                .filter(|p| **p != root_id)
                .map(|p| p.hex())
                .collect();
            for p in commit.parent_ids() {
                if *p != root_id {
                    queue.push_back(p.clone());
                }
            }
            let hex_id = commit.id().hex();
            out.push(JjCommitSummary {
                bookmarks: bm_by_commit.get(&hex_id).cloned().unwrap_or_default(),
                commit_id: hex_id,
                change_id: commit.change_id().hex(),
                description: commit.description().to_owned(),
                parents,
                timestamp_ms: commit.committer().timestamp.timestamp.0,
            });
        }
        Ok(out)
    }

    /// Computes a deterministic file-level diff between `from_rev` and `to_rev`.
    pub async fn diff_revs(
        &self,
        root: &Path,
        from_rev: &str,
        to_rev: &str,
    ) -> Result<Vec<JjDiffEntry>, StoreError> {
        let svc = self.clone();
        let root_buf = root.to_path_buf();
        let from_owned = from_rev.to_owned();
        let to_owned = to_rev.to_owned();
        tokio::task::spawn_blocking(move || {
            futures::executor::block_on(async {
                let repo = svc.load_repo_local(&root_buf).await?;
                let from_id = resolve_rev_to_commit_id(&repo, &from_owned)?.hex();
                let to_id = resolve_rev_to_commit_id(&repo, &to_owned)?.hex();
                let old_files = svc.read_commit_files_inner(&root_buf, &from_id).await?;
                let new_files = svc.read_commit_files_inner(&root_buf, &to_id).await?;
                Ok(diff_file_maps(&old_files, &new_files))
            })
        })
        .await
        .map_err(|e| jj_err("join diff_revs", e))?
    }

    /// Materializes all files from `rev` (bookmark or commit hex) into `dest_dir`.
    pub async fn checkout_rev(
        &self,
        root: &Path,
        rev: &str,
        dest_dir: &Path,
    ) -> Result<(String, usize), StoreError> {
        let svc = self.clone();
        let root_buf = root.to_path_buf();
        let rev_owned = rev.to_owned();
        let dest_buf = dest_dir.to_path_buf();
        tokio::task::spawn_blocking(move || {
            futures::executor::block_on(async {
                let repo = svc.load_repo_local(&root_buf).await?;
                let cid_hex = resolve_rev_to_commit_id(&repo, &rev_owned)?.hex();
                let files = svc.read_commit_files_inner(&root_buf, &cid_hex).await?;
                std::fs::create_dir_all(&dest_buf).map_err(|e| jj_err("create checkout dir", e))?;
                for (rel, bytes) in &files {
                    validate_safe_rel_path(rel)?;
                    let full = dest_buf.join(rel);
                    if let Some(parent) = full.parent() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| jj_err("create checkout parent", e))?;
                    }
                    std::fs::write(&full, bytes).map_err(|e| jj_err("write checkout file", e))?;
                }
                Ok((cid_hex, files.len()))
            })
        })
        .await
        .map_err(|e| jj_err("join checkout_rev", e))?
    }
}

fn diff_file_maps(
    old_files: &BTreeMap<String, Vec<u8>>,
    new_files: &BTreeMap<String, Vec<u8>>,
) -> Vec<JjDiffEntry> {
    let mut keys: BTreeSet<&str> = BTreeSet::new();
    keys.extend(old_files.keys().map(String::as_str));
    keys.extend(new_files.keys().map(String::as_str));
    let mut entries = Vec::new();
    for path in keys {
        match (old_files.get(path), new_files.get(path)) {
            (None, Some(new_b)) => entries.push(JjDiffEntry {
                path: path.to_owned(),
                status: "added".to_owned(),
                old_blake3: None,
                new_blake3: Some(BlobDigest::of(new_b).to_hex()),
                old_bytes: 0,
                new_bytes: new_b.len(),
            }),
            (Some(old_b), None) => entries.push(JjDiffEntry {
                path: path.to_owned(),
                status: "deleted".to_owned(),
                old_blake3: Some(BlobDigest::of(old_b).to_hex()),
                new_blake3: None,
                old_bytes: old_b.len(),
                new_bytes: 0,
            }),
            (Some(old_b), Some(new_b)) if old_b != new_b => entries.push(JjDiffEntry {
                path: path.to_owned(),
                status: "modified".to_owned(),
                old_blake3: Some(BlobDigest::of(old_b).to_hex()),
                new_blake3: Some(BlobDigest::of(new_b).to_hex()),
                old_bytes: old_b.len(),
                new_bytes: new_b.len(),
            }),
            _ => {}
        }
    }
    entries
}
