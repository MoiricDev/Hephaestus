//! `hephaestus repo {init, status, commit, log, diff, branch, checkout}` private VCS CLI.

use crate::io_guard::{
    CliError, MAX_JSON_CLI_BYTES, block_on_single_thread, parse_flag_token, reject_if_fifo,
    require_value,
};
use crate::repo_nav::{run_branch, run_checkout, run_diff, run_log};
use hephaestus_core::scan_files_for_secrets;
use hephaestus_jj::{JjCommitInput, JjRepoService};
use hephaestus_store::{CatalogStore, ObjectBackend};
use hephaestus_store_object::{ObjectStoreBackend, ObjectStoreConfig};
use hephaestus_store_sqlite::SqliteStore;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(crate) const DEFAULT_AUTHOR: &str = "Hephaestus Vault";
pub(crate) const DEFAULT_EMAIL: &str = "hephaestus@example.invalid";

pub(crate) fn run(args: &[String]) -> Result<(), CliError> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(CliError::Operational(
            "Usage: hephaestus repo <init|status|commit|log|diff|branch|checkout> [options]".into(),
        ));
    };
    match sub.as_str() {
        "init" => run_init(rest),
        "status" => run_status(rest),
        "commit" => run_commit(rest),
        "log" => run_log(rest),
        "diff" => run_diff(rest),
        "branch" => run_branch(rest),
        "checkout" => run_checkout(rest),
        other => Err(CliError::Operational(format!(
            "unknown repo subcommand `{other}`"
        ))),
    }
}

fn collect_worktree_files(root: &Path) -> Result<BTreeMap<String, Vec<u8>>, CliError> {
    let mut out = BTreeMap::new();
    collect_dir_recursive(root, root, &mut out)?;
    Ok(out)
}

fn collect_dir_recursive(
    base: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), CliError> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| CliError::Operational(format!("read dir `{}`: {e}", dir.display())))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| CliError::Operational(format!("read dir entry: {e}")))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(name_str.as_ref(), ".jj" | ".git" | ".hephaestus") {
            continue;
        }
        let path = entry.path();
        reject_if_fifo(&path)?;
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| CliError::Operational(format!("stat `{}`: {e}", path.display())))?;
        if meta.is_dir() {
            collect_dir_recursive(base, &path, out)?;
        } else if meta.is_file() {
            if meta.len() > MAX_JSON_CLI_BYTES as u64 {
                return Err(CliError::SilentSizeLimit);
            }
            let rel = path
                .strip_prefix(base)
                .map_err(|e| CliError::Operational(format!("strip prefix: {e}")))?;
            let rel_str = rel
                .to_str()
                .ok_or_else(|| CliError::Operational("non-UTF-8 file path in worktree".into()))?
                .replace('\\', "/");
            let bytes = std::fs::read(&path)
                .map_err(|e| CliError::Operational(format!("read `{rel_str}`: {e}")))?;
            out.insert(rel_str, bytes);
        }
    }
    Ok(())
}

pub(crate) fn open_repo_service(
    repo_dir: &Path,
    author: &str,
    email: &str,
    create_if_missing: bool,
) -> Result<(JjRepoService, Arc<SqliteStore>), CliError> {
    let meta_dir = repo_dir.join(".hephaestus");
    let catalog_path = meta_dir.join("catalog.sqlite");
    let cas_dir = meta_dir.join("cas");
    if create_if_missing {
        std::fs::create_dir_all(&cas_dir)
            .map_err(|e| CliError::Operational(format!("create CAS dir: {e}")))?;
    } else if !catalog_path.is_file() || !cas_dir.is_dir() {
        return Err(CliError::Operational(format!(
            "missing authoritative Hephaestus CAS store under `{}`",
            meta_dir.display()
        )));
    }
    let sqlite = Arc::new(
        SqliteStore::open(&catalog_path)
            .map_err(|e| CliError::Operational(format!("open CAS catalog: {e}")))?,
    );
    let obj_cfg = ObjectStoreConfig::LocalFs {
        root: cas_dir,
        prefix: String::new(),
    };
    let objects: Arc<dyn ObjectBackend> = Arc::new(
        ObjectStoreBackend::from_config(&obj_cfg)
            .map_err(|e| CliError::Operational(format!("open CAS object store: {e}")))?,
    );
    let catalog_port: Arc<dyn CatalogStore> = Arc::clone(&sqlite) as Arc<dyn CatalogStore>;
    let svc = JjRepoService::with_cas(author, email, catalog_port, objects)
        .map_err(|e| CliError::Operational(format!("init jj service: {e}")))?;
    Ok((svc, sqlite))
}

fn read_default_bookmark(repo_dir: &Path) -> String {
    std::fs::read_to_string(repo_dir.join(".hephaestus/default_bookmark"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "main".to_owned())
}

fn run_init(args: &[String]) -> Result<(), CliError> {
    let mut repo: Option<PathBuf> = None;
    let mut bookmark = "main".to_owned();
    let mut author = DEFAULT_AUTHOR.to_owned();
    let mut email = DEFAULT_EMAIL.to_owned();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--repo" => repo = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--bookmark" => bookmark = require_value(flag, inline, &mut iter)?.to_owned(),
            "--author" => author = require_value(flag, inline, &mut iter)?.to_owned(),
            "--email" => email = require_value(flag, inline, &mut iter)?.to_owned(),
            other => {
                return Err(CliError::Operational(format!(
                    "unknown repo init flag `{other}`"
                )));
            }
        }
    }
    let repo = repo.ok_or_else(|| CliError::Operational("--repo is required".into()))?;
    let (svc, _sqlite) = open_repo_service(&repo, &author, &email, true)?;
    std::fs::write(
        repo.join(".hephaestus/default_bookmark"),
        format!("{bookmark}\n"),
    )
    .map_err(|e| CliError::Operational(format!("write default bookmark: {e}")))?;
    block_on_single_thread(async {
        let _ = svc
            .init_hephaestus_repo(&repo)
            .await
            .map_err(|e| CliError::Operational(format!("init repo: {e}")))?;
        Ok(())
    })?;
    println!(
        "{}",
        json!({ "ok": true, "repo": repo.display().to_string(), "bookmark": bookmark })
    );
    Ok(())
}

fn run_status(args: &[String]) -> Result<(), CliError> {
    let mut repo: Option<PathBuf> = None;
    let mut worktree: Option<PathBuf> = None;
    let mut bookmark: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--repo" => repo = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--worktree" => worktree = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--bookmark" => bookmark = Some(require_value(flag, inline, &mut iter)?.to_owned()),
            other => {
                return Err(CliError::Operational(format!(
                    "unknown repo status flag `{other}`"
                )));
            }
        }
    }
    let repo = repo.ok_or_else(|| CliError::Operational("--repo is required".into()))?;
    let bookmark = bookmark.unwrap_or_else(|| read_default_bookmark(&repo));
    let wt = worktree.unwrap_or_else(|| repo.clone());
    let wt_files = collect_worktree_files(&wt)?;
    let (svc, _sqlite) = open_repo_service(&repo, DEFAULT_AUTHOR, DEFAULT_EMAIL, false)?;

    let (head_commit, tracked_files) = block_on_single_thread(async {
        let bms = svc
            .list_bookmarks(&repo)
            .await
            .map_err(|e| CliError::Operational(e.to_string()))?;
        if let Some(cid) = bms.get(&bookmark) {
            let files = svc
                .read_commit_files(&repo, cid)
                .await
                .map_err(|e| CliError::Operational(e.to_string()))?;
            Ok((Some(cid.clone()), files))
        } else {
            Ok((None, BTreeMap::new()))
        }
    })?;

    let mut untracked = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();
    for (p, bytes) in &wt_files {
        match tracked_files.get(p) {
            None => untracked.push(p.clone()),
            Some(old) if old != bytes => modified.push(p.clone()),
            _ => {}
        }
    }
    for p in tracked_files.keys() {
        if !wt_files.contains_key(p) {
            deleted.push(p.clone());
        }
    }
    println!(
        "{}",
        json!({
            "ok": true,
            "bookmark": bookmark,
            "head_commit": head_commit,
            "untracked": untracked,
            "modified": modified,
            "deleted": deleted,
        })
    );
    Ok(())
}

fn run_commit(args: &[String]) -> Result<(), CliError> {
    let mut repo: Option<PathBuf> = None;
    let mut worktree: Option<PathBuf> = None;
    let mut bookmark: Option<String> = None;
    let mut message: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--repo" => repo = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--worktree" => worktree = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--bookmark" => bookmark = Some(require_value(flag, inline, &mut iter)?.to_owned()),
            "--message" | "-m" => {
                message = Some(require_value(flag, inline, &mut iter)?.to_owned())
            }
            other => {
                return Err(CliError::Operational(format!(
                    "unknown repo commit flag `{other}`"
                )));
            }
        }
    }
    let repo = repo.ok_or_else(|| CliError::Operational("--repo is required".into()))?;
    let bookmark = bookmark.unwrap_or_else(|| read_default_bookmark(&repo));
    let message = message.ok_or_else(|| CliError::Operational("--message is required".into()))?;
    let wt = worktree.unwrap_or_else(|| repo.clone());
    let files = collect_worktree_files(&wt)?;

    // Pre-commit secret-scrubbing gate: reject before writing any commit or CAS chunk.
    let findings = scan_files_for_secrets(files.iter().map(|(k, v)| (k.as_str(), v.as_slice())));
    if !findings.is_empty() {
        let summary = serde_json::to_string(&findings).unwrap_or_else(|_| "secret detected".into());
        return Err(CliError::Validation(format!(
            "pre-commit secret gate rejected commit: {summary}"
        )));
    }

    let (svc, sqlite) = open_repo_service(&repo, DEFAULT_AUTHOR, DEFAULT_EMAIL, false)?;
    let (res, cas_chunks, bundle_count) = block_on_single_thread(async {
        let commit_res = svc
            .commit_worktree_snapshot(
                &repo,
                &JjCommitInput {
                    bookmark: bookmark.clone(),
                    description: message,
                    files,
                },
            )
            .await
            .map_err(|e| CliError::Operational(e.to_string()))?;
        let stats = sqlite
            .stats()
            .await
            .map_err(|e| CliError::Operational(e.to_string()))?;
        Ok((
            commit_res,
            stats.inline_count.saturating_add(stats.packed_count),
            stats.bundle_count,
        ))
    })?;

    println!(
        "{}",
        json!({
            "ok": true,
            "bookmark": bookmark,
            "commit_id": res.commit_id,
            "change_id": res.change_id,
            "op_id": res.op_id,
            "files_written": res.files_written,
            "cas_chunks": cas_chunks,
            "cas_bundle_flushed": bundle_count > 0,
        })
    );
    Ok(())
}
