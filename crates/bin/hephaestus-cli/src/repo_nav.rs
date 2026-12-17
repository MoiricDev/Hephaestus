//! `hephaestus repo {log, diff, branch, checkout}` history, diff, and checkout commands.

use crate::io_guard::{
    CliError, block_on_single_thread, parse_flag_token, parse_u64_flag, require_value,
};
use crate::repo_cmd::{DEFAULT_AUTHOR, DEFAULT_EMAIL, open_repo_service};
use serde_json::json;
use std::path::PathBuf;

pub(crate) fn run_log(args: &[String]) -> Result<(), CliError> {
    let mut repo: Option<PathBuf> = None;
    let mut bookmark: Option<String> = None;
    let mut limit: usize = 32;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--repo" => repo = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--bookmark" => bookmark = Some(require_value(flag, inline, &mut iter)?.to_owned()),
            "--limit" => {
                let n = parse_u64_flag(flag, require_value(flag, inline, &mut iter)?)?;
                limit = usize::try_from(n).unwrap_or(1000).min(1000);
            }
            other => {
                return Err(CliError::Operational(format!(
                    "unknown repo log flag `{other}`"
                )));
            }
        }
    }
    let repo = repo.ok_or_else(|| CliError::Operational("--repo is required".into()))?;
    let (svc, _sqlite) = open_repo_service(&repo, DEFAULT_AUTHOR, DEFAULT_EMAIL, false)?;
    let commits = block_on_single_thread(async {
        svc.log_commits(&repo, bookmark.as_deref(), limit)
            .await
            .map_err(|e| CliError::Operational(e.to_string()))
    })?;
    println!("{}", json!({ "ok": true, "commits": commits }));
    Ok(())
}

pub(crate) fn run_diff(args: &[String]) -> Result<(), CliError> {
    let mut repo: Option<PathBuf> = None;
    let mut from: Option<String> = None;
    let mut to: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--repo" => repo = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--from" => from = Some(require_value(flag, inline, &mut iter)?.to_owned()),
            "--to" => to = Some(require_value(flag, inline, &mut iter)?.to_owned()),
            other => {
                return Err(CliError::Operational(format!(
                    "unknown repo diff flag `{other}`"
                )));
            }
        }
    }
    let repo = repo.ok_or_else(|| CliError::Operational("--repo is required".into()))?;
    let from = from.ok_or_else(|| CliError::Operational("--from is required".into()))?;
    let to = to.ok_or_else(|| CliError::Operational("--to is required".into()))?;
    let (svc, _sqlite) = open_repo_service(&repo, DEFAULT_AUTHOR, DEFAULT_EMAIL, false)?;
    let entries = block_on_single_thread(async {
        svc.diff_revs(&repo, &from, &to)
            .await
            .map_err(|e| CliError::Operational(e.to_string()))
    })?;
    println!("{}", json!({ "ok": true, "entries": entries }));
    Ok(())
}

pub(crate) fn run_branch(args: &[String]) -> Result<(), CliError> {
    let mut repo: Option<PathBuf> = None;
    let mut list_flag = false;
    let mut create: Option<String> = None;
    let mut target: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--repo" => repo = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--list" => list_flag = true,
            "--create" => create = Some(require_value(flag, inline, &mut iter)?.to_owned()),
            "--target" => target = Some(require_value(flag, inline, &mut iter)?.to_owned()),
            other => {
                return Err(CliError::Operational(format!(
                    "unknown repo branch flag `{other}`"
                )));
            }
        }
    }
    if list_flag && create.is_some() {
        return Err(CliError::Operational(
            "cannot combine --list with --create".into(),
        ));
    }
    if target.is_some() && create.is_none() {
        return Err(CliError::Operational("--target requires --create".into()));
    }
    let repo = repo.ok_or_else(|| CliError::Operational("--repo is required".into()))?;
    let (svc, _sqlite) = open_repo_service(&repo, DEFAULT_AUTHOR, DEFAULT_EMAIL, false)?;
    if let Some(name) = create {
        let rev = target.ok_or_else(|| CliError::Operational("--target is required".into()))?;
        let cid = block_on_single_thread(async {
            svc.set_bookmark(&repo, &name, &rev)
                .await
                .map_err(|e| CliError::Operational(e.to_string()))
        })?;
        println!(
            "{}",
            json!({ "ok": true, "branch": name, "commit_id": cid })
        );
    } else {
        let branches = block_on_single_thread(async {
            svc.list_bookmarks(&repo)
                .await
                .map_err(|e| CliError::Operational(e.to_string()))
        })?;
        println!("{}", json!({ "ok": true, "branches": branches }));
    }
    Ok(())
}

pub(crate) fn run_checkout(args: &[String]) -> Result<(), CliError> {
    let mut repo: Option<PathBuf> = None;
    let mut rev: Option<String> = None;
    let mut out: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--repo" => repo = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--rev" => rev = Some(require_value(flag, inline, &mut iter)?.to_owned()),
            "--out" => out = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            other => {
                return Err(CliError::Operational(format!(
                    "unknown repo checkout flag `{other}`"
                )));
            }
        }
    }
    let repo = repo.ok_or_else(|| CliError::Operational("--repo is required".into()))?;
    let rev = rev.ok_or_else(|| CliError::Operational("--rev is required".into()))?;
    let out = out.ok_or_else(|| CliError::Operational("--out is required".into()))?;
    let (svc, _sqlite) = open_repo_service(&repo, DEFAULT_AUTHOR, DEFAULT_EMAIL, false)?;
    let (cid, count) = block_on_single_thread(async {
        svc.checkout_rev(&repo, &rev, &out)
            .await
            .map_err(|e| CliError::Operational(e.to_string()))
    })?;
    println!(
        "{}",
        json!({ "ok": true, "commit_id": cid, "files_written": count })
    );
    Ok(())
}
