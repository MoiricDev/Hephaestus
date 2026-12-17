//! `hephaestus lineage {record, show, verify}` cryptographic model lineage DAG CLI.

use crate::io_guard::{
    CliError, MAX_JSON_CLI_BYTES, parse_flag_token, parse_u64_flag, read_bounded_input,
    reject_if_fifo, require_value,
};
use hephaestus_core::{
    LineageNode, LineageNodeDraft, ModelSpecies, build_lineage_node, validate_strict_json,
    verify_lineage_dag,
};
use serde_json::json;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

pub(crate) fn run(args: &[String]) -> Result<(), CliError> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(CliError::Operational(
            "Usage: hephaestus lineage <record|show|verify> [options]".into(),
        ));
    };
    match sub.as_str() {
        "record" => run_record(rest),
        "show" => run_show(rest),
        "verify" => run_verify(rest),
        other => Err(CliError::Operational(format!(
            "unknown lineage subcommand `{other}`"
        ))),
    }
}

fn load_nodes(store: &Path) -> Result<Vec<LineageNode>, CliError> {
    if !store.exists() {
        return Ok(Vec::new());
    }
    let path_str = store
        .to_str()
        .ok_or_else(|| CliError::Operational("non-UTF-8 store path".into()))?;
    let raw = read_bounded_input(path_str, MAX_JSON_CLI_BYTES)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| CliError::Validation("lineage store is not valid UTF-8".into()))?;
    let mut nodes = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        validate_strict_json(trimmed.as_bytes(), true)
            .map_err(|e| CliError::Validation(format!("line {}: {e}", idx + 1)))?;
        let node: LineageNode = serde_json::from_str(trimmed)
            .map_err(|e| CliError::Validation(format!("line {} decode: {e}", idx + 1)))?;
        nodes.push(node);
    }
    Ok(nodes)
}

fn append_node(store: &Path, node: &LineageNode) -> Result<(), CliError> {
    reject_if_fifo(store)?;
    if let Some(parent) = store.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| CliError::Operational(format!("create lineage store dir: {e}")))?;
    }
    let line = serde_json::to_string(node)
        .map_err(|e| CliError::Operational(format!("serialize lineage node: {e}")))?;
    let mut f: File = OpenOptions::new()
        .create(true)
        .append(true)
        .open(store)
        .map_err(|e| CliError::Operational(format!("open lineage store: {e}")))?;
    writeln!(f, "{line}")
        .map_err(|e| CliError::Operational(format!("append lineage store: {e}")))?;
    f.sync_all()
        .map_err(|e| CliError::Operational(format!("fsync lineage store: {e}")))?;
    Ok(())
}

fn run_record(args: &[String]) -> Result<(), CliError> {
    let mut store: Option<PathBuf> = None;
    let mut input: Option<String> = None;
    let mut species: Option<String> = None;
    let mut architecture_family: Option<String> = None;
    let mut signet_bundle_sha256: Option<String> = None;
    let mut parent_sha256: Option<String> = None;
    let mut ratchet_receipt_sha256: Option<String> = None;
    let mut recorded_at_ms: Option<u64> = None;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--store" => store = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--input" => input = Some(require_value(flag, inline, &mut iter)?.to_owned()),
            "--species" => species = Some(require_value(flag, inline, &mut iter)?.to_owned()),
            "--architecture-family" => {
                architecture_family = Some(require_value(flag, inline, &mut iter)?.to_owned());
            }
            "--signet-bundle-sha256" => {
                signet_bundle_sha256 = Some(require_value(flag, inline, &mut iter)?.to_owned());
            }
            "--parent-sha256" => {
                parent_sha256 = Some(require_value(flag, inline, &mut iter)?.to_owned());
            }
            "--ratchet-receipt-sha256" => {
                ratchet_receipt_sha256 = Some(require_value(flag, inline, &mut iter)?.to_owned());
            }
            "--recorded-at-ms" => {
                recorded_at_ms = Some(parse_u64_flag(
                    flag,
                    require_value(flag, inline, &mut iter)?,
                )?);
            }
            other => {
                return Err(CliError::Operational(format!(
                    "unknown lineage record flag `{other}`"
                )));
            }
        }
    }

    let store = store.ok_or_else(|| CliError::Operational("--store is required".into()))?;
    let draft = if let Some(in_path) = input {
        if species.is_some()
            || architecture_family.is_some()
            || signet_bundle_sha256.is_some()
            || parent_sha256.is_some()
            || ratchet_receipt_sha256.is_some()
            || recorded_at_ms.is_some()
        {
            return Err(CliError::Operational(
                "cannot combine --input with inline lineage field flags".into(),
            ));
        }
        let bytes = read_bounded_input(&in_path, MAX_JSON_CLI_BYTES)?;
        validate_strict_json(&bytes, true).map_err(|e| CliError::Validation(e.to_string()))?;
        serde_json::from_slice::<LineageNodeDraft>(&bytes)
            .map_err(|e| CliError::Validation(format!("invalid lineage draft JSON: {e}")))?
    } else {
        let sp = species.ok_or_else(|| CliError::Operational("--species is required".into()))?;
        LineageNodeDraft {
            species: ModelSpecies::parse(&sp).map_err(|e| CliError::Validation(e.to_string()))?,
            architecture_family: architecture_family
                .ok_or_else(|| CliError::Operational("--architecture-family is required".into()))?,
            signet_bundle_sha256: signet_bundle_sha256.ok_or_else(|| {
                CliError::Operational("--signet-bundle-sha256 is required".into())
            })?,
            parent_sha256,
            ratchet_receipt_sha256: ratchet_receipt_sha256.ok_or_else(|| {
                CliError::Operational("--ratchet-receipt-sha256 is required".into())
            })?,
            recorded_at_ms: recorded_at_ms.unwrap_or(0),
        }
    };

    let node = build_lineage_node(draft).map_err(|e| CliError::Validation(e.to_string()))?;
    let mut existing = load_nodes(&store)?;
    existing.push(node.clone());
    verify_lineage_dag(&existing).map_err(|e| CliError::Validation(e.to_string()))?;
    append_node(&store, &node)?;

    println!(
        "{}",
        serde_json::to_string(&node)
            .map_err(|e| CliError::Operational(format!("serialize node: {e}")))?
    );
    Ok(())
}

fn run_show(args: &[String]) -> Result<(), CliError> {
    let mut store: Option<PathBuf> = None;
    let mut species_filter: Option<ModelSpecies> = None;
    let mut node_filter: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--store" => store = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            "--species" => {
                let raw = require_value(flag, inline, &mut iter)?;
                species_filter = Some(
                    ModelSpecies::parse(raw).map_err(|e| CliError::Validation(e.to_string()))?,
                );
            }
            "--node" => node_filter = Some(require_value(flag, inline, &mut iter)?.to_owned()),
            other => {
                return Err(CliError::Operational(format!(
                    "unknown lineage show flag `{other}`"
                )));
            }
        }
    }
    let store = store.ok_or_else(|| CliError::Operational("--store is required".into()))?;
    let nodes: Vec<LineageNode> = load_nodes(&store)?
        .into_iter()
        .filter(|n| species_filter.is_none_or(|s| n.species == s))
        .filter(|n| node_filter.as_deref().is_none_or(|id| n.node_sha256 == id))
        .collect();
    println!("{}", json!({ "ok": true, "nodes": nodes }));
    Ok(())
}

fn run_verify(args: &[String]) -> Result<(), CliError> {
    let mut store: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--store" => store = Some(PathBuf::from(require_value(flag, inline, &mut iter)?)),
            other => {
                return Err(CliError::Operational(format!(
                    "unknown lineage verify flag `{other}`"
                )));
            }
        }
    }
    let store = store.ok_or_else(|| CliError::Operational("--store is required".into()))?;
    let nodes = load_nodes(&store)?;
    let summary = verify_lineage_dag(&nodes).map_err(|e| CliError::Validation(e.to_string()))?;
    println!(
        "{}",
        json!({
            "ok": true,
            "node_count": summary.node_count,
            "root_count": summary.root_count,
            "leaf_count": summary.leaf_count,
            "dag_root_sha256": summary.dag_root_sha256,
            "species_counts": summary.species_counts,
        })
    );
    Ok(())
}
