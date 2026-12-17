//! `hephaestus capabilities --format json` machine-readable capability manifest.

use crate::io_guard::{CliError, parse_flag_token, require_value};
use serde_json::json;

pub(crate) fn run(args: &[String]) -> Result<(), CliError> {
    let mut format = "json";
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = parse_flag_token(arg, &mut iter)?;
        match flag {
            "--format" => format = require_value(flag, inline, &mut iter)?,
            "-h" | "--help" => {
                println!("Usage: hephaestus capabilities --format json");
                return Ok(());
            }
            other => {
                return Err(CliError::Operational(format!(
                    "unknown capabilities flag `{other}`"
                )));
            }
        }
    }
    if format != "json" {
        return Err(CliError::Operational(format!(
            "unsupported capabilities format `{format}` (expected `json`)"
        )));
    }

    let manifest = json!({
        "service": "hephaestus",
        "repository": "https://github.com/MoiricDev/Hephaestus",
        "subcommands": {
            "repo": ["init", "status", "commit", "log", "diff", "branch", "checkout"],
            "db": ["snapshot", "replicate", "restore", "verify"],
            "lineage": ["record", "show", "verify"],
            "capabilities": ["--format json"]
        },
        "storage": {
            "vcs_backend": "hephaestus-jj",
            "cas_bundle_format": "GRNB0002",
            "cas_hash": "BLAKE3",
            "cas_chunker": "FastCDC",
            "sqlite_replication": "LTX1"
        },
        "lineage_species": ["clotho", "lachesis", "atropos"],
        "security_gates": [
            "pre-commit-secret-scrub",
            "strict-json",
            "lossless-u64",
            "fifo-reject",
            "bounded-input-silent-exit",
            "flag-smuggling-reject"
        ]
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&manifest)
            .map_err(|e| CliError::Operational(format!("serialize capabilities: {e}")))?
    );
    Ok(())
}
