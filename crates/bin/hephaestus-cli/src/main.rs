#![forbid(unsafe_code)]
//! Composable `hephaestus` CLI for private knowledge & code VCS, Litestream `"LTX1"`
//! SQLite WAL replication, and cryptographic model lineage DAG verification.

mod caps_cmd;
mod db_cmd;
mod io_guard;
mod lineage_cmd;
mod repo_cmd;
mod repo_nav;

use io_guard::CliError;
use std::process::ExitCode;

fn usage() -> &'static str {
    "Usage: hephaestus <command> [subcommand] [options]

Commands:
  repo {init, status, commit, log, diff, branch, checkout}
  db {snapshot, replicate, restore, verify}
  lineage {record, show, verify}
  capabilities --format json"
}

fn dispatch(args: &[String]) -> Result<(), CliError> {
    let Some((cmd, rest)) = args.split_first() else {
        println!("{}", usage());
        return Ok(());
    };
    match cmd.as_str() {
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        "repo" => repo_cmd::run(rest),
        "db" => db_cmd::run(rest),
        "lineage" => lineage_cmd::run(rest),
        "capabilities" => caps_cmd::run(rest),
        other => Err(CliError::Operational(format!(
            "unknown command `{other}`\n\n{}",
            usage()
        ))),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => err.report_and_exit(),
    }
}
