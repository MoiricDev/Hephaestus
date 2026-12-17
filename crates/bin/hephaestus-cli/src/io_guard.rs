//! Hostile CLI input guards: flag smuggling rejection, writerless FIFO/symlink-to-FIFO detection,
//! bounded O(1)-stat file/stdin reads with silent `exit 2` ceiling, and single-thread runtime.

use hephaestus_core::parse_strict_u64;
use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::FileTypeExt as _;
use std::path::Path;
use std::process::ExitCode;

/// Maximum byte ceiling for CLI JSON/text inputs (`16 MiB`).
pub(crate) const MAX_JSON_CLI_BYTES: usize = 16 * 1024 * 1024;
/// Maximum byte ceiling for binary LTX1 snapshot inputs (`256 MiB`).
pub(crate) const MAX_BINARY_LTX_BYTES: usize = 256 * 1024 * 1024;
const STDIN_CHUNK_BYTES: usize = 64 * 1024;

/// Structured CLI error mapped to deterministic process exit codes.
#[derive(Debug)]
pub(crate) enum CliError {
    /// Usage, flag smuggling, FIFO, or operational failure (`exit 1`).
    Operational(String),
    /// Input byte ceiling exceeded (`exit 2`, `0 B` stderr).
    SilentSizeLimit,
    /// Strict JSON, schema, secret-scrubbing, or cryptographic validation failure (`exit 3`).
    Validation(String),
}

impl CliError {
    /// Maps this error to its process exit code, printing stderr only when permitted.
    pub(crate) fn report_and_exit(self) -> ExitCode {
        match self {
            Self::Operational(msg) => {
                eprintln!("error: {msg}");
                ExitCode::from(1)
            }
            Self::SilentSizeLimit => ExitCode::from(2),
            Self::Validation(msg) => {
                eprintln!("validation error: {msg}");
                ExitCode::from(3)
            }
        }
    }
}

fn is_smuggled_flag_value(val: &str) -> bool {
    val != "-" && val.starts_with('-')
}

/// Splits `--flag=value` into `("--flag", Some("value"))` and rejects smuggled `-`/`--` values.
pub(crate) fn parse_flag_token<'a>(
    arg: &'a str,
    rest: &mut std::slice::Iter<'a, String>,
) -> Result<(&'a str, Option<&'a str>), CliError> {
    if let Some((flag, inline_val)) = arg.split_once('=') {
        if is_smuggled_flag_value(inline_val) {
            return Err(CliError::Operational(format!(
                "refusing smuggled flag value for `{flag}`"
            )));
        }
        return Ok((flag, Some(inline_val)));
    }
    let _ = rest;
    Ok((arg, None))
}

/// Consumes a required flag value (either inline `--flag=val` or next argv token),
/// rejecting smuggled values starting with `-` (except bare `-` for stdin).
pub(crate) fn require_value<'a>(
    flag: &str,
    inline: Option<&'a str>,
    rest: &mut std::slice::Iter<'a, String>,
) -> Result<&'a str, CliError> {
    let val = match inline {
        Some(v) => v,
        None => rest
            .next()
            .map(String::as_str)
            .ok_or_else(|| CliError::Operational(format!("{flag} requires a value")))?,
    };
    if is_smuggled_flag_value(val) {
        return Err(CliError::Operational(format!(
            "refusing smuggled flag value for `{flag}`"
        )));
    }
    Ok(val)
}

/// Parses a lossless unsigned 64-bit integer CLI flag value.
pub(crate) fn parse_u64_flag(flag: &str, raw: &str) -> Result<u64, CliError> {
    parse_strict_u64(raw)
        .map_err(|e| CliError::Validation(format!("invalid u64 for `{flag}`: {e}")))
}

/// Rejects FIFO paths (direct or via symlink) before opening so writerless pipes never block.
pub(crate) fn reject_if_fifo(path: &Path) -> Result<(), CliError> {
    if let Ok(sym) = std::fs::symlink_metadata(path)
        && sym.file_type().is_fifo()
    {
        return Err(CliError::Operational(format!(
            "refusing FIFO path `{}`",
            path.display()
        )));
    }
    if let Ok(target) = std::fs::metadata(path)
        && target.file_type().is_fifo()
    {
        return Err(CliError::Operational(format!(
            "refusing symlink-to-FIFO path `{}`",
            path.display()
        )));
    }
    Ok(())
}

/// Reads a bounded file or stdin (`"-"`) payload without exceeding `max_bytes`.
///
/// Rejects FIFOs (including symlinks to FIFOs) immediately with `exit 1`, and rejects oversized
/// sparse files or streams with `CliError::SilentSizeLimit` (`exit 2`, `0 B` stderr).
pub(crate) fn read_bounded_input(
    path_or_dash: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, CliError> {
    if path_or_dash == "-" {
        let mut stdin = std::io::stdin().lock();
        let mut out = Vec::new();
        let mut chunk = [0u8; STDIN_CHUNK_BYTES];
        loop {
            let n = stdin
                .read(&mut chunk)
                .map_err(|e| CliError::Operational(format!("read stdin: {e}")))?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max_bytes {
                return Err(CliError::SilentSizeLimit);
            }
            out.extend_from_slice(&chunk[..n]);
        }
        return Ok(out);
    }

    let path = Path::new(path_or_dash);
    let sym = std::fs::symlink_metadata(path)
        .map_err(|e| CliError::Operational(format!("stat `{path_or_dash}`: {e}")))?;
    if sym.file_type().is_fifo() {
        return Err(CliError::Operational(format!(
            "refusing FIFO input `{path_or_dash}`"
        )));
    }
    let meta = std::fs::metadata(path)
        .map_err(|e| CliError::Operational(format!("stat target `{path_or_dash}`: {e}")))?;
    if meta.file_type().is_fifo() || !meta.is_file() {
        return Err(CliError::Operational(format!(
            "refusing non-regular or FIFO input `{path_or_dash}`"
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(CliError::SilentSizeLimit);
    }

    let file = File::open(path)
        .map_err(|e| CliError::Operational(format!("open `{path_or_dash}`: {e}")))?;
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::with_capacity((meta.len() as usize).min(STDIN_CHUNK_BYTES));
    limited
        .read_to_end(&mut out)
        .map_err(|e| CliError::Operational(format!("read `{path_or_dash}`: {e}")))?;
    if out.len() > max_bytes {
        return Err(CliError::SilentSizeLimit);
    }
    Ok(out)
}

/// Builds a lightweight single-threaded Tokio runtime to minimize virtual address space usage.
pub(crate) fn block_on_single_thread<F, T>(fut: F) -> Result<T, CliError>
where
    F: core::future::Future<Output = Result<T, CliError>>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::Operational(format!("init async runtime: {e}")))?;
    rt.block_on(fut)
}
