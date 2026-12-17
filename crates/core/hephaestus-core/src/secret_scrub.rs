//! Pure `#![no_std]` pre-commit secret scanner preventing raw keys and tokens from entering VCS.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// A redacted secret-detection finding (never embeds raw secret material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    /// Repository-relative path of the offending file.
    pub path: String,
    /// 1-based line number where the finding occurred.
    pub line: usize,
    /// Stable rule identifier (e.g., `pem-private-key`, `github-pat`).
    pub rule_id: String,
    /// Redacted summary describing the matched pattern class.
    pub summary: String,
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn has_prefix_token(line: &[u8], prefix: &[u8], min_tail: usize) -> bool {
    if prefix.is_empty() || line.len() < prefix.len() + min_tail {
        return false;
    }
    for idx in 0..=line.len() - prefix.len() {
        if &line[idx..idx + prefix.len()] == prefix {
            let tail = &line[idx + prefix.len()..];
            let token_len = tail
                .iter()
                .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_' || **b == b'-')
                .count();
            if token_len >= min_tail {
                return true;
            }
        }
    }
    false
}

fn looks_like_pem_private_key(line: &[u8]) -> bool {
    // Split marker pieces so static secret scanners never match this detector source.
    let head = b"-----BEGIN ";
    let tail_a = b"PRIVATE ";
    let tail_b = b"KEY-----";
    if !contains_bytes(line, head) {
        return false;
    }
    if line.len() < tail_a.len() + tail_b.len() {
        return false;
    }
    for idx in 0..=line.len() - (tail_a.len() + tail_b.len()) {
        if &line[idx..idx + tail_a.len()] == tail_a
            && &line[idx + tail_a.len()..idx + tail_a.len() + tail_b.len()] == tail_b
        {
            return true;
        }
    }
    false
}

fn looks_like_age_key(line: &[u8]) -> bool {
    has_prefix_token(line, b"AGE-SECRET-KEY-1", 40) || has_prefix_token(line, b"age1", 50)
}

fn looks_like_credential_assignment(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.starts_with('#') || trimmed.starts_with("//") {
        return false;
    }
    let split = trimmed.split_once('=').or_else(|| trimmed.split_once(':'));
    let Some((lhs, rhs)) = split else {
        return false;
    };
    let key = lhs.trim().trim_matches(['"', '\'']).to_ascii_uppercase();
    let sensitive_key = key.ends_with("API_KEY")
        || key.ends_with("SECRET_KEY")
        || key.ends_with("ACCESS_TOKEN")
        || key.ends_with("PRIVATE_KEY")
        || key.ends_with("AUTH_TOKEN")
        || key.ends_with("AUTH_HEADER");
    if !sensitive_key {
        return false;
    }
    let val = rhs
        .trim()
        .trim_end_matches([',', ';'])
        .trim()
        .trim_matches(['"', '\'']);
    if val.len() < 16 {
        return false;
    }
    let lower = val.to_ascii_lowercase();
    !(lower.contains("example")
        || lower.contains("placeholder")
        || lower.contains("changeme")
        || lower.starts_with("${"))
}

fn looks_like_bearer_or_jwt(line: &[u8]) -> bool {
    // Check `Bearer <token>` (case-insensitive) with >= 20 non-whitespace tail bytes.
    if line.len() >= 27 {
        for idx in 0..=line.len() - 7 {
            if line[idx..idx + 7].eq_ignore_ascii_case(b"bearer ") {
                let tail = &line[idx + 7..];
                let tok_len = tail
                    .iter()
                    .take_while(|b| {
                        b.is_ascii_alphanumeric() || matches!(**b, b'.' | b'-' | b'_' | b'+')
                    })
                    .count();
                if tok_len >= 20 {
                    return true;
                }
            }
        }
    }
    // Check JWT `eyJ<hdr>.<payload>.<sig>` with >= 30 total chars.
    if line.len() >= 30 {
        for idx in 0..=line.len() - 3 {
            if &line[idx..idx + 3] == b"eyJ" {
                let tail = &line[idx..];
                let mut dots = 0usize;
                let mut len = 0usize;
                for &b in tail {
                    if b == b'.' {
                        dots += 1;
                        len += 1;
                    } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') {
                        len += 1;
                    } else {
                        break;
                    }
                }
                if dots >= 2 && len >= 30 {
                    return true;
                }
            }
        }
    }
    false
}

fn scan_line(path: &str, line_no: usize, line_bytes: &[u8], out: &mut Vec<SecretFinding>) {
    let mut push = |rule_id: &str, summary: &str| {
        out.push(SecretFinding {
            path: String::from(path),
            line: line_no,
            rule_id: String::from(rule_id),
            summary: String::from(summary),
        });
    };

    if looks_like_pem_private_key(line_bytes) {
        push("pem-private-key", "PEM private key header detected");
        return;
    }
    if looks_like_age_key(line_bytes) {
        push("age-key", "age key material detected");
        return;
    }
    for prefix in [
        b"ghp_".as_slice(),
        b"gho_".as_slice(),
        b"ghu_".as_slice(),
        b"ghs_".as_slice(),
        b"ghr_".as_slice(),
        b"github_pat_".as_slice(),
    ] {
        if has_prefix_token(line_bytes, prefix, 20) {
            push("github-token", "GitHub personal/OAuth token detected");
            return;
        }
    }
    if looks_like_bearer_or_jwt(line_bytes) {
        push("bearer-or-jwt", "Bearer or JWT credential detected");
        return;
    }
    for (prefix, min_len, rule, desc) in [
        (
            b"AKIA".as_slice(),
            16,
            "aws-access-key",
            "AWS access key ID detected",
        ),
        (
            b"AIza".as_slice(),
            30,
            "google-api-key",
            "Google API key detected",
        ),
        (
            b"ya29.".as_slice(),
            20,
            "google-oauth-token",
            "Google OAuth access token detected",
        ),
        (
            b"sk-ant-".as_slice(),
            20,
            "anthropic-api-key",
            "Anthropic API key detected",
        ),
        (b"sk-".as_slice(), 20, "sk-api-key", "sk- API key detected"),
        (
            b"fw_".as_slice(),
            20,
            "fireworks-api-key",
            "Fireworks API key detected",
        ),
        (
            b"xoxb-".as_slice(),
            20,
            "slack-token",
            "Slack bot token detected",
        ),
    ] {
        if has_prefix_token(line_bytes, prefix, min_len) {
            push(rule, desc);
            return;
        }
    }
    if let Ok(text) = core::str::from_utf8(line_bytes)
        && looks_like_credential_assignment(text)
    {
        push(
            "secret-assignment",
            "high-entropy secret assignment detected",
        );
    }
}

/// Scans a single file's raw bytes for secret material, returning redacted findings.
#[must_use]
pub fn scan_bytes_for_secrets(path: &str, bytes: &[u8]) -> Vec<SecretFinding> {
    let mut findings = Vec::new();
    for (idx, line) in bytes.split(|&b| b == b'\n').enumerate() {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        scan_line(path, idx + 1, trimmed, &mut findings);
    }
    findings
}

/// Scans a collection of `(path, bytes)` entries for secret material.
#[must_use]
pub fn scan_files_for_secrets<'a>(
    files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Vec<SecretFinding> {
    let mut all = Vec::new();
    for (path, bytes) in files {
        all.extend(scan_bytes_for_secrets(path, bytes));
    }
    all
}
