//! Integer-only five-plane hardware-invariant telemetry stamp and deterministic
//! Markdown renderer for Hephaestus lineage reports (`#![no_std]`, zero sibling deps).

use crate::decision_log::ChainError;
use crate::lineage::LineageEdgeRecord;
use alloc::string::String;
use core::fmt::Write as _;
use serde::{Deserialize, Serialize};

/// Integer-only five-plane summary embedded under `"five_plane"` in `paired_deltas_json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FivePlaneLineageStamp {
    /// Plane 1: exact active non-pad matrix/vector FLOPs executed.
    pub realized_flops: u64,
    /// Plane 2: unique UTF-8 bytes seen across the training or eval exposure.
    pub unique_utf8_bytes: u64,
    /// Plane 2: unique verified contrastive pairs seen.
    pub unique_verified_pairs: u64,
    /// Plane 2: repetition ratio (`processed / unique * 1000`).
    pub epoch_repetition_ratio_milli: u64,
    /// Plane 3: realized GFLOPs per CPU Joule scaled by `1000`.
    pub realized_gflops_per_joule_cpu_milli: u64,
    /// Plane 3: realized GFLOPs per GPU Joule scaled by `1000`.
    pub realized_gflops_per_joule_gpu_milli: u64,
    /// Plane 3: compute utilization in basis points (`0..=10000`).
    pub compute_utilization_bps: u16,
    /// Plane 3: total external PCIe DMA plus NVMe I/O bytes.
    pub external_io_bytes: u64,
    /// Plane 4: corpus compression in micro-bits per UTF-8 byte.
    pub bits_per_byte_micro: u64,
    /// Plane 4: chance-normalized role-binding skill (`-10000..=10000` bps).
    pub kappa_role_binding_bps: i32,
    /// Plane 4: chance-normalized multi-step deduction skill (`-10000..=10000` bps).
    pub kappa_multistep_deduction_bps: i32,
    /// Plane 4: chance-normalized code-verification skill (`-10000..=10000` bps).
    pub kappa_code_verification_bps: i32,
    /// Plane 5: delta kappa bps per TFLOP of offline sleep scaled by `1000`.
    pub delta_kappa_per_tflop_sleep_milli: i64,
    /// Plane 5: hardware-invariant break-even horizon in milli-tasks (`0` = none).
    pub algorithmic_breakeven_tasks_milli: u64,
}

impl FivePlaneLineageStamp {
    /// Validates integer bounds across all five planes without floating-point math.
    pub fn validate(&self) -> Result<(), ChainError> {
        if self.compute_utilization_bps > 10_000 {
            return Err(ChainError::InvalidMetadataJson {
                detail: String::from("five_plane compute_utilization_bps exceeds 10000"),
            });
        }
        let k_checks = [
            self.kappa_role_binding_bps,
            self.kappa_multistep_deduction_bps,
            self.kappa_code_verification_bps,
        ];
        let mut i = 0usize;
        while i < k_checks.len() {
            if k_checks[i] < -10_000 || k_checks[i] > 10_000 {
                return Err(ChainError::InvalidMetadataJson {
                    detail: String::from("five_plane kappa bps out of range [-10000, 10000]"),
                });
            }
            i += 1;
        }
        Ok(())
    }

    /// Canonical integer-only RFC-8785 JCS JSON fragment (`"five_plane":{...}`).
    #[must_use]
    pub fn to_jcs_json(&self) -> String {
        let mut out = String::with_capacity(384);
        let _ = write!(
            out,
            "{{\"algorithmic_breakeven_tasks_milli\":{},\"bits_per_byte_micro\":{},\"compute_utilization_bps\":{},\"delta_kappa_per_tflop_sleep_milli\":{},\"epoch_repetition_ratio_milli\":{},\"external_io_bytes\":{},\"kappa_code_verification_bps\":{},\"kappa_multistep_deduction_bps\":{},\"kappa_role_binding_bps\":{},\"realized_flops\":{},\"realized_gflops_per_joule_cpu_milli\":{},\"realized_gflops_per_joule_gpu_milli\":{},\"unique_utf8_bytes\":{},\"unique_verified_pairs\":{}}}",
            self.algorithmic_breakeven_tasks_milli,
            self.bits_per_byte_micro,
            self.compute_utilization_bps,
            self.delta_kappa_per_tflop_sleep_milli,
            self.epoch_repetition_ratio_milli,
            self.external_io_bytes,
            self.kappa_code_verification_bps,
            self.kappa_multistep_deduction_bps,
            self.kappa_role_binding_bps,
            self.realized_flops,
            self.realized_gflops_per_joule_cpu_milli,
            self.realized_gflops_per_joule_gpu_milli,
            self.unique_utf8_bytes,
            self.unique_verified_pairs,
        );
        out
    }
}

fn find_key_value_slice<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let mut i = 0usize;
    let bytes = json.as_bytes();
    while i < bytes.len() {
        let pos = json[i..].find('"')?;
        let start = i + pos + 1;
        let end_rel = json[start..].find('"')?;
        let end = start + end_rel;
        if &json[start..end] == key {
            let after = json[end + 1..].trim_start();
            if let Some(rest) = after.strip_prefix(':') {
                return Some(rest.trim_start());
            }
        }
        i = end + 1;
    }
    None
}

fn extract_balanced_object(raw: &str) -> Option<&str> {
    let bytes = raw.as_bytes();
    if bytes.first().copied() != Some(b'{') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&raw[..=idx]);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_u64_field(obj: &str, key: &str) -> Result<u64, ChainError> {
    let rest = find_key_value_slice(obj, key).ok_or_else(|| ChainError::InvalidMetadataJson {
        detail: alloc::format!("five_plane missing integer field `{key}`"),
    })?;
    let end = rest
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end]
        .parse::<u64>()
        .map_err(|_| ChainError::InvalidMetadataJson {
            detail: alloc::format!("five_plane invalid u64 field `{key}`"),
        })
}

fn parse_i64_field(obj: &str, key: &str) -> Result<i64, ChainError> {
    let rest = find_key_value_slice(obj, key).ok_or_else(|| ChainError::InvalidMetadataJson {
        detail: alloc::format!("five_plane missing signed field `{key}`"),
    })?;
    let end = rest
        .bytes()
        .enumerate()
        .position(|(i, b)| !(b.is_ascii_digit() || (i == 0 && b == b'-')))
        .unwrap_or(rest.len());
    rest[..end]
        .parse::<i64>()
        .map_err(|_| ChainError::InvalidMetadataJson {
            detail: alloc::format!("five_plane invalid i64 field `{key}`"),
        })
}

fn parse_i32_field(obj: &str, key: &str) -> Result<i32, ChainError> {
    i32::try_from(parse_i64_field(obj, key)?).map_err(|_| ChainError::InvalidMetadataJson {
        detail: alloc::format!("five_plane field `{key}` out of i32 range"),
    })
}

/// Extracts and validates an optional `"five_plane"` JSON object from `paired_deltas_json`.
pub fn extract_five_plane_stamp(
    paired_deltas_json: &str,
) -> Result<Option<FivePlaneLineageStamp>, ChainError> {
    let Some(val) = find_key_value_slice(paired_deltas_json, "five_plane") else {
        return Ok(None);
    };
    let obj = extract_balanced_object(val).ok_or_else(|| ChainError::InvalidMetadataJson {
        detail: String::from("five_plane must be a JSON object"),
    })?;
    let util_u64 = parse_u64_field(obj, "compute_utilization_bps")?;
    let compute_utilization_bps =
        u16::try_from(util_u64).map_err(|_| ChainError::InvalidMetadataJson {
            detail: String::from("five_plane compute_utilization_bps out of u16 range"),
        })?;
    let stamp = FivePlaneLineageStamp {
        realized_flops: parse_u64_field(obj, "realized_flops")?,
        unique_utf8_bytes: parse_u64_field(obj, "unique_utf8_bytes")?,
        unique_verified_pairs: parse_u64_field(obj, "unique_verified_pairs")?,
        epoch_repetition_ratio_milli: parse_u64_field(obj, "epoch_repetition_ratio_milli")?,
        realized_gflops_per_joule_cpu_milli: parse_u64_field(
            obj,
            "realized_gflops_per_joule_cpu_milli",
        )?,
        realized_gflops_per_joule_gpu_milli: parse_u64_field(
            obj,
            "realized_gflops_per_joule_gpu_milli",
        )?,
        compute_utilization_bps,
        external_io_bytes: parse_u64_field(obj, "external_io_bytes")?,
        bits_per_byte_micro: parse_u64_field(obj, "bits_per_byte_micro")?,
        kappa_role_binding_bps: parse_i32_field(obj, "kappa_role_binding_bps")?,
        kappa_multistep_deduction_bps: parse_i32_field(obj, "kappa_multistep_deduction_bps")?,
        kappa_code_verification_bps: parse_i32_field(obj, "kappa_code_verification_bps")?,
        delta_kappa_per_tflop_sleep_milli: parse_i64_field(
            obj,
            "delta_kappa_per_tflop_sleep_milli",
        )?,
        algorithmic_breakeven_tasks_milli: parse_u64_field(
            obj,
            "algorithmic_breakeven_tasks_milli",
        )?,
    };
    stamp.validate()?;
    Ok(Some(stamp))
}

fn fmt_fixed_signed(out: &mut String, val: i64, scale: i64, frac_digits: usize) {
    if val < 0 {
        out.push('-');
    }
    let abs = val.unsigned_abs();
    let sc = scale.unsigned_abs();
    let whole = abs / sc;
    let frac = abs % sc;
    let _ = write!(out, "{whole}.{frac:0width$}", width = frac_digits);
}

/// Appends a stratified five-plane Markdown table for every edge carrying `"five_plane"`.
pub fn append_five_plane_markdown_table(out: &mut String, edges: &[LineageEdgeRecord]) {
    let mut rows = 0usize;
    let mut table = String::new();
    for edge in edges {
        let Ok(Some(s)) = extract_five_plane_stamp(&edge.paired_deltas_json) else {
            continue;
        };
        if rows == 0 {
            let _ = writeln!(out, "\n## Five-Plane Hardware-Invariant Telemetry\n");
            let _ = writeln!(
                out,
                "| Edge | Work FLOPs | Unique Pairs | Rep Ratio | CPU/GPU GF/J | BPB | RB kappa | Ded kappa | Code kappa | N* Tasks |"
            );
            let _ = writeln!(
                out,
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"
            );
        }
        let mut rep = String::new();
        fmt_fixed_signed(&mut rep, s.epoch_repetition_ratio_milli as i64, 1_000, 2);
        let mut cgf = String::new();
        fmt_fixed_signed(
            &mut cgf,
            s.realized_gflops_per_joule_cpu_milli as i64,
            1_000,
            2,
        );
        let mut ggf = String::new();
        fmt_fixed_signed(
            &mut ggf,
            s.realized_gflops_per_joule_gpu_milli as i64,
            1_000,
            2,
        );
        let mut bpb = String::new();
        fmt_fixed_signed(&mut bpb, s.bits_per_byte_micro as i64, 1_000_000, 3);
        let mut krb = String::new();
        fmt_fixed_signed(&mut krb, i64::from(s.kappa_role_binding_bps), 10_000, 3);
        let mut kmd = String::new();
        fmt_fixed_signed(
            &mut kmd,
            i64::from(s.kappa_multistep_deduction_bps),
            10_000,
            3,
        );
        let mut kcv = String::new();
        fmt_fixed_signed(
            &mut kcv,
            i64::from(s.kappa_code_verification_bps),
            10_000,
            3,
        );
        let mut nstar = String::new();
        if s.algorithmic_breakeven_tasks_milli == 0 {
            nstar.push_str("none");
        } else {
            fmt_fixed_signed(
                &mut nstar,
                s.algorithmic_breakeven_tasks_milli as i64,
                1_000,
                1,
            );
        }
        let id = edge.edge_id.replace('!', ".").replace('\n', " ");
        let _ = writeln!(
            table,
            "| `{id}` | {} | {} | {rep}x | {cgf}/{ggf} | {bpb} | {krb} | {kmd} | {kcv} | {nstar} |",
            s.realized_flops, s.unique_verified_pairs
        );
        rows += 1;
    }
    if rows > 0 {
        out.push_str(&table);
    }
}
