//! Pure `#![no_std]` hardware envelope stamping and anti-confound taint quarantine for lineage edges.

use crate::decision_log::ChainError;
use crate::lineage::{LineageEdgeDraft, LineageOpKind, LineageVerdict};
use alloc::string::String;
use serde::{Deserialize, Serialize};

/// Measured host/accelerator envelope recorded alongside a lineage edge or surgery receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareEnvelopeStamp {
    /// True when mains AC power is connected.
    pub ac_online: bool,
    /// True only when the governor explicitly commanded `BatteryCoast`.
    #[serde(default)]
    pub battery_coast_commanded: bool,
    /// Measured battery discharge rate in milliwatts (`0` when full, charging, or on AC without drain).
    pub battery_discharge_mw: u64,
    /// Hardware thermal/power throttle duty cycle in parts per million (`0..=1_000_000`).
    pub gpu_throttle_duty_ppm: u32,
    /// Concurrent active DDR4/NVMe/DMA streamer count (`<= 1` required to avoid UMC cliff).
    pub ddr4_streamer_count: u8,
    /// CPU die temperature in millidegrees Celsius.
    pub cpu_temp_mc: i64,
    /// GPU die temperature in millidegrees Celsius.
    pub gpu_temp_mc: i64,
    /// Integrated CPU package RAPL energy in microjoules.
    pub cpu_rapl_uj: u64,
    /// Integrated GPU trapezoidal `power_mw * dt` energy in microjoules.
    pub gpu_trapezoid_uj: u64,
}

/// Anti-confound classification derived deterministically from a [`HardwareEnvelopeStamp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvelopeTaintStatus {
    /// Envelope stayed inside thermal, single-streamer UMC, and AC power boundaries.
    Clean,
    /// Envelope crossed a hardware confounder boundary; blocks promotion and apoptosis.
    ConfinedEnvelopeTainted {
        /// True when `gpu_throttle_duty_ppm > 0`.
        throttle_tainted: bool,
        /// True when `ddr4_streamer_count > 1`.
        umc_multi_streamer_tainted: bool,
        /// True when battery discharged while on AC or without commanded `BatteryCoast`.
        uncommanded_battery_drain_tainted: bool,
    },
}

impl HardwareEnvelopeStamp {
    /// Evaluates whether this stamp is clean or tainted by hardware confounders.
    #[must_use]
    pub const fn evaluate_taint(&self) -> EnvelopeTaintStatus {
        let throttle_tainted = self.gpu_throttle_duty_ppm > 0;
        let umc_multi_streamer_tainted = self.ddr4_streamer_count > 1;
        let uncommanded_battery_drain_tainted =
            self.battery_discharge_mw > 0 && (self.ac_online || !self.battery_coast_commanded);
        if throttle_tainted || umc_multi_streamer_tainted || uncommanded_battery_drain_tainted {
            EnvelopeTaintStatus::ConfinedEnvelopeTainted {
                throttle_tainted,
                umc_multi_streamer_tainted,
                uncommanded_battery_drain_tainted,
            }
        } else {
            EnvelopeTaintStatus::Clean
        }
    }

    /// Returns true if any hardware confounder flag is raised.
    #[must_use]
    pub const fn is_tainted(&self) -> bool {
        matches!(
            self.evaluate_taint(),
            EnvelopeTaintStatus::ConfinedEnvelopeTainted { .. }
        )
    }
}

fn find_key_value_slice<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let bytes = json.as_bytes();
    let needle = key.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    let mut esc = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                esc = true;
                i += 1;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            let start = i + 1;
            let end = start.checked_add(needle.len())?;
            if end < bytes.len() && &bytes[start..end] == needle && bytes[end] == b'"' {
                let mut j = end + 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    let mut v = j + 1;
                    while v < bytes.len() && bytes[v].is_ascii_whitespace() {
                        v += 1;
                    }
                    return Some(&json[v..]);
                }
            }
            in_str = true;
        }
        i += 1;
    }
    None
}

fn extract_balanced_object(input: &str) -> Option<&str> {
    let bytes = input.as_bytes();
    if bytes.first().copied()? != b'{' {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for (i, &b) in bytes.iter().enumerate() {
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
                    return Some(&input[..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_bool_field(obj: &str, key: &str, default: Option<bool>) -> Result<bool, ChainError> {
    let Some(rest) = find_key_value_slice(obj, key) else {
        return default.ok_or_else(|| ChainError::InvalidMetadataJson {
            detail: alloc::format!("hardware_envelope missing `{key}`"),
        });
    };
    if rest.starts_with("true") {
        Ok(true)
    } else if rest.starts_with("false") {
        Ok(false)
    } else {
        Err(ChainError::InvalidMetadataJson {
            detail: alloc::format!("hardware_envelope `{key}` must be boolean"),
        })
    }
}

fn parse_token<'a>(obj: &'a str, key: &str) -> Result<&'a str, ChainError> {
    let rest = find_key_value_slice(obj, key).ok_or_else(|| ChainError::InvalidMetadataJson {
        detail: alloc::format!("hardware_envelope missing `{key}`"),
    })?;
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '-'))
        .unwrap_or(rest.len());
    if end == 0 {
        return Err(ChainError::InvalidMetadataJson {
            detail: alloc::format!("hardware_envelope `{key}` must be an integer"),
        });
    }
    Ok(&rest[..end])
}

fn parse_u64_field(obj: &str, key: &str) -> Result<u64, ChainError> {
    parse_token(obj, key)?
        .parse::<u64>()
        .map_err(|_| ChainError::InvalidMetadataJson {
            detail: alloc::format!("hardware_envelope `{key}` invalid u64"),
        })
}

fn parse_i64_field(obj: &str, key: &str) -> Result<i64, ChainError> {
    parse_token(obj, key)?
        .parse::<i64>()
        .map_err(|_| ChainError::InvalidMetadataJson {
            detail: alloc::format!("hardware_envelope `{key}` invalid i64"),
        })
}

/// Extracts and validates an optional `"hardware_envelope"` object from `paired_deltas_json`.
pub fn extract_hardware_envelope(
    paired_deltas_json: &str,
) -> Result<Option<HardwareEnvelopeStamp>, ChainError> {
    let Some(val) = find_key_value_slice(paired_deltas_json, "hardware_envelope") else {
        return Ok(None);
    };
    let obj = extract_balanced_object(val).ok_or_else(|| ChainError::InvalidMetadataJson {
        detail: String::from("hardware_envelope must be a JSON object"),
    })?;
    let gpu_throttle_u64 = parse_u64_field(obj, "gpu_throttle_duty_ppm")?;
    let gpu_throttle_duty_ppm =
        u32::try_from(gpu_throttle_u64).map_err(|_| ChainError::InvalidMetadataJson {
            detail: String::from("hardware_envelope `gpu_throttle_duty_ppm` out of u32 range"),
        })?;
    let streamer_u64 = parse_u64_field(obj, "ddr4_streamer_count")?;
    let ddr4_streamer_count =
        u8::try_from(streamer_u64).map_err(|_| ChainError::InvalidMetadataJson {
            detail: String::from("hardware_envelope `ddr4_streamer_count` out of u8 range"),
        })?;
    Ok(Some(HardwareEnvelopeStamp {
        ac_online: parse_bool_field(obj, "ac_online", None)?,
        battery_coast_commanded: parse_bool_field(obj, "battery_coast_commanded", Some(false))?,
        battery_discharge_mw: parse_u64_field(obj, "battery_discharge_mw")?,
        gpu_throttle_duty_ppm,
        ddr4_streamer_count,
        cpu_temp_mc: parse_i64_field(obj, "cpu_temp_mc")?,
        gpu_temp_mc: parse_i64_field(obj, "gpu_temp_mc")?,
        cpu_rapl_uj: parse_u64_field(obj, "cpu_rapl_uj")?,
        gpu_trapezoid_uj: parse_u64_field(obj, "gpu_trapezoid_uj")?,
    }))
}

/// Blocks promotion, specialization, pruning, and apoptosis edges when `hardware_envelope`
/// is flagged `ConfinedEnvelopeTainted`, while allowing diagnostic lesions and falsifications.
pub fn enforce_clean_promotion_envelope(
    draft: &LineageEdgeDraft,
) -> Result<Option<EnvelopeTaintStatus>, ChainError> {
    let requires_explicit_clean = matches!(
        draft.op_kind,
        LineageOpKind::Splice | LineageOpKind::ProgramRegisters
    ) && matches!(
        draft.verdict,
        LineageVerdict::Promoted | LineageVerdict::Specialized | LineageVerdict::Pruned
    );
    let Some(stamp) = extract_hardware_envelope(&draft.paired_deltas_json)? else {
        if requires_explicit_clean {
            return Err(ChainError::InvalidMetadataJson {
                detail: String::from(
                    "splice and program_registers decision edges require an explicit clean hardware_envelope",
                ),
            });
        }
        return Ok(None);
    };
    let status = stamp.evaluate_taint();
    let is_decision_edge = matches!(
        draft.verdict,
        LineageVerdict::Promoted | LineageVerdict::Specialized | LineageVerdict::Pruned
    ) || matches!(
        draft.op_kind,
        LineageOpKind::PromoteShared | LineageOpKind::Specialize | LineageOpKind::Apoptosis
    );
    if is_decision_edge && matches!(status, EnvelopeTaintStatus::ConfinedEnvelopeTainted { .. }) {
        return Err(ChainError::InvalidMetadataJson {
            detail: String::from(
                "ConfinedEnvelopeTainted: promotion, specialization, pruning, and apoptosis require a clean hardware envelope",
            ),
        });
    }
    Ok(Some(status))
}
