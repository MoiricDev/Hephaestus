//! Deterministic `#![no_std]` Markdown distiller compiling lineage, decision, and observation streams.

use crate::cas::BlobDigest;
use crate::decision_log::{DecisionRecord, DecisionStatus};
use crate::ids::RepoId;
use crate::lineage::{LineageEdgeRecord, LineageOpKind, LineageVerdict};
use crate::lineage_envelope::{EnvelopeTaintStatus, extract_hardware_envelope};
use crate::lineage_five_plane::append_five_plane_markdown_table;
use crate::observation_log::ObservationRecord;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use serde::{Deserialize, Serialize};

/// Output report format produced by [`distill_lineage_markdown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DistillFormat {
    /// First-parent champion trajectory summary.
    Tldr,
    /// Rejected decisions, pruned branches, and lesion findings grouped by hypothesis.
    Faq,
    /// Chronological generation report across decisions, observations, and lineage edges.
    Writeup,
}

impl DistillFormat {
    /// Canonical lowercase representation used in HTTP and QUIC parameters.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tldr => "tldr",
            Self::Faq => "faq",
            Self::Writeup => "writeup",
        }
    }

    /// Parses a distillation format token (`tldr`, `faq`, or `writeup`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tldr" => Some(Self::Tldr),
            "faq" => Some(Self::Faq),
            "writeup" => Some(Self::Writeup),
            _ => None,
        }
    }
}

fn short_hex(digest: &BlobDigest) -> String {
    let full = digest.to_hex();
    String::from(&full[..full.len().min(12)])
}

fn clean(raw: &str) -> String {
    raw.replace('!', ".").replace('\n', " ")
}

fn count_tainted_edges(edges: &[LineageEdgeRecord]) -> usize {
    edges
        .iter()
        .filter(|e| {
            matches!(
                extract_hardware_envelope(&e.paired_deltas_json),
                Ok(Some(stamp)) if matches!(stamp.evaluate_taint(), EnvelopeTaintStatus::ConfinedEnvelopeTainted { .. })
            )
        })
        .count()
}

fn mmr_line(
    decisions: &[DecisionRecord],
    observations: &[ObservationRecord],
    edges: &[LineageEdgeRecord],
) -> String {
    let d = decisions
        .last()
        .map_or_else(|| String::from("none"), |r| short_hex(&r.mmr_root));
    let o = observations
        .last()
        .map_or_else(|| String::from("none"), |r| short_hex(&r.mmr_root));
    let l = edges
        .last()
        .map_or_else(|| String::from("none"), |r| short_hex(&r.mmr_root));
    let tainted = count_tainted_edges(edges);
    let mut out = String::new();
    let _ = write!(
        out,
        "Verified streams: decisions `{d}`, observations `{o}`, lineage `{l}` (tainted envelope edges: {tainted})."
    );
    out
}

fn write_edge_bullet(out: &mut String, edge: &LineageEdgeRecord) {
    let res = if edge.residual.trim().is_empty() {
        String::from("none")
    } else {
        clean(&edge.residual)
    };
    let _ = writeln!(
        out,
        "- **{} ({} / {}).** Hypothesis `{}` child `{}` deltas `{}` custody `{}` (record `{}`, MMR `{}`). Residual: {}.",
        clean(&edge.edge_id),
        edge.op_kind.as_str(),
        edge.verdict.as_str(),
        clean(&edge.hypothesis_id),
        short_hex(&edge.child_digest),
        clean(&edge.paired_deltas_json),
        clean(&edge.o11y_custody_uri),
        short_hex(&edge.record_hash),
        short_hex(&edge.mmr_root),
        res
    );
}

fn write_decision_bullet(out: &mut String, dec: &DecisionRecord) {
    let _ = writeln!(
        out,
        "- **{} ({}).** {} (record `{}`, MMR `{}`).",
        clean(&dec.decision_id),
        dec.status.as_str(),
        clean(&dec.rationale),
        short_hex(&dec.record_hash),
        short_hex(&dec.mmr_root)
    );
}

fn champion_path(edges: &[LineageEdgeRecord]) -> Vec<&LineageEdgeRecord> {
    let mut path = Vec::new();
    let mut tip = None;
    for edge in edges {
        let on_path = matches!(edge.op_kind, LineageOpKind::Genesis)
            || matches!(
                edge.verdict,
                LineageVerdict::Promoted | LineageVerdict::Specialized
            );
        if !on_path {
            continue;
        }
        let linked = match tip {
            None => true,
            Some(t) => edge.parent_digests.is_empty() || edge.parent_digests.contains(&t),
        };
        if linked {
            tip = Some(edge.child_digest);
            path.push(edge);
        }
    }
    path
}

fn render_tldr(
    repo_id: &RepoId,
    decisions: &[DecisionRecord],
    observations: &[ObservationRecord],
    edges: &[LineageEdgeRecord],
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# {} Lineage Overview\n", repo_id.as_str());
    let _ = writeln!(
        out,
        "This report summarizes {} lineage edges, {} decisions, and {} observations. {}\n",
        edges.len(),
        decisions.len(),
        observations.len(),
        mmr_line(decisions, observations, edges)
    );
    let _ = writeln!(out, "## First-Parent Champion Path\n");
    let path = champion_path(edges);
    if path.is_empty() {
        let _ = writeln!(
            out,
            "No promoted or genesis lineage edges are recorded yet."
        );
    } else {
        for edge in path {
            write_edge_bullet(&mut out, edge);
        }
    }
    append_five_plane_markdown_table(&mut out, edges);
    out
}

fn render_faq(
    repo_id: &RepoId,
    decisions: &[DecisionRecord],
    observations: &[ObservationRecord],
    edges: &[LineageEdgeRecord],
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# {} Rejected Paths and Lesion Findings\n",
        repo_id.as_str()
    );
    let _ = writeln!(
        out,
        "Each section explains why an alternative was cut or what changed during a causal clamp. {}\n",
        mmr_line(decisions, observations, edges)
    );
    let mut by_hyp: BTreeMap<&str, Vec<&LineageEdgeRecord>> = BTreeMap::new();
    for edge in edges {
        let include = matches!(
            edge.verdict,
            LineageVerdict::Pruned | LineageVerdict::Falsified
        ) || matches!(
            edge.op_kind,
            LineageOpKind::ClampLesion | LineageOpKind::OrganSwap | LineageOpKind::Apoptosis
        );
        if include {
            by_hyp
                .entry(edge.hypothesis_id.as_str())
                .or_default()
                .push(edge);
        }
    }
    if by_hyp.is_empty() {
        let _ = writeln!(
            out,
            "## Lineage Eliminations\n\nNo pruned, falsified, or lesion edges are recorded yet.\n"
        );
    } else {
        for (hyp, group) in by_hyp {
            let _ = writeln!(out, "## Hypothesis `{}`\n", clean(hyp));
            for edge in group {
                write_edge_bullet(&mut out, edge);
            }
            let _ = writeln!(out);
        }
    }
    let rejected: Vec<&DecisionRecord> = decisions
        .iter()
        .filter(|d| {
            matches!(
                d.status,
                DecisionStatus::Rejected | DecisionStatus::Superseded
            )
        })
        .collect();
    let _ = writeln!(out, "## Superseded and Rejected Decisions\n");
    if rejected.is_empty() {
        let _ = writeln!(out, "No superseded or rejected decisions are recorded yet.");
    } else {
        for dec in rejected {
            write_decision_bullet(&mut out, dec);
        }
    }
    out
}

fn render_writeup(
    repo_id: &RepoId,
    decisions: &[DecisionRecord],
    observations: &[ObservationRecord],
    edges: &[LineageEdgeRecord],
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# {} Phylogenetic Research Report\n", repo_id.as_str());
    let _ = writeln!(
        out,
        "Chronological record compiled deterministically from canonical BLAKE3 hash chains and Merkle Mountain Range (MMR) roots. {}\n",
        mmr_line(decisions, observations, edges)
    );
    let _ = writeln!(out, "## Decisions\n");
    if decisions.is_empty() {
        let _ = writeln!(out, "No decisions recorded.");
    } else {
        for dec in decisions {
            write_decision_bullet(&mut out, dec);
        }
    }
    let _ = writeln!(out, "\n## Observations\n");
    if observations.is_empty() {
        let _ = writeln!(out, "No observations recorded.");
    } else {
        for obs in observations {
            let uri = obs
                .custody_uri
                .as_deref()
                .map_or_else(|| String::from("none"), clean);
            let _ = writeln!(
                out,
                "- **{} ({}).** {} Custody `{}` (record `{}`, MMR `{}`).",
                clean(&obs.observation_id),
                obs.kind.as_str(),
                clean(&obs.summary),
                uri,
                short_hex(&obs.record_hash),
                short_hex(&obs.mmr_root)
            );
        }
    }
    let _ = writeln!(out, "\n## Surgical Lineage Transitions\n");
    if edges.is_empty() {
        let _ = writeln!(out, "No lineage edges recorded.");
    } else {
        for edge in edges {
            write_edge_bullet(&mut out, edge);
        }
    }
    append_five_plane_markdown_table(&mut out, edges);
    out
}

/// Deterministically compiles decisions, observations, and lineage edges into Markdown.
#[must_use]
pub fn distill_lineage_markdown(
    repo_id: &RepoId,
    format: DistillFormat,
    decisions: &[DecisionRecord],
    observations: &[ObservationRecord],
    edges: &[LineageEdgeRecord],
) -> String {
    match format {
        DistillFormat::Tldr => render_tldr(repo_id, decisions, observations, edges),
        DistillFormat::Faq => render_faq(repo_id, decisions, observations, edges),
        DistillFormat::Writeup => render_writeup(repo_id, decisions, observations, edges),
    }
}
