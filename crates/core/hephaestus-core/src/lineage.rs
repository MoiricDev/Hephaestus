//! Pure `#![no_std]` cryptographic model lineage DAG for `Clotho`, `Lachesis`, and `Atropos`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

const LINEAGE_DOMAIN_SEP: &[u8] = b"hephaestus.lineage.v1\0";

/// Sovereign model species tracked by the cryptographic lineage DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModelSpecies {
    /// Clotho foundational training/architecture lineage.
    Clotho,
    /// Lachesis mid-tier specialization and adaptation lineage.
    Lachesis,
    /// Atropos distilled/quantized edge deployment lineage.
    Atropos,
}

impl ModelSpecies {
    /// Parses a lowercase species identifier.
    pub fn parse(raw: &str) -> Result<Self, LineageError> {
        match raw {
            "clotho" => Ok(Self::Clotho),
            "lachesis" => Ok(Self::Lachesis),
            "atropos" => Ok(Self::Atropos),
            other => Err(LineageError::InvalidSpecies(String::from(other))),
        }
    }

    /// Returns the canonical lowercase species label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clotho => "clotho",
            Self::Lachesis => "lachesis",
            Self::Atropos => "atropos",
        }
    }
}

/// Input draft used to construct a content-addressed [`LineageNode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineageNodeDraft {
    /// Model species (`clotho`, `lachesis`, or `atropos`).
    pub species: ModelSpecies,
    /// Architecture family identifier (must contain zero marketing version numbers).
    pub architecture_family: String,
    /// 64-char lowercase hex SHA-256 of the Signet model bundle.
    pub signet_bundle_sha256: String,
    /// Optional 64-char lowercase hex SHA-256 of the parent [`LineageNode::node_sha256`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_sha256: Option<String>,
    /// 64-char lowercase hex SHA-256 of the ratchet verification receipt.
    pub ratchet_receipt_sha256: String,
    /// Deterministic injected timestamp in Unix milliseconds (lossless `u64`).
    pub recorded_at_ms: u64,
}

/// Immutable, content-addressed model lineage DAG node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineageNode {
    /// 64-char lowercase hex SHA-256 committing all fields in this node.
    pub node_sha256: String,
    /// Model species (`clotho`, `lachesis`, or `atropos`).
    pub species: ModelSpecies,
    /// Architecture family identifier (zero marketing version numbers).
    pub architecture_family: String,
    /// 64-char lowercase hex SHA-256 of the Signet model bundle.
    pub signet_bundle_sha256: String,
    /// Optional parent node SHA-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_sha256: Option<String>,
    /// 64-char lowercase hex SHA-256 of the ratchet receipt.
    pub ratchet_receipt_sha256: String,
    /// Injected timestamp in Unix milliseconds (lossless `u64`).
    pub recorded_at_ms: u64,
}

/// Verification summary for a validated model lineage DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageVerification {
    /// Total verified nodes in the DAG.
    pub node_count: usize,
    /// Number of genesis root nodes (`parent_sha256 == None`).
    pub root_count: usize,
    /// Number of leaf nodes (no child references them as parent).
    pub leaf_count: usize,
    /// Deterministic SHA-256 digest over all sorted `node_sha256` entries.
    pub dag_root_sha256: String,
    /// Node count per species (`clotho`, `lachesis`, `atropos`).
    pub species_counts: BTreeMap<String, usize>,
}

/// Errors returned while validating or verifying a model lineage DAG.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LineageError {
    /// Unknown species string.
    #[error("invalid model species `{0}` (expected clotho|lachesis|atropos)")]
    InvalidSpecies(String),
    /// Empty or invalid architecture family.
    #[error("invalid architecture_family `{0}`")]
    InvalidArchitectureFamily(String),
    /// Architecture family contained a forbidden marketing version string.
    #[error("architecture_family `{0}` must not contain marketing version numbers")]
    MarketingVersionForbidden(String),
    /// SHA-256 digest field was not 64 lowercase hex characters.
    #[error("invalid 64-hex lowercase sha256 in field `{field}`")]
    InvalidSha256 {
        /// Offending field name.
        field: &'static str,
    },
    /// Node SHA-256 did not match recomputed domain-separated hash.
    #[error("lineage node hash mismatch for `{node_sha256}`")]
    NodeHashMismatch {
        /// Stored node hash that failed verification.
        node_sha256: String,
    },
    /// Duplicate `node_sha256` appeared in the DAG.
    #[error("duplicate lineage node `{0}`")]
    DuplicateNode(String),
    /// Referenced parent node does not exist in the DAG.
    #[error("missing parent lineage node `{parent}` referenced by `{child}`")]
    MissingParent {
        /// Child node SHA-256.
        child: String,
        /// Missing parent node SHA-256.
        parent: String,
    },
    /// Cycle detected in parent links.
    #[error("cycle detected in lineage DAG involving `{0}`")]
    CycleDetected(String),
}

fn is_lower_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn contains_marketing_version(family: &str) -> bool {
    let lower = family.to_ascii_lowercase();
    for marker in ["alpha", "beta", "rc.", "-rc", "_rc"] {
        if lower.contains(marker) {
            return true;
        }
    }
    let bytes = lower.as_bytes();
    for idx in 0..bytes.len() {
        // Reject patterns like `v0`, `v1`, `v2.3` at start or after separator.
        if bytes[idx] == b'v'
            && (idx == 0 || matches!(bytes[idx - 1], b'-' | b'_' | b'.' | b'/'))
            && bytes.get(idx + 1).is_some_and(u8::is_ascii_digit)
        {
            return true;
        }
        // Reject dotted numeric semver-like patterns `d.d` (e.g. `1.0`, `0.2`).
        if bytes[idx] == b'.'
            && idx > 0
            && bytes[idx - 1].is_ascii_digit()
            && bytes.get(idx + 1).is_some_and(u8::is_ascii_digit)
        {
            return true;
        }
    }
    false
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Validates a [`LineageNodeDraft`] without hashing.
pub fn validate_lineage_draft(draft: &LineageNodeDraft) -> Result<(), LineageError> {
    let fam = draft.architecture_family.trim();
    if fam.is_empty() || fam.len() > 128 || fam != draft.architecture_family {
        return Err(LineageError::InvalidArchitectureFamily(
            draft.architecture_family.clone(),
        ));
    }
    if !fam
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/'))
    {
        return Err(LineageError::InvalidArchitectureFamily(
            draft.architecture_family.clone(),
        ));
    }
    if contains_marketing_version(fam) {
        return Err(LineageError::MarketingVersionForbidden(
            draft.architecture_family.clone(),
        ));
    }
    if !is_lower_sha256(&draft.signet_bundle_sha256) {
        return Err(LineageError::InvalidSha256 {
            field: "signet_bundle_sha256",
        });
    }
    if !is_lower_sha256(&draft.ratchet_receipt_sha256) {
        return Err(LineageError::InvalidSha256 {
            field: "ratchet_receipt_sha256",
        });
    }
    if let Some(parent) = &draft.parent_sha256
        && !is_lower_sha256(parent)
    {
        return Err(LineageError::InvalidSha256 {
            field: "parent_sha256",
        });
    }
    Ok(())
}

/// Computes the deterministic SHA-256 commitment for a validated [`LineageNodeDraft`].
pub fn compute_lineage_node_sha256(draft: &LineageNodeDraft) -> Result<String, LineageError> {
    validate_lineage_draft(draft)?;
    let mut hasher = Sha256::new();
    hasher.update(LINEAGE_DOMAIN_SEP);
    hasher.update(draft.species.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(draft.architecture_family.as_bytes());
    hasher.update(b"\0");
    hasher.update(draft.signet_bundle_sha256.as_bytes());
    hasher.update(b"\0");
    if let Some(parent) = &draft.parent_sha256 {
        hasher.update(parent.as_bytes());
    }
    hasher.update(b"\0");
    hasher.update(draft.ratchet_receipt_sha256.as_bytes());
    hasher.update(b"\0");
    hasher.update(format!("{}", draft.recorded_at_ms).as_bytes());
    Ok(hex_lower(&hasher.finalize()))
}

/// Validates and seals a [`LineageNodeDraft`] into a content-addressed [`LineageNode`].
pub fn build_lineage_node(draft: LineageNodeDraft) -> Result<LineageNode, LineageError> {
    let node_sha256 = compute_lineage_node_sha256(&draft)?;
    Ok(LineageNode {
        node_sha256,
        species: draft.species,
        architecture_family: draft.architecture_family,
        signet_bundle_sha256: draft.signet_bundle_sha256,
        parent_sha256: draft.parent_sha256,
        ratchet_receipt_sha256: draft.ratchet_receipt_sha256,
        recorded_at_ms: draft.recorded_at_ms,
    })
}

/// Verifies cryptographic hashes, parent links, uniqueness, and acyclicity across a lineage DAG.
pub fn verify_lineage_dag(nodes: &[LineageNode]) -> Result<LineageVerification, LineageError> {
    let mut by_id: BTreeMap<&str, &LineageNode> = BTreeMap::new();
    let mut species_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut root_count = 0usize;

    for node in nodes {
        if !is_lower_sha256(&node.node_sha256) {
            return Err(LineageError::InvalidSha256 {
                field: "node_sha256",
            });
        }
        let draft = LineageNodeDraft {
            species: node.species,
            architecture_family: node.architecture_family.clone(),
            signet_bundle_sha256: node.signet_bundle_sha256.clone(),
            parent_sha256: node.parent_sha256.clone(),
            ratchet_receipt_sha256: node.ratchet_receipt_sha256.clone(),
            recorded_at_ms: node.recorded_at_ms,
        };
        let expected = compute_lineage_node_sha256(&draft)?;
        if expected != node.node_sha256 {
            return Err(LineageError::NodeHashMismatch {
                node_sha256: node.node_sha256.clone(),
            });
        }
        if by_id.insert(node.node_sha256.as_str(), node).is_some() {
            return Err(LineageError::DuplicateNode(node.node_sha256.clone()));
        }
        if node.parent_sha256.is_none() {
            root_count += 1;
        }
        *species_counts
            .entry(String::from(node.species.as_str()))
            .or_insert(0) += 1;
    }

    let mut parents_referenced: BTreeSet<&str> = BTreeSet::new();
    for node in nodes {
        if let Some(parent) = &node.parent_sha256 {
            if !by_id.contains_key(parent.as_str()) {
                return Err(LineageError::MissingParent {
                    child: node.node_sha256.clone(),
                    parent: parent.clone(),
                });
            }
            parents_referenced.insert(parent.as_str());
        }
    }

    // Cycle check by walking parent pointers (each node has <= 1 parent).
    let mut verified_acyclic: BTreeSet<&str> = BTreeSet::new();
    for node in nodes {
        let mut path: BTreeSet<&str> = BTreeSet::new();
        let mut cur = node.node_sha256.as_str();
        while !verified_acyclic.contains(cur) {
            if !path.insert(cur) {
                return Err(LineageError::CycleDetected(String::from(cur)));
            }
            match by_id.get(cur).and_then(|n| n.parent_sha256.as_deref()) {
                Some(p) => cur = p,
                None => break,
            }
        }
        verified_acyclic.extend(path);
    }

    let leaf_count = nodes
        .iter()
        .filter(|n| !parents_referenced.contains(n.node_sha256.as_str()))
        .count();

    let mut root_hasher = Sha256::new();
    root_hasher.update(b"hephaestus.lineage.dag.v1\0");
    for id in by_id.keys() {
        root_hasher.update(id.as_bytes());
        root_hasher.update(b"\n");
    }

    Ok(LineageVerification {
        node_count: nodes.len(),
        root_count,
        leaf_count,
        dag_root_sha256: hex_lower(&root_hasher.finalize()),
        species_counts,
    })
}
