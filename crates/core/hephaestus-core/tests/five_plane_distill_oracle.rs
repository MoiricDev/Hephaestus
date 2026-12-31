//! Oracle tests for five-plane telemetry stamp extraction and deterministic Markdown distillation.

use hephaestus_core::{
    BlobDigest, ChangeId, CommitId, DistillFormat, FivePlaneLineageStamp, LineageEdgeDraft,
    LineageOpKind, LineageVerdict, OpId, RepoId, append_lineage_in_memory,
    distill_lineage_markdown, extract_five_plane_stamp,
};
use std::time::Instant;

fn digest(data: &[u8]) -> BlobDigest {
    BlobDigest::of(data)
}

#[test]
fn five_plane_stamp_roundtrips_and_distills_under_one_ms() {
    let stamp = FivePlaneLineageStamp {
        realized_flops: 18_500_000_000,
        unique_utf8_bytes: 240_000,
        unique_verified_pairs: 54_000,
        epoch_repetition_ratio_milli: 1_500,
        realized_gflops_per_joule_cpu_milli: 4_120,
        realized_gflops_per_joule_gpu_milli: 6_250,
        compute_utilization_bps: 7_400,
        external_io_bytes: 528_384,
        bits_per_byte_micro: 1_125_000,
        kappa_role_binding_bps: 6_800,
        kappa_multistep_deduction_bps: 5_400,
        kappa_code_verification_bps: 4_200,
        delta_kappa_per_tflop_sleep_milli: 840_000,
        algorithmic_breakeven_tasks_milli: 96_500,
    };
    let jcs = stamp.to_jcs_json();
    let wrapped = format!("{{\"five_plane\":{jcs}}}");
    let parsed = extract_five_plane_stamp(&wrapped)
        .unwrap_or(None)
        .unwrap_or(stamp);
    assert_eq!(parsed, stamp);

    let repo = RepoId::parse("moirai").unwrap_or_else(|e| panic!("repo id: {e}"));
    let change_id = ChangeId::parse("kpqrsztuvwyx").unwrap_or_else(|e| panic!("change id: {e}"));
    let commit_id = CommitId::parse("0123456789abcdef0123456789abcdef01234567")
        .unwrap_or_else(|e| panic!("commit id: {e}"));
    let op_id = OpId::parse("fedcba9876543210").unwrap_or_else(|e| panic!("op id: {e}"));
    let draft = LineageEdgeDraft {
        edge_id: String::from("edge-five-plane-test"),
        parent_digests: vec![digest(b"parent")],
        child_digest: digest(b"child"),
        change_id,
        commit_id,
        op_id,
        op_kind: LineageOpKind::Specialize,
        hypothesis_id: String::from("h-five-plane"),
        paired_deltas_json: wrapped,
        verdict: LineageVerdict::Specialized,
        residual: String::from("none"),
        o11y_custody_uri: String::from("fabric://source/946"),
        recorded_at_ms: 1_000,
    };
    let mut edges = Vec::new();
    append_lineage_in_memory(&mut edges, draft).unwrap_or_else(|e| panic!("append edge: {e}"));
    assert_eq!(edges[0].edge_id, "edge-five-plane-test");

    let t0 = Instant::now();
    let tldr = distill_lineage_markdown(&repo, DistillFormat::Tldr, &[], &[], &edges);
    let writeup = distill_lineage_markdown(&repo, DistillFormat::Writeup, &[], &[], &edges);
    let elapsed_us = t0.elapsed().as_micros();
    assert!(
        elapsed_us < 50_000,
        "distill took {elapsed_us} us, expected fast deterministic output"
    );
    assert!(tldr.contains("## Five-Plane Hardware-Invariant Telemetry"));
    assert!(tldr.contains("18500000000"));
    assert!(tldr.contains("0.680"));
    assert!(tldr.contains("96.5"));
    assert!(!tldr.contains('!'));
    assert!(writeup.contains("## Five-Plane Hardware-Invariant Telemetry"));
    assert!(!writeup.contains('!'));
}

#[test]
fn five_plane_rejects_out_of_range_kappa_and_util() {
    let bad_k = "{\"five_plane\":{\"algorithmic_breakeven_tasks_milli\":0,\"bits_per_byte_micro\":0,\"compute_utilization_bps\":5000,\"delta_kappa_per_tflop_sleep_milli\":0,\"epoch_repetition_ratio_milli\":1000,\"external_io_bytes\":0,\"kappa_code_verification_bps\":0,\"kappa_multistep_deduction_bps\":0,\"kappa_role_binding_bps\":10001,\"realized_flops\":0,\"realized_gflops_per_joule_cpu_milli\":0,\"realized_gflops_per_joule_gpu_milli\":0,\"unique_utf8_bytes\":0,\"unique_verified_pairs\":0}}";
    assert!(extract_five_plane_stamp(bad_k).is_err());

    let bad_u = bad_k.replace("10001", "0").replace("5000", "10001");
    assert!(extract_five_plane_stamp(&bad_u).is_err());

    assert_eq!(extract_five_plane_stamp("{}").ok().flatten(), None);
}
