//! Tests for hash-chained phylogenetic lineage edges and deterministic Markdown distillation.

use hephaestus_core::{
    BlobDigest, ChangeId, CommitId, DecisionDraft, DecisionStatus, DistillFormat, LineageEdgeDraft,
    LineageOpKind, LineageVerdict, ObservationDraft, ObservationKind, OpId, RepoId,
    append_decision_in_memory, append_lineage_in_memory, append_observation_in_memory,
    distill_lineage_markdown, lineage_chain_mmr, verify_inclusion_proof, verify_lineage_chain,
};

fn ch(tag: u8) -> ChangeId {
    let mut s = String::new();
    for _ in 0..32 {
        s.push((b'k' + (tag % 10)) as char);
    }
    ChangeId::parse(&s).expect("valid change id")
}

fn hex64(tag: char) -> String {
    std::iter::repeat_n(tag, 64).collect()
}

fn cm(tag: char) -> CommitId {
    CommitId::parse(&hex64(tag)).expect("valid commit id")
}

fn op(tag: char) -> OpId {
    OpId::parse(&hex64(tag)).expect("valid op id")
}

#[test]
fn lineage_chain_and_mmr_proofs_verify_and_detect_tamper() {
    let mut chain = Vec::new();
    let d0 = BlobDigest::of(b"genesis-spine");
    let d1 = BlobDigest::of(b"promoted-organ");
    let e0 = append_lineage_in_memory(
        &mut chain,
        LineageEdgeDraft {
            edge_id: "edge-000".into(),
            parent_digests: vec![],
            child_digest: d0,
            change_id: ch(0),
            commit_id: cm('a'),
            op_id: op('1'),
            op_kind: LineageOpKind::Genesis,
            hypothesis_id: "H-00".into(),
            paired_deltas_json: r#"{"delta_val_nll_ci95":[0.0,0.0],"delta_vram_bytes":0}"#.into(),
            verdict: LineageVerdict::Promoted,
            o11y_custody_uri: "fabrico11y://canonical/823".into(),
            residual: "baseline established".into(),
            recorded_at_ms: 1000,
        },
    )
    .expect("append genesis");

    let e1 = append_lineage_in_memory(
        &mut chain,
        LineageEdgeDraft {
            edge_id: "edge-001".into(),
            parent_digests: vec![d0],
            child_digest: d1,
            change_id: ch(1),
            commit_id: cm('b'),
            op_id: op('2'),
            op_kind: LineageOpKind::PromoteShared,
            hypothesis_id: "H-01".into(),
            paired_deltas_json: r#"{"delta_vram_bytes":-1024,"delta_val_nll_ci95":[-0.04,-0.01]}"#
                .into(),
            verdict: LineageVerdict::Promoted,
            o11y_custody_uri: "fabrico11y://canonical/845".into(),
            residual: "shared spine reduced memory".into(),
            recorded_at_ms: 2000,
        },
    )
    .expect("append promote");

    assert_eq!(e1.prev_hash, e0.record_hash);
    verify_lineage_chain(&chain).expect("chain valid");
    let mmr = lineage_chain_mmr(&chain);
    let proof = mmr.inclusion_proof(0).expect("proof");
    assert!(verify_inclusion_proof(&proof, e0.record_hash, e1.mmr_root));

    let mut tampered = chain.clone();
    tampered[1].residual = "altered".into();
    assert!(verify_lineage_chain(&tampered).is_err());
}

#[test]
fn distiller_formats_tldr_faq_and_writeup_deterministically() {
    let repo = RepoId::parse("moirai").expect("repo");
    let mut decisions = Vec::new();
    append_decision_in_memory(
        &mut decisions,
        DecisionDraft {
            decision_id: "DEC-001".into(),
            change_id: ch(0),
            op_id: op('1'),
            author: "verifier".into(),
            status: DecisionStatus::Rejected,
            rationale: "Static lookup table exceeded capacity ceiling.".into(),
            alternatives: vec!["static-table".into()],
            supersedes: None,
            recorded_at_ms: 100,
        },
    )
    .expect("decision");

    let mut observations = Vec::new();
    append_observation_in_memory(
        &mut observations,
        ObservationDraft {
            observation_id: "OBS-001".into(),
            kind: ObservationKind::Benchmark,
            change_id: ch(0),
            commit_id: cm('a'),
            op_id: op('1'),
            producer: "harness".into(),
            passed: Some(true),
            summary: "Completed baseline matrix on reference node.".into(),
            payload_digest: BlobDigest::of(b"receipt"),
            custody_uri: Some("fabrico11y://canonical/845".into()),
            metadata_json: "{}".into(),
            recorded_at_ms: 200,
        },
    )
    .expect("obs");

    let mut edges = Vec::new();
    let d0 = BlobDigest::of(b"root");
    append_lineage_in_memory(
        &mut edges,
        LineageEdgeDraft {
            edge_id: "EDGE-000".into(),
            parent_digests: vec![],
            child_digest: d0,
            change_id: ch(0),
            commit_id: cm('a'),
            op_id: op('1'),
            op_kind: LineageOpKind::Genesis,
            hypothesis_id: "H-BASE".into(),
            paired_deltas_json: r#"{"delta_val_nll_ci95":[-0.50,-0.48]}"#.into(),
            verdict: LineageVerdict::Promoted,
            o11y_custody_uri: "fabrico11y://canonical/845".into(),
            residual: "reference checkpoint sealed".into(),
            recorded_at_ms: 300,
        },
    )
    .expect("edge 0");
    append_lineage_in_memory(
        &mut edges,
        LineageEdgeDraft {
            edge_id: "EDGE-001".into(),
            parent_digests: vec![d0],
            child_digest: BlobDigest::of(b"lesion"),
            change_id: ch(1),
            commit_id: cm('b'),
            op_id: op('2'),
            op_kind: LineageOpKind::ClampLesion,
            hypothesis_id: "H-COLLAPSE".into(),
            paired_deltas_json: r#"{"delta_probe_acc":-0.12}"#.into(),
            verdict: LineageVerdict::Falsified,
            o11y_custody_uri: "fabrico11y://canonical/846".into(),
            residual: "clamping late organ degraded accuracy".into(),
            recorded_at_ms: 400,
        },
    )
    .expect("edge 1");

    let tldr = distill_lineage_markdown(
        &repo,
        DistillFormat::Tldr,
        &decisions,
        &observations,
        &edges,
    );
    let faq =
        distill_lineage_markdown(&repo, DistillFormat::Faq, &decisions, &observations, &edges);
    let writeup = distill_lineage_markdown(
        &repo,
        DistillFormat::Writeup,
        &decisions,
        &observations,
        &edges,
    );

    assert!(tldr.contains("EDGE-000"));
    assert!(tldr.contains("fabrico11y://canonical/845"));
    assert!(faq.contains("H-COLLAPSE"));
    assert!(faq.contains("DEC-001"));
    assert!(writeup.contains("OBS-001"));
    assert!(!tldr.contains('!'));
    assert!(!faq.contains('!'));
    assert!(!writeup.contains('!'));
    assert_eq!(
        DistillFormat::parse("writeup"),
        Some(DistillFormat::Writeup)
    );
}

#[test]
fn hardware_envelope_quarantine_blocks_tainted_promotion_and_apoptosis() {
    use hephaestus_core::{EnvelopeTaintStatus, HardwareEnvelopeStamp, extract_hardware_envelope};

    let clean_json = r#"{"delta_val_nll":-0.04,"hardware_envelope":{"ac_online":true,"battery_coast_commanded":false,"battery_discharge_mw":0,"gpu_throttle_duty_ppm":0,"ddr4_streamer_count":1,"cpu_temp_mc":53750,"gpu_temp_mc":49100,"cpu_rapl_uj":250000,"gpu_trapezoid_uj":310000}}"#;
    let clean = extract_hardware_envelope(clean_json)
        .expect("parse clean")
        .expect("present");
    assert_eq!(clean.evaluate_taint(), EnvelopeTaintStatus::Clean);

    let mut edges = Vec::new();
    append_lineage_in_memory(
        &mut edges,
        LineageEdgeDraft {
            edge_id: "EDGE-CLEAN".into(),
            parent_digests: vec![],
            child_digest: BlobDigest::of(b"clean"),
            change_id: ch(0),
            commit_id: cm('a'),
            op_id: op('1'),
            op_kind: LineageOpKind::PromoteShared,
            hypothesis_id: "H-ENV".into(),
            paired_deltas_json: clean_json.into(),
            verdict: LineageVerdict::Promoted,
            o11y_custody_uri: "fabrico11y://canonical/845".into(),
            residual: "clean envelope".into(),
            recorded_at_ms: 500,
        },
    )
    .expect("clean promotion allowed");

    let tainted_cases = [
        (
            "throttle",
            r#"{"hardware_envelope":{"ac_online":true,"battery_discharge_mw":0,"gpu_throttle_duty_ppm":1200,"ddr4_streamer_count":1,"cpu_temp_mc":91000,"gpu_temp_mc":86000,"cpu_rapl_uj":250000,"gpu_trapezoid_uj":310000}}"#,
        ),
        (
            "umc_multi_streamer",
            r#"{"hardware_envelope":{"ac_online":true,"battery_discharge_mw":0,"gpu_throttle_duty_ppm":0,"ddr4_streamer_count":2,"cpu_temp_mc":55000,"gpu_temp_mc":50000,"cpu_rapl_uj":250000,"gpu_trapezoid_uj":310000}}"#,
        ),
        (
            "hybrid_drain",
            r#"{"hardware_envelope":{"ac_online":true,"battery_discharge_mw":4500,"gpu_throttle_duty_ppm":0,"ddr4_streamer_count":1,"cpu_temp_mc":55000,"gpu_temp_mc":50000,"cpu_rapl_uj":250000,"gpu_trapezoid_uj":310000}}"#,
        ),
    ];

    for (label, json) in tainted_cases {
        let stamp = extract_hardware_envelope(json)
            .expect("parse tainted")
            .expect("present");
        assert!(stamp.is_tainted(), "{label} should be tainted");
        let err = append_lineage_in_memory(
            &mut edges,
            LineageEdgeDraft {
                edge_id: format!("EDGE-BAD-{label}"),
                parent_digests: vec![],
                child_digest: BlobDigest::of(label.as_bytes()),
                change_id: ch(1),
                commit_id: cm('b'),
                op_id: op('2'),
                op_kind: LineageOpKind::Apoptosis,
                hypothesis_id: "H-ENV".into(),
                paired_deltas_json: json.into(),
                verdict: LineageVerdict::Pruned,
                o11y_custody_uri: "fabrico11y://canonical/846".into(),
                residual: "tainted".into(),
                recorded_at_ms: 501,
            },
        )
        .expect_err("tainted apoptosis must fail closed");
        assert!(err.to_string().contains("ConfinedEnvelopeTainted"));
    }

    // Diagnostic clamp/falsified records remain allowed so tainted anomalies stay observable.
    append_lineage_in_memory(
        &mut edges,
        LineageEdgeDraft {
            edge_id: "EDGE-TAINTED-OBS".into(),
            parent_digests: vec![],
            child_digest: BlobDigest::of(b"tainted_obs"),
            change_id: ch(2),
            commit_id: cm('c'),
            op_id: op('3'),
            op_kind: LineageOpKind::ClampLesion,
            hypothesis_id: "H-ENV".into(),
            paired_deltas_json: tainted_cases[0].1.into(),
            verdict: LineageVerdict::Falsified,
            o11y_custody_uri: "fabrico11y://canonical/847".into(),
            residual: "observed thermal throttle during probe".into(),
            recorded_at_ms: 502,
        },
    )
    .expect("diagnostic tainted observation allowed");

    let commanded_coast = HardwareEnvelopeStamp {
        ac_online: false,
        battery_coast_commanded: true,
        battery_discharge_mw: 9_500,
        gpu_throttle_duty_ppm: 0,
        ddr4_streamer_count: 1,
        cpu_temp_mc: 49_000,
        gpu_temp_mc: 42_000,
        cpu_rapl_uj: 120_000,
        gpu_trapezoid_uj: 80_000,
    };
    assert_eq!(commanded_coast.evaluate_taint(), EnvelopeTaintStatus::Clean);
}
