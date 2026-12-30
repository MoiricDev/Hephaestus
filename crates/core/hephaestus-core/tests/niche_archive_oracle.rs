//! Integration tests for `Splice` / `ProgramRegisters` lineage edges and four-niche archive.

use hephaestus_core::{
    BlobDigest, ChangeId, CommitId, DistillFormat, HardwareEnvelopeStamp, LineageEdgeDraft,
    LineageOpKind, LineageVerdict, NicheBucket, NicheEntryRecord, OpId, RepoId,
    append_lineage_in_memory, distill_lineage_markdown, select_complementary_donor,
    validate_niche_entry,
};

fn clean_env() -> HardwareEnvelopeStamp {
    HardwareEnvelopeStamp {
        ac_online: true,
        battery_coast_commanded: false,
        battery_discharge_mw: 0,
        gpu_throttle_duty_ppm: 0,
        ddr4_streamer_count: 1,
        cpu_temp_mc: 50_000,
        gpu_temp_mc: 48_000,
        cpu_rapl_uj: 120_000,
        gpu_trapezoid_uj: 180_000,
    }
}

#[test]
fn splice_and_program_registers_enforce_parents_and_clean_envelope() {
    let mut chain = Vec::new();
    let d1 = BlobDigest([1u8; 32]);
    let d2 = BlobDigest([2u8; 32]);
    let d3 = BlobDigest([3u8; 32]);
    let env_json = String::from(
        r#"{"delta_val_nll":-0.05,"hardware_envelope":{"ac_online":true,"battery_coast_commanded":false,"battery_discharge_mw":0,"cpu_rapl_uj":120000,"cpu_temp_mc":50000,"ddr4_streamer_count":1,"gpu_temp_mc":48000,"gpu_throttle_duty_ppm":0,"gpu_trapezoid_uj":180000}}"#,
    );

    let mk =
        |id: &str, op: LineageOpKind, parents: Vec<BlobDigest>, deltas: String| LineageEdgeDraft {
            edge_id: id.into(),
            parent_digests: parents,
            child_digest: d3,
            change_id: ChangeId::parse("kmpqrstuvwxyz").unwrap(),
            commit_id: CommitId::parse("0123456789abcdef0123456789abcdef01234567").unwrap(),
            op_id: OpId::parse("fedcba9876543210fedcba9876543210").unwrap(),
            op_kind: op,
            hypothesis_id: "conj_splice_test".into(),
            paired_deltas_json: deltas,
            verdict: LineageVerdict::Promoted,
            o11y_custody_uri: "fabrico11y://canonical/900".into(),
            residual: "none".into(),
            recorded_at_ms: 1_000,
        };

    assert!(
        append_lineage_in_memory(
            &mut chain,
            mk("s1", LineageOpKind::Splice, vec![d1], env_json.clone())
        )
        .is_err()
    );
    assert!(
        append_lineage_in_memory(
            &mut chain,
            mk("s2", LineageOpKind::Splice, vec![d1, d1], env_json.clone())
        )
        .is_err()
    );
    assert!(
        append_lineage_in_memory(
            &mut chain,
            mk(
                "s3",
                LineageOpKind::Splice,
                vec![d1, d2],
                r#"{"delta":0}"#.into()
            )
        )
        .is_err()
    );
    assert!(
        append_lineage_in_memory(
            &mut chain,
            mk(
                "s4",
                LineageOpKind::ProgramRegisters,
                vec![d1],
                r#"{"delta":0}"#.into()
            )
        )
        .is_err()
    );
    assert!(
        append_lineage_in_memory(
            &mut chain,
            mk("s5", LineageOpKind::Splice, vec![d1, d2], env_json.clone())
        )
        .is_ok()
    );
    assert!(
        append_lineage_in_memory(
            &mut chain,
            mk("s6", LineageOpKind::ProgramRegisters, vec![d3], env_json)
        )
        .is_ok()
    );

    let repo = RepoId::parse("moirai").unwrap();
    let md = distill_lineage_markdown(&repo, DistillFormat::Tldr, &[], &[], &chain);
    assert!(md.starts_with("# moirai Lineage Overview"));
}

#[test]
fn niche_archive_rejects_tainted_and_picks_strongest_complementary_donor() {
    let split = BlobDigest([0xAA; 32]);
    let mk =
        |tag: u8, niche: NicheBucket, score: i64, env: HardwareEnvelopeStamp| NicheEntryRecord {
            artifact_digest: BlobDigest([tag; 32]),
            master_seed_digest: BlobDigest([tag; 32]),
            niche,
            score_micro: score,
            eval_split_digest: split,
            o11y_custody_uri: "fabrico11y://canonical/901".into(),
            hardware_envelope: env,
            recorded_at_ms: 2_000,
        };

    let tainted_env = HardwareEnvelopeStamp {
        gpu_throttle_duty_ppm: 500,
        ..clean_env()
    };
    let e_host = mk(1, NicheBucket::SyntaxBlimp, 585_900, clean_env());
    let e_donor = mk(2, NicheBucket::SyntaxBlimp, 601_600, clean_env());
    let e_tainted = mk(3, NicheBucket::SyntaxBlimp, 999_999, tainted_env);
    let e_other = mk(4, NicheBucket::CanonicalRelation, 700_000, clean_env());

    assert!(validate_niche_entry(&e_donor).is_ok());
    assert!(validate_niche_entry(&e_tainted).is_err());

    let all = [e_host, e_donor.clone(), e_tainted, e_other];
    let picked =
        select_complementary_donor(&all, NicheBucket::SyntaxBlimp, Some(BlobDigest([1; 32])));
    assert_eq!(
        picked.map(|e| e.artifact_digest),
        Some(e_donor.artifact_digest)
    );
}
