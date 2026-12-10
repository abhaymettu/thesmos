#![forbid(unsafe_code)]

pub mod atif;
pub mod error;
pub mod ledger;
pub mod merkle;
pub mod witness;

pub use atif::{DivergenceChannel, ReplayVerification, validate_atif_trajectory, verify_atif_replay};
pub use error::AttestError;
pub use ledger::{AttestationLedger, LedgerVerificationReport, verify_event_chain, verify_ledger_file};
pub use merkle::{compute_merkle_root, compute_merkle_root_hex, merkle_leaf_hash, merkle_node_hash};
pub use witness::{WitnessKeypair, cosign_event_2of2, verify_2of2_witnesses};

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::{SystemTime, UNIX_EPOCH};

    use thesmos_contracts::{
        ATIF_SPEC_VERSION, AtifStepV1, AttestationKindV1, SCHEMA_TRAJECTORY_ATIF_V1,
        SensitivityZone, TrajectoryAtifV1, blake3_hex,
    };

    use super::*;

    fn temp_ledger_path(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        std::env::temp_dir().join(format!("thesmos-attest-{tag}-{nanos}.jsonl"))
    }

    #[test]
    fn valid_hash_chain_and_2of2_witness_cosigning() {
        let path = temp_ledger_path("valid");
        let w1 = WitnessKeypair::from_seed("witness-alpha", [1u8; 32]);
        let w2 = WitnessKeypair::from_seed("witness-beta", [2u8; 32]);
        let trusted: BTreeSet<String> = [w1.pubkey_hex(), w2.pubkey_hex()].into_iter().collect();

        let mut ledger = AttestationLedger::open_or_create(&path).expect("open");
        ledger
            .append_event(
                AttestationKindV1::PolicyDecision,
                "claim-pol-1",
                blake3_hex(b"rcpt-1"),
                1,
                100,
            )
            .expect("append decision");
        ledger
            .append_cosigned_commit(
                AttestationKindV1::CommitBoundary,
                "claim-commit-1",
                blake3_hex(b"commit-1"),
                12,
                101,
                (&w1, &w2),
            )
            .expect("append commit");

        let report = verify_ledger_file(&path, Some(&trusted)).expect("verify");
        assert!(report.valid);
        assert_eq!(report.event_count, 2);
        assert_eq!(report.commit_boundaries_verified, 1);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn negative_tampered_chain_and_forged_witness_rejected() {
        let path = temp_ledger_path("tamper");
        let w1 = WitnessKeypair::from_seed("witness-alpha", [3u8; 32]);
        let w2 = WitnessKeypair::from_seed("witness-beta", [4u8; 32]);
        let trusted: BTreeSet<String> = [w1.pubkey_hex(), w2.pubkey_hex()].into_iter().collect();

        let mut ledger = AttestationLedger::open_or_create(&path).expect("open");
        ledger
            .append_event(
                AttestationKindV1::PolicyDecision,
                "claim-1",
                blake3_hex(b"p1"),
                1,
                100,
            )
            .expect("e1");
        let commit = ledger
            .append_cosigned_commit(
                AttestationKindV1::CommitBoundary,
                "claim-2",
                blake3_hex(b"p2"),
                5,
                101,
                (&w1, &w2),
            )
            .expect("e2");

        // 1. Forge signature on witness 2
        let mut forged = commit.clone();
        forged.witness_signatures[1].signature_hex = "00".repeat(64);
        forged.event_hash_blake3 = forged.compute_hash_hex();
        let events_forged = vec![ledger.events()[0].clone(), forged];
        assert!(matches!(
            verify_event_chain(&events_forged, Some(&trusted)),
            Err(AttestError::InvalidSignature(_))
        ));

        // 2a. Tamper payload digest in event 1 -> caught immediately at seq 1 via Merkle root mismatch
        let mut tampered_e1 = ledger.events()[0].clone();
        tampered_e1.payload_digest_blake3 = blake3_hex(b"evil");
        tampered_e1.event_hash_blake3 = tampered_e1.compute_hash_hex();
        let events_tampered_merkle = vec![tampered_e1.clone(), commit.clone()];
        assert!(matches!(
            verify_event_chain(&events_tampered_merkle, Some(&trusted)),
            Err(AttestError::LedgerTampered { seq: 1, .. })
        ));

        // 2b. Even if attacker recomputes seq 1's Merkle root, seq 2 catches prev_hash discontinuity
        let mut leaf_buf = Vec::new();
        leaf_buf.extend_from_slice(&1u64.to_le_bytes());
        leaf_buf.push(tampered_e1.event_kind as u8);
        leaf_buf.extend_from_slice(tampered_e1.claim_id.as_bytes());
        leaf_buf.push(0xff);
        leaf_buf.extend_from_slice(tampered_e1.payload_digest_blake3.as_bytes());
        tampered_e1.merkle_root_blake3 = compute_merkle_root_hex(&[merkle_leaf_hash(&leaf_buf)]);
        tampered_e1.event_hash_blake3 = tampered_e1.compute_hash_hex();
        let events_tampered_chain = vec![tampered_e1, commit];
        assert!(matches!(
            verify_event_chain(&events_tampered_chain, Some(&trusted)),
            Err(AttestError::LedgerTampered { seq: 2, .. })
        ));

        // 3. Duplicate witness reuse (1-of-2) rejected
        let rogue = WitnessKeypair::from_seed("witness-rogue", [9u8; 32]);
        assert!(matches!(
            ledger.append_cosigned_commit(
                AttestationKindV1::CommitBoundary,
                "claim-dup",
                blake3_hex(b"dup"),
                1,
                102,
                (&w1, &w1),
            ),
            Err(AttestError::InsufficientWitnesses { .. })
        ));

        // 4. Untrusted witness key rejected
        let mut untrusted_ev = ledger
            .append_cosigned_commit(
                AttestationKindV1::CommitBoundary,
                "claim-rogue",
                blake3_hex(b"r"),
                1,
                103,
                (&w1, &rogue),
            )
            .expect("appended");
        untrusted_ev.event_hash_blake3 = untrusted_ev.compute_hash_hex();
        assert!(matches!(
            verify_event_chain(ledger.events(), Some(&trusted)),
            Err(AttestError::UntrustedWitness(_))
        ));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn atif_v17_deterministic_replay_and_divergence_detection() {
        let make_traj = |cow2: &str| {
            let mut t = TrajectoryAtifV1 {
                schema_version: SCHEMA_TRAJECTORY_ATIF_V1.to_string(),
                atif_version: ATIF_SPEC_VERSION.to_string(),
                trajectory_id: "traj-replay".to_string(),
                prompt_template_blake3: blake3_hex(b"tmpl-v1"),
                writer_records: vec![
                    "message_edits".to_string(),
                    "raw_message".to_string(),
                    "prompt_template_blake3".to_string(),
                    "policy_decision_digest".to_string(),
                    "quiescent_cow_root".to_string(),
                ],
                max_sensitivity: SensitivityZone::ZoneB,
                outcome_grounded_durable: true,
                logbook_index_bytes: 1024,
                steps: vec![
                    AtifStepV1 {
                        step_id: 1,
                        actor: "agent".to_string(),
                        raw_message: "run cargo test".to_string(),
                        message_edits: vec![],
                        policy_decision_digest: blake3_hex(b"dec1"),
                        quiescent_cow_root_blake3: blake3_hex(b"cow1"),
                        sensitivity: SensitivityZone::ZoneA,
                        redacted: false,
                        timestamp_unix: 100,
                    },
                    AtifStepV1 {
                        step_id: 2,
                        actor: "tool".to_string(),
                        raw_message: "ok".to_string(),
                        message_edits: vec![],
                        policy_decision_digest: blake3_hex(b"dec2"),
                        quiescent_cow_root_blake3: blake3_hex(cow2.as_bytes()),
                        sensitivity: SensitivityZone::ZoneB,
                        redacted: false,
                        timestamp_unix: 101,
                    },
                ],
                final_cow_root_blake3: blake3_hex(cow2.as_bytes()),
                trajectory_digest_blake3: String::new(),
            };
            t.trajectory_digest_blake3 = t.compute_digest_hex();
            t
        };

        let a = make_traj("cow2-good");
        let b = make_traj("cow2-good");
        let c = make_traj("cow2-drifted");

        let ok = verify_atif_replay(&a, &b).expect("replay ok");
        assert!(ok.deterministic_match);
        assert_eq!(ok.steps_replayed, 2);

        let drifted = verify_atif_replay(&a, &c).expect("replay drift");
        assert!(!drifted.deterministic_match);
        assert_eq!(drifted.divergence_step, Some(2));
        assert_eq!(
            drifted.divergence_channel,
            Some(DivergenceChannel::QuiescentCowRoot)
        );
    }
}
