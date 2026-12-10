#![forbid(unsafe_code)]

pub mod atif;
pub mod error;
pub mod ledger;
pub mod merkle;
pub mod witness;

pub use atif::{DivergenceChannel, ReplayVerification, validate_atif_trajectory, verify_atif_replay};
pub use error::AttestError;
pub use ledger::{
    AttestationLedger, LedgerVerificationReport, verify_event_chain, verify_ledger_file,
    verify_ledger_in_root,
};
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

    fn make_private_dir(path: &std::path::Path) {
        std::fs::create_dir_all(path).expect("mkdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
    }

    fn temp_ledger_path(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("thesmos-attest-{tag}-{nanos}"));
        make_private_dir(&dir);
        dir.join("ledger.jsonl")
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
    fn fixlist_r4_mixed_case_hex_duplicate_witness_rejected() {
        let path = temp_ledger_path("r4-hexcase");
        let w1 = WitnessKeypair::from_seed("w1", [31u8; 32]);
        let w2 = WitnessKeypair::from_seed("w2", [32u8; 32]);
        let trusted: BTreeSet<String> = [w1.pubkey_hex(), w2.pubkey_hex()].into_iter().collect();

        let mut ledger = AttestationLedger::open_or_create(&path).expect("open");
        let mut ev = ledger
            .append_cosigned_commit(
                AttestationKindV1::CommitBoundary,
                "c-r4",
                blake3_hex(b"r4"),
                1,
                100,
                (&w1, &w2),
            )
            .expect("append");
        // Replace witness 2 with witness 1's signature using UPPERCASE hex pubkey
        let mut dup_upper = ev.witness_signatures[0].clone();
        dup_upper.witness_id = "w1-upper".to_string();
        dup_upper.pubkey_hex = dup_upper.pubkey_hex.to_uppercase();
        ev.witness_signatures[1] = dup_upper;
        ev.event_hash_blake3 = ev.compute_hash_hex();

        assert!(matches!(
            verify_2of2_witnesses(&ev, Some(&trusted)),
            Err(AttestError::InsufficientWitnesses { found: 1, .. })
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("lock"));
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

    #[test]
    fn red_s5_commit_boundary_without_trust_root_fails_closed() {
        let path_commit = temp_ledger_path("s5-commit");
        let attacker_a = WitnessKeypair::from_seed("attacker-a", [31u8; 32]);
        let attacker_b = WitnessKeypair::from_seed("attacker-b", [32u8; 32]);

        let mut ledger = AttestationLedger::open_or_create(&path_commit).expect("open");
        ledger
            .append_cosigned_commit(
                AttestationKindV1::CommitBoundary,
                "claim-commit",
                blake3_hex(b"payload"),
                1,
                100,
                (&attacker_a, &attacker_b),
            )
            .expect("append");

        let res_none = verify_event_chain(ledger.events(), None);
        assert!(
            matches!(res_none, Err(AttestError::TrustRootRequired { seq: 1 })),
            "verify_event_chain with None trust root MUST fail closed with TrustRootRequired, got {res_none:?}"
        );
        let file_none = verify_ledger_file(&path_commit, None);
        assert!(
            matches!(file_none, Err(AttestError::TrustRootRequired { seq: 1 })),
            "verify_ledger_file with None trust root MUST fail closed with TrustRootRequired, got {file_none:?}"
        );

        let one_key: BTreeSet<String> = [attacker_a.pubkey_hex()].into_iter().collect();
        let res_one = verify_event_chain(ledger.events(), Some(&one_key));
        assert!(
            matches!(res_one, Err(AttestError::TrustRootRequired { seq: 1 })),
            "verify_event_chain with < 2 trusted keys MUST fail closed with TrustRootRequired, got {res_one:?}"
        );

        // Reopening a ledger containing CommitBoundary without trusted witnesses also fails closed
        let reopen_none = AttestationLedger::open_or_create(&path_commit);
        assert!(matches!(
            reopen_none,
            Err(AttestError::TrustRootRequired { seq: 1 })
        ));
        let trusted_both: BTreeSet<String> = [attacker_a.pubkey_hex(), attacker_b.pubkey_hex()]
            .into_iter()
            .collect();
        let reopened = AttestationLedger::open_or_create_with_trusted_witnesses(
            &path_commit,
            Some(&trusted_both),
        )
        .expect("reopen with trusted witnesses");
        assert_eq!(reopened.events().len(), 1);

        let _ = std::fs::remove_file(&path_commit);

        // AtifSeal also fails closed without trusted witnesses
        let path_seal = temp_ledger_path("s5-atif-seal");
        let mut seal_ledger = AttestationLedger::open_or_create(&path_seal).expect("open seal");
        seal_ledger
            .append_cosigned_commit(
                AttestationKindV1::AtifSeal,
                "claim-atif-seal",
                blake3_hex(b"traj-digest"),
                1,
                101,
                (&attacker_a, &attacker_b),
            )
            .expect("append seal");
        assert!(matches!(
            verify_event_chain(seal_ledger.events(), None),
            Err(AttestError::TrustRootRequired { seq: 1 })
        ));
        let _ = std::fs::remove_file(&path_seal);

        // Local-only ledger (no CommitBoundary/AtifSeal) must still verify with None
        let path_local = temp_ledger_path("s5-local");
        let mut local_ledger = AttestationLedger::open_or_create(&path_local).expect("open local");
        local_ledger
            .append_event(
                AttestationKindV1::PolicyDecision,
                "claim-local",
                blake3_hex(b"local"),
                1,
                100,
            )
            .expect("append local");
        let local_report = verify_ledger_file(&path_local, None).expect("local ledger ok");
        assert!(local_report.valid);
        let _ = std::fs::remove_file(&path_local);
    }

    #[test]
    fn red_s6_empty_and_non_durable_atif_rejected_by_validator_and_replay() {
        let mut empty = TrajectoryAtifV1 {
            schema_version: SCHEMA_TRAJECTORY_ATIF_V1.to_string(),
            atif_version: ATIF_SPEC_VERSION.to_string(),
            trajectory_id: "traj-empty-attest".to_string(),
            prompt_template_blake3: blake3_hex(b"tmpl"),
            writer_records: vec![],
            max_sensitivity: SensitivityZone::ZoneA,
            outcome_grounded_durable: true,
            logbook_index_bytes: 128,
            steps: vec![],
            final_cow_root_blake3: blake3_hex(b"root"),
            trajectory_digest_blake3: String::new(),
        };
        empty.trajectory_digest_blake3 = empty.compute_digest_hex();

        assert!(
            validate_atif_trajectory(&empty).is_err(),
            "validate_atif_trajectory MUST reject empty steps"
        );
        assert!(
            verify_atif_replay(&empty, &empty).is_err(),
            "verify_atif_replay MUST reject empty steps"
        );

        let mut non_durable = TrajectoryAtifV1 {
            schema_version: SCHEMA_TRAJECTORY_ATIF_V1.to_string(),
            atif_version: ATIF_SPEC_VERSION.to_string(),
            trajectory_id: "traj-non-durable-attest".to_string(),
            prompt_template_blake3: blake3_hex(b"tmpl"),
            writer_records: vec![],
            max_sensitivity: SensitivityZone::ZoneA,
            outcome_grounded_durable: false,
            logbook_index_bytes: 128,
            steps: vec![AtifStepV1 {
                step_id: 1,
                actor: "agent".to_string(),
                raw_message: "ok".to_string(),
                message_edits: vec![],
                policy_decision_digest: blake3_hex(b"dec"),
                quiescent_cow_root_blake3: blake3_hex(b"cow"),
                sensitivity: SensitivityZone::ZoneA,
                redacted: false,
                timestamp_unix: 100,
            }],
            final_cow_root_blake3: blake3_hex(b"cow"),
            trajectory_digest_blake3: String::new(),
        };
        non_durable.trajectory_digest_blake3 = non_durable.compute_digest_hex();
        assert!(
            validate_atif_trajectory(&non_durable).is_err(),
            "validate_atif_trajectory MUST reject outcome_grounded_durable=false"
        );
        assert!(
            verify_atif_replay(&non_durable, &non_durable).is_err(),
            "verify_atif_replay MUST reject outcome_grounded_durable=false"
        );
    }

    #[test]
    fn devin_b2_concurrent_attestation_ledger_writers_stay_hash_and_merkle_valid() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let path = temp_ledger_path("concurrent-storm");
        let w1 = Arc::new(WitnessKeypair::from_seed("w1", [61u8; 32]));
        let w2 = Arc::new(WitnessKeypair::from_seed("w2", [62u8; 32]));
        let trusted: BTreeSet<String> = [w1.pubkey_hex(), w2.pubkey_hex()].into_iter().collect();

        let workers = 24usize;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);
        for idx in 0..workers {
            let p = path.clone();
            let bar = Arc::clone(&barrier);
            let k1 = Arc::clone(&w1);
            let k2 = Arc::clone(&w2);
            handles.push(thread::spawn(move || {
                let mut ledger = AttestationLedger::open_or_create(&p).expect("open");
                bar.wait();
                if idx % 4 == 0 {
                    ledger
                        .append_cosigned_commit(
                            AttestationKindV1::CommitBoundary,
                            format!("commit-{idx}"),
                            blake3_hex(format!("p-{idx}").as_bytes()),
                            1,
                            100 + idx as u64,
                            (&k1, &k2),
                        )
                        .expect("append cosigned commit");
                } else {
                    ledger
                        .append_event(
                            AttestationKindV1::PolicyDecision,
                            format!("claim-{idx}"),
                            blake3_hex(format!("p-{idx}").as_bytes()),
                            1,
                            100 + idx as u64,
                        )
                        .expect("append event");
                }
            }));
        }
        for h in handles {
            h.join().expect("join writer");
        }

        let report = verify_ledger_file(&path, Some(&trusted)).expect("ledger intact");
        assert!(report.valid);
        assert_eq!(report.event_count, workers);
        assert_eq!(report.commit_boundaries_verified, workers / 4);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    #[cfg(unix)]
    #[test]
    fn devin_r2_n1_attestation_ledger_lock_symlink_flip_and_symlink_state_rejected() {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::sync::{Arc, Barrier};
        use std::thread;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("thesmos-attest-r2-n1-{nanos}"));
        make_private_dir(&dir);
        let path = dir.join("ledger.jsonl");
        let lock_path = dir.join("ledger.jsonl.lock");
        let flip_tmp = dir.join("ledger.jsonl.lock.flip-tmp");
        let target_a = dir.join("lock-a");
        let target_b = dir.join("lock-b");
        std::fs::write(&target_a, b"").expect("target a");
        std::fs::write(&target_b, b"").expect("target b");
        symlink(&target_a, &lock_path).expect("initial lock symlink");

        let stop = Arc::new(AtomicBool::new(false));
        let flips = Arc::new(AtomicU64::new(0));
        let stop_c = Arc::clone(&stop);
        let flips_c = Arc::clone(&flips);
        let ta_c = target_a.clone();
        let tb_c = target_b.clone();
        let lp_c = lock_path.clone();
        let ft_c = flip_tmp.clone();
        let flipper = thread::spawn(move || {
            let mut toggle = false;
            while !stop_c.load(Ordering::Relaxed) || flips_c.load(Ordering::Relaxed) < 500 {
                let target = if toggle { &tb_c } else { &ta_c };
                let _ = std::fs::remove_file(&ft_c);
                if symlink(target, &ft_c).is_ok() && std::fs::rename(&ft_c, &lp_c).is_ok() {
                    flips_c.fetch_add(1, Ordering::Relaxed);
                    toggle = !toggle;
                }
            }
        });

        let workers = 24usize;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);
        for idx in 0..workers {
            let p = path.clone();
            let bar = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let mut ledger = AttestationLedger::open_or_create(&p).expect("open ledger");
                bar.wait();
                ledger
                    .append_event(
                        AttestationKindV1::PolicyDecision,
                        format!("n1-claim-{idx}"),
                        blake3_hex(format!("payload-{idx}").as_bytes()),
                        1,
                        200 + idx as u64,
                    )
                    .expect("append event")
                    .seq
            }));
        }
        let mut seqs: Vec<u64> = handles
            .into_iter()
            .map(|h| h.join().expect("join writer"))
            .collect();
        stop.store(true, Ordering::Relaxed);
        flipper.join().expect("join flipper");

        seqs.sort_unstable();
        assert_eq!(seqs, (1..=workers as u64).collect::<Vec<_>>());
        assert!(flips.load(Ordering::Relaxed) >= 500);
        let report = verify_ledger_file(&path, None).expect("verify ledger");
        assert!(report.valid);
        assert_eq!(report.event_count, workers);

        // Symlinked ledger path must fail closed on both open and verify without touching target.
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "VICTIM_LEDGER_SENTINEL").expect("write victim");
        let sym_ledger = dir.join("sym-ledger.jsonl");
        symlink(&victim, &sym_ledger).expect("symlink ledger");
        assert!(matches!(
            AttestationLedger::open_or_create(&sym_ledger),
            Err(AttestError::Io(_))
        ));
        assert!(matches!(
            verify_ledger_file(&sym_ledger, None),
            Err(AttestError::Io(_))
        ));
        assert_eq!(
            std::fs::read_to_string(&victim).expect("read victim"),
            "VICTIM_LEDGER_SENTINEL"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn devin_r3_1_and_r3_4_attest_ledger_pinned_root_and_hardlink_rejected() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let base = std::env::temp_dir().join(format!("thesmos-attest-r3-{nanos}"));
        make_private_dir(&base);
        let state = base.join("state");
        let shadow = base.join("shadow");
        let swap_tmp = base.join("swap-tmp");
        make_private_dir(&state);
        make_private_dir(&shadow);

        // R3-1: Live AttestationLedger pinned to StateRoot must NOT fork seq-1 on parent-dir swap.
        let mut ledger =
            AttestationLedger::open_or_create(state.join("ledger.atif")).expect("open ledger");
        let ev1 = ledger
            .append_event(
                AttestationKindV1::PolicyDecision,
                "claim-one",
                blake3_hex(b"one"),
                1,
                100,
            )
            .expect("ev1");
        assert_eq!(ev1.seq, 1);

        std::fs::rename(&state, &swap_tmp).expect("mv state");
        std::fs::rename(&shadow, &state).expect("mv shadow");
        std::fs::rename(&swap_tmp, &shadow).expect("mv old state");

        let ev2 = ledger
            .append_event(
                AttestationKindV1::PolicyDecision,
                "claim-two",
                blake3_hex(b"two"),
                1,
                101,
            )
            .expect("ev2");
        assert_eq!(ev2.seq, 2, "R3-1: pinned ledger MUST advance to seq 2, never fork seq 1");
        assert!(!state.join("ledger.atif").exists(), "swapped-in shadow dir must remain untouched");
        let report = verify_ledger_file(shadow.join("ledger.atif"), None).expect("verify original");
        assert_eq!(report.event_count, 2);

        // R3-4: Hardlinked ledger file (st_nlink == 2) MUST fail closed without mutating victim.
        let victim = shadow.join("victim-hardlink.atif");
        std::fs::hard_link(shadow.join("ledger.atif"), &victim).expect("hardlink");
        let before = std::fs::read(&victim).expect("read before");
        assert!(AttestationLedger::open_or_create(shadow.join("ledger.atif")).is_err());
        assert!(verify_ledger_file(shadow.join("ledger.atif"), None).is_err());
        assert!(
            ledger
                .append_event(
                    AttestationKindV1::PolicyDecision,
                    "claim-hardlink",
                    blake3_hex(b"hl"),
                    1,
                    102,
                )
                .is_err()
        );
        assert_eq!(std::fs::read(&victim).expect("read after"), before);

        let _ = std::fs::remove_dir_all(&base);
    }
}
