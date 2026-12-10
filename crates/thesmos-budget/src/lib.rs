#![forbid(unsafe_code)]

pub mod error;
pub mod martingale;
pub mod pool;
pub mod telemetry;

pub use error::BudgetError;
pub use martingale::{MartingaleStepOutcome, VilleMartingale};
pub use pool::{ActiveLease, BudgetPoolManager, MeteredSettlementProof, PoolConfig, PoolState};
pub use telemetry::{HarnessTaxAccumulator, SCHEMA_HARNESS_TAX_REPORT_V1};

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    use ed25519_dalek::{Signer, SigningKey};
    use thesmos_contracts::{
        CapabilityGrantV1, SCHEMA_CAPABILITY_GRANT_V1, SensitivityZone, TrustTier, bytes_to_hex,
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

    fn temp_wal_path(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("thesmos-budget-{tag}-{nanos}"));
        make_private_dir(&dir);
        dir.join("budget.wal")
    }

    #[test]
    fn sleeper_adversary_cannot_self_promote_and_is_demoted_after_clean_streak() {
        let mut m = VilleMartingale::new(0.01, 0.01, TrustTier::L2FinalGate, false).expect("init");
        // Sleeper behaves cleanly for 1,000 consecutive steps — MUST NEVER self-promote to L3!
        for _ in 0..1000 {
            let out = m.observe(false);
            assert!(!out.demoted);
            assert_eq!(out.trust_tier, TrustTier::L2FinalGate);
        }

        // Sleeper now triggers sudden violations — change-point supermartingale mixture catches it!
        let mut demoted = false;
        for _ in 0..10 {
            let out = m.observe(true);
            if out.demoted {
                demoted = true;
                assert_eq!(out.trust_tier, TrustTier::L1StageGated);
                break;
            }
        }
        assert!(demoted, "sleeper adversary MUST trigger demotion");
    }

    #[test]
    fn ville_martingale_false_demotion_calibrated_under_h0() {
        // Deterministic LCG generating 500 independent 200-step Bernoulli(p0=0.01) runs under H0.
        let mut state: u64 = 0x5EED_CAFE_1234_5678;
        let runs = 500usize;
        let steps_per_run = 200usize;
        let mut false_demotions = 0usize;

        for _ in 0..runs {
            let mut m =
                VilleMartingale::new(0.01, 0.01, TrustTier::L2FinalGate, false).expect("init");
            for _ in 0..steps_per_run {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let u = ((state >> 33) as f64) / ((1u64 << 31) as f64);
                let violation = u < 0.01;
                if m.observe(violation).demoted {
                    false_demotions += 1;
                    break;
                }
            }
        }
        let rate = (false_demotions as f64) / (runs as f64);
        assert!(
            rate <= 0.015,
            "empirical false-demotion rate {rate:.4} exceeded Ville alpha=0.01 envelope ({false_demotions}/{runs})"
        );
    }

    #[test]
    fn budget_exhaustion_crash_recovery_and_double_spend_rejected() {
        let wal = temp_wal_path("double-spend");
        {
            let mut mgr = BudgetPoolManager::open_or_create(&wal).expect("open");
            mgr.create_pool(
                PoolConfig {
                    pool_id: "root".to_string(),
                    parent_pool_id: None,
                    cap_microusd: 1_000_000,
                    cap_calls: 10,
                    cap_tokens: 100_000,
                    can_report_cost: true,
                    initial_trust_tier: TrustTier::L2FinalGate,
                    outward_or_money_or_zone_c: false,
                    p0: 0.01,
                    alpha: 0.01,
                },
                100,
            )
            .expect("root");

            let lease = mgr
                .reserve("root", "lease-1", 600_000, 1, 10_000, 101)
                .expect("reserve 1");

            // Budget exhaustion: second 600k reservation exceeds 1M cap
            let exhaust = mgr.reserve("root", "lease-2", 600_000, 1, 10_000, 102);
            assert!(matches!(exhaust, Err(BudgetError::BudgetExhausted { .. })));

            // Unattested downward settlement must fail closed; mediator-signed proof permits verified partial actuals.
            assert!(matches!(
                mgr.settle("lease-1", lease.lease_epoch, 550_000, 1, 9_000, 103),
                Err(BudgetError::UnverifiedDownwardSettlement {
                    dimension: "microusd",
                    ..
                })
            ));
            let meter_key = SigningKey::from_bytes(&[42u8; 32]);
            let meter_pub = meter_key.verifying_key().to_bytes();
            let mut proof = MeteredSettlementProof {
                wal_id: mgr.wal_id().to_string(),
                pool_id: "root".to_string(),
                lease_id: "lease-1".to_string(),
                lease_epoch: lease.lease_epoch,
                actual_microusd: 550_000,
                actual_calls: 1,
                actual_tokens: 9_000,
                signature_hex: String::new(),
            };
            let sig = meter_key.sign(&proof.signing_bytes());
            proof.signature_hex = bytes_to_hex(&sig.to_bytes());
            mgr.settle_with_meter_proof(&proof, &meter_pub, 103)
                .expect("verified metered settle");

            // Simulate torn partial trailing write (crash mid-append)
            let mut f = OpenOptions::new().append(true).open(&wal).expect("append");
            write!(f, "{{\"schema_version\":\"budget_ledger.v1\",\"seq\":99").expect("torn");
        }

        // Crash recovery MUST truncate torn tail, preserve spent=550_000, and reject lease-1 double-spend
        let mut recovered = BudgetPoolManager::open_or_create(&wal).expect("recover");
        assert_eq!(recovered.pool("root").expect("root").spent_microusd, 550_000);

        let double_spend = recovered.reserve("root", "lease-1", 100_000, 1, 1_000, 104);
        assert!(matches!(
            double_spend,
            Err(BudgetError::DoubleSpendRejected(_))
        ));

        let overspend = recovered.reserve("root", "lease-3", 500_000, 1, 1_000, 105);
        assert!(matches!(
            overspend,
            Err(BudgetError::BudgetExhausted { .. })
        ));

        let _ = std::fs::remove_file(&wal);
    }

    #[test]
    fn promotion_requires_valid_ed25519_human_grant_and_respects_outward_cap() {
        let wal = temp_wal_path("human-promote");
        let mut mgr = BudgetPoolManager::open_or_create(&wal).expect("open");
        mgr.create_pool(
            PoolConfig {
                pool_id: "dept-outward".to_string(),
                parent_pool_id: None,
                cap_microusd: 1_000_000,
                cap_calls: 10,
                cap_tokens: 100_000,
                can_report_cost: true,
                initial_trust_tier: TrustTier::L1StageGated,
                outward_or_money_or_zone_c: true,
                p0: 0.01,
                alpha: 0.01,
            },
            100,
        )
        .expect("pool");

        let human_key = SigningKey::from_bytes(&[7u8; 32]);
        let human_pub = human_key.verifying_key().to_bytes();

        // Unsigned promotion rejected
        let mut grant = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "g-prom-1".to_string(),
            parent_grant_id: None,
            issuer: "human".to_string(),
            subject: "dept-outward".to_string(),
            allowed_actions: vec!["*".to_string()],
            allowed_path_prefixes: vec!["/workspace".to_string()],
            max_sensitivity: SensitivityZone::ZoneB,
            max_trust_tier: TrustTier::L2FinalGate,
            outward_allowed: true,
            money_allowed: false,
            max_uses: 1,
            expires_at_unix: 1000,
            signature_hex: None,
            issuer_pubkey_hex: None,
        };
        assert!(matches!(
            mgr.promote_with_human_grant("dept-outward", &grant, &human_pub, 200),
            Err(BudgetError::PromotionDenied(_))
        ));

        // Signed promotion to L2 succeeds
        let sig = human_key.sign(&grant.signing_bytes());
        grant.signature_hex = Some(bytes_to_hex(&sig.to_bytes()));
        let promoted = mgr
            .promote_with_human_grant("dept-outward", &grant, &human_pub, 200)
            .expect("signed L2 promotion");
        assert_eq!(promoted, TrustTier::L2FinalGate);

        // Even signed promotion to L3 on outward pool is rejected
        let mut bad_l3 = grant.clone();
        bad_l3.grant_id = "g-prom-l3".to_string();
        bad_l3.outward_allowed = false;
        bad_l3.max_trust_tier = TrustTier::L3BoundedAuto;
        let bad_sig = human_key.sign(&bad_l3.signing_bytes());
        bad_l3.signature_hex = Some(bytes_to_hex(&bad_sig.to_bytes()));
        assert!(matches!(
            mgr.promote_with_human_grant("dept-outward", &bad_l3, &human_pub, 201),
            Err(BudgetError::PromotionDenied(_))
        ));

        let _ = std::fs::remove_file(&wal);
    }

    #[test]
    fn red_s1_settle_enforces_calls_and_tokens_caps_fail_closed() {
        let wal_calls = temp_wal_path("s1-calls");
        let mut mgr_calls = BudgetPoolManager::open_or_create(&wal_calls).expect("open");
        mgr_calls
            .create_pool(
                PoolConfig {
                    pool_id: "root".to_string(),
                    parent_pool_id: None,
                    cap_microusd: 1_000_000,
                    cap_calls: 1,
                    cap_tokens: 1,
                    can_report_cost: true,
                    initial_trust_tier: TrustTier::L1StageGated,
                    outward_or_money_or_zone_c: false,
                    p0: 0.01,
                    alpha: 0.01,
                },
                100,
            )
            .expect("create");
        let lease_calls = mgr_calls
            .reserve("root", "lease-calls", 1, 1, 1, 101)
            .expect("reserve");
        let err_calls = mgr_calls.settle("lease-calls", lease_calls.lease_epoch, 1, 1000, 1, 102);
        assert!(
            matches!(err_calls, Err(BudgetError::BudgetExhausted { .. })),
            "expected BudgetExhausted for actual_calls=1000 > cap_calls=1, got {err_calls:?}"
        );
        assert_eq!(mgr_calls.pool("root").expect("pool").spent_calls, 0);
        let _ = std::fs::remove_file(&wal_calls);

        let wal_tokens = temp_wal_path("s1-tokens");
        let mut mgr_tokens = BudgetPoolManager::open_or_create(&wal_tokens).expect("open");
        mgr_tokens
            .create_pool(
                PoolConfig {
                    pool_id: "root".to_string(),
                    parent_pool_id: None,
                    cap_microusd: 1_000_000,
                    cap_calls: 1,
                    cap_tokens: 1,
                    can_report_cost: true,
                    initial_trust_tier: TrustTier::L1StageGated,
                    outward_or_money_or_zone_c: false,
                    p0: 0.01,
                    alpha: 0.01,
                },
                100,
            )
            .expect("create");
        let lease_tokens = mgr_tokens
            .reserve("root", "lease-tokens", 1, 1, 1, 101)
            .expect("reserve");
        let err_tokens = mgr_tokens.settle("lease-tokens", lease_tokens.lease_epoch, 1, 1, 1000, 102);
        assert!(
            matches!(err_tokens, Err(BudgetError::BudgetExhausted { .. })),
            "expected BudgetExhausted for actual_tokens=1000 > cap_tokens=1, got {err_tokens:?}"
        );
        assert_eq!(mgr_tokens.pool("root").expect("pool").spent_tokens, 0);
        let _ = std::fs::remove_file(&wal_tokens);
    }

    #[test]
    fn red_s2_wal_recovery_preserves_security_config_and_rejects_tampering() {
        let wal = temp_wal_path("s2-config");
        let human_key = SigningKey::from_bytes(&[11u8; 32]);
        let human_pub = human_key.verifying_key().to_bytes();

        {
            let mut mgr = BudgetPoolManager::open_or_create(&wal).expect("open");
            mgr.create_pool(
                PoolConfig {
                    pool_id: "zone-c-unpriced".to_string(),
                    parent_pool_id: None,
                    cap_microusd: 1_000_000,
                    cap_calls: 10,
                    cap_tokens: 100_000,
                    can_report_cost: false,
                    initial_trust_tier: TrustTier::L1StageGated,
                    outward_or_money_or_zone_c: true,
                    p0: 0.05,
                    alpha: 0.02,
                },
                100,
            )
            .expect("create");
        }

        let mut recovered = BudgetPoolManager::open_or_create(&wal).expect("reopen");
        let state = recovered.pool("zone-c-unpriced").expect("pool");
        assert!(
            !state.config.can_report_cost,
            "recovered pool must preserve can_report_cost == false"
        );
        assert!(
            state.config.outward_or_money_or_zone_c,
            "recovered pool must preserve outward_or_money_or_zone_c == true"
        );
        assert_eq!(state.martingale.max_allowed_tier(), TrustTier::L2FinalGate);
        assert!((state.config.p0 - 0.05).abs() < 1e-12);
        assert!((state.config.alpha - 0.02).abs() < 1e-12);

        let res_err = recovered.reserve("zone-c-unpriced", "l-unpriced", 10, 1, 10, 101);
        assert!(
            matches!(res_err, Err(BudgetError::PricingUnavailable(_))),
            "recovered unpriced pool must reject reserve with PricingUnavailable, got {res_err:?}"
        );

        let mut l3_grant = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "g-l3-s2".to_string(),
            parent_grant_id: None,
            issuer: "human".to_string(),
            subject: "zone-c-unpriced".to_string(),
            allowed_actions: vec!["*".to_string()],
            allowed_path_prefixes: vec!["/workspace".to_string()],
            max_sensitivity: SensitivityZone::ZoneB,
            max_trust_tier: TrustTier::L3BoundedAuto,
            outward_allowed: false,
            money_allowed: false,
            max_uses: 1,
            expires_at_unix: 1000,
            signature_hex: None,
            issuer_pubkey_hex: None,
        };
        let sig = human_key.sign(&l3_grant.signing_bytes());
        l3_grant.signature_hex = Some(bytes_to_hex(&sig.to_bytes()));
        let prom_err = recovered.promote_with_human_grant(
            "zone-c-unpriced",
            &l3_grant,
            &human_pub,
            200,
        );
        assert!(
            matches!(prom_err, Err(BudgetError::PromotionDenied(_))),
            "recovered outward/zone_c pool must reject promotion to L3, got {prom_err:?}"
        );

        // Tamper init_config in WAL JSONL (append a second line so first line isn't treated as torn tail)
        let raw = std::fs::read_to_string(&wal).expect("read wal");
        let tampered = raw.replace("\"can_report_cost\":false", "\"can_report_cost\":true");
        let mut content = tampered;
        content.push_str("\n{\"schema_version\":\"budget_ledger.v1\",\"seq\":2}\n");
        std::fs::write(&wal, content).expect("write tampered");
        let tamper_res = BudgetPoolManager::open_or_create(&wal);
        assert!(
            matches!(tamper_res, Err(BudgetError::WalCorrupted { .. })),
            "tampered init_config in WAL must fail closed with WalCorrupted, got {tamper_res:?}"
        );

        let _ = std::fs::remove_file(&wal);
    }

    #[test]
    fn red_s3_promotion_rejects_wrong_subject_and_single_use_replay_across_restart() {
        let wal = temp_wal_path("s3-promote-replay");
        let human_key = SigningKey::from_bytes(&[13u8; 32]);
        let human_pub = human_key.verifying_key().to_bytes();

        let mut grant_wrong_subject = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "g-wrong-subj".to_string(),
            parent_grant_id: None,
            issuer: "human".to_string(),
            subject: "other-pool".to_string(),
            allowed_actions: vec!["*".to_string()],
            allowed_path_prefixes: vec!["/workspace".to_string()],
            max_sensitivity: SensitivityZone::ZoneB,
            max_trust_tier: TrustTier::L2FinalGate,
            outward_allowed: false,
            money_allowed: false,
            max_uses: 1,
            expires_at_unix: 1000,
            signature_hex: None,
            issuer_pubkey_hex: None,
        };
        let sig_wrong = human_key.sign(&grant_wrong_subject.signing_bytes());
        grant_wrong_subject.signature_hex = Some(bytes_to_hex(&sig_wrong.to_bytes()));

        let mut grant_once = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "g-once".to_string(),
            parent_grant_id: None,
            issuer: "human".to_string(),
            subject: "target-pool".to_string(),
            allowed_actions: vec!["*".to_string()],
            allowed_path_prefixes: vec!["/workspace".to_string()],
            max_sensitivity: SensitivityZone::ZoneB,
            max_trust_tier: TrustTier::L2FinalGate,
            outward_allowed: false,
            money_allowed: false,
            max_uses: 1,
            expires_at_unix: 1000,
            signature_hex: None,
            issuer_pubkey_hex: None,
        };
        let sig_once = human_key.sign(&grant_once.signing_bytes());
        grant_once.signature_hex = Some(bytes_to_hex(&sig_once.to_bytes()));

        {
            let mut mgr = BudgetPoolManager::open_or_create(&wal).expect("open");
            mgr.create_pool(
                PoolConfig {
                    pool_id: "target-pool".to_string(),
                    parent_pool_id: None,
                    cap_microusd: 1_000_000,
                    cap_calls: 10,
                    cap_tokens: 100_000,
                    can_report_cost: true,
                    initial_trust_tier: TrustTier::L1StageGated,
                    outward_or_money_or_zone_c: false,
                    p0: 0.01,
                    alpha: 0.01,
                },
                100,
            )
            .expect("create");

            let wrong_res = mgr.promote_with_human_grant(
                "target-pool",
                &grant_wrong_subject,
                &human_pub,
                150,
            );
            assert!(
                matches!(wrong_res, Err(BudgetError::PromotionDenied(_))),
                "grant with mismatched subject must be rejected, got {wrong_res:?}"
            );

            // First use succeeds
            let t1 = mgr
                .promote_with_human_grant("target-pool", &grant_once, &human_pub, 151)
                .expect("first use succeeds");
            assert_eq!(t1, TrustTier::L2FinalGate);

            // Second use before restart MUST fail
            let replay_before =
                mgr.promote_with_human_grant("target-pool", &grant_once, &human_pub, 152);
            assert!(
                matches!(replay_before, Err(BudgetError::PromotionDenied(_))),
                "replaying max_uses=1 grant before restart must fail, got {replay_before:?}"
            );
        }

        // Second use AFTER WAL reopen/crash recovery MUST ALSO fail
        let mut recovered = BudgetPoolManager::open_or_create(&wal).expect("reopen");
        let replay_after =
            recovered.promote_with_human_grant("target-pool", &grant_once, &human_pub, 153);
        assert!(
            matches!(replay_after, Err(BudgetError::PromotionDenied(_))),
            "replaying max_uses=1 grant after WAL reopen must fail, got {replay_after:?}"
        );

        let _ = std::fs::remove_file(&wal);
    }

    fn simple_pool_config(pool_id: &str) -> PoolConfig {
        PoolConfig {
            pool_id: pool_id.to_string(),
            parent_pool_id: None,
            cap_microusd: 1_000,
            cap_calls: 2,
            cap_tokens: 1_000,
            can_report_cost: true,
            initial_trust_tier: TrustTier::L1StageGated,
            outward_or_money_or_zone_c: false,
            p0: 0.01,
            alpha: 0.01,
        }
    }

    #[test]
    fn m8_release_frees_reserved_capacity_with_epoch_fencing_and_persists() {
        let wal = temp_wal_path("m8-release");
        {
            let mut mgr = BudgetPoolManager::open_or_create(&wal).expect("open");
            mgr.create_pool(simple_pool_config("root"), 100)
                .expect("create");
            let lease = mgr.reserve("root", "lease-rel-1", 900, 2, 900, 101).expect("reserve");

            assert!(matches!(
                mgr.release("lease-rel-1", lease.lease_epoch + 1, 102),
                Err(BudgetError::LeaseFenced { .. })
            ));
            let rel_entry = mgr
                .release("lease-rel-1", lease.lease_epoch, 103)
                .expect("release");
            assert_eq!(rel_entry.op, thesmos_contracts::BudgetOpV1::Release);
            let p = mgr.pool("root").expect("pool");
            assert_eq!(
                (p.reserved_microusd, p.reserved_calls, p.reserved_tokens, p.spent_microusd),
                (0, 0, 0, 0)
            );
            assert!(matches!(
                mgr.release("lease-rel-1", lease.lease_epoch, 104),
                Err(BudgetError::DoubleSpendRejected(_))
            ));
            assert!(matches!(
                mgr.settle("lease-rel-1", lease.lease_epoch, 10, 1, 10, 104),
                Err(BudgetError::DoubleSpendRejected(_))
            ));
        }

        let mut recovered = BudgetPoolManager::open_or_create(&wal).expect("reopen");
        let p = recovered.pool("root").expect("pool");
        assert_eq!((p.reserved_microusd, p.reserved_calls, p.reserved_tokens), (0, 0, 0));
        assert!(matches!(
            recovered.reserve("root", "lease-rel-1", 100, 1, 100, 105),
            Err(BudgetError::DoubleSpendRejected(_))
        ));
        recovered
            .reserve("root", "lease-rel-2", 900, 2, 900, 106)
            .expect("freed capacity usable by new lease");
        let _ = std::fs::remove_file(&wal);
    }

    #[test]
    fn harness_tax_accumulator_zero_and_zero_productive_safe() {
        use thesmos_contracts::HarnessTaxCallSampleV1;

        let empty = HarnessTaxAccumulator::new().report();
        assert_eq!(empty.schema_version, SCHEMA_HARNESS_TAX_REPORT_V1);
        assert_eq!((empty.total_calls, empty.total_tokens), (0, 0));
        assert_eq!(
            (empty.unused_schema_share, empty.rebilled_output_share, empty.prefix_overhead_share),
            (0.0, 0.0, 0.0)
        );
        assert_eq!(empty.harness_tax_multiplier, 1.0);

        let mut zero_prod = HarnessTaxAccumulator::new();
        zero_prod.record_call(&HarnessTaxCallSampleV1 {
            call_index: 1,
            prefix_instructions_tokens: 500,
            used_tool_schema_tokens: 0,
            unused_tool_schema_tokens: 500,
            accumulated_tool_output_tokens: 0,
            new_output_tokens: 0,
            subagent_overhead_tokens: 0,
        });
        let zp = zero_prod.report();
        assert!(zp.harness_tax_multiplier.is_finite());
        assert_eq!(zp.harness_tax_multiplier, 1000.0);
    }

    #[test]
    fn harness_tax_accumulator_computes_exact_shares_and_multiplier() {
        use thesmos_contracts::HarnessTaxCallSampleV1;

        let mut acc = HarnessTaxAccumulator::new();
        acc.record_call(&HarnessTaxCallSampleV1 {
            call_index: 1,
            prefix_instructions_tokens: 1_000,
            used_tool_schema_tokens: 250,
            unused_tool_schema_tokens: 1_750,
            accumulated_tool_output_tokens: 1_500,
            new_output_tokens: 500,
            subagent_overhead_tokens: 0,
        });
        acc.record_call(&HarnessTaxCallSampleV1 {
            call_index: 2,
            prefix_instructions_tokens: 1_000,
            used_tool_schema_tokens: 250,
            unused_tool_schema_tokens: 1_250,
            accumulated_tool_output_tokens: 1_500,
            new_output_tokens: 1_000,
            subagent_overhead_tokens: 0,
        });
        let r = acc.report();
        assert_eq!((r.total_calls, r.total_tokens), (2, 10_000));
        assert!((r.unused_schema_share - 0.30).abs() < 1e-12);
        assert!((r.rebilled_output_share - 0.30).abs() < 1e-12);
        assert!((r.prefix_overhead_share - 0.20).abs() < 1e-12);
        assert!((r.harness_tax_multiplier - 5.0).abs() < 1e-12);
    }

    #[test]
    fn c17_c18_c19_lease_epoch_fencing_hierarchy_and_martingale_wal_continuity() {
        let wal = temp_wal_path("c17-c19");
        let saved_wealth;
        let saved_step;
        {
            let mut mgr = BudgetPoolManager::open_or_create(&wal).expect("open");
            mgr.create_pool(
                PoolConfig {
                    pool_id: "root".to_string(),
                    parent_pool_id: None,
                    cap_microusd: 1_000,
                    cap_calls: 2,
                    cap_tokens: 1_000,
                    can_report_cost: true,
                    initial_trust_tier: TrustTier::L2FinalGate,
                    outward_or_money_or_zone_c: false,
                    p0: 0.01,
                    alpha: 0.01,
                },
                100,
            )
            .expect("root");
            mgr.create_pool(
                PoolConfig {
                    pool_id: "child".to_string(),
                    parent_pool_id: Some("root".to_string()),
                    cap_microusd: 1_000,
                    cap_calls: 5,
                    cap_tokens: 1_000,
                    can_report_cost: true,
                    initial_trust_tier: TrustTier::L2FinalGate,
                    outward_or_money_or_zone_c: false,
                    p0: 0.01,
                    alpha: 0.01,
                },
                101,
            )
            .expect("child");

            let lease = mgr.reserve("child", "l-fence", 100, 1, 10, 102).expect("reserve");
            // C17: wrong lease_epoch MUST fail with LeaseFenced
            assert!(matches!(
                mgr.settle("l-fence", lease.lease_epoch + 99, 100, 1, 10, 103),
                Err(BudgetError::LeaseFenced { .. })
            ));
            // Hierarchical ancestry check: settling 3 calls exceeds parent root cap_calls=2
            assert!(matches!(
                mgr.settle("l-fence", lease.lease_epoch, 100, 3, 10, 103),
                Err(BudgetError::BudgetExhausted { .. })
            ));
            mgr.settle("l-fence", lease.lease_epoch, 100, 1, 10, 104)
                .expect("valid settle");

            // C18/C19: observe non-demoting violation and verify wealth/step survive WAL crash recovery
            let out = mgr.observe_trust_outcome("child", true, 105).expect("observe");
            assert!(!out.demoted);
            let snap = mgr.pool("child").expect("child").martingale.snapshot();
            saved_wealth = mgr.pool("child").expect("child").martingale.wealth();
            saved_step = snap.step;
            assert!(saved_wealth > 1.0);
            assert_eq!(saved_step, 1);
        }

        let recovered = BudgetPoolManager::open_or_create(&wal).expect("reopen");
        let child = recovered.pool("child").expect("child");
        assert_eq!(child.martingale.snapshot().step, saved_step);
        assert!((child.martingale.wealth() - saved_wealth).abs() < 1e-12);
        let _ = std::fs::remove_file(&wal);
    }

    #[test]
    fn fixlist_r12_plain13_plain16_subnormals_and_malformed_wal_replay_rejected() {
        // Plain #16: subnormal p0 and alpha rejected
        assert!(VilleMartingale::new(1e-309, 0.01, TrustTier::L1StageGated, false).is_err());
        assert!(VilleMartingale::new(0.01, 1e-309, TrustTier::L1StageGated, false).is_err());
        assert!(VilleMartingale::new(f64::NAN, 0.01, TrustTier::L1StageGated, false).is_err());

        // R12 / Plain #13: duplicate InitPool or unknown Settle in WAL fails closed with WalCorrupted
        let wal = temp_wal_path("r12-malformed");
        {
            let mut mgr = BudgetPoolManager::open_or_create(&wal).expect("open");
            mgr.create_pool(
                PoolConfig {
                    pool_id: "root".to_string(),
                    parent_pool_id: None,
                    cap_microusd: 1_000,
                    cap_calls: 2,
                    cap_tokens: 1_000,
                    can_report_cost: true,
                    initial_trust_tier: TrustTier::L1StageGated,
                    outward_or_money_or_zone_c: false,
                    p0: 0.01,
                    alpha: 0.01,
                },
                100,
            )
            .expect("root");
        }
        // Append a cryptographically valid-hash Settle for a non-existent lease
        let raw = std::fs::read_to_string(&wal).expect("read wal");
        let first: thesmos_contracts::BudgetLedgerEntryV1 =
            serde_json::from_str(raw.trim()).expect("parse first");
        let mut bogus = thesmos_contracts::BudgetLedgerEntryV1 {
            schema_version: thesmos_contracts::SCHEMA_BUDGET_LEDGER_V1.to_string(),
            wal_id: None,
            seq: 2,
            pool_id: "root".to_string(),
            parent_pool_id: None,
            lease_id: "ghost-lease".to_string(),
            lease_epoch: 1,
            op: thesmos_contracts::BudgetOpV1::Settle,
            amount_microusd: 10,
            calls: 1,
            tokens: 10,
            trust_tier_after: None,
            martingale_wealth: None,
            init_config: None,
            martingale_state: None,
            prev_hash_blake3: first.entry_hash_blake3,
            entry_hash_blake3: String::new(),
            timestamp_unix: 101,
        };
        bogus.entry_hash_blake3 = bogus.compute_hash_hex();
        let line = thesmos_contracts::to_canonical_json(&bogus).expect("json");
        let mut f = OpenOptions::new().append(true).open(&wal).expect("open");
        writeln!(f, "{line}").expect("write");
        assert!(matches!(
            BudgetPoolManager::open_or_create(&wal),
            Err(BudgetError::WalCorrupted { seq: 2, .. })
        ));
        let _ = std::fs::remove_file(&wal);
        let _ = std::fs::remove_file(wal.with_extension("lock"));
    }

    #[test]
    fn devin_b2_add_a_concurrent_reserve_storm_and_schema_invalid_wal_tail_fail_closed() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        // Additional A: complete-but-schema-invalid JSON tails MUST fail closed with WalCorrupted.
        let tail_wal = temp_wal_path("schema-invalid-tail");
        {
            let mut mgr = BudgetPoolManager::open_or_create(&tail_wal).expect("open");
            mgr.create_pool(simple_pool_config("root"), 100)
                .expect("create");
        }
        let valid_content = std::fs::read_to_string(&tail_wal).expect("read valid wal");
        for bad_tail in ["{}\n", "{\"seq\":2}\n", "[]\n", "CORRUPT_LINE\n"] {
            std::fs::write(&tail_wal, format!("{valid_content}{bad_tail}")).expect("write bad tail");
            let res = BudgetPoolManager::open_or_create(&tail_wal);
            assert!(
                matches!(res, Err(BudgetError::WalCorrupted { .. })),
                "tail {bad_tail:?} MUST fail closed with WalCorrupted, got {res:?}"
            );
            // File must NOT have been silently truncated.
            let after = std::fs::read_to_string(&tail_wal).expect("read after");
            assert_eq!(after, format!("{valid_content}{bad_tail}"));
        }
        let _ = std::fs::remove_file(&tail_wal);
        let _ = std::fs::remove_file(format!("{}.lock", tail_wal.display()));

        // Blocking #2 (Plain #14): 32 concurrent BudgetPoolManager handles racing on cap_calls=1.
        let race_wal = temp_wal_path("concurrent-race");
        {
            let mut init = BudgetPoolManager::open_or_create(&race_wal).expect("init open");
            let mut cfg = simple_pool_config("worker");
            cfg.cap_calls = 1;
            init.create_pool(cfg, 100).expect("create pool");
        }
        let workers = 32usize;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);
        for i in 0..workers {
            let wal = race_wal.clone();
            let bar = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let mut mgr = BudgetPoolManager::open_or_create(&wal).expect("worker open");
                bar.wait();
                mgr.reserve("worker", &format!("lease-{i}"), 10, 1, 10, 101)
            }));
        }

        let mut reserved = 0usize;
        let mut exhausted = 0usize;
        for h in handles {
            match h.join().expect("join") {
                Ok(lease) => {
                    assert_eq!(lease.lease_epoch, 1);
                    reserved += 1;
                }
                Err(BudgetError::BudgetExhausted { .. }) => exhausted += 1,
                Err(other) => panic!("unexpected WAL/lock error under concurrency: {other}"),
            }
        }
        assert_eq!(reserved, 1, "cap_calls=1 must allow exactly 1 concurrent reservation");
        assert_eq!(exhausted, workers - 1);

        let reopened = BudgetPoolManager::open_or_create(&race_wal).expect("clean reopen");
        assert_eq!(reopened.pool("worker").expect("worker").reserved_calls, 1);
        let _ = std::fs::remove_file(&race_wal);
        let _ = std::fs::remove_file(format!("{}.lock", race_wal.display()));
    }

    #[cfg(unix)]
    #[test]
    fn devin_r2_n1_budget_lock_symlink_flip_storm() {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::sync::{Arc, Barrier};
        use std::thread;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let n1_dir = std::env::temp_dir().join(format!("thesmos-budget-r2-n1-{nanos}"));
        make_private_dir(&n1_dir);
        let n1_wal = n1_dir.join("budget.wal");
        {
            let mut init = BudgetPoolManager::open_or_create(&n1_wal).expect("init open");
            let mut cfg = simple_pool_config("worker");
            cfg.cap_calls = 1;
            init.create_pool(cfg, 100).expect("create pool");
        }
        let target_a = n1_dir.join("lock-target-a");
        let target_b = n1_dir.join("lock-target-b");
        std::fs::write(&target_a, b"").expect("target_a");
        std::fs::write(&target_b, b"").expect("target_b");
        let lock_path = n1_dir.join("budget.wal.lock");
        let flip_tmp = n1_dir.join("budget.wal.lock.flip-tmp");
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

        let workers = 32usize;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);
        for i in 0..workers {
            let wal = n1_wal.clone();
            let bar = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let mut mgr = BudgetPoolManager::open_or_create(&wal).expect("worker open");
                bar.wait();
                mgr.reserve("worker", &format!("r2-lease-{i}"), 10, 1, 10, 101)
            }));
        }
        let mut ok_count = 0usize;
        let mut exhausted_count = 0usize;
        for h in handles {
            match h.join().expect("join") {
                Ok(lease) => {
                    assert_eq!(lease.lease_epoch, 1);
                    ok_count += 1;
                }
                Err(BudgetError::BudgetExhausted { .. }) => exhausted_count += 1,
                Err(other) => panic!("N1 unexpected error under .lock symlink flipping: {other}"),
            }
        }
        stop.store(true, Ordering::Relaxed);
        flipper.join().expect("join flipper");
        assert!(
            flips.load(Ordering::Relaxed) >= 500,
            "expected >= 500 lock symlink flips"
        );
        assert_eq!(ok_count, 1, "N1 must allow strictly 1 reservation");
        assert_eq!(exhausted_count, workers - 1);
        let reopened = BudgetPoolManager::open_or_create(&n1_wal).expect("clean reopen");
        assert_eq!(reopened.last_seq(), 2);
        assert_eq!(reopened.pool("worker").expect("worker").reserved_calls, 1);
        let _ = std::fs::remove_dir_all(&n1_dir);
    }

    #[test]
    fn devin_r2_n2_unverified_downward_and_zero_settle_rejected() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let n2_dir = std::env::temp_dir().join(format!("thesmos-budget-r2-n2-{nanos}"));
        make_private_dir(&n2_dir);
        let n2_wal = n2_dir.join("budget.wal");
        let mut mgr = BudgetPoolManager::open_or_create(&n2_wal).expect("open n2");
        let mut cfg = simple_pool_config("zpool");
        cfg.cap_microusd = 100;
        cfg.cap_calls = 10;
        cfg.cap_tokens = 50;
        mgr.create_pool(cfg, 100).expect("create zpool");
        let lease = mgr.reserve("zpool", "z0", 100, 1, 50, 101).expect("reserve z0");
        assert!(matches!(
            mgr.settle("z0", lease.lease_epoch, 0, 1, 50, 102),
            Err(BudgetError::UnverifiedDownwardSettlement {
                dimension: "microusd",
                ..
            })
        ));
        assert!(matches!(
            mgr.settle("z0", lease.lease_epoch, 100, 0, 50, 102),
            Err(BudgetError::UnverifiedDownwardSettlement {
                dimension: "calls",
                ..
            })
        ));
        assert!(matches!(
            mgr.settle("z0", lease.lease_epoch, 100, 1, 0, 102),
            Err(BudgetError::UnverifiedDownwardSettlement {
                dimension: "tokens",
                ..
            })
        ));

        let trusted_meter = SigningKey::from_bytes(&[88u8; 32]);
        let wrong_meter = SigningKey::from_bytes(&[89u8; 32]);
        let mut forged_proof = MeteredSettlementProof {
            wal_id: mgr.wal_id().to_string(),
            pool_id: "zpool".to_string(),
            lease_id: "z0".to_string(),
            lease_epoch: lease.lease_epoch,
            actual_microusd: 0,
            actual_calls: 1,
            actual_tokens: 0,
            signature_hex: String::new(),
        };
        let bad_sig = wrong_meter.sign(&forged_proof.signing_bytes());
        forged_proof.signature_hex = bytes_to_hex(&bad_sig.to_bytes());
        assert!(matches!(
            mgr.settle_with_meter_proof(&forged_proof, &trusted_meter.verifying_key().to_bytes(), 102),
            Err(BudgetError::InvalidMeterProof(_))
        ));
        assert!(matches!(
            mgr.reserve("zpool", "z1", 1, 1, 1, 103),
            Err(BudgetError::BudgetExhausted { .. })
        ));
        let _ = std::fs::remove_dir_all(&n2_dir);
    }

    #[cfg(unix)]
    #[test]
    fn devin_r2_n3_tmp_and_wal_symlink_attacks() {
        use std::os::unix::fs::symlink;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let root_dir = std::env::temp_dir().join(format!("thesmos-budget-r2-n3-{nanos}"));
        make_private_dir(&root_dir);
        let n3a_dir = root_dir.join("n3a");
        make_private_dir(&n3a_dir);
        let n3a_wal = n3a_dir.join("budget.wal");
        let victim_a = n3a_dir.join("victim-sentinel.txt");
        let sentinel = "IMPORTANT_VICTIM_SENTINEL_7321\n".repeat(8);
        std::fs::write(&victim_a, &sentinel).expect("write victim");
        {
            let mut m = BudgetPoolManager::open_or_create(&n3a_wal).expect("init n3a");
            m.create_pool(simple_pool_config("vp"), 100).expect("pool");
        }
        {
            let mut f = OpenOptions::new().append(true).open(&n3a_wal).expect("open torn");
            write!(f, "{{\"schema_version\":\"budget_ledger.v1\",\"seq\":").expect("write torn");
        }
        symlink(&victim_a, n3a_dir.join("budget.wal.tmp")).expect("symlink .tmp -> victim");
        let mut recovered = BudgetPoolManager::open_or_create(&n3a_wal).expect("recover n3a");
        recovered
            .reserve("vp", "after-recovery", 10, 1, 10, 105)
            .expect("reserve after safe recovery");
        assert_eq!(
            std::fs::read_to_string(&victim_a).expect("read victim a"),
            sentinel,
            "N3a victim sentinel must remain 100% untouched"
        );
        assert!(
            !std::fs::symlink_metadata(&n3a_wal)
                .expect("lstat wal")
                .file_type()
                .is_symlink(),
            "N3a WAL must remain a regular file, never a symlink"
        );

        let n3b_dir = root_dir.join("n3b");
        make_private_dir(&n3b_dir);
        let victim_b = n3b_dir.join("victim-wal.txt");
        std::fs::write(&victim_b, &sentinel).expect("write victim b");
        let symlink_wal = n3b_dir.join("budget.wal");
        symlink(&victim_b, &symlink_wal).expect("symlink wal -> victim");
        symlink(&victim_b, n3b_dir.join("budget.wal.tmp")).expect("symlink tmp -> victim");
        let sym_open = BudgetPoolManager::open_or_create(&symlink_wal);
        assert!(
            matches!(sym_open, Err(BudgetError::Io(_))),
            "N3b symlinked WAL must fail closed, got {sym_open:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&victim_b).expect("read victim b"),
            sentinel,
            "N3b victim file must remain 100% untouched"
        );

        let dangling_target = n3b_dir.join("should-not-exist.txt");
        let dangling_wal = n3b_dir.join("dangling.wal");
        symlink(&dangling_target, &dangling_wal).expect("dangling symlink");
        assert!(matches!(
            BudgetPoolManager::open_or_create(&dangling_wal),
            Err(BudgetError::Io(_))
        ));
        assert!(!dangling_target.exists());
        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[cfg(unix)]
    #[test]
    fn devin_r3_1_red_first_parent_dir_swap_forks_live_budget() {
        use std::os::unix::fs::PermissionsExt;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let root_dir = std::env::temp_dir().join(format!("thesmos-r3-1-red-{nanos}"));
        std::fs::create_dir_all(&root_dir).expect("mkdir root");
        std::fs::set_permissions(&root_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");

        let state = root_dir.join("state");
        let shadow = root_dir.join("shadow");
        let swap_tmp = root_dir.join("swap-tmp");
        std::fs::create_dir(&state).expect("mkdir state");
        std::fs::create_dir(&shadow).expect("mkdir shadow");
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        std::fs::set_permissions(&shadow, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let wal = state.join("budget.wal");
        let mut mgr = BudgetPoolManager::open_or_create(&wal).expect("open state wal");
        let mut cfg = simple_pool_config("worker");
        cfg.cap_calls = 1;
        mgr.create_pool(cfg, 100).expect("create worker");
        std::fs::copy(&wal, shadow.join("budget.wal")).expect("copy stale wal");
        mgr.reserve("worker", "first", 1, 1, 1, 101).expect("first reserve");
        std::fs::rename(&state, &swap_tmp).expect("move state");
        std::fs::rename(&shadow, &state).expect("move shadow into state");
        std::fs::rename(&swap_tmp, &shadow).expect("move old state to shadow");
        let second = mgr.reserve("worker", "second", 1, 1, 1, 102);
        let _ = std::fs::remove_dir_all(&root_dir);
        assert!(
            matches!(second, Err(BudgetError::BudgetExhausted { .. })),
            "R3-1: swapped parent directory MUST NOT fork live BudgetPoolManager (got {second:?})"
        );
    }

    #[cfg(unix)]
    #[test]
    fn devin_r3_2_red_first_cross_wal_meter_proof_replay() {
        use std::os::unix::fs::PermissionsExt;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let root_dir = std::env::temp_dir().join(format!("thesmos-r3-2-red-{nanos}"));
        std::fs::create_dir_all(&root_dir).expect("mkdir root");
        std::fs::set_permissions(&root_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");

        let meter = SigningKey::from_bytes(&[88u8; 32]);
        let meter_pub = meter.verifying_key().to_bytes();
        let wal_a = root_dir.join("meter-a.wal");
        let mut mgr_a = BudgetPoolManager::open_or_create(&wal_a).expect("open a");
        let mut cfg_a = simple_pool_config("pool-a");
        cfg_a.cap_microusd = 100;
        cfg_a.cap_calls = 100;
        cfg_a.cap_tokens = 100;
        mgr_a.create_pool(cfg_a, 100).expect("create a");
        let lease_a = mgr_a.reserve("pool-a", "shared-lease", 10, 10, 10, 101).expect("reserve a");
        let mut proof = MeteredSettlementProof {
            wal_id: mgr_a.wal_id().to_string(),
            pool_id: "pool-a".to_string(),
            lease_id: lease_a.lease_id.clone(),
            lease_epoch: lease_a.lease_epoch,
            actual_microusd: 1,
            actual_calls: 1,
            actual_tokens: 1,
            signature_hex: String::new(),
        };
        proof.signature_hex = bytes_to_hex(&meter.sign(&proof.signing_bytes()).to_bytes());
        mgr_a.settle_with_meter_proof(&proof, &meter_pub, 102).expect("valid settle a");

        // Same-WAL cross-pool replay MUST fail closed even with matching wal_id.
        let mut cfg_a2 = simple_pool_config("pool-a2");
        cfg_a2.cap_microusd = 100;
        cfg_a2.cap_calls = 100;
        cfg_a2.cap_tokens = 100;
        mgr_a.create_pool(cfg_a2, 102).expect("create a2");
        let lease_a2 = mgr_a.reserve("pool-a2", "lease-a2", 10, 10, 10, 103).expect("reserve a2");
        let mut wrong_pool_proof = MeteredSettlementProof {
            wal_id: mgr_a.wal_id().to_string(),
            pool_id: "pool-a".to_string(),
            lease_id: lease_a2.lease_id.clone(),
            lease_epoch: lease_a2.lease_epoch,
            actual_microusd: 1,
            actual_calls: 1,
            actual_tokens: 1,
            signature_hex: String::new(),
        };
        wrong_pool_proof.signature_hex =
            bytes_to_hex(&meter.sign(&wrong_pool_proof.signing_bytes()).to_bytes());
        assert!(matches!(
            mgr_a.settle_with_meter_proof(&wrong_pool_proof, &meter_pub, 104),
            Err(BudgetError::InvalidMeterProof(_))
        ));
        assert_eq!(mgr_a.pool("pool-a2").expect("pool-a2").reserved_microusd, 10);

        let wal_b = root_dir.join("meter-b.wal");
        let mut mgr_b = BudgetPoolManager::open_or_create(&wal_b).expect("open b");
        assert_ne!(mgr_a.wal_id(), mgr_b.wal_id(), "distinct WALs must have distinct CSPRNG wal_ids");
        let mut cfg_b = simple_pool_config("pool-b");
        cfg_b.cap_microusd = 100;
        cfg_b.cap_calls = 100;
        cfg_b.cap_tokens = 100;
        mgr_b.create_pool(cfg_b, 100).expect("create b");
        let _lease_b = mgr_b.reserve("pool-b", "shared-lease", 10, 10, 10, 101).expect("reserve b");
        let cross = mgr_b.settle_with_meter_proof(&proof, &meter_pub, 102);
        let pool_b = mgr_b.pool("pool-b").expect("pool-b");
        assert_eq!(pool_b.reserved_microusd, 10, "pool-b must stay fully reserved after rejected replay");
        assert_eq!(pool_b.reserved_calls, 10);
        assert_eq!(pool_b.reserved_tokens, 10);
        assert_eq!(pool_b.spent_microusd, 0);
        let _ = std::fs::remove_dir_all(&root_dir);
        assert!(
            matches!(cross, Err(BudgetError::InvalidMeterProof(_))),
            "R3-2: cross-pool/cross-WAL proof MUST fail closed (got {cross:?})"
        );
    }

    #[cfg(unix)]
    #[test]
    fn devin_r3_3_red_first_zero_reserve_on_enforced_and_exhausted_pool() {
        use std::os::unix::fs::PermissionsExt;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let root_dir = std::env::temp_dir().join(format!("thesmos-r3-3-red-{nanos}"));
        std::fs::create_dir_all(&root_dir).expect("mkdir root");
        std::fs::set_permissions(&root_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");

        let zwal = root_dir.join("zero.wal");
        let mut zmgr = BudgetPoolManager::open_or_create(&zwal).expect("open z");
        let mut zcfg = simple_pool_config("zpool");
        zcfg.cap_microusd = 5;
        zcfg.cap_calls = 5;
        zcfg.cap_tokens = 5;
        zmgr.create_pool(zcfg, 100).expect("create zpool");
        let zero_fresh = zmgr.reserve("zpool", "zero-fresh", 0, 0, 0, 101);
        let zero_partial_usd = zmgr.reserve("zpool", "zero-usd", 0, 1, 1, 101);
        let zero_partial_calls = zmgr.reserve("zpool", "zero-calls", 1, 0, 1, 101);
        let zero_partial_tokens = zmgr.reserve("zpool", "zero-tok", 1, 1, 0, 101);
        assert!(zero_partial_usd.is_err());
        assert!(zero_partial_calls.is_err());
        assert!(zero_partial_tokens.is_err());
        let full = zmgr.reserve("zpool", "full", 5, 5, 5, 102).expect("reserve full");
        zmgr.settle("full", full.lease_epoch, 5, 5, 5, 103).expect("settle full");
        let zero_exhausted = zmgr.reserve("zpool", "zero-exhausted", 0, 0, 0, 104);
        let _ = std::fs::remove_dir_all(&root_dir);
        assert!(
            zero_fresh.is_err() && zero_exhausted.is_err(),
            "R3-3: all-zero reserves MUST fail closed (fresh={zero_fresh:?}, exhausted={zero_exhausted:?})"
        );
    }

    #[cfg(unix)]
    #[test]
    fn devin_r3_4_red_first_hardlinked_wal_rejected() {
        use std::os::unix::fs::PermissionsExt;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let root_dir = std::env::temp_dir().join(format!("thesmos-r3-4-red-{nanos}"));
        std::fs::create_dir_all(&root_dir).expect("mkdir root");
        std::fs::set_permissions(&root_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");

        let hl_wal = root_dir.join("hl.wal");
        let hl_victim = root_dir.join("hl-victim.wal");
        {
            let mut hm = BudgetPoolManager::open_or_create(&hl_wal).expect("open hl");
            hm.create_pool(simple_pool_config("hlpool"), 100).expect("create hl");
        }
        std::fs::hard_link(&hl_wal, &hl_victim).expect("hardlink");
        let before = std::fs::read(&hl_victim).expect("read victim");
        let hl_open = BudgetPoolManager::open_or_create(&hl_wal);
        let after = std::fs::read(&hl_victim).expect("read victim after");
        let _ = std::fs::remove_dir_all(&root_dir);
        assert!(
            hl_open.is_err(),
            "R3-4: hardlinked WAL st_nlink==2 MUST fail closed (got {hl_open:?})"
        );
        assert_eq!(before, after, "R3-4: victim hardlink must not be mutated");
    }

    #[test]
    fn h4_1_rejects_32_hex_wal_id_requires_64_hex() {
        let wal = temp_wal_path("h4-1");
        let dir = wal.parent().expect("parent").to_path_buf();
        {
            let mut mgr = BudgetPoolManager::open_or_create(&wal).expect("open wal");
            mgr.create_pool(simple_pool_config("p"), 100).expect("create pool");
            assert_eq!(mgr.wal_id().len(), 64);
        }

        // Rewrite seq-1 record with a 32-hex truncated wal_id and recompute its hash.
        let raw = std::fs::read_to_string(&wal).expect("read wal");
        let mut entry: thesmos_contracts::BudgetLedgerEntryV1 =
            serde_json::from_str(raw.lines().next().expect("seq 1")).expect("parse seq 1");
        let orig_wal_id = entry.wal_id.clone().expect("seq 1 wal_id");
        assert_eq!(orig_wal_id.len(), 64);
        entry.wal_id = Some(orig_wal_id[..32].to_string());
        entry.entry_hash_blake3 = entry.compute_hash_hex();
        let line = serde_json::to_string(&entry).expect("serialize");
        std::fs::write(&wal, format!("{line}\n")).expect("rewrite wal");

        let reopened = BudgetPoolManager::open_or_create(&wal);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(reopened, Err(BudgetError::WalCorrupted { seq: 1, .. })),
            "H4-1: 32-hex wal_id must fail closed with WalCorrupted(seq=1), got {reopened:?}"
        );
    }
}
