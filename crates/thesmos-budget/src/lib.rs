#![forbid(unsafe_code)]

pub mod error;
pub mod martingale;
pub mod pool;

pub use error::BudgetError;
pub use martingale::{MartingaleStepOutcome, VilleMartingale};
pub use pool::{ActiveLease, BudgetPoolManager, PoolConfig, PoolState};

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

    fn temp_wal_path(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        std::env::temp_dir().join(format!("thesmos-budget-{tag}-{nanos}.wal"))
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

            // Settle lease-1
            mgr.settle("lease-1", lease.lease_epoch, 550_000, 1, 9_000, 103)
                .expect("settle");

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
}
