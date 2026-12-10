pub mod canonical;
pub mod error;
pub mod fs_guard;
pub mod schemas;

pub use canonical::{
    CanonicalEncoder, blake3_hex, bytes_to_hex, canonical_blake3_hex, canonicalize_json_value,
    hex_to_bytes, to_canonical_json,
};
pub use error::ContractError;
pub use fs_guard::{DirIdentity, FileIdentity, StateRoot, StateRootLock};
pub use schemas::{
    ATIF_SPEC_VERSION, AtifStepV1, AttestationEventV1, AttestationKindV1, BudgetLedgerEntryV1,
    BudgetOpV1, BudgetPoolInitConfigV1, CapabilityGrantV1, DecisionOutcome, DecisionReceiptV1,
    HarnessTaxCallSampleV1, HarnessTaxReportV1, HookDeclarationV1, MAX_LOGBOOK_INDEX_BYTES,
    MartingaleSnapshotV1, PolicyBundleV1, PolicyDescribeRuleV1, PolicyDescribeV1, PolicyRuleV1, RuleEffect,
    SCHEMA_ATTESTATION_EVENT_V1, SCHEMA_BUDGET_LEDGER_V1, SCHEMA_CAPABILITY_GRANT_V1,
    SCHEMA_DECISION_RECEIPT_V1, SCHEMA_POLICY_BUNDLE_V1, SCHEMA_POLICY_DESCRIBE_V1,
    SCHEMA_TRAJECTORY_ATIF_V1, SensitivityZone, TrajectoryAtifV1, TrustTier, WitnessSignatureV1,
    ZERO_HASH_HEX,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy_bundle() -> PolicyBundleV1 {
        PolicyBundleV1 {
            schema_version: SCHEMA_POLICY_BUNDLE_V1.to_string(),
            bundle_id: "bundle-core-01".to_string(),
            default_effect: RuleEffect::Forbid,
            rules: vec![PolicyRuleV1 {
                id: "allow-workspace-read".to_string(),
                effect: RuleEffect::Permit,
                event: "PreToolUse".to_string(),
                principal_pattern: "agent:*".to_string(),
                action_pattern: "fs.read".to_string(),
                resource_pattern: "/workspace/*".to_string(),
                min_trust_tier: TrustTier::L0Shadow,
                max_sensitivity: SensitivityZone::ZoneB,
                require_grant: false,
                invariant_ids: vec!["S1".to_string(), "S3".to_string()],
                runtimes: vec!["claude".to_string(), "codex".to_string()],
                summary: "Allow workspace reads in Zone A/B".to_string(),
            }],
            hooks: vec![],
            p0_null_violation_rate: 0.01,
            alpha: 0.01,
            trusted_grant_issuers: std::collections::BTreeSet::new(),
        }
    }

    #[test]
    fn golden_round_trip_all_six_v1_schemas() {
        // 1. policy_bundle.v1
        let bundle = sample_policy_bundle();
        let bundle_json = to_canonical_json(&bundle).expect("bundle json");
        let bundle_rt = PolicyBundleV1::from_json_str(&bundle_json).expect("bundle rt");
        assert_eq!(bundle, bundle_rt);

        // 2. capability_grant.v1
        let grant = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "grant-1".to_string(),
            parent_grant_id: None,
            issuer: "human:founder".to_string(),
            subject: "agent:worker-1".to_string(),
            allowed_actions: vec!["fs.read".to_string(), "fs.write".to_string()],
            allowed_path_prefixes: vec!["/workspace".to_string()],
            max_sensitivity: SensitivityZone::ZoneB,
            max_trust_tier: TrustTier::L2FinalGate,
            outward_allowed: false,
            money_allowed: false,
            max_uses: 5,
            expires_at_unix: 2_000_000_000,
            signature_hex: None,
            issuer_pubkey_hex: None,
        };
        let grant_json = to_canonical_json(&grant).expect("grant json");
        let grant_rt = CapabilityGrantV1::from_json_str(&grant_json).expect("grant rt");
        assert_eq!(grant, grant_rt);

        // 3. decision_receipt.v1
        let mut receipt = DecisionReceiptV1 {
            schema_version: SCHEMA_DECISION_RECEIPT_V1.to_string(),
            receipt_id: "rcpt-1".to_string(),
            bundle_digest_blake3: bundle.canonical_digest_hex().expect("digest"),
            action_digest_blake3: blake3_hex(b"action-1"),
            decision: DecisionOutcome::Allow,
            matched_rule_ids: vec!["allow-workspace-read".to_string()],
            reason: "matched permit rule".to_string(),
            trust_tier: TrustTier::L1StageGated,
            sensitivity: SensitivityZone::ZoneA,
            eval_duration_us: 12,
            items_checked: 1,
            timestamp_unix: 1_765_324_800,
            receipt_digest_blake3: String::new(),
        };
        receipt.receipt_digest_blake3 = receipt.compute_digest_hex();
        let rcpt_json = to_canonical_json(&receipt).expect("rcpt json");
        let rcpt_rt = DecisionReceiptV1::from_json_str(&rcpt_json).expect("rcpt rt");
        assert_eq!(receipt, rcpt_rt);

        // 4. budget_ledger.v1
        let mut budget_entry = BudgetLedgerEntryV1 {
            schema_version: SCHEMA_BUDGET_LEDGER_V1.to_string(),
            wal_id: None,
            seq: 1,
            pool_id: "root".to_string(),
            parent_pool_id: None,
            lease_id: "lease-1".to_string(),
            lease_epoch: 1,
            op: BudgetOpV1::Reserve,
            amount_microusd: 250_000,
            calls: 1,
            tokens: 1000,
            trust_tier_after: Some(TrustTier::L2FinalGate),
            martingale_wealth: Some(1.0),
            init_config: None,
            martingale_state: None,
            prev_hash_blake3: ZERO_HASH_HEX.to_string(),
            entry_hash_blake3: String::new(),
            timestamp_unix: 1_765_324_801,
        };
        budget_entry.entry_hash_blake3 = budget_entry.compute_hash_hex();
        let budget_json = to_canonical_json(&budget_entry).expect("budget json");
        let budget_rt = BudgetLedgerEntryV1::from_json_str(&budget_json).expect("budget rt");
        assert_eq!(budget_entry, budget_rt);

        // 5. attestation_event.v1
        let mut attest_event = AttestationEventV1 {
            schema_version: SCHEMA_ATTESTATION_EVENT_V1.to_string(),
            seq: 1,
            event_kind: AttestationKindV1::PolicyDecision,
            claim_id: "claim-1".to_string(),
            payload_digest_blake3: receipt.receipt_digest_blake3.clone(),
            items_checked: 1,
            prev_hash_blake3: ZERO_HASH_HEX.to_string(),
            merkle_root_blake3: blake3_hex(b"merkle-leaf-1"),
            timestamp_unix: 1_765_324_802,
            witness_signatures: vec![],
            event_hash_blake3: String::new(),
        };
        attest_event.event_hash_blake3 = attest_event.compute_hash_hex();
        let attest_json = to_canonical_json(&attest_event).expect("attest json");
        let attest_rt = AttestationEventV1::from_json_str(&attest_json).expect("attest rt");
        assert_eq!(attest_event, attest_rt);

        // 6. trajectory_atif.v1
        let mut traj = TrajectoryAtifV1 {
            schema_version: SCHEMA_TRAJECTORY_ATIF_V1.to_string(),
            atif_version: ATIF_SPEC_VERSION.to_string(),
            trajectory_id: "traj-1".to_string(),
            prompt_template_blake3: blake3_hex(b"prompt-v1"),
            writer_records: vec![
                "message_edits".to_string(),
                "raw_message".to_string(),
                "prompt_template_blake3".to_string(),
                "policy_decision_digest".to_string(),
                "quiescent_cow_root".to_string(),
            ],
            max_sensitivity: SensitivityZone::ZoneB,
            outcome_grounded_durable: true,
            logbook_index_bytes: 512,
            steps: vec![AtifStepV1 {
                step_id: 1,
                actor: "agent".to_string(),
                raw_message: "check tests".to_string(),
                message_edits: vec![],
                policy_decision_digest: receipt.receipt_digest_blake3.clone(),
                quiescent_cow_root_blake3: blake3_hex(b"cow-root-1"),
                sensitivity: SensitivityZone::ZoneB,
                redacted: false,
                timestamp_unix: 1_765_324_803,
            }],
            final_cow_root_blake3: blake3_hex(b"cow-root-1"),
            trajectory_digest_blake3: String::new(),
        };
        traj.trajectory_digest_blake3 = traj.compute_digest_hex();
        let traj_json = to_canonical_json(&traj).expect("traj json");
        let traj_rt = TrajectoryAtifV1::from_json_str(&traj_json).expect("traj rt");
        assert_eq!(traj, traj_rt);
    }

    #[test]
    fn negative_unknown_schema_version_fails_closed() {
        let mut bundle = sample_policy_bundle();
        bundle.schema_version = "policy_bundle.v2".to_string();
        let raw = serde_json::to_string(&bundle).expect("ser");
        let err = PolicyBundleV1::from_json_str(&raw).expect_err("must reject v2");
        assert!(matches!(
            err,
            ContractError::UnsupportedSchemaVersion { .. }
        ));

        let bad_grant = r#"{
            "schema_version": "capability_grant.v99",
            "grant_id": "g1",
            "issuer": "h",
            "subject": "a",
            "allowed_actions": ["fs.read"],
            "allowed_path_prefixes": ["/workspace"],
            "max_sensitivity": "zone_a",
            "max_trust_tier": "L1_STAGE_GATED",
            "outward_allowed": false,
            "money_allowed": false,
            "max_uses": 1,
            "expires_at_unix": 100
        }"#;
        assert!(matches!(
            CapabilityGrantV1::from_json_str(bad_grant),
            Err(ContractError::UnsupportedSchemaVersion { .. })
        ));
    }

    #[test]
    fn negative_grant_widening_and_outward_l3_rejected() {
        let parent = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "parent".to_string(),
            parent_grant_id: None,
            issuer: "human".to_string(),
            subject: "agent".to_string(),
            allowed_actions: vec!["fs.read".to_string()],
            allowed_path_prefixes: vec!["/workspace/repo".to_string()],
            max_sensitivity: SensitivityZone::ZoneB,
            max_trust_tier: TrustTier::L2FinalGate,
            outward_allowed: false,
            money_allowed: false,
            max_uses: 2,
            expires_at_unix: 1000,
            signature_hex: None,
            issuer_pubkey_hex: None,
        };

        let mut widened_path = parent.clone();
        widened_path.grant_id = "child-escape".to_string();
        widened_path.allowed_path_prefixes = vec!["/workspace/repo2".to_string()];
        assert!(matches!(
            parent.narrow(&widened_path),
            Err(ContractError::ScopeWideningRejected(_))
        ));

        let mut outward_l3 = parent.clone();
        outward_l3.outward_allowed = true;
        outward_l3.max_trust_tier = TrustTier::L3BoundedAuto;
        assert!(matches!(
            outward_l3.validate(),
            Err(ContractError::ScopeWideningRejected(_))
        ));
    }

    #[test]
    fn negative_sensitivity_downgrade_and_logbook_cap_rejected() {
        // O94 T-SENS-MONO: ZoneC input cannot distill to ZoneA or ZoneB output
        let err = SensitivityZone::check_distillation_output(
            &[SensitivityZone::ZoneA, SensitivityZone::ZoneC],
            SensitivityZone::ZoneB,
        )
        .expect_err("must reject ZoneC -> ZoneB downgrade");
        assert!(matches!(
            err,
            ContractError::SensitivityDowngradeDenied { .. }
        ));

        // O94 T-INDEX-CAP: > 2048 bytes rejected
        let mut traj = TrajectoryAtifV1 {
            schema_version: SCHEMA_TRAJECTORY_ATIF_V1.to_string(),
            atif_version: ATIF_SPEC_VERSION.to_string(),
            trajectory_id: "traj-big".to_string(),
            prompt_template_blake3: blake3_hex(b"p"),
            writer_records: vec![],
            max_sensitivity: SensitivityZone::ZoneA,
            outcome_grounded_durable: true,
            logbook_index_bytes: 2049,
            steps: vec![],
            final_cow_root_blake3: ZERO_HASH_HEX.to_string(),
            trajectory_digest_blake3: String::new(),
        };
        traj.trajectory_digest_blake3 = traj.compute_digest_hex();
        assert!(matches!(
            traj.validate(),
            Err(ContractError::LogbookIndexCapExceeded { .. })
        ));
    }

    #[test]
    fn red_s6_empty_and_non_durable_atif_trajectories_rejected() {
        let mut empty = TrajectoryAtifV1 {
            schema_version: SCHEMA_TRAJECTORY_ATIF_V1.to_string(),
            atif_version: ATIF_SPEC_VERSION.to_string(),
            trajectory_id: "traj-empty".to_string(),
            prompt_template_blake3: blake3_hex(b"p"),
            writer_records: vec![],
            max_sensitivity: SensitivityZone::ZoneA,
            outcome_grounded_durable: true,
            logbook_index_bytes: 128,
            steps: vec![],
            final_cow_root_blake3: ZERO_HASH_HEX.to_string(),
            trajectory_digest_blake3: String::new(),
        };
        empty.trajectory_digest_blake3 = empty.compute_digest_hex();
        assert!(
            matches!(empty.validate(), Err(ContractError::InvalidField(_))),
            "empty steps trajectory must be rejected, got {:?}",
            empty.validate()
        );

        let mut non_durable = TrajectoryAtifV1 {
            schema_version: SCHEMA_TRAJECTORY_ATIF_V1.to_string(),
            atif_version: ATIF_SPEC_VERSION.to_string(),
            trajectory_id: "traj-non-durable".to_string(),
            prompt_template_blake3: blake3_hex(b"p"),
            writer_records: vec![],
            max_sensitivity: SensitivityZone::ZoneA,
            outcome_grounded_durable: false,
            logbook_index_bytes: 128,
            steps: vec![AtifStepV1 {
                step_id: 1,
                actor: "agent".to_string(),
                raw_message: "hi".to_string(),
                message_edits: vec![],
                policy_decision_digest: blake3_hex(b"d"),
                quiescent_cow_root_blake3: blake3_hex(b"c"),
                sensitivity: SensitivityZone::ZoneA,
                redacted: false,
                timestamp_unix: 100,
            }],
            final_cow_root_blake3: blake3_hex(b"c"),
            trajectory_digest_blake3: String::new(),
        };
        non_durable.trajectory_digest_blake3 = non_durable.compute_digest_hex();
        assert!(
            matches!(non_durable.validate(), Err(ContractError::InvalidField(_))),
            "outcome_grounded_durable=false must be rejected, got {:?}",
            non_durable.validate()
        );
    }

    #[test]
    fn fixlist_r11_plain15_plain16_grant_narrow_option_domain_sep_and_subnormals() {
        let parent = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "g-p".to_string(),
            parent_grant_id: None,
            issuer: "human".to_string(),
            subject: "agent:alpha".to_string(),
            allowed_actions: vec!["fs.read".to_string()],
            allowed_path_prefixes: vec!["/workspace/repo".to_string()],
            max_sensitivity: SensitivityZone::ZoneB,
            max_trust_tier: TrustTier::L2FinalGate,
            outward_allowed: false,
            money_allowed: false,
            max_uses: 2,
            expires_at_unix: 1000,
            signature_hex: None,
            issuer_pubkey_hex: None,
        };
        let mut trav = parent.clone();
        trav.grant_id = "g-trav".to_string();
        trav.allowed_path_prefixes = vec!["/workspace/repo/../../etc".to_string()];
        assert!(parent.narrow(&trav).is_err());

        let mut widen_subj = parent.clone();
        widen_subj.grant_id = "g-subj".to_string();
        widen_subj.subject = "*".to_string();
        assert!(parent.narrow(&widen_subj).is_err());

        let mut empty_parent = parent.clone();
        empty_parent.allowed_path_prefixes = vec![String::new()];
        assert!(empty_parent.narrow(&parent).is_err());

        // Plain #15: None vs Some("") and None vs Some(0.0) must never collide
        let mut g_some_empty = parent.clone();
        g_some_empty.parent_grant_id = Some(String::new());
        assert_ne!(parent.signing_bytes(), g_some_empty.signing_bytes());

        let e_none = BudgetLedgerEntryV1 {
            schema_version: SCHEMA_BUDGET_LEDGER_V1.to_string(),
            wal_id: None,
            seq: 1,
            pool_id: "p".to_string(),
            parent_pool_id: None,
            lease_id: "l".to_string(),
            lease_epoch: 1,
            op: BudgetOpV1::Reserve,
            amount_microusd: 1,
            calls: 1,
            tokens: 1,
            trust_tier_after: None,
            martingale_wealth: None,
            init_config: None,
            martingale_state: None,
            prev_hash_blake3: ZERO_HASH_HEX.to_string(),
            entry_hash_blake3: String::new(),
            timestamp_unix: 1,
        };
        let mut e_some_zero = e_none.clone();
        e_some_zero.martingale_wealth = Some(0.0);
        assert_ne!(e_none.compute_hash_hex(), e_some_zero.compute_hash_hex());
        let mut e_some_empty_parent = e_none.clone();
        e_some_empty_parent.parent_pool_id = Some(String::new());
        assert_ne!(
            e_none.compute_hash_hex(),
            e_some_empty_parent.compute_hash_hex()
        );

        // Plain #16: subnormal p0/alpha rejected
        let mut sub_bundle = sample_policy_bundle();
        sub_bundle.p0_null_violation_rate = 1e-309;
        assert!(sub_bundle.validate().is_err());
        let mut sub_alpha = sample_policy_bundle();
        sub_alpha.alpha = 1e-309;
        assert!(sub_alpha.validate().is_err());
    }

    #[test]
    fn h4_3_budget_ledger_schema_matches_wal_id_and_ops() {
        let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/v1/budget_ledger.v1.schema.json");
        let raw = std::fs::read_to_string(&schema_path).expect("read budget_ledger schema");
        let parsed: serde_json::Value =
            serde_json::from_str(&raw).expect("parse budget_ledger schema");
        let wal_pattern = parsed["properties"]["wal_id"]["pattern"]
            .as_str()
            .expect("wal_id pattern present");
        assert_eq!(wal_pattern, "^[0-9a-fA-F]{64}$");

        let ops: Vec<&str> = parsed["properties"]["op"]["enum"]
            .as_array()
            .expect("op enum array")
            .iter()
            .map(|v| v.as_str().expect("op enum string"))
            .collect();
        for expected_op in [
            "init_pool",
            "reserve",
            "settle",
            "release",
            "observe_outcome",
            "demote_trust",
            "human_promote_trust",
        ] {
            assert!(
                ops.contains(&expected_op),
                "budget_ledger.v1.schema.json missing op '{expected_op}'"
            );
        }
    }
}
