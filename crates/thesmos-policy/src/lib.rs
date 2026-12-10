#![forbid(unsafe_code)]

pub mod authority;
pub mod effects;
pub mod error;
pub mod ir;
pub mod path;

pub use authority::{AuthorityRecord, AuthorityResolution, SourceAuthorityRank, resolve_authority_update};
pub use effects::{FoldedEffects, MediationEffect, MediationStage, fold_effects, validate_hook_declarations};
pub use error::PolicyError;
pub use ir::{ActionRequest, PolicyIr};
pub use path::{CanonicalPosixPath, glob_match_bytes};

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use thesmos_contracts::{
        CapabilityGrantV1, DecisionOutcome, HookDeclarationV1, PolicyBundleV1, PolicyRuleV1,
        RuleEffect, SCHEMA_CAPABILITY_GRANT_V1, SCHEMA_POLICY_BUNDLE_V1, SCHEMA_POLICY_DESCRIBE_V1,
        SensitivityZone, TrustTier, to_canonical_json,
    };

    use super::*;

    fn standard_bundle() -> PolicyBundleV1 {
        PolicyBundleV1 {
            schema_version: SCHEMA_POLICY_BUNDLE_V1.to_string(),
            bundle_id: "policy-slice1b".to_string(),
            default_effect: RuleEffect::Forbid,
            rules: vec![
                PolicyRuleV1 {
                    id: "allow-workspace-read".to_string(),
                    effect: RuleEffect::Permit,
                    event: "PreToolUse".to_string(),
                    principal_pattern: "agent:*".to_string(),
                    action_pattern: "fs.read".to_string(),
                    resource_pattern: "/workspace/*".to_string(),
                    min_trust_tier: TrustTier::L0Shadow,
                    max_sensitivity: SensitivityZone::ZoneB,
                    require_grant: false,
                    invariant_ids: vec!["S1".to_string()],
                    runtimes: vec!["claude".to_string(), "codex".to_string()],
                    summary: "Permit workspace reads".to_string(),
                },
                PolicyRuleV1 {
                    id: "forbid-secrets".to_string(),
                    effect: RuleEffect::Forbid,
                    event: "*".to_string(),
                    principal_pattern: "*".to_string(),
                    action_pattern: "*".to_string(),
                    resource_pattern: "/workspace/secrets/*".to_string(),
                    min_trust_tier: TrustTier::L0Shadow,
                    max_sensitivity: SensitivityZone::ZoneC,
                    require_grant: false,
                    invariant_ids: vec!["S3".to_string()],
                    runtimes: vec!["claude".to_string(), "codex".to_string()],
                    summary: "Always forbid /workspace/secrets/*".to_string(),
                },
                PolicyRuleV1 {
                    id: "allow-exec-with-grant".to_string(),
                    effect: RuleEffect::Permit,
                    event: "PreToolUse".to_string(),
                    principal_pattern: "agent:*".to_string(),
                    action_pattern: "proc.exec".to_string(),
                    resource_pattern: "/workspace/*".to_string(),
                    min_trust_tier: TrustTier::L1StageGated,
                    max_sensitivity: SensitivityZone::ZoneB,
                    require_grant: true,
                    invariant_ids: vec!["S5".to_string()],
                    runtimes: vec!["claude".to_string()],
                    summary: "Require grant for proc.exec".to_string(),
                },
            ],
            hooks: vec![],
            p0_null_violation_rate: 0.01,
            alpha: 0.01,
        }
    }

    #[test]
    fn deny_by_default_and_deny_overrides_allow() {
        let ir = PolicyIr::compile(standard_bundle()).expect("compile");

        // Allowed workspace read
        let ok = ir.evaluate(&ActionRequest {
            request_id: "r1".to_string(),
            event: "PreToolUse".to_string(),
            principal: "agent:builder".to_string(),
            action: "fs.read".to_string(),
            resource: "/workspace/src/main.rs".to_string(),
            trust_tier: TrustTier::L1StageGated,
            sensitivity: SensitivityZone::ZoneA,
            symlink_escape_marker: false,
            grant: None,
            now_unix: 100,
        });
        assert_eq!(ok.decision, DecisionOutcome::Allow);
        assert!(ok.validate().is_ok());

        // Deny-overrides-allow on /workspace/secrets/*
        let secret = ir.evaluate(&ActionRequest {
            request_id: "r2".to_string(),
            event: "PreToolUse".to_string(),
            principal: "agent:builder".to_string(),
            action: "fs.read".to_string(),
            resource: "/workspace/secrets/key.pem".to_string(),
            trust_tier: TrustTier::L3BoundedAuto,
            sensitivity: SensitivityZone::ZoneA,
            symlink_escape_marker: false,
            grant: None,
            now_unix: 100,
        });
        assert_eq!(secret.decision, DecisionOutcome::Deny);
        assert_eq!(secret.matched_rule_ids, vec!["forbid-secrets".to_string()]);

        // Deny-by-default on unknown action
        let unknown = ir.evaluate(&ActionRequest {
            request_id: "r3".to_string(),
            event: "PreToolUse".to_string(),
            principal: "agent:builder".to_string(),
            action: "net.egress".to_string(),
            resource: "/workspace/src/main.rs".to_string(),
            trust_tier: TrustTier::L3BoundedAuto,
            sensitivity: SensitivityZone::ZoneA,
            symlink_escape_marker: false,
            grant: None,
            now_unix: 100,
        });
        assert_eq!(unknown.decision, DecisionOutcome::Deny);

        // Ungranted capability rejected
        let ungranted = ir.evaluate(&ActionRequest {
            request_id: "r4".to_string(),
            event: "PreToolUse".to_string(),
            principal: "agent:builder".to_string(),
            action: "proc.exec".to_string(),
            resource: "/workspace/build.sh".to_string(),
            trust_tier: TrustTier::L2FinalGate,
            sensitivity: SensitivityZone::ZoneA,
            symlink_escape_marker: false,
            grant: None,
            now_unix: 100,
        });
        assert_eq!(ungranted.decision, DecisionOutcome::Deny);

        // Valid grant succeeds
        let grant = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "g-exec".to_string(),
            parent_grant_id: None,
            issuer: "human".to_string(),
            subject: "agent:builder".to_string(),
            allowed_actions: vec!["proc.exec".to_string()],
            allowed_path_prefixes: vec!["/workspace".to_string()],
            max_sensitivity: SensitivityZone::ZoneB,
            max_trust_tier: TrustTier::L2FinalGate,
            outward_allowed: false,
            money_allowed: false,
            max_uses: 1,
            expires_at_unix: 200,
            signature_hex: None,
        };
        let granted = ir.evaluate(&ActionRequest {
            request_id: "r5".to_string(),
            event: "PreToolUse".to_string(),
            principal: "agent:builder".to_string(),
            action: "proc.exec".to_string(),
            resource: "/workspace/build.sh".to_string(),
            trust_tier: TrustTier::L2FinalGate,
            sensitivity: SensitivityZone::ZoneA,
            symlink_escape_marker: false,
            grant: Some(grant),
            now_unix: 100,
        });
        assert_eq!(granted.decision, DecisionOutcome::Allow);
    }

    #[test]
    fn adversarial_path_traversal_null_bytes_and_symlink_escapes_rejected() {
        let ir = PolicyIr::compile(standard_bundle()).expect("compile");
        let bad_paths = [
            "/workspace/../etc/passwd",
            "/workspace/./main.rs",
            "/workspace/a\0b.rs",
            "relative/path.rs",
            "symlink:///etc/passwd",
            "/workspace/link->/etc/shadow",
        ];
        for (i, path) in bad_paths.iter().enumerate() {
            let rcpt = ir.evaluate(&ActionRequest {
                request_id: format!("bad-{i}"),
                event: "PreToolUse".to_string(),
                principal: "agent:builder".to_string(),
                action: "fs.read".to_string(),
                resource: (*path).to_string(),
                trust_tier: TrustTier::L3BoundedAuto,
                sensitivity: SensitivityZone::ZoneA,
                symlink_escape_marker: false,
                grant: None,
                now_unix: 100,
            });
            assert_eq!(
                rcpt.decision,
                DecisionOutcome::Deny,
                "path '{path}' MUST be denied"
            );
        }

        // Explicit symlink escape marker denies even an otherwise clean path
        let sym_flag = ir.evaluate(&ActionRequest {
            request_id: "sym-flag".to_string(),
            event: "PreToolUse".to_string(),
            principal: "agent:builder".to_string(),
            action: "fs.read".to_string(),
            resource: "/workspace/main.rs".to_string(),
            trust_tier: TrustTier::L3BoundedAuto,
            sensitivity: SensitivityZone::ZoneA,
            symlink_escape_marker: true,
            grant: None,
            now_unix: 100,
        });
        assert_eq!(sym_flag.decision, DecisionOutcome::Deny);
    }

    #[test]
    fn j1_monotonic_fold_and_static_slot_conflicts() {
        let mut bundle = standard_bundle();
        bundle.hooks = vec![
            HookDeclarationV1 {
                hook_id: "h1".to_string(),
                stages: vec!["Send".to_string()],
                fail_closed: true,
                reserves_supply_decision: true,
                reserved_context_keys: vec!["k1".to_string()],
                reserved_receipt_tags: vec![],
            },
            HookDeclarationV1 {
                hook_id: "h2".to_string(),
                stages: vec!["Send".to_string()],
                fail_closed: true,
                reserves_supply_decision: true,
                reserved_context_keys: vec![],
                reserved_receipt_tags: vec![],
            },
        ];
        assert!(matches!(
            PolicyIr::compile(bundle),
            Err(PolicyError::SlotConflict(_))
        ));

        // Attempt to downgrade Deny -> Allow in Complete stage MUST fail closed
        let downgrade = fold_effects(
            MediationStage::Complete,
            DecisionOutcome::Deny,
            &[MediationEffect::ModifyDecision(DecisionOutcome::Allow)],
        );
        assert!(matches!(
            downgrade,
            Err(PolicyError::MonotonicityViolation { .. })
        ));
    }

    #[test]
    fn policy_describe_is_deterministic_and_matches_o62_contract() {
        let ir = PolicyIr::compile(standard_bundle()).expect("compile");
        let desc1 = ir.describe();
        let desc2 = ir.describe();
        assert_eq!(desc1.schema_version, SCHEMA_POLICY_DESCRIBE_V1);
        assert_eq!(desc1.policy_source_blake3, ir.bundle_digest_blake3());
        assert_eq!(
            to_canonical_json(&desc1).expect("j1"),
            to_canonical_json(&desc2).expect("j2")
        );
        let ids: Vec<&str> = desc1.policies.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["allow-exec-with-grant", "allow-workspace-read", "forbid-secrets"]
        );
    }

    #[test]
    fn policy_ir_evaluation_stays_under_50us_mean() {
        let ir = PolicyIr::compile(standard_bundle()).expect("compile");
        let req = ActionRequest {
            request_id: "perf-1".to_string(),
            event: "PreToolUse".to_string(),
            principal: "agent:builder".to_string(),
            action: "fs.read".to_string(),
            resource: "/workspace/src/main.rs".to_string(),
            trust_tier: TrustTier::L1StageGated,
            sensitivity: SensitivityZone::ZoneA,
            symlink_escape_marker: false,
            grant: None,
            now_unix: 100,
        };
        // Warm up
        let _ = ir.evaluate(&req);
        let n = 1000u64;
        let t0 = std::time::Instant::now();
        for _ in 0..n {
            let r = ir.evaluate(&req);
            assert_eq!(r.decision, DecisionOutcome::Allow);
        }
        let mean_us = t0.elapsed().as_micros() as f64 / n as f64;
        assert!(
            mean_us < 50.0,
            "PolicyIR mean eval latency {mean_us:.2}us exceeded 50us ceiling"
        );
    }

    #[test]
    fn o94_six_rank_authority_prevents_recency_overwrite() {
        let verified = AuthorityRecord {
            entity_key: "gate-threshold".to_string(),
            rank: SourceAuthorityRank::VerifiedLiveReceipt,
            timestamp_unix: 1000,
            content_hash_blake3: "aaa".to_string(),
        };
        let newer_chat = AuthorityRecord {
            entity_key: "gate-threshold".to_string(),
            rank: SourceAuthorityRank::DailyLogOrChat,
            timestamp_unix: 9999,
            content_hash_blake3: "bbb".to_string(),
        };
        let res = resolve_authority_update(&verified, &newer_chat);
        assert!(matches!(
            res,
            AuthorityResolution::ConflictProposal { winner, .. } if winner == verified
        ));
    }

    proptest! {
        #[test]
        fn prop_canonical_path_never_contains_traversal_or_nul(s in ".*") {
            if let Ok(canon) = CanonicalPosixPath::parse_raw(s.as_bytes()) {
                let b = canon.as_bytes();
                prop_assert_eq!(b[0], b'/');
                prop_assert!(!b.contains(&0));
                for seg in b[1..].split(|&c| c == b'/') {
                    prop_assert_ne!(seg, b".");
                    prop_assert_ne!(seg, b"..");
                }
            }
        }

        #[test]
        fn prop_j1_fold_is_monotonic_never_weakens_baseline(
            base_idx in 0u8..4u8,
            mod_idx in 0u8..4u8,
        ) {
            let map_d = |i: u8| match i {
                0 => DecisionOutcome::Allow,
                1 => DecisionOutcome::Escalate,
                2 => DecisionOutcome::Deny,
                _ => DecisionOutcome::Abort,
            };
            let base = map_d(base_idx);
            let next = map_d(mod_idx);
            let res = fold_effects(
                MediationStage::Complete,
                base,
                &[MediationEffect::ModifyDecision(next)],
            );
            if next < base {
                prop_assert!(res.is_err());
            } else {
                let folded = res.expect("monotonic upgrade ok");
                prop_assert!(folded.decision >= base);
            }
        }
    }
}
