#![forbid(unsafe_code)]

pub mod authority;
pub mod effects;
pub mod error;
pub mod grants;
pub mod ir;
pub mod path;

pub use authority::{AuthorityRecord, AuthorityResolution, SourceAuthorityRank, resolve_authority_update};
pub use effects::{FoldedEffects, MediationEffect, MediationStage, fold_effects, validate_hook_declarations};
pub use error::PolicyError;
pub use grants::{GrantUsageStore, verify_grant_signature};
pub use ir::{ActionRequest, PolicyIr};
pub use path::{CanonicalPosixPath, MAX_PATH_BYTES, glob_match_bytes};

#[cfg(test)]
mod tests {
    use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

    use proptest::prelude::*;
    use thesmos_contracts::{
        CapabilityGrantV1, DecisionOutcome, HookDeclarationV1, PolicyBundleV1, PolicyRuleV1,
        RuleEffect, SCHEMA_CAPABILITY_GRANT_V1, SCHEMA_POLICY_BUNDLE_V1, SCHEMA_POLICY_DESCRIBE_V1,
        SensitivityZone, TrustTier, to_canonical_json,
    };

    use super::*;

    // Isolates microsecond timing tests from concurrent CPU-heavy proptest/storm tests
    // inside the same test binary without weakening any latency ceiling.
    static TIMING_ISOLATION_LOCK: RwLock<()> = RwLock::new(());

    fn shared_test_guard() -> RwLockReadGuard<'static, ()> {
        TIMING_ISOLATION_LOCK
            .read()
            .unwrap_or_else(|err| err.into_inner())
    }

    fn exclusive_timing_guard() -> RwLockWriteGuard<'static, ()> {
        TIMING_ISOLATION_LOCK
            .write()
            .unwrap_or_else(|err| err.into_inner())
    }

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
            trusted_grant_issuers: std::collections::BTreeSet::new(),
        }
    }

    #[test]
    fn deny_by_default_and_deny_overrides_allow() {
        let _guard = shared_test_guard();
        use ed25519_dalek::{Signer, SigningKey};
        use thesmos_contracts::bytes_to_hex;

        let issuer_key = SigningKey::from_bytes(&[19u8; 32]);
        let issuer_pk_hex = bytes_to_hex(&issuer_key.verifying_key().to_bytes());
        let mut bundle = standard_bundle();
        bundle.trusted_grant_issuers.insert(issuer_pk_hex.clone());
        let ir = PolicyIr::compile(bundle).expect("compile");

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

        // Valid signed grant with GrantUsageStore succeeds
        let mut grant = CapabilityGrantV1 {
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
            expires_at_unix: 2_500_000_000,
            signature_hex: None,
            issuer_pubkey_hex: Some(issuer_pk_hex),
        };
        let sig = issuer_key.sign(&grant.signing_bytes());
        grant.signature_hex = Some(bytes_to_hex(&sig.to_bytes()));
        let mut store = GrantUsageStore::in_memory();
        let granted = ir.evaluate_with_grants(
            &ActionRequest {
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
            },
            None,
            Some(&mut store),
        );
        assert_eq!(granted.decision, DecisionOutcome::Allow);
    }

    #[test]
    fn adversarial_path_traversal_null_bytes_and_symlink_escapes_rejected() {
        let _guard = shared_test_guard();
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
        let _guard = shared_test_guard();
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
        let _guard = shared_test_guard();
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
        let _guard = exclusive_timing_guard();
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
        // Warm up, then take the median of 5 batches of 200 evals (1,000 total) so a single
        // OS preemption during concurrent storm tests in the same binary does not flake.
        let _ = ir.evaluate(&req);
        let batch = 200u64;
        let mut batch_means = [0.0f64; 5];
        for slot in &mut batch_means {
            let t0 = std::time::Instant::now();
            for _ in 0..batch {
                let r = ir.evaluate(&req);
                assert_eq!(r.decision, DecisionOutcome::Allow);
            }
            *slot = t0.elapsed().as_micros() as f64 / batch as f64;
        }
        batch_means.sort_by(|a, b| a.total_cmp(b));
        let mean_us = batch_means[2];
        assert!(
            mean_us < 50.0,
            "PolicyIR mean eval latency {mean_us:.2}us exceeded 50us ceiling"
        );
    }

    #[test]
    fn o94_six_rank_authority_prevents_recency_overwrite() {
        let _guard = shared_test_guard();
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

    #[test]
    fn red_s3_unsigned_and_untrusted_grants_are_denied() {
        let _guard = shared_test_guard();
        use ed25519_dalek::{Signer, SigningKey};
        use thesmos_contracts::bytes_to_hex;

        let trusted_key = SigningKey::from_bytes(&[21u8; 32]);
        let untrusted_key = SigningKey::from_bytes(&[22u8; 32]);

        let mut bundle = standard_bundle();
        bundle
            .trusted_grant_issuers
            .insert(bytes_to_hex(&trusted_key.verifying_key().to_bytes()));
        let ir = PolicyIr::compile(bundle).expect("compile");

        // 1. Unsigned grant MUST be denied
        let unsigned_grant = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "g-unsigned".to_string(),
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
            issuer_pubkey_hex: None,
        };
        let rcpt_unsigned = ir.evaluate(&ActionRequest {
            request_id: "s3-unsigned".to_string(),
            event: "PreToolUse".to_string(),
            principal: "agent:builder".to_string(),
            action: "proc.exec".to_string(),
            resource: "/workspace/build.sh".to_string(),
            trust_tier: TrustTier::L2FinalGate,
            sensitivity: SensitivityZone::ZoneA,
            symlink_escape_marker: false,
            grant: Some(unsigned_grant),
            now_unix: 100,
        });
        assert_eq!(
            rcpt_unsigned.decision,
            DecisionOutcome::Deny,
            "unsigned grant MUST be denied, got {:?}",
            rcpt_unsigned.decision
        );

        // 2. Grant signed by UNTRUSTED key MUST be denied
        let mut untrusted_grant = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "g-untrusted".to_string(),
            parent_grant_id: None,
            issuer: "attacker".to_string(),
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
            issuer_pubkey_hex: Some(bytes_to_hex(&untrusted_key.verifying_key().to_bytes())),
        };
        let bad_sig = untrusted_key.sign(&untrusted_grant.signing_bytes());
        untrusted_grant.signature_hex = Some(bytes_to_hex(&bad_sig.to_bytes()));
        let rcpt_untrusted = ir.evaluate(&ActionRequest {
            request_id: "s3-untrusted".to_string(),
            event: "PreToolUse".to_string(),
            principal: "agent:builder".to_string(),
            action: "proc.exec".to_string(),
            resource: "/workspace/build.sh".to_string(),
            trust_tier: TrustTier::L2FinalGate,
            sensitivity: SensitivityZone::ZoneA,
            symlink_escape_marker: false,
            grant: Some(untrusted_grant),
            now_unix: 100,
        });
        assert_eq!(
            rcpt_untrusted.decision,
            DecisionOutcome::Deny,
            "grant signed by untrusted key MUST be denied, got {:?}",
            rcpt_untrusted.decision
        );

        // 3. Valid signed max_uses=1 grant from trusted key: allowed on use #1, denied on use #2 (in-memory)
        let trusted_pk_hex = bytes_to_hex(&trusted_key.verifying_key().to_bytes());
        let mut valid_grant = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "g-single-use-mem".to_string(),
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
            expires_at_unix: 2_500_000_000,
            signature_hex: None,
            issuer_pubkey_hex: Some(trusted_pk_hex.clone()),
        };
        let sig = trusted_key.sign(&valid_grant.signing_bytes());
        valid_grant.signature_hex = Some(bytes_to_hex(&sig.to_bytes()));

        let req_valid = ActionRequest {
            request_id: "s3-valid-1".to_string(),
            event: "PreToolUse".to_string(),
            principal: "agent:builder".to_string(),
            action: "proc.exec".to_string(),
            resource: "/workspace/build.sh".to_string(),
            trust_tier: TrustTier::L2FinalGate,
            sensitivity: SensitivityZone::ZoneA,
            symlink_escape_marker: false,
            grant: Some(valid_grant.clone()),
            now_unix: 100,
        };

        // Stateless evaluate without GrantUsageStore denies fail-closed
        let rcpt_no_store = ir.evaluate(&req_valid);
        assert_eq!(rcpt_no_store.decision, DecisionOutcome::Deny);

        let mut mem_store = GrantUsageStore::in_memory();
        assert_eq!(mem_store.remaining_uses(&valid_grant), 1);
        let use1 = ir.evaluate_with_grants(&req_valid, None, Some(&mut mem_store));
        assert_eq!(use1.decision, DecisionOutcome::Allow);
        assert_eq!(mem_store.remaining_uses(&valid_grant), 0);
        let use2 = ir.evaluate_with_grants(&req_valid, None, Some(&mut mem_store));
        assert_eq!(use2.decision, DecisionOutcome::Deny);

        // 4. Durable file-backed GrantUsageStore enforces max_uses=1 across reload
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let store_dir = std::env::temp_dir().join(format!("thesmos-grant-store-{nanos}"));
        std::fs::create_dir_all(&store_dir).expect("mkdir store dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
        let store_path = store_dir.join("usage.jsonl");
        {
            let mut file_store = GrantUsageStore::open_or_create(&store_path).expect("open store");
            let r1 = ir.evaluate_with_grants(&req_valid, None, Some(&mut file_store));
            assert_eq!(r1.decision, DecisionOutcome::Allow);
        }
        {
            let mut reloaded =
                GrantUsageStore::open_or_create(&store_path).expect("reload store");
            assert_eq!(reloaded.remaining_uses(&valid_grant), 0);
            let r2 = ir.evaluate_with_grants(&req_valid, None, Some(&mut reloaded));
            assert_eq!(r2.decision, DecisionOutcome::Deny);
        }
        // Tampered grant store fails closed
        let raw = std::fs::read_to_string(&store_path).expect("read store");
        let tampered = raw.replace("\"used_after\":1", "\"used_after\":0");
        std::fs::write(&store_path, tampered).expect("write tampered");
        assert!(matches!(
            GrantUsageStore::open_or_create(&store_path),
            Err(PolicyError::GrantStoreCorrupted { .. })
        ));
        let _ = std::fs::remove_dir_all(&store_dir);
    }

    fn median_glob_mismatch_us(pat: &[u8], text: &[u8]) -> u128 {
        assert!(!glob_match_bytes(pat, text));
        let mut samples = [0u128; 5];
        for slot in &mut samples {
            let t0 = std::time::Instant::now();
            assert!(!glob_match_bytes(pat, text));
            *slot = t0.elapsed().as_micros();
        }
        samples.sort_unstable();
        samples[2]
    }

    #[test]
    fn m1_path_length_cap_and_linear_time_glob_stress() {
        let _guard = exclusive_timing_guard();
        let too_long = format!("/{}", "a".repeat(MAX_PATH_BYTES));
        assert!(matches!(
            CanonicalPosixPath::parse_raw(too_long.as_bytes()),
            Err(PolicyError::PathTooLong { .. })
        ));

        let at_limit = format!("/{}", "a".repeat(MAX_PATH_BYTES - 1));
        assert!(CanonicalPosixPath::parse_raw(at_limit.as_bytes()).is_ok());

        // Classic backtracking trap: 100,000 'a's against "*a*a*...*a*b" and "*aaa...ab*".
        // Use 1 warmup + median of 5 samples so a single OS scheduling hiccup under host load does not flake.
        let text = vec![b'a'; 100_000];
        let pat_many_stars = format!("{}b", "*a".repeat(200));
        let median_many_us = median_glob_mismatch_us(pat_many_stars.as_bytes(), &text);
        assert!(
            median_many_us < 500,
            "glob_match_bytes median {median_many_us}us on 100k input with 200 stars (ceiling 500us)"
        );

        let pat_mid = format!("*{}b*", "a".repeat(100));
        let median_mid_us = median_glob_mismatch_us(pat_mid.as_bytes(), &text);
        assert!(
            median_mid_us < 5_000,
            "KMP linear glob median {median_mid_us}us on 100k input (ceiling 5000us)"
        );

        // Positive multi-segment matches
        assert!(glob_match_bytes(b"a*b*c", b"axxxbyyyc"));
        assert!(glob_match_bytes(b"a**c", b"ac"));
        assert!(glob_match_bytes(b"*", b""));
        assert!(!glob_match_bytes(b"a*b*c", b"axxxb"));
    }

    #[test]
    fn m6_hook_modified_decision_updates_receipt_reason() {
        let _guard = shared_test_guard();
        let ir = PolicyIr::compile(standard_bundle()).expect("compile");
        let req = ActionRequest {
            request_id: "m6-1".to_string(),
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
        let rcpt = ir.evaluate_with_hooks(
            &req,
            MediationStage::Send,
            &[MediationEffect::SupplyDecision(DecisionOutcome::Deny)],
        );
        assert_eq!(rcpt.decision, DecisionOutcome::Deny);
        assert!(
            rcpt.reason.contains("modified by hook"),
            "expected hook-modified reason, got: {}",
            rcpt.reason
        );
    }

    #[test]
    fn u1_u2_u3_u5_grant_digest_expiry_default_effect_and_fold_commutativity() {
        let _guard = shared_test_guard();
        // U3: default_effect = Permit must fail closed
        let mut bad_bundle = standard_bundle();
        bad_bundle.default_effect = RuleEffect::Permit;
        assert!(PolicyIr::compile(bad_bundle).is_err());

        // U5 / C12: fold_effects is order-independent across ModifyDecision permutations
        let fwd = fold_effects(
            MediationStage::Complete,
            DecisionOutcome::Allow,
            &[
                MediationEffect::ModifyDecision(DecisionOutcome::Deny),
                MediationEffect::ModifyDecision(DecisionOutcome::Escalate),
            ],
        )
        .expect("fwd fold");
        let rev = fold_effects(
            MediationStage::Complete,
            DecisionOutcome::Allow,
            &[
                MediationEffect::ModifyDecision(DecisionOutcome::Escalate),
                MediationEffect::ModifyDecision(DecisionOutcome::Deny),
            ],
        )
        .expect("rev fold");
        assert_eq!(fwd.decision, DecisionOutcome::Deny);
        assert_eq!(fwd.decision, rev.decision);

        // U2: ActionRequest::digest_hex changes when grant changes or is absent
        let key = ed25519_dalek::SigningKey::from_bytes(&[77u8; 32]);
        let pk_hex = thesmos_contracts::bytes_to_hex(&key.verifying_key().to_bytes());
        let mut grant = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "g-u1".to_string(),
            parent_grant_id: None,
            issuer: pk_hex.clone(),
            subject: "agent:builder".to_string(),
            allowed_actions: vec!["proc.exec".to_string()],
            allowed_path_prefixes: vec!["/workspace".to_string()],
            max_sensitivity: SensitivityZone::ZoneB,
            max_trust_tier: TrustTier::L2FinalGate,
            outward_allowed: false,
            money_allowed: false,
            max_uses: 1,
            expires_at_unix: 1,
            signature_hex: None,
            issuer_pubkey_hex: Some(pk_hex.clone()),
        };
        let sig = ed25519_dalek::Signer::sign(&key, &grant.signing_bytes());
        grant.signature_hex = Some(thesmos_contracts::bytes_to_hex(&sig.to_bytes()));

        let req_no_grant = ActionRequest {
            request_id: "u1-1".to_string(),
            event: "PreToolUse".to_string(),
            principal: "agent:builder".to_string(),
            action: "proc.exec".to_string(),
            resource: "/workspace/build.sh".to_string(),
            trust_tier: TrustTier::L2FinalGate,
            sensitivity: SensitivityZone::ZoneA,
            symlink_escape_marker: false,
            grant: None,
            now_unix: 0,
        };
        let mut req_expired_now0 = req_no_grant.clone();
        req_expired_now0.grant = Some(grant);
        assert_ne!(
            req_no_grant.digest_hex(),
            req_expired_now0.digest_hex(),
            "U2: ActionRequest::digest_hex must bind self.grant"
        );

        // U1: omitting now_unix (now_unix=0) MUST NOT bypass expired grant (expires_at_unix=1)
        let mut bundle = standard_bundle();
        bundle.trusted_grant_issuers.insert(pk_hex);
        let ir = PolicyIr::compile(bundle).expect("compile");
        let mut store = GrantUsageStore::in_memory();
        let rcpt = ir.evaluate_with_grants(&req_expired_now0, None, Some(&mut store));
        assert_eq!(rcpt.decision, DecisionOutcome::Deny);
        assert!(rcpt.reason.contains("expired"), "got: {}", rcpt.reason);

        // R8: trailing-slash / double-slash Forbid pattern must still match canonicalized resource
        let mut r8_bundle = standard_bundle();
        r8_bundle.rules.push(PolicyRuleV1 {
            id: "forbid-trailing-slash".to_string(),
            effect: RuleEffect::Forbid,
            event: "*".to_string(),
            principal_pattern: "*".to_string(),
            action_pattern: "*".to_string(),
            resource_pattern: "/workspace//protected/".to_string(),
            min_trust_tier: TrustTier::L0Shadow,
            max_sensitivity: SensitivityZone::ZoneC,
            require_grant: false,
            invariant_ids: vec!["R8".to_string()],
            runtimes: vec!["claude".to_string()],
            summary: "Forbid protected path with trailing slash".to_string(),
        });
        let r8_ir = PolicyIr::compile(r8_bundle).expect("compile r8");
        let r8_rcpt = r8_ir.evaluate(&ActionRequest {
            request_id: "r8-1".to_string(),
            event: "PreToolUse".to_string(),
            principal: "agent:builder".to_string(),
            action: "fs.read".to_string(),
            resource: "/workspace/protected/".to_string(),
            trust_tier: TrustTier::L2FinalGate,
            sensitivity: SensitivityZone::ZoneA,
            symlink_escape_marker: false,
            grant: None,
            now_unix: 100,
        });
        assert_eq!(r8_rcpt.decision, DecisionOutcome::Deny);
        assert_eq!(
            r8_rcpt.matched_rule_ids,
            vec!["forbid-trailing-slash".to_string()]
        );

        // R10: [Abort, ModifyDecision(Deny)] under baseline Allow folds to Abort cleanly
        let abort_fold = fold_effects(
            MediationStage::Complete,
            DecisionOutcome::Allow,
            &[
                MediationEffect::Abort {
                    code: "E1".to_string(),
                    detail: "halt".to_string(),
                },
                MediationEffect::ModifyDecision(DecisionOutcome::Deny),
            ],
        )
        .expect("abort + deny fold");
        assert_eq!(abort_fold.decision, DecisionOutcome::Abort);
    }

    #[test]
    fn devin_b1_b4_forged_nonzero_now_unix_denied_and_concurrent_single_use_grant_atomic() {
        let _guard = shared_test_guard();
        use std::sync::{Arc, Barrier};
        use std::thread;

        use ed25519_dalek::{Signer, SigningKey};
        use thesmos_contracts::bytes_to_hex;

        let key = SigningKey::from_bytes(&[88u8; 32]);
        let pk_hex = bytes_to_hex(&key.verifying_key().to_bytes());
        let mut bundle = standard_bundle();
        bundle.trusted_grant_issuers.insert(pk_hex.clone());
        let ir = Arc::new(PolicyIr::compile(bundle).expect("compile"));

        // Blocking #4: expired grant (expires_at_unix=100) with forged nonzero now_unix=50 MUST DENY.
        let mut expired_grant = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "g-forged-time".to_string(),
            parent_grant_id: None,
            issuer: "human".to_string(),
            subject: "agent:builder".to_string(),
            allowed_actions: vec!["proc.exec".to_string()],
            allowed_path_prefixes: vec!["/workspace".to_string()],
            max_sensitivity: SensitivityZone::ZoneB,
            max_trust_tier: TrustTier::L2FinalGate,
            outward_allowed: false,
            money_allowed: false,
            max_uses: 2,
            expires_at_unix: 100,
            signature_hex: None,
            issuer_pubkey_hex: Some(pk_hex.clone()),
        };
        let exp_sig = key.sign(&expired_grant.signing_bytes());
        expired_grant.signature_hex = Some(bytes_to_hex(&exp_sig.to_bytes()));
        let mut mem_store = GrantUsageStore::in_memory();
        let forged_rcpt = ir.evaluate_with_grants(
            &ActionRequest {
                request_id: "b4-forged-50".to_string(),
                event: "PreToolUse".to_string(),
                principal: "agent:builder".to_string(),
                action: "proc.exec".to_string(),
                resource: "/workspace/build.sh".to_string(),
                trust_tier: TrustTier::L2FinalGate,
                sensitivity: SensitivityZone::ZoneA,
                symlink_escape_marker: false,
                grant: Some(expired_grant),
                now_unix: 50,
            },
            None,
            Some(&mut mem_store),
        );
        assert_eq!(forged_rcpt.decision, DecisionOutcome::Deny);
        assert!(
            forged_rcpt.reason.contains("expired"),
            "expected expired denial, got: {}",
            forged_rcpt.reason
        );

        // Blocking #1: 24 concurrent handles racing on max_uses=1 grant must allow exactly 1, 0 corruption.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("thesmos-grant-race-{nanos}"));
        std::fs::create_dir_all(&dir).expect("mkdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
        let store_path = dir.join("usage.jsonl");

        let mut single_grant = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "g-concurrent-once".to_string(),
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
            expires_at_unix: 2_500_000_000,
            signature_hex: None,
            issuer_pubkey_hex: Some(pk_hex),
        };
        let sig = key.sign(&single_grant.signing_bytes());
        single_grant.signature_hex = Some(bytes_to_hex(&sig.to_bytes()));

        let workers = 24usize;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);
        for idx in 0..workers {
            let ir_c = Arc::clone(&ir);
            let bar = Arc::clone(&barrier);
            let path = store_path.clone();
            let g = single_grant.clone();
            handles.push(thread::spawn(move || {
                let mut store = GrantUsageStore::open_or_create(&path).expect("open store");
                bar.wait();
                ir_c.evaluate_with_grants(
                    &ActionRequest {
                        request_id: format!("race-{idx}"),
                        event: "PreToolUse".to_string(),
                        principal: "agent:builder".to_string(),
                        action: "proc.exec".to_string(),
                        resource: "/workspace/build.sh".to_string(),
                        trust_tier: TrustTier::L2FinalGate,
                        sensitivity: SensitivityZone::ZoneA,
                        symlink_escape_marker: false,
                        grant: Some(g),
                        now_unix: 0,
                    },
                    None,
                    Some(&mut store),
                )
            }));
        }

        let mut allows = 0usize;
        let mut exhausted_denies = 0usize;
        for h in handles {
            let rcpt = h.join().expect("join worker");
            match rcpt.decision {
                DecisionOutcome::Allow => allows += 1,
                DecisionOutcome::Deny => {
                    assert!(
                        rcpt.reason.contains("exhausted"),
                        "unexpected denial reason: {}",
                        rcpt.reason
                    );
                    exhausted_denies += 1;
                }
                other => panic!("unexpected decision {other:?}"),
            }
        }
        assert_eq!(allows, 1, "single-use grant must allow exactly 1 concurrent caller");
        assert_eq!(exhausted_denies, workers - 1);
        let reopened = GrantUsageStore::open_or_create(&store_path).expect("clean reopen");
        assert_eq!(reopened.used_count("g-concurrent-once"), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn devin_r2_n1_grant_store_lock_symlink_flip_and_symlink_state_rejected() {
        let _guard = shared_test_guard();
        use ed25519_dalek::{Signer, SigningKey};
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::sync::{Arc, Barrier};
        use std::thread;
        use thesmos_contracts::{SCHEMA_CAPABILITY_GRANT_V1, bytes_to_hex};

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("thesmos-policy-r2-n1-{nanos}"));
        std::fs::create_dir_all(&dir).expect("mkdir");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
        let store_path = dir.join("usage.jsonl");
        let lock_path = dir.join("usage.jsonl.lock");
        let flip_tmp = dir.join("usage.jsonl.lock.flip-tmp");
        let target_a = dir.join("lock-a");
        let target_b = dir.join("lock-b");
        std::fs::write(&target_a, b"").expect("target a");
        std::fs::write(&target_b, b"").expect("target b");
        symlink(&target_a, &lock_path).expect("initial lock symlink");

        let key = SigningKey::from_bytes(&[23u8; 32]);
        let pk_hex = bytes_to_hex(&key.verifying_key().to_bytes());
        let mut bundle = standard_bundle();
        bundle.rules[0].action_pattern = "proc.exec".to_string();
        bundle.rules[0].require_grant = true;
        bundle.trusted_grant_issuers.insert(pk_hex.clone());
        let ir = Arc::new(PolicyIr::compile(bundle).expect("compile"));

        let mut single_grant = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "g-n1-once".to_string(),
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
            expires_at_unix: 2_500_000_000,
            signature_hex: None,
            issuer_pubkey_hex: Some(pk_hex),
        };
        let sig = key.sign(&single_grant.signing_bytes());
        single_grant.signature_hex = Some(bytes_to_hex(&sig.to_bytes()));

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
            let ir_c = Arc::clone(&ir);
            let bar = Arc::clone(&barrier);
            let path = store_path.clone();
            let g = single_grant.clone();
            handles.push(thread::spawn(move || {
                let mut store = GrantUsageStore::open_or_create(&path).expect("open store");
                bar.wait();
                ir_c.evaluate_with_grants(
                    &ActionRequest {
                        request_id: format!("n1-race-{idx}"),
                        event: "PreToolUse".to_string(),
                        principal: "agent:builder".to_string(),
                        action: "proc.exec".to_string(),
                        resource: "/workspace/build.sh".to_string(),
                        trust_tier: TrustTier::L2FinalGate,
                        sensitivity: SensitivityZone::ZoneA,
                        symlink_escape_marker: false,
                        grant: Some(g),
                        now_unix: 0,
                    },
                    None,
                    Some(&mut store),
                )
            }));
        }

        let mut allows = 0usize;
        let mut exhausted = 0usize;
        for h in handles {
            let rcpt = h.join().expect("join");
            match rcpt.decision {
                DecisionOutcome::Allow => allows += 1,
                DecisionOutcome::Deny => {
                    assert!(rcpt.reason.contains("exhausted"), "got: {}", rcpt.reason);
                    exhausted += 1;
                }
                other => panic!("unexpected decision {other:?}"),
            }
        }
        stop.store(true, Ordering::Relaxed);
        flipper.join().expect("join flipper");
        assert!(flips.load(Ordering::Relaxed) >= 500);
        assert_eq!(allows, 1, "N1 grant store must allow strictly 1 use");
        assert_eq!(exhausted, workers - 1);
        assert_eq!(
            GrantUsageStore::open_or_create(&store_path)
                .expect("reopen")
                .used_count("g-n1-once"),
            1
        );

        // Symlinked usage store path must fail closed without touching victim.
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "VICTIM_GRANT_SENTINEL").expect("write victim");
        let sym_store = dir.join("sym-usage.jsonl");
        symlink(&victim, &sym_store).expect("symlink store");
        assert!(matches!(
            GrantUsageStore::open_or_create(&sym_store),
            Err(PolicyError::Io(_))
        ));
        assert_eq!(
            std::fs::read_to_string(&victim).expect("read victim"),
            "VICTIM_GRANT_SENTINEL"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn devin_r3_1_and_r3_4_grant_store_pinned_root_and_hardlink_rejected() {
        let _guard = shared_test_guard();
        use ed25519_dalek::{Signer, SigningKey};
        use std::os::unix::fs::PermissionsExt;
        use thesmos_contracts::{SCHEMA_CAPABILITY_GRANT_V1, bytes_to_hex};

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let base = std::env::temp_dir().join(format!("thesmos-policy-r3-{nanos}"));
        let state = base.join("state");
        let shadow = base.join("shadow");
        let swap_tmp = base.join("swap-tmp");
        std::fs::create_dir(&base).expect("mkdir base");
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        std::fs::create_dir(&state).expect("mkdir state");
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        std::fs::create_dir(&shadow).expect("mkdir shadow");
        std::fs::set_permissions(&shadow, std::fs::Permissions::from_mode(0o700)).expect("chmod");

        let key = SigningKey::from_bytes(&[77u8; 32]);
        let pk_hex = bytes_to_hex(&key.verifying_key().to_bytes());
        let mut grant = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "r3-single-use".to_string(),
            parent_grant_id: None,
            issuer: "human".to_string(),
            subject: "agent:builder".to_string(),
            allowed_actions: vec!["fs.read".to_string()],
            allowed_path_prefixes: vec!["/probe".to_string()],
            max_sensitivity: SensitivityZone::ZoneB,
            max_trust_tier: TrustTier::L2FinalGate,
            outward_allowed: false,
            money_allowed: false,
            max_uses: 1,
            expires_at_unix: 2_500_000_000,
            signature_hex: None,
            issuer_pubkey_hex: Some(pk_hex),
        };
        grant.signature_hex = Some(bytes_to_hex(&key.sign(&grant.signing_bytes()).to_bytes()));

        // R3-1: Live GrantUsageStore stays pinned to its StateRoot across parent-dir swap.
        let mut store =
            GrantUsageStore::open_or_create(state.join("usage.jsonl")).expect("open store");
        assert_eq!(store.check_and_consume(&grant, 100).expect("first use"), 0);
        std::fs::rename(&state, &swap_tmp).expect("mv state");
        std::fs::rename(&shadow, &state).expect("mv shadow");
        std::fs::rename(&swap_tmp, &shadow).expect("mv old state");
        let second = store.check_and_consume(&grant, 101);
        assert!(
            matches!(second, Err(PolicyError::GrantExhausted { .. })),
            "R3-1: swapped parent dir MUST NOT allow double use of max_uses=1 grant (got {second:?})"
        );
        assert!(!state.join("usage.jsonl").exists());

        // R3-4: Hardlinked grant store (st_nlink == 2) MUST fail closed without mutating victim.
        let victim = shadow.join("victim-usage.jsonl");
        std::fs::hard_link(shadow.join("usage.jsonl"), &victim).expect("hardlink");
        let before = std::fs::read(&victim).expect("read before");
        assert!(GrantUsageStore::open_or_create(shadow.join("usage.jsonl")).is_err());
        let mut g2 = grant.clone();
        g2.grant_id = "r3-hl-probe".to_string();
        assert!(store.check_and_consume(&g2, 102).is_err());
        assert_eq!(std::fs::read(&victim).expect("read after"), before);

        let _ = std::fs::remove_dir_all(&base);
    }

    proptest! {
        #[test]
        fn prop_canonical_path_never_contains_traversal_or_nul(s in ".*") {
            let _guard = shared_test_guard();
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
            let _guard = shared_test_guard();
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
