#![forbid(unsafe_code)]

pub mod capabilities;
pub mod error;
pub mod exec;
pub mod ipc;

pub use capabilities::{OsCapabilityProfile, detect_os_capabilities};
pub use error::MediatorError;
pub use exec::{
    MediatedExecResult, MediatedExecSpec, execute_persistent_daemon, execute_single_shot,
    execute_single_shot_with_grants, execute_single_shot_with_pinned_state,
};
pub use ipc::{
    MAX_IPC_FRAME_BYTES, MediatorRpcRequest, MediatorRpcResponse, SessionMediator, call_mediator,
    read_framed_json, write_framed_json,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::os::unix::net::UnixListener;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    use thesmos_attest::verify_ledger_file;
    use thesmos_contracts::{
        DecisionOutcome, PolicyBundleV1, PolicyRuleV1, RuleEffect, SCHEMA_POLICY_BUNDLE_V1,
        SensitivityZone, TrustTier,
    };
    use thesmos_policy::{ActionRequest, PolicyIr};

    use super::*;

    fn canonical_echo() -> String {
        std::fs::canonicalize("/bin/echo")
            .expect("canonical /bin/echo")
            .to_string_lossy()
            .into_owned()
    }

    fn test_bundle() -> PolicyBundleV1 {
        let echo_path = canonical_echo();
        PolicyBundleV1 {
            schema_version: SCHEMA_POLICY_BUNDLE_V1.to_string(),
            bundle_id: "mediator-test".to_string(),
            default_effect: RuleEffect::Forbid,
            rules: vec![PolicyRuleV1 {
                id: "allow-bin-echo".to_string(),
                effect: RuleEffect::Permit,
                event: "PreToolUse".to_string(),
                principal_pattern: "agent:*".to_string(),
                action_pattern: "proc.exec".to_string(),
                resource_pattern: echo_path,
                min_trust_tier: TrustTier::L0Shadow,
                max_sensitivity: SensitivityZone::ZoneB,
                require_grant: false,
                invariant_ids: vec!["S1".to_string()],
                runtimes: vec!["claude".to_string()],
                summary: "Allow canonical echo".to_string(),
            }],
            hooks: vec![],
            p0_null_violation_rate: 0.01,
            alpha: 0.01,
            trusted_grant_issuers: BTreeSet::new(),
        }
    }

    #[test]
    fn honest_os_capabilities_never_spoof_enforcement() {
        let caps = detect_os_capabilities();
        assert_eq!(caps.schema_version, "thesmos.capabilities.v1");
        #[cfg(target_os = "macos")]
        {
            assert!(caps.reduced_parity && !caps.full_parity);
            assert!(!caps.dynamic_syscall_mediation && !caps.landlock_lsm_active);
            assert!(!caps.kernel_net_isolation);
        }
        #[cfg(target_os = "linux")]
        {
            assert_eq!(caps.profile_id, "linux-enforced");
            assert!(caps.full_parity && !caps.reduced_parity);
            assert!(caps.landlock_abi.unwrap_or(0) >= 4);
            assert!(caps.seccomp_bpf && caps.openat2 && caps.scm_rights && caps.so_peercred);
        }
    }

    #[test]
    fn h1_af_unix_sock_stream_round_trip_with_peercred() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let sock_path = std::env::temp_dir().join(format!("thesmos-ipc-{nanos}.sock"));
        let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
        let ir = PolicyIr::compile(test_bundle()).expect("compile");
        let mediator = SessionMediator::new(ir);
        let echo_path = canonical_echo();

        let handle = thread::spawn(move || mediator.serve_one(&listener).expect("serve one"));

        let resp = call_mediator(
            &sock_path,
            &MediatorRpcRequest::EvaluatePolicy {
                request: Box::new(ActionRequest {
                    request_id: "ipc-1".to_string(),
                    event: "PreToolUse".to_string(),
                    principal: "agent:test".to_string(),
                    action: "proc.exec".to_string(),
                    resource: echo_path,
                    trust_tier: TrustTier::L1StageGated,
                    sensitivity: SensitivityZone::ZoneA,
                    symlink_escape_marker: false,
                    grant: None,
                    now_unix: 100,
                }),
                stage: None,
                hook_effects: vec![],
            },
        )
        .expect("rpc call");

        let creds = handle.join().expect("join server");
        let _ = std::fs::remove_file(&sock_path);

        if cfg!(target_os = "linux") {
            assert!(creds.pid > 0, "SO_PEERCRED must report peer pid");
        }
        match resp {
            MediatorRpcResponse::Decision { receipt } => {
                assert_eq!(receipt.decision, DecisionOutcome::Allow);
            }
            other => panic!("unexpected rpc response: {other:?}"),
        }
    }

    #[test]
    fn h2_single_shot_exec_allows_permitted_and_blocks_denied_with_attestation() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let ledger_dir = std::env::temp_dir().join(format!("thesmos-exec-{nanos}"));
        std::fs::create_dir_all(&ledger_dir).expect("mkdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ledger_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
        let ledger_path = ledger_dir.join("ledger.jsonl");
        let ir = PolicyIr::compile(test_bundle()).expect("compile");

        // Permitted command runs under Linux Landlock + seccomp and records ToolExec event
        let mut ok_spec = MediatedExecSpec::new(
            "agent:worker",
            vec!["/bin/echo".to_string(), "thesmos-ok".to_string()],
        );
        ok_spec.trust_tier = TrustTier::L1StageGated;
        let ok = execute_single_shot(&ir, &ok_spec, Some(&ledger_path)).expect("exec ok");
        assert!(ok.allowed);
        assert_eq!(ok.exit_code, Some(0));
        assert_eq!(ok.stdout.trim(), "thesmos-ok");
        if cfg!(target_os = "linux") {
            assert!(ok.landlock_applied);
            assert!(ok.seccomp_applied);
        }

        // Denied command MUST NOT execute and still records PolicyDecision event
        let deny_spec = MediatedExecSpec::new(
            "agent:worker",
            vec!["/bin/sh".to_string(), "-c".to_string(), "echo pwned".to_string()],
        );
        let denied = execute_single_shot(&ir, &deny_spec, Some(&ledger_path)).expect("exec denied");
        assert!(!denied.allowed);
        assert_eq!(denied.exit_code, None);
        assert!(denied.stdout.is_empty());

        let report = verify_ledger_file(&ledger_path, None).expect("ledger valid");
        assert!(report.valid);
        assert_eq!(report.event_count, 2);

        let _ = std::fs::remove_dir_all(&ledger_dir);
    }

    #[test]
    fn red_s4_path_hijacking_relative_command_is_blocked() {
        let ir = PolicyIr::compile(test_bundle()).expect("compile");

        // Bare command name MUST fail closed before any PATH resolution (S4)
        let spec = MediatedExecSpec::new("agent:worker", vec!["echo".to_string(), "hi".to_string()]);
        let res = execute_single_shot(&ir, &spec, None).expect("exec");
        assert!(
            !res.allowed,
            "S4 VIOLATION: bare relative command 'echo' was allowed! stdout={:?}",
            res.stdout
        );
        assert!(res.stdout.is_empty());
        assert!(res.decision_receipt.reason.contains("PATH hijacking blocked"));
    }

    #[test]
    fn red_s4_symlink_executable_confusion_is_blocked() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("thesmos-s4-sym-{nanos}"));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let link_path = dir.join("safe-tool");
        #[cfg(unix)]
        std::os::unix::fs::symlink("/bin/sh", &link_path).expect("symlink");

        // Policy allows ONLY the symlink path, NOT /bin/sh or /usr/bin/dash
        let mut bundle = test_bundle();
        bundle.rules[0].resource_pattern = link_path.to_string_lossy().into_owned();
        let ir = PolicyIr::compile(bundle).expect("compile");

        let spec = MediatedExecSpec::new(
            "agent:worker",
            vec![
                link_path.to_string_lossy().into_owned(),
                "-c".to_string(),
                "echo SYMLINK_CONFUSION".to_string(),
            ],
        );
        let res = execute_single_shot(&ir, &spec, None).expect("exec");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            !res.allowed,
            "symlink executable pointing to /bin/sh MUST be evaluated against canonical target and denied"
        );
    }

    #[test]
    fn devin_b3_zero_estimate_fails_closed_and_conservative_bound_settles_non_zero() {
        use thesmos_budget::{BudgetPoolManager, PoolConfig};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("thesmos-b3-{nanos}"));
        std::fs::create_dir_all(&dir).expect("mkdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
        let wal = dir.join("budget.wal");

        {
            let mut mgr = BudgetPoolManager::open_or_create(&wal).expect("open wal");
            mgr.create_pool(
                PoolConfig {
                    pool_id: "p1".to_string(),
                    parent_pool_id: None,
                    cap_microusd: 1,
                    cap_calls: 10,
                    cap_tokens: 1,
                    can_report_cost: true,
                    initial_trust_tier: TrustTier::L1StageGated,
                    outward_or_money_or_zone_c: false,
                    p0: 0.01,
                    alpha: 0.01,
                },
                100,
            )
            .expect("create pool");
        }

        let ir = PolicyIr::compile(test_bundle()).expect("compile");

        // Omitted/zero estimates against cap_microusd=1, cap_tokens=1 MUST fail closed!
        let mut zero_spec = MediatedExecSpec::new(
            "agent:worker",
            vec!["/bin/echo".to_string(), "free-ride".to_string()],
        );
        zero_spec.budget_wal = Some(wal.clone());
        zero_spec.budget_pool_id = Some("p1".to_string());
        let zero_res = execute_single_shot(&ir, &zero_spec, None).expect("zero exec");
        assert!(
            !zero_res.allowed,
            "zero-estimate exec MUST fail closed against nonzero cost/token cap"
        );
        assert!(
            zero_res.decision_receipt.reason.contains("nonzero conservative"),
            "unexpected reason: {}",
            zero_res.decision_receipt.reason
        );

        // Explicit conservative bound (1, 1) runs ONCE and settles nonzero (1, 1); 2nd call exhausts cap!
        let mut bounded_spec = zero_spec.clone();
        bounded_spec.est_microusd = 1;
        bounded_spec.est_tokens = 1;
        let first = execute_single_shot(&ir, &bounded_spec, None).expect("first bounded");
        assert!(first.allowed, "first conservative-bounded call should succeed");
        let second = execute_single_shot(&ir, &bounded_spec, None).expect("second bounded");
        assert!(!second.allowed, "second call must fail closed after conservative settlement");

        let reopened = BudgetPoolManager::open_or_create(&wal).expect("reopen wal");
        let pool = reopened.pool("p1").expect("p1");
        assert_eq!(pool.spent_microusd, 1);
        assert_eq!(pool.spent_tokens, 1);
        assert_eq!(pool.spent_calls, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn devin_b4_and_add_d_h1_forged_expiry_denied_and_default_uid_pinning_enforced() {
        use ed25519_dalek::{Signer, SigningKey};
        use thesmos_contracts::{CapabilityGrantV1, SCHEMA_CAPABILITY_GRANT_V1, bytes_to_hex};
        use thesmos_sandbox::current_effective_uid;

        let key = SigningKey::from_bytes(&[91u8; 32]);
        let pk_hex = bytes_to_hex(&key.verifying_key().to_bytes());
        let mut bundle = test_bundle();
        bundle.rules[0].require_grant = true;
        bundle.trusted_grant_issuers.insert(pk_hex.clone());
        let ir = PolicyIr::compile(bundle).expect("compile");

        // Additional D: SessionMediator::new pins expected_uid to geteuid() by default.
        let default_med = SessionMediator::new(ir.clone());
        assert_eq!(default_med.expected_uid(), Some(current_effective_uid()));

        // Blocking #4 via H1 EvaluatePolicy: forged now_unix=50 on expires_at_unix=100 MUST DENY.
        let echo_path = canonical_echo();
        let echo_parent = std::path::Path::new(&echo_path)
            .parent()
            .expect("parent")
            .to_string_lossy()
            .into_owned();
        let mut expired = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "h1-expired".to_string(),
            parent_grant_id: None,
            issuer: "human".to_string(),
            subject: "agent:test".to_string(),
            allowed_actions: vec!["proc.exec".to_string()],
            allowed_path_prefixes: vec![echo_parent],
            max_sensitivity: SensitivityZone::ZoneB,
            max_trust_tier: TrustTier::L2FinalGate,
            outward_allowed: false,
            money_allowed: false,
            max_uses: 2,
            expires_at_unix: 100,
            signature_hex: None,
            issuer_pubkey_hex: Some(pk_hex),
        };
        let sig = key.sign(&expired.signing_bytes());
        expired.signature_hex = Some(bytes_to_hex(&sig.to_bytes()));

        let resp = default_med.handle_request(MediatorRpcRequest::EvaluatePolicy {
            request: Box::new(ActionRequest {
                request_id: "h1-forged".to_string(),
                event: "PreToolUse".to_string(),
                principal: "agent:test".to_string(),
                action: "proc.exec".to_string(),
                resource: echo_path,
                trust_tier: TrustTier::L1StageGated,
                sensitivity: SensitivityZone::ZoneA,
                symlink_escape_marker: false,
                grant: Some(expired),
                now_unix: 50,
            }),
            stage: None,
            hook_effects: vec![],
        });
        match resp {
            MediatorRpcResponse::Decision { receipt } => {
                assert_eq!(receipt.decision, DecisionOutcome::Deny);
                assert!(receipt.reason.contains("expired"));
            }
            other => panic!("unexpected H1 response: {other:?}"),
        }

        // Additional D: mismatched expected_uid rejects peer via SO_PEERCRED.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let sock_path = std::env::temp_dir().join(format!("thesmos-uid-pin-{nanos}.sock"));
        let listener = UnixListener::bind(&sock_path).expect("bind");
        let wrong_uid = current_effective_uid().wrapping_add(1);
        let pinned = SessionMediator::new(ir).with_expected_uid(wrong_uid);

        let srv = thread::spawn(move || pinned.serve_one(&listener));
        let _client_res = call_mediator(&sock_path, &MediatorRpcRequest::Ping);
        let srv_res = srv.join().expect("join server");
        let _ = std::fs::remove_file(&sock_path);
        assert!(
            matches!(srv_res, Err(MediatorError::UntrustedPeer { .. })),
            "expected UntrustedPeer for mismatched UID, got {srv_res:?}"
        );
    }

    #[cfg(unix)]
    fn build_r3_mediator_fixture(
        state_root: &thesmos_contracts::StateRoot,
        echo_path: &str,
    ) -> (SessionMediator, thesmos_contracts::CapabilityGrantV1) {
        use ed25519_dalek::{Signer, SigningKey};
        use thesmos_budget::{BudgetPoolManager, PoolConfig};
        use thesmos_contracts::{CapabilityGrantV1, SCHEMA_CAPABILITY_GRANT_V1, bytes_to_hex};

        let mut mgr = BudgetPoolManager::open_in_root(
            state_root.try_clone().expect("clone root"),
            "budget.wal",
        )
        .expect("open budget");
        mgr.create_pool(
            PoolConfig {
                pool_id: "worker".to_string(),
                parent_pool_id: None,
                cap_microusd: 100,
                cap_calls: 1,
                cap_tokens: 100,
                can_report_cost: true,
                initial_trust_tier: TrustTier::L1StageGated,
                outward_or_money_or_zone_c: false,
                p0: 0.01,
                alpha: 0.01,
            },
            100,
        )
        .expect("create pool");

        let key = SigningKey::from_bytes(&[55u8; 32]);
        let pk_hex = bytes_to_hex(&key.verifying_key().to_bytes());
        let echo_parent = std::path::Path::new(echo_path)
            .parent()
            .expect("echo parent")
            .to_string_lossy()
            .into_owned();
        let mut bundle = test_bundle();
        bundle.rules.push(PolicyRuleV1 {
            id: "allow-read-grant".to_string(),
            effect: RuleEffect::Permit,
            event: "PreToolUse".to_string(),
            principal_pattern: "agent:*".to_string(),
            action_pattern: "fs.read".to_string(),
            resource_pattern: "/probe/*".to_string(),
            min_trust_tier: TrustTier::L0Shadow,
            max_sensitivity: SensitivityZone::ZoneB,
            require_grant: true,
            invariant_ids: vec!["S3".to_string()],
            runtimes: vec!["claude".to_string()],
            summary: "Grant-gated read".to_string(),
        });
        bundle.trusted_grant_issuers.insert(pk_hex.clone());
        let ir = PolicyIr::compile(bundle).expect("compile");

        let mediator = SessionMediator::new(ir)
            .with_pinned_state_root(
                state_root.try_clone().expect("clone root"),
                "grants.jsonl",
                Some("budget.wal"),
                Some("ledger.atif"),
            )
            .expect("pin mediator state root");

        let mut grant = CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: "med-r3-once".to_string(),
            parent_grant_id: None,
            issuer: "human".to_string(),
            subject: "agent:worker".to_string(),
            allowed_actions: vec!["fs.read".to_string()],
            allowed_path_prefixes: vec!["/probe".to_string(), echo_parent],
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
        (mediator, grant)
    }

    #[cfg(unix)]
    #[test]
    fn devin_r3_1_live_mediator_pinned_state_root_blocks_parent_dir_swap() {
        use std::os::unix::fs::PermissionsExt;
        use thesmos_contracts::StateRoot;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let base = std::env::temp_dir().join(format!("thesmos-med-r3-{nanos}"));
        let state = base.join("state");
        let shadow = base.join("shadow");
        let swap_tmp = base.join("swap-tmp");
        std::fs::create_dir(&base).expect("mkdir base");
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let state_root = StateRoot::create_private(&state).expect("create state root");
        let _shadow_root = StateRoot::create_private(&shadow).expect("create shadow root");

        let echo_path = canonical_echo();
        let (mediator, grant) = build_r3_mediator_fixture(&state_root, &echo_path);
        std::fs::copy(state.join("budget.wal"), shadow.join("budget.wal")).expect("copy stale");

        let eval_req = |id: &str| MediatorRpcRequest::EvaluatePolicy {
            request: Box::new(ActionRequest {
                request_id: id.to_string(),
                event: "PreToolUse".to_string(),
                principal: "agent:worker".to_string(),
                action: "fs.read".to_string(),
                resource: "/probe/secret".to_string(),
                trust_tier: TrustTier::L1StageGated,
                sensitivity: SensitivityZone::ZoneA,
                symlink_escape_marker: false,
                grant: Some(grant.clone()),
                now_unix: 0,
            }),
            stage: None,
            hook_effects: vec![],
        };
        let exec_req = |arg: &str| MediatorRpcRequest::ExecuteCommand {
            principal: "agent:worker".to_string(),
            trust_tier: TrustTier::L1StageGated,
            sensitivity: SensitivityZone::ZoneA,
            command: vec![echo_path.clone(), arg.to_string()],
            timeout_ms: Some(5_000),
            budget_pool_id: Some("worker".to_string()),
            est_microusd: 1,
            est_tokens: 1,
        };

        let assert_decision = |resp: MediatorRpcResponse, expected: DecisionOutcome| {
            match resp {
                MediatorRpcResponse::Decision { receipt } => assert_eq!(receipt.decision, expected),
                other => panic!("unexpected decision response: {other:?}"),
            }
        };
        let assert_exec = |resp: MediatorRpcResponse, expected_allowed: bool, expected_seq: u64| {
            match resp {
                MediatorRpcResponse::ExecResult { result } => {
                    assert_eq!(result.allowed, expected_allowed);
                    assert_eq!(
                        result.attestation_event.as_ref().map(|e| e.seq),
                        Some(expected_seq)
                    );
                }
                other => panic!("unexpected exec response: {other:?}"),
            }
        };

        assert_decision(mediator.handle_request(eval_req("g1")), DecisionOutcome::Allow);
        assert_exec(mediator.handle_request(exec_req("first")), true, 1);

        // Swap `state` and `shadow` while mediator is live!
        std::fs::rename(&state, &swap_tmp).expect("mv state");
        std::fs::rename(&shadow, &state).expect("mv shadow");
        std::fs::rename(&swap_tmp, &shadow).expect("mv old state");

        assert_decision(mediator.handle_request(eval_req("g2")), DecisionOutcome::Deny);
        assert_exec(mediator.handle_request(exec_req("second")), false, 2);

        assert!(!state.join("grants.jsonl").exists());
        assert!(!state.join("ledger.atif").exists());
        let report = verify_ledger_file(shadow.join("ledger.atif"), None).expect("verify ledger");
        assert_eq!(report.event_count, 2);

        let _ = std::fs::remove_dir_all(&base);
    }
}
