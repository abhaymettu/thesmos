#![forbid(unsafe_code)]

pub mod capabilities;
pub mod error;
pub mod exec;
pub mod ipc;

pub use capabilities::{OsCapabilityProfile, detect_os_capabilities};
pub use error::MediatorError;
pub use exec::{MediatedExecResult, MediatedExecSpec, execute_single_shot};
pub use ipc::{
    MAX_IPC_FRAME_BYTES, MediatorRpcRequest, MediatorRpcResponse, SessionMediator, call_mediator,
    read_framed_json, write_framed_json,
};

#[cfg(test)]
mod tests {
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

    fn test_bundle() -> PolicyBundleV1 {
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
                resource_pattern: "/bin/echo".to_string(),
                min_trust_tier: TrustTier::L0Shadow,
                max_sensitivity: SensitivityZone::ZoneB,
                require_grant: false,
                invariant_ids: vec!["S1".to_string()],
                runtimes: vec!["claude".to_string()],
                summary: "Allow /bin/echo".to_string(),
            }],
            hooks: vec![],
            p0_null_violation_rate: 0.01,
            alpha: 0.01,
        }
    }

    #[test]
    fn honest_os_capabilities_never_spoof_enforcement() {
        let caps = detect_os_capabilities();
        assert_eq!(caps.schema_version, "thesmos.capabilities.v1");
        if cfg!(target_os = "macos") {
            assert!(caps.reduced_parity);
            assert!(!caps.dynamic_syscall_mediation);
            assert!(!caps.landlock_lsm_active);
            assert!(!caps.kernel_net_isolation);
        }
    }

    #[test]
    fn h1_af_unix_sock_stream_round_trip() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let sock_path = std::env::temp_dir().join(format!("thesmos-ipc-{nanos}.sock"));
        let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
        let ir = PolicyIr::compile(test_bundle()).expect("compile");
        let mediator = SessionMediator::new(ir);

        let handle = thread::spawn(move || {
            mediator.serve_one(&listener).expect("serve one");
        });

        let resp = call_mediator(
            &sock_path,
            &MediatorRpcRequest::EvaluatePolicy {
                request: Box::new(ActionRequest {
                    request_id: "ipc-1".to_string(),
                    event: "PreToolUse".to_string(),
                    principal: "agent:test".to_string(),
                    action: "proc.exec".to_string(),
                    resource: "/bin/echo".to_string(),
                    trust_tier: TrustTier::L1StageGated,
                    sensitivity: SensitivityZone::ZoneA,
                    symlink_escape_marker: false,
                    grant: None,
                    now_unix: 100,
                }),
            },
        )
        .expect("rpc call");

        handle.join().expect("join server");
        let _ = std::fs::remove_file(&sock_path);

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
        let ledger_path = std::env::temp_dir().join(format!("thesmos-exec-{nanos}.jsonl"));
        let ir = PolicyIr::compile(test_bundle()).expect("compile");

        // Permitted command runs and records attested ToolExec event
        let ok = execute_single_shot(
            &ir,
            &MediatedExecSpec {
                principal: "agent:worker".to_string(),
                trust_tier: TrustTier::L1StageGated,
                sensitivity: SensitivityZone::ZoneA,
                grant: None,
                command: vec!["/bin/echo".to_string(), "thesmos-ok".to_string()],
            },
            Some(&ledger_path),
        )
        .expect("exec ok");
        assert!(ok.allowed);
        assert_eq!(ok.exit_code, Some(0));
        assert_eq!(ok.stdout.trim(), "thesmos-ok");

        // Denied command MUST NOT execute and still records PolicyDecision event
        let denied = execute_single_shot(
            &ir,
            &MediatedExecSpec {
                principal: "agent:worker".to_string(),
                trust_tier: TrustTier::L1StageGated,
                sensitivity: SensitivityZone::ZoneA,
                grant: None,
                command: vec!["/bin/sh".to_string(), "-c".to_string(), "echo pwned".to_string()],
            },
            Some(&ledger_path),
        )
        .expect("exec denied");
        assert!(!denied.allowed);
        assert_eq!(denied.exit_code, None);
        assert!(denied.stdout.is_empty());

        let report = verify_ledger_file(&ledger_path, None).expect("ledger valid");
        assert!(report.valid);
        assert_eq!(report.event_count, 2);

        let _ = std::fs::remove_file(&ledger_path);
    }
}
