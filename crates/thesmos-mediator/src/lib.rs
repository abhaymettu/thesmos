#![forbid(unsafe_code)]

pub mod capabilities;
pub mod error;
pub mod exec;
pub mod ipc;

pub use capabilities::{OsCapabilityProfile, detect_os_capabilities};
pub use error::MediatorError;
pub use exec::{
    MediatedExecResult, MediatedExecSpec, execute_persistent_daemon, execute_single_shot,
    execute_single_shot_with_grants,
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
        let ledger_path = std::env::temp_dir().join(format!("thesmos-exec-{nanos}.jsonl"));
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

        let _ = std::fs::remove_file(&ledger_path);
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
}
