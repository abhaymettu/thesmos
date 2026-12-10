#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use thesmos_budget::HarnessTaxAccumulator;
use thesmos_contracts::{
    DecisionOutcome, HarnessTaxCallSampleV1, PolicyBundleV1, PolicyRuleV1, RuleEffect,
    SCHEMA_POLICY_BUNDLE_V1, SensitivityZone, TrustTier, to_canonical_json,
};
use thesmos_mediator::{
    MediatorRpcRequest, MediatorRpcResponse, SessionMediator, read_framed_json, write_framed_json,
};
use thesmos_policy::{ActionRequest, PolicyIr};

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (sorted.len() - 1) as f64 * (pct / 100.0);
    let lo = idx.floor() as usize;
    let hi = idx.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        sorted[lo] + (sorted[hi] - sorted[lo]) * (idx - lo as f64)
    }
}

fn main() {
    let trials: usize = 200;
    let warmup: usize = 20;

    let bundle = PolicyBundleV1 {
        schema_version: SCHEMA_POLICY_BUNDLE_V1.to_string(),
        bundle_id: "warm-ipc-bench-v1".to_string(),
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
            invariant_ids: vec!["S1".to_string()],
            runtimes: vec!["claude".to_string()],
            summary: "Allow workspace reads".to_string(),
        }],
        hooks: vec![],
        p0_null_violation_rate: 0.01,
        alpha: 0.01,
        trusted_grant_issuers: BTreeSet::new(),
    };
    let ir = PolicyIr::compile(bundle).expect("compile");
    let mediator = SessionMediator::new(ir);

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let sock_path = std::env::temp_dir().join(format!("thesmos-warm-ipc-bench-{nanos}.sock"));
    let listener = UnixListener::bind(&sock_path).expect("bind");

    let server = thread::spawn(move || {
        mediator
            .serve_connection_until_eof(&listener)
            .expect("serve warm connection")
    });

    let mut stream = UnixStream::connect(&sock_path).expect("connect");
    let req = MediatorRpcRequest::EvaluatePolicy {
        request: Box::new(ActionRequest {
            request_id: "warm-1".to_string(),
            event: "PreToolUse".to_string(),
            principal: "agent:builder".to_string(),
            action: "fs.read".to_string(),
            resource: "/workspace/crates/thesmos-policy/src/lib.rs".to_string(),
            trust_tier: TrustTier::L1StageGated,
            sensitivity: SensitivityZone::ZoneA,
            symlink_escape_marker: false,
            grant: None,
            now_unix: 1_765_324_800,
        }),
        stage: None,
        hook_effects: vec![],
    };

    for _ in 0..warmup {
        write_framed_json(&mut stream, &req).expect("warmup write");
        let resp: MediatorRpcResponse = read_framed_json(&mut stream).expect("warmup read");
        assert!(matches!(
            resp,
            MediatorRpcResponse::Decision { receipt } if receipt.decision == DecisionOutcome::Allow
        ));
    }

    let mut samples_ms = Vec::with_capacity(trials);
    for _ in 0..trials {
        let t0 = Instant::now();
        write_framed_json(&mut stream, &req).expect("write");
        let resp: MediatorRpcResponse = read_framed_json(&mut stream).expect("read");
        let dt_ms = t0.elapsed().as_nanos() as f64 / 1_000_000.0;
        assert!(matches!(
            resp,
            MediatorRpcResponse::Decision { receipt } if receipt.decision == DecisionOutcome::Allow
        ));
        samples_ms.push(dt_ms);
    }

    drop(stream);
    let (creds, served) = server.join().expect("join");
    let _ = std::fs::remove_file(&sock_path);
    assert_eq!(served, warmup + trials);

    samples_ms.sort_by(|a, b| a.total_cmp(b));
    let min_ms = (samples_ms[0] * 1000.0).round() / 1000.0;
    let mean_ms = ((samples_ms.iter().sum::<f64>() / samples_ms.len() as f64) * 1000.0).round()
        / 1000.0;
    let p50_ms = (percentile(&samples_ms, 50.0) * 1000.0).round() / 1000.0;
    let p95_ms = (percentile(&samples_ms, 95.0) * 1000.0).round() / 1000.0;
    let p99_ms = (percentile(&samples_ms, 99.0) * 1000.0).round() / 1000.0;
    let max_ms = (samples_ms[samples_ms.len() - 1] * 1000.0).round() / 1000.0;

    // Emit sample HarnessTax cost-decomposition telemetry alongside IPC latency
    let mut tax = HarnessTaxAccumulator::new();
    tax.record_call(&HarnessTaxCallSampleV1 {
        call_index: 1,
        prefix_instructions_tokens: 1200,
        used_tool_schema_tokens: 800,
        unused_tool_schema_tokens: 400,
        accumulated_tool_output_tokens: 0,
        new_output_tokens: 600,
        subagent_overhead_tokens: 0,
    });
    tax.record_call(&HarnessTaxCallSampleV1 {
        call_index: 2,
        prefix_instructions_tokens: 1200,
        used_tool_schema_tokens: 800,
        unused_tool_schema_tokens: 400,
        accumulated_tool_output_tokens: 1500,
        new_output_tokens: 700,
        subagent_overhead_tokens: 0,
    });
    let tax_report = tax.report();

    let report = serde_json::json!({
        "schema_version": "thesmos.warm_ipc_bench.v1",
        "trials": trials,
        "warmup": warmup,
        "peer_pid": creds.pid,
        "peer_uid": creds.uid,
        "min_ms": min_ms,
        "mean_ms": mean_ms,
        "p50_ms": p50_ms,
        "p95_ms": p95_ms,
        "p99_ms": p99_ms,
        "max_ms": max_ms,
        "gate_p99_le_0_45ms": p99_ms <= 0.45,
        "harness_tax_sample": tax_report,
    });
    println!("{}", to_canonical_json(&report).expect("json"));
    assert!(
        p99_ms <= 0.45,
        "warm AF_UNIX mediation p99 {p99_ms}ms exceeded 0.45ms ceiling"
    );
}
