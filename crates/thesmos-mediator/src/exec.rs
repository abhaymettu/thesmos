#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thesmos_attest::AttestationLedger;
use thesmos_contracts::{
    AttestationEventV1, AttestationKindV1, CapabilityGrantV1, DecisionOutcome, DecisionReceiptV1,
    SensitivityZone, TrustTier, blake3_hex,
};
use thesmos_policy::{ActionRequest, PolicyIr};

use crate::capabilities::{OsCapabilityProfile, detect_os_capabilities};
use crate::error::MediatorError;

#[derive(Debug, Clone)]
pub struct MediatedExecSpec {
    pub principal: String,
    pub trust_tier: TrustTier,
    pub sensitivity: SensitivityZone,
    pub grant: Option<CapabilityGrantV1>,
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediatedExecResult {
    pub mode: String,
    pub allowed: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub output_digest_blake3: String,
    pub decision_receipt: DecisionReceiptV1,
    pub attestation_event: Option<AttestationEventV1>,
    pub os_capabilities: OsCapabilityProfile,
}

/// Launcher-inverted `H2` zero-daemon single-shot mediated command executor.
/// Evaluates `PolicyIr` fail-closed BEFORE spawning any subprocess and emits an attested receipt.
pub fn execute_single_shot(
    policy: &PolicyIr,
    spec: &MediatedExecSpec,
    ledger_path: Option<&Path>,
) -> Result<MediatedExecResult, MediatorError> {
    if spec.command.is_empty() {
        return Err(MediatorError::EmptyCommand);
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    let program = &spec.command[0];
    let resource_path = normalize_command_resource(program);

    let req = ActionRequest {
        request_id: format!("exec-{now_unix}"),
        event: "PreToolUse".to_string(),
        principal: spec.principal.clone(),
        action: "proc.exec".to_string(),
        resource: resource_path,
        trust_tier: spec.trust_tier,
        sensitivity: spec.sensitivity,
        symlink_escape_marker: false,
        grant: spec.grant.clone(),
        now_unix,
    };

    let receipt = policy.evaluate(&req);
    let caps = detect_os_capabilities();

    if receipt.decision != DecisionOutcome::Allow {
        let attest_ev = if let Some(path) = ledger_path {
            let mut ledger = AttestationLedger::open_or_create(path)?;
            Some(ledger.append_event(
                AttestationKindV1::PolicyDecision,
                receipt.receipt_id.clone(),
                receipt.receipt_digest_blake3.clone(),
                receipt.items_checked.max(1),
                now_unix,
            )?)
        } else {
            None
        };
        return Ok(MediatedExecResult {
            mode: "h2_single_shot".to_string(),
            allowed: false,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            output_digest_blake3: blake3_hex(b""),
            decision_receipt: receipt,
            attestation_event: attest_ev,
            os_capabilities: caps,
        });
    }

    let output = Command::new(program).args(&spec.command[1..]).output()?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let mut combined = Vec::with_capacity(output.stdout.len() + output.stderr.len() + 4);
    combined.extend_from_slice(&output.stdout);
    combined.push(0xff);
    combined.extend_from_slice(&output.stderr);
    let output_digest = blake3_hex(&combined);

    let attest_ev = if let Some(path) = ledger_path {
        let mut ledger = AttestationLedger::open_or_create(path)?;
        Some(ledger.append_event(
            AttestationKindV1::ToolExec,
            receipt.receipt_id.clone(),
            output_digest.clone(),
            1,
            now_unix,
        )?)
    } else {
        None
    };

    Ok(MediatedExecResult {
        mode: "h2_single_shot".to_string(),
        allowed: true,
        exit_code: output.status.code(),
        stdout,
        stderr,
        output_digest_blake3: output_digest,
        decision_receipt: receipt,
        attestation_event: attest_ev,
        os_capabilities: caps,
    })
}

fn normalize_command_resource(program: &str) -> String {
    if program.starts_with('/') {
        program.to_string()
    } else {
        format!("/usr/bin/{program}")
    }
}
