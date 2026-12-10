#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thesmos_attest::AttestationLedger;
use thesmos_budget::{ActiveLease, BudgetError, BudgetPoolManager};
use thesmos_contracts::{
    AttestationEventV1, AttestationKindV1, CanonicalEncoder, CapabilityGrantV1, DecisionOutcome,
    DecisionReceiptV1, SCHEMA_DECISION_RECEIPT_V1, SensitivityZone, TrustTier, blake3_hex,
};
use thesmos_policy::{
    ActionRequest, CanonicalPosixPath, GrantUsageStore, MediationEffect, MediationStage, PolicyIr,
};
use thesmos_sandbox::{
    DaemonHandle, ProcessLifecycle, SandboxProfile, spawn_confined_daemon,
    spawn_confined_ephemeral,
};

use crate::capabilities::{OsCapabilityProfile, detect_os_capabilities};
use crate::error::MediatorError;

static EXEC_NONCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct MediatedExecSpec {
    pub principal: String,
    pub trust_tier: TrustTier,
    pub sensitivity: SensitivityZone,
    pub grant: Option<CapabilityGrantV1>,
    pub trusted_grant_issuers: BTreeSet<String>,
    pub command: Vec<String>,
    pub sandbox: Option<SandboxProfile>,
    pub lifecycle: ProcessLifecycle,
    pub workdir: Option<PathBuf>,
    pub hook_stage: MediationStage,
    pub hook_effects: Vec<MediationEffect>,
    pub budget_wal: Option<PathBuf>,
    pub budget_pool_id: Option<String>,
    pub est_microusd: u64,
    pub est_tokens: u64,
}

impl MediatedExecSpec {
    pub fn new(principal: impl Into<String>, command: Vec<String>) -> Self {
        Self {
            principal: principal.into(),
            trust_tier: TrustTier::L1StageGated,
            sensitivity: SensitivityZone::ZoneA,
            grant: None,
            trusted_grant_issuers: BTreeSet::new(),
            command,
            sandbox: None,
            lifecycle: ProcessLifecycle::default_ephemeral(),
            workdir: None,
            hook_stage: MediationStage::Send,
            hook_effects: Vec::new(),
            budget_wal: None,
            budget_pool_id: None,
            est_microusd: 0,
            est_tokens: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediatedExecResult {
    pub mode: String,
    pub allowed: bool,
    pub canonical_executable: Option<String>,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub landlock_applied: bool,
    pub seccomp_applied: bool,
    pub daemon_pid: Option<u32>,
    pub budget_lease_epoch: Option<u64>,
    pub trust_tier_after: Option<TrustTier>,
    pub stdout: String,
    pub stderr: String,
    pub output_digest_blake3: String,
    pub decision_receipt: DecisionReceiptV1,
    pub attestation_event: Option<AttestationEventV1>,
    pub os_capabilities: OsCapabilityProfile,
}

/// Launcher-inverted `H2` zero-daemon single-shot mediated command executor.
/// Eliminates `$PATH` hijacking (S4/C25), enforces cryptographic single-use grants (S3),
/// folds `J1` hook effects (C12), enforces WAL budget leases & Ville martingale (C15-C19/C28),
/// and applies Linux Landlock + seccomp-BPF confinement + lifecycle timeouts before exec.
pub fn execute_single_shot(
    policy: &PolicyIr,
    spec: &MediatedExecSpec,
    ledger_path: Option<&Path>,
) -> Result<MediatedExecResult, MediatorError> {
    let mut local_store = GrantUsageStore::in_memory();
    execute_single_shot_with_grants(policy, spec, ledger_path, Some(&mut local_store))
}

pub fn execute_single_shot_with_grants(
    policy: &PolicyIr,
    spec: &MediatedExecSpec,
    ledger_path: Option<&Path>,
    grant_store: Option<&mut GrantUsageStore>,
) -> Result<MediatedExecResult, MediatorError> {
    let mut owned_ledger = match ledger_path {
        Some(path) => Some(AttestationLedger::open_or_create(path)?),
        None => None,
    };
    let (result, _daemon) = execute_mediated_internal(
        policy,
        spec,
        owned_ledger.as_mut(),
        grant_store,
        None,
        false,
    )?;
    Ok(result)
}

/// Executes a single-shot mediated command using already-pinned `StateRoot`-backed stores,
/// avoiding any pathname re-resolution inside a live `SessionMediator`.
pub fn execute_single_shot_with_pinned_state(
    policy: &PolicyIr,
    spec: &MediatedExecSpec,
    ledger: Option<&mut AttestationLedger>,
    grant_store: Option<&mut GrantUsageStore>,
    budget_mgr: Option<&mut BudgetPoolManager>,
) -> Result<MediatedExecResult, MediatorError> {
    let (result, _daemon) =
        execute_mediated_internal(policy, spec, ledger, grant_store, budget_mgr, false)?;
    Ok(result)
}

/// Mediated persistent-daemon spawner honoring explicit `ProcessLifecycle::PersistentDaemon`.
pub fn execute_persistent_daemon(
    policy: &PolicyIr,
    spec: &MediatedExecSpec,
    ledger_path: Option<&Path>,
    grant_store: Option<&mut GrantUsageStore>,
) -> Result<(MediatedExecResult, Option<DaemonHandle>), MediatorError> {
    let mut owned_ledger = match ledger_path {
        Some(path) => Some(AttestationLedger::open_or_create(path)?),
        None => None,
    };
    execute_mediated_internal(
        policy,
        spec,
        owned_ledger.as_mut(),
        grant_store,
        None,
        true,
    )
}

fn denied_result(
    canonical_executable: Option<String>,
    receipt: DecisionReceiptV1,
    attestation_event: Option<AttestationEventV1>,
    caps: OsCapabilityProfile,
) -> MediatedExecResult {
    MediatedExecResult {
        mode: "h2_single_shot".to_string(),
        allowed: false,
        canonical_executable,
        exit_code: None,
        timed_out: false,
        landlock_applied: false,
        seccomp_applied: false,
        daemon_pid: None,
        budget_lease_epoch: None,
        trust_tier_after: None,
        stdout: String::new(),
        stderr: String::new(),
        output_digest_blake3: blake3_hex(b""),
        decision_receipt: receipt,
        attestation_event,
        os_capabilities: caps,
    }
}

enum BudgetMgrHandle<'a> {
    Owned(Box<BudgetPoolManager>),
    Pinned(&'a mut BudgetPoolManager),
}

impl BudgetMgrHandle<'_> {
    fn as_mut(&mut self) -> &mut BudgetPoolManager {
        match self {
            Self::Owned(m) => m.as_mut(),
            Self::Pinned(m) => m,
        }
    }
}

struct BudgetReservation<'a> {
    manager: Option<BudgetMgrHandle<'a>>,
    lease: Option<ActiveLease>,
    effective_tier: TrustTier,
}

fn open_budget_reservation<'a>(
    spec: &MediatedExecSpec,
    pinned_budget: Option<&'a mut BudgetPoolManager>,
    request_id: &str,
    now_unix: u64,
) -> Result<BudgetReservation<'a>, MediatorError> {
    let (mut handle, pool_id) = match (pinned_budget, &spec.budget_wal, &spec.budget_pool_id) {
        (Some(mgr), _, Some(pool_id)) => (BudgetMgrHandle::Pinned(mgr), pool_id),
        (None, Some(wal_path), Some(pool_id)) => (
            BudgetMgrHandle::Owned(Box::new(BudgetPoolManager::open_or_create(wal_path)?)),
            pool_id,
        ),
        (_, None, None) => {
            return Ok(BudgetReservation {
                manager: None,
                lease: None,
                effective_tier: spec.trust_tier,
            });
        }
        _ => {
            return Err(MediatorError::Budget(BudgetError::InvalidParameter(
                "both budget_wal (or pinned budget manager) and budget_pool_id must be configured together".to_string(),
            )));
        }
    };
    let mgr = handle.as_mut();
    let effective_tier = mgr
        .pool(pool_id)
        .map(|p| p.martingale.trust_tier().min(spec.trust_tier))
        .ok_or_else(|| BudgetError::PoolNotFound(pool_id.clone()))?;
    let (enforces_microusd, enforces_tokens) = mgr.ancestry_enforces_cost_or_token_caps(pool_id)?;
    if enforces_microusd && spec.est_microusd == 0 {
        return Err(MediatorError::Budget(BudgetError::InvalidParameter(format!(
            "pool '{pool_id}' enforces cap_microusd > 0 without an independent mediator cost meter; nonzero conservative --est-microusd upper bound required"
        ))));
    }
    if enforces_tokens && spec.est_tokens == 0 {
        return Err(MediatorError::Budget(BudgetError::InvalidParameter(format!(
            "pool '{pool_id}' enforces cap_tokens > 0 without an independent mediator token meter; nonzero conservative --est-tokens upper bound required"
        ))));
    }
    let lease = mgr.reserve(
        pool_id,
        request_id,
        spec.est_microusd,
        1,
        spec.est_tokens,
        now_unix,
    )?;
    Ok(BudgetReservation {
        manager: Some(handle),
        lease: Some(lease),
        effective_tier,
    })
}

fn settle_budget_outcome(
    mgr_opt: &mut Option<BudgetMgrHandle<'_>>,
    lease_opt: Option<ActiveLease>,
    spec: &MediatedExecSpec,
    violation: bool,
    now_unix: u64,
) -> Result<(Option<u64>, Option<TrustTier>), MediatorError> {
    let (Some(handle), Some(lease), Some(pool_id)) =
        (mgr_opt.as_mut(), lease_opt, spec.budget_pool_id.as_deref())
    else {
        return Ok((None, None));
    };
    let mgr = handle.as_mut();
    // Without an independent mediator meter, settle against the reserved conservative upper bound.
    mgr.settle(
        &lease.lease_id,
        lease.lease_epoch,
        lease.est_microusd,
        lease.est_calls,
        lease.est_tokens,
        now_unix,
    )?;
    let outcome = mgr.observe_trust_outcome(pool_id, violation, now_unix)?;
    Ok((Some(lease.lease_epoch), Some(outcome.trust_tier)))
}

fn execute_mediated_internal(
    policy: &PolicyIr,
    spec: &MediatedExecSpec,
    mut ledger: Option<&mut AttestationLedger>,
    grant_store: Option<&mut GrantUsageStore>,
    pinned_budget: Option<&mut BudgetPoolManager>,
    allow_daemon_handle: bool,
) -> Result<(MediatedExecResult, Option<DaemonHandle>), MediatorError> {
    if spec.command.is_empty() {
        return Err(MediatorError::EmptyCommand);
    }

    let now_dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let now_unix = now_dur.as_secs();
    let now_nanos = now_dur.as_nanos();
    let pid = std::process::id();
    let nonce = EXEC_NONCE.fetch_add(1, Ordering::Relaxed);
    let request_id = format!("exec-{pid}-{now_nanos}-{nonce}");
    let caps = detect_os_capabilities();

    let program = &spec.command[0];
    let canonical_exe = match resolve_canonical_executable(program) {
        Ok(path) => path,
        Err(reason) => {
            let receipt = build_denied_receipt(policy, &request_id, spec, program, &reason, now_unix);
            let attest_ev = append_ledger_decision(ledger.as_deref_mut(), &receipt, now_unix)?;
            return Ok((denied_result(None, receipt, attest_ev, caps), None));
        }
    };

    let BudgetReservation {
        manager: mut budget_mgr,
        lease: budget_lease,
        effective_tier,
    } = match open_budget_reservation(spec, pinned_budget, &request_id, now_unix) {
            Ok(v) => v,
            Err(err) => {
                let reason = format!("budget gate denied execution: {err}");
                let canonical_str = canonical_exe.to_string_lossy().into_owned();
                let receipt = build_denied_receipt(
                    policy,
                    &request_id,
                    spec,
                    &canonical_str,
                    &reason,
                    now_unix,
                );
                let attest_ev =
                    append_ledger_decision(ledger.as_deref_mut(), &receipt, now_unix)?;
                return Ok((
                    denied_result(Some(canonical_str), receipt, attest_ev, caps),
                    None,
                ));
            }
        };

    let canonical_str = canonical_exe.to_string_lossy().into_owned();
    let req = ActionRequest {
        request_id,
        event: "PreToolUse".to_string(),
        principal: spec.principal.clone(),
        action: "proc.exec".to_string(),
        resource: canonical_str.clone(),
        trust_tier: effective_tier,
        sensitivity: spec.sensitivity,
        symlink_escape_marker: false,
        grant: spec.grant.clone(),
        now_unix,
    };

    let extra_issuers = if spec.trusted_grant_issuers.is_empty() {
        None
    } else {
        Some(&spec.trusted_grant_issuers)
    };
    let receipt = policy.evaluate_with_hooks_and_grants(
        &req,
        spec.hook_stage,
        &spec.hook_effects,
        extra_issuers,
        grant_store,
    );

    if receipt.decision != DecisionOutcome::Allow {
        if let (Some(handle), Some(lease)) = (budget_mgr.as_mut(), budget_lease) {
            let _ = handle.as_mut().release(&lease.lease_id, lease.lease_epoch, now_unix);
        }
        let attest_ev = append_ledger_decision(ledger.as_deref_mut(), &receipt, now_unix)?;
        return Ok((
            denied_result(Some(canonical_str), receipt, attest_ev, caps),
            None,
        ));
    }

    let effective_sandbox = match &spec.sandbox {
        Some(profile) => profile.clone(),
        None => default_read_only_sandbox(&canonical_exe),
    };

    if let ProcessLifecycle::PersistentDaemon { ready_timeout_ms } = spec.lifecycle {
        if !allow_daemon_handle {
            if let (Some(handle), Some(lease)) = (budget_mgr.as_mut(), budget_lease) {
                let _ = handle.as_mut().release(&lease.lease_id, lease.lease_epoch, now_unix);
            }
            return Err(MediatorError::Sandbox(
                thesmos_sandbox::SandboxError::UnsupportedPlatform(
                    "PersistentDaemon lifecycle requires execute_persistent_daemon".to_string(),
                ),
            ));
        }
        let handle = spawn_confined_daemon(
            &canonical_exe,
            &spec.command[1..],
            &effective_sandbox,
            ready_timeout_ms,
            spec.workdir.as_deref(),
        )?;
        let (lease_epoch, tier_after) =
            settle_budget_outcome(&mut budget_mgr, budget_lease, spec, false, now_unix)?;
        let pid = handle.pid();
        let output_digest = blake3_hex(format!("daemon:{pid}:{canonical_str}").as_bytes());
        let attest_ev =
            append_ledger_tool_exec(ledger.as_deref_mut(), &receipt, &output_digest, now_unix)?;
        return Ok((
            MediatedExecResult {
                mode: "h2_persistent_daemon".to_string(),
                allowed: true,
                canonical_executable: Some(canonical_str),
                exit_code: None,
                timed_out: false,
                landlock_applied: handle.landlock_applied(),
                seccomp_applied: handle.seccomp_applied(),
                daemon_pid: Some(pid),
                budget_lease_epoch: lease_epoch,
                trust_tier_after: tier_after,
                stdout: String::new(),
                stderr: String::new(),
                output_digest_blake3: output_digest,
                decision_receipt: receipt,
                attestation_event: attest_ev,
                os_capabilities: caps,
            },
            Some(handle),
        ));
    }

    let output = spawn_confined_ephemeral(
        &canonical_exe,
        &spec.command[1..],
        &effective_sandbox,
        &spec.lifecycle,
        spec.workdir.as_deref(),
    )?;

    let violation = output.timed_out || output.exit_code != Some(0);
    let (lease_epoch, tier_after) =
        settle_budget_outcome(&mut budget_mgr, budget_lease, spec, violation, now_unix)?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let output_digest = compute_tool_exec_digest(
        &canonical_str,
        &spec.command[1..],
        output.exit_code,
        output.timed_out,
        &output.stdout,
        &output.stderr,
        &receipt.receipt_digest_blake3,
    );

    let attest_ev = append_ledger_tool_exec(ledger, &receipt, &output_digest, now_unix)?;

    Ok((
        MediatedExecResult {
            mode: "h2_single_shot".to_string(),
            allowed: true,
            canonical_executable: Some(canonical_str),
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            landlock_applied: output.landlock_applied,
            seccomp_applied: output.seccomp_applied,
            daemon_pid: None,
            budget_lease_epoch: lease_epoch,
            trust_tier_after: tier_after,
            stdout,
            stderr,
            output_digest_blake3: output_digest,
            decision_receipt: receipt,
            attestation_event: attest_ev,
            os_capabilities: caps,
        },
        None,
    ))
}

fn compute_tool_exec_digest(
    canonical_exe: &str,
    args: &[String],
    exit_code: Option<i32>,
    timed_out: bool,
    stdout: &[u8],
    stderr: &[u8],
    receipt_digest_blake3: &str,
) -> String {
    let mut enc = CanonicalEncoder::new(b"thesmos.tool_exec_output.v1");
    enc.write_str(canonical_exe);
    enc.write_u32(args.len() as u32);
    for arg in args {
        enc.write_str(arg);
    }
    match exit_code {
        Some(code) => {
            enc.write_bool(true);
            enc.write_u32(code as u32);
        }
        None => enc.write_bool(false),
    }
    enc.write_bool(timed_out);
    enc.write_bytes(stdout);
    enc.write_bytes(stderr);
    enc.write_str(receipt_digest_blake3);
    enc.digest_hex()
}

/// Strictly validates and canonicalizes an executable path without ever consulting `$PATH` (S4/C25).
fn resolve_canonical_executable(program: &str) -> Result<PathBuf, String> {
    if !program.starts_with('/') {
        return Err(format!(
            "relative executable '{program}' rejected (PATH hijacking blocked); canonical absolute path required"
        ));
    }
    CanonicalPosixPath::parse_raw(program.as_bytes())
        .map_err(|e| format!("executable path rejected: {e}"))?;

    let canonical = fs::canonicalize(program)
        .map_err(|e| format!("cannot canonicalize executable '{program}': {e}"))?;
    let meta = fs::metadata(&canonical)
        .map_err(|e| format!("cannot stat canonical executable '{}': {e}", canonical.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "executable '{}' is not a regular file",
            canonical.display()
        ));
    }
    let canon_bytes = canonical.to_string_lossy();
    CanonicalPosixPath::parse_raw(canon_bytes.as_bytes())
        .map_err(|e| format!("canonical executable path rejected: {e}"))?;
    Ok(canonical)
}

fn default_read_only_sandbox(canonical_exe: &Path) -> SandboxProfile {
    let mut extra_ro = Vec::new();
    extra_ro.push(canonical_exe.to_path_buf());
    if let Some(parent) = canonical_exe.parent() {
        extra_ro.push(parent.to_path_buf());
    }
    let mut profile = SandboxProfile::confined_workspace(PathBuf::new(), extra_ro, false);
    profile.read_write_paths.clear();
    profile
}

fn build_denied_receipt(
    policy: &PolicyIr,
    request_id: &str,
    spec: &MediatedExecSpec,
    raw_program: &str,
    reason: &str,
    now_unix: u64,
) -> DecisionReceiptV1 {
    let req = ActionRequest {
        request_id: request_id.to_string(),
        event: "PreToolUse".to_string(),
        principal: spec.principal.clone(),
        action: "proc.exec".to_string(),
        resource: raw_program.to_string(),
        trust_tier: spec.trust_tier,
        sensitivity: spec.sensitivity,
        symlink_escape_marker: false,
        grant: spec.grant.clone(),
        now_unix,
    };
    let mut receipt = DecisionReceiptV1 {
        schema_version: SCHEMA_DECISION_RECEIPT_V1.to_string(),
        receipt_id: format!("rcpt-{request_id}"),
        bundle_digest_blake3: policy.bundle_digest_blake3().to_string(),
        action_digest_blake3: req.digest_hex(),
        decision: DecisionOutcome::Deny,
        matched_rule_ids: vec![],
        reason: reason.to_string(),
        trust_tier: spec.trust_tier,
        sensitivity: spec.sensitivity,
        eval_duration_us: 0,
        items_checked: 1,
        timestamp_unix: now_unix,
        receipt_digest_blake3: String::new(),
    };
    receipt.receipt_digest_blake3 = receipt.compute_digest_hex();
    receipt
}

fn append_ledger_decision(
    ledger: Option<&mut AttestationLedger>,
    receipt: &DecisionReceiptV1,
    now_unix: u64,
) -> Result<Option<AttestationEventV1>, MediatorError> {
    if let Some(ledger) = ledger {
        Ok(Some(ledger.append_event(
            AttestationKindV1::PolicyDecision,
            receipt.receipt_id.clone(),
            receipt.receipt_digest_blake3.clone(),
            receipt.items_checked.max(1),
            now_unix,
        )?))
    } else {
        Ok(None)
    }
}

fn append_ledger_tool_exec(
    ledger: Option<&mut AttestationLedger>,
    receipt: &DecisionReceiptV1,
    output_digest: &str,
    now_unix: u64,
) -> Result<Option<AttestationEventV1>, MediatorError> {
    if let Some(ledger) = ledger {
        Ok(Some(ledger.append_event(
            AttestationKindV1::ToolExec,
            receipt.receipt_id.clone(),
            output_digest.to_string(),
            1,
            now_unix,
        )?))
    } else {
        Ok(None)
    }
}
