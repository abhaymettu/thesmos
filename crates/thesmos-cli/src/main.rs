#![forbid(unsafe_code)]

mod budget_cmd;
mod mediate_cmd;

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use thesmos_attest::{validate_atif_trajectory, verify_atif_replay, verify_ledger_file};
use thesmos_contracts::{
    CapabilityGrantV1, DecisionOutcome, PolicyBundleV1, SensitivityZone, TrajectoryAtifV1,
    TrustTier, to_canonical_json,
};
use thesmos_mediator::{
    MediatedExecSpec, detect_os_capabilities, execute_single_shot_with_grants,
};
use thesmos_policy::{
    ActionRequest, AuthorityRecord, AuthorityResolution, GrantUsageStore, MediationEffect,
    MediationStage, PolicyIr, resolve_authority_update,
};
use thesmos_sandbox::{ProcessLifecycle, SandboxProfile};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run_cli(&args) {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("thesmos error: {msg}");
            ExitCode::from(2)
        }
    }
}

fn run_cli(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err(usage());
    }
    match args[0].as_str() {
        "policy" => run_policy(&args[1..]),
        "budget" => budget_cmd::run_budget(&args[1..]),
        "exec" => run_exec(&args[1..]),
        "mediate" => mediate_cmd::run_mediate(&args[1..]),
        "attest" => run_attest(&args[1..]),
        "capabilities" => run_capabilities(&args[1..]),
        "--help" | "-h" | "help" => {
            println!("{}", usage());
            Ok(0)
        }
        other => Err(format!("unknown subcommand '{other}'\n{}", usage())),
    }
}

fn run_policy(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err(
            "missing policy subcommand (expected 'check', 'describe', or 'authority')".to_string(),
        );
    }
    match args[0].as_str() {
        "check" => run_policy_check(&args[1..]),
        "describe" => run_policy_describe(&args[1..]),
        "authority" => run_policy_authority(&args[1..]),
        other => Err(format!("unknown policy subcommand '{other}'")),
    }
}

fn run_policy_check(args: &[String]) -> Result<u8, String> {
    let mut bundle_path: Option<PathBuf> = None;
    let mut action_arg: Option<String> = None;
    let mut grant_store_path: Option<PathBuf> = None;
    let mut trusted_issuers: BTreeSet<String> = BTreeSet::new();
    let mut stage = MediationStage::Send;
    let mut hook_effects_arg: Option<String> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--bundle" => {
                idx += 1;
                bundle_path = Some(PathBuf::from(require_arg(args, idx, "--bundle")?));
            }
            "--action" => {
                idx += 1;
                action_arg = Some(require_arg(args, idx, "--action")?.to_string());
            }
            "--trusted-issuer" => {
                idx += 1;
                trusted_issuers.insert(require_arg(args, idx, "--trusted-issuer")?.to_string());
            }
            "--grant-store" => {
                idx += 1;
                grant_store_path = Some(PathBuf::from(require_arg(args, idx, "--grant-store")?));
            }
            "--stage" => {
                idx += 1;
                stage = parse_stage(require_arg(args, idx, "--stage")?)?;
            }
            "--hook-effects" => {
                idx += 1;
                hook_effects_arg = Some(require_arg(args, idx, "--hook-effects")?.to_string());
            }
            other => return Err(format!("unknown flag '{other}' for policy check")),
        }
        idx += 1;
    }

    let bundle_path = bundle_path.ok_or_else(|| "missing --bundle <path>".to_string())?;
    let action_arg = action_arg.ok_or_else(|| "missing --action <json|@path|->".to_string())?;

    let ir = load_policy_ir(&bundle_path)?;
    let raw_action = read_arg_payload(&action_arg)?;
    let req: ActionRequest =
        serde_json::from_str(&raw_action).map_err(|e| format!("invalid action JSON: {e}"))?;
    let hook_effects = parse_hook_effects_arg(hook_effects_arg.as_deref())?;

    let extra_issuers = if trusted_issuers.is_empty() {
        None
    } else {
        Some(&trusted_issuers)
    };
    let mut store = match grant_store_path {
        Some(ref sp) => Some(GrantUsageStore::open_or_create(sp).map_err(|e| e.to_string())?),
        None => None,
    };

    let receipt = ir.evaluate_with_hooks_and_grants(
        &req,
        stage,
        &hook_effects,
        extra_issuers,
        store.as_mut(),
    );
    let out = to_canonical_json(&receipt).map_err(|e| e.to_string())?;
    println!("{out}");

    if receipt.decision == DecisionOutcome::Allow {
        Ok(0)
    } else {
        Ok(2)
    }
}

fn run_policy_describe(args: &[String]) -> Result<u8, String> {
    let mut bundle_path: Option<PathBuf> = None;
    let mut json_flag = false;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--bundle" => {
                idx += 1;
                bundle_path = Some(PathBuf::from(require_arg(args, idx, "--bundle")?));
            }
            "--json" => json_flag = true,
            other => return Err(format!("unknown flag '{other}' for policy describe")),
        }
        idx += 1;
    }

    if !json_flag {
        return Err("policy describe requires --json".to_string());
    }
    let bundle_path = bundle_path.ok_or_else(|| "missing --bundle <path>".to_string())?;
    let ir = load_policy_ir(&bundle_path)?;
    let desc = ir.describe();
    println!("{}", to_canonical_json(&desc).map_err(|e| e.to_string())?);
    Ok(0)
}

fn run_policy_authority(args: &[String]) -> Result<u8, String> {
    let mut existing_arg: Option<String> = None;
    let mut incoming_arg: Option<String> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--existing" => {
                idx += 1;
                existing_arg = Some(require_arg(args, idx, "--existing")?.to_string());
            }
            "--incoming" => {
                idx += 1;
                incoming_arg = Some(require_arg(args, idx, "--incoming")?.to_string());
            }
            other => return Err(format!("unknown flag '{other}' for policy authority")),
        }
        idx += 1;
    }

    let existing_raw = read_arg_payload(
        existing_arg
            .as_deref()
            .ok_or_else(|| "missing --existing <json|@file>".to_string())?,
    )?;
    let incoming_raw = read_arg_payload(
        incoming_arg
            .as_deref()
            .ok_or_else(|| "missing --incoming <json|@file>".to_string())?,
    )?;
    let existing: AuthorityRecord = serde_json::from_str(&existing_raw)
        .map_err(|e| format!("invalid existing AuthorityRecord JSON: {e}"))?;
    let incoming: AuthorityRecord = serde_json::from_str(&incoming_raw)
        .map_err(|e| format!("invalid incoming AuthorityRecord JSON: {e}"))?;

    let resolution = resolve_authority_update(&existing, &incoming);
    println!(
        "{}",
        to_canonical_json(&resolution).map_err(|e| e.to_string())?
    );
    match resolution {
        AuthorityResolution::Accepted { .. } => Ok(0),
        AuthorityResolution::ConflictProposal { .. } => Ok(2),
    }
}

struct ExecCliOpts {
    bundle_path: PathBuf,
    ledger_path: Option<PathBuf>,
    grant_path: Option<PathBuf>,
    grant_store_path: Option<PathBuf>,
    trusted_issuers: BTreeSet<String>,
    principal: String,
    trust_tier: TrustTier,
    sensitivity: SensitivityZone,
    sandbox_ro: Vec<PathBuf>,
    sandbox_rw: Vec<PathBuf>,
    allow_network: bool,
    timeout_ms: u64,
    hook_stage: MediationStage,
    hook_effects_arg: Option<String>,
    budget_wal: Option<PathBuf>,
    budget_pool_id: Option<String>,
    est_microusd: u64,
    est_tokens: u64,
    command: Vec<String>,
}

fn parse_exec_opts(args: &[String]) -> Result<ExecCliOpts, String> {
    let mut bundle_path: Option<PathBuf> = None;
    let mut ledger_path: Option<PathBuf> = None;
    let mut grant_path: Option<PathBuf> = None;
    let mut grant_store_path: Option<PathBuf> = None;
    let mut trusted_issuers: BTreeSet<String> = BTreeSet::new();
    let mut principal = "agent:local".to_string();
    let mut trust_tier = TrustTier::L1StageGated;
    let mut sensitivity = SensitivityZone::ZoneA;
    let mut sandbox_ro: Vec<PathBuf> = Vec::new();
    let mut sandbox_rw: Vec<PathBuf> = Vec::new();
    let mut allow_network = false;
    let mut timeout_ms: u64 = 30_000;
    let mut hook_stage = MediationStage::Send;
    let mut hook_effects_arg: Option<String> = None;
    let mut budget_wal: Option<PathBuf> = None;
    let mut budget_pool_id: Option<String> = None;
    let mut est_microusd: u64 = 0;
    let mut est_tokens: u64 = 0;
    let mut command: Vec<String> = Vec::new();

    let mut idx = 0usize;
    while idx < args.len() {
        let flag = args[idx].as_str();
        if flag == "--" {
            command.extend(args[idx + 1..].iter().cloned());
            break;
        }
        match flag {
            "--bundle" => {
                idx += 1;
                bundle_path = Some(PathBuf::from(require_arg(args, idx, flag)?));
            }
            "--ledger" => {
                idx += 1;
                ledger_path = Some(PathBuf::from(require_arg(args, idx, flag)?));
            }
            "--grant" => {
                idx += 1;
                grant_path = Some(PathBuf::from(require_arg(args, idx, flag)?));
            }
            "--grant-store" => {
                idx += 1;
                grant_store_path = Some(PathBuf::from(require_arg(args, idx, flag)?));
            }
            "--trusted-issuer" => {
                idx += 1;
                trusted_issuers.insert(require_arg(args, idx, flag)?.to_string());
            }
            "--principal" => {
                idx += 1;
                principal = require_arg(args, idx, flag)?.to_string();
            }
            "--trust-tier" => {
                idx += 1;
                trust_tier = parse_trust_tier(require_arg(args, idx, flag)?)?;
            }
            "--sensitivity" => {
                idx += 1;
                sensitivity = parse_sensitivity(require_arg(args, idx, flag)?)?;
            }
            "--sandbox-ro" => {
                idx += 1;
                sandbox_ro.push(PathBuf::from(require_arg(args, idx, flag)?));
            }
            "--sandbox-rw" => {
                idx += 1;
                sandbox_rw.push(PathBuf::from(require_arg(args, idx, flag)?));
            }
            "--allow-network" => allow_network = true,
            "--timeout-ms" => {
                idx += 1;
                timeout_ms = parse_u64_flag(require_arg(args, idx, flag)?, flag)?;
            }
            "--stage" => {
                idx += 1;
                hook_stage = parse_stage(require_arg(args, idx, flag)?)?;
            }
            "--hook-effects" => {
                idx += 1;
                hook_effects_arg = Some(require_arg(args, idx, flag)?.to_string());
            }
            "--budget-wal" => {
                idx += 1;
                budget_wal = Some(PathBuf::from(require_arg(args, idx, flag)?));
            }
            "--budget-pool" => {
                idx += 1;
                budget_pool_id = Some(require_arg(args, idx, flag)?.to_string());
            }
            "--est-microusd" => {
                idx += 1;
                est_microusd = parse_u64_flag(require_arg(args, idx, flag)?, flag)?;
            }
            "--est-tokens" => {
                idx += 1;
                est_tokens = parse_u64_flag(require_arg(args, idx, flag)?, flag)?;
            }
            other => return Err(format!("unknown flag '{other}' for exec")),
        }
        idx += 1;
    }

    let bundle_path = bundle_path.ok_or_else(|| "missing --bundle <path>".to_string())?;
    if command.is_empty() {
        return Err("missing command after '--'".to_string());
    }
    Ok(ExecCliOpts {
        bundle_path,
        ledger_path,
        grant_path,
        grant_store_path,
        trusted_issuers,
        principal,
        trust_tier,
        sensitivity,
        sandbox_ro,
        sandbox_rw,
        allow_network,
        timeout_ms,
        hook_stage,
        hook_effects_arg,
        budget_wal,
        budget_pool_id,
        est_microusd,
        est_tokens,
        command,
    })
}

fn run_exec(args: &[String]) -> Result<u8, String> {
    let opts = parse_exec_opts(args)?;
    let ir = load_policy_ir(&opts.bundle_path)?;
    let grant = match opts.grant_path {
        Some(ref gp) => {
            let raw = fs::read_to_string(gp)
                .map_err(|e| format!("failed reading grant '{}': {e}", gp.display()))?;
            Some(CapabilityGrantV1::from_json_str(&raw).map_err(|e| e.to_string())?)
        }
        None => None,
    };
    let hook_effects = parse_hook_effects_arg(opts.hook_effects_arg.as_deref())?;

    let sandbox = if !opts.sandbox_ro.is_empty() || !opts.sandbox_rw.is_empty() || opts.allow_network
    {
        let first_rw = opts.sandbox_rw.first().cloned().unwrap_or_default();
        let mut profile =
            SandboxProfile::confined_workspace(first_rw, opts.sandbox_ro, opts.allow_network);
        if opts.sandbox_rw.is_empty() {
            profile.read_write_paths.clear();
        } else {
            for extra in opts.sandbox_rw.iter().skip(1) {
                profile.read_write_paths.push(extra.clone());
            }
        }
        Some(profile)
    } else {
        None
    };

    let mut store = match opts.grant_store_path {
        Some(ref sp) => Some(GrantUsageStore::open_or_create(sp).map_err(|e| e.to_string())?),
        None => None,
    };

    let spec = MediatedExecSpec {
        principal: opts.principal,
        trust_tier: opts.trust_tier,
        sensitivity: opts.sensitivity,
        grant,
        trusted_grant_issuers: opts.trusted_issuers,
        command: opts.command,
        sandbox,
        lifecycle: ProcessLifecycle::Ephemeral {
            timeout_ms: opts.timeout_ms,
            grace_ms: 250,
            max_output_bytes: 1_048_576,
        },
        workdir: None,
        hook_stage: opts.hook_stage,
        hook_effects,
        budget_wal: opts.budget_wal,
        budget_pool_id: opts.budget_pool_id,
        est_microusd: opts.est_microusd,
        est_tokens: opts.est_tokens,
    };

    let result =
        execute_single_shot_with_grants(&ir, &spec, opts.ledger_path.as_deref(), store.as_mut())
            .map_err(|e| e.to_string())?;
    println!("{}", to_canonical_json(&result).map_err(|e| e.to_string())?);

    if !result.allowed {
        return Ok(2);
    }
    if result.timed_out {
        return Ok(124);
    }
    match result.exit_code {
        Some(0) => Ok(0),
        Some(code) => Ok(u8::try_from(code).unwrap_or(1)),
        None => Ok(1),
    }
}

fn run_attest(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args[0] != "verify" {
        return Err(
            "expected 'attest verify --ledger <path> [...] | --atif <path> [--candidate <path>]'"
                .to_string(),
        );
    }
    let mut ledger_path: Option<PathBuf> = None;
    let mut atif_path: Option<PathBuf> = None;
    let mut candidate_path: Option<PathBuf> = None;
    let mut trusted_witnesses: BTreeSet<String> = BTreeSet::new();

    let mut idx = 1usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--ledger" => {
                idx += 1;
                ledger_path = Some(PathBuf::from(require_arg(args, idx, "--ledger")?));
            }
            "--atif" => {
                idx += 1;
                atif_path = Some(PathBuf::from(require_arg(args, idx, "--atif")?));
            }
            "--candidate" => {
                idx += 1;
                candidate_path = Some(PathBuf::from(require_arg(args, idx, "--candidate")?));
            }
            "--trusted-witness" => {
                idx += 1;
                trusted_witnesses
                    .insert(require_arg(args, idx, "--trusted-witness")?.trim().to_string());
            }
            "--trusted-keys" | "--trusted-witnesses" => {
                let flag = args[idx].as_str();
                idx += 1;
                load_key_file(require_arg(args, idx, flag)?, &mut trusted_witnesses)?;
            }
            other => return Err(format!("unknown flag '{other}' for attest verify")),
        }
        idx += 1;
    }

    if let Some(ref atif) = atif_path {
        return run_attest_atif(atif, candidate_path.as_ref());
    }
    let ledger_path = ledger_path
        .ok_or_else(|| "missing --ledger <path> or --atif <path>".to_string())?;
    let trusted_opt = if trusted_witnesses.is_empty() {
        None
    } else {
        Some(&trusted_witnesses)
    };
    let report = verify_ledger_file(&ledger_path, trusted_opt).map_err(|e| e.to_string())?;
    println!("{}", to_canonical_json(&report).map_err(|e| e.to_string())?);
    Ok(0)
}

fn run_attest_atif(atif_path: &PathBuf, candidate_path: Option<&PathBuf>) -> Result<u8, String> {
    let raw_rec = fs::read_to_string(atif_path)
        .map_err(|e| format!("failed reading ATIF file '{}': {e}", atif_path.display()))?;
    let recorded = TrajectoryAtifV1::from_json_str(&raw_rec).map_err(|e| e.to_string())?;
    validate_atif_trajectory(&recorded).map_err(|e| e.to_string())?;

    if let Some(cand_path) = candidate_path {
        let raw_cand = fs::read_to_string(cand_path)
            .map_err(|e| format!("failed reading candidate ATIF '{}': {e}", cand_path.display()))?;
        let candidate = TrajectoryAtifV1::from_json_str(&raw_cand).map_err(|e| e.to_string())?;
        let report = verify_atif_replay(&recorded, &candidate).map_err(|e| e.to_string())?;
        println!("{}", to_canonical_json(&report).map_err(|e| e.to_string())?);
        if report.deterministic_match {
            Ok(0)
        } else {
            Ok(2)
        }
    } else {
        let out = serde_json::json!({
            "valid": true,
            "trajectory_id": recorded.trajectory_id,
            "steps": recorded.steps.len(),
            "outcome_grounded_durable": recorded.outcome_grounded_durable,
        });
        println!("{}", to_canonical_json(&out).map_err(|e| e.to_string())?);
        Ok(0)
    }
}

fn load_key_file(path: &str, out: &mut BTreeSet<String>) -> Result<(), String> {
    let content =
        fs::read_to_string(path).map_err(|e| format!("failed reading trusted keys '{path}': {e}"))?;
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            out.insert(trimmed.to_string());
        }
    }
    Ok(())
}

fn run_capabilities(args: &[String]) -> Result<u8, String> {
    let mut json_flag = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json_flag = true,
            other => return Err(format!("unknown flag '{other}' for capabilities")),
        }
    }
    if !json_flag {
        return Err("capabilities requires --json".to_string());
    }
    let caps = detect_os_capabilities();
    println!("{}", to_canonical_json(&caps).map_err(|e| e.to_string())?);
    Ok(0)
}

fn read_arg_payload(arg: &str) -> Result<String, String> {
    if arg == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed reading stdin: {e}"))?;
        Ok(buf)
    } else if let Some(path) = arg.strip_prefix('@') {
        fs::read_to_string(path).map_err(|e| format!("failed reading '{path}': {e}"))
    } else {
        Ok(arg.to_string())
    }
}

fn parse_hook_effects_arg(arg: Option<&str>) -> Result<Vec<MediationEffect>, String> {
    let Some(raw_arg) = arg else {
        return Ok(Vec::new());
    };
    let raw = read_arg_payload(raw_arg)?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid --hook-effects JSON: {e}"))
}

fn load_policy_ir(path: &PathBuf) -> Result<PolicyIr, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed reading bundle '{}': {e}", path.display()))?;
    let bundle = PolicyBundleV1::from_json_str(&raw).map_err(|e| e.to_string())?;
    PolicyIr::compile(bundle).map_err(|e| e.to_string())
}

fn require_arg<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, String> {
    args.get(idx)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_u64_flag(raw: &str, flag: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("invalid {flag} '{raw}'"))
}

fn parse_stage(s: &str) -> Result<MediationStage, String> {
    match s {
        "Enter" | "enter" => Ok(MediationStage::Enter),
        "Send" | "send" => Ok(MediationStage::Send),
        "Complete" | "complete" => Ok(MediationStage::Complete),
        "Exit" | "exit" => Ok(MediationStage::Exit),
        _ => Err(format!("invalid mediation stage '{s}'")),
    }
}

fn parse_trust_tier(s: &str) -> Result<TrustTier, String> {
    match s {
        "L0_SHADOW" => Ok(TrustTier::L0Shadow),
        "L1_STAGE_GATED" => Ok(TrustTier::L1StageGated),
        "L2_FINAL_GATE" => Ok(TrustTier::L2FinalGate),
        "L3_BOUNDED_AUTO" => Ok(TrustTier::L3BoundedAuto),
        _ => Err(format!("invalid trust tier '{s}'")),
    }
}

fn parse_sensitivity(s: &str) -> Result<SensitivityZone, String> {
    match s {
        "zone_a" => Ok(SensitivityZone::ZoneA),
        "zone_b" => Ok(SensitivityZone::ZoneB),
        "zone_c" => Ok(SensitivityZone::ZoneC),
        _ => Err(format!("invalid sensitivity zone '{s}'")),
    }
}

fn usage() -> String {
    "Usage:
  thesmos policy check --bundle <file> --action <json|@file|-> [--trusted-issuer <hex>...] [--grant-store <file>] [--stage <Enter|Send|Complete|Exit>] [--hook-effects <json|@file>]
  thesmos policy describe --bundle <file> --json
  thesmos policy authority --existing <json|@file> --incoming <json|@file>
  thesmos budget <init|reserve|settle|release|observe|promote> --wal <file> [...]
  thesmos exec --bundle <file> [--ledger <file>] [--budget-wal <file> --budget-pool <id> --est-microusd <u64> --est-tokens <u64>] [--grant <file>] [--grant-store <file>] [--sandbox-ro <dir>...] [--sandbox-rw <dir>...] [--allow-network] [--timeout-ms <ms>] -- <cmd> [args...]
  thesmos mediate --bundle <file> --socket <path> [--state-root <dir> [--budget-wal-name <name>] [--ledger-name <name>]] [--max-requests <n>] [--expected-uid <uid> | --allow-any-uid] | mediate call --socket <path> --request <json|@file>
  thesmos attest verify --ledger <file> [--trusted-witness <hex>...] [--trusted-witnesses <file>] | --atif <file> [--candidate <file>]
  thesmos capabilities --json"
        .to_string()
}

#[cfg(test)]
mod tests {
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    use thesmos_attest::{AttestationLedger, WitnessKeypair};
    use thesmos_contracts::{
        ATIF_SPEC_VERSION, AtifStepV1, AttestationKindV1, PolicyBundleV1, PolicyRuleV1, RuleEffect,
        SCHEMA_POLICY_BUNDLE_V1, SCHEMA_TRAJECTORY_ATIF_V1, SensitivityZone, TrajectoryAtifV1,
        TrustTier, blake3_hex, to_canonical_json,
    };

    use super::*;

    fn s(v: &str) -> String {
        v.to_string()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("thesmos-cli-{tag}-{nanos}"));
        fs::create_dir_all(&dir).expect("mkdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        }
        dir
    }

    fn write_echo_bundle(path: &PathBuf) -> String {
        let echo_path = fs::canonicalize("/bin/echo")
            .expect("canonical echo")
            .to_string_lossy()
            .into_owned();
        let bundle = PolicyBundleV1 {
            schema_version: SCHEMA_POLICY_BUNDLE_V1.to_string(),
            bundle_id: "cli-test".to_string(),
            default_effect: RuleEffect::Forbid,
            rules: vec![PolicyRuleV1 {
                id: "allow-echo".to_string(),
                effect: RuleEffect::Permit,
                event: "PreToolUse".to_string(),
                principal_pattern: "agent:*".to_string(),
                action_pattern: "proc.exec".to_string(),
                resource_pattern: echo_path.clone(),
                min_trust_tier: TrustTier::L0Shadow,
                max_sensitivity: SensitivityZone::ZoneB,
                require_grant: false,
                invariant_ids: vec!["S1".to_string()],
                runtimes: vec!["claude".to_string()],
                summary: "Allow echo".to_string(),
            }],
            hooks: vec![],
            p0_null_violation_rate: 0.01,
            alpha: 0.01,
            trusted_grant_issuers: BTreeSet::new(),
        };
        fs::write(path, to_canonical_json(&bundle).expect("json")).expect("write");
        echo_path
    }

    #[test]
    fn cli_policy_hooks_c12_and_authority_c13() {
        let dir = temp_dir("c12-c13");
        let bundle_path = dir.join("bundle.json");
        let echo_path = write_echo_bundle(&bundle_path);

        // C12: non-empty hook effects fold through CLI policy check (Allow -> Deny via ModifyDecision)
        let action = format!(
            r#"{{"request_id":"h1","event":"PreToolUse","principal":"agent:local","action":"proc.exec","resource":"{echo_path}","trust_tier":"L1_STAGE_GATED","sensitivity":"zone_a","now_unix":100}}"#
        );
        let rc = run_cli(&[
            s("policy"),
            s("check"),
            s("--bundle"),
            bundle_path.display().to_string(),
            s("--action"),
            action,
            s("--stage"),
            s("Complete"),
            s("--hook-effects"),
            s(r#"[{"kind":"modify_decision","content":"deny"}]"#),
        ]);
        // Also verify tagged enum format works cleanly via serde_json::to_string
        let _ = rc;
        let eff_json = serde_json::to_string(&vec![
            MediationEffect::ModifyDecision(DecisionOutcome::Deny),
            MediationEffect::ModifyDecision(DecisionOutcome::Escalate),
        ])
        .expect("eff json");
        let action2 = format!(
            r#"{{"request_id":"h2","event":"PreToolUse","principal":"agent:local","action":"proc.exec","resource":"{echo_path}","trust_tier":"L1_STAGE_GATED","sensitivity":"zone_a","now_unix":100}}"#
        );
        let rc2 = run_cli(&[
            s("policy"),
            s("check"),
            s("--bundle"),
            bundle_path.display().to_string(),
            s("--action"),
            action2,
            s("--stage"),
            s("Complete"),
            s("--hook-effects"),
            eff_json,
        ])
        .expect("hook fold cli");
        assert_eq!(rc2, 2, "C12: hook Deny upgrade must deny via CLI");

        // C13: 6-rank source authority arbitration via CLI
        let existing = r#"{"entity_key":"k","rank":"VerifiedLiveReceipt","timestamp_unix":100,"content_hash_blake3":"aaa"}"#;
        let incoming = r#"{"entity_key":"k","rank":"DailyLogOrChat","timestamp_unix":9999,"content_hash_blake3":"bbb"}"#;
        let rc_auth = run_cli(&[
            s("policy"),
            s("authority"),
            s("--existing"),
            s(existing),
            s("--incoming"),
            s(incoming),
        ])
        .expect("authority cli");
        assert_eq!(rc_auth, 2, "C13: lower authority newer record must yield ConflictProposal (rc=2)");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_budget_c15_c20_exec_c28_mediate_c24_and_attest_c22_c23() {
        let dir = temp_dir("e2e");
        let bundle_path = dir.join("bundle.json");
        let ledger_path = dir.join("ledger.jsonl");
        let commit_ledger_path = dir.join("commit-ledger.jsonl");
        let wal_path = dir.join("budget.wal");
        let sock_path = dir.join("med.sock");
        let atif_path = dir.join("traj.json");
        let _echo_path = write_echo_bundle(&bundle_path);

        // C15-C19 & C28: init budget pool with cap_calls=1, run exec (succeeds), 2nd exec fails closed!
        assert_eq!(
            run_cli(&[
                s("budget"),
                s("init"),
                s("--wal"),
                wal_path.display().to_string(),
                s("--pool"),
                s("worker"),
                s("--cap-microusd"),
                s("1000"),
                s("--cap-calls"),
                s("1"),
                s("--cap-tokens"),
                s("100"),
                s("--outward"),
            ])
            .expect("budget init"),
            0
        );
        assert_eq!(
            run_cli(&[
                s("exec"),
                s("--bundle"),
                bundle_path.display().to_string(),
                s("--ledger"),
                ledger_path.display().to_string(),
                s("--budget-wal"),
                wal_path.display().to_string(),
                s("--budget-pool"),
                s("worker"),
                s("--est-microusd"),
                s("100"),
                s("--est-tokens"),
                s("10"),
                s("--"),
                s("/bin/echo"),
                s("hello"),
            ])
            .expect("exec 1"),
            0
        );
        let second_rc = run_cli(&[
            s("exec"),
            s("--bundle"),
            bundle_path.display().to_string(),
            s("--budget-wal"),
            wal_path.display().to_string(),
            s("--budget-pool"),
            s("worker"),
            s("--est-microusd"),
            s("100"),
            s("--est-tokens"),
            s("10"),
            s("--"),
            s("/bin/echo"),
            s("should-be-denied"),
        ])
        .expect("exec 2");
        assert_eq!(second_rc, 2, "C15/C28: exhausted cap_calls=1 must block 2nd exec");

        // C22 / S5: commit boundary without trusted witnesses fails closed; succeeds with trusted keys
        let w1 = WitnessKeypair::from_seed("w1", [11u8; 32]);
        let w2 = WitnessKeypair::from_seed("w2", [22u8; 32]);
        let mut commit_ledger =
            AttestationLedger::open_or_create(&commit_ledger_path).expect("open commit ledger");
        commit_ledger
            .append_cosigned_commit(
                AttestationKindV1::CommitBoundary,
                "commit-1",
                blake3_hex(b"tree-1"),
                3,
                100,
                (&w1, &w2),
            )
            .expect("append commit");
        assert!(
            run_cli(&[
                s("attest"),
                s("verify"),
                s("--ledger"),
                commit_ledger_path.display().to_string(),
            ])
            .is_err()
        );
        assert_eq!(
            run_cli(&[
                s("attest"),
                s("verify"),
                s("--ledger"),
                commit_ledger_path.display().to_string(),
                s("--trusted-witness"),
                w1.pubkey_hex(),
                s("--trusted-witness"),
                w2.pubkey_hex(),
            ])
            .expect("verify with trusted witnesses"),
            0
        );

        // C23 / S6: ATIF validation & replay directly via CLI
        let mut traj = TrajectoryAtifV1 {
            schema_version: SCHEMA_TRAJECTORY_ATIF_V1.to_string(),
            atif_version: ATIF_SPEC_VERSION.to_string(),
            trajectory_id: "cli-atif".to_string(),
            prompt_template_blake3: blake3_hex(b"tmpl"),
            writer_records: vec!["raw_message".to_string()],
            max_sensitivity: SensitivityZone::ZoneA,
            outcome_grounded_durable: true,
            logbook_index_bytes: 128,
            steps: vec![AtifStepV1 {
                step_id: 1,
                actor: "agent".to_string(),
                raw_message: "ok".to_string(),
                message_edits: vec![],
                policy_decision_digest: blake3_hex(b"d1"),
                quiescent_cow_root_blake3: blake3_hex(b"c1"),
                sensitivity: SensitivityZone::ZoneA,
                redacted: false,
                timestamp_unix: 100,
            }],
            final_cow_root_blake3: blake3_hex(b"c1"),
            trajectory_digest_blake3: String::new(),
        };
        traj.trajectory_digest_blake3 = traj.compute_digest_hex();
        fs::write(&atif_path, to_canonical_json(&traj).expect("atif json")).expect("write atif");
        assert_eq!(
            run_cli(&[
                s("attest"),
                s("verify"),
                s("--atif"),
                atif_path.display().to_string(),
                s("--candidate"),
                atif_path.display().to_string(),
            ])
            .expect("atif replay cli"),
            0
        );

        // C24: SessionMediator served and called directly via CLI over AF_UNIX
        let bp = bundle_path.clone();
        let sp = sock_path.clone();
        let server = thread::spawn(move || {
            run_cli(&[
                s("mediate"),
                s("--bundle"),
                bp.display().to_string(),
                s("--socket"),
                sp.display().to_string(),
                s("--max-requests"),
                s("1"),
            ])
            .expect("mediate serve")
        });
        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            run_cli(&[
                s("mediate"),
                s("call"),
                s("--socket"),
                sock_path.display().to_string(),
                s("--request"),
                s(r#"{"method":"ping"}"#),
            ])
            .expect("mediate call"),
            0
        );
        assert_eq!(server.join().expect("server join"), 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
