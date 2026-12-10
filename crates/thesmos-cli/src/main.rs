#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use thesmos_attest::verify_ledger_file;
use thesmos_contracts::{
    CapabilityGrantV1, DecisionOutcome, PolicyBundleV1, SensitivityZone, TrustTier,
    to_canonical_json,
};
use thesmos_mediator::{MediatedExecSpec, detect_os_capabilities, execute_single_shot};
use thesmos_policy::{ActionRequest, PolicyIr};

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
        "exec" => run_exec(&args[1..]),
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
        return Err("missing policy subcommand (expected 'check' or 'describe')".to_string());
    }
    match args[0].as_str() {
        "check" => run_policy_check(&args[1..]),
        "describe" => run_policy_describe(&args[1..]),
        other => Err(format!("unknown policy subcommand '{other}'")),
    }
}

fn run_policy_check(args: &[String]) -> Result<u8, String> {
    let mut bundle_path: Option<PathBuf> = None;
    let mut action_arg: Option<String> = None;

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
            other => return Err(format!("unknown flag '{other}' for policy check")),
        }
        idx += 1;
    }

    let bundle_path = bundle_path.ok_or_else(|| "missing --bundle <path>".to_string())?;
    let action_arg = action_arg.ok_or_else(|| "missing --action <json|@path|->".to_string())?;

    let ir = load_policy_ir(&bundle_path)?;
    let raw_action = if action_arg == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed reading stdin: {e}"))?;
        buf
    } else if let Some(path) = action_arg.strip_prefix('@') {
        fs::read_to_string(path).map_err(|e| format!("failed reading action file '{path}': {e}"))?
    } else {
        action_arg
    };

    let req: ActionRequest =
        serde_json::from_str(&raw_action).map_err(|e| format!("invalid action JSON: {e}"))?;
    let receipt = ir.evaluate(&req);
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
            "--json" => {
                json_flag = true;
            }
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
    let out = to_canonical_json(&desc).map_err(|e| e.to_string())?;
    println!("{out}");
    Ok(0)
}

fn run_exec(args: &[String]) -> Result<u8, String> {
    let mut bundle_path: Option<PathBuf> = None;
    let mut ledger_path: Option<PathBuf> = None;
    let mut grant_path: Option<PathBuf> = None;
    let mut principal = "agent:local".to_string();
    let mut trust_tier = TrustTier::L1StageGated;
    let mut sensitivity = SensitivityZone::ZoneA;
    let mut command: Vec<String> = Vec::new();

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--" => {
                command.extend(args[idx + 1..].iter().cloned());
                break;
            }
            "--bundle" => {
                idx += 1;
                bundle_path = Some(PathBuf::from(require_arg(args, idx, "--bundle")?));
            }
            "--ledger" => {
                idx += 1;
                ledger_path = Some(PathBuf::from(require_arg(args, idx, "--ledger")?));
            }
            "--grant" => {
                idx += 1;
                grant_path = Some(PathBuf::from(require_arg(args, idx, "--grant")?));
            }
            "--principal" => {
                idx += 1;
                principal = require_arg(args, idx, "--principal")?.to_string();
            }
            "--trust-tier" => {
                idx += 1;
                trust_tier = parse_trust_tier(require_arg(args, idx, "--trust-tier")?)?;
            }
            "--sensitivity" => {
                idx += 1;
                sensitivity = parse_sensitivity(require_arg(args, idx, "--sensitivity")?)?;
            }
            other => return Err(format!("unknown flag '{other}' for exec")),
        }
        idx += 1;
    }

    let bundle_path = bundle_path.ok_or_else(|| "missing --bundle <path>".to_string())?;
    if command.is_empty() {
        return Err("missing command after '--'".to_string());
    }

    let ir = load_policy_ir(&bundle_path)?;
    let grant = if let Some(gp) = grant_path {
        let raw = fs::read_to_string(&gp)
            .map_err(|e| format!("failed reading grant '{}': {e}", gp.display()))?;
        Some(CapabilityGrantV1::from_json_str(&raw).map_err(|e| e.to_string())?)
    } else {
        None
    };

    let spec = MediatedExecSpec {
        principal,
        trust_tier,
        sensitivity,
        grant,
        command,
    };
    let result = execute_single_shot(&ir, &spec, ledger_path.as_deref())
        .map_err(|e| e.to_string())?;
    let out = to_canonical_json(&result).map_err(|e| e.to_string())?;
    println!("{out}");

    if !result.allowed {
        return Ok(2);
    }
    match result.exit_code {
        Some(0) => Ok(0),
        Some(code) => Ok(u8::try_from(code).unwrap_or(1)),
        None => Ok(1),
    }
}

fn run_attest(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args[0] != "verify" {
        return Err("expected 'attest verify --ledger <path>'".to_string());
    }
    let mut ledger_path: Option<PathBuf> = None;
    let mut idx = 1usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--ledger" => {
                idx += 1;
                ledger_path = Some(PathBuf::from(require_arg(args, idx, "--ledger")?));
            }
            other => return Err(format!("unknown flag '{other}' for attest verify")),
        }
        idx += 1;
    }
    let ledger_path = ledger_path.ok_or_else(|| "missing --ledger <path>".to_string())?;
    let report = verify_ledger_file(&ledger_path, None).map_err(|e| e.to_string())?;
    let out = to_canonical_json(&report).map_err(|e| e.to_string())?;
    println!("{out}");
    Ok(0)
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
    let out = to_canonical_json(&caps).map_err(|e| e.to_string())?;
    println!("{out}");
    Ok(0)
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
  thesmos policy check --bundle <file> --action <json|@file|->
  thesmos policy describe --bundle <file> --json
  thesmos exec --bundle <file> [--ledger <file>] [--grant <file>] -- <cmd> [args...]
  thesmos attest verify --ledger <file>
  thesmos capabilities --json"
        .to_string()
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use thesmos_contracts::{
        PolicyBundleV1, PolicyRuleV1, RuleEffect, SCHEMA_POLICY_BUNDLE_V1, SensitivityZone,
        TrustTier, to_canonical_json,
    };

    use super::*;

    #[test]
    fn cli_end_to_end_subcommands() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("thesmos-cli-{nanos}"));
        fs::create_dir_all(&dir).expect("mkdir");
        let bundle_path = dir.join("bundle.json");
        let ledger_path = dir.join("ledger.jsonl");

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
                resource_pattern: "/bin/echo".to_string(),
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
        };
        fs::write(&bundle_path, to_canonical_json(&bundle).expect("json")).expect("write");

        // 1. policy describe --json
        let rc = run_cli(&[
            "policy".to_string(),
            "describe".to_string(),
            "--bundle".to_string(),
            bundle_path.display().to_string(),
            "--json".to_string(),
        ])
        .expect("describe");
        assert_eq!(rc, 0);

        // 2. policy check (allow)
        let action_allow = r#"{"request_id":"c1","event":"PreToolUse","principal":"agent:local","action":"proc.exec","resource":"/bin/echo","trust_tier":"L1_STAGE_GATED","sensitivity":"zone_a","now_unix":100}"#;
        let rc = run_cli(&[
            "policy".to_string(),
            "check".to_string(),
            "--bundle".to_string(),
            bundle_path.display().to_string(),
            "--action".to_string(),
            action_allow.to_string(),
        ])
        .expect("check allow");
        assert_eq!(rc, 0);

        // 3. policy check (deny)
        let action_deny = r#"{"request_id":"c2","event":"PreToolUse","principal":"agent:local","action":"proc.exec","resource":"/bin/rm","trust_tier":"L1_STAGE_GATED","sensitivity":"zone_a","now_unix":100}"#;
        let rc = run_cli(&[
            "policy".to_string(),
            "check".to_string(),
            "--bundle".to_string(),
            bundle_path.display().to_string(),
            "--action".to_string(),
            action_deny.to_string(),
        ])
        .expect("check deny");
        assert_eq!(rc, 2);

        // 4. exec + attest verify
        let rc = run_cli(&[
            "exec".to_string(),
            "--bundle".to_string(),
            bundle_path.display().to_string(),
            "--ledger".to_string(),
            ledger_path.display().to_string(),
            "--".to_string(),
            "/bin/echo".to_string(),
            "hello".to_string(),
        ])
        .expect("exec");
        assert_eq!(rc, 0);

        let rc = run_cli(&[
            "attest".to_string(),
            "verify".to_string(),
            "--ledger".to_string(),
            ledger_path.display().to_string(),
        ])
        .expect("attest verify");
        assert_eq!(rc, 0);

        // 5. capabilities --json
        let rc = run_cli(&["capabilities".to_string(), "--json".to_string()]).expect("caps");
        assert_eq!(rc, 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
