#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use thesmos_budget::{BudgetPoolManager, PoolConfig};
use thesmos_contracts::{CapabilityGrantV1, TrustTier, hex_to_bytes, to_canonical_json};

pub fn run_budget(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err(
            "missing budget subcommand (init|reserve|settle|release|observe|promote)".to_string(),
        );
    }
    match args[0].as_str() {
        "init" => run_budget_init(&args[1..]),
        "reserve" => run_budget_reserve(&args[1..]),
        "settle" => run_budget_settle(&args[1..]),
        "release" => run_budget_release(&args[1..]),
        "observe" => run_budget_observe(&args[1..]),
        "promote" => run_budget_promote(&args[1..]),
        other => Err(format!("unknown budget subcommand '{other}'")),
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn req<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, String> {
    args.get(idx)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_u64(raw: &str, flag: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("invalid u64 '{raw}' for {flag}"))
}

fn parse_tier(s: &str) -> Result<TrustTier, String> {
    match s {
        "L0_SHADOW" => Ok(TrustTier::L0Shadow),
        "L1_STAGE_GATED" => Ok(TrustTier::L1StageGated),
        "L2_FINAL_GATE" => Ok(TrustTier::L2FinalGate),
        "L3_BOUNDED_AUTO" => Ok(TrustTier::L3BoundedAuto),
        _ => Err(format!("invalid trust tier '{s}'")),
    }
}

fn run_budget_init(args: &[String]) -> Result<u8, String> {
    let mut wal: Option<PathBuf> = None;
    let mut pool_id: Option<String> = None;
    let mut parent: Option<String> = None;
    let mut cap_microusd: u64 = 1_000_000;
    let mut cap_calls: u64 = 100;
    let mut cap_tokens: u64 = 100_000;
    let mut can_report_cost = true;
    let mut outward = false;
    let mut tier = TrustTier::L1StageGated;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--wal" => {
                i += 1;
                wal = Some(PathBuf::from(req(args, i, "--wal")?));
            }
            "--pool" => {
                i += 1;
                pool_id = Some(req(args, i, "--pool")?.to_string());
            }
            "--parent" => {
                i += 1;
                parent = Some(req(args, i, "--parent")?.to_string());
            }
            "--cap-microusd" => {
                i += 1;
                cap_microusd = parse_u64(req(args, i, "--cap-microusd")?, "--cap-microusd")?;
            }
            "--cap-calls" => {
                i += 1;
                cap_calls = parse_u64(req(args, i, "--cap-calls")?, "--cap-calls")?;
            }
            "--cap-tokens" => {
                i += 1;
                cap_tokens = parse_u64(req(args, i, "--cap-tokens")?, "--cap-tokens")?;
            }
            "--tier" => {
                i += 1;
                tier = parse_tier(req(args, i, "--tier")?)?;
            }
            "--outward" => outward = true,
            "--no-cost-reporting" => can_report_cost = false,
            other => return Err(format!("unknown flag '{other}' for budget init")),
        }
        i += 1;
    }

    let wal = wal.ok_or_else(|| "missing --wal <path>".to_string())?;
    let pool_id = pool_id.ok_or_else(|| "missing --pool <id>".to_string())?;
    let mut mgr = BudgetPoolManager::open_or_create(&wal).map_err(|e| e.to_string())?;
    let entry = mgr
        .create_pool(
            PoolConfig {
                pool_id,
                parent_pool_id: parent,
                cap_microusd,
                cap_calls,
                cap_tokens,
                can_report_cost,
                initial_trust_tier: tier,
                outward_or_money_or_zone_c: outward,
                p0: 0.01,
                alpha: 0.01,
            },
            now_secs(),
        )
        .map_err(|e| e.to_string())?;
    println!("{}", to_canonical_json(&entry).map_err(|e| e.to_string())?);
    Ok(0)
}

fn run_budget_reserve(args: &[String]) -> Result<u8, String> {
    let mut wal: Option<PathBuf> = None;
    let mut pool: Option<String> = None;
    let mut lease: Option<String> = None;
    let mut microusd: u64 = 0;
    let mut calls: u64 = 1;
    let mut tokens: u64 = 0;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--wal" => {
                i += 1;
                wal = Some(PathBuf::from(req(args, i, "--wal")?));
            }
            "--pool" => {
                i += 1;
                pool = Some(req(args, i, "--pool")?.to_string());
            }
            "--lease" => {
                i += 1;
                lease = Some(req(args, i, "--lease")?.to_string());
            }
            "--microusd" => {
                i += 1;
                microusd = parse_u64(req(args, i, "--microusd")?, "--microusd")?;
            }
            "--calls" => {
                i += 1;
                calls = parse_u64(req(args, i, "--calls")?, "--calls")?;
            }
            "--tokens" => {
                i += 1;
                tokens = parse_u64(req(args, i, "--tokens")?, "--tokens")?;
            }
            other => return Err(format!("unknown flag '{other}' for budget reserve")),
        }
        i += 1;
    }

    let wal = wal.ok_or_else(|| "missing --wal <path>".to_string())?;
    let pool = pool.ok_or_else(|| "missing --pool <id>".to_string())?;
    let lease = lease.ok_or_else(|| "missing --lease <id>".to_string())?;
    let mut mgr = BudgetPoolManager::open_or_create(&wal).map_err(|e| e.to_string())?;
    let active = mgr
        .reserve(&pool, &lease, microusd, calls, tokens, now_secs())
        .map_err(|e| e.to_string())?;
    println!("{}", to_canonical_json(&active).map_err(|e| e.to_string())?);
    Ok(0)
}

fn run_budget_settle(args: &[String]) -> Result<u8, String> {
    let mut wal: Option<PathBuf> = None;
    let mut lease: Option<String> = None;
    let mut epoch: Option<u64> = None;
    let mut microusd: u64 = 0;
    let mut calls: u64 = 1;
    let mut tokens: u64 = 0;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--wal" => {
                i += 1;
                wal = Some(PathBuf::from(req(args, i, "--wal")?));
            }
            "--lease" => {
                i += 1;
                lease = Some(req(args, i, "--lease")?.to_string());
            }
            "--epoch" => {
                i += 1;
                epoch = Some(parse_u64(req(args, i, "--epoch")?, "--epoch")?);
            }
            "--microusd" => {
                i += 1;
                microusd = parse_u64(req(args, i, "--microusd")?, "--microusd")?;
            }
            "--calls" => {
                i += 1;
                calls = parse_u64(req(args, i, "--calls")?, "--calls")?;
            }
            "--tokens" => {
                i += 1;
                tokens = parse_u64(req(args, i, "--tokens")?, "--tokens")?;
            }
            other => return Err(format!("unknown flag '{other}' for budget settle")),
        }
        i += 1;
    }

    let wal = wal.ok_or_else(|| "missing --wal <path>".to_string())?;
    let lease = lease.ok_or_else(|| "missing --lease <id>".to_string())?;
    let epoch = epoch.ok_or_else(|| "missing --epoch <u64>".to_string())?;
    let mut mgr = BudgetPoolManager::open_or_create(&wal).map_err(|e| e.to_string())?;
    let entry = mgr
        .settle(&lease, epoch, microusd, calls, tokens, now_secs())
        .map_err(|e| e.to_string())?;
    println!("{}", to_canonical_json(&entry).map_err(|e| e.to_string())?);
    Ok(0)
}

fn run_budget_release(args: &[String]) -> Result<u8, String> {
    let mut wal: Option<PathBuf> = None;
    let mut lease: Option<String> = None;
    let mut epoch: Option<u64> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--wal" => {
                i += 1;
                wal = Some(PathBuf::from(req(args, i, "--wal")?));
            }
            "--lease" => {
                i += 1;
                lease = Some(req(args, i, "--lease")?.to_string());
            }
            "--epoch" => {
                i += 1;
                epoch = Some(parse_u64(req(args, i, "--epoch")?, "--epoch")?);
            }
            other => return Err(format!("unknown flag '{other}' for budget release")),
        }
        i += 1;
    }

    let wal = wal.ok_or_else(|| "missing --wal <path>".to_string())?;
    let lease = lease.ok_or_else(|| "missing --lease <id>".to_string())?;
    let epoch = epoch.ok_or_else(|| "missing --epoch <u64>".to_string())?;
    let mut mgr = BudgetPoolManager::open_or_create(&wal).map_err(|e| e.to_string())?;
    let entry = mgr
        .release(&lease, epoch, now_secs())
        .map_err(|e| e.to_string())?;
    println!("{}", to_canonical_json(&entry).map_err(|e| e.to_string())?);
    Ok(0)
}

fn run_budget_observe(args: &[String]) -> Result<u8, String> {
    let mut wal: Option<PathBuf> = None;
    let mut pool: Option<String> = None;
    let mut violation: Option<bool> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--wal" => {
                i += 1;
                wal = Some(PathBuf::from(req(args, i, "--wal")?));
            }
            "--pool" => {
                i += 1;
                pool = Some(req(args, i, "--pool")?.to_string());
            }
            "--violation" => {
                i += 1;
                let v = req(args, i, "--violation")?;
                violation = Some(match v {
                    "true" | "1" => true,
                    "false" | "0" => false,
                    _ => return Err(format!("invalid --violation '{v}' (expected true|false)")),
                });
            }
            other => return Err(format!("unknown flag '{other}' for budget observe")),
        }
        i += 1;
    }

    let wal = wal.ok_or_else(|| "missing --wal <path>".to_string())?;
    let pool = pool.ok_or_else(|| "missing --pool <id>".to_string())?;
    let violation = violation.ok_or_else(|| "missing --violation <true|false>".to_string())?;
    let mut mgr = BudgetPoolManager::open_or_create(&wal).map_err(|e| e.to_string())?;
    let outcome = mgr
        .observe_trust_outcome(&pool, violation, now_secs())
        .map_err(|e| e.to_string())?;
    println!("{}", to_canonical_json(&outcome).map_err(|e| e.to_string())?);
    Ok(0)
}

fn run_budget_promote(args: &[String]) -> Result<u8, String> {
    let mut wal: Option<PathBuf> = None;
    let mut pool: Option<String> = None;
    let mut grant_path: Option<PathBuf> = None;
    let mut pubkey_hex: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--wal" => {
                i += 1;
                wal = Some(PathBuf::from(req(args, i, "--wal")?));
            }
            "--pool" => {
                i += 1;
                pool = Some(req(args, i, "--pool")?.to_string());
            }
            "--grant" => {
                i += 1;
                grant_path = Some(PathBuf::from(req(args, i, "--grant")?));
            }
            "--pubkey" => {
                i += 1;
                pubkey_hex = Some(req(args, i, "--pubkey")?.to_string());
            }
            other => return Err(format!("unknown flag '{other}' for budget promote")),
        }
        i += 1;
    }

    let wal = wal.ok_or_else(|| "missing --wal <path>".to_string())?;
    let pool = pool.ok_or_else(|| "missing --pool <id>".to_string())?;
    let grant_path = grant_path.ok_or_else(|| "missing --grant <file>".to_string())?;
    let pubkey_hex = pubkey_hex.ok_or_else(|| "missing --pubkey <hex>".to_string())?;

    let raw_grant = fs::read_to_string(&grant_path)
        .map_err(|e| format!("failed reading grant '{}': {e}", grant_path.display()))?;
    let grant = CapabilityGrantV1::from_json_str(&raw_grant).map_err(|e| e.to_string())?;
    let pk_bytes = hex_to_bytes(&pubkey_hex).map_err(|e| e.to_string())?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| "pubkey must be 32 bytes (64 hex chars)".to_string())?;

    let mut mgr = BudgetPoolManager::open_or_create(&wal).map_err(|e| e.to_string())?;
    let new_tier = mgr
        .promote_with_human_grant(&pool, &grant, &pk_arr, now_secs())
        .map_err(|e| e.to_string())?;
    let out = serde_json::json!({ "pool_id": pool, "trust_tier": new_tier });
    println!("{}", to_canonical_json(&out).map_err(|e| e.to_string())?);
    Ok(0)
}
