#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;

use thesmos_contracts::{PolicyBundleV1, StateRoot, to_canonical_json};
use thesmos_mediator::{MediatorRpcRequest, SessionMediator, call_mediator};
use thesmos_policy::{GrantUsageStore, PolicyIr};
use thesmos_sandbox::current_effective_uid;

fn req<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, String> {
    args.get(idx)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

pub fn run_mediate(args: &[String]) -> Result<u8, String> {
    if args.first().map(String::as_str) == Some("call") {
        return run_mediate_call(&args[1..]);
    }
    run_mediate_serve(args)
}

fn run_mediate_serve(args: &[String]) -> Result<u8, String> {
    let mut bundle_path: Option<PathBuf> = None;
    let mut socket_path: Option<PathBuf> = None;
    let mut max_requests: usize = 1;
    let mut trusted_issuers: BTreeSet<String> = BTreeSet::new();
    let mut grant_store_path: Option<PathBuf> = None;
    let mut state_root_path: Option<PathBuf> = None;
    let mut budget_wal_name: Option<String> = None;
    let mut ledger_name: Option<String> = None;
    let mut expected_uid: Option<u32> = Some(current_effective_uid());
    let mut allow_any_uid = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => {
                i += 1;
                bundle_path = Some(PathBuf::from(req(args, i, "--bundle")?));
            }
            "--socket" => {
                i += 1;
                socket_path = Some(PathBuf::from(req(args, i, "--socket")?));
            }
            "--max-requests" => {
                i += 1;
                let raw = req(args, i, "--max-requests")?;
                max_requests = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-requests '{raw}'"))?;
            }
            "--trusted-issuer" => {
                i += 1;
                trusted_issuers.insert(req(args, i, "--trusted-issuer")?.to_string());
            }
            "--grant-store" => {
                i += 1;
                grant_store_path = Some(PathBuf::from(req(args, i, "--grant-store")?));
            }
            "--state-root" => {
                i += 1;
                state_root_path = Some(PathBuf::from(req(args, i, "--state-root")?));
            }
            "--budget-wal-name" => {
                i += 1;
                budget_wal_name = Some(req(args, i, "--budget-wal-name")?.to_string());
            }
            "--ledger-name" => {
                i += 1;
                ledger_name = Some(req(args, i, "--ledger-name")?.to_string());
            }
            "--expected-uid" => {
                i += 1;
                let raw = req(args, i, "--expected-uid")?;
                let uid = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --expected-uid '{raw}'"))?;
                expected_uid = Some(uid);
                allow_any_uid = false;
            }
            "--allow-any-uid" => {
                allow_any_uid = true;
                expected_uid = None;
            }
            other => return Err(format!("unknown flag '{other}' for mediate")),
        }
        i += 1;
    }

    let bundle_path = bundle_path.ok_or_else(|| "missing --bundle <path>".to_string())?;
    let socket_path = socket_path.ok_or_else(|| "missing --socket <path>".to_string())?;

    let raw = fs::read_to_string(&bundle_path)
        .map_err(|e| format!("failed reading bundle '{}': {e}", bundle_path.display()))?;
    let bundle = PolicyBundleV1::from_json_str(&raw).map_err(|e| e.to_string())?;
    let ir = PolicyIr::compile(bundle).map_err(|e| e.to_string())?;

    let mut mediator = SessionMediator::new(ir).with_trusted_issuers(trusted_issuers);
    if allow_any_uid {
        mediator = mediator.allow_any_uid();
    } else if let Some(uid) = expected_uid {
        mediator = mediator.with_expected_uid(uid);
    }
    if let Some(ref sr) = state_root_path {
        let root = StateRoot::create_private(sr).map_err(|e| e.to_string())?;
        mediator = mediator
            .with_pinned_state_root(
                root,
                "grant_usage.jsonl",
                budget_wal_name.as_deref(),
                ledger_name.as_deref(),
            )
            .map_err(|e| e.to_string())?;
    } else if let Some(ref sp) = grant_store_path {
        let store = GrantUsageStore::open_or_create(sp).map_err(|e| e.to_string())?;
        mediator = mediator.with_grant_store(store);
    }

    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }
    let listener = UnixListener::bind(&socket_path)
        .map_err(|e| format!("failed binding socket '{}': {e}", socket_path.display()))?;
    let served = mediator
        .serve_n(&listener, max_requests)
        .map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&socket_path);

    let out = serde_json::json!({ "served": served, "socket": socket_path.display().to_string() });
    println!("{}", to_canonical_json(&out).map_err(|e| e.to_string())?);
    Ok(0)
}

fn run_mediate_call(args: &[String]) -> Result<u8, String> {
    let mut socket_path: Option<PathBuf> = None;
    let mut request_arg: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                i += 1;
                socket_path = Some(PathBuf::from(req(args, i, "--socket")?));
            }
            "--request" => {
                i += 1;
                request_arg = Some(req(args, i, "--request")?.to_string());
            }
            other => return Err(format!("unknown flag '{other}' for mediate call")),
        }
        i += 1;
    }

    let socket_path = socket_path.ok_or_else(|| "missing --socket <path>".to_string())?;
    let request_arg = request_arg.ok_or_else(|| "missing --request <json|@file>".to_string())?;
    let raw = if let Some(path) = request_arg.strip_prefix('@') {
        fs::read_to_string(path).map_err(|e| format!("failed reading request '{path}': {e}"))?
    } else {
        request_arg
    };
    let rpc_req: MediatorRpcRequest =
        serde_json::from_str(&raw).map_err(|e| format!("invalid RPC request JSON: {e}"))?;
    let resp = call_mediator(&socket_path, &rpc_req).map_err(|e| e.to_string())?;
    println!("{}", to_canonical_json(&resp).map_err(|e| e.to_string())?);
    Ok(0)
}
