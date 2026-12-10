#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use thesmos_budget::BudgetPoolManager;
use thesmos_contracts::{
    CapabilityGrantV1, PolicyBundleV1, PolicyRuleV1, RuleEffect, SCHEMA_CAPABILITY_GRANT_V1,
    SCHEMA_POLICY_BUNDLE_V1, SensitivityZone, TrustTier, bytes_to_hex, to_canonical_json,
};
use thesmos_policy::{ActionRequest, GrantUsageStore};
use thesmos_sandbox::current_effective_uid;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("thesmos-devin-cli-{tag}-{nanos}-{n}"));
        fs::create_dir_all(&path).expect("mkdir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn thesmos_bin() -> &'static str {
    env!("CARGO_BIN_EXE_thesmos")
}

fn canonical_echo() -> String {
    fs::canonicalize("/bin/echo")
        .expect("canonical /bin/echo")
        .to_string_lossy()
        .into_owned()
}

fn make_signed_grant(
    key: &SigningKey,
    grant_id: &str,
    action: &str,
    prefix: &str,
    max_uses: u32,
    expires_at_unix: u64,
) -> CapabilityGrantV1 {
    let pk_hex = bytes_to_hex(&key.verifying_key().to_bytes());
    let mut g = CapabilityGrantV1 {
        schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
        grant_id: grant_id.to_string(),
        parent_grant_id: None,
        issuer: "human".to_string(),
        subject: "agent:atk".to_string(),
        allowed_actions: vec![action.to_string()],
        allowed_path_prefixes: vec![prefix.to_string()],
        max_sensitivity: SensitivityZone::ZoneB,
        max_trust_tier: TrustTier::L2FinalGate,
        outward_allowed: false,
        money_allowed: false,
        max_uses,
        expires_at_unix,
        signature_hex: None,
        issuer_pubkey_hex: Some(pk_hex),
    };
    let sig = key.sign(&g.signing_bytes());
    g.signature_hex = Some(bytes_to_hex(&sig.to_bytes()));
    g
}

fn write_grant_bundle(dir: &Path, pk_hex: &str, action: &str, resource: &str) -> PathBuf {
    let mut issuers = BTreeSet::new();
    issuers.insert(pk_hex.to_string());
    let bundle = PolicyBundleV1 {
        schema_version: SCHEMA_POLICY_BUNDLE_V1.to_string(),
        bundle_id: "devin-regression-bundle".to_string(),
        default_effect: RuleEffect::Forbid,
        rules: vec![PolicyRuleV1 {
            id: "grant-required".to_string(),
            effect: RuleEffect::Permit,
            event: "PreToolUse".to_string(),
            principal_pattern: "agent:*".to_string(),
            action_pattern: action.to_string(),
            resource_pattern: resource.to_string(),
            min_trust_tier: TrustTier::L0Shadow,
            max_sensitivity: SensitivityZone::ZoneB,
            require_grant: true,
            invariant_ids: vec!["S3".to_string()],
            runtimes: vec!["claude".to_string()],
            summary: "Require grant".to_string(),
        }],
        hooks: vec![],
        p0_null_violation_rate: 0.01,
        alpha: 0.01,
        trusted_grant_issuers: issuers,
    };
    let path = dir.join("bundle.json");
    fs::write(&path, to_canonical_json(&bundle).expect("bundle json")).expect("write bundle");
    path
}

#[test]
fn multiprocess_40_way_exec_single_use_grant_race() {
    let dir = TempDir::new("grant-race");
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let pk_hex = bytes_to_hex(&key.verifying_key().to_bytes());
    let echo_str = canonical_echo();
    let echo_parent = Path::new(&echo_str)
        .parent()
        .expect("echo parent")
        .to_string_lossy()
        .into_owned();

    let bundle_path = write_grant_bundle(dir.path(), &pk_hex, "proc.exec", &echo_str);
    let grant =
        make_signed_grant(&key, "exec-single-use", "proc.exec", &echo_parent, 1, 2_500_000_000);
    let grant_path = dir.path().join("grant.json");
    fs::write(&grant_path, to_canonical_json(&grant).expect("grant json")).expect("write grant");
    let store_path = dir.path().join("usage.jsonl");

    let mut children = Vec::with_capacity(40);
    for i in 0..40 {
        let child = Command::new(thesmos_bin())
            .args([
                "exec",
                "--bundle",
                &bundle_path.display().to_string(),
                "--grant",
                &grant_path.display().to_string(),
                "--grant-store",
                &store_path.display().to_string(),
                "--principal",
                "agent:atk",
                "--",
                &echo_str,
                &format!("pwned-{i}"),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn thesmos exec");
        children.push(child);
    }

    let mut allows = 0usize;
    let mut denies = 0usize;
    let mut stderr_errors = 0usize;
    for child in children {
        let out = child.wait_with_output().expect("wait exec");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr.trim().is_empty() {
            stderr_errors += 1;
        }
        if stdout.contains("\"allowed\":true") {
            allows += 1;
        } else if stdout.contains("\"allowed\":false") {
            denies += 1;
        }
    }
    assert_eq!(allows, 1, "40-way exec storm must allow exact 1 use");
    assert_eq!(denies, 39, "40-way exec storm must cleanly deny 39 uses");
    assert_eq!(
        stderr_errors, 0,
        "40-way exec storm must produce 0 store/hash errors"
    );
    let reopened = GrantUsageStore::open_or_create(&store_path).expect("reopen usage store");
    assert_eq!(reopened.used_count("exec-single-use"), 1);
}

#[test]
fn multiprocess_24_way_policy_check_single_use_grant_race() {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let pk_hex = bytes_to_hex(&key.verifying_key().to_bytes());
    let pc_dir = TempDir::new("policy-check-race");
    let pc_bundle = write_grant_bundle(pc_dir.path(), &pk_hex, "fs.read", "/probe/*");
    let pc_grant = make_signed_grant(&key, "policy-single-use", "fs.read", "/probe", 1, 2_500_000_000);
    let action = ActionRequest {
        request_id: "pc-race".to_string(),
        event: "PreToolUse".to_string(),
        principal: "agent:atk".to_string(),
        action: "fs.read".to_string(),
        resource: "/probe/file".to_string(),
        trust_tier: TrustTier::L1StageGated,
        sensitivity: SensitivityZone::ZoneA,
        symlink_escape_marker: false,
        grant: Some(pc_grant),
        now_unix: 0,
    };
    let action_path = pc_dir.path().join("action.json");
    fs::write(&action_path, to_canonical_json(&action).expect("action json")).expect("write action");
    let pc_store = pc_dir.path().join("pc-usage.jsonl");

    let mut pc_children = Vec::with_capacity(24);
    for _ in 0..24 {
        let child = Command::new(thesmos_bin())
            .args([
                "policy",
                "check",
                "--bundle",
                &pc_bundle.display().to_string(),
                "--action",
                &format!("@{}", action_path.display()),
                "--grant-store",
                &pc_store.display().to_string(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn policy check");
        pc_children.push(child);
    }

    let mut pc_allows = 0usize;
    let mut pc_denies = 0usize;
    let mut pc_errs = 0usize;
    for child in pc_children {
        let out = child.wait_with_output().expect("wait policy check");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr.trim().is_empty() {
            pc_errs += 1;
        }
        if stdout.contains("\"decision\":\"allow\"") {
            pc_allows += 1;
        } else if stdout.contains("\"decision\":\"deny\"") {
            pc_denies += 1;
        }
    }
    assert_eq!(pc_allows, 1);
    assert_eq!(pc_denies, 23);
    assert_eq!(pc_errs, 0);
}

#[test]
fn multiprocess_120_way_budget_reserve_storm_cap_calls_1() {
    let dir = TempDir::new("budget-race-120");
    let wal = dir.path().join("budget.wal");
    let init = Command::new(thesmos_bin())
        .args([
            "budget",
            "init",
            "--wal",
            &wal.display().to_string(),
            "--pool",
            "worker",
            "--cap-microusd",
            "100",
            "--cap-calls",
            "1",
            "--cap-tokens",
            "100",
        ])
        .output()
        .expect("budget init");
    assert!(init.status.success(), "init failed: {:?}", init);

    let mut children = Vec::with_capacity(120);
    for i in 0..120 {
        let child = Command::new(thesmos_bin())
            .args([
                "budget",
                "reserve",
                "--wal",
                &wal.display().to_string(),
                "--pool",
                "worker",
                "--lease",
                &format!("l-{i}"),
                "--microusd",
                "0",
                "--calls",
                "1",
                "--tokens",
                "0",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn reserve");
        children.push(child);
    }

    let mut reserved = 0usize;
    let mut exhausted = 0usize;
    let mut corrupt = 0usize;
    for child in children {
        let out = child.wait_with_output().expect("wait reserve");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.success() && stdout.contains("\"lease_id\"") {
            reserved += 1;
        } else if stderr.contains("calls cap exceeded") {
            exhausted += 1;
        } else if stderr.contains("WAL integrity")
            || stderr.contains("corrupt")
            || stderr.contains("expected seq")
            || stderr.contains("chain broken")
        {
            corrupt += 1;
        }
    }
    assert_eq!(reserved, 1, "120-way cap_calls=1 storm must reserve exact 1");
    assert_eq!(exhausted, 119, "120-way storm must cleanly exhaust 119");
    assert_eq!(corrupt, 0, "120-way storm must produce 0 WAL corruptions");

    let reopened = BudgetPoolManager::open_or_create(&wal).expect("clean subsequent reopen");
    assert_eq!(reopened.pool("worker").expect("worker").reserved_calls, 1);
}

#[test]
fn cli_forged_expiry_zero_estimate_bypass_and_mediate_uid_pinning() {
    let dir = TempDir::new("b3-b4-addd");
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let pk_hex = bytes_to_hex(&key.verifying_key().to_bytes());
    let echo_str = canonical_echo();

    // Blocking #4 via CLI `policy check`: expires_at_unix=100 + forged now_unix=50 MUST DENY.
    let bundle_path = write_grant_bundle(dir.path(), &pk_hex, "fs.read", "/probe/*");
    let expired = make_signed_grant(&key, "expired-cli", "fs.read", "/probe", 2, 100);
    let forged_action = ActionRequest {
        request_id: "forged-50".to_string(),
        event: "PreToolUse".to_string(),
        principal: "agent:atk".to_string(),
        action: "fs.read".to_string(),
        resource: "/probe/file".to_string(),
        trust_tier: TrustTier::L1StageGated,
        sensitivity: SensitivityZone::ZoneA,
        symlink_escape_marker: false,
        grant: Some(expired),
        now_unix: 50,
    };
    let action_path = dir.path().join("forged-action.json");
    fs::write(
        &action_path,
        to_canonical_json(&forged_action).expect("forged action json"),
    )
    .expect("write action");
    let usage_path = dir.path().join("expired-usage.jsonl");
    let out = Command::new(thesmos_bin())
        .args([
            "policy",
            "check",
            "--bundle",
            &bundle_path.display().to_string(),
            "--action",
            &format!("@{}", action_path.display()),
            "--grant-store",
            &usage_path.display().to_string(),
        ])
        .output()
        .expect("run policy check");
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"decision\":\"deny\""), "got: {stdout}");
    assert!(stdout.contains("expired"), "got: {stdout}");

    // Blocking #3 via CLI `exec`: cap_microusd=1, cap_calls=10, cap_tokens=1 rejects zero estimates.
    let exec_bundle = dir.path().join("exec-bundle.json");
    let free_bundle = PolicyBundleV1 {
        schema_version: SCHEMA_POLICY_BUNDLE_V1.to_string(),
        bundle_id: "exec-b3".to_string(),
        default_effect: RuleEffect::Forbid,
        rules: vec![PolicyRuleV1 {
            id: "allow-echo".to_string(),
            effect: RuleEffect::Permit,
            event: "PreToolUse".to_string(),
            principal_pattern: "agent:*".to_string(),
            action_pattern: "proc.exec".to_string(),
            resource_pattern: echo_str.clone(),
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
    fs::write(
        &exec_bundle,
        to_canonical_json(&free_bundle).expect("exec bundle json"),
    )
    .expect("write exec bundle");
    let wal = dir.path().join("b3.wal");
    assert!(
        Command::new(thesmos_bin())
            .args([
                "budget",
                "init",
                "--wal",
                &wal.display().to_string(),
                "--pool",
                "p1",
                "--cap-microusd",
                "1",
                "--cap-calls",
                "10",
                "--cap-tokens",
                "1",
            ])
            .status()
            .expect("init b3")
            .success()
    );
    let zero_exec = Command::new(thesmos_bin())
        .args([
            "exec",
            "--bundle",
            &exec_bundle.display().to_string(),
            "--budget-wal",
            &wal.display().to_string(),
            "--budget-pool",
            "p1",
            "--",
            &echo_str,
            "free",
        ])
        .output()
        .expect("zero exec");
    assert_eq!(zero_exec.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&zero_exec.stdout).contains("\"allowed\":false"));

    // Explicit conservative upper bound runs once, settles (1, 1), and blocks 2nd run.
    let ok_exec = Command::new(thesmos_bin())
        .args([
            "exec",
            "--bundle",
            &exec_bundle.display().to_string(),
            "--budget-wal",
            &wal.display().to_string(),
            "--budget-pool",
            "p1",
            "--est-microusd",
            "1",
            "--est-tokens",
            "1",
            "--",
            &echo_str,
            "once",
        ])
        .output()
        .expect("bounded exec 1");
    assert_eq!(ok_exec.status.code(), Some(0));
    let second_exec = Command::new(thesmos_bin())
        .args([
            "exec",
            "--bundle",
            &exec_bundle.display().to_string(),
            "--budget-wal",
            &wal.display().to_string(),
            "--budget-pool",
            "p1",
            "--est-microusd",
            "1",
            "--est-tokens",
            "1",
            "--",
            &echo_str,
            "twice",
        ])
        .output()
        .expect("bounded exec 2");
    assert_eq!(second_exec.status.code(), Some(2));

    // Additional D via CLI `mediate`: mismatched --expected-uid rejects peer connection.
    let sock = dir.path().join("uid-pin.sock");
    let wrong_uid = current_effective_uid().wrapping_add(1);
    let server = Command::new(thesmos_bin())
        .args([
            "mediate",
            "--bundle",
            &exec_bundle.display().to_string(),
            "--socket",
            &sock.display().to_string(),
            "--max-requests",
            "1",
            "--expected-uid",
            &wrong_uid.to_string(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mediate");
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let call_out = Command::new(thesmos_bin())
        .args([
            "mediate",
            "call",
            "--socket",
            &sock.display().to_string(),
            "--request",
            r#"{"method":"ping"}"#,
        ])
        .output()
        .expect("mediate call");
    assert!(!call_out.status.success(), "mismatched UID client must fail");
    let srv_out = server.wait_with_output().expect("wait mediate");
    assert!(!srv_out.status.success(), "mismatched UID server must reject");
    assert!(
        String::from_utf8_lossy(&srv_out.stderr).contains("untrusted"),
        "expected untrusted peer error, got: {}",
        String::from_utf8_lossy(&srv_out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn devin_r2_cli_n1_lock_symlink_flip_storm() {
    use std::os::unix::fs::symlink;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64};

    let n1_dir = TempDir::new("r2-n1-cli");
    let n1_wal = n1_dir.path().join("budget.wal");
    assert!(
        Command::new(thesmos_bin())
            .args([
                "budget",
                "init",
                "--wal",
                &n1_wal.display().to_string(),
                "--pool",
                "worker",
                "--cap-microusd",
                "100",
                "--cap-calls",
                "1",
                "--cap-tokens",
                "100",
            ])
            .status()
            .expect("init n1")
            .success()
    );
    let ta = n1_dir.path().join("lock-a");
    let tb = n1_dir.path().join("lock-b");
    fs::write(&ta, b"").expect("ta");
    fs::write(&tb, b"").expect("tb");
    let lock_path = n1_dir.path().join("budget.wal.lock");
    let flip_tmp = n1_dir.path().join("budget.wal.lock.flip-tmp");
    symlink(&ta, &lock_path).expect("initial symlink");

    let stop = Arc::new(AtomicBool::new(false));
    let flips = Arc::new(AtomicU64::new(0));
    let stop_c = Arc::clone(&stop);
    let flips_c = Arc::clone(&flips);
    let ta_c = ta.clone();
    let tb_c = tb.clone();
    let lp_c = lock_path.clone();
    let ft_c = flip_tmp.clone();
    let flipper = thread::spawn(move || {
        let mut toggle = false;
        while !stop_c.load(Ordering::Relaxed) {
            let target = if toggle { &tb_c } else { &ta_c };
            let _ = fs::remove_file(&ft_c);
            if symlink(target, &ft_c).is_ok() && fs::rename(&ft_c, &lp_c).is_ok() {
                flips_c.fetch_add(1, Ordering::Relaxed);
                toggle = !toggle;
            }
        }
    });

    let mut children = Vec::with_capacity(48);
    for i in 0..48 {
        children.push(
            Command::new(thesmos_bin())
                .args([
                    "budget",
                    "reserve",
                    "--wal",
                    &n1_wal.display().to_string(),
                    "--pool",
                    "worker",
                    "--lease",
                    &format!("n1-{i}"),
                    "--microusd",
                    "0",
                    "--calls",
                    "1",
                    "--tokens",
                    "0",
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn reserve"),
        );
    }
    let mut reserved = 0usize;
    let mut exhausted = 0usize;
    let mut corrupt = 0usize;
    for child in children {
        let out = child.wait_with_output().expect("wait reserve");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.success() && stdout.contains("\"lease_id\"") {
            reserved += 1;
        } else if stderr.contains("calls cap exceeded") {
            exhausted += 1;
        } else {
            corrupt += 1;
        }
    }
    stop.store(true, Ordering::Relaxed);
    flipper.join().expect("join flipper");
    assert!(flips.load(Ordering::Relaxed) > 0, "expected active symlink flips");
    assert_eq!(reserved, 1, "N1 CLI must reserve exact 1");
    assert_eq!(exhausted, 47, "N1 CLI must exhaust 47");
    assert_eq!(corrupt, 0, "N1 CLI must have 0 WAL corruptions");
}

#[test]
fn devin_r2_cli_n2_zero_cost_settle_denied() {
    let n2_dir = TempDir::new("r2-n2-cli");
    let n2_wal = n2_dir.path().join("zero-settle.wal");
    assert!(
        Command::new(thesmos_bin())
            .args([
                "budget",
                "init",
                "--wal",
                &n2_wal.display().to_string(),
                "--pool",
                "zpool",
                "--cap-microusd",
                "1",
                "--cap-calls",
                "100",
                "--cap-tokens",
                "1",
            ])
            .status()
            .expect("init zpool")
            .success()
    );
    let r1 = Command::new(thesmos_bin())
        .args([
            "budget",
            "reserve",
            "--wal",
            &n2_wal.display().to_string(),
            "--pool",
            "zpool",
            "--lease",
            "z0",
            "--microusd",
            "1",
            "--calls",
            "1",
            "--tokens",
            "1",
        ])
        .output()
        .expect("reserve z0");
    assert!(r1.status.success());
    let s1 = Command::new(thesmos_bin())
        .args([
            "budget",
            "settle",
            "--wal",
            &n2_wal.display().to_string(),
            "--lease",
            "z0",
            "--epoch",
            "1",
            "--microusd",
            "0",
            "--calls",
            "1",
            "--tokens",
            "0",
        ])
        .output()
        .expect("zero settle z0");
    assert_eq!(s1.status.code(), Some(2), "zero-cost settle must fail closed");
    assert!(
        String::from_utf8_lossy(&s1.stderr).contains("unverified downward settlement"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&s1.stderr)
    );
    let r2 = Command::new(thesmos_bin())
        .args([
            "budget",
            "reserve",
            "--wal",
            &n2_wal.display().to_string(),
            "--pool",
            "zpool",
            "--lease",
            "z1",
            "--microusd",
            "1",
            "--calls",
            "1",
            "--tokens",
            "1",
        ])
        .output()
        .expect("reserve z1");
    assert_eq!(
        r2.status.code(),
        Some(2),
        "second reserve after denied zero-settle must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&r2.stderr).contains("cap exceeded"),
        "expected cap exceeded, got: {}",
        String::from_utf8_lossy(&r2.stderr)
    );
}

#[cfg(unix)]
#[test]
fn devin_r2_cli_n3_tmp_and_wal_symlink_attacks() {
    use std::io::Write;
    use std::os::unix::fs::symlink;

    let n3_dir = TempDir::new("r2-n3-cli");
    let n3_wal = n3_dir.path().join("budget.wal");
    let victim = n3_dir.path().join("victim-important.txt");
    let sentinel = "IMPORTANT_VICTIM_SENTINEL_7321\n".repeat(8);
    fs::write(&victim, &sentinel).expect("write victim");
    assert!(
        Command::new(thesmos_bin())
            .args([
                "budget",
                "init",
                "--wal",
                &n3_wal.display().to_string(),
                "--pool",
                "vp",
                "--cap-microusd",
                "100",
                "--cap-calls",
                "10",
                "--cap-tokens",
                "100",
            ])
            .status()
            .expect("init n3")
            .success()
    );
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&n3_wal)
            .expect("append torn");
        write!(f, "{{\"schema_version\":\"budget_ledger.v1\",\"seq\":").expect("write torn");
    }
    symlink(&victim, n3_dir.path().join("budget.wal.tmp")).expect("symlink .tmp -> victim");
    let probe = Command::new(thesmos_bin())
        .args([
            "budget",
            "reserve",
            "--wal",
            &n3_wal.display().to_string(),
            "--pool",
            "vp",
            "--lease",
            "after-recovery",
            "--calls",
            "1",
        ])
        .output()
        .expect("reserve after recovery");
    assert!(
        probe.status.success(),
        "safe torn-tail recovery must succeed: {}",
        String::from_utf8_lossy(&probe.stderr)
    );
    assert_eq!(fs::read_to_string(&victim).expect("read victim"), sentinel);
    assert!(
        !fs::symlink_metadata(&n3_wal)
            .expect("lstat wal")
            .file_type()
            .is_symlink()
    );

    let sym_wal = n3_dir.path().join("sym.wal");
    symlink(&victim, &sym_wal).expect("symlink wal -> victim");
    symlink(&victim, n3_dir.path().join("sym.wal.tmp")).expect("symlink tmp -> victim");
    let sym_probe = Command::new(thesmos_bin())
        .args([
            "budget",
            "reserve",
            "--wal",
            &sym_wal.display().to_string(),
            "--pool",
            "vp",
            "--lease",
            "sym-fail",
            "--calls",
            "1",
        ])
        .output()
        .expect("symlink wal reserve");
    assert_eq!(sym_probe.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&victim).expect("read victim after sym"), sentinel);
}
