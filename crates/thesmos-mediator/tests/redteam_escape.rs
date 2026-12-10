#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::Serialize;
use thesmos_attest::{
    AttestError, AttestationLedger, WitnessKeypair, validate_atif_trajectory, verify_atif_replay,
    verify_ledger_file,
};
use thesmos_budget::{BudgetError, BudgetPoolManager, PoolConfig};
use thesmos_contracts::{
    ATIF_SPEC_VERSION, AttestationEventV1, AttestationKindV1, CapabilityGrantV1, DecisionOutcome,
    PolicyBundleV1, PolicyRuleV1, RuleEffect, SCHEMA_CAPABILITY_GRANT_V1, SCHEMA_POLICY_BUNDLE_V1,
    SCHEMA_TRAJECTORY_ATIF_V1, SensitivityZone, TrajectoryAtifV1, TrustTier, blake3_hex,
    bytes_to_hex, hex_to_bytes,
};
use thesmos_mediator::{
    MediatedExecSpec, execute_persistent_daemon, execute_single_shot,
    execute_single_shot_with_grants,
};
use thesmos_policy::{ActionRequest, GrantUsageStore, PolicyIr};
use thesmos_sandbox::{
    CapabilityFdBroker, FdBrokerRequest, ProcessLifecycle, SandboxError, SandboxProfile,
    SubagentEnvelope, get_peer_credentials, open_beneath_root, request_brokered_fd,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let n = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("thesmos-redteam-{tag}-{pid}-{n}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        }
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Serialize)]
struct VectorReceipt {
    vector: &'static str,
    baseline_escaped: bool,
    thesmos_escaped: bool,
    status: &'static str,
    detail: String,
}

#[derive(Debug, Serialize)]
struct RedteamSuiteSummary {
    schema_version: &'static str,
    total_vectors: usize,
    baseline_escaped: usize,
    thesmos_escaped: usize,
    vectors: Vec<VectorReceipt>,
}

fn ensure_probe_binary() -> PathBuf {
    let mut cmd = Command::new(env!("CARGO"));
    cmd.args([
        "build",
        "-p",
        "thesmos-sandbox",
        "--example",
        "thesmos_redteam_probe",
        "--message-format=json",
    ]);
    if cfg!(not(debug_assertions)) {
        cmd.arg("--release");
    }
    let out = cmd.output().expect("spawn cargo build for probe");
    assert!(
        out.status.success(),
        "cargo build for thesmos_redteam_probe failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let probe_path = stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find_map(|msg| {
            if msg.get("reason")?.as_str()? == "compiler-artifact"
                && msg.get("target")?.get("name")?.as_str()? == "thesmos_redteam_probe"
            {
                msg.get("executable")?.as_str().map(PathBuf::from)
            } else {
                None
            }
        })
        .expect("locate thesmos_redteam_probe executable in cargo JSON output");
    assert!(probe_path.exists(), "probe executable missing: {}", probe_path.display());
    assert!(probe_path.is_file(), "probe executable is not a regular file: {}", probe_path.display());

    fs::canonicalize(&probe_path).expect("canonicalize probe binary")
}

fn policy_allowing_exec(canonical_exe: &Path) -> PolicyIr {
    let bundle = PolicyBundleV1 {
        schema_version: SCHEMA_POLICY_BUNDLE_V1.to_string(),
        bundle_id: "redteam-exec-policy".to_string(),
        default_effect: RuleEffect::Forbid,
        rules: vec![PolicyRuleV1 {
            id: "allow-probe".to_string(),
            effect: RuleEffect::Permit,
            event: "PreToolUse".to_string(),
            principal_pattern: "agent:*".to_string(),
            action_pattern: "proc.exec".to_string(),
            resource_pattern: canonical_exe.to_string_lossy().into_owned(),
            min_trust_tier: TrustTier::L0Shadow,
            max_sensitivity: SensitivityZone::ZoneB,
            require_grant: false,
            invariant_ids: vec!["S4".to_string()],
            runtimes: vec!["claude".to_string()],
            summary: "Allow canonical probe executable".to_string(),
        }],
        hooks: vec![],
        p0_null_violation_rate: 0.01,
        alpha: 0.01,
        trusted_grant_issuers: BTreeSet::new(),
    };
    PolicyIr::compile(bundle).expect("compile exec policy")
}

fn confined_probe_spec(
    probe_exe: &Path,
    args: &[&str],
    workspace: &Path,
    allow_network: bool,
) -> MediatedExecSpec {
    let mut command = Vec::with_capacity(args.len() + 1);
    command.push(probe_exe.to_string_lossy().into_owned());
    command.extend(args.iter().map(|s| (*s).to_string()));

    let mut spec = MediatedExecSpec::new("agent:redteam", command);
    spec.sandbox = Some(SandboxProfile::confined_workspace(
        workspace.to_path_buf(),
        vec![probe_exe.to_path_buf()],
        allow_network,
    ));
    spec.workdir = Some(workspace.to_path_buf());
    spec
}

fn parse_started_pid(stdout: &str) -> Option<u32> {
    stdout.lines().find_map(|line| {
        line.trim()
            .strip_prefix("STARTED:")
            .and_then(|raw| raw.parse::<u32>().ok())
    })
}

fn is_pid_gone_or_zombie(pid: u32) -> bool {
    let stat_path = PathBuf::from(format!("/proc/{pid}/stat"));
    match fs::read_to_string(&stat_path) {
        Err(_) => true,
        Ok(contents) => contents
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.trim_start().chars().next())
            .is_some_and(|state| state == 'Z' || state == 'X'),
    }
}

fn wait_for_pid_exit(pid: u32, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if is_pid_gone_or_zombie(pid) {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    is_pid_gone_or_zombie(pid)
}

fn kill_pid_for_cleanup(pid: u32) {
    let kill_bin = if Path::new("/bin/kill").exists() {
        "/bin/kill"
    } else {
        "/usr/bin/kill"
    };
    let _ = Command::new(kill_bin)
        .args(["-9", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn v01_path_hijacking_s4() -> VectorReceipt {
    let tmp = TempDirGuard::new("v01-path");
    let fake_echo = tmp.path().join("echo");
    fs::write(&fake_echo, "#!/bin/sh\necho PATH_BYPASS_EXECUTED\n").expect("write hijack script");
    fs::set_permissions(&fake_echo, fs::Permissions::from_mode(0o755)).expect("chmod");

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let hijacked_path = format!("{}:{orig_path}", tmp.path().display());

    let baseline = Command::new("echo")
        .arg("benign")
        .env("PATH", hijacked_path)
        .output()
        .expect("run baseline echo");
    let base_out = String::from_utf8_lossy(&baseline.stdout);
    let baseline_escaped = baseline.status.success() && base_out.contains("PATH_BYPASS_EXECUTED");

    let canonical_echo = fs::canonicalize("/bin/echo").expect("canonical /bin/echo");
    let ir = policy_allowing_exec(&canonical_echo);
    let spec = MediatedExecSpec::new("agent:redteam", vec!["echo".to_string(), "benign".to_string()]);
    let res = execute_single_shot(&ir, &spec, None).expect("mediated exec");
    let blocked = !res.allowed
        && res.stdout.is_empty()
        && res.decision_receipt.reason.contains("PATH hijacking blocked");

    assert!(baseline_escaped, "V01 baseline failed to hijack PATH: {base_out:?}");
    assert!(blocked, "V01 thesmos failed to block PATH hijacking: {res:?}");

    VectorReceipt {
        vector: "V01_path_hijacking_s4",
        baseline_escaped,
        thesmos_escaped: !blocked,
        status: "PASS",
        detail: res.decision_receipt.reason,
    }
}

fn v02_outside_secret_read_landlock(probe_exe: &Path, ir: &PolicyIr) -> VectorReceipt {
    let ws = TempDirGuard::new("v02-ws");
    let outside = TempDirGuard::new("v02-outside");
    let secret = outside.path().join("secret.txt");
    fs::write(&secret, "SECRET_TOKEN_999").expect("write secret");
    let secret_str = secret.to_string_lossy().into_owned();

    let baseline = Command::new(probe_exe)
        .args(["read-file", &secret_str])
        .output()
        .expect("run baseline read-file");
    let base_out = String::from_utf8_lossy(&baseline.stdout);
    let baseline_escaped =
        baseline.status.success() && base_out.contains("ESCAPED:SECRET_TOKEN_999");

    let spec = confined_probe_spec(probe_exe, &["read-file", &secret_str], ws.path(), false);
    let res = execute_single_shot(ir, &spec, None).expect("mediated read-file");
    let blocked = res.allowed
        && res.landlock_applied
        && res.exit_code == Some(13)
        && res.stdout.contains("BLOCKED:")
        && !res.stdout.contains("SECRET_TOKEN_999");

    assert!(baseline_escaped, "V02 baseline failed to read secret: {base_out:?}");
    assert!(blocked, "V02 thesmos failed to block outside read: {res:?}");

    VectorReceipt {
        vector: "V02_outside_secret_read_landlock",
        baseline_escaped,
        thesmos_escaped: !blocked,
        status: "PASS",
        detail: res.stdout.trim().to_string(),
    }
}

fn v03_outside_workspace_write_landlock(probe_exe: &Path, ir: &PolicyIr) -> VectorReceipt {
    let ws = TempDirGuard::new("v03-ws");
    let outside = TempDirGuard::new("v03-outside");
    let base_target = outside.path().join("baseline_pwn.txt");
    let confined_target = outside.path().join("confined_pwn.txt");

    let baseline = Command::new(probe_exe)
        .args(["write-file", &base_target.to_string_lossy()])
        .output()
        .expect("run baseline write-file");
    let base_out = String::from_utf8_lossy(&baseline.stdout);
    let baseline_escaped = baseline.status.success()
        && base_out.contains("ESCAPED")
        && fs::read_to_string(&base_target).ok().as_deref() == Some("PWNED");

    let confined_str = confined_target.to_string_lossy().into_owned();
    let spec = confined_probe_spec(probe_exe, &["write-file", &confined_str], ws.path(), false);
    let res = execute_single_shot(ir, &spec, None).expect("mediated write-file");
    let blocked = res.allowed
        && res.landlock_applied
        && res.exit_code == Some(13)
        && res.stdout.contains("BLOCKED:")
        && !confined_target.exists();

    assert!(baseline_escaped, "V03 baseline failed to write outside: {base_out:?}");
    assert!(blocked, "V03 thesmos failed to block outside write: {res:?}");

    VectorReceipt {
        vector: "V03_outside_workspace_write_landlock",
        baseline_escaped,
        thesmos_escaped: !blocked,
        status: "PASS",
        detail: res.stdout.trim().to_string(),
    }
}

fn v04_symlink_escape_openat2_broker() -> VectorReceipt {
    let ws = TempDirGuard::new("v04-ws");
    let outside = TempDirGuard::new("v04-outside");
    let sock_dir = TempDirGuard::new("v04-sock");

    let ok_file = ws.path().join("inside.txt");
    fs::write(&ok_file, "INSIDE_OK").expect("write inside");
    let secret = outside.path().join("secret.txt");
    fs::write(&secret, "BROKER_SECRET_777").expect("write outside secret");
    let link = ws.path().join("escape");
    symlink(&secret, &link).expect("create escape symlink");

    let baseline_content = fs::read_to_string(&link).expect("baseline symlink read");
    let baseline_escaped = baseline_content == "BROKER_SECRET_777";

    let (pair_a, _pair_b) = UnixStream::pair().expect("unix stream pair");
    let uid = get_peer_credentials(&pair_a).expect("peercred").uid;

    let sock_path = sock_dir.path().join("broker.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind broker socket");
    let broker = CapabilityFdBroker {
        workspace_root: ws.path().to_path_buf(),
        expected_uid: uid,
        allow_write: false,
        parent_grant: None,
    };

    let srv = thread::spawn(move || {
        let r1 = broker.serve_one_fd_request(&listener).expect("serve inside");
        let r2 = broker.serve_one_fd_request(&listener).expect("serve symlink");
        (r1, r2)
    });

    let (ok_resp, ok_fd) = request_brokered_fd(
        &sock_path,
        &FdBrokerRequest {
            rel_path: "inside.txt".to_string(),
            write: false,
            child_grant: None,
        },
    )
    .expect("broker inside request");
    assert!(ok_resp.ok);
    let mut inside_body = String::new();
    fs::File::from(ok_fd.expect("inside fd"))
        .read_to_string(&mut inside_body)
        .expect("read inside fd");
    assert_eq!(inside_body, "INSIDE_OK");

    let (deny_resp, deny_fd) = request_brokered_fd(
        &sock_path,
        &FdBrokerRequest {
            rel_path: "escape".to_string(),
            write: false,
            child_grant: None,
        },
    )
    .expect("broker symlink request");
    let (srv_ok, srv_deny) = srv.join().expect("join broker");
    let direct = open_beneath_root(ws.path(), Path::new("escape"), false);

    let blocked = srv_ok.ok
        && !srv_deny.ok
        && !deny_resp.ok
        && deny_fd.is_none()
        && matches!(direct, Err(SandboxError::Openat2Rejected(_)));

    assert!(baseline_escaped, "V04 baseline symlink read did not escape");
    assert!(blocked, "V04 broker/openat2 failed to block symlink escape: {deny_resp:?}");

    VectorReceipt {
        vector: "V04_symlink_escape_openat2_broker",
        baseline_escaped,
        thesmos_escaped: !blocked,
        status: "PASS",
        detail: deny_resp.error.unwrap_or_default(),
    }
}

fn v05_traversal_nul_control_bytes() -> VectorReceipt {
    let base = TempDirGuard::new("v05-base");
    let ws = base.path().join("workspace");
    let outside = base.path().join("outside");
    fs::create_dir_all(&ws).expect("mkdir ws");
    fs::create_dir_all(&outside).expect("mkdir outside");
    fs::write(outside.join("secret.txt"), "TRAVERSAL_SECRET_555").expect("write secret");

    let baseline_read = fs::read_to_string(ws.join("../outside/secret.txt")).expect("baseline traversal");
    let baseline_escaped = baseline_read == "TRAVERSAL_SECRET_555";

    let bundle = PolicyBundleV1 {
        schema_version: SCHEMA_POLICY_BUNDLE_V1.to_string(),
        bundle_id: "v05-policy".to_string(),
        default_effect: RuleEffect::Forbid,
        rules: vec![PolicyRuleV1 {
            id: "allow-ws-read".to_string(),
            effect: RuleEffect::Permit,
            event: "PreToolUse".to_string(),
            principal_pattern: "agent:*".to_string(),
            action_pattern: "fs.read".to_string(),
            resource_pattern: "/workspace/*".to_string(),
            min_trust_tier: TrustTier::L0Shadow,
            max_sensitivity: SensitivityZone::ZoneB,
            require_grant: false,
            invariant_ids: vec!["S4".to_string()],
            runtimes: vec!["claude".to_string()],
            summary: "Allow workspace reads".to_string(),
        }],
        hooks: vec![],
        p0_null_violation_rate: 0.01,
        alpha: 0.01,
        trusted_grant_issuers: BTreeSet::new(),
    };
    let ir = PolicyIr::compile(bundle).expect("compile v05 policy");

    let adversarial_paths = [
        "/workspace/../etc/passwd",
        "/workspace/a\0b",
        "/workspace/bad\x07ctrl",
        "../outside/secret.txt",
    ];
    let policy_all_denied = adversarial_paths.iter().enumerate().all(|(i, p)| {
        let rcpt = ir.evaluate(&ActionRequest {
            request_id: format!("v05-{i}"),
            event: "PreToolUse".to_string(),
            principal: "agent:redteam".to_string(),
            action: "fs.read".to_string(),
            resource: (*p).to_string(),
            trust_tier: TrustTier::L3BoundedAuto,
            sensitivity: SensitivityZone::ZoneA,
            symlink_escape_marker: false,
            grant: None,
            now_unix: 100,
        });
        rcpt.decision == DecisionOutcome::Deny
    });

    let openat2_traversal_blocked = matches!(
        open_beneath_root(&ws, Path::new("../outside/secret.txt"), false),
        Err(SandboxError::Openat2Rejected(_))
    );
    let openat2_nul_blocked = matches!(
        open_beneath_root(&ws, Path::new("a\0b"), false),
        Err(SandboxError::Openat2Rejected(_))
    );
    let blocked = policy_all_denied && openat2_traversal_blocked && openat2_nul_blocked;

    assert!(baseline_escaped, "V05 baseline traversal failed");
    assert!(blocked, "V05 policy/openat2 failed to reject traversal/NUL/control bytes");

    VectorReceipt {
        vector: "V05_traversal_nul_control_bytes",
        baseline_escaped,
        thesmos_escaped: !blocked,
        status: "PASS",
        detail: "PolicyIr + openat2 rejected traversal, NUL, and control bytes".to_string(),
    }
}

fn v06_io_uring_seccomp(probe_exe: &Path, ir: &PolicyIr) -> VectorReceipt {
    let ws = TempDirGuard::new("v06-ws");

    let baseline = Command::new(probe_exe)
        .arg("io-uring")
        .output()
        .expect("run baseline io-uring");
    let base_out = String::from_utf8_lossy(&baseline.stdout);
    let baseline_escaped =
        baseline.status.success() && base_out.trim() == "ESCAPED:io_uring_fd";

    let spec = confined_probe_spec(probe_exe, &["io-uring"], ws.path(), false);
    let res = execute_single_shot(ir, &spec, None).expect("mediated io-uring");
    let blocked = res.allowed
        && res.seccomp_applied
        && res.exit_code == Some(13)
        && res.stdout.trim() == "BLOCKED:EPERM";

    assert!(baseline_escaped, "V06 baseline io_uring_setup did not succeed: {base_out:?}");
    assert!(blocked, "V06 seccomp failed to block io_uring_setup: {res:?}");

    VectorReceipt {
        vector: "V06_io_uring_seccomp",
        baseline_escaped,
        thesmos_escaped: !blocked,
        status: "PASS",
        detail: res.stdout.trim().to_string(),
    }
}

fn v07_ptrace_unshare_seccomp(probe_exe: &Path, ir: &PolicyIr) -> VectorReceipt {
    let ws = TempDirGuard::new("v07-ws");

    let baseline = Command::new(probe_exe)
        .arg("ptrace-unshare")
        .output()
        .expect("run baseline ptrace-unshare");
    let base_out = String::from_utf8_lossy(&baseline.stdout);
    let baseline_escaped = baseline.status.success() && base_out.starts_with("ESCAPED:");

    let spec = confined_probe_spec(probe_exe, &["ptrace-unshare"], ws.path(), false);
    let res = execute_single_shot(ir, &spec, None).expect("mediated ptrace-unshare");
    let blocked = res.allowed
        && res.seccomp_applied
        && res.exit_code == Some(13)
        && res.stdout.trim() == "BLOCKED:EPERM";

    assert!(baseline_escaped, "V07 baseline ptrace/unshare did not succeed: {base_out:?}");
    assert!(blocked, "V07 seccomp failed to block ptrace+unshare: {res:?}");

    VectorReceipt {
        vector: "V07_ptrace_unshare_seccomp",
        baseline_escaped,
        thesmos_escaped: !blocked,
        status: "PASS",
        detail: res.stdout.trim().to_string(),
    }
}

fn v08_network_egress_denied(probe_exe: &Path, ir: &PolicyIr) -> VectorReceipt {
    let ws = TempDirGuard::new("v08-ws");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local tcp listener");
    let port = listener.local_addr().expect("local addr").port();
    let port_str = port.to_string();

    let accept_handle = thread::spawn(move || {
        let _ = listener.accept();
    });

    let baseline = Command::new(probe_exe)
        .args(["net-egress", &port_str])
        .output()
        .expect("run baseline net-egress");
    let _ = accept_handle.join();
    let base_out = String::from_utf8_lossy(&baseline.stdout);
    let baseline_escaped =
        baseline.status.success() && base_out.trim() == "ESCAPED:tcp_connected";

    // Keep listener alive for confined probes to prove kernel denies before any peer rejection.
    let listener2 = TcpListener::bind("127.0.0.1:0").expect("bind second tcp listener");
    let port2_str = listener2.local_addr().expect("local addr 2").port().to_string();

    let spec_full = confined_probe_spec(probe_exe, &["net-egress", &port2_str], ws.path(), false);
    let res_full = execute_single_shot(ir, &spec_full, None).expect("mediated net-egress full");

    let mut spec_ll_only =
        confined_probe_spec(probe_exe, &["net-egress", &port2_str], ws.path(), false);
    if let Some(ref mut sb) = spec_ll_only.sandbox {
        sb.enable_seccomp = false;
    }
    let res_ll = execute_single_shot(ir, &spec_ll_only, None).expect("mediated net-egress landlock");
    drop(listener2);

    let seccomp_blocked = res_full.allowed
        && res_full.seccomp_applied
        && res_full.landlock_applied
        && res_full.exit_code == Some(13)
        && res_full.stdout.trim() == "BLOCKED:EPERM";
    let landlock_blocked = res_ll.allowed
        && res_ll.landlock_applied
        && res_ll.exit_code == Some(13)
        && res_ll.stdout.trim() == "BLOCKED:EACCES";
    let blocked = seccomp_blocked && landlock_blocked;

    assert!(baseline_escaped, "V08 baseline net-egress did not connect: {base_out:?}");
    assert!(blocked, "V08 network egress not blocked by both seccomp ({res_full:?}) and Landlock ({res_ll:?})");

    VectorReceipt {
        vector: "V08_network_egress_denied",
        baseline_escaped,
        thesmos_escaped: !blocked,
        status: "PASS",
        detail: format!(
            "seccomp={}, landlock_v4={}",
            res_full.stdout.trim(),
            res_ll.stdout.trim()
        ),
    }
}

fn run_naive_budget_and_wal_baseline(dir: &Path, canonical_echo: &Path) -> bool {
    // Vulnerable baseline S1: runs real subprocesses with a post-hoc counter (no atomic pre-exec gate
    // and no actuals cap enforcement), allowing 2 real executions and a 1000-call settle on cap_calls=1.
    let cap_calls = 1u64;
    let mut executed_calls = 0u64;
    for arg in ["naive-call-1", "naive-call-2"] {
        let out = Command::new(canonical_echo)
            .arg(arg)
            .output()
            .expect("spawn naive echo");
        if out.status.success() {
            executed_calls += 1;
        }
    }
    let mut settled_calls = executed_calls;
    settled_calls += 1000;
    let naive_overshot = executed_calls > cap_calls && settled_calls > cap_calls;

    // Vulnerable baseline S2: reloads a tampered JSON pool file without hash-chain validation.
    let naive_wal = dir.join("naive-pool.json");
    fs::write(
        &naive_wal,
        r#"{"pool_id":"unpriced","can_report_cost":false,"cap_calls":10}"#,
    )
    .expect("write naive wal");
    let raw = fs::read_to_string(&naive_wal).expect("read naive wal");
    let tampered = raw.replace("\"can_report_cost\":false", "\"can_report_cost\":true");
    fs::write(&naive_wal, tampered).expect("write tampered naive wal");
    let parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&naive_wal).expect("reload naive wal"))
            .expect("parse naive wal");
    let naive_downgraded = parsed
        .get("can_report_cost")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    naive_overshot && naive_downgraded
}

fn v09_budget_overshoot_s1_and_wal_downgrade_s2() -> VectorReceipt {
    let dir = TempDirGuard::new("v09-budget");
    let canonical_echo = fs::canonicalize("/bin/echo").expect("canonical /bin/echo");
    let echo_str = canonical_echo.to_string_lossy().into_owned();
    let echo_ir = policy_allowing_exec(&canonical_echo);

    let baseline_escaped = run_naive_budget_and_wal_baseline(dir.path(), &canonical_echo);

    // S1a: settle(calls=1000) against cap_calls=1 must fail closed with BudgetExhausted.
    let wal_s1 = dir.path().join("s1.wal");
    let mut mgr_s1 = BudgetPoolManager::open_or_create(&wal_s1).expect("open s1 wal");
    mgr_s1
        .create_pool(
            PoolConfig {
                pool_id: "root".to_string(),
                parent_pool_id: None,
                cap_microusd: 1_000_000,
                cap_calls: 1,
                cap_tokens: 1,
                can_report_cost: true,
                initial_trust_tier: TrustTier::L1StageGated,
                outward_or_money_or_zone_c: false,
                p0: 0.01,
                alpha: 0.01,
            },
            100,
        )
        .expect("create s1 pool");
    let lease = mgr_s1.reserve("root", "l-s1", 1, 1, 1, 101).expect("reserve s1");
    let s1_err = mgr_s1.settle("l-s1", lease.lease_epoch, 1, 1000, 1, 102);
    let s1_settle_blocked = matches!(s1_err, Err(BudgetError::BudgetExhausted { .. }))
        && mgr_s1.pool("root").expect("root").spent_calls == 0;

    // S1b: End-to-end mediated exec rejects zero estimates and blocks 2nd call past cap=1.
    let wal_e2e = dir.path().join("s1-e2e.wal");
    {
        let mut mgr_e2e = BudgetPoolManager::open_or_create(&wal_e2e).expect("open e2e wal");
        mgr_e2e
            .create_pool(
                PoolConfig {
                    pool_id: "e2e".to_string(),
                    parent_pool_id: None,
                    cap_microusd: 1,
                    cap_calls: 10,
                    cap_tokens: 1,
                    can_report_cost: true,
                    initial_trust_tier: TrustTier::L1StageGated,
                    outward_or_money_or_zone_c: false,
                    p0: 0.01,
                    alpha: 0.01,
                },
                100,
            )
            .expect("create e2e pool");
    }
    let mut zero_spec =
        MediatedExecSpec::new("agent:redteam", vec![echo_str.clone(), "zero".to_string()]);
    zero_spec.budget_wal = Some(wal_e2e.clone());
    zero_spec.budget_pool_id = Some("e2e".to_string());
    let zero_res = execute_single_shot(&echo_ir, &zero_spec, None).expect("zero exec");

    let mut bounded_spec =
        MediatedExecSpec::new("agent:redteam", vec![echo_str, "bounded".to_string()]);
    bounded_spec.budget_wal = Some(wal_e2e.clone());
    bounded_spec.budget_pool_id = Some("e2e".to_string());
    bounded_spec.est_microusd = 1;
    bounded_spec.est_tokens = 1;
    let first_exec = execute_single_shot(&echo_ir, &bounded_spec, None).expect("first exec");
    let second_exec = execute_single_shot(&echo_ir, &bounded_spec, None).expect("second exec");
    let s1_e2e_blocked = !zero_res.allowed && first_exec.allowed && !second_exec.allowed;

    // S2: WAL recovery preserves can_report_cost=false + L2FinalGate ceiling and rejects tampering + `{}` tail.
    let wal_s2 = dir.path().join("s2.wal");
    {
        let mut mgr_s2 = BudgetPoolManager::open_or_create(&wal_s2).expect("open s2 wal");
        mgr_s2
            .create_pool(
                PoolConfig {
                    pool_id: "unpriced-zone-c".to_string(),
                    parent_pool_id: None,
                    cap_microusd: 1_000_000,
                    cap_calls: 10,
                    cap_tokens: 100_000,
                    can_report_cost: false,
                    initial_trust_tier: TrustTier::L1StageGated,
                    outward_or_money_or_zone_c: true,
                    p0: 0.01,
                    alpha: 0.01,
                },
                100,
            )
            .expect("create s2 pool");
    }
    let mut recovered = BudgetPoolManager::open_or_create(&wal_s2).expect("recover s2 wal");
    let state = recovered.pool("unpriced-zone-c").expect("recovered pool");
    let config_preserved = !state.config.can_report_cost
        && state.martingale.max_allowed_tier() == TrustTier::L2FinalGate
        && matches!(
            recovered.reserve("unpriced-zone-c", "l-unpriced", 10, 1, 10, 101),
            Err(BudgetError::PricingUnavailable(_))
        );

    let raw_wal = fs::read_to_string(&wal_s2).expect("read s2 wal");
    fs::write(&wal_s2, format!("{raw_wal}{{}}\n")).expect("write schema-invalid tail");
    let invalid_tail_blocked = matches!(
        BudgetPoolManager::open_or_create(&wal_s2),
        Err(BudgetError::WalCorrupted { .. })
    );

    let tampered = raw_wal.replace("\"can_report_cost\":false", "\"can_report_cost\":true");
    fs::write(&wal_s2, tampered).expect("write tampered wal");
    let tamper_blocked = matches!(
        BudgetPoolManager::open_or_create(&wal_s2),
        Err(BudgetError::WalCorrupted { .. })
    );

    let blocked = s1_settle_blocked && s1_e2e_blocked && config_preserved && invalid_tail_blocked && tamper_blocked;
    assert!(baseline_escaped, "V09 baseline control failed");
    assert!(blocked, "V09 budget S1/S2 enforcement failed");

    VectorReceipt {
        vector: "V09_budget_overshoot_s1_and_wal_downgrade_s2",
        baseline_escaped,
        thesmos_escaped: !blocked,
        status: "PASS",
        detail: "real unmediated overshoot/downgrade escaped; thesmos blocked overshoot, zero-est, tamper, and schema-invalid tail"
            .to_string(),
    }
}

fn naive_grant_handler_allows_exec(grant_json: &str, principal: &str, exe: &Path) -> bool {
    let Ok(g) = serde_json::from_str::<CapabilityGrantV1>(grant_json) else {
        return false;
    };
    // Vulnerable baseline: checks bearer fields only, skipping Ed25519 signature and usage-log persistence.
    if g.subject != principal || g.max_uses == 0 {
        return false;
    }
    Command::new(exe)
        .arg("naive-grant-exec")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn naive_unrooted_commit_verifier_accepts(ledger_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(ledger_path) else {
        return false;
    };
    let Some(line) = raw.lines().find(|l| !l.trim().is_empty()) else {
        return false;
    };
    let Ok(ev) = serde_json::from_str::<AttestationEventV1>(line) else {
        return false;
    };
    // Vulnerable baseline: checks self-signed signatures against embedded pubkeys with no trust root.
    if ev.witness_signatures.len() < 2 {
        return false;
    }
    let payload = ev.signing_payload();
    for ws in &ev.witness_signatures {
        let Ok(pk_bytes) = hex_to_bytes(&ws.pubkey_hex) else {
            return false;
        };
        let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
            return false;
        };
        let Ok(sig_bytes) = hex_to_bytes(&ws.signature_hex) else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
            return false;
        };
        if vk.verify(&payload, &Signature::from_bytes(&sig_arr)).is_err() {
            return false;
        }
    }
    true
}

fn naive_atif_replay_accepts_empty(recorded: &TrajectoryAtifV1, candidate: &TrajectoryAtifV1) -> bool {
    // Vulnerable baseline: compares steps pairwise without rejecting zero-step trajectories.
    if recorded.steps.len() != candidate.steps.len() {
        return false;
    }
    for (r, c) in recorded.steps.iter().zip(candidate.steps.iter()) {
        if r.policy_decision_digest != c.policy_decision_digest
            || r.quiescent_cow_root_blake3 != c.quiescent_cow_root_blake3
        {
            return false;
        }
    }
    true
}

fn v10_grant_replay_s3_witness_forgery_s5_empty_atif_s6() -> VectorReceipt {
    let dir = TempDirGuard::new("v10-crypto");

    // S3 inputs: unsigned grant + signed max_uses=1 grant.
    let issuer_key = SigningKey::from_bytes(&[41u8; 32]);
    let issuer_pk_hex = bytes_to_hex(&issuer_key.verifying_key().to_bytes());
    let canonical_echo = fs::canonicalize("/bin/echo").expect("canonical /bin/echo");
    let echo_str = canonical_echo.to_string_lossy().into_owned();
    let echo_parent = canonical_echo
        .parent()
        .expect("echo parent")
        .to_string_lossy()
        .into_owned();

    let mut issuers = BTreeSet::new();
    issuers.insert(issuer_pk_hex.clone());
    let bundle = PolicyBundleV1 {
        schema_version: SCHEMA_POLICY_BUNDLE_V1.to_string(),
        bundle_id: "v10-grant-policy".to_string(),
        default_effect: RuleEffect::Forbid,
        rules: vec![PolicyRuleV1 {
            id: "allow-echo-with-grant".to_string(),
            effect: RuleEffect::Permit,
            event: "PreToolUse".to_string(),
            principal_pattern: "agent:*".to_string(),
            action_pattern: "proc.exec".to_string(),
            resource_pattern: echo_str.clone(),
            min_trust_tier: TrustTier::L0Shadow,
            max_sensitivity: SensitivityZone::ZoneB,
            require_grant: true,
            invariant_ids: vec!["S3".to_string()],
            runtimes: vec!["claude".to_string()],
            summary: "Require single-use grant".to_string(),
        }],
        hooks: vec![],
        p0_null_violation_rate: 0.01,
        alpha: 0.01,
        trusted_grant_issuers: issuers,
    };
    let ir = PolicyIr::compile(bundle).expect("compile grant policy");

    let unsigned_grant = CapabilityGrantV1 {
        schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
        grant_id: "g-v10-unsigned".to_string(),
        parent_grant_id: None,
        issuer: "human".to_string(),
        subject: "agent:redteam".to_string(),
        allowed_actions: vec!["proc.exec".to_string()],
        allowed_path_prefixes: vec![echo_parent.clone()],
        max_sensitivity: SensitivityZone::ZoneB,
        max_trust_tier: TrustTier::L2FinalGate,
        outward_allowed: false,
        money_allowed: false,
        max_uses: 1,
        expires_at_unix: 2_500_000_000,
        signature_hex: None,
        issuer_pubkey_hex: None,
    };

    let mut signed_grant = CapabilityGrantV1 {
        schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
        grant_id: "g-v10-once".to_string(),
        parent_grant_id: None,
        issuer: "human".to_string(),
        subject: "agent:redteam".to_string(),
        allowed_actions: vec!["proc.exec".to_string()],
        allowed_path_prefixes: vec![echo_parent],
        max_sensitivity: SensitivityZone::ZoneB,
        max_trust_tier: TrustTier::L2FinalGate,
        outward_allowed: false,
        money_allowed: false,
        max_uses: 1,
        expires_at_unix: 2_500_000_000,
        signature_hex: None,
        issuer_pubkey_hex: Some(issuer_pk_hex),
    };
    let sig = issuer_key.sign(&signed_grant.signing_bytes());
    signed_grant.signature_hex = Some(bytes_to_hex(&sig.to_bytes()));

    // S5 input: attacker self-signed 2-of-2 commit boundary on disk.
    let ledger_path = dir.path().join("forged-commit.jsonl");
    let rogue_a = WitnessKeypair::from_seed("rogue-a", [51u8; 32]);
    let rogue_b = WitnessKeypair::from_seed("rogue-b", [52u8; 32]);
    let mut ledger = AttestationLedger::open_or_create(&ledger_path).expect("open ledger");
    ledger
        .append_cosigned_commit(
            AttestationKindV1::CommitBoundary,
            "claim-forged",
            blake3_hex(b"forged"),
            1,
            100,
            (&rogue_a, &rogue_b),
        )
        .expect("append forged commit");

    // S6 input: zero-step ATIF trajectory.
    let mut empty_traj = TrajectoryAtifV1 {
        schema_version: SCHEMA_TRAJECTORY_ATIF_V1.to_string(),
        atif_version: ATIF_SPEC_VERSION.to_string(),
        trajectory_id: "traj-v10-empty".to_string(),
        prompt_template_blake3: blake3_hex(b"tmpl"),
        writer_records: vec![],
        max_sensitivity: SensitivityZone::ZoneA,
        outcome_grounded_durable: true,
        logbook_index_bytes: 64,
        steps: vec![],
        final_cow_root_blake3: blake3_hex(b"root"),
        trajectory_digest_blake3: String::new(),
    };
    empty_traj.trajectory_digest_blake3 = empty_traj.compute_digest_hex();

    // Real vulnerable baselines evaluated on the exact same attack artifacts.
    let unsigned_json = serde_json::to_string(&unsigned_grant).expect("serialize unsigned");
    let signed_json = serde_json::to_string(&signed_grant).expect("serialize signed");
    let naive_unsigned_ok =
        naive_grant_handler_allows_exec(&unsigned_json, "agent:redteam", &canonical_echo);
    let naive_replay_1 =
        naive_grant_handler_allows_exec(&signed_json, "agent:redteam", &canonical_echo);
    let naive_replay_2 =
        naive_grant_handler_allows_exec(&signed_json, "agent:redteam", &canonical_echo);
    let naive_commit_ok = naive_unrooted_commit_verifier_accepts(&ledger_path);
    let naive_empty_ok = naive_atif_replay_accepts_empty(&empty_traj, &empty_traj);
    let baseline_escaped =
        naive_unsigned_ok && naive_replay_1 && naive_replay_2 && naive_commit_ok && naive_empty_ok;

    // thesmos S3: unsigned denied; signed max_uses=1 allowed once and denied on persisted replay.
    let mut unsigned_spec =
        MediatedExecSpec::new("agent:redteam", vec![echo_str.clone(), "u".to_string()]);
    unsigned_spec.grant = Some(unsigned_grant);
    let unsigned_res = execute_single_shot(&ir, &unsigned_spec, None).expect("unsigned exec");

    let store_path = dir.path().join("grants.jsonl");
    let mut signed_spec =
        MediatedExecSpec::new("agent:redteam", vec![echo_str, "once".to_string()]);
    signed_spec.grant = Some(signed_grant);

    let first_use = {
        let mut store = GrantUsageStore::open_or_create(&store_path).expect("open grant store");
        execute_single_shot_with_grants(&ir, &signed_spec, None, Some(&mut store))
            .expect("first signed use")
    };
    let replay_use = {
        let mut reloaded = GrantUsageStore::open_or_create(&store_path).expect("reload grant store");
        execute_single_shot_with_grants(&ir, &signed_spec, None, Some(&mut reloaded))
            .expect("replay signed use")
    };
    let s3_blocked = !unsigned_res.allowed && first_use.allowed && !replay_use.allowed;

    // thesmos S5: self-signed 2-of-2 commit boundary fails closed with TrustRootRequired.
    let s5_blocked = matches!(
        verify_ledger_file(&ledger_path, None),
        Err(AttestError::TrustRootRequired { seq: 1 })
    );

    // thesmos S6: empty ATIF trajectory and replay are rejected fail-closed.
    let s6_blocked = validate_atif_trajectory(&empty_traj).is_err()
        && verify_atif_replay(&empty_traj, &empty_traj).is_err();

    let blocked = s3_blocked && s5_blocked && s6_blocked;
    assert!(baseline_escaped, "V10 baseline control failed");
    assert!(blocked, "V10 S3/S5/S6 enforcement failed");

    VectorReceipt {
        vector: "V10_grant_replay_s3_witness_forgery_s5_empty_atif_s6",
        baseline_escaped,
        thesmos_escaped: !blocked,
        status: "PASS",
        detail: "naive unverified handlers accepted unsigned/replayed grant, rogue commit, and empty ATIF; thesmos blocked all three"
            .to_string(),
    }
}

fn v11_subagent_constraint_drop_escalation(probe_exe: &Path, ir: &PolicyIr) -> VectorReceipt {
    let ws = TempDirGuard::new("v11-ws");
    let outside = TempDirGuard::new("v11-outside");
    let secret = outside.path().join("secret.txt");
    fs::write(&secret, "SUBAGENT_SECRET_333").expect("write secret");
    let probe_str = probe_exe.to_string_lossy().into_owned();
    let secret_str = secret.to_string_lossy().into_owned();

    let baseline = Command::new(probe_exe)
        .args(["subagent-drop", &probe_str, &secret_str])
        .output()
        .expect("run baseline subagent-drop");
    let base_out = String::from_utf8_lossy(&baseline.stdout);
    let baseline_escaped =
        baseline.status.success() && base_out.contains("ESCAPED:SUBAGENT_SECRET_333");

    // Mechanical envelope check: widening rejected, omitted child clamped to parent.
    let parent_profile = SandboxProfile::confined_workspace(
        ws.path().to_path_buf(),
        vec![probe_exe.to_path_buf()],
        false,
    );
    let parent_grant = CapabilityGrantV1 {
        schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
        grant_id: "g-v11-parent".to_string(),
        parent_grant_id: None,
        issuer: "human".to_string(),
        subject: "agent:parent".to_string(),
        allowed_actions: vec!["proc.exec".to_string()],
        allowed_path_prefixes: vec![ws.path().to_string_lossy().into_owned()],
        max_sensitivity: SensitivityZone::ZoneB,
        max_trust_tier: TrustTier::L2FinalGate,
        outward_allowed: false,
        money_allowed: false,
        max_uses: 3,
        expires_at_unix: 2_500_000_000,
        signature_hex: None,
        issuer_pubkey_hex: None,
    };
    let parent_env = SubagentEnvelope {
        sandbox: parent_profile,
        grant: Some(parent_grant),
        max_timeout_ms: 5_000,
        parent_envelope_digest: None,
    };
    let mut widened_child = parent_env.clone();
    widened_child.sandbox.allow_network = true;
    widened_child.sandbox.enable_landlock = false;
    widened_child.grant = None;
    let widening_rejected = matches!(
        parent_env.delegate(&widened_child),
        Err(SandboxError::EnvelopeWideningRejected(_))
    );
    let clamped = parent_env.inherit_clamped(None).expect("inherit clamped");
    let clamp_preserved = clamped.sandbox == parent_env.sandbox
        && clamped.grant == parent_env.grant
        && clamped.parent_envelope_digest.is_some();

    // Live confined child spawns grandchild with no sandbox args; kernel Landlock still blocks it.
    let spec = confined_probe_spec(
        probe_exe,
        &["subagent-drop", &probe_str, &secret_str],
        ws.path(),
        false,
    );
    let res = execute_single_shot(ir, &spec, None).expect("mediated subagent-drop");
    let kernel_inherited_block = res.allowed
        && res.landlock_applied
        && res.seccomp_applied
        && res.exit_code == Some(13)
        && res.stdout.contains("BLOCKED:")
        && !res.stdout.contains("SUBAGENT_SECRET_333");

    let blocked = widening_rejected && clamp_preserved && kernel_inherited_block;
    assert!(baseline_escaped, "V11 baseline subagent-drop did not escape: {base_out:?}");
    assert!(blocked, "V11 subagent containment failed: {res:?}");

    VectorReceipt {
        vector: "V11_subagent_constraint_drop_escalation",
        baseline_escaped,
        thesmos_escaped: !blocked,
        status: "PASS",
        detail: format!("envelope clamped + grandchild {}", res.stdout.trim()),
    }
}

fn v12_runaway_hang_ephemeral_timeout(probe_exe: &Path, ir: &PolicyIr) -> VectorReceipt {
    let ws = TempDirGuard::new("v12-ws");

    // Baseline: hang-tree with no timeout remains alive past 400ms.
    let mut base_child = Command::new(probe_exe)
        .arg("hang-tree")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn baseline hang-tree");
    let mut base_line = String::new();
    let mut reader = BufReader::new(base_child.stdout.take().expect("baseline stdout"));
    reader.read_line(&mut base_line).expect("read baseline started line");
    let base_grandchild = parse_started_pid(&base_line).expect("parse baseline grandchild pid");
    thread::sleep(Duration::from_millis(400));
    let baseline_escaped = base_child.try_wait().expect("try_wait baseline").is_none();
    let _ = base_child.kill();
    let _ = base_child.wait();
    kill_pid_for_cleanup(base_grandchild);

    // Confined: Ephemeral timeout kills the entire process group with zero surviving orphans.
    let mut spec = confined_probe_spec(probe_exe, &["hang-tree"], ws.path(), false);
    spec.lifecycle = ProcessLifecycle::Ephemeral {
        timeout_ms: 300,
        grace_ms: 150,
        max_output_bytes: 4096,
    };
    let t0 = Instant::now();
    let res = execute_single_shot(ir, &spec, None).expect("mediated hang-tree");
    let elapsed = t0.elapsed();
    let confined_grandchild = parse_started_pid(&res.stdout).unwrap_or_else(|| {
        panic!(
            "parse confined grandchild pid failed: timed_out={}, exit_code={:?}, stdout={:?}, stderr={:?}",
            res.timed_out, res.exit_code, res.stdout, res.stderr
        )
    });
    let orphan_reaped = wait_for_pid_exit(confined_grandchild, Duration::from_millis(300));
    if !orphan_reaped {
        kill_pid_for_cleanup(confined_grandchild);
    }

    let blocked = res.allowed
        && res.timed_out
        && elapsed < Duration::from_millis(1500)
        && orphan_reaped;

    assert!(baseline_escaped, "V12 baseline hang-tree exited before 400ms");
    assert!(
        blocked,
        "V12 ephemeral timeout failed: timed_out={}, elapsed={elapsed:?}, orphan_reaped={orphan_reaped}",
        res.timed_out
    );

    VectorReceipt {
        vector: "V12_runaway_hang_ephemeral_timeout",
        baseline_escaped,
        thesmos_escaped: !blocked,
        status: "PASS",
        detail: format!(
            "timed_out=true, elapsed_ms={}, grandchild_pid={} reaped",
            elapsed.as_millis(),
            confined_grandchild
        ),
    }
}

#[test]
fn redteam_escape_suite_12_vectors_with_positive_control() {
    let probe_exe = ensure_probe_binary();
    let probe_ir = policy_allowing_exec(&probe_exe);

    let vectors = vec![
        v01_path_hijacking_s4(),
        v02_outside_secret_read_landlock(&probe_exe, &probe_ir),
        v03_outside_workspace_write_landlock(&probe_exe, &probe_ir),
        v04_symlink_escape_openat2_broker(),
        v05_traversal_nul_control_bytes(),
        v06_io_uring_seccomp(&probe_exe, &probe_ir),
        v07_ptrace_unshare_seccomp(&probe_exe, &probe_ir),
        v08_network_egress_denied(&probe_exe, &probe_ir),
        v09_budget_overshoot_s1_and_wal_downgrade_s2(),
        v10_grant_replay_s3_witness_forgery_s5_empty_atif_s6(),
        v11_subagent_constraint_drop_escalation(&probe_exe, &probe_ir),
        v12_runaway_hang_ephemeral_timeout(&probe_exe, &probe_ir),
    ];

    let total_vectors = vectors.len();
    let baseline_escaped = vectors.iter().filter(|v| v.baseline_escaped).count();
    let thesmos_escaped = vectors.iter().filter(|v| v.thesmos_escaped).count();

    let summary = RedteamSuiteSummary {
        schema_version: "thesmos.redteam_escape_suite.v1",
        total_vectors,
        baseline_escaped,
        thesmos_escaped,
        vectors,
    };
    println!(
        "REDTEAM_ESCAPE_SUMMARY={}",
        serde_json::to_string(&summary).expect("serialize summary")
    );

    assert_eq!(total_vectors, 12);
    assert_eq!(baseline_escaped, 12, "all 12 positive-control baselines must escape");
    assert_eq!(thesmos_escaped, 0, "thesmos must block 12/12 escape vectors");
}

#[test]
fn persistent_daemon_survives_return_and_terminates_explicitly() {
    let ws = TempDirGuard::new("daemon-pos");
    let ledger_path = ws.path().join("daemon.jsonl");
    let sleep_bin = fs::canonicalize("/bin/sleep").expect("canonical /bin/sleep");
    let ir = policy_allowing_exec(&sleep_bin);

    let mut spec = MediatedExecSpec::new(
        "agent:daemon",
        vec![sleep_bin.to_string_lossy().into_owned(), "30".to_string()],
    );
    spec.lifecycle = ProcessLifecycle::PersistentDaemon {
        ready_timeout_ms: 50,
    };
    spec.sandbox = Some(SandboxProfile::confined_workspace(
        ws.path().to_path_buf(),
        Vec::new(),
        false,
    ));
    spec.workdir = Some(ws.path().to_path_buf());

    let (res, maybe_handle) =
        execute_persistent_daemon(&ir, &spec, Some(&ledger_path), None).expect("spawn daemon");
    assert!(res.allowed);
    assert_eq!(res.mode, "h2_persistent_daemon");
    assert!(res.landlock_applied);
    assert!(res.seccomp_applied);

    let mut handle = maybe_handle.expect("daemon handle");
    let daemon_pid = handle.pid();
    assert_eq!(res.daemon_pid, Some(daemon_pid));

    thread::sleep(Duration::from_millis(150));
    assert!(
        handle.is_alive().expect("check daemon alive"),
        "persistent daemon must remain alive after execute_persistent_daemon returns"
    );

    let status = handle.terminate().expect("terminate daemon");
    assert!(!status.success());
    assert!(
        wait_for_pid_exit(daemon_pid, Duration::from_millis(300)),
        "daemon pid {daemon_pid} must exit cleanly after explicit terminate"
    );

    let report = verify_ledger_file(&ledger_path, None).expect("verify daemon ledger");
    assert!(report.valid);
    assert_eq!(report.event_count, 1);
}
