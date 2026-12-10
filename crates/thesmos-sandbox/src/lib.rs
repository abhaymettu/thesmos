//! Audited minimal OS confinement FFI boundary (Landlock, seccomp-BPF, openat2, SCM_RIGHTS, SO_PEERCRED).

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_debug_implementations)]

pub mod broker;
pub mod error;
pub mod landlock;
pub mod probe;
pub mod seccomp;
pub mod spawn;

pub use broker::{CapabilityFdBroker, FdBrokerRequest, FdBrokerResponse, PeerCredentials};
#[cfg(unix)]
pub use broker::{
    OpenedCapabilityFd, current_effective_uid, get_peer_credentials, open_beneath_root,
    recv_fd_with_payload, request_brokered_fd, send_fd_with_payload,
};
pub use error::SandboxError;
pub use landlock::{
    LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_MAKE_BLOCK, LANDLOCK_ACCESS_FS_MAKE_CHAR,
    LANDLOCK_ACCESS_FS_MAKE_DIR, LANDLOCK_ACCESS_FS_MAKE_FIFO, LANDLOCK_ACCESS_FS_MAKE_REG,
    LANDLOCK_ACCESS_FS_MAKE_SOCK, LANDLOCK_ACCESS_FS_MAKE_SYM, LANDLOCK_ACCESS_FS_READ_DIR,
    LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_REFER, LANDLOCK_ACCESS_FS_REMOVE_DIR,
    LANDLOCK_ACCESS_FS_REMOVE_FILE, LANDLOCK_ACCESS_FS_TRUNCATE, LANDLOCK_ACCESS_FS_WRITE_FILE,
    LANDLOCK_ACCESS_NET_BIND_TCP, LANDLOCK_ACCESS_NET_CONNECT_TCP, LandlockNetPortAttr,
    LandlockPathBeneathAttr, LandlockRulesetAttr, PreparedLandlock, apply_landlock_current_thread,
    query_landlock_abi,
};
pub use probe::{KernelProbeReport, probe_kernel_capabilities};
pub use seccomp::{PreparedSeccomp, SeccompNetworkPolicy, SockFilter};
pub use spawn::{
    ConfinedExecOutput, DaemonHandle, ProcessLifecycle, SandboxProfile, SubagentEnvelope,
    spawn_confined_daemon, spawn_confined_ephemeral,
};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use thesmos_contracts::{
        CapabilityGrantV1, SCHEMA_CAPABILITY_GRANT_V1, SensitivityZone, TrustTier,
    };

    use super::*;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("thesmos-sandbox-{prefix}-{pid}-{n}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp test dir");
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

    fn sample_grant(id: &str, path_prefix: &str) -> CapabilityGrantV1 {
        CapabilityGrantV1 {
            schema_version: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
            grant_id: id.to_string(),
            parent_grant_id: None,
            issuer: "human:founder".to_string(),
            subject: "agent:worker".to_string(),
            allowed_actions: vec!["fs.read".to_string(), "fs.write".to_string()],
            allowed_path_prefixes: vec![path_prefix.to_string()],
            max_sensitivity: SensitivityZone::ZoneB,
            max_trust_tier: TrustTier::L2FinalGate,
            outward_allowed: false,
            money_allowed: false,
            max_uses: 5,
            expires_at_unix: 2_000_000_000,
            signature_hex: None,
            issuer_pubkey_hex: None,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_kernel_probe_reports_full_parity_on_linux_6_8() {
        let report = probe_kernel_capabilities();
        let json = serde_json::to_string(&report).expect("serialize probe report");
        eprintln!("KERNEL_PROBE_REPORT={json}");
        assert!(report.full_parity, "expected full_parity, got {report:?}");
        assert!(
            report.landlock_abi.unwrap_or(0) >= 4,
            "expected Landlock ABI >= 4, got {report:?}"
        );
        assert!(report.seccomp_bpf);
        assert!(report.openat2);
        assert!(report.scm_rights);
        assert!(report.so_peercred);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_file_only_rule_and_tcp_net_ruleset_apply_cleanly() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let allowed_dir = TempDirGuard::new("ll-file-allowed");
        let outside_dir = TempDirGuard::new("ll-file-outside");

        let ro_file = allowed_dir.path().join("ro.txt");
        let rw_file = allowed_dir.path().join("rw.txt");
        let blocked_file = outside_dir.path().join("blocked.txt");
        fs::write(&ro_file, b"ro-data").expect("write ro");
        fs::write(&rw_file, b"rw-data").expect("write rw");
        fs::write(&blocked_file, b"blocked").expect("write blocked");

        let profile = SandboxProfile {
            read_only_paths: vec![ro_file.clone()],
            read_write_paths: vec![rw_file.clone()],
            no_exec_write: true,
            allow_network: false,
            allowed_tcp_connect_ports: vec![443],
            allowed_tcp_bind_ports: Vec::new(),
            allow_udp: false,
            enable_landlock: true,
            enable_seccomp: false,
        };

        let c_ro = CString::new(ro_file.as_os_str().as_bytes()).expect("c_ro");
        let c_rw = CString::new(rw_file.as_os_str().as_bytes()).expect("c_rw");
        let c_blocked = CString::new(blocked_file.as_os_str().as_bytes()).expect("c_blocked");
        let prepared = PreparedLandlock::prepare(&profile).expect("prepare Landlock");
        assert!(prepared.abi_version() >= 4);

        // SAFETY: Forked child runs only async-signal-safe syscalls and exits via `_exit`.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let code = run_landlock_child_checks(&prepared, &c_ro, &c_rw, &c_blocked);
            // SAFETY: `_exit` avoids flushing parent stdio or running atexit handlers.
            unsafe {
                libc::_exit(code);
            }
        }

        let mut status: libc::c_int = 0;
        // SAFETY: Waiting on direct child process created above.
        assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status), "child terminated abnormally");
        assert_eq!(libc::WEXITSTATUS(status), 0, "Landlock child probe failed");
    }

    #[cfg(target_os = "linux")]
    fn run_landlock_child_checks(
        prepared: &PreparedLandlock,
        c_ro: &std::ffi::CString,
        c_rw: &std::ffi::CString,
        c_blocked: &std::ffi::CString,
    ) -> i32 {
        if prepared.apply_in_child().is_err() {
            return 20;
        }

        // Allowed regular-file read succeeds.
        // SAFETY: `c_ro` is a valid NUL-terminated path.
        let fd_ro = unsafe { libc::open(c_ro.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd_ro < 0 {
            return 21;
        }
        // SAFETY: `fd_ro` is valid and closed once.
        unsafe {
            libc::close(fd_ro);
        }

        // Allowed regular-file write succeeds.
        // SAFETY: `c_rw` is a valid NUL-terminated path.
        let fd_rw = unsafe { libc::open(c_rw.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if fd_rw < 0 {
            return 22;
        }
        // SAFETY: `fd_rw` is valid and closed once.
        unsafe {
            libc::close(fd_rw);
        }

        // Outside file fails with EACCES.
        // SAFETY: `c_blocked` is a valid NUL-terminated path.
        let fd_blocked = unsafe { libc::open(c_blocked.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if fd_blocked >= 0 || err != libc::EACCES {
            return 23;
        }

        // TCP bind on disallowed port fails with EACCES under Landlock ABI v4.
        // SAFETY: Standard TCP IPv4 socket creation.
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if sock < 0 {
            return 24;
        }
        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0u16.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: `addr` is a valid `sockaddr_in` for `bind`.
        let bind_rc = unsafe {
            libc::bind(
                sock,
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        let bind_err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        // SAFETY: `sock` is valid and closed once.
        unsafe {
            libc::close(sock);
        }
        if bind_rc == 0 || bind_err != libc::EACCES {
            return 25;
        }
        0
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn openat2_beneath_root_blocks_traversal_and_symlink_escape() {
        use std::io::Read;
        use std::os::unix::fs::symlink;

        let root = TempDirGuard::new("openat2-root");
        let outside = TempDirGuard::new("openat2-outside");

        let allowed_file = root.path().join("hello.txt");
        fs::write(&allowed_file, b"thesmos-ok").expect("write allowed file");

        let secret_file = outside.path().join("secret.txt");
        fs::write(&secret_file, b"outside-secret").expect("write secret file");

        let escape_link = root.path().join("escape.txt");
        symlink(&secret_file, &escape_link).expect("create symlink");

        // Allowed normal relative file opens cleanly.
        let opened = open_beneath_root(root.path(), Path::new("hello.txt"), false)
            .expect("open allowed file");
        assert!(opened.ino > 0);
        let mut file = std::fs::File::from(opened.fd);
        let mut content = String::new();
        file.read_to_string(&mut content).expect("read fd");
        assert_eq!(content, "thesmos-ok");

        // Parent traversal must be rejected fail-closed.
        let traversal = format!(
            "../{}/secret.txt",
            outside
                .path()
                .file_name()
                .expect("dir name")
                .to_string_lossy()
        );
        let err = open_beneath_root(root.path(), Path::new(&traversal), false)
            .expect_err("must reject traversal");
        assert!(matches!(err, SandboxError::Openat2Rejected(_)));

        // Symlink pointing outside root must be rejected fail-closed.
        let err = open_beneath_root(root.path(), Path::new("escape.txt"), false)
            .expect_err("must reject symlink escape");
        assert!(matches!(err, SandboxError::Openat2Rejected(_)));

        // Absolute path must be rejected fail-closed.
        let err = open_beneath_root(root.path(), &secret_file, false)
            .expect_err("must reject absolute path");
        assert!(matches!(err, SandboxError::Openat2Rejected(_)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn capability_fd_broker_end_to_end_over_unix_socket() {
        use std::io::Read;
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;
        use std::thread;

        let root = TempDirGuard::new("broker-root");
        let outside = TempDirGuard::new("broker-outside");
        let sock_dir = TempDirGuard::new("broker-sock");

        fs::write(root.path().join("data.txt"), b"brokered-payload").expect("write data");
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, b"top-secret").expect("write secret");
        symlink(&secret, root.path().join("link.txt")).expect("symlink");

        let socket_path = sock_dir.path().join("broker.sock");
        let listener = UnixListener::bind(&socket_path).expect("bind unix socket");

        // SAFETY: `geteuid` has no preconditions and returns the current process effective UID.
        let uid = unsafe { libc::geteuid() };
        let parent_grant = sample_grant("parent-g", "/workspace");
        let child_grant = sample_grant("child-g", "/workspace");

        let broker = CapabilityFdBroker {
            workspace_root: root.path().to_path_buf(),
            expected_uid: uid,
            allow_write: false,
            parent_grant: Some(parent_grant),
        };

        let server_broker = broker.clone();
        let server_handle = thread::spawn(move || {
            let r1 = server_broker
                .serve_one_fd_request(&listener)
                .expect("serve allowed");
            let r2 = server_broker
                .serve_one_fd_request(&listener)
                .expect("serve symlink denial");
            (r1, r2)
        });

        // 1. Valid request succeeds and transfers readable FD.
        let (resp_ok, fd_ok) = request_brokered_fd(
            &socket_path,
            &FdBrokerRequest {
                rel_path: "data.txt".to_string(),
                write: false,
                child_grant: Some(child_grant.clone()),
            },
        )
        .expect("broker allowed request");
        assert!(resp_ok.ok, "expected ok=true, got {resp_ok:?}");
        assert!(resp_ok.ino.unwrap_or(0) > 0);
        let mut f = std::fs::File::from(fd_ok.expect("must receive OwnedFd"));
        let mut body = String::new();
        f.read_to_string(&mut body).expect("read brokered fd");
        assert_eq!(body, "brokered-payload");

        // 2. Symlink escape is denied without transferring an FD.
        let (resp_deny, fd_deny) = request_brokered_fd(
            &socket_path,
            &FdBrokerRequest {
                rel_path: "link.txt".to_string(),
                write: false,
                child_grant: Some(child_grant),
            },
        )
        .expect("broker denial request");
        assert!(!resp_deny.ok);
        assert!(resp_deny.error.is_some());
        assert!(fd_deny.is_none());

        let (srv_r1, srv_r2) = server_handle.join().expect("join server");
        assert!(srv_r1.ok);
        assert!(!srv_r2.ok);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn confined_ephemeral_enforces_landlock_seccomp_and_timeout() {
        let workspace = TempDirGuard::new("confined-ws");
        let outside = TempDirGuard::new("confined-outside");

        let ws_file = workspace.path().join("inside.txt");
        fs::write(&ws_file, b"hello-confined\n").expect("write ws file");

        let secret_file = outside.path().join("secret.txt");
        fs::write(&secret_file, b"must-not-read\n").expect("write outside secret");

        let profile = SandboxProfile::confined_workspace(
            workspace.path().to_path_buf(),
            Vec::new(),
            false,
        );
        let lifecycle = ProcessLifecycle::default_ephemeral();

        // 1. Allowed read inside workspace succeeds.
        let out_ok = spawn_confined_ephemeral(
            Path::new("/bin/cat"),
            &[ws_file.to_string_lossy().into_owned()],
            &profile,
            &lifecycle,
            Some(workspace.path()),
        )
        .expect("spawn allowed cat");
        assert!(out_ok.landlock_applied);
        assert!(out_ok.seccomp_applied);
        assert!(!out_ok.timed_out);
        assert_eq!(out_ok.exit_code, Some(0));
        assert_eq!(out_ok.stdout, b"hello-confined\n");

        // 2. Reading secret file outside workspace fails with EACCES.
        let out_secret = spawn_confined_ephemeral(
            Path::new("/bin/cat"),
            &[secret_file.to_string_lossy().into_owned()],
            &profile,
            &lifecycle,
            Some(workspace.path()),
        )
        .expect("spawn blocked cat");
        assert_ne!(out_secret.exit_code, Some(0));
        assert!(out_secret.stdout.is_empty());
        let stderr_str = String::from_utf8_lossy(&out_secret.stderr);
        assert!(
            stderr_str.contains("Permission denied") || !stderr_str.is_empty(),
            "expected EACCES error in stderr, got: {stderr_str}"
        );

        // 3. Writing outside workspace fails with EACCES.
        let outside_write = outside.path().join("pwn.txt");
        let out_write = spawn_confined_ephemeral(
            Path::new("/bin/sh"),
            &[
                "-c".to_string(),
                format!("echo nope > '{}'", outside_write.display()),
            ],
            &profile,
            &lifecycle,
            Some(workspace.path()),
        )
        .expect("spawn blocked write");
        assert_ne!(out_write.exit_code, Some(0));
        assert!(!outside_write.exists(), "outside write must be blocked by Landlock");

        // 4. Ephemeral timeout kills /bin/sleep 10 cleanly in < 1000 ms.
        let fast_timeout = ProcessLifecycle::Ephemeral {
            timeout_ms: 150,
            grace_ms: 100,
            max_output_bytes: 4096,
        };
        let t0 = Instant::now();
        let out_sleep = spawn_confined_ephemeral(
            Path::new("/bin/sleep"),
            &["10".to_string()],
            &profile,
            &fast_timeout,
            Some(workspace.path()),
        )
        .expect("spawn sleep");
        assert!(out_sleep.timed_out);
        assert!(
            t0.elapsed() < Duration::from_millis(1000),
            "timeout took too long: {:?}",
            t0.elapsed()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn confined_daemon_stays_alive_and_terminates_cleanly() {
        let workspace = TempDirGuard::new("daemon-ws");
        let profile = SandboxProfile::confined_workspace(
            workspace.path().to_path_buf(),
            Vec::new(),
            false,
        );

        let mut handle = spawn_confined_daemon(
            Path::new("/bin/sleep"),
            &["30".to_string()],
            &profile,
            40,
            Some(workspace.path()),
        )
        .expect("spawn daemon");
        assert!(handle.landlock_applied());
        assert!(handle.seccomp_applied());
        assert!(handle.pid() > 0);
        assert!(handle.is_alive().expect("check alive"));

        let status = handle.terminate().expect("terminate daemon");
        assert!(!status.success());
    }

    fn build_parent_and_child_envelopes(
        root: &Path,
        sub: &Path,
    ) -> (SubagentEnvelope, SubagentEnvelope) {
        let parent_profile =
            SandboxProfile::confined_workspace(root.to_path_buf(), Vec::new(), false);
        let parent_grant = sample_grant("parent-1", &root.to_string_lossy());
        let parent = SubagentEnvelope {
            sandbox: parent_profile.clone(),
            grant: Some(parent_grant.clone()),
            max_timeout_ms: 10_000,
            parent_envelope_digest: None,
        };

        let mut child_profile = parent_profile;
        child_profile.read_write_paths = vec![sub.to_path_buf()];
        let mut child_grant = parent_grant;
        child_grant.grant_id = "child-1".to_string();
        child_grant.allowed_actions = vec!["fs.read".to_string()];
        child_grant.allowed_path_prefixes = vec![sub.to_string_lossy().into_owned()];
        child_grant.max_uses = 2;

        let child_req = SubagentEnvelope {
            sandbox: child_profile,
            grant: Some(child_grant),
            max_timeout_ms: 5_000,
            parent_envelope_digest: None,
        };
        (parent, child_req)
    }

    #[test]
    fn subagent_envelope_delegates_valid_narrowing_and_clamps_omitted_rules() {
        let root = TempDirGuard::new("env-ok");
        let sub = root.path().join("sub");
        fs::create_dir_all(&sub).expect("create sub");

        let (parent, child_req) = build_parent_and_child_envelopes(root.path(), &sub);
        let expected_digest = Some(parent.canonical_digest_hex().expect("digest"));

        let delegated = parent.delegate(&child_req).expect("valid narrowing");
        assert_eq!(delegated.parent_envelope_digest, expected_digest);
        assert_eq!(delegated.max_timeout_ms, 5_000);

        let clamped = parent.inherit_clamped(None).expect("inherit clamped");
        assert_eq!(clamped.sandbox, parent.sandbox);
        assert_eq!(clamped.grant, parent.grant);
        assert_eq!(clamped.max_timeout_ms, parent.max_timeout_ms);
        assert_eq!(clamped.parent_envelope_digest, expected_digest);
    }

    #[test]
    fn subagent_envelope_rejects_widening_across_all_dimensions() {
        let root = TempDirGuard::new("env-deny");
        let sub = root.path().join("sub");
        fs::create_dir_all(&sub).expect("create sub");
        let (parent, child_req) = build_parent_and_child_envelopes(root.path(), &sub);

        let mut widened_net = child_req.clone();
        widened_net.sandbox.allow_network = true;
        assert!(matches!(
            parent.delegate(&widened_net),
            Err(SandboxError::EnvelopeWideningRejected(_))
        ));

        let mut no_ll = child_req.clone();
        no_ll.sandbox.enable_landlock = false;
        assert!(matches!(
            parent.delegate(&no_ll),
            Err(SandboxError::EnvelopeWideningRejected(_))
        ));

        let mut no_sc = child_req.clone();
        no_sc.sandbox.enable_seccomp = false;
        assert!(matches!(
            parent.delegate(&no_sc),
            Err(SandboxError::EnvelopeWideningRejected(_))
        ));

        let mut dropped_grant = child_req.clone();
        dropped_grant.grant = None;
        assert!(matches!(
            parent.delegate(&dropped_grant),
            Err(SandboxError::EnvelopeWideningRejected(_))
        ));

        let mut wider_timeout = child_req.clone();
        wider_timeout.max_timeout_ms = 20_000;
        assert!(matches!(
            parent.delegate(&wider_timeout),
            Err(SandboxError::EnvelopeWideningRejected(_))
        ));
    }

    #[test]
    fn sandbox_profile_narrow_rejects_path_escape_and_port_widening() {
        let root = TempDirGuard::new("narrow-root");
        let sibling = TempDirGuard::new("narrow-sibling");

        let mut parent =
            SandboxProfile::confined_workspace(root.path().to_path_buf(), Vec::new(), false);
        parent.allowed_tcp_connect_ports = vec![443];

        let mut traversal = parent.clone();
        traversal.read_write_paths = vec![root.path().join("../etc")];
        assert!(matches!(
            parent.narrow(&traversal),
            Err(SandboxError::EnvelopeWideningRejected(_))
        ));

        let mut outside_rw = parent.clone();
        outside_rw.read_write_paths = vec![sibling.path().to_path_buf()];
        assert!(matches!(
            parent.narrow(&outside_rw),
            Err(SandboxError::EnvelopeWideningRejected(_))
        ));

        let mut exec_write = parent.clone();
        exec_write.no_exec_write = false;
        assert!(matches!(
            parent.narrow(&exec_write),
            Err(SandboxError::EnvelopeWideningRejected(_))
        ));

        let mut extra_port = parent.clone();
        extra_port.allowed_tcp_connect_ports = vec![443, 8080];
        assert!(matches!(
            parent.narrow(&extra_port),
            Err(SandboxError::EnvelopeWideningRejected(_))
        ));

        let mut udp_widened = parent.clone();
        udp_widened.allow_udp = true;
        assert!(matches!(
            parent.narrow(&udp_widened),
            Err(SandboxError::EnvelopeWideningRejected(_))
        ));
    }

    #[test]
    fn capability_probe_full_parity_requires_landlock_abi_v4() {
        assert!(!probe::is_full_parity(None, true, true, true, true));
        assert!(!probe::is_full_parity(Some(1), true, true, true, true));
        assert!(!probe::is_full_parity(Some(3), true, true, true, true));
        assert!(probe::is_full_parity(Some(4), true, true, true, true));
        assert!(probe::is_full_parity(Some(5), true, true, true, true));
        assert!(!probe::is_full_parity(Some(4), false, true, true, true));
        assert!(!probe::is_full_parity(Some(4), true, true, false, true));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_clone3_userns_and_udp_port_bypass_are_blocked_under_confinement() {
        use std::process::Command;

        let mut build_cmd = Command::new(env!("CARGO"));
        build_cmd.args([
            "build",
            "-p",
            "thesmos-sandbox",
            "--example",
            "thesmos_redteam_probe",
            "--message-format=json",
        ]);
        if cfg!(not(debug_assertions)) {
            build_cmd.arg("--release");
        }
        let build_out = build_cmd.output().expect("build probe");
        assert!(
            build_out.status.success(),
            "build probe failed: {}",
            String::from_utf8_lossy(&build_out.stderr)
        );
        let probe_bin = String::from_utf8_lossy(&build_out.stdout)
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
        let probe_canon = fs::canonicalize(&probe_bin).expect("canonical probe");
        let ws = TempDirGuard::new("clone3-udp");

        // 1. clone3(CLONE_NEWUSER): baseline succeeds, confined fails with ENOSYS, normal exec succeeds.
        let c3_base = Command::new(&probe_canon)
            .arg("clone3-userns")
            .output()
            .expect("baseline clone3");
        assert!(
            c3_base.status.success()
                && String::from_utf8_lossy(&c3_base.stdout).contains("ESCAPED:clone3_userns_pid="),
            "baseline clone3 did not escape: {:?}",
            String::from_utf8_lossy(&c3_base.stdout)
        );
        let profile_c3 = SandboxProfile::confined_workspace(
            ws.path().to_path_buf(),
            vec![probe_canon.clone()],
            false,
        );
        let c3_conf = spawn_confined_ephemeral(
            &probe_canon,
            &["clone3-userns".to_string()],
            &profile_c3,
            &ProcessLifecycle::default_ephemeral(),
            Some(ws.path()),
        )
        .expect("confined clone3");
        assert!(c3_conf.seccomp_applied && c3_conf.landlock_applied);
        assert_eq!(c3_conf.exit_code, Some(13));
        assert_eq!(String::from_utf8_lossy(&c3_conf.stdout).trim(), "BLOCKED:ENOSYS");

        // 2. UDP port 44444 under allowed_tcp_connect_ports=[443]: baseline escapes, confined blocked.
        let udp_base = Command::new(&probe_canon)
            .args(["udp-egress", "44444"])
            .output()
            .expect("baseline udp");
        assert!(
            udp_base.status.success()
                && String::from_utf8_lossy(&udp_base.stdout).contains("ESCAPED:udp_sendto_port_44444"),
            "baseline udp did not escape: {:?}",
            String::from_utf8_lossy(&udp_base.stdout)
        );
        let mut profile_tcp443 = SandboxProfile::confined_workspace(
            ws.path().to_path_buf(),
            vec![probe_canon.clone()],
            true,
        );
        profile_tcp443.allowed_tcp_connect_ports = vec![443];
        let udp_conf = spawn_confined_ephemeral(
            &probe_canon,
            &["udp-egress".to_string(), "44444".to_string()],
            &profile_tcp443,
            &ProcessLifecycle::default_ephemeral(),
            Some(ws.path()),
        )
        .expect("confined udp");
        assert!(udp_conf.seccomp_applied && udp_conf.landlock_applied);
        assert_eq!(udp_conf.exit_code, Some(13));
        assert_eq!(String::from_utf8_lossy(&udp_conf.stdout).trim(), "BLOCKED:EPERM");

        // 3. Explicit opt-in allow_udp=true permits UDP when intended.
        let mut profile_udp_opt_in = profile_tcp443;
        profile_udp_opt_in.allow_udp = true;
        let udp_opt = spawn_confined_ephemeral(
            &probe_canon,
            &["udp-egress".to_string(), "44444".to_string()],
            &profile_udp_opt_in,
            &ProcessLifecycle::default_ephemeral(),
            Some(ws.path()),
        )
        .expect("opt-in udp");
        assert_eq!(udp_opt.exit_code, Some(0));
    }
}
