use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thesmos_contracts::{CapabilityGrantV1, ContractError, canonical_blake3_hex};

use crate::error::SandboxError;

const RUNTIME_RO_PATHS: &[&str] = &[
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/dev/null",
    "/dev/urandom",
    "/dev/zero",
    "/proc/self",
];

/// Declarative kernel confinement profile enforced via Landlock LSM and seccomp-BPF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxProfile {
    pub read_only_paths: Vec<PathBuf>,
    pub read_write_paths: Vec<PathBuf>,
    pub no_exec_write: bool,
    pub allow_network: bool,
    #[serde(default)]
    pub allowed_tcp_connect_ports: Vec<u16>,
    #[serde(default)]
    pub allowed_tcp_bind_ports: Vec<u16>,
    #[serde(default)]
    pub allow_udp: bool,
    pub enable_landlock: bool,
    pub enable_seccomp: bool,
}

impl SandboxProfile {
    /// Builds a confined Linux workspace profile allowing only existing runtime libraries,
    /// `extra_ro` read-only paths, and `workspace_rw` read-write access.
    pub fn confined_workspace(
        workspace_rw: PathBuf,
        extra_ro: Vec<PathBuf>,
        allow_network: bool,
    ) -> Self {
        let mut read_only_paths: Vec<PathBuf> = RUNTIME_RO_PATHS
            .iter()
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .collect();
        for path in extra_ro {
            if !read_only_paths.contains(&path) {
                read_only_paths.push(path);
            }
        }
        Self {
            read_only_paths,
            read_write_paths: vec![workspace_rw],
            no_exec_write: true,
            allow_network,
            allowed_tcp_connect_ports: Vec::new(),
            allowed_tcp_bind_ports: Vec::new(),
            allow_udp: false,
            enable_landlock: true,
            enable_seccomp: true,
        }
    }

    /// Mechanically verifies that `child` is strictly equal to or narrower than `self`.
    pub fn narrow(&self, child: &Self) -> Result<Self, SandboxError> {
        check_boolean_narrowing(self, child)?;
        check_path_narrowing(self, child)?;
        check_port_narrowing(
            self.allow_network,
            &self.allowed_tcp_connect_ports,
            child.allow_network,
            &child.allowed_tcp_connect_ports,
            "allowed_tcp_connect_ports",
        )?;
        check_port_narrowing(
            self.allow_network,
            &self.allowed_tcp_bind_ports,
            child.allow_network,
            &child.allowed_tcp_bind_ports,
            "allowed_tcp_bind_ports",
        )?;
        Ok(child.clone())
    }
}

fn check_boolean_narrowing(
    parent: &SandboxProfile,
    child: &SandboxProfile,
) -> Result<(), SandboxError> {
    if child.allow_network && !parent.allow_network {
        return Err(SandboxError::EnvelopeWideningRejected(
            "child cannot enable allow_network when parent forbids network".to_string(),
        ));
    }
    if child.allow_udp && !parent.allow_udp {
        return Err(SandboxError::EnvelopeWideningRejected(
            "child cannot enable allow_udp when parent forbids UDP".to_string(),
        ));
    }
    if parent.enable_landlock && !child.enable_landlock {
        return Err(SandboxError::EnvelopeWideningRejected(
            "child cannot disable Landlock when parent requires it".to_string(),
        ));
    }
    if parent.enable_seccomp && !child.enable_seccomp {
        return Err(SandboxError::EnvelopeWideningRejected(
            "child cannot disable seccomp when parent requires it".to_string(),
        ));
    }
    if parent.no_exec_write && !child.no_exec_write {
        return Err(SandboxError::EnvelopeWideningRejected(
            "child cannot disable no_exec_write when parent requires it".to_string(),
        ));
    }
    Ok(())
}

fn check_path_narrowing(
    parent: &SandboxProfile,
    child: &SandboxProfile,
) -> Result<(), SandboxError> {
    let parent_rw = normalize_all(&parent.read_write_paths)?;
    let parent_ro = normalize_all(&parent.read_only_paths)?;

    for path in &child.read_write_paths {
        let norm = normalize_containment_path(path)?;
        if !parent_rw.iter().any(|allowed| norm.starts_with(allowed)) {
            return Err(SandboxError::EnvelopeWideningRejected(format!(
                "child read_write path '{}' is outside parent read_write paths",
                path.display()
            )));
        }
    }

    for path in &child.read_only_paths {
        let norm = normalize_containment_path(path)?;
        let covered = parent_ro.iter().any(|allowed| norm.starts_with(allowed))
            || parent_rw.iter().any(|allowed| norm.starts_with(allowed));
        if !covered {
            return Err(SandboxError::EnvelopeWideningRejected(format!(
                "child read_only path '{}' is outside parent allowed paths",
                path.display()
            )));
        }
    }
    Ok(())
}

fn check_port_narrowing(
    parent_allow_net: bool,
    parent_ports: &[u16],
    child_allow_net: bool,
    child_ports: &[u16],
    label: &str,
) -> Result<(), SandboxError> {
    let parent_restricted = !parent_allow_net || !parent_ports.is_empty();
    if !parent_restricted {
        return Ok(());
    }
    if !parent_ports.is_empty() && child_allow_net && child_ports.is_empty() {
        return Err(SandboxError::EnvelopeWideningRejected(format!(
            "child cannot clear restricted {label} to allow all ports"
        )));
    }
    for &port in child_ports {
        if !parent_ports.contains(&port) {
            return Err(SandboxError::EnvelopeWideningRejected(format!(
                "child port {port} in {label} is not allowed by parent"
            )));
        }
    }
    Ok(())
}

fn normalize_all(paths: &[PathBuf]) -> Result<Vec<PathBuf>, SandboxError> {
    paths.iter().map(|p| normalize_containment_path(p)).collect()
}

fn normalize_containment_path(path: &Path) -> Result<PathBuf, SandboxError> {
    if !path.is_absolute() {
        return Err(SandboxError::EnvelopeWideningRejected(format!(
            "sandbox path must be absolute: '{}'",
            path.display()
        )));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(SandboxError::EnvelopeWideningRejected(format!(
                "sandbox path must not contain '..': '{}'",
                path.display()
            )));
        }
    }
    if path.exists() {
        return std::fs::canonicalize(path).map_err(SandboxError::Io);
    }

    let mut suffix = Vec::new();
    let mut cur = path;
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
        }
        match cur.parent() {
            Some(parent) => cur = parent,
            None => break,
        }
    }
    let mut base = if cur.exists() {
        std::fs::canonicalize(cur).map_err(SandboxError::Io)?
    } else {
        cur.to_path_buf()
    };
    for part in suffix.into_iter().rev() {
        base.push(part);
    }
    Ok(base)
}

/// Explicit process-lifecycle contract distinguishing ephemeral commands from persistent daemons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessLifecycle {
    Ephemeral {
        timeout_ms: u64,
        grace_ms: u64,
        max_output_bytes: usize,
    },
    PersistentDaemon {
        ready_timeout_ms: u64,
    },
}

impl Default for ProcessLifecycle {
    fn default() -> Self {
        Self::default_ephemeral()
    }
}

impl ProcessLifecycle {
    /// Default bounded ephemeral lifecycle (30s timeout, 250ms SIGTERM grace, 1 MiB output cap).
    pub fn default_ephemeral() -> Self {
        Self::Ephemeral {
            timeout_ms: 30_000,
            grace_ms: 250,
            max_output_bytes: 1_048_576,
        }
    }
}

/// Mechanical subagent constraint envelope ensuring monotonic attenuation across delegations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentEnvelope {
    pub sandbox: SandboxProfile,
    #[serde(default)]
    pub grant: Option<CapabilityGrantV1>,
    pub max_timeout_ms: u64,
    #[serde(default)]
    pub parent_envelope_digest: Option<String>,
}

impl SubagentEnvelope {
    /// Computes the canonical BLAKE3 hex digest of this envelope for parent-child binding.
    pub fn canonical_digest_hex(&self) -> Result<String, SandboxError> {
        canonical_blake3_hex(b"thesmos.subagent_envelope.v1", self).map_err(SandboxError::Contract)
    }

    /// Mechanically validates and attenuates `child_requested` against `self`.
    pub fn delegate(&self, child_requested: &Self) -> Result<Self, SandboxError> {
        let sandbox = self.sandbox.narrow(&child_requested.sandbox)?;
        let grant = match (&self.grant, &child_requested.grant) {
            (Some(parent_g), Some(child_g)) => Some(parent_g.narrow(child_g)?),
            (Some(_), None) => {
                return Err(SandboxError::EnvelopeWideningRejected(
                    "child cannot drop parent capability grant".to_string(),
                ));
            }
            (None, Some(child_g)) => {
                child_g.validate()?;
                Some(child_g.clone())
            }
            (None, None) => None,
        };
        if child_requested.max_timeout_ms == 0 || child_requested.max_timeout_ms > self.max_timeout_ms
        {
            return Err(SandboxError::EnvelopeWideningRejected(format!(
                "child max_timeout_ms ({}) must be in 1..={}",
                child_requested.max_timeout_ms, self.max_timeout_ms
            )));
        }
        let parent_digest = self.canonical_digest_hex()?;
        Ok(Self {
            sandbox,
            grant,
            max_timeout_ms: child_requested.max_timeout_ms,
            parent_envelope_digest: Some(parent_digest),
        })
    }

    /// Inherits parent constraints unconditionally when a child omits an explicit envelope,
    /// or delegates strictly when one is provided.
    pub fn inherit_clamped(&self, child_requested: Option<&Self>) -> Result<Self, SandboxError> {
        match child_requested {
            Some(req) => self.delegate(req),
            None => {
                let parent_digest = self.canonical_digest_hex()?;
                Ok(Self {
                    sandbox: self.sandbox.clone(),
                    grant: self.grant.clone(),
                    max_timeout_ms: self.max_timeout_ms,
                    parent_envelope_digest: Some(parent_digest),
                })
            }
        }
    }
}

/// Captured execution outcome from a confined ephemeral child process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfinedExecOutput {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub duration_ms: u64,
    pub landlock_applied: bool,
    pub seccomp_applied: bool,
}

/// Handle to a confined persistent daemon running in its own process group.
#[derive(Debug)]
pub struct DaemonHandle {
    child: Child,
    pid: u32,
    landlock_applied: bool,
    seccomp_applied: bool,
}

impl DaemonHandle {
    /// Returns the OS process ID of the daemon (also its process group ID).
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Returns whether Landlock was applied to the daemon before `exec`.
    pub fn landlock_applied(&self) -> bool {
        self.landlock_applied
    }

    /// Returns whether seccomp-BPF was applied to the daemon before `exec`.
    pub fn seccomp_applied(&self) -> bool {
        self.seccomp_applied
    }

    /// Checks non-blockingly whether the daemon process is still running.
    pub fn is_alive(&mut self) -> Result<bool, SandboxError> {
        Ok(self.child.try_wait()?.is_none())
    }

    /// Terminates the daemon process group cleanly (SIGTERM with grace, then SIGKILL) and reaps it.
    pub fn terminate(mut self) -> Result<ExitStatus, SandboxError> {
        let status = terminate_and_reap(&mut self.child, self.pid, Duration::from_millis(250))?;
        Ok(status)
    }
}

/// Spawns an ephemeral child process under kernel confinement with bounded output and hard timeout.
pub fn spawn_confined_ephemeral(
    canonical_exe: &Path,
    args: &[String],
    sandbox: &SandboxProfile,
    lifecycle: &ProcessLifecycle,
    workdir: Option<&Path>,
) -> Result<ConfinedExecOutput, SandboxError> {
    let (timeout_ms, grace_ms, max_output_bytes) = match *lifecycle {
        ProcessLifecycle::Ephemeral {
            timeout_ms,
            grace_ms,
            max_output_bytes,
        } => (timeout_ms, grace_ms, max_output_bytes),
        ProcessLifecycle::PersistentDaemon { .. } => {
            return Err(SandboxError::Contract(ContractError::InvalidField(
                "spawn_confined_ephemeral requires ProcessLifecycle::Ephemeral".to_string(),
            )));
        }
    };

    let (mut cmd, landlock_applied, seccomp_applied) =
        build_confined_command(canonical_exe, args, sandbox, workdir, true)?;

    let start = Instant::now();
    let mut child = cmd.spawn()?;
    let pid = child.id();

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || match stdout_pipe {
        Some(r) => read_bounded(r, max_output_bytes),
        None => (Vec::new(), false),
    });
    let stderr_handle = thread::spawn(move || match stderr_pipe {
        Some(r) => read_bounded(r, max_output_bytes),
        None => (Vec::new(), false),
    });

    let deadline = Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() >= deadline {
            timed_out = true;
            break terminate_and_reap(&mut child, pid, Duration::from_millis(grace_ms))?;
        }
        thread::sleep(Duration::from_millis(5));
    };

    let (stdout, stdout_truncated) = stdout_handle.join().unwrap_or_default();
    let (stderr, stderr_truncated) = stderr_handle.join().unwrap_or_default();
    let duration_ms = start.elapsed().as_millis() as u64;

    Ok(ConfinedExecOutput {
        exit_code: status.code(),
        signal: exit_signal(&status),
        timed_out,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        duration_ms,
        landlock_applied,
        seccomp_applied,
    })
}

/// Spawns a confined persistent daemon in its own process group without killing it on return.
pub fn spawn_confined_daemon(
    canonical_exe: &Path,
    args: &[String],
    sandbox: &SandboxProfile,
    ready_timeout_ms: u64,
    workdir: Option<&Path>,
) -> Result<DaemonHandle, SandboxError> {
    let (mut cmd, landlock_applied, seccomp_applied) =
        build_confined_command(canonical_exe, args, sandbox, workdir, false)?;

    let mut child = cmd.spawn()?;
    let pid = child.id();

    let check_window = Duration::from_millis(ready_timeout_ms.min(50));
    let start = Instant::now();
    while start.elapsed() < check_window {
        if let Some(status) = child.try_wait()? {
            return Err(SandboxError::Io(std::io::Error::other(format!(
                "confined daemon exited prematurely during startup check: {status}"
            ))));
        }
        thread::sleep(Duration::from_millis(5));
    }

    Ok(DaemonHandle {
        child,
        pid,
        landlock_applied,
        seccomp_applied,
    })
}

fn build_confined_command(
    canonical_exe: &Path,
    args: &[String],
    sandbox: &SandboxProfile,
    workdir: Option<&Path>,
    capture_io: bool,
) -> Result<(Command, bool, bool), SandboxError> {
    let mut cmd = Command::new(canonical_exe);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("THESMOS_CONFINED", "1")
        .stdin(Stdio::null());

    if capture_io {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    } else {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    }
    if let Some(dir) = workdir {
        cmd.current_dir(dir);
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;

        use crate::landlock::PreparedLandlock;
        use crate::seccomp::PreparedSeccomp;

        let prepared_landlock = if sandbox.enable_landlock {
            Some(PreparedLandlock::prepare(sandbox)?)
        } else {
            None
        };
        let prepared_seccomp = if sandbox.enable_seccomp {
            Some(PreparedSeccomp::compile_for_profile(sandbox)?)
        } else {
            None
        };
        let landlock_applied = prepared_landlock.is_some();
        let seccomp_applied = prepared_seccomp.is_some();

        // SAFETY: The closure runs in the forked child before `execve` and invokes only
        // async-signal-safe syscalls (`setpgid`, `prctl`, Landlock, `seccomp`) with zero heap allocation.
        unsafe {
            cmd.pre_exec(move || {
                // SAFETY: `setpgid(0, 0)` places the child into its own process group.
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some(ref ll) = prepared_landlock {
                    ll.apply_in_child()
                        .map_err(std::io::Error::from_raw_os_error)?;
                }
                if let Some(ref sc) = prepared_seccomp {
                    sc.apply_in_child()
                        .map_err(std::io::Error::from_raw_os_error)?;
                }
                Ok(())
            });
        }
        Ok((cmd, landlock_applied, seccomp_applied))
    }

    #[cfg(not(target_os = "linux"))]
    {
        if sandbox.enable_landlock || sandbox.enable_seccomp {
            return Err(SandboxError::UnsupportedPlatform(
                "Landlock and seccomp-BPF confinement require Linux".to_string(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;

            // SAFETY: `setpgid(0, 0)` is async-signal-safe and isolates the child process group.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        Ok((cmd, false, false))
    }
}

fn read_bounded<R: Read>(mut reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 4096];

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < max_bytes {
                    let remaining = max_bytes - out.len();
                    let take = n.min(remaining);
                    out.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (out, truncated)
}

fn terminate_and_reap(
    child: &mut Child,
    pid: u32,
    grace: Duration,
) -> Result<ExitStatus, SandboxError> {
    if let Some(status) = child.try_wait()? {
        return Ok(status);
    }

    #[cfg(unix)]
    {
        let pgid = -(pid as libc::pid_t);
        // SAFETY: `pgid` targets the dedicated process group created via `setpgid(0, 0)`.
        unsafe {
            libc::kill(pgid, libc::SIGTERM);
        }

        let grace_start = Instant::now();
        while grace_start.elapsed() < grace {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            thread::sleep(Duration::from_millis(5));
        }

        // SAFETY: `pgid` targets the dedicated process group created via `setpgid(0, 0)`.
        unsafe {
            libc::kill(pgid, libc::SIGKILL);
        }
        Ok(child.wait()?)
    }

    #[cfg(not(unix))]
    {
        let _ = (pid, grace);
        let _ = child.kill();
        Ok(child.wait()?)
    }
}

fn exit_signal(status: &ExitStatus) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.signal()
    }
    #[cfg(not(unix))]
    {
        let _ = status;
        None
    }
}
