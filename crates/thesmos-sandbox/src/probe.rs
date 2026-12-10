use serde::{Deserialize, Serialize};

/// Live report of OS kernel confinement and capability-brokering primitives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelProbeReport {
    pub landlock_abi: Option<u32>,
    pub seccomp_bpf: bool,
    pub openat2: bool,
    pub scm_rights: bool,
    pub so_peercred: bool,
    pub ebpf_lsm: bool,
    pub full_parity: bool,
}

/// Evaluates whether a kernel probe satisfies full confinement parity (requires Landlock ABI >= 4).
pub fn is_full_parity(
    landlock_abi: Option<u32>,
    seccomp_bpf: bool,
    openat2: bool,
    scm_rights: bool,
    so_peercred: bool,
) -> bool {
    landlock_abi.is_some_and(|abi| abi >= 4) && seccomp_bpf && openat2 && scm_rights && so_peercred
}

/// Probes live kernel support for Landlock, seccomp-BPF, openat2, SCM_RIGHTS, SO_PEERCRED, and BPF LSM.
pub fn probe_kernel_capabilities() -> KernelProbeReport {
    #[cfg(target_os = "linux")]
    {
        linux::probe_live()
    }
    #[cfg(not(target_os = "linux"))]
    {
        KernelProbeReport {
            landlock_abi: None,
            seccomp_bpf: false,
            openat2: false,
            scm_rights: false,
            so_peercred: false,
            ebpf_lsm: false,
            full_parity: false,
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;

    use crate::broker::{
        current_effective_uid, get_peer_credentials, recv_fd_with_payload, send_fd_with_payload,
    };
    use crate::landlock::query_landlock_abi;
    use crate::probe::KernelProbeReport;
    use crate::seccomp::PreparedSeccomp;

    const SYS_OPENAT2: libc::c_long = 437;
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;

    #[cfg(target_arch = "x86_64")]
    const SYS_SECCOMP: libc::c_long = 317;
    #[cfg(target_arch = "aarch64")]
    const SYS_SECCOMP: libc::c_long = 277;

    const SECCOMP_GET_ACTION_AVAIL: libc::c_ulong = 2;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    pub(super) fn probe_live() -> KernelProbeReport {
        let landlock_abi = query_landlock_abi();
        let seccomp_bpf = probe_seccomp();
        let openat2 = probe_openat2();
        let (scm_rights, so_peercred) = probe_unix_socket_primitives();
        let ebpf_lsm = probe_ebpf_lsm();
        let full_parity = crate::probe::is_full_parity(
            landlock_abi,
            seccomp_bpf,
            openat2,
            scm_rights,
            so_peercred,
        );

        KernelProbeReport {
            landlock_abi,
            seccomp_bpf,
            openat2,
            scm_rights,
            so_peercred,
            ebpf_lsm,
            full_parity,
        }
    }

    fn probe_seccomp() -> bool {
        let status = match std::fs::read_to_string("/proc/self/status") {
            Ok(body) => body,
            Err(_) => return false,
        };
        let has_seccomp = status.lines().any(|line| line.starts_with("Seccomp:"));
        let has_filters = status.lines().any(|line| line.starts_with("Seccomp_filters:"));
        if !has_seccomp || !has_filters {
            return false;
        }
        // SAFETY: PR_GET_SECCOMP takes no pointer arguments and reads current thread seccomp mode.
        if unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) } < 0 {
            return false;
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let mut action_errno = SECCOMP_RET_ERRNO;
            let mut action_allow = SECCOMP_RET_ALLOW;
            // SAFETY: `action_errno` and `action_allow` are valid pointers to `u32` action values for `SECCOMP_GET_ACTION_AVAIL`.
            let rc_errno = unsafe {
                libc::syscall(
                    SYS_SECCOMP,
                    SECCOMP_GET_ACTION_AVAIL,
                    0usize,
                    (&raw mut action_errno).cast::<c_void>(),
                )
            };
            let rc_allow = unsafe {
                libc::syscall(
                    SYS_SECCOMP,
                    SECCOMP_GET_ACTION_AVAIL,
                    0usize,
                    (&raw mut action_allow).cast::<c_void>(),
                )
            };
            rc_errno == 0 && rc_allow == 0 && PreparedSeccomp::compile(false).is_ok()
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            false
        }
    }

    fn probe_openat2() -> bool {
        let how = OpenHow {
            flags: (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
        };
        let dot = c".";
        // SAFETY: `dot` is a valid NUL-terminated C string and `how` matches `struct open_how` ABI.
        let fd = unsafe {
            libc::syscall(
                SYS_OPENAT2,
                libc::AT_FDCWD,
                dot.as_ptr(),
                (&raw const how).cast::<c_void>(),
                size_of::<OpenHow>(),
            )
        };
        if fd >= 0 {
            // SAFETY: `fd` is a valid file descriptor just returned by `openat2`.
            unsafe {
                libc::close(fd as libc::c_int);
            }
            true
        } else {
            false
        }
    }

    fn probe_unix_socket_primitives() -> (bool, bool) {
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element output array for `socketpair`.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return (false, false);
        }
        // SAFETY: `fds[0]` and `fds[1]` are newly created valid Unix stream descriptors.
        let s0 = UnixStream::from(unsafe { OwnedFd::from_raw_fd(fds[0]) });
        let s1 = UnixStream::from(unsafe { OwnedFd::from_raw_fd(fds[1]) });

        let so_peercred = get_peer_credentials(&s0)
            .map(|c| c.pid > 0 && c.uid == current_effective_uid())
            .unwrap_or(false);

        let scm_rights = probe_scm_rights_transfer(&s0, &s1);
        (scm_rights, so_peercred)
    }

    fn probe_scm_rights_transfer(sender: &UnixStream, receiver: &UnixStream) -> bool {
        let mut pipe_fds = [-1 as libc::c_int; 2];
        // SAFETY: `pipe_fds` is a valid 2-element output array for `pipe2`.
        if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return false;
        }
        // SAFETY: Both pipe descriptors were newly created above and are owned here.
        let read_fd = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
        let _write_fd = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };

        if send_fd_with_payload(sender, read_fd.as_fd(), b"p").is_err() {
            return false;
        }
        let Ok((payload, received_fd)) = recv_fd_with_payload(receiver, 16) else {
            return false;
        };
        if payload != b"p" {
            return false;
        }

        // SAFETY: `libc::stat` is POD and valid when zero-initialized.
        let mut st_orig: libc::stat = unsafe { zeroed() };
        let mut st_recv: libc::stat = unsafe { zeroed() };
        // SAFETY: Both `read_fd` and `received_fd` are live valid descriptors.
        let orig_ok = unsafe { libc::fstat(read_fd.as_raw_fd(), &raw mut st_orig) } == 0;
        let recv_ok = unsafe { libc::fstat(received_fd.as_raw_fd(), &raw mut st_recv) } == 0;
        orig_ok && recv_ok && st_orig.st_dev == st_recv.st_dev && st_orig.st_ino == st_recv.st_ino
    }

    fn probe_ebpf_lsm() -> bool {
        std::fs::read_to_string("/sys/kernel/security/lsm")
            .map(|body| body.split(',').any(|entry| entry.trim() == "bpf"))
            .unwrap_or(false)
    }
}
