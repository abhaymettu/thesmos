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

    use crate::landlock::query_landlock_abi;
    use crate::probe::KernelProbeReport;

    const SYS_OPENAT2: libc::c_long = 437;
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;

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
        let full_parity =
            landlock_abi.is_some() && seccomp_bpf && openat2 && scm_rights && so_peercred;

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
        let proc_has_seccomp = std::fs::read_to_string("/proc/self/status")
            .map(|body| body.lines().any(|line| line.starts_with("Seccomp:")))
            .unwrap_or(false);
        if !proc_has_seccomp {
            return false;
        }
        // SAFETY: PR_GET_SECCOMP takes no pointer arguments and reads current thread seccomp mode.
        let rc = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
        rc >= 0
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

        // SAFETY: `libc::ucred` is a POD C struct that is valid when zero-initialized.
        let mut cred: libc::ucred = unsafe { zeroed() };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `fds[0]` is a valid AF_UNIX socket and `cred`/`len` match `SO_PEERCRED` ABI.
        let cred_rc = unsafe {
            libc::getsockopt(
                fds[0],
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast::<c_void>(),
                &raw mut len,
            )
        };
        let so_peercred =
            cred_rc == 0 && len == size_of::<libc::ucred>() as libc::socklen_t && cred.pid > 0;

        // SAFETY: Both descriptors were created by `socketpair` above and are closed once.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }

        (true, so_peercred)
    }

    fn probe_ebpf_lsm() -> bool {
        std::fs::read_to_string("/sys/kernel/security/lsm")
            .map(|body| body.split(',').any(|entry| entry.trim() == "bpf"))
            .unwrap_or(false)
    }
}
