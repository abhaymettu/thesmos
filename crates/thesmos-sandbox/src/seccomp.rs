use crate::error::SandboxError;
use crate::spawn::SandboxProfile;

/// Network socket restriction mode enforced by the static seccomp-BPF filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompNetworkPolicy {
    /// Block all non-`AF_UNIX` `socket()` domains (`allow_network = false`).
    DenyAllIp,
    /// Allow `AF_UNIX` plus `AF_INET`/`AF_INET6` `SOCK_STREAM` (TCP) only; deny UDP/RAW/other sockets.
    TcpOnlyIp,
    /// Allow network sockets without protocol restriction (`allow_network = true` without TCP-only narrowing, or explicit `allow_udp = true`).
    AllowAll,
}

/// Classic BPF instruction matching `struct sock_filter` in `linux/filter.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Pre-compiled static seccomp-BPF filter ready for async-signal-safe installation in `pre_exec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSeccomp {
    filters: Vec<SockFilter>,
}

impl PreparedSeccomp {
    /// Compiles the static seccomp-BPF policy for the current Linux architecture before `fork()`.
    pub fn compile(allow_network: bool) -> Result<Self, SandboxError> {
        let net_policy = if allow_network {
            SeccompNetworkPolicy::AllowAll
        } else {
            SeccompNetworkPolicy::DenyAllIp
        };
        Self::compile_with_network_policy(net_policy)
    }

    /// Compiles the static seccomp-BPF policy derived from a `SandboxProfile`.
    /// When `allow_network` is true and TCP ports are narrowed without `allow_udp`,
    /// UDP and non-TCP IP sockets are denied fail-closed.
    pub fn compile_for_profile(profile: &SandboxProfile) -> Result<Self, SandboxError> {
        let net_policy = if !profile.allow_network {
            SeccompNetworkPolicy::DenyAllIp
        } else if (!profile.allowed_tcp_connect_ports.is_empty()
            || !profile.allowed_tcp_bind_ports.is_empty())
            && !profile.allow_udp
        {
            SeccompNetworkPolicy::TcpOnlyIp
        } else {
            SeccompNetworkPolicy::AllowAll
        };
        Self::compile_with_network_policy(net_policy)
    }

    /// Compiles the static seccomp-BPF policy for an explicit `SeccompNetworkPolicy`.
    pub fn compile_with_network_policy(
        net_policy: SeccompNetworkPolicy,
    ) -> Result<Self, SandboxError> {
        #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            Ok(Self {
                filters: linux::build_filter(net_policy),
            })
        }
        #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
        {
            let _ = net_policy;
            Err(SandboxError::UnsupportedPlatform(
                "seccomp-BPF filter is only supported on Linux x86_64 and aarch64".to_string(),
            ))
        }
    }

    /// Returns the compiled classic BPF instructions.
    pub fn filters(&self) -> &[SockFilter] {
        &self.filters
    }

    /// Installs the filter in a forked child using only async-signal-safe syscalls and zero allocation.
    pub fn apply_in_child(&self) -> Result<(), i32> {
        #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            linux::install_filter(&self.filters)
        }
        #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
        {
            Err(libc::ENOSYS)
        }
    }

    /// Installs the filter onto the calling thread.
    pub fn apply_current_thread(&self) -> Result<(), SandboxError> {
        self.apply_in_child().map_err(|errno| {
            let os_err = std::io::Error::from_raw_os_error(errno);
            SandboxError::SeccompFailed(format!("seccomp filter installation failed: {os_err}"))
        })
    }
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
mod linux {
    use std::ffi::c_void;

    use crate::seccomp::{SeccompNetworkPolicy, SockFilter};

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const BPF_LD: u16 = 0x00;
    const BPF_ALU: u16 = 0x04;
    const BPF_AND: u16 = 0x50;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JSET: u16 = 0x40;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

    const OFFSET_NR: u32 = 0;
    const OFFSET_ARCH: u32 = 4;
    const OFFSET_ARG0_LO: u32 = 16;
    const OFFSET_ARG1_LO: u32 = 24;
    const OFFSET_ARG2_LO: u32 = 32;

    // All legacy clone(2) namespace creation flags (NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET).
    const CLONE_NEW_MASK: u32 = 0x7e02_0000;
    const AF_UNIX_U32: u32 = 1;
    const AF_INET_U32: u32 = 2;
    const AF_INET6_U32: u32 = 10;
    const SOCK_TYPE_MASK: u32 = 0x0000_00ff;
    const SOCK_STREAM_U32: u32 = 1;
    const IPPROTO_IP_U32: u32 = 0;
    const IPPROTO_TCP_U32: u32 = 6;

    #[cfg(target_arch = "x86_64")]
    mod arch {
        pub(super) const AUDIT_ARCH: u32 = 0xC000_003E;
        pub(super) const SYS_SECCOMP: libc::c_long = 317;
        pub(super) const SYS_CLONE: u32 = 56;
        pub(super) const SYS_CLONE3: u32 = 435;
        pub(super) const SYS_SOCKET: u32 = 41;

        pub(super) const BLOCKED_SYSCALLS: &[u32] = &[
            425, // io_uring_setup
            426, // io_uring_enter
            427, // io_uring_register
            101, // ptrace
            165, // mount
            166, // umount2
            442, // mount_setattr
            272, // unshare
            321, // bpf
            246, // kexec_load
            320, // kexec_file_load
            311, // process_vm_writev
            310, // process_vm_readv
            323, // userfaultfd
            175, // init_module
            313, // finit_module
            176, // delete_module
            308, // setns
            155, // pivot_root
            161, // chroot
            250, // keyctl
            248, // add_key
            249, // request_key
        ];
    }

    #[cfg(target_arch = "aarch64")]
    mod arch {
        pub(super) const AUDIT_ARCH: u32 = 0xC000_00B7;
        pub(super) const SYS_SECCOMP: libc::c_long = 277;
        pub(super) const SYS_CLONE: u32 = 220;
        pub(super) const SYS_CLONE3: u32 = 435;
        pub(super) const SYS_SOCKET: u32 = 198;

        pub(super) const BLOCKED_SYSCALLS: &[u32] = &[
            425, // io_uring_setup
            426, // io_uring_enter
            427, // io_uring_register
            117, // ptrace
            40,  // mount
            39,  // umount2
            442, // mount_setattr
            97,  // unshare
            280, // bpf
            104, // kexec_load
            294, // kexec_file_load
            271, // process_vm_writev
            270, // process_vm_readv
            282, // userfaultfd
            105, // init_module
            273, // finit_module
            106, // delete_module
            268, // setns
            41,  // pivot_root
            51,  // chroot
            219, // keyctl
            217, // add_key
            218, // request_key
        ];
    }

    const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
        SockFilter { code, jt, jf, k }
    }

    pub(super) fn build_filter(net_policy: SeccompNetworkPolicy) -> Vec<SockFilter> {
        let deny = SECCOMP_RET_ERRNO | (libc::EPERM as u32 & 0xffff);
        let enosys = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32 & 0xffff);
        let mut insns = Vec::with_capacity(arch::BLOCKED_SYSCALLS.len() + 32);

        // Verify syscall ABI architecture matches host.
        insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH));
        insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch::AUDIT_ARCH, 1, 0));
        insns.push(bpf_stmt(BPF_RET | BPF_K, deny));

        // Load syscall number into accumulator.
        insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));

        // Unconditionally denied syscalls jump to the shared deny instruction right after this table.
        let count = arch::BLOCKED_SYSCALLS.len();
        for (idx, &nr) in arch::BLOCKED_SYSCALLS.iter().enumerate() {
            let is_last = idx + 1 == count;
            let jt = (count - 1 - idx) as u8;
            let jf = u8::from(is_last);
            insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, jt, jf));
        }
        insns.push(bpf_stmt(BPF_RET | BPF_K, deny));

        // Return ENOSYS on clone3 so glibc falls back to clone(2) where namespace flags are blocked.
        insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch::SYS_CLONE3, 0, 1));
        insns.push(bpf_stmt(BPF_RET | BPF_K, enosys));

        // Conditional block on clone(flags, ...): deny namespace flags while allowing normal threads/forks.
        insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch::SYS_CLONE, 0, 4));
        insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO));
        insns.push(bpf_jump(BPF_JMP | BPF_JSET | BPF_K, CLONE_NEW_MASK, 0, 1));
        insns.push(bpf_stmt(BPF_RET | BPF_K, deny));
        insns.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

        match net_policy {
            SeccompNetworkPolicy::DenyAllIp => {
                // Restrict socket(domain, ...) strictly to AF_UNIX for mediator IPC.
                insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch::SYS_SOCKET, 0, 4));
                insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO));
                insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX_U32, 1, 0));
                insns.push(bpf_stmt(BPF_RET | BPF_K, deny));
                insns.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
            }
            SeccompNetworkPolicy::TcpOnlyIp => {
                // Allow AF_UNIX unconditionally; allow AF_INET/AF_INET6 only for TCP (SOCK_STREAM, proto 0|TCP).
                insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch::SYS_SOCKET, 0, 12));
                insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO));
                insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX_U32, 9, 0));
                insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AF_INET_U32, 1, 0));
                insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6_U32, 0, 6));
                insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG1_LO));
                insns.push(bpf_stmt(BPF_ALU | BPF_AND | BPF_K, SOCK_TYPE_MASK));
                insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SOCK_STREAM_U32, 0, 3));
                insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG2_LO));
                insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_IP_U32, 2, 0));
                insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_TCP_U32, 1, 0));
                insns.push(bpf_stmt(BPF_RET | BPF_K, deny));
                insns.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
            }
            SeccompNetworkPolicy::AllowAll => {}
        }

        // Default allow for all remaining syscalls.
        insns.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        insns
    }

    pub(super) fn install_filter(filters: &[SockFilter]) -> Result<(), i32> {
        let Ok(len) = u16::try_from(filters.len()) else {
            return Err(libc::EINVAL);
        };
        let fprog = SockFprog {
            len,
            filter: filters.as_ptr(),
        };

        // SAFETY: PR_SET_NO_NEW_PRIVS is async-signal-safe and required for unprivileged seccomp filters.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(last_errno());
        }

        // SAFETY: `fprog` points to a valid slice of `SockFilter` instructions for the duration of `seccomp`.
        let rc = unsafe {
            libc::syscall(
                arch::SYS_SECCOMP,
                SECCOMP_SET_MODE_FILTER,
                0usize,
                (&raw const fprog).cast::<c_void>(),
            )
        };
        if rc != 0 {
            return Err(last_errno());
        }
        Ok(())
    }

    fn last_errno() -> i32 {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    }

    #[cfg(test)]
    mod tests {
        use std::ptr;

        use super::*;

        fn errno_of_last() -> i32 {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        }

        #[test]
        fn seccomp_filter_enforces_eperm_in_forked_child() {
            let compiled = crate::seccomp::PreparedSeccomp::compile(false).expect("compile");
            assert!(compiled.filters().len() < 128);

            // SAFETY: Forking a short-lived child that only calls async-signal-safe syscalls and `_exit`.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork failed");

            if pid == 0 {
                let code = run_child_probes(&compiled);
                // SAFETY: `_exit` terminates the forked child without running parent atexit handlers.
                unsafe {
                    libc::_exit(code);
                }
            }

            let mut status: libc::c_int = 0;
            // SAFETY: `pid` is the direct child just created by `fork`.
            let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
            assert_eq!(waited, pid);
            assert!(libc::WIFEXITED(status), "child did not exit normally: {status}");
            assert_eq!(
                libc::WEXITSTATUS(status),
                0,
                "seccomp probe child reported failure code"
            );
        }

        fn run_child_probes(compiled: &crate::seccomp::PreparedSeccomp) -> i32 {
            if compiled.apply_in_child().is_err() {
                return 10;
            }

            // 1. io_uring_setup must fail with EPERM.
            // SAFETY: Passing NULL params to io_uring_setup; seccomp intercepts before kernel execution.
            let r_uring = unsafe { libc::syscall(425, 1u32, ptr::null_mut::<c_void>()) };
            if r_uring != -1 || errno_of_last() != libc::EPERM {
                return 11;
            }

            // 2. ptrace must fail with EPERM.
            // SAFETY: PTRACE_TRACEME is intercepted by seccomp before execution.
            let r_ptrace = unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
            if r_ptrace != -1 || errno_of_last() != libc::EPERM {
                return 12;
            }

            // 3. unshare(CLONE_NEWUSER) must fail with EPERM.
            // SAFETY: `unshare` is intercepted by seccomp before execution.
            let r_unshare = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
            if r_unshare != -1 || errno_of_last() != libc::EPERM {
                return 13;
            }

            // 3b. clone3(CLONE_NEWUSER) must return ENOSYS so glibc falls back to clone(2).
            let mut clone3_args = [0u64; 11];
            clone3_args[0] = libc::CLONE_NEWUSER as u64;
            // SAFETY: `clone3` is intercepted by seccomp before execution and returns ENOSYS.
            let r_clone3 = unsafe {
                libc::syscall(
                    i64::from(arch::SYS_CLONE3),
                    clone3_args.as_ptr(),
                    std::mem::size_of_val(&clone3_args),
                )
            };
            if r_clone3 != -1 || errno_of_last() != libc::ENOSYS {
                return 18;
            }

            // 4. socket(AF_INET, ...) must fail with EPERM when allow_network == false.
            // SAFETY: Standard socket syscall intercepted by seccomp.
            let r_inet = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            if r_inet != -1 || errno_of_last() != libc::EPERM {
                return 14;
            }

            // 5. socket(AF_UNIX, ...) must succeed for mediator IPC.
            // SAFETY: Standard AF_UNIX socket syscall allowed by filter.
            let r_unix = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            if r_unix < 0 {
                return 15;
            }
            // SAFETY: `r_unix` is a valid socket fd opened above.
            unsafe {
                libc::close(r_unix);
            }

            // 6. Normal pipe + write + read must succeed.
            let mut pipe_fds = [-1 as libc::c_int; 2];
            // SAFETY: `pipe_fds` is a valid 2-element output array.
            if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
                return 16;
            }
            let msg = b"ok";
            // SAFETY: Valid pipe write fd and buffer.
            let wn = unsafe { libc::write(pipe_fds[1], msg.as_ptr().cast::<c_void>(), msg.len()) };
            let mut buf = [0u8; 2];
            // SAFETY: Valid pipe read fd and writable buffer.
            let rn = unsafe { libc::read(pipe_fds[0], buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
            // SAFETY: Both pipe fds are valid and closed once.
            unsafe {
                libc::close(pipe_fds[0]);
                libc::close(pipe_fds[1]);
            }
            if wn != 2 || rn != 2 || &buf != b"ok" {
                return 17;
            }

            0
        }

        #[test]
        fn seccomp_tcp_only_blocks_udp_and_raw_while_allowing_tcp_and_unix() {
            let compiled = crate::seccomp::PreparedSeccomp::compile_with_network_policy(
                SeccompNetworkPolicy::TcpOnlyIp,
            )
            .expect("compile tcp-only");

            // SAFETY: Forked child runs only async-signal-safe syscalls and exits via `_exit`.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                let code = run_tcp_only_probes(&compiled);
                // SAFETY: `_exit` terminates forked child cleanly.
                unsafe {
                    libc::_exit(code);
                }
            }

            let mut status: libc::c_int = 0;
            // SAFETY: Wait on direct child created above.
            assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
            assert!(libc::WIFEXITED(status), "child terminated abnormally");
            assert_eq!(
                libc::WEXITSTATUS(status),
                0,
                "tcp-only seccomp probe failed with code {}",
                libc::WEXITSTATUS(status)
            );
        }

        fn run_tcp_only_probes(compiled: &crate::seccomp::PreparedSeccomp) -> i32 {
            if compiled.apply_in_child().is_err() {
                return 20;
            }
            // UDP IPv4 denied with EPERM
            // SAFETY: Standard socket syscall intercepted by seccomp.
            let r_udp4 = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
            if r_udp4 != -1 || errno_of_last() != libc::EPERM {
                return 21;
            }
            // UDP IPv6 denied with EPERM
            // SAFETY: Standard socket syscall intercepted by seccomp.
            let r_udp6 =
                unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
            if r_udp6 != -1 || errno_of_last() != libc::EPERM {
                return 22;
            }
            // RAW socket denied with EPERM
            // SAFETY: Standard socket syscall intercepted by seccomp.
            let r_raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, 0) };
            if r_raw != -1 || errno_of_last() != libc::EPERM {
                return 23;
            }
            // TCP IPv4 (with SOCK_CLOEXEC) allowed
            // SAFETY: Standard TCP socket syscall allowed by filter.
            let r_tcp4 =
                unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            if r_tcp4 < 0 {
                return 24;
            }
            // SAFETY: `r_tcp4` is a valid fd opened above.
            unsafe {
                libc::close(r_tcp4);
            }
            // AF_UNIX allowed
            // SAFETY: Standard AF_UNIX socket allowed by filter.
            let r_unix = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            if r_unix < 0 {
                return 25;
            }
            // SAFETY: `r_unix` is a valid fd opened above.
            unsafe {
                libc::close(r_unix);
            }
            0
        }
    }
}
