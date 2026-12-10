use crate::error::SandboxError;
use crate::spawn::SandboxProfile;

/// Landlock ABI ruleset attributes matching `struct landlock_ruleset_attr` in `linux/landlock.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LandlockRulesetAttr {
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
}

/// Landlock ABI path-beneath rule matching `struct landlock_path_beneath_attr` in `linux/landlock.h`.
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LandlockPathBeneathAttr {
    pub allowed_access: u64,
    pub parent_fd: i32,
}

/// Landlock ABI network-port rule matching `struct landlock_net_port_attr` in `linux/landlock.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LandlockNetPortAttr {
    pub allowed_access: u64,
    pub port: u64,
}

pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

/// Queries the running kernel's highest supported Landlock ABI version (1..=4+).
pub fn query_landlock_abi() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        linux::query_abi()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Pre-opened Landlock ruleset ready for async-signal-safe application inside `pre_exec`.
#[derive(Debug)]
pub struct PreparedLandlock {
    #[cfg(target_os = "linux")]
    inner: linux::PreparedInner,
    #[cfg(not(target_os = "linux"))]
    _unsupported: (),
}

impl PreparedLandlock {
    /// Opens all allowed path descriptors before `fork()` and computes ABI-masked rules.
    pub fn prepare(profile: &SandboxProfile) -> Result<Self, SandboxError> {
        #[cfg(target_os = "linux")]
        {
            Ok(Self {
                inner: linux::PreparedInner::prepare(profile)?,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = profile;
            Err(SandboxError::UnsupportedPlatform(
                "Landlock LSM is only supported on Linux".to_string(),
            ))
        }
    }

    /// Returns the detected Landlock ABI version used to build this ruleset.
    pub fn abi_version(&self) -> u32 {
        #[cfg(target_os = "linux")]
        {
            self.inner.abi_version
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    }

    /// Applies the prepared Landlock ruleset in the forked child using only async-signal-safe syscalls.
    pub fn apply_in_child(&self) -> Result<(), i32> {
        #[cfg(target_os = "linux")]
        {
            self.inner.apply_in_child()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(libc::ENOSYS)
        }
    }
}

/// Prepares and immediately applies a Landlock ruleset to the calling thread.
pub fn apply_landlock_current_thread(profile: &SandboxProfile) -> Result<(), SandboxError> {
    let prepared = PreparedLandlock::prepare(profile)?;
    prepared.apply_in_child().map_err(|errno| {
        let os_err = std::io::Error::from_raw_os_error(errno);
        SandboxError::LandlockFailed(format!("landlock enforcement failed: {os_err}"))
    })
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{CString, c_void};
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    use crate::error::SandboxError;
    use crate::landlock::{
        LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_MAKE_DIR, LANDLOCK_ACCESS_FS_MAKE_FIFO,
        LANDLOCK_ACCESS_FS_MAKE_REG, LANDLOCK_ACCESS_FS_MAKE_SOCK, LANDLOCK_ACCESS_FS_MAKE_SYM,
        LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_REFER,
        LANDLOCK_ACCESS_FS_REMOVE_DIR, LANDLOCK_ACCESS_FS_REMOVE_FILE, LANDLOCK_ACCESS_FS_TRUNCATE,
        LANDLOCK_ACCESS_FS_WRITE_FILE, LANDLOCK_ACCESS_NET_BIND_TCP,
        LANDLOCK_ACCESS_NET_CONNECT_TCP, LandlockNetPortAttr, LandlockPathBeneathAttr,
        LandlockRulesetAttr,
    };
    use crate::spawn::SandboxProfile;

    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const LANDLOCK_RULE_NET_PORT: u32 = 2;

    const ABI_V1_FS: u64 = (1 << 13) - 1;
    const ABI_V2_FS: u64 = ABI_V1_FS | LANDLOCK_ACCESS_FS_REFER;
    const ABI_V3_FS: u64 = ABI_V2_FS | LANDLOCK_ACCESS_FS_TRUNCATE;

    const FILE_ONLY_MASK: u64 = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_TRUNCATE;

    #[derive(Debug)]
    pub(super) struct PreparedPathRule {
        fd: OwnedFd,
        allowed_access: u64,
    }

    #[derive(Debug)]
    pub(super) struct PreparedInner {
        pub(super) abi_version: u32,
        attr: LandlockRulesetAttr,
        attr_size: usize,
        path_rules: Vec<PreparedPathRule>,
        net_rules: Vec<LandlockNetPortAttr>,
    }

    pub(super) fn query_abi() -> Option<u32> {
        // SAFETY: Passing NULL attr and size 0 with LANDLOCK_CREATE_RULESET_VERSION queries ABI version.
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                ptr::null::<c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if rc >= 1 { Some(rc as u32) } else { None }
    }

    fn handled_fs_for_abi(abi: u32) -> u64 {
        match abi {
            1 => ABI_V1_FS,
            2 => ABI_V2_FS,
            _ => ABI_V3_FS,
        }
    }

    fn handled_net_for_profile(abi: u32, profile: &SandboxProfile) -> u64 {
        if abi < 4 {
            return 0;
        }
        if !profile.allow_network {
            return LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
        }
        let mut mask = 0u64;
        if !profile.allowed_tcp_connect_ports.is_empty() {
            mask |= LANDLOCK_ACCESS_NET_CONNECT_TCP;
        }
        if !profile.allowed_tcp_bind_ports.is_empty() {
            mask |= LANDLOCK_ACCESS_NET_BIND_TCP;
        }
        mask
    }

    fn open_path_rule(
        path: &Path,
        dir_access: u64,
        file_access: u64,
    ) -> Result<Option<PreparedPathRule>, SandboxError> {
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            SandboxError::LandlockFailed(format!("path contains NUL byte: {}", path.display()))
        })?;
        // SAFETY: `c_path` is a valid NUL-terminated string; O_PATH | O_CLOEXEC opens a path handle.
        let raw_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(SandboxError::LandlockFailed(format!(
                "failed to open Landlock path '{}': {err}",
                path.display()
            )));
        }
        // SAFETY: `raw_fd` is a newly opened, valid, non-negative file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // SAFETY: `libc::stat` is a POD C struct valid when zero-initialized.
        let mut st: libc::stat = unsafe { zeroed() };
        // SAFETY: `fd` is valid and `st` points to writable `struct stat`.
        if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
            let err = std::io::Error::last_os_error();
            return Err(SandboxError::LandlockFailed(format!(
                "failed to fstat Landlock path '{}': {err}",
                path.display()
            )));
        }

        let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let allowed_access = if is_dir {
            dir_access
        } else {
            file_access & FILE_ONLY_MASK
        };
        if allowed_access == 0 {
            return Ok(None);
        }
        Ok(Some(PreparedPathRule { fd, allowed_access }))
    }

    impl PreparedInner {
        pub(super) fn prepare(profile: &SandboxProfile) -> Result<Self, SandboxError> {
            let abi_version = query_abi().ok_or_else(|| {
                SandboxError::LandlockUnavailable(
                    "kernel does not support Landlock LSM".to_string(),
                )
            })?;

            let handled_access_fs = handled_fs_for_abi(abi_version);
            let handled_access_net = handled_net_for_profile(abi_version, profile);
            let attr = LandlockRulesetAttr {
                handled_access_fs,
                handled_access_net,
            };
            let attr_size = if abi_version < 4 {
                size_of::<u64>()
            } else {
                size_of::<LandlockRulesetAttr>()
            };

            let ro_dir_rights = (LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_READ_DIR
                | LANDLOCK_ACCESS_FS_EXECUTE)
                & handled_access_fs;
            let ro_file_rights =
                (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE) & handled_access_fs;

            let exec_bit = if profile.no_exec_write {
                0
            } else {
                LANDLOCK_ACCESS_FS_EXECUTE
            };
            let rw_dir_rights = (LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_READ_DIR
                | LANDLOCK_ACCESS_FS_REMOVE_DIR
                | LANDLOCK_ACCESS_FS_REMOVE_FILE
                | LANDLOCK_ACCESS_FS_MAKE_DIR
                | LANDLOCK_ACCESS_FS_MAKE_REG
                | LANDLOCK_ACCESS_FS_MAKE_SOCK
                | LANDLOCK_ACCESS_FS_MAKE_FIFO
                | LANDLOCK_ACCESS_FS_MAKE_SYM
                | LANDLOCK_ACCESS_FS_REFER
                | LANDLOCK_ACCESS_FS_TRUNCATE
                | exec_bit)
                & handled_access_fs;
            let rw_file_rights = (LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_TRUNCATE
                | exec_bit)
                & handled_access_fs;

            let mut path_rules =
                Vec::with_capacity(profile.read_only_paths.len() + profile.read_write_paths.len());
            for p in &profile.read_only_paths {
                if let Some(rule) = open_path_rule(p, ro_dir_rights, ro_file_rights)? {
                    path_rules.push(rule);
                }
            }
            for p in &profile.read_write_paths {
                if let Some(rule) = open_path_rule(p, rw_dir_rights, rw_file_rights)? {
                    path_rules.push(rule);
                }
            }

            let mut net_rules = Vec::new();
            if handled_access_net & LANDLOCK_ACCESS_NET_CONNECT_TCP != 0 {
                for &port in &profile.allowed_tcp_connect_ports {
                    net_rules.push(LandlockNetPortAttr {
                        allowed_access: LANDLOCK_ACCESS_NET_CONNECT_TCP,
                        port: u64::from(port),
                    });
                }
            }
            if handled_access_net & LANDLOCK_ACCESS_NET_BIND_TCP != 0 {
                for &port in &profile.allowed_tcp_bind_ports {
                    net_rules.push(LandlockNetPortAttr {
                        allowed_access: LANDLOCK_ACCESS_NET_BIND_TCP,
                        port: u64::from(port),
                    });
                }
            }

            Ok(Self {
                abi_version,
                attr,
                attr_size,
                path_rules,
                net_rules,
            })
        }

        pub(super) fn apply_in_child(&self) -> Result<(), i32> {
            // SAFETY: PR_SET_NO_NEW_PRIVS is async-signal-safe and required before landlock_restrict_self.
            if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
                return Err(last_errno());
            }

            // SAFETY: `self.attr` matches `struct landlock_ruleset_attr` and `self.attr_size` is ABI-checked.
            let ruleset_fd = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_CREATE_RULESET,
                    (&raw const self.attr).cast::<c_void>(),
                    self.attr_size,
                    0u32,
                )
            };
            if ruleset_fd < 0 {
                return Err(last_errno());
            }
            let ruleset_fd = ruleset_fd as libc::c_int;

            for rule in &self.path_rules {
                let path_attr = LandlockPathBeneathAttr {
                    allowed_access: rule.allowed_access,
                    parent_fd: rule.fd.as_raw_fd(),
                };
                // SAFETY: `ruleset_fd` and `parent_fd` are valid FDs; `path_attr` is packed per Landlock ABI.
                let rc = unsafe {
                    libc::syscall(
                        SYS_LANDLOCK_ADD_RULE,
                        ruleset_fd,
                        LANDLOCK_RULE_PATH_BENEATH,
                        (&raw const path_attr).cast::<c_void>(),
                        0u32,
                    )
                };
                if rc != 0 {
                    let err = last_errno();
                    // SAFETY: `ruleset_fd` is owned by this function and closed on error exit.
                    unsafe {
                        libc::close(ruleset_fd);
                    }
                    return Err(err);
                }
            }

            for net_attr in &self.net_rules {
                // SAFETY: `ruleset_fd` is valid and `net_attr` matches `struct landlock_net_port_attr`.
                let rc = unsafe {
                    libc::syscall(
                        SYS_LANDLOCK_ADD_RULE,
                        ruleset_fd,
                        LANDLOCK_RULE_NET_PORT,
                        ptr::from_ref(net_attr).cast::<c_void>(),
                        0u32,
                    )
                };
                if rc != 0 {
                    let err = last_errno();
                    // SAFETY: `ruleset_fd` is owned by this function and closed on error exit.
                    unsafe {
                        libc::close(ruleset_fd);
                    }
                    return Err(err);
                }
            }

            // SAFETY: `ruleset_fd` is a valid populated Landlock ruleset FD and NO_NEW_PRIVS is set.
            let restrict_rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
            let restrict_err = if restrict_rc != 0 {
                Some(last_errno())
            } else {
                None
            };

            // SAFETY: `ruleset_fd` is always closed once restriction finishes.
            unsafe {
                libc::close(ruleset_fd);
            }

            match restrict_err {
                Some(err) => Err(err),
                None => Ok(()),
            }
        }
    }

    fn last_errno() -> i32 {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    }
}
