#![forbid(unsafe_code)]

use std::path::Path;

use serde::{Deserialize, Serialize};
use thesmos_sandbox::probe_kernel_capabilities;

/// Honest host OS-capability profile report (`B3`, `B7`: NEVER spoofs kernel enforcement).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsCapabilityProfile {
    pub schema_version: String,
    pub os: String,
    pub arch: String,
    pub profile_id: String,
    pub enforcement_mode: String,
    pub full_parity: bool,
    pub reduced_parity: bool,
    pub kernel_fs_confinement: bool,
    pub kernel_net_isolation: bool,
    pub dynamic_syscall_mediation: bool,
    pub seat_belt_binary_present: bool,
    pub landlock_lsm_active: bool,
    pub landlock_abi: Option<u32>,
    pub seccomp_available: bool,
    pub seccomp_bpf: bool,
    pub openat2: bool,
    pub scm_rights: bool,
    pub so_peercred: bool,
    pub ebpf_lsm_active: bool,
    pub notes: Vec<String>,
}

/// Probes the running host live and emits an honest OS-capability profile.
pub fn detect_os_capabilities() -> OsCapabilityProfile {
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    let probe = probe_kernel_capabilities();

    if cfg!(target_os = "macos") {
        let seatbelt = Path::new("/usr/bin/sandbox-exec").exists();
        let (profile_id, mode, notes) = if seatbelt {
            (
                "macos-static".to_string(),
                "static_seatbelt_reduced_parity".to_string(),
                vec![
                    "macOS Seatbelt provides static profile confinement only; dynamic per-syscall mediation requires EndpointSecurity or a Linux microVM lane.".to_string(),
                    "CLONE_NEWNET, Landlock, and openat2 are Linux-only; host mediation runs in honest reduced-parity mode.".to_string(),
                ],
            )
        } else {
            (
                "macos-advisory".to_string(),
                "advisory_userspace_only".to_string(),
                vec![
                    "/usr/bin/sandbox-exec not found; operating strictly in advisory userspace mediation mode.".to_string(),
                ],
            )
        };

        OsCapabilityProfile {
            schema_version: "thesmos.capabilities.v1".to_string(),
            os,
            arch,
            profile_id,
            enforcement_mode: mode,
            full_parity: false,
            reduced_parity: true,
            kernel_fs_confinement: seatbelt,
            kernel_net_isolation: false,
            dynamic_syscall_mediation: false,
            seat_belt_binary_present: seatbelt,
            landlock_lsm_active: false,
            landlock_abi: None,
            seccomp_available: false,
            seccomp_bpf: false,
            openat2: false,
            scm_rights: probe.scm_rights,
            so_peercred: probe.so_peercred,
            ebpf_lsm_active: false,
            notes,
        }
    } else if cfg!(target_os = "linux") {
        let landlock = probe.landlock_abi.is_some();
        let seccomp = probe.seccomp_bpf;
        let ebpf_lsm = probe.ebpf_lsm;

        let (profile_id, mode, full_parity, reduced, notes) = if probe.full_parity {
            let abi = probe.landlock_abi.unwrap_or(0);
            let mut n = vec![format!(
                "Live Linux kernel probe verified Landlock ABI v{abi}, static seccomp-BPF, openat2, SCM_RIGHTS, and SO_PEERCRED."
            )];
            if ebpf_lsm {
                n.push("eBPF LSM also detected on host kernel.".to_string());
            }
            (
                "linux-enforced".to_string(),
                "linux-enforced".to_string(),
                true,
                false,
                n,
            )
        } else {
            (
                "linux-advisory".to_string(),
                "advisory_userspace_only".to_string(),
                false,
                true,
                vec![
                    "One or more Linux confinement primitives (Landlock, seccomp-BPF, openat2, SCM_RIGHTS, SO_PEERCRED) failed live probe; operating in honest reduced-parity mode.".to_string(),
                ],
            )
        };

        OsCapabilityProfile {
            schema_version: "thesmos.capabilities.v1".to_string(),
            os,
            arch,
            profile_id,
            enforcement_mode: mode,
            full_parity,
            reduced_parity: reduced,
            kernel_fs_confinement: landlock,
            kernel_net_isolation: seccomp && probe.landlock_abi.is_some_and(|abi| abi >= 4),
            dynamic_syscall_mediation: ebpf_lsm,
            seat_belt_binary_present: false,
            landlock_lsm_active: landlock,
            landlock_abi: probe.landlock_abi,
            seccomp_available: seccomp,
            seccomp_bpf: seccomp,
            openat2: probe.openat2,
            scm_rights: probe.scm_rights,
            so_peercred: probe.so_peercred,
            ebpf_lsm_active: ebpf_lsm,
            notes,
        }
    } else {
        OsCapabilityProfile {
            schema_version: "thesmos.capabilities.v1".to_string(),
            os,
            arch,
            profile_id: "generic-advisory".to_string(),
            enforcement_mode: "advisory_userspace_only".to_string(),
            full_parity: false,
            reduced_parity: true,
            kernel_fs_confinement: false,
            kernel_net_isolation: false,
            dynamic_syscall_mediation: false,
            seat_belt_binary_present: false,
            landlock_lsm_active: false,
            landlock_abi: None,
            seccomp_available: false,
            seccomp_bpf: false,
            openat2: false,
            scm_rights: false,
            so_peercred: false,
            ebpf_lsm_active: false,
            notes: vec![
                "No kernel sandbox probe supported for this OS; operating in honest advisory mode."
                    .to_string(),
            ],
        }
    }
}
