#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Honest host OS-capability profile report (`B3`, `B7`: NEVER spoofs kernel enforcement).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsCapabilityProfile {
    pub schema_version: String,
    pub os: String,
    pub arch: String,
    pub profile_id: String,
    pub enforcement_mode: String,
    pub kernel_fs_confinement: bool,
    pub kernel_net_isolation: bool,
    pub dynamic_syscall_mediation: bool,
    pub seat_belt_binary_present: bool,
    pub landlock_lsm_active: bool,
    pub seccomp_available: bool,
    pub ebpf_lsm_active: bool,
    pub reduced_parity: bool,
    pub notes: Vec<String>,
}

/// Probes the running host honestly and emits an exact OS-capability profile.
pub fn detect_os_capabilities() -> OsCapabilityProfile {
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();

    if cfg!(target_os = "macos") {
        let seatbelt = Path::new("/usr/bin/sandbox-exec").exists();
        let (profile_id, mode, notes) = if seatbelt {
            (
                "macos-static".to_string(),
                "static_seatbelt_reduced_parity".to_string(),
                vec![
                    "macOS Seatbelt provides static profile confinement only; dynamic per-syscall mediation requires EndpointSecurity or a Linux microVM lane.".to_string(),
                    "CLONE_NEWNET and Landlock are Linux-only; host mediation runs in honest reduced-parity mode.".to_string(),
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
            kernel_fs_confinement: seatbelt,
            kernel_net_isolation: false,
            dynamic_syscall_mediation: false,
            seat_belt_binary_present: seatbelt,
            landlock_lsm_active: false,
            seccomp_available: false,
            ebpf_lsm_active: false,
            reduced_parity: true,
            notes,
        }
    } else if cfg!(target_os = "linux") {
        let lsm_raw = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
        let landlock = lsm_raw.split(',').any(|s| s.trim() == "landlock");
        let ebpf_lsm = lsm_raw.split(',').any(|s| s.trim() == "bpf");
        let seccomp = fs::read_to_string("/proc/self/status")
            .map(|s| s.contains("Seccomp:"))
            .unwrap_or(false);

        let (profile_id, mode, reduced, notes) = if landlock && seccomp && ebpf_lsm {
            (
                "privileged-linux".to_string(),
                "kernel_enforced".to_string(),
                false,
                vec!["Linux Landlock + seccomp-BPF + eBPF LSM detected.".to_string()],
            )
        } else if landlock && seccomp {
            (
                "unprivileged-linux".to_string(),
                "kernel_enforced".to_string(),
                false,
                vec!["Linux Landlock + seccomp-BPF detected (unprivileged kernel confinement).".to_string()],
            )
        } else {
            (
                "linux-advisory".to_string(),
                "advisory_userspace_only".to_string(),
                true,
                vec!["Landlock or seccomp unavailable in current kernel/container; operating in honest advisory mode.".to_string()],
            )
        };

        OsCapabilityProfile {
            schema_version: "thesmos.capabilities.v1".to_string(),
            os,
            arch,
            profile_id,
            enforcement_mode: mode,
            kernel_fs_confinement: landlock,
            kernel_net_isolation: seccomp,
            dynamic_syscall_mediation: ebpf_lsm,
            seat_belt_binary_present: false,
            landlock_lsm_active: landlock,
            seccomp_available: seccomp,
            ebpf_lsm_active: ebpf_lsm,
            reduced_parity: reduced,
            notes,
        }
    } else {
        OsCapabilityProfile {
            schema_version: "thesmos.capabilities.v1".to_string(),
            os,
            arch,
            profile_id: "generic-advisory".to_string(),
            enforcement_mode: "advisory_userspace_only".to_string(),
            kernel_fs_confinement: false,
            kernel_net_isolation: false,
            dynamic_syscall_mediation: false,
            seat_belt_binary_present: false,
            landlock_lsm_active: false,
            seccomp_available: false,
            ebpf_lsm_active: false,
            reduced_parity: true,
            notes: vec!["No kernel sandbox probe supported for this OS; operating in honest advisory mode.".to_string()],
        }
    }
}
