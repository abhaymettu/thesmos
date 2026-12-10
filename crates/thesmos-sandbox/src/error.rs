use thiserror::Error;
use thesmos_contracts::ContractError;

/// Errors returned by kernel sandbox confinement, capability brokering, and lifecycle enforcement.
#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Landlock LSM is unavailable: {0}")]
    LandlockUnavailable(String),

    #[error("Landlock enforcement failed: {0}")]
    LandlockFailed(String),

    #[error("seccomp-BPF installation failed: {0}")]
    SeccompFailed(String),

    #[error("openat2 rejected path: {0}")]
    Openat2Rejected(String),

    #[error("SO_PEERCRED authentication failed: {0}")]
    PeerCredFailed(String),

    #[error("SCM_RIGHTS descriptor transfer failed: {0}")]
    ScmRightsFailed(String),

    #[error("subagent envelope widening rejected: {0}")]
    EnvelopeWideningRejected(String),

    #[error("sandboxed process timed out after {timeout_ms} ms")]
    ProcessTimedOut { timeout_ms: u64 },

    #[error("sandbox primitive unsupported on this platform: {0}")]
    UnsupportedPlatform(String),

    #[error("contract error: {0}")]
    Contract(#[from] ContractError),
}
