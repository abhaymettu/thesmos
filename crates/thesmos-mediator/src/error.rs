#![forbid(unsafe_code)]

use thiserror::Error;
use thesmos_attest::AttestError;
use thesmos_budget::BudgetError;
use thesmos_contracts::ContractError;
use thesmos_policy::PolicyError;
use thesmos_sandbox::SandboxError;

#[derive(Debug, Error)]
pub enum MediatorError {
    #[error("contract error: {0}")]
    Contract(#[from] ContractError),

    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),

    #[error("budget error: {0}")]
    Budget(#[from] BudgetError),

    #[error("attestation error: {0}")]
    Attest(#[from] AttestError),

    #[error("sandbox error: {0}")]
    Sandbox(#[from] SandboxError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json framing error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("frame exceeds maximum size ({size} > {max})")]
    FrameTooLarge { size: usize, max: usize },

    #[error("empty command rejected")]
    EmptyCommand,

    #[error("untrusted AF_UNIX peer rejected (pid={pid}, uid={uid})")]
    UntrustedPeer { pid: i32, uid: u32 },
}
