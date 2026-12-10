#![forbid(unsafe_code)]

use thiserror::Error;
use thesmos_contracts::ContractError;

#[derive(Debug, Error)]
pub enum AttestError {
    #[error("contract error: {0}")]
    Contract(#[from] ContractError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid Ed25519 public key")]
    InvalidPublicKey,

    #[error("invalid Ed25519 signature for witness '{0}'")]
    InvalidSignature(String),

    #[error("insufficient witness cosignatures at seq {seq}: need 2 distinct valid witnesses, got {found}")]
    InsufficientWitnesses { seq: u64, found: usize },

    #[error("untrusted witness key '{0}'")]
    UntrustedWitness(String),

    #[error("trusted witness keyset (>= 2 distinct pubkeys) required to verify commit boundary at seq {seq}")]
    TrustRootRequired { seq: u64 },

    #[error("ledger chain tampered at seq {seq}: {detail}")]
    LedgerTampered { seq: u64, detail: String },

    #[error("vacuous claim rejected at seq {seq}: items_checked must be >= 1")]
    VacuousClaim { seq: u64 },

    #[error("ATIF replay verification failed: {0}")]
    AtifVerificationFailed(String),
}
