#![forbid(unsafe_code)]

use thiserror::Error;
use thesmos_contracts::ContractError;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    #[error("contract error: {0}")]
    Contract(#[from] ContractError),

    #[error("path rejected: empty or non-absolute")]
    InvalidPath,

    #[error("path rejected: embedded NUL or control byte")]
    InvalidRawByte,

    #[error("path rejected: traversal segment (. or ..) forbidden")]
    TraversalRejected,

    #[error("path rejected: symlink escape marker detected")]
    SymlinkEscapeRejected,

    #[error("hook static slot conflict: {0}")]
    SlotConflict(String),

    #[error("invalid effect for mediation stage {stage}: {effect}")]
    InvalidStageEffect { stage: String, effect: String },

    #[error("monotonicity violation: attempted to weaken decision from {from} to {to}")]
    MonotonicityViolation { from: String, to: String },

    #[error("hook runtime key conflict on '{key}'")]
    KeyConflict { key: String },
}
