#![forbid(unsafe_code)]

use thiserror::Error;
use thesmos_contracts::ContractError;

#[derive(Debug, Error)]
pub enum BudgetError {
    #[error("contract error: {0}")]
    Contract(#[from] ContractError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("pool not found: {0}")]
    PoolNotFound(String),

    #[error("pool already exists: {0}")]
    PoolAlreadyExists(String),

    #[error("pricing unavailable while cost cap active on pool '{0}'")]
    PricingUnavailable(String),

    #[error("budget exhausted on pool '{pool_id}': {detail}")]
    BudgetExhausted { pool_id: String, detail: String },

    #[error("duplicate or already-settled lease rejected (double-spend guard): {0}")]
    DoubleSpendRejected(String),

    #[error("stale lease epoch fenced on lease '{lease_id}': expected {expected}, got {actual}")]
    LeaseFenced {
        lease_id: String,
        expected: u64,
        actual: u64,
    },

    #[error("WAL integrity failure at seq {seq}: {detail}")]
    WalCorrupted { seq: u64, detail: String },

    #[error("human-signed grant required for trust promotion: {0}")]
    PromotionDenied(String),

    #[error("invalid martingale parameter: {0}")]
    InvalidParameter(String),

    #[error(
        "unverified downward settlement rejected on lease '{lease_id}' ({dimension}: actual {actual} < reserved {reserved}); conservative settlement requires actual >= reserved or an authenticated meter proof"
    )]
    UnverifiedDownwardSettlement {
        lease_id: String,
        dimension: &'static str,
        reserved: u64,
        actual: u64,
    },

    #[error("invalid metered settlement proof: {0}")]
    InvalidMeterProof(String),
}
