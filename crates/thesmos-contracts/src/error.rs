#![forbid(unsafe_code)]

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ContractError {
    #[error("unsupported schema_version: expected {expected}, got {actual}")]
    UnsupportedSchemaVersion { expected: String, actual: String },

    #[error("unsupported ATIF version: expected {expected}, got {actual}")]
    UnsupportedAtifVersion { expected: String, actual: String },

    #[error("invalid JSON payload: {0}")]
    InvalidJson(String),

    #[error("invalid canonical field: {0}")]
    InvalidField(String),

    #[error("monotonic scope widening rejected: {0}")]
    ScopeWideningRejected(String),

    #[error("sensitivity downgrade denied: input {input} cannot distill to output {output}")]
    SensitivityDowngradeDenied { input: String, output: String },

    #[error("logbook index cap exceeded: {actual} bytes > {limit} bytes")]
    LogbookIndexCapExceeded { actual: usize, limit: usize },
}
