use thiserror::Error;

#[derive(Debug, Error)]
pub enum E84nError {
    #[error("capability not found: {0}")]
    CapabilityNotFound(String),
    #[error("operation not found: {capability} index {index}")]
    OperationNotFound { capability: String, index: usize },
    #[error("input validation: {0}")]
    InputValidation(String),
    #[error("provider missing: {0}")]
    ProviderMissing(String),
    #[error("wordlist missing: {0}")]
    WordlistMissing(String),
    #[error("placeholder unresolved: {0}")]
    PlaceholderUnresolved(String),
    #[error("execution failed: {0}")]
    ExecutionFailed(String),
    #[error("timeout")]
    Timeout,
    #[error("internal: {0}")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, E84nError>;
