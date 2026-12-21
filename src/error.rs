use thiserror::Error;

pub type Result<T> = std::result::Result<T, DomiError>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomiError {
    #[error("public key must be a hex-encoded uncompressed P-384 point")]
    InvalidPublicKey,
    #[error("signature is malformed or does not verify")]
    InvalidSignature,
    #[error("DID does not match the public key it is registered with")]
    DidMismatch,
    #[error("DID is already registered")]
    DidTaken,
    #[error("DID is not registered")]
    UnknownDid,
    #[error("chain is invalid at block {0}")]
    InvalidChain(u64),
    #[error("storage error: {0}")]
    Storage(String),
}

impl axum::response::IntoResponse for DomiError {
    fn into_response(self) -> axum::response::Response {
        use axum::http::StatusCode;
        let status = match self {
            DomiError::InvalidPublicKey | DomiError::InvalidSignature | DomiError::DidMismatch => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            DomiError::DidTaken => StatusCode::CONFLICT,
            DomiError::UnknownDid => StatusCode::NOT_FOUND,
            DomiError::InvalidChain(_) | DomiError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, axum::Json(serde_json::json!({ "error": self.to_string() }))).into_response()
    }
}
