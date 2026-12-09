//! Application error type. Every variant maps to a stable HTTP status + code so
//! the frontend can react programmatically, and no internal detail leaks.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("unauthorized")]
    Unauthorized(&'static str),

    #[error("forbidden: {0}")]
    Forbidden(&'static str),

    #[error("not found: {0}")]
    NotFound(&'static str),

    #[error("payload too large")]
    PayloadTooLarge,

    #[error("rate limited")]
    RateLimited,

    #[error("conflict: {0}")]
    Conflict(&'static str),

    /// Graph / payload validation failure -> 422 with structured detail.
    #[error("validation failed")]
    Validation(Vec<ValidationIssue>),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("upstream unavailable")]
    Upstream,

    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

#[derive(Debug, Clone, Serialize)]
pub struct ValidationIssue {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
}

impl ValidationIssue {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            node_id: None,
        }
    }

    pub fn at(code: &str, message: impl Into<String>, node_id: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            node_id: Some(node_id.into()),
        }
    }
}

#[derive(Serialize)]
struct ErrorBody {
    error: ErrorDetail,
}

#[derive(Serialize)]
struct ErrorDetail {
    code: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    issues: Vec<ValidationIssue>,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code, message, issues) = match &self {
            AppError::Unauthorized(m) => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                m.to_string(),
                vec![],
            ),
            AppError::Forbidden(m) => (StatusCode::FORBIDDEN, "forbidden", m.to_string(), vec![]),
            AppError::NotFound(m) => (StatusCode::NOT_FOUND, "not_found", m.to_string(), vec![]),
            AppError::PayloadTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "request body exceeds the configured limit".into(),
                vec![],
            ),
            AppError::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "per-tenant rate limit exceeded".into(),
                vec![],
            ),
            AppError::Conflict(m) => (StatusCode::CONFLICT, "conflict", m.to_string(), vec![]),
            AppError::Validation(v) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_failed",
                "workflow or payload failed validation".into(),
                v.clone(),
            ),
            AppError::BadRequest(m) => (StatusCode::BAD_REQUEST, "bad_request", m.clone(), vec![]),
            AppError::Upstream => (
                StatusCode::BAD_GATEWAY,
                "upstream_unavailable",
                "an upstream dependency is unavailable".into(),
                vec![],
            ),
            AppError::Internal(e) => {
                // Log full detail server-side; return an opaque message.
                tracing::error!(error = %e, "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal server error".into(),
                    vec![],
                )
            }
        };

        let body = ErrorBody {
            error: ErrorDetail {
                code,
                message,
                issues,
            },
        };
        (status, Json(body)).into_response()
    }
}

pub type AppResult<T> = Result<T, AppError>;
