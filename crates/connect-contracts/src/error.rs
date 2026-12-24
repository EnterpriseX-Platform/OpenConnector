//! Typed error model (spec §6). A source error is never an empty result.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Upper bound on any `Retry-After` we hand back to a caller.
pub const MAX_RETRY_AFTER_MS: u32 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    InvalidQuery,
    UnsupportedQuery,
    Unauthenticated,
    Denied,
    NotFound,
    Conflict,
    SchemaChanged,
    BudgetExceeded,
    RateLimited,
    SourceUnavailable,
    DeadlineExceeded,
    /// Work was cancelled (caller gone, or grant revoked mid-flight).
    Cancelled,
    /// Phase 3 only: outcome of a governed action is ambiguous.
    ExecutionUnknown,
    Internal,
}

impl ErrorCategory {
    pub fn http_status(self) -> u16 {
        match self {
            Self::InvalidQuery => 400,
            Self::UnsupportedQuery => 422,
            Self::Unauthenticated => 401,
            Self::Denied => 403,
            Self::NotFound => 404,
            Self::Conflict | Self::SchemaChanged | Self::ExecutionUnknown => 409,
            Self::BudgetExceeded | Self::RateLimited => 429,
            Self::SourceUnavailable => 503,
            Self::DeadlineExceeded => 504,
            Self::Cancelled => 499,
            Self::Internal => 500,
        }
    }

    /// May a caller retry a *read* unchanged? Always only within the original
    /// time budget, with backoff and jitter. `ExecutionUnknown` must be
    /// reconciled through invocation status, never retried blindly.
    pub fn retryable(self) -> bool {
        matches!(
            self,
            Self::RateLimited | Self::SourceUnavailable | Self::DeadlineExceeded
        )
    }
}

/// Safe, machine-readable error. `message` must never contain secrets,
/// record values, upstream stack traces or restricted-existence hints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectError {
    pub category: ErrorCategory,
    /// Stable machine code within the category, e.g. `unknown_field`.
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u32>,
}

impl ConnectError {
    pub fn new(category: ErrorCategory, code: &str, message: impl Into<String>) -> Self {
        Self {
            category,
            code: code.into(),
            message: message.into(),
            retry_after_ms: None,
        }
    }
    pub fn invalid_query(code: &str, message: impl Into<String>) -> Self {
        Self::new(ErrorCategory::InvalidQuery, code, message)
    }
    pub fn unsupported_query(code: &str, message: impl Into<String>) -> Self {
        Self::new(ErrorCategory::UnsupportedQuery, code, message)
    }
    pub fn denied() -> Self {
        Self::new(
            ErrorCategory::Denied,
            "denied",
            "Request is not authorized.",
        )
    }
    /// Identical for "does not exist" and "exists but not visible to you".
    pub fn not_found() -> Self {
        Self::new(ErrorCategory::NotFound, "not_found", "Resource not found.")
    }
    pub fn source_unavailable() -> Self {
        Self::new(
            ErrorCategory::SourceUnavailable,
            "source_unavailable",
            "The data source is unavailable.",
        )
    }
    pub fn deadline_exceeded() -> Self {
        Self::new(
            ErrorCategory::DeadlineExceeded,
            "deadline_exceeded",
            "The request deadline was exceeded.",
        )
    }
    pub fn rate_limited(retry_after_ms: u32) -> Self {
        let mut e = Self::new(
            ErrorCategory::RateLimited,
            "rate_limited",
            "Rate limit reached.",
        );
        e.retry_after_ms = Some(retry_after_ms.min(MAX_RETRY_AFTER_MS));
        e
    }
    pub fn cancelled() -> Self {
        Self::new(
            ErrorCategory::Cancelled,
            "cancelled",
            "The request was cancelled.",
        )
    }
    pub fn internal() -> Self {
        Self::new(ErrorCategory::Internal, "internal", "Internal error.")
    }
    pub fn http_status(&self) -> u16 {
        self.category.http_status()
    }
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}/{}: {}", self.category, self.code, self.message)
    }
}
impl std::error::Error for ConnectError {}

/// HTTP error envelope: `{"error": {...}, "request_id": "..."}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub error: ConnectError,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_mapping_matches_spec() {
        assert_eq!(ErrorCategory::InvalidQuery.http_status(), 400);
        assert_eq!(ErrorCategory::Unauthenticated.http_status(), 401);
        assert_eq!(ErrorCategory::Denied.http_status(), 403);
        assert_eq!(ErrorCategory::NotFound.http_status(), 404);
        assert_eq!(ErrorCategory::SchemaChanged.http_status(), 409);
        assert_eq!(ErrorCategory::RateLimited.http_status(), 429);
        assert_eq!(ErrorCategory::SourceUnavailable.http_status(), 503);
        assert_eq!(ErrorCategory::DeadlineExceeded.http_status(), 504);
    }

    #[test]
    fn retry_after_is_bounded() {
        assert_eq!(
            ConnectError::rate_limited(u32::MAX).retry_after_ms,
            Some(MAX_RETRY_AFTER_MS)
        );
    }

    #[test]
    fn execution_unknown_is_never_retryable() {
        assert!(!ErrorCategory::ExecutionUnknown.retryable());
        assert!(!ErrorCategory::Denied.retryable());
        assert!(ErrorCategory::SourceUnavailable.retryable());
    }
}
