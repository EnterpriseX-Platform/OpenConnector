//! Audit events: who did what, with which approved revisions, and how it
//! ended. **Never** row values, filter values, credentials or secret
//! references (spec: "no default payload capture").

use connect_contracts::ErrorCategory;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Read,
    Discover,
    Describe,
    Health,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    /// Refused by authentication or policy. `code` is a `DenyReason` audit code.
    Denied {
        code: String,
    },
    Error {
        category: ErrorCategory,
        code: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Unix seconds (UTC).
    pub timestamp: u64,
    pub operation: Operation,
    pub request_id: String,
    pub trace_id: String,
    /// `None` when authentication itself failed.
    pub tenant: Option<String>,
    pub subject: Option<String>,
    pub connection_id: String,
    pub capability: Option<String>,
    pub grant_id: Option<String>,
    pub grant_revision: Option<u64>,
    pub policy_version: Option<u64>,
    pub outcome: Outcome,
    pub duration_ms: u64,
    /// The same, in microseconds.
    #[serde(default)]
    pub duration_us: u64,
    /// Part of `duration_us` spent inside the connector: opening the source
    /// session, the source calls and closing it. The rest is Connect's own.
    #[serde(default)]
    pub source_us: u64,
    pub rows: u32,
    pub response_bytes: u64,
}
