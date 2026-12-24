//! `POST /v1/read` request and response envelopes (spec §6).
//!
//! The request carries **no tenant or subject**: both come from the
//! authenticated identity. `deny_unknown_fields` makes a body that tries to
//! supply one fail to parse.

use crate::error::ConnectError;
use crate::filter::Filter;
use crate::ids::{CapabilityId, ConnectionId, FieldName, RequestId};
use crate::value::{is_utc_timestamp, Cell};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Default pilot budgets (spec §6). Grants may tighten, never loosen.
pub mod limits {
    pub const DEFAULT_PAGE_SIZE: u32 = 100;
    pub const MAX_PAGE_SIZE: u32 = 500;
    pub const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
    /// Interactive source request deadline.
    pub const SOURCE_DEADLINE_MS: u32 = 2_000;
    /// The ontology's overall budget.
    pub const OVERALL_DEADLINE_MS: u32 = 5_000;
    pub const MAX_SELECT_FIELDS: usize = 64;
    pub const MAX_SORT_FIELDS: usize = 4;
}

/// Opaque, time-limited pagination token. Contents are produced and verified
/// by the runtime; clients must not parse it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Cursor(String);

impl Cursor {
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Asc,
    Desc,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sort {
    pub field: FieldName,
    pub direction: Direction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub select: Vec<FieldName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<Filter>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sort: Vec<Sort>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Cursor>,
}

impl Query {
    pub fn page_size(&self) -> u32 {
        self.limit.unwrap_or(limits::DEFAULT_PAGE_SIZE)
    }

    /// Checks that need no capability metadata.
    pub fn validate_shape(&self) -> Result<(), ConnectError> {
        if self.select.is_empty() {
            return Err(ConnectError::invalid_query(
                "empty_select",
                "`select` must list at least one field.",
            ));
        }
        if self.select.len() > limits::MAX_SELECT_FIELDS {
            return Err(ConnectError::invalid_query(
                "select_too_large",
                "Too many fields selected.",
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        if !self.select.iter().all(|f| seen.insert(f)) {
            return Err(ConnectError::invalid_query(
                "duplicate_field",
                "`select` contains a duplicate field.",
            ));
        }
        if self.sort.len() > limits::MAX_SORT_FIELDS {
            return Err(ConnectError::invalid_query(
                "sort_too_large",
                "Too many sort fields.",
            ));
        }
        if let Some(l) = self.limit {
            if l == 0 || l > limits::MAX_PAGE_SIZE {
                return Err(ConnectError::invalid_query(
                    "bad_limit",
                    "`limit` must be between 1 and 500.",
                ));
            }
        }
        if let Some(f) = &self.filter {
            f.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadRequest {
    pub connection_id: ConnectionId,
    pub capability: CapabilityId,
    pub capability_version: String,
    pub entity: FieldName,
    pub query: Query,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u32>,
    /// Partial results are returned only when the caller explicitly allows it.
    #[serde(default)]
    pub allow_partial: bool,
}

impl ReadRequest {
    pub fn validate(&self) -> Result<(), ConnectError> {
        if self.capability_version.is_empty() || self.capability_version.len() > 16 {
            return Err(ConnectError::invalid_query(
                "bad_capability_version",
                "Invalid capability version.",
            ));
        }
        if self.deadline_ms == Some(0) {
            return Err(ConnectError::invalid_query(
                "bad_deadline",
                "`deadline_ms` must be positive.",
            ));
        }
        self.query.validate_shape()
    }

    /// The caller may shorten the source deadline but never extend it past
    /// the interactive budget.
    pub fn effective_deadline_ms(&self) -> u32 {
        self.deadline_ms
            .unwrap_or(limits::SOURCE_DEADLINE_MS)
            .min(limits::SOURCE_DEADLINE_MS)
    }
}

/// Where a row came from, scoped to the connection and subject's authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    pub entity: FieldName,
    /// Source key, or an opaque authorized record reference when the raw key
    /// must not be exposed.
    pub key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub values: BTreeMap<FieldName, Cell>,
    pub source_ref: SourceRef,
    /// When the source was read (not when the record last changed).
    pub observed_at: String,
}

impl Row {
    pub fn observed_at_is_valid(&self) -> bool {
        is_utc_timestamp(&self.observed_at)
    }
}

/// Safe machine-readable warning, e.g. `partial_result`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadResponse {
    pub request_id: RequestId,
    pub connection_id: ConnectionId,
    pub capability_version: String,
    pub schema_version: String,
    pub rows: Vec<Row>,
    /// `false` only for explicitly requested, authorized partial results.
    pub complete: bool,
    /// Always serialized (as `null` on the last page).
    pub next_cursor: Option<Cursor>,
    pub warnings: Vec<Warning>,
}
