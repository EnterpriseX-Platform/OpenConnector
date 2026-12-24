//! Discovery, describe and health DTOs. Metadata only, never rows.

use crate::filter::FilterOp;
use crate::ids::{CapabilityId, ConnectionId, FieldName};
use crate::value::FieldType;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverRequest {
    pub connection_id: ConnectionId,
    /// Narrow discovery to these entities; `None` means all approved entities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entities: Option<Vec<FieldName>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityRef {
    pub id: CapabilityId,
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitySummary {
    pub entity: FieldName,
    pub capabilities: Vec<CapabilityRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverResponse {
    pub connection_id: ConnectionId,
    pub entities: Vec<EntitySummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescribeRequest {
    pub connection_id: ConnectionId,
    pub entity: FieldName,
}

/// Allowed schema for one entity, plus a fingerprint used to detect drift.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitySchema {
    pub entity: FieldName,
    pub schema_version: String,
    pub fingerprint: String,
    pub fields: BTreeMap<FieldName, FieldType>,
    pub key_fields: Vec<FieldName>,
    pub supported_filters: Vec<FilterOp>,
}

/// Health is an overlay: it never widens authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    Healthy,
    Degraded,
    Unavailable,
}

/// No secrets and no record values; a diagnostic code only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub state: HealthState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_code: Option<String>,
}
