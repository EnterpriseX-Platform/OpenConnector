//! Connector manifest and capability definitions (spec §4).
//!
//! Manifests are immutable once published. The wire form here is JSON; the
//! spec's YAML excerpt maps field-for-field.

use crate::error::ConnectError;
use crate::filter::FilterOp;
use crate::ids::{CapabilityId, FieldName};
use crate::read::{limits, Direction, Query, ReadRequest, Sort};
use crate::value::FieldType;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const SDK_API_VERSION: &str = "1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    ServiceAccount,
    Oauth2ClientCredentials,
    ApiKey,
}

/// `Read` is the only kind Phase 1 publishes. `Event` and `Invoke` exist so
/// manifests can be parsed and *rejected* explicitly rather than misparsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Read,
    Event,
    Invoke,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    Read,
    Write,
    Destructive,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityDefinition {
    pub id: CapabilityId,
    pub version: String,
    pub kind: OperationKind,
    pub entity: FieldName,
    pub key_fields: Vec<FieldName>,
    pub fields: BTreeMap<FieldName, FieldType>,
    pub filters: Vec<FilterOp>,
    pub max_page_size: u32,
    pub required_scope: String,
    pub risk: Risk,
}

impl CapabilityDefinition {
    /// Static consistency checks, run when a manifest is registered.
    pub fn validate(&self) -> Result<(), ConnectError> {
        let bad = |code: &str, msg: &str| Err(ConnectError::invalid_query(code, msg));
        if self.key_fields.is_empty()
            || !self.key_fields.iter().all(|k| self.fields.contains_key(k))
        {
            return bad(
                "bad_key_fields",
                "key_fields must be non-empty and declared in fields.",
            );
        }
        if self.max_page_size == 0 || self.max_page_size > limits::MAX_PAGE_SIZE {
            return bad("bad_max_page_size", "max_page_size must be 1..=500.");
        }
        if self.required_scope.is_empty() {
            return bad("missing_scope", "required_scope is required.");
        }
        if self
            .filters
            .iter()
            .any(|f| matches!(f, FilterOp::And | FilterOp::Or))
            && self
                .filters
                .iter()
                .all(|f| matches!(f, FilterOp::And | FilterOp::Or))
        {
            return bad("bad_filters", "and/or need at least one leaf operator.");
        }
        Ok(())
    }

    /// Phase 1 publishes read-only capabilities and nothing else.
    pub fn validate_phase1(&self) -> Result<(), ConnectError> {
        self.validate()?;
        if self.kind != OperationKind::Read || self.risk != Risk::Read {
            return Err(ConnectError::unsupported_query(
                "not_read_only",
                "Only read-only capabilities can be published in Phase 1.",
            ));
        }
        Ok(())
    }

    /// Validate a query against what this capability declares: projection,
    /// filter fields and operators, sort fields, value types, page size.
    ///
    /// This checks the *capability's* surface. Whether the caller may use each
    /// field is a separate policy decision; policy must authorize every field
    /// in `select`, `filter` and `sort`.
    pub fn check_query(&self, q: &Query) -> Result<(), ConnectError> {
        q.validate_shape()?;
        let known = |f: &FieldName| self.fields.contains_key(f);
        if let Some(f) = q.select.iter().find(|f| !known(f)) {
            return Err(unknown_field(f));
        }
        if let Some(s) = q.sort.iter().find(|s| !known(&s.field)) {
            return Err(unknown_field(&s.field));
        }
        if q.page_size() > self.max_page_size {
            return Err(ConnectError::invalid_query(
                "limit_exceeds_capability",
                "`limit` exceeds this capability's page size.",
            ));
        }
        if let Some(filter) = &q.filter {
            if let Some(f) = filter.fields().into_iter().find(|f| !known(f)) {
                return Err(unknown_field(f));
            }
            if let Some(op) = filter
                .ops()
                .into_iter()
                .find(|op| !self.filters.contains(op))
            {
                return Err(ConnectError::unsupported_query(
                    "unsupported_filter_op",
                    format!("Filter operator `{op:?}` is not supported by this capability.")
                        .to_lowercase(),
                ));
            }
            for (field, value) in filter.leaves() {
                if !self.fields[field].accepts(value) {
                    return Err(ConnectError::invalid_query(
                        "bad_filter_value",
                        format!("Value for `{field}` does not match its declared type."),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Check a full request, including that it addresses this capability.
    pub fn check_request(&self, r: &ReadRequest) -> Result<(), ConnectError> {
        r.validate()?;
        if r.capability != self.id
            || r.capability_version != self.version
            || r.entity != self.entity
        {
            return Err(ConnectError::invalid_query(
                "capability_mismatch",
                "Request does not match this capability.",
            ));
        }
        self.check_query(&r.query)
    }

    /// Requested sort with the key fields appended as a deterministic
    /// tie-breaker, so pagination is stable.
    pub fn effective_sort(&self, q: &Query) -> Vec<Sort> {
        let mut out = q.sort.clone();
        let present: BTreeSet<_> = out.iter().map(|s| s.field.clone()).collect();
        out.extend(
            self.key_fields
                .iter()
                .filter(|k| !present.contains(*k))
                .map(|k| Sort {
                    field: k.clone(),
                    direction: Direction::Asc,
                }),
        );
        out
    }
}

fn unknown_field(f: &FieldName) -> ConnectError {
    ConnectError::invalid_query("unknown_field", format!("Unknown field `{f}`."))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorManifest {
    pub connector_id: String,
    pub version: String,
    pub sdk_api: String,
    pub authentication: Vec<AuthMode>,
    pub capabilities: Vec<CapabilityDefinition>,
}

impl ConnectorManifest {
    pub fn capability(&self, id: &CapabilityId, version: &str) -> Option<&CapabilityDefinition> {
        self.capabilities
            .iter()
            .find(|c| &c.id == id && c.version == version)
    }

    pub fn validate_phase1(&self) -> Result<(), ConnectError> {
        if self.sdk_api != SDK_API_VERSION {
            return Err(ConnectError::new(
                crate::error::ErrorCategory::Conflict,
                "sdk_api_mismatch",
                "Connector targets an unsupported SDK API version.",
            ));
        }
        if self.authentication.is_empty() || self.capabilities.is_empty() {
            return Err(ConnectError::invalid_query(
                "empty_manifest",
                "Manifest needs authentication modes and capabilities.",
            ));
        }
        let mut seen = BTreeSet::new();
        for c in &self.capabilities {
            c.validate_phase1()?;
            if !seen.insert((c.id.clone(), c.version.clone())) {
                return Err(ConnectError::invalid_query(
                    "duplicate_capability",
                    "Duplicate capability id and version.",
                ));
            }
        }
        Ok(())
    }
}
