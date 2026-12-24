//! Grant, snapshot and principal types.

use connect_contracts::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Verified caller, built from authentication. Scopes are what the caller's
/// token carries; a grant alone is not enough without the matching scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    pub tenant: TenantId,
    pub subject: SubjectId,
    pub scopes: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantState {
    Active,
    /// Kept for audit history; never authorizes anything.
    Revoked,
}

/// Limits a grant may tighten. They are only ever `min`-ed with the
/// capability's and the platform's budgets, never raised.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantQuotas {
    pub max_page_size: u32,
    pub max_response_bytes: usize,
    pub max_deadline_ms: u32,
}

impl Default for GrantQuotas {
    fn default() -> Self {
        Self {
            max_page_size: limits::MAX_PAGE_SIZE,
            max_response_bytes: limits::MAX_RESPONSE_BYTES,
            max_deadline_ms: limits::SOURCE_DEADLINE_MS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub grant_id: String,
    pub revision: u64,
    pub state: GrantState,
    pub tenant: TenantId,
    pub subject: SubjectId,
    pub connection: ConnectionId,
    pub capability: CapabilityId,
    pub capability_version: String,
    /// Must equal the capability's `required_scope`.
    pub scope: String,
    /// Fields the subject may receive.
    pub read_fields: BTreeSet<FieldName>,
    /// Fields the subject may filter or sort by (independent of `read_fields`).
    pub query_fields: BTreeSet<FieldName>,
    /// Mandatory row restriction, ANDed into every query.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_constraint: Option<Filter>,
    #[serde(default)]
    pub quotas: GrantQuotas,
    /// Unix seconds (UTC); the grant authorizes nothing at or after this time.
    pub expires_at: u64,
}

impl Grant {
    /// Consistency check run when a grant is created or published, so a bad
    /// grant is rejected at the admin boundary rather than at request time.
    pub fn validate_against(&self, cap: &CapabilityDefinition) -> Result<(), ConnectError> {
        let bad = |code: &str, msg: &str| Err(ConnectError::invalid_query(code, msg));
        if self.capability != cap.id || self.capability_version != cap.version {
            return bad(
                "grant_capability_mismatch",
                "Grant does not target this capability.",
            );
        }
        if self.scope != cap.required_scope {
            return bad(
                "grant_scope_mismatch",
                "Grant scope must equal the capability's required scope.",
            );
        }
        if self.read_fields.is_empty() {
            return bad(
                "grant_without_fields",
                "A grant must allow at least one readable field.",
            );
        }
        if !self
            .read_fields
            .iter()
            .chain(&self.query_fields)
            .all(|f| cap.fields.contains_key(f))
        {
            return bad(
                "grant_unknown_field",
                "Grant references a field the capability does not declare.",
            );
        }
        let q = &self.quotas;
        if q.max_page_size == 0 || q.max_page_size > cap.max_page_size {
            return bad(
                "grant_bad_page_size",
                "Grant page size must be within the capability's.",
            );
        }
        if q.max_response_bytes == 0 || q.max_response_bytes > limits::MAX_RESPONSE_BYTES {
            return bad(
                "grant_bad_response_size",
                "Grant response size must be within the platform budget.",
            );
        }
        if q.max_deadline_ms == 0 || q.max_deadline_ms > limits::SOURCE_DEADLINE_MS {
            return bad(
                "grant_bad_deadline",
                "Grant deadline must be within the platform budget.",
            );
        }
        if let Some(rc) = &self.row_constraint {
            // Validate the constraint exactly as a query filter would be.
            let probe = Query {
                select: vec![self
                    .read_fields
                    .iter()
                    .next()
                    .cloned()
                    .expect("non-empty checked")],
                filter: Some(rc.clone()),
                sort: vec![],
                limit: None,
                cursor: None,
            };
            cap.check_query(&probe)?;
        }
        Ok(())
    }
}

/// An immutable, versioned view of a tenant's grants. Built by the control
/// plane, replicated to runtimes, and refused once it is older than
/// `max_age_secs` (fail closed on stale policy).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySnapshot {
    tenant: TenantId,
    pub version: u64,
    /// Unix seconds when the control plane issued this snapshot.
    pub issued_at: u64,
    pub max_age_secs: u64,
    grants: Vec<Grant>,
}

/// How far in the future an `issued_at` may be before we distrust it.
pub const CLOCK_SKEW_TOLERANCE_SECS: u64 = 5;

impl PolicySnapshot {
    /// Rejects any grant that belongs to a different tenant.
    pub fn new(
        tenant: TenantId,
        version: u64,
        issued_at: u64,
        max_age_secs: u64,
        grants: Vec<Grant>,
    ) -> Result<Self, ConnectError> {
        if grants.iter().any(|g| g.tenant != tenant) {
            return Err(ConnectError::invalid_query(
                "cross_tenant_grant",
                "Snapshot contains a grant for another tenant.",
            ));
        }
        Ok(Self {
            tenant,
            version,
            issued_at,
            max_age_secs,
            grants,
        })
    }

    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }
    pub fn grants(&self) -> &[Grant] {
        &self.grants
    }

    /// Fresh = issued no later than `now` (plus skew) and not older than the max age.
    pub fn is_fresh(&self, now: u64) -> bool {
        self.issued_at <= now.saturating_add(CLOCK_SKEW_TOLERANCE_SECS)
            && now.saturating_sub(self.issued_at) <= self.max_age_secs
    }
}
