//! Decisions. Callers get a uniform error; operators get the precise reason
//! through [`DenyReason`], which carries field *names* but never values.

use connect_contracts::{ConnectError, ErrorCategory, FieldName, Query};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldUse {
    Select,
    Filter,
    Sort,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DenyReason {
    TenantMismatch,
    PolicyStale,
    ConnectionNotActive,
    MissingScope,
    NoGrant,
    GrantExpired,
    /// More than one active grant matches; the registry must keep these unique.
    AmbiguousGrants,
    FieldNotPermitted {
        field: String,
        usage: FieldUse,
    },
    /// The request is malformed independent of authorization.
    BadRequest,
}

impl DenyReason {
    /// Stable code for audit and metrics. Safe to log: no values.
    pub fn audit_code(&self) -> &'static str {
        match self {
            Self::TenantMismatch => "tenant_mismatch",
            Self::PolicyStale => "policy_stale",
            Self::ConnectionNotActive => "connection_not_active",
            Self::MissingScope => "missing_scope",
            Self::NoGrant => "no_grant",
            Self::GrantExpired => "grant_expired",
            Self::AmbiguousGrants => "ambiguous_grants",
            Self::FieldNotPermitted { .. } => "field_not_permitted",
            Self::BadRequest => "bad_request",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Denial {
    pub reason: DenyReason,
    /// Already shaped for the caller: uniform for every authorization reason.
    pub error: ConnectError,
}

impl Denial {
    pub(crate) fn new(reason: DenyReason) -> Self {
        let error = match reason {
            // A stale snapshot is an operational condition; say so, since the
            // caller can do nothing about it and it discloses nothing.
            DenyReason::PolicyStale => ConnectError::new(
                ErrorCategory::Denied,
                "policy_stale",
                "Authorization policy is not current; request refused.",
            ),
            _ => ConnectError::denied(),
        };
        Self { reason, error }
    }
    pub(crate) fn with_error(reason: DenyReason, error: ConnectError) -> Self {
        Self { reason, error }
    }
    pub(crate) fn field(field: &FieldName, usage: FieldUse) -> Self {
        Self::new(DenyReason::FieldNotPermitted {
            field: field.to_string(),
            usage,
        })
    }
}

/// An authorized read, rewritten to what the adapter may actually execute.
#[derive(Clone, Debug, PartialEq)]
pub struct Allowed {
    /// The caller's query with the grant's row constraint ANDed in and the
    /// page size clamped. This, not the original, goes to the adapter.
    pub query: Query,
    pub page_size: u32,
    pub max_response_bytes: usize,
    pub deadline_ms: u32,
    pub grant_id: String,
    pub grant_revision: u64,
    pub policy_version: u64,
    pub row_constrained: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Decision {
    Allow(Box<Allowed>),
    Deny(Denial),
}

impl Decision {
    pub fn into_result(self) -> Result<Allowed, Denial> {
        match self {
            Decision::Allow(a) => Ok(*a),
            Decision::Deny(d) => Err(d),
        }
    }
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow(_))
    }
}
