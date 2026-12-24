//! The authorization entry points.

use crate::decision::{Allowed, Decision, Denial, DenyReason, FieldUse};
use crate::model::{Grant, GrantState, PolicySnapshot, Principal};
use connect_contracts::*;
use std::collections::BTreeSet;

/// Everything the engine needs besides the request itself.
pub struct PolicyContext<'a> {
    pub snapshot: &'a PolicySnapshot,
    /// Unix seconds (UTC). Injected so decisions are reproducible.
    pub now: u64,
    pub connection_state: ConnectionState,
}

/// Checks common to every operation: tenant, freshness, connection state.
fn gate(pc: &PolicyContext<'_>, p: &Principal) -> Result<(), Denial> {
    if pc.snapshot.tenant() != &p.tenant {
        return Err(Denial::new(DenyReason::TenantMismatch));
    }
    if !pc.snapshot.is_fresh(pc.now) {
        return Err(Denial::new(DenyReason::PolicyStale));
    }
    if !pc.connection_state.accepts_requests() {
        return Err(Denial::new(DenyReason::ConnectionNotActive));
    }
    Ok(())
}

/// The single live grant for (subject, connection, capability), or why not.
fn live_grant<'a>(
    pc: &'a PolicyContext<'_>,
    p: &Principal,
    connection: &ConnectionId,
    cap: &CapabilityDefinition,
) -> Result<&'a Grant, DenyReason> {
    if !p.scopes.contains(&cap.required_scope) {
        return Err(DenyReason::MissingScope);
    }
    let candidates: Vec<&Grant> = pc
        .snapshot
        .grants()
        .iter()
        .filter(|g| {
            g.state == GrantState::Active
                && g.tenant == p.tenant
                && g.subject == p.subject
                && &g.connection == connection
                && g.capability == cap.id
                && g.capability_version == cap.version
                && g.scope == cap.required_scope
        })
        .collect();
    if candidates.is_empty() {
        return Err(DenyReason::NoGrant);
    }
    let mut live = candidates.into_iter().filter(|g| pc.now < g.expires_at);
    match (live.next(), live.next()) {
        (None, _) => Err(DenyReason::GrantExpired),
        (Some(g), None) => Ok(g),
        (Some(_), Some(_)) => Err(DenyReason::AmbiguousGrants),
    }
}

fn require_fields<'a>(
    fields: impl IntoIterator<Item = &'a FieldName>,
    allowed: &BTreeSet<FieldName>,
    usage: FieldUse,
) -> Result<(), Denial> {
    match fields.into_iter().find(|f| !allowed.contains(*f)) {
        Some(f) => Err(Denial::field(f, usage)),
        None => Ok(()),
    }
}

/// Authorize one read. On success the returned [`Allowed::query`] is what the
/// adapter must execute.
pub fn authorize_read(
    pc: &PolicyContext<'_>,
    principal: &Principal,
    req: &ReadRequest,
    cap: &CapabilityDefinition,
) -> Decision {
    match authorize_read_inner(pc, principal, req, cap) {
        Ok(a) => Decision::Allow(Box::new(a)),
        Err(d) => Decision::Deny(d),
    }
}

fn authorize_read_inner(
    pc: &PolicyContext<'_>,
    principal: &Principal,
    req: &ReadRequest,
    cap: &CapabilityDefinition,
) -> Result<Allowed, Denial> {
    gate(pc, principal)?;

    // Shape only: nothing here depends on which fields exist.
    req.validate()
        .map_err(|e| Denial::with_error(DenyReason::BadRequest, e))?;
    if req.capability != cap.id || req.capability_version != cap.version || req.entity != cap.entity
    {
        return Err(Denial::with_error(
            DenyReason::BadRequest,
            ConnectError::invalid_query(
                "capability_mismatch",
                "Request does not match this capability.",
            ),
        ));
    }

    let grant = live_grant(pc, principal, &req.connection_id, cap).map_err(Denial::new)?;

    // Authorize every field BEFORE validating them against the capability, so
    // a nonexistent field and a hidden one are indistinguishable to the caller.
    let q = &req.query;
    require_fields(&q.select, &grant.read_fields, FieldUse::Select)?;
    if let Some(f) = &q.filter {
        require_fields(f.fields(), &grant.query_fields, FieldUse::Filter)?;
    }
    require_fields(
        q.sort.iter().map(|s| &s.field),
        &grant.query_fields,
        FieldUse::Sort,
    )?;

    // Grants tighten limits; they never raise them.
    let page_size = q
        .page_size()
        .min(grant.quotas.max_page_size)
        .min(cap.max_page_size);
    let deadline_ms = req
        .effective_deadline_ms()
        .min(grant.quotas.max_deadline_ms);

    // Intersection with the row constraint. The caller's filter can only
    // narrow within it: it is ANDed, never OR-ed or replaced.
    let filter = match (&q.filter, &grant.row_constraint) {
        (Some(f), Some(rc)) => Some(Filter::And {
            filters: vec![f.clone(), rc.clone()],
        }),
        (None, Some(rc)) => Some(rc.clone()),
        (f, None) => f.clone(),
    };
    let query = Query {
        filter,
        limit: Some(page_size),
        ..q.clone()
    };

    // Types, operators and structure (including the combined filter's depth).
    cap.check_query(&query)
        .map_err(|e| Denial::with_error(DenyReason::BadRequest, e))?;

    Ok(Allowed {
        query,
        page_size,
        max_response_bytes: grant.quotas.max_response_bytes,
        deadline_ms,
        grant_id: grant.grant_id.clone(),
        grant_revision: grant.revision,
        policy_version: pc.snapshot.version,
        row_constrained: grant.row_constraint.is_some(),
    })
}

/// Capabilities on a connection the caller may use. An ungranted capability
/// is simply absent: no error distinguishes "hidden" from "nonexistent".
pub fn authorize_discover(
    pc: &PolicyContext<'_>,
    principal: &Principal,
    manifest: &ConnectorManifest,
    connection: &ConnectionId,
) -> Result<Vec<CapabilityRef>, Denial> {
    gate(pc, principal)?;
    Ok(manifest
        .capabilities
        .iter()
        .filter(|c| live_grant(pc, principal, connection, c).is_ok())
        .map(|c| CapabilityRef {
            id: c.id.clone(),
            version: c.version.clone(),
        })
        .collect())
}

/// Reduce an entity schema to the fields the caller's grants expose. An
/// entity with no live grant is reported as `NotFound`, identical to one that
/// does not exist.
pub fn authorize_describe(
    pc: &PolicyContext<'_>,
    principal: &Principal,
    manifest: &ConnectorManifest,
    connection: &ConnectionId,
    schema: &EntitySchema,
) -> Result<EntitySchema, Denial> {
    gate(pc, principal)?;
    let mut visible: BTreeSet<&FieldName> = BTreeSet::new();
    let mut filters: BTreeSet<FilterOp> = BTreeSet::new();
    let mut any = false;
    for cap in manifest
        .capabilities
        .iter()
        .filter(|c| c.entity == schema.entity)
    {
        if let Ok(g) = live_grant(pc, principal, connection, cap) {
            any = true;
            visible.extend(g.read_fields.iter().chain(&g.query_fields));
            filters.extend(cap.filters.iter().copied());
        }
    }
    if !any {
        return Err(Denial::with_error(
            DenyReason::NoGrant,
            ConnectError::not_found(),
        ));
    }
    Ok(EntitySchema {
        entity: schema.entity.clone(),
        schema_version: schema.schema_version.clone(),
        // NOTE: the fingerprint covers all fields, so a change to a hidden
        // field still changes it. That signals drift without revealing which field.
        fingerprint: schema.fingerprint.clone(),
        fields: schema
            .fields
            .iter()
            .filter(|(k, _)| visible.contains(k))
            .map(|(k, v)| (k.clone(), *v))
            .collect(),
        key_fields: schema
            .key_fields
            .iter()
            .filter(|k| visible.contains(k))
            .cloned()
            .collect(),
        supported_filters: schema
            .supported_filters
            .iter()
            .filter(|f| filters.contains(f))
            .copied()
            .collect(),
    })
}
