use connect_adapter_mock::MockErp;
use connect_contracts::*;
use connect_policy::*;
use connect_sdk::*;
use serde_json::{json, Value};
use std::collections::BTreeSet;

const NOW: u64 = 1_800_000_000;

type Mutation = Box<dyn Fn(&mut Grant)>;

fn fnames(v: &[&str]) -> BTreeSet<FieldName> {
    v.iter().map(|s| FieldName::new(*s).unwrap()).collect()
}

fn manifest() -> ConnectorManifest {
    MockErp::new().manifest().clone()
}
fn cap() -> CapabilityDefinition {
    manifest().capabilities[0].clone()
}

fn principal() -> Principal {
    Principal {
        tenant: TenantId::new("avalant").unwrap(),
        subject: SubjectId::new("user-1").unwrap(),
        scopes: ["finance.invoice.read".to_string()].into(),
    }
}

fn grant() -> Grant {
    Grant {
        grant_id: "gr-1".into(),
        revision: 3,
        state: GrantState::Active,
        tenant: TenantId::new("avalant").unwrap(),
        subject: SubjectId::new("user-1").unwrap(),
        connection: ConnectionId::new("erp-finance").unwrap(),
        capability: CapabilityId::new("invoices.read").unwrap(),
        capability_version: "1".into(),
        scope: "finance.invoice.read".into(),
        read_fields: fnames(&["invoice_id", "amount", "currency", "payment_status"]),
        query_fields: fnames(&["invoice_id", "payment_status", "currency", "amount"]),
        row_constraint: None,
        quotas: GrantQuotas::default(),
        expires_at: NOW + 3_600,
    }
}

fn snapshot(grants: Vec<Grant>) -> PolicySnapshot {
    PolicySnapshot::new(TenantId::new("avalant").unwrap(), 42, NOW - 10, 60, grants).unwrap()
}

fn req(query: Value) -> ReadRequest {
    serde_json::from_value(json!({
        "connection_id": "erp-finance", "capability": "invoices.read",
        "capability_version": "1", "entity": "Invoice", "query": query
    }))
    .unwrap()
}

fn decide(snap: &PolicySnapshot, p: &Principal, r: &ReadRequest) -> Decision {
    let pc = PolicyContext {
        snapshot: snap,
        now: NOW,
        connection_state: ConnectionState::Active,
    };
    authorize_read(&pc, p, r, &cap())
}

fn deny_reason(d: Decision) -> DenyReason {
    d.into_result().unwrap_err().reason
}

fn simple() -> ReadRequest {
    req(json!({"select": ["invoice_id", "amount"], "limit": 25}))
}

// ---- happy path -----------------------------------------------------------

#[test]
fn spec_request_is_allowed_and_passes_through_unchanged() {
    let r = req(json!({
        "select": ["invoice_id", "amount", "currency"],
        "filter": {"field": "payment_status", "op": "eq", "value": "open"},
        "sort": [{"field": "invoice_id", "direction": "asc"}], "limit": 25
    }));
    let a = decide(&snapshot(vec![grant()]), &principal(), &r)
        .into_result()
        .unwrap();
    assert_eq!(a.query.filter, r.query.filter);
    assert_eq!(a.query.select, r.query.select);
    assert_eq!((a.page_size, a.deadline_ms), (25, 2_000));
    assert_eq!(
        (a.grant_id.as_str(), a.grant_revision, a.policy_version),
        ("gr-1", 3, 42)
    );
    assert!(!a.row_constrained);
}

// ---- tenant, freshness, connection state ----------------------------------

#[test]
fn other_tenant_is_denied() {
    let mut p = principal();
    p.tenant = TenantId::new("demo-bank-th").unwrap();
    assert_eq!(
        deny_reason(decide(&snapshot(vec![grant()]), &p, &simple())),
        DenyReason::TenantMismatch
    );
}

#[test]
fn snapshot_rejects_cross_tenant_grants() {
    let mut g = grant();
    g.tenant = TenantId::new("demo-bank-th").unwrap();
    let e =
        PolicySnapshot::new(TenantId::new("avalant").unwrap(), 1, NOW, 60, vec![g]).unwrap_err();
    assert_eq!(e.code, "cross_tenant_grant");
}

#[test]
fn stale_or_future_snapshot_fails_closed() {
    let g = vec![grant()];
    // exactly at max age is still fresh; one second past is not
    let at = |issued: u64| {
        PolicySnapshot::new(TenantId::new("avalant").unwrap(), 1, issued, 60, g.clone()).unwrap()
    };
    assert!(decide(&at(NOW - 60), &principal(), &simple()).is_allow());
    let d = decide(&at(NOW - 61), &principal(), &simple())
        .into_result()
        .unwrap_err();
    assert_eq!(d.reason, DenyReason::PolicyStale);
    assert_eq!(d.error.code, "policy_stale");
    assert_eq!(d.error.category, ErrorCategory::Denied);
    // issued in the future beyond skew tolerance: distrusted
    assert_eq!(
        deny_reason(decide(&at(NOW + 6), &principal(), &simple())),
        DenyReason::PolicyStale
    );
    assert!(decide(&at(NOW + 5), &principal(), &simple()).is_allow());
}

#[test]
fn only_active_connections_serve() {
    let snap = snapshot(vec![grant()]);
    for st in [
        ConnectionState::Draft,
        ConnectionState::Validating,
        ConnectionState::RestrictedTest,
        ConnectionState::Suspended,
        ConnectionState::Revoked,
        ConnectionState::Retired,
    ] {
        let pc = PolicyContext {
            snapshot: &snap,
            now: NOW,
            connection_state: st,
        };
        let d = authorize_read(&pc, &principal(), &simple(), &cap());
        assert_eq!(deny_reason(d), DenyReason::ConnectionNotActive, "{st:?}");
    }
}

// ---- scope and grant lookup ----------------------------------------------

#[test]
fn token_scope_and_grant_are_both_required() {
    let mut p = principal();
    p.scopes.clear();
    assert_eq!(
        deny_reason(decide(&snapshot(vec![grant()]), &p, &simple())),
        DenyReason::MissingScope
    );
    assert_eq!(
        deny_reason(decide(&snapshot(vec![]), &principal(), &simple())),
        DenyReason::NoGrant
    );
}

#[test]
fn grant_must_match_subject_connection_capability_version_and_state() {
    let p = principal();
    let cases: Vec<(&str, Mutation)> = vec![
        (
            "subject",
            Box::new(|g| g.subject = SubjectId::new("someone-else").unwrap()),
        ),
        (
            "connection",
            Box::new(|g| g.connection = ConnectionId::new("other").unwrap()),
        ),
        (
            "capability",
            Box::new(|g| g.capability = CapabilityId::new("payments.read").unwrap()),
        ),
        ("version", Box::new(|g| g.capability_version = "2".into())),
        ("revoked", Box::new(|g| g.state = GrantState::Revoked)),
        ("scope", Box::new(|g| g.scope = "finance.other".into())),
    ];
    for (name, mutate) in cases {
        let mut g = grant();
        mutate(&mut g);
        assert_eq!(
            deny_reason(decide(&snapshot(vec![g]), &p, &simple())),
            DenyReason::NoGrant,
            "{name}"
        );
    }
}

#[test]
fn expiry_is_exclusive() {
    let mut g = grant();
    g.expires_at = NOW;
    assert_eq!(
        deny_reason(decide(&snapshot(vec![g.clone()]), &principal(), &simple())),
        DenyReason::GrantExpired
    );
    g.expires_at = NOW + 1;
    assert!(decide(&snapshot(vec![g]), &principal(), &simple()).is_allow());
}

#[test]
fn ambiguous_grants_fail_closed_but_revoked_or_expired_duplicates_do_not_count() {
    let mut g2 = grant();
    g2.grant_id = "gr-2".into();
    assert_eq!(
        deny_reason(decide(
            &snapshot(vec![grant(), g2.clone()]),
            &principal(),
            &simple()
        )),
        DenyReason::AmbiguousGrants
    );

    g2.state = GrantState::Revoked;
    assert!(decide(
        &snapshot(vec![grant(), g2.clone()]),
        &principal(),
        &simple()
    )
    .is_allow());
    g2.state = GrantState::Active;
    g2.expires_at = NOW - 1;
    assert!(decide(&snapshot(vec![grant(), g2]), &principal(), &simple()).is_allow());
}

// ---- field-level authorization --------------------------------------------

#[test]
fn select_filter_and_sort_are_each_authorized() {
    let mut g = grant();
    g.read_fields = fnames(&["invoice_id", "amount"]);
    g.query_fields = fnames(&["invoice_id"]);
    let snap = snapshot(vec![g]);
    let p = principal();

    let r = req(json!({"select": ["invoice_id", "currency"]}));
    assert_eq!(
        deny_reason(decide(&snap, &p, &r)),
        DenyReason::FieldNotPermitted {
            field: "currency".into(),
            usage: FieldUse::Select
        }
    );

    // filtering on a hidden field is denied even though it is not returned
    let r = req(
        json!({"select": ["invoice_id"], "filter": {"field": "payment_status", "op": "eq", "value": "open"}}),
    );
    assert_eq!(
        deny_reason(decide(&snap, &p, &r)),
        DenyReason::FieldNotPermitted {
            field: "payment_status".into(),
            usage: FieldUse::Filter
        }
    );

    // a readable field is not automatically filterable
    let r = req(
        json!({"select": ["invoice_id"], "filter": {"field": "amount", "op": "range", "gte": "1"}}),
    );
    assert!(matches!(
        deny_reason(decide(&snap, &p, &r)),
        DenyReason::FieldNotPermitted {
            usage: FieldUse::Filter,
            ..
        }
    ));

    // nested filter fields are found too
    let r = req(
        json!({"select": ["invoice_id"], "filter": {"op": "and", "filters": [
        {"field": "invoice_id", "op": "eq", "value": "INV-DEMO-001"},
        {"op": "or", "filters": [{"field": "currency", "op": "eq", "value": "THB"}]}]}}),
    );
    assert!(matches!(
        deny_reason(decide(&snap, &p, &r)),
        DenyReason::FieldNotPermitted {
            usage: FieldUse::Filter,
            ..
        }
    ));

    let r =
        req(json!({"select": ["invoice_id"], "sort": [{"field": "amount", "direction": "desc"}]}));
    assert!(matches!(
        deny_reason(decide(&snap, &p, &r)),
        DenyReason::FieldNotPermitted {
            usage: FieldUse::Sort,
            ..
        }
    ));
}

#[test]
fn queryable_but_not_readable_field_can_filter() {
    let mut g = grant();
    g.read_fields = fnames(&["invoice_id"]);
    g.query_fields = fnames(&["invoice_id", "payment_status"]);
    let r = req(
        json!({"select": ["invoice_id"], "filter": {"field": "payment_status", "op": "eq", "value": "open"}}),
    );
    assert!(decide(&snapshot(vec![g]), &principal(), &r).is_allow());
}

#[test]
fn hidden_and_nonexistent_fields_are_indistinguishable_to_the_caller() {
    let mut g = grant();
    g.read_fields = fnames(&["invoice_id"]);
    g.query_fields = fnames(&["invoice_id"]);
    let snap = snapshot(vec![g]);
    let hidden = decide(&snap, &principal(), &req(json!({"select": ["amount"]})))
        .into_result()
        .unwrap_err();
    let ghost = decide(
        &snap,
        &principal(),
        &req(json!({"select": ["no_such_column"]})),
    )
    .into_result()
    .unwrap_err();
    assert_eq!(hidden.error, ghost.error);
    assert_eq!(hidden.error.category, ErrorCategory::Denied);
    let hidden = decide(&snap, &principal(), &req(json!({"select": ["invoice_id"], "filter": {"field": "amount", "op": "eq", "value": "1"}}))).into_result().unwrap_err();
    let ghost = decide(
        &snap,
        &principal(),
        &req(
            json!({"select": ["invoice_id"], "filter": {"field": "zzz", "op": "eq", "value": "1"}}),
        ),
    )
    .into_result()
    .unwrap_err();
    assert_eq!(hidden.error, ghost.error);
}

#[test]
fn every_authorization_denial_looks_the_same_to_the_caller() {
    let p = principal();
    let uniform = ConnectError::denied();
    let mut other = principal();
    other.tenant = TenantId::new("x").unwrap();
    let mut noscope = principal();
    noscope.scopes.clear();
    let mut expired = grant();
    expired.expires_at = NOW;
    let mut dup = grant();
    dup.grant_id = "gr-2".into();
    for d in [
        decide(&snapshot(vec![grant()]), &other, &simple()),
        decide(&snapshot(vec![grant()]), &noscope, &simple()),
        decide(&snapshot(vec![]), &p, &simple()),
        decide(&snapshot(vec![expired]), &p, &simple()),
        decide(&snapshot(vec![grant(), dup]), &p, &simple()),
        decide(
            &snapshot(vec![grant()]),
            &p,
            &req(json!({"select": ["ghost"]})),
        ),
    ] {
        assert_eq!(d.into_result().unwrap_err().error, uniform);
    }
}

// ---- limits ---------------------------------------------------------------

#[test]
fn grants_tighten_limits_and_never_raise_them() {
    let mut g = grant();
    g.quotas = GrantQuotas {
        max_page_size: 10,
        max_response_bytes: 4096,
        max_deadline_ms: 500,
    };
    let a = decide(
        &snapshot(vec![g]),
        &principal(),
        &req(json!({"select": ["invoice_id"], "limit": 200})),
    )
    .into_result()
    .unwrap();
    assert_eq!(
        (
            a.page_size,
            a.query.limit,
            a.max_response_bytes,
            a.deadline_ms
        ),
        (10, Some(10), 4096, 500)
    );

    // a caller-shortened deadline still wins when it is tighter
    let mut r = simple();
    r.deadline_ms = Some(100);
    let a = decide(&snapshot(vec![grant()]), &principal(), &r)
        .into_result()
        .unwrap();
    assert_eq!(a.deadline_ms, 100);

    // no limit given: default page size, clamped by the grant
    let mut g = grant();
    g.quotas.max_page_size = 20;
    let a = decide(
        &snapshot(vec![g]),
        &principal(),
        &req(json!({"select": ["invoice_id"]})),
    )
    .into_result()
    .unwrap();
    assert_eq!(a.page_size, 20);
}

// ---- row constraint -------------------------------------------------------

fn thb_only() -> Filter {
    serde_json::from_value(json!({"field": "currency", "op": "eq", "value": "THB"})).unwrap()
}

#[test]
fn row_constraint_is_anded_with_the_callers_filter() {
    let mut g = grant();
    g.row_constraint = Some(thb_only());
    g.query_fields = fnames(&["payment_status"]); // currency NOT queryable by the caller
    let snap = snapshot(vec![g]);

    // no caller filter: the constraint alone
    let a = decide(&snap, &principal(), &req(json!({"select": ["invoice_id"]})))
        .into_result()
        .unwrap();
    assert_eq!(a.query.filter, Some(thb_only()));
    assert!(a.row_constrained);

    // caller filter: AND, with the caller's side first. An `or` cannot escape it.
    let caller: Filter = serde_json::from_value(json!({"op": "or", "filters": [
        {"field": "payment_status", "op": "eq", "value": "open"},
        {"field": "payment_status", "op": "eq", "value": "paid"}]}))
    .unwrap();
    let r = req(json!({"select": ["invoice_id"], "filter": caller}));
    let a = decide(&snap, &principal(), &r).into_result().unwrap();
    assert_eq!(
        a.query.filter,
        Some(Filter::And {
            filters: vec![caller, thb_only()]
        })
    );
}

#[test]
fn caller_cannot_reference_the_constrained_field_unless_granted() {
    let mut g = grant();
    g.row_constraint = Some(thb_only());
    g.query_fields = fnames(&["payment_status"]);
    let r = req(
        json!({"select": ["invoice_id"], "filter": {"field": "currency", "op": "eq", "value": "USD"}}),
    );
    assert!(matches!(
        deny_reason(decide(&snapshot(vec![g]), &principal(), &r)),
        DenyReason::FieldNotPermitted {
            usage: FieldUse::Filter,
            ..
        }
    ));
}

#[test]
fn combined_filter_that_is_too_deep_is_rejected_not_truncated() {
    let mut g = grant();
    g.row_constraint = Some(thb_only());
    let mut f: Filter =
        serde_json::from_value(json!({"field": "currency", "op": "eq", "value": "THB"})).unwrap();
    for _ in 0..7 {
        f = Filter::And { filters: vec![f] }; // depth 8: valid alone, 9 once the constraint wraps it
    }
    let r = req(json!({"select": ["invoice_id"], "filter": f}));
    let d = decide(&snapshot(vec![g]), &principal(), &r)
        .into_result()
        .unwrap_err();
    assert_eq!(d.error.code, "filter_too_deep");
}

// ---- type / operator checks still apply after authorization ---------------

#[test]
fn authorized_but_ill_typed_queries_get_specific_errors() {
    let snap = snapshot(vec![grant()]);
    let r = req(
        json!({"select": ["invoice_id"], "filter": {"field": "amount", "op": "eq", "value": "1e3"}}),
    );
    let d = decide(&snap, &principal(), &r).into_result().unwrap_err();
    assert_eq!(
        (d.reason, d.error.code.as_str()),
        (DenyReason::BadRequest, "bad_filter_value")
    );
    let mut bad = simple();
    bad.capability_version = "9".into();
    assert_eq!(
        deny_reason(decide(&snap, &principal(), &bad)),
        DenyReason::BadRequest
    );
}

// ---- grant validation at the admin boundary -------------------------------

#[test]
fn grants_are_validated_against_the_capability() {
    let c = cap();
    grant().validate_against(&c).unwrap();
    let mut with_rc = grant();
    with_rc.row_constraint = Some(thb_only());
    with_rc.validate_against(&c).unwrap();

    let cases: Vec<(&str, Mutation)> = vec![
        ("grant_scope_mismatch", Box::new(|g| g.scope = "x".into())),
        (
            "grant_capability_mismatch",
            Box::new(|g| g.capability_version = "2".into()),
        ),
        ("grant_without_fields", Box::new(|g| g.read_fields.clear())),
        (
            "grant_unknown_field",
            Box::new(|g| {
                g.query_fields.insert(FieldName::new("ghost").unwrap());
            }),
        ),
        (
            "grant_bad_page_size",
            Box::new(|g| g.quotas.max_page_size = 501),
        ),
        (
            "grant_bad_page_size",
            Box::new(|g| g.quotas.max_page_size = 0),
        ),
        (
            "grant_bad_response_size",
            Box::new(|g| g.quotas.max_response_bytes = usize::MAX),
        ),
        (
            "grant_bad_deadline",
            Box::new(|g| g.quotas.max_deadline_ms = 60_000),
        ),
        (
            "unknown_field",
            Box::new(|g| {
                g.row_constraint = Some(
                    serde_json::from_value(json!({"field": "ghost", "op": "eq", "value": "x"}))
                        .unwrap(),
                )
            }),
        ),
        (
            "empty_group",
            Box::new(|g| g.row_constraint = Some(Filter::And { filters: vec![] })),
        ),
    ];
    for (code, mutate) in cases {
        let mut g = grant();
        mutate(&mut g);
        assert_eq!(g.validate_against(&c).unwrap_err().code, code);
    }
}

#[test]
fn grant_wire_format_round_trips_and_rejects_unknown_fields() {
    let mut g = grant();
    g.row_constraint = Some(thb_only());
    let v = serde_json::to_value(&g).unwrap();
    assert_eq!(serde_json::from_value::<Grant>(v.clone()).unwrap(), g);
    let mut v = v;
    v["can_export_everything"] = json!(true);
    assert!(serde_json::from_value::<Grant>(v).is_err());
}

// ---- discovery and describe ----------------------------------------------

fn pc(snap: &PolicySnapshot) -> PolicyContext<'_> {
    PolicyContext {
        snapshot: snap,
        now: NOW,
        connection_state: ConnectionState::Active,
    }
}

#[test]
fn discover_lists_only_granted_capabilities() {
    let m = manifest();
    let cid = ConnectionId::new("erp-finance").unwrap();
    let snap = snapshot(vec![grant()]);
    assert_eq!(
        authorize_discover(&pc(&snap), &principal(), &m, &cid)
            .unwrap()
            .len(),
        1
    );
    let none = snapshot(vec![]);
    assert!(authorize_discover(&pc(&none), &principal(), &m, &cid)
        .unwrap()
        .is_empty());
    let other = ConnectionId::new("other").unwrap();
    assert!(authorize_discover(&pc(&snap), &principal(), &m, &other)
        .unwrap()
        .is_empty());
    // stale policy fails closed here too
    let stale = PolicySnapshot::new(
        TenantId::new("avalant").unwrap(),
        1,
        NOW - 999,
        60,
        vec![grant()],
    )
    .unwrap();
    assert_eq!(
        authorize_discover(&pc(&stale), &principal(), &m, &cid)
            .unwrap_err()
            .reason,
        DenyReason::PolicyStale
    );
}

#[tokio::test]
async fn describe_hides_ungranted_fields_and_masks_missing_entities() {
    let m = MockErp::new();
    let cfg = MockErp::demo_config("erp-finance");
    let ctx = ExecutionContext {
        tenant: TenantId::new("avalant").unwrap(),
        subject: SubjectId::new("user-1").unwrap(),
        grant_version: 1,
        request_id: RequestId::new("r").unwrap(),
        trace_id: "t".into(),
        deadline: Deadline::after_ms(2_000),
        cancel: CancellationToken::new(),
        quotas: Quotas::default(),
    };
    let session = m.connect(&ctx, &cfg, SecretValue::new("ok")).await.unwrap();
    let cid = ConnectionId::new("erp-finance").unwrap();
    let full = session
        .describe(
            &ctx,
            &DescribeRequest {
                connection_id: cid.clone(),
                entity: FieldName::new("Invoice").unwrap(),
            },
        )
        .await
        .unwrap();
    assert_eq!(full.fields.len(), 5);

    let mut g = grant();
    g.read_fields = fnames(&["invoice_id", "amount"]);
    g.query_fields = fnames(&["invoice_id"]);
    let snap = snapshot(vec![g]);
    let seen = authorize_describe(&pc(&snap), &principal(), m.manifest(), &cid, &full).unwrap();
    let names: Vec<&str> = seen.fields.keys().map(|k| k.as_str()).collect();
    assert_eq!(names, ["amount", "invoice_id"]);
    assert!(!seen
        .fields
        .contains_key(&FieldName::new("due_date").unwrap()));
    assert_eq!(seen.key_fields.len(), 1);

    // no grant for the entity == nonexistent entity, to the byte
    let none = snapshot(vec![]);
    let denied =
        authorize_describe(&pc(&none), &principal(), m.manifest(), &cid, &full).unwrap_err();
    assert_eq!(denied.error, ConnectError::not_found());
}

// ---- end to end: policy output driving the real mock adapter ---------------

#[tokio::test]
async fn row_constraint_actually_limits_what_the_adapter_returns() {
    let m = MockErp::new();
    let cfg = MockErp::demo_config("erp-finance");
    let ctx = ExecutionContext {
        tenant: TenantId::new("avalant").unwrap(),
        subject: SubjectId::new("user-1").unwrap(),
        grant_version: 1,
        request_id: RequestId::new("r").unwrap(),
        trace_id: "t".into(),
        deadline: Deadline::after_ms(2_000),
        cancel: CancellationToken::new(),
        quotas: Quotas::default(),
    };
    let session = m.connect(&ctx, &cfg, SecretValue::new("ok")).await.unwrap();

    let mut g = grant();
    g.row_constraint = Some(thb_only());
    g.quotas.max_page_size = 500;
    let snap = snapshot(vec![g]);
    let r = req(json!({"select": ["invoice_id", "currency"], "limit": 500}));
    let allowed = decide(&snap, &principal(), &r).into_result().unwrap();

    let capdef = cap();
    let page = session.read(&ctx, &capdef, &allowed.query).await.unwrap();
    assert!(!page.rows.is_empty());
    let currency = FieldName::new("currency").unwrap();
    assert!(page
        .rows
        .iter()
        .all(|row| row.values[&currency] == Cell::Value(Scalar::String("THB".into()))));

    // without the constraint the same request returns other currencies
    let open = snapshot(vec![grant()]);
    let allowed = decide(&open, &principal(), &r).into_result().unwrap();
    let all = session.read(&ctx, &capdef, &allowed.query).await.unwrap();
    assert!(all.rows.len() > page.rows.len());
}
