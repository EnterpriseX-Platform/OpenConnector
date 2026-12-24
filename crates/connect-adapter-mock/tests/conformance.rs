//! Conformance tests for the mock adapter, following the kit in spec §5:
//! auth, malformed input, query pushdown, pagination and ordering,
//! deadlines/cancellation, redaction, source errors, schema drift, rate
//! limits and deterministic fixtures.

use connect_adapter_mock::*;
use connect_contracts::*;
use connect_sdk::*;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::Duration;

fn ctx_for(tenant: &str, subject: &str, deadline_ms: u32) -> ExecutionContext {
    ExecutionContext {
        tenant: TenantId::new(tenant).unwrap(),
        subject: SubjectId::new(subject).unwrap(),
        grant_version: 1,
        request_id: RequestId::new("req-1").unwrap(),
        trace_id: "t-1".into(),
        deadline: Deadline::after_ms(deadline_ms),
        cancel: CancellationToken::new(),
        quotas: Quotas::default(),
    }
}
fn ctx() -> ExecutionContext {
    ctx_for("avalant", "user-1", 2_000)
}

struct Rig {
    connector: MockErp,
    session: Box<dyn Session>,
    cap: CapabilityDefinition,
}

async fn rig() -> Rig {
    let connector = MockErp::new();
    let cfg = MockErp::demo_config("erp-finance");
    let session = connector
        .connect(&ctx(), &cfg, SecretValue::new("ok"))
        .await
        .unwrap();
    let cap = connector.manifest().capabilities[0].clone();
    Rig {
        connector,
        session,
        cap,
    }
}

fn req(query: Value) -> ReadRequest {
    serde_json::from_value(json!({
        "connection_id": "erp-finance", "capability": "invoices.read",
        "capability_version": "1", "entity": "Invoice", "query": query
    }))
    .unwrap()
}

impl Rig {
    /// Run a read the way the runtime will: check, read, verify.
    async fn read_with(
        &self,
        c: &ExecutionContext,
        r: &ReadRequest,
    ) -> Result<ReadPage, ConnectError> {
        self.cap.check_request(r)?;
        let page = self.session.read(c, &self.cap, &r.query).await?;
        verify_page(&self.cap, r, &page)?;
        Ok(page)
    }
    async fn read(&self, query: Value) -> Result<ReadPage, ConnectError> {
        self.read_with(&ctx(), &req(query)).await
    }
}

fn ids(p: &ReadPage) -> Vec<String> {
    p.rows
        .iter()
        .map(
            |r| match &r.values[&FieldName::new("invoice_id").unwrap()] {
                Cell::Value(Scalar::String(s)) => s.clone(),
                other => panic!("unexpected {other:?}"),
            },
        )
        .collect()
}

fn cell(p: &ReadPage, row: usize, field: &str) -> Cell {
    p.rows[row].values[&FieldName::new(field).unwrap()].clone()
}

// ---- manifest, fixtures, determinism --------------------------------------

#[test]
fn manifest_is_valid_phase1_and_matches_spec() {
    let m = MockErp::new();
    m.manifest().validate_phase1().unwrap();
    assert_eq!(m.manifest().connector_id, "mock.erp");
    assert_eq!(m.manifest().capabilities[0].id.as_str(), "invoices.read");
}

#[tokio::test]
async fn spec_example_returns_the_spec_row() {
    let r = rig().await;
    let p = r
        .read(json!({
            "select": ["invoice_id", "amount", "currency"],
            "filter": {"field": "payment_status", "op": "eq", "value": "open"},
            "sort": [{"field": "invoice_id", "direction": "asc"}],
            "limit": 25
        }))
        .await
        .unwrap();
    assert_eq!(ids(&p)[0], "INV-DEMO-001");
    assert_eq!(
        cell(&p, 0, "amount"),
        Cell::Value(Scalar::String("42000.00".into()))
    );
    assert_eq!(
        cell(&p, 0, "currency"),
        Cell::Value(Scalar::String("THB".into()))
    );
    assert_eq!(p.schema_version, "demo-7");
    assert_eq!(p.rows[0].observed_at, OBSERVED_AT);
    assert!(p.complete);
}

#[tokio::test]
async fn reads_are_deterministic() {
    let a = rig().await;
    let b = rig().await;
    let q = json!({"select": ["invoice_id", "amount"], "limit": 500});
    assert_eq!(a.read(q.clone()).await.unwrap(), b.read(q).await.unwrap());
}

// ---- query pushdown -------------------------------------------------------

#[tokio::test]
async fn filters_eq_in_range_and_or() {
    let r = rig().await;
    let all = |p: &ReadPage| ids(p).len();

    // eq: 60 rows cycle through 4 statuses (row 1 is overridden to open)
    let p = r
        .read(json!({"select":["invoice_id","payment_status"],"limit":500,
        "filter":{"field":"payment_status","op":"eq","value":"void"}}))
        .await
        .unwrap();
    assert_eq!(all(&p), 15);
    assert!(p
        .rows
        .iter()
        .all(|row| row.values[&FieldName::new("payment_status").unwrap()]
            == Cell::Value(Scalar::String("void".into()))));

    // in
    let p = r
        .read(json!({"select":["invoice_id"],"limit":500,
        "filter":{"field":"currency","op":"in","values":["USD","SGD"]}}))
        .await
        .unwrap();
    let thb = r
        .read(json!({"select":["invoice_id"],"limit":500,
        "filter":{"field":"currency","op":"eq","value":"THB"}}))
        .await
        .unwrap();
    assert_eq!(all(&p) + all(&thb), 60);

    // and + or
    let p = r
        .read(
            json!({"select":["invoice_id"],"limit":500,"filter":{"op":"and","filters":[
        {"field":"currency","op":"eq","value":"THB"},
        {"op":"or","filters":[
            {"field":"payment_status","op":"eq","value":"open"},
            {"field":"payment_status","op":"eq","value":"overdue"}]}]}}),
        )
        .await
        .unwrap();
    assert!(all(&p) > 0 && all(&p) < all(&thb));
    assert!(ids(&p).contains(&"INV-DEMO-001".to_string()));
}

#[tokio::test]
async fn decimal_range_is_numeric_not_lexical() {
    let r = rig().await;
    let p = r
        .read(json!({"select":["invoice_id","amount"],"limit":500,
        "filter":{"field":"amount","op":"range","gte":"9000","lt":"42000.00"},
        "sort":[{"field":"amount","direction":"asc"}]}))
        .await
        .unwrap();
    assert!(!p.rows.is_empty());
    let amounts: Vec<String> = (0..p.rows.len())
        .map(|i| match cell(&p, i, "amount") {
            Cell::Value(Scalar::String(s)) => s,
            _ => unreachable!(),
        })
        .collect();
    for a in &amounts {
        assert!(
            connect_adapter_mock::query::cmp_decimal(a, "9000") != std::cmp::Ordering::Less,
            "{a}"
        );
        assert!(
            connect_adapter_mock::query::cmp_decimal(a, "42000") == std::cmp::Ordering::Less,
            "{a}"
        );
    }
    // numeric order, e.g. "9500.xx" must come before "10000.xx"
    assert!(amounts
        .windows(2)
        .all(|w| connect_adapter_mock::query::cmp_decimal(&w[0], &w[1]).is_le()));

    // eq compares numerically: "42000" equals "42000.00"
    let p = r
        .read(json!({"select":["invoice_id"],
        "filter":{"field":"amount","op":"eq","value":"42000"}}))
        .await
        .unwrap();
    assert_eq!(ids(&p), ["INV-DEMO-001"]);
}

#[tokio::test]
async fn null_semantics() {
    let r = rig().await;
    // every tenth invoice has a null due_date
    let p = r
        .read(json!({"select":["invoice_id","due_date"],"limit":500,
        "sort":[{"field":"due_date","direction":"asc"}]}))
        .await
        .unwrap();
    assert_eq!(cell(&p, 0, "due_date"), Cell::Null, "nulls sort lowest");
    assert_eq!(
        p.rows
            .iter()
            .filter(|row| row.values[&FieldName::new("due_date").unwrap()] == Cell::Null)
            .count(),
        6
    );

    // null never matches a range
    let p = r
        .read(json!({"select":["invoice_id","due_date"],"limit":500,
        "filter":{"field":"due_date","op":"range","gte":"0000-01-01"}}))
        .await
        .unwrap();
    assert_eq!(p.rows.len(), 54);
    let d = r.read(json!({"select":["due_date"],"limit":500,"sort":[{"field":"due_date","direction":"desc"}]})).await.unwrap();
    assert_eq!(
        cell(&d, 59, "due_date"),
        Cell::Null,
        "nulls sort last when descending"
    );
}

// ---- pagination and ordering ---------------------------------------------

#[tokio::test]
async fn pagination_is_complete_stable_and_non_overlapping() {
    let r = rig().await;
    let base = json!({"select":["invoice_id","currency"],
        "sort":[{"field":"currency","direction":"asc"}],"limit":7});
    let mut seen = Vec::new();
    let mut cursor: Option<Cursor> = None;
    let mut pages = 0;
    loop {
        let mut q = base.clone();
        if let Some(c) = &cursor {
            q["cursor"] = json!(c.as_str());
        }
        let p = r.read(q).await.unwrap();
        assert!(p.rows.len() <= 7);
        seen.extend(ids(&p));
        pages += 1;
        cursor = p.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(pages, 9); // ceil(60/7)
    assert_eq!(seen.len(), 60);
    assert_eq!(
        seen.iter().collect::<BTreeSet<_>>().len(),
        60,
        "no duplicates across pages"
    );

    // same order as a single big page (tie-breaker is the key, so it is total)
    let big = r.read(json!({"select":["invoice_id"],"sort":[{"field":"currency","direction":"asc"}],"limit":500})).await.unwrap();
    assert_eq!(ids(&big), seen);
}

#[tokio::test]
async fn last_page_has_null_cursor_and_page_size_is_capped_by_quota() {
    let r = rig().await;
    let p = r
        .read(json!({"select":["invoice_id"],"limit":500}))
        .await
        .unwrap();
    assert_eq!(p.rows.len(), 60);
    assert!(p.next_cursor.is_none());

    let mut c = ctx();
    c.quotas.max_rows = 5;
    let p = r
        .read_with(&c, &req(json!({"select":["invoice_id"],"limit":50})))
        .await
        .unwrap();
    assert_eq!(p.rows.len(), 5);
    assert!(p.next_cursor.is_some());
}

#[tokio::test]
async fn cursor_is_bound_to_query_subject_and_tenant() {
    let r = rig().await;
    let q = json!({"select":["invoice_id"],"limit":5});
    let c = r.read(q.clone()).await.unwrap().next_cursor.unwrap();

    // different query
    let e = r
        .read(json!({"select":["invoice_id","amount"],"limit":5,"cursor":c.as_str()}))
        .await
        .unwrap_err();
    assert_eq!(e.code, "bad_cursor");

    // different subject
    let mut q2 = q.clone();
    q2["cursor"] = json!(c.as_str());
    let e = r
        .read_with(&ctx_for("avalant", "someone-else", 2_000), &req(q2.clone()))
        .await
        .unwrap_err();
    assert_eq!(e.code, "bad_cursor");

    // same everything: works
    assert!(r.read_with(&ctx(), &req(q2)).await.is_ok());

    // tampered
    let e = r
        .read(json!({"select":["invoice_id"],"limit":5,"cursor":"mock1.0.zz.zz"}))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::InvalidQuery);
}

// ---- malformed input / unsupported ----------------------------------------

#[tokio::test]
async fn malformed_queries_are_rejected_before_the_source() {
    let r = rig().await;
    for (q, code) in [
        (json!({"select":["nope"]}), "unknown_field"),
        (json!({"select":["invoice_id"],"limit":501}), "bad_limit"),
        (
            json!({"select":["invoice_id"],"filter":{"field":"amount","op":"eq","value":"abc"}}),
            "bad_filter_value",
        ),
        (
            json!({"select":["invoice_id"],"sort":[{"field":"ghost","direction":"asc"}]}),
            "unknown_field",
        ),
    ] {
        assert_eq!(r.read(q).await.unwrap_err().code, code);
    }
}

#[tokio::test]
async fn adapter_rechecks_even_if_the_runtime_forgot() {
    let r = rig().await;
    let bad = req(json!({"select":["ghost"]}));
    let e = r
        .session
        .read(&ctx(), &r.cap, &bad.query)
        .await
        .unwrap_err();
    assert_eq!(e.code, "unknown_field");

    // a capability the connector does not publish
    let mut fake = r.cap.clone();
    fake.max_page_size = 5_000;
    let e = r
        .session
        .read(&ctx(), &fake, &req(json!({"select":["invoice_id"]})).query)
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::UnsupportedQuery);
}

// ---- connect / auth / redaction -------------------------------------------

#[tokio::test]
async fn connect_validates_config_and_credentials() {
    let m = MockErp::new();
    let cfg = MockErp::demo_config("erp-finance");

    let e = m
        .connect(&ctx(), &cfg, SecretValue::new(INVALID_CREDENTIAL))
        .await
        .err()
        .unwrap();
    assert_eq!(e.category, ErrorCategory::Unauthenticated);
    assert!(!e.message.contains(INVALID_CREDENTIAL));

    let e = m
        .connect(&ctx(), &cfg, SecretValue::new(""))
        .await
        .err()
        .unwrap();
    assert_eq!(e.code, "missing_credential");

    let mut other = cfg.clone();
    other.connector = "other.erp@1.0.0".into();
    assert_eq!(
        m.connect(&ctx(), &other, SecretValue::new("ok"))
            .await
            .err()
            .unwrap()
            .code,
        "wrong_connector"
    );

    let mut other = cfg.clone();
    other.auth_mode = connect_contracts::manifest::AuthMode::ApiKey;
    assert_eq!(
        m.connect(&ctx(), &other, SecretValue::new("ok"))
            .await
            .err()
            .unwrap()
            .code,
        "unsupported_auth_mode"
    );
}

#[tokio::test]
async fn errors_and_results_never_carry_the_secret() {
    let secret = "s3cr3t-credential-value";
    let m = MockErp::new();
    let s = m
        .connect(
            &ctx(),
            &MockErp::demo_config("erp-finance"),
            SecretValue::new(secret),
        )
        .await
        .unwrap();
    let cap = m.manifest().capabilities[0].clone();
    m.faults()
        .update(|f| f.error = Some(ConnectError::source_unavailable()));
    let err = s
        .read(&ctx(), &cap, &req(json!({"select":["invoice_id"]})).query)
        .await
        .unwrap_err();
    assert!(!format!("{err:?}").contains(secret));
    m.faults().clear();
    let page = s
        .read(&ctx(), &cap, &req(json!({"select":["invoice_id"]})).query)
        .await
        .unwrap();
    assert!(!format!("{page:?}").contains(secret));
}

// ---- tenant isolation -----------------------------------------------------

#[tokio::test]
async fn session_refuses_a_different_tenant() {
    let r = rig().await;
    let other = ctx_for("demo-bank-th", "user-1", 2_000);
    let e = r
        .read_with(&other, &req(json!({"select":["invoice_id"]})))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::Denied);
    assert_eq!(
        r.session.health(&other).await.unwrap_err().category,
        ErrorCategory::Denied
    );
}

// ---- discovery, describe, health ------------------------------------------

#[tokio::test]
async fn discover_and_describe_return_metadata_only() {
    let r = rig().await;
    let cid = ConnectionId::new("erp-finance").unwrap();
    let d = r
        .session
        .discover(
            &ctx(),
            &DiscoverRequest {
                connection_id: cid.clone(),
                entities: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(d.entities.len(), 1);
    assert_eq!(d.entities[0].capabilities[0].id.as_str(), "invoices.read");

    let none = r
        .session
        .discover(
            &ctx(),
            &DiscoverRequest {
                connection_id: cid.clone(),
                entities: Some(vec![FieldName::new("Payment").unwrap()]),
            },
        )
        .await
        .unwrap();
    assert!(none.entities.is_empty());

    let s = r
        .session
        .describe(
            &ctx(),
            &DescribeRequest {
                connection_id: cid.clone(),
                entity: FieldName::new("Invoice").unwrap(),
            },
        )
        .await
        .unwrap();
    assert_eq!(s.fields.len(), 5);
    assert_eq!(s.schema_version, "demo-7");

    // unknown entity and wrong connection look identical
    let a = r
        .session
        .describe(
            &ctx(),
            &DescribeRequest {
                connection_id: cid,
                entity: FieldName::new("Secret").unwrap(),
            },
        )
        .await
        .unwrap_err();
    let b = r
        .session
        .describe(
            &ctx(),
            &DescribeRequest {
                connection_id: ConnectionId::new("other").unwrap(),
                entity: FieldName::new("Invoice").unwrap(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(a, b);
    assert_eq!(a.category, ErrorCategory::NotFound);
}

// ---- faults: source errors, rate limits, deadlines, cancellation ----------

#[tokio::test]
async fn source_error_is_an_error_never_zero_rows() {
    let r = rig().await;
    r.connector
        .faults()
        .update(|f| f.error = Some(ConnectError::source_unavailable()));
    let e = r.read(json!({"select":["invoice_id"]})).await.unwrap_err();
    assert_eq!(e.category, ErrorCategory::SourceUnavailable);
    assert_eq!(e.http_status(), 503);
    assert_eq!(
        r.session.health(&ctx()).await.unwrap().state,
        HealthState::Unavailable
    );
    r.connector.faults().clear();
    assert!(r.read(json!({"select":["invoice_id"]})).await.is_ok());
}

#[tokio::test]
async fn rate_limit_carries_bounded_retry_after() {
    let r = rig().await;
    r.connector
        .faults()
        .update(|f| f.error = Some(ConnectError::rate_limited(1_500)));
    let e = r.read(json!({"select":["invoice_id"]})).await.unwrap_err();
    assert_eq!(
        (e.category, e.retry_after_ms),
        (ErrorCategory::RateLimited, Some(1_500))
    );
    assert!(e.category.retryable());
}

#[tokio::test]
async fn slow_source_hits_the_deadline() {
    let r = rig().await;
    r.connector.faults().update(|f| f.latency_ms = 3_000);
    let c = ctx_for("avalant", "user-1", 80);
    let started = std::time::Instant::now();
    let e = r
        .read_with(&c, &req(json!({"select":["invoice_id"]})))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::DeadlineExceeded);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "must not wait for the source"
    );
}

#[tokio::test]
async fn cancellation_stops_in_flight_work() {
    let r = rig().await;
    r.connector.faults().update(|f| f.latency_ms = 3_000);
    let c = ctx();
    let t = c.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        t.cancel();
    });
    let e = r
        .read_with(&c, &req(json!({"select":["invoice_id"]})))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::Cancelled);
}

#[tokio::test]
async fn unavailable_fields_are_distinct_from_null_and_values() {
    let r = rig().await;
    r.connector
        .faults()
        .update(|f| f.unavailable_fields = vec![FieldName::new("amount").unwrap()]);
    let p = r
        .read(json!({"select":["invoice_id","amount"],"limit":3}))
        .await
        .unwrap();
    assert!(p
        .rows
        .iter()
        .all(|row| row.values[&FieldName::new("amount").unwrap()] == Cell::Unavailable));
}

// ---- schema drift ---------------------------------------------------------

async fn describe_invoice(r: &Rig) -> EntitySchema {
    r.session
        .describe(
            &ctx(),
            &DescribeRequest {
                connection_id: ConnectionId::new("erp-finance").unwrap(),
                entity: FieldName::new("Invoice").unwrap(),
            },
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn schema_drift_changes_fingerprint_and_invalidates_cursors() {
    let r = rig().await;
    let before = describe_invoice(&r).await;
    let cursor = r
        .read(json!({"select":["invoice_id"],"limit":5}))
        .await
        .unwrap()
        .next_cursor
        .unwrap();

    r.connector
        .faults()
        .update(|f| f.schema_version = Some("demo-8".into()));
    let after = describe_invoice(&r).await;
    assert_ne!(before.fingerprint, after.fingerprint);
    assert_eq!(after.schema_version, "demo-8");

    let e = r
        .read(json!({"select":["invoice_id"],"limit":5,"cursor":cursor.as_str()}))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::SchemaChanged);
    assert_eq!(e.http_status(), 409);
}

// ---- the runtime's safety net catches a misbehaving adapter ----------------

#[tokio::test]
async fn verify_page_catches_misbehaving_adapter_output() {
    let r = rig().await;
    let q = json!({"select":["invoice_id","amount"],"limit":3});

    r.connector
        .faults()
        .update(|f| f.misbehave = Some(Misbehave::ExtraColumn));
    assert_eq!(
        r.read(q.clone()).await.unwrap_err().code,
        "projection_mismatch"
    );

    r.connector
        .faults()
        .update(|f| f.misbehave = Some(Misbehave::BadDecimal));
    assert_eq!(r.read(q).await.unwrap_err().code, "bad_cell_type");
}

// ---- wire shape -----------------------------------------------------------

#[tokio::test]
async fn page_serializes_to_the_spec_response_shape() {
    let r = rig().await;
    let rq = req(
        json!({"select":["invoice_id","amount","currency"],"limit":1,
        "filter":{"field":"payment_status","op":"eq","value":"open"},
        "sort":[{"field":"invoice_id","direction":"asc"}]}),
    );
    let p = r.read_with(&ctx(), &rq).await.unwrap();
    let resp = ReadResponse {
        request_id: RequestId::new("req-demo-001").unwrap(),
        connection_id: rq.connection_id.clone(),
        capability_version: rq.capability_version.clone(),
        schema_version: p.schema_version.clone(),
        rows: p.rows,
        complete: p.complete,
        next_cursor: None,
        warnings: p.warnings,
    };
    let v = serde_json::to_value(&resp).unwrap();
    assert_eq!(
        v["rows"][0]["values"],
        json!({"invoice_id":"INV-DEMO-001","amount":"42000.00","currency":"THB"})
    );
    assert_eq!(
        v["rows"][0]["source_ref"],
        json!({"entity":"Invoice","key":"INV-DEMO-001"})
    );
}
