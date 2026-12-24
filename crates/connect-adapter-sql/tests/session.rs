//! Behaviour of the connector and session over a scripted driver: the
//! conformance checks from spec §5 that apply to a SQL source.

use connect_adapter_sql::testing::{invoice_catalog, ScriptedDriver};
use connect_adapter_sql::*;
use connect_contracts::manifest::AuthMode;
use connect_contracts::*;
use connect_sdk::*;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const FIXED_NOW: &str = "2026-12-22T03:00:00Z";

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

fn config() -> ConnectionConfig {
    ConnectionConfig {
        connection_id: ConnectionId::new("erp-finance").unwrap(),
        connector: "sql.view@1.0.0".into(),
        endpoint: json!({"host": "db.internal", "database": "erp"}),
        secret_ref: SecretRef::new("vault://finance/erp-ro").unwrap(),
        auth_mode: AuthMode::ServiceAccount,
        revision: 1,
    }
}

fn offset_of(sql: &str) -> usize {
    let after = sql.split("OFFSET ").nth(1).expect("has OFFSET");
    after.split(' ').next().unwrap().parse().unwrap()
}

fn row_for(stmt: &Statement, n: usize) -> Vec<SqlValue> {
    stmt.columns()
        .iter()
        .map(|c| match c.as_str() {
            "invoice_no" => SqlValue::Text(format!("INV-{n:04}")),
            "supplier" => SqlValue::Text("Acme Co".into()),
            "amount" => SqlValue::Text("1200.50".into()),
            "currency" => SqlValue::Text("THB".into()),
            "payment_status" => SqlValue::Text("open".into()),
            "due_date" => SqlValue::Text("2026-12-31".into()),
            "posted_at" => SqlValue::Text("2026-12-01T00:00:00Z".into()),
            "is_disputed" => SqlValue::Bool(false),
            "line_count" => SqlValue::Integer(3),
            other => panic!("unexpected column {other}"),
        })
        .collect()
}

/// A table of `total` rows that honours the statement's window.
fn table(
    total: usize,
) -> impl Fn(&Statement) -> Result<Vec<Vec<SqlValue>>, SqlError> + Send + Sync {
    move |stmt| {
        let off = offset_of(stmt.sql());
        let end = total.min(off + stmt.fetch_limit() as usize);
        Ok((off..end).map(|n| row_for(stmt, n + 1)).collect())
    }
}

struct Rig {
    driver: ScriptedDriver,
    connector: SqlConnector,
    session: Box<dyn Session>,
    cap: CapabilityDefinition,
}

fn connector_with(catalog: SqlCatalog, driver: &ScriptedDriver) -> SqlConnector {
    SqlConnector::new(catalog, Arc::new(driver.clone()))
        .unwrap()
        .with_clock(|| FIXED_NOW.to_string())
}

async fn rig_with(driver: ScriptedDriver) -> Rig {
    let connector = connector_with(invoice_catalog(), &driver);
    let session = connector
        .connect(&ctx(), &config(), SecretValue::new("s3cret-db-password"))
        .await
        .unwrap();
    let cap = connector.manifest().capabilities[0].clone();
    Rig {
        driver,
        connector,
        session,
        cap,
    }
}

async fn rig(total: usize) -> Rig {
    rig_with(ScriptedDriver::new(Dialect::Postgres, table(total))).await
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

fn field(p: &ReadPage, row: usize, f: &str) -> Cell {
    p.rows[row].values[&FieldName::new(f).unwrap()].clone()
}

// ---- reads -------------------------------------------------------------------

#[tokio::test]
async fn spec_read_returns_verified_rows() {
    let r = rig(5).await;
    let page = r
        .read(json!({
            "select": ["invoice_no", "amount", "currency", "payment_status", "due_date"],
            "filter": {"field": "payment_status", "op": "eq", "value": "open"},
            "sort": [{"field": "due_date", "direction": "asc"}],
            "limit": 100
        }))
        .await
        .unwrap();
    assert_eq!(page.rows.len(), 5);
    assert!(page.complete && page.next_cursor.is_none());
    assert_eq!(page.schema_version, "2026-12-a");
    assert_eq!(
        field(&page, 0, "amount"),
        Cell::Value(Scalar::String("1200.50".into()))
    );
    assert_eq!(page.rows[0].source_ref.key, "INV-0001");
    assert_eq!(page.rows[0].source_ref.entity.as_str(), "Invoice");
    assert_eq!(page.rows[0].observed_at, FIXED_NOW);

    // Exactly one statement, with the filter value bound, not inlined.
    let log = r.driver.statements();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].params().len(), 1);
    assert!(!log[0].sql().contains("open"));
}

#[tokio::test]
async fn key_columns_not_selected_stay_out_of_values() {
    let r = rig(2).await;
    let page = r.read(json!({"select": ["supplier"]})).await.unwrap();
    let keys: Vec<_> = page.rows[0].values.keys().map(|k| k.as_str()).collect();
    assert_eq!(keys, ["supplier"]);
    // The key is still reported as the record reference.
    assert_eq!(page.rows[1].source_ref.key, "INV-0002");
}

#[tokio::test]
async fn pages_advance_by_cursor_and_the_last_page_has_none() {
    let r = rig(7).await;
    let q1 = json!({"select": ["invoice_no"], "limit": 3});
    let p1 = r.read(q1.clone()).await.unwrap();
    assert_eq!(p1.rows.len(), 3);
    let c1 = p1.next_cursor.clone().expect("more rows");
    assert!(r.driver.statements()[0].sql().ends_with("LIMIT 4 OFFSET 0"));

    let mut q2 = q1.clone();
    q2["cursor"] = json!(c1);
    let p2 = r.read(q2).await.unwrap();
    assert_eq!(p2.rows[0].source_ref.key, "INV-0004");
    assert!(r.driver.statements()[1].sql().ends_with("LIMIT 4 OFFSET 3"));
    let c2 = p2.next_cursor.clone().expect("more rows");

    let mut q3 = q1.clone();
    q3["cursor"] = json!(c2);
    let p3 = r.read(q3).await.unwrap();
    assert_eq!(p3.rows.len(), 1);
    assert!(p3.next_cursor.is_none());
}

#[tokio::test]
async fn exactly_a_full_last_page_has_no_cursor() {
    let r = rig(6).await;
    let p = r
        .read(json!({"select": ["invoice_no"], "limit": 6}))
        .await
        .unwrap();
    assert_eq!(p.rows.len(), 6);
    assert!(p.next_cursor.is_none());
}

#[tokio::test]
async fn cursors_are_bound_to_the_query_subject_and_schema() {
    let r = rig(10).await;
    let base = json!({"select": ["invoice_no"], "limit": 3});
    let cursor = r.read(base.clone()).await.unwrap().next_cursor.unwrap();

    // A different query cannot reuse it.
    let mut other = json!({"select": ["invoice_no", "supplier"], "limit": 3});
    other["cursor"] = json!(cursor);
    assert_eq!(r.read(other).await.unwrap_err().code, "bad_cursor");

    // A different subject cannot reuse it.
    let mut same = base.clone();
    same["cursor"] = json!(cursor);
    let other_subject = ctx_for("avalant", "user-2", 2_000);
    let e = r
        .read_with(&other_subject, &req(same.clone()))
        .await
        .unwrap_err();
    assert_eq!(e.code, "bad_cursor");

    // The right caller can.
    assert!(r.read(same.clone()).await.is_ok());

    // After the schema label changes, the old cursor fails closed.
    let mut changed = invoice_catalog();
    changed.schema_version = "2026-12-b".into();
    let driver = ScriptedDriver::new(Dialect::Postgres, table(10));
    let c2 = connector_with(changed, &driver);
    let s2 = c2
        .connect(&ctx(), &config(), SecretValue::new("x"))
        .await
        .unwrap();
    let cap2 = c2.manifest().capabilities[0].clone();
    let e = s2.read(&ctx(), &cap2, &req(same).query).await.unwrap_err();
    assert_eq!(e.category, ErrorCategory::SchemaChanged);
    assert!(driver.statements().is_empty(), "no query ran");
}

#[tokio::test]
async fn row_quota_clamps_the_page_and_zero_quota_is_refused() {
    let r = rig(10).await;
    let mut c = ctx();
    c.quotas.max_rows = 2;
    let p = r
        .read_with(&c, &req(json!({"select": ["invoice_no"], "limit": 5})))
        .await
        .unwrap();
    assert_eq!(p.rows.len(), 2);
    assert!(p.next_cursor.is_some());
    assert!(r.driver.statements()[0].sql().contains("LIMIT 3 "));

    c.quotas.max_rows = 0;
    let e = r
        .read_with(&c, &req(json!({"select": ["invoice_no"]})))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::BudgetExceeded);
    assert_eq!(r.driver.statements().len(), 1, "no second query ran");
}

#[tokio::test]
async fn nulls_become_null_cells() {
    let driver = ScriptedDriver::new(Dialect::Postgres, |s| {
        Ok(vec![s
            .columns()
            .iter()
            .map(|c| {
                if c.as_str() == "invoice_no" {
                    SqlValue::Text("INV-1".into())
                } else {
                    SqlValue::Null
                }
            })
            .collect()])
    });
    let r = rig_with(driver).await;
    let p = r
        .read(json!({"select": ["invoice_no", "due_date", "amount"]}))
        .await
        .unwrap();
    assert_eq!(field(&p, 0, "due_date"), Cell::Null);
    assert_eq!(field(&p, 0, "amount"), Cell::Null);
}

// ---- source misbehaviour -----------------------------------------------------

#[tokio::test]
async fn values_that_break_the_registered_type_are_a_schema_change_and_not_echoed() {
    for (bad, ty_field) in [
        (SqlValue::Text("4.2e4".into()), "amount"),
        (SqlValue::Text("2026-13-45".into()), "due_date"),
        (
            SqlValue::Text("2026-12-01T00:00:00+07:00".into()),
            "posted_at",
        ),
        (SqlValue::Integer(3), "supplier"),
        (SqlValue::Text("yes".into()), "is_disputed"),
    ] {
        let target = ty_field.to_string();
        let bad2 = bad.clone();
        let driver = ScriptedDriver::new(Dialect::Postgres, move |s| {
            let mut row = row_for(s, 1);
            let i = s
                .columns()
                .iter()
                .position(|c| c.as_str() == target)
                .unwrap();
            row[i] = bad2.clone();
            Ok(vec![row])
        });
        let r = rig_with(driver).await;
        let e = r
            .read(json!({"select": ["invoice_no", ty_field]}))
            .await
            .unwrap_err();
        assert_eq!(e.category, ErrorCategory::SchemaChanged, "{ty_field}");
        assert_eq!(e.code, "source_type_mismatch");
        let shown = serde_json::to_string(&e).unwrap();
        assert!(
            !shown.contains("4.2e4") && !shown.contains("2026-13"),
            "{shown}"
        );
    }
}

#[tokio::test]
async fn a_record_without_its_key_is_refused() {
    let driver = ScriptedDriver::new(Dialect::Postgres, |s| {
        let mut row = row_for(s, 1);
        row[0] = SqlValue::Null;
        Ok(vec![row])
    });
    let r = rig_with(driver).await;
    let e = r.read(json!({"select": ["invoice_no"]})).await.unwrap_err();
    assert_eq!(e.code, "null_key");
}

#[tokio::test]
async fn a_driver_that_ignores_the_row_bound_or_shape_is_an_internal_error() {
    let r = rig_with(ScriptedDriver::new(Dialect::Postgres, |s| {
        Ok((0..s.fetch_limit() as usize + 5)
            .map(|n| row_for(s, n))
            .collect())
    }))
    .await;
    let e = r
        .read(json!({"select": ["invoice_no"], "limit": 3}))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::Internal);

    let r = rig_with(ScriptedDriver::new(Dialect::Postgres, |_| {
        Ok(vec![vec![SqlValue::Text("only one".into())]])
    }))
    .await;
    let e = r
        .read(json!({"select": ["invoice_no", "supplier"]}))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::Internal);
}

#[tokio::test]
async fn source_failures_map_to_stable_categories_without_detail() {
    let cases = [
        (SqlError::AuthFailed, ErrorCategory::Unauthenticated),
        (SqlError::Unavailable, ErrorCategory::SourceUnavailable),
        (SqlError::Timeout, ErrorCategory::DeadlineExceeded),
        (SqlError::ObjectMissing, ErrorCategory::SchemaChanged),
        (SqlError::Other, ErrorCategory::Internal),
    ];
    for (err, category) in cases {
        let r = rig_with(ScriptedDriver::new(Dialect::Postgres, move |_| Err(err))).await;
        let e = r.read(json!({"select": ["invoice_no"]})).await.unwrap_err();
        assert_eq!(e.category, category, "{err:?}");
        let shown = serde_json::to_string(&e).unwrap().to_lowercase();
        for secret in [
            "finance",
            "v_invoices",
            "select",
            "s3cret",
            "db.internal",
            "invoice_no",
        ] {
            assert!(!shown.contains(secret), "{err:?} leaked {secret}: {shown}");
        }
    }
}

// ---- admission checks the adapter repeats ------------------------------------

#[tokio::test]
async fn only_published_capabilities_are_served() {
    let r = rig(3).await;
    let mut tampered = r.cap.clone();
    tampered.max_page_size = 500;
    let q = req(json!({"select": ["invoice_no"]})).query;
    let e = r.session.read(&ctx(), &tampered, &q).await.unwrap_err();
    assert_eq!(e.code, "unknown_capability");

    let mut widened = r.cap.clone();
    widened
        .fields
        .insert(FieldName::new("password_hash").unwrap(), FieldType::String);
    let q = req(json!({"select": ["password_hash"]})).query;
    assert_eq!(
        r.session.read(&ctx(), &widened, &q).await.unwrap_err().code,
        "unknown_capability"
    );
    assert!(r.driver.statements().is_empty());
}

#[tokio::test]
async fn invalid_queries_are_rejected_before_any_source_call() {
    let r = rig(3).await;
    for bad in [
        json!({"select": []}),
        json!({"select": ["nope"]}),
        json!({"select": ["invoice_no"], "limit": 201}),
        json!({"select": ["invoice_no"], "filter": {"field": "amount", "op": "eq", "value": "x"}}),
    ] {
        let q: Query = serde_json::from_value(bad).unwrap();
        assert!(r.session.read(&ctx(), &r.cap, &q).await.is_err());
    }
    assert!(r.driver.statements().is_empty());
}

#[tokio::test]
async fn a_session_serves_only_the_tenant_that_opened_it() {
    let r = rig(3).await;
    let other = ctx_for("someone-else", "user-1", 2_000);
    let q = req(json!({"select": ["invoice_no"]})).query;
    let e = r.session.read(&other, &r.cap, &q).await.unwrap_err();
    assert_eq!(e.category, ErrorCategory::Denied);
    assert!(r.session.health(&other).await.is_err());
    assert!(r.driver.statements().is_empty());
}

// ---- connect -----------------------------------------------------------------

#[tokio::test]
async fn connect_validates_config_and_credential() {
    let driver = ScriptedDriver::new(Dialect::Postgres, table(1));
    let c = connector_with(invoice_catalog(), &driver);

    let mut wrong = config();
    wrong.connector = "mock.erp@1.0.0".into();
    let e = c
        .connect(&ctx(), &wrong, SecretValue::new("x"))
        .await
        .err()
        .unwrap();
    assert_eq!(e.code, "wrong_connector");

    let mut api_key = config();
    api_key.auth_mode = AuthMode::ApiKey;
    let e = c
        .connect(&ctx(), &api_key, SecretValue::new("x"))
        .await
        .err()
        .unwrap();
    assert_eq!(e.code, "unsupported_auth_mode");

    let e = c
        .connect(&ctx(), &config(), SecretValue::new(""))
        .await
        .err()
        .unwrap();
    assert_eq!(e.code, "missing_credential");

    driver.fail_open(Some(SqlError::AuthFailed));
    let e = c
        .connect(&ctx(), &config(), SecretValue::new("x"))
        .await
        .err()
        .unwrap();
    assert_eq!(e.category, ErrorCategory::Unauthenticated);
    driver.fail_open(Some(SqlError::Unavailable));
    let e = c
        .connect(&ctx(), &config(), SecretValue::new("x"))
        .await
        .err()
        .unwrap();
    assert_eq!(e.category, ErrorCategory::SourceUnavailable);
    driver.fail_open(None);
    assert!(c
        .connect(&ctx(), &config(), SecretValue::new("x"))
        .await
        .is_ok());
}

// ---- deadline and cancellation -------------------------------------------------

#[tokio::test]
async fn a_slow_source_hits_the_deadline_not_an_empty_result() {
    let r = rig(3).await;
    r.driver.set_delay(Duration::from_millis(400));
    let c = ctx_for("avalant", "user-1", 60);
    let started = std::time::Instant::now();
    let e = r
        .read_with(&c, &req(json!({"select": ["invoice_no"]})))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::DeadlineExceeded);
    assert!(started.elapsed() < Duration::from_millis(300));
}

#[tokio::test]
async fn cancellation_stops_the_read() {
    let r = rig(3).await;
    r.driver.set_delay(Duration::from_millis(400));
    let c = ctx();
    let token = c.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        token.cancel();
    });
    let e = r
        .read_with(&c, &req(json!({"select": ["invoice_no"]})))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::Cancelled);

    let pre = ctx();
    pre.cancel.cancel();
    let before = r.driver.statements().len();
    assert!(r
        .read_with(&pre, &req(json!({"select": ["invoice_no"]})))
        .await
        .is_err());
    assert_eq!(r.driver.statements().len(), before, "no query after cancel");
}

// ---- discover, describe, health --------------------------------------------------

#[tokio::test]
async fn discover_and_describe_expose_logical_metadata_only() {
    let r = rig(1).await;
    let d = r
        .session
        .discover(
            &ctx(),
            &DiscoverRequest {
                connection_id: ConnectionId::new("erp-finance").unwrap(),
                entities: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(d.entities.len(), 1);
    assert_eq!(d.entities[0].entity.as_str(), "Invoice");

    let desc = |entity: &str, conn: &str| DescribeRequest {
        connection_id: ConnectionId::new(conn).unwrap(),
        entity: FieldName::new(entity).unwrap(),
    };
    let s = r
        .session
        .describe(&ctx(), &desc("Invoice", "erp-finance"))
        .await
        .unwrap();
    assert_eq!(s.fields.len(), 9);
    assert_eq!(s.key_fields[0].as_str(), "invoice_no");
    let shown = serde_json::to_string(&s).unwrap();
    for physical in ["FINANCE", "V_INVOICES", "INVOICE_NO", "SUPPLIER_NAME"] {
        assert!(!shown.contains(physical), "{physical}");
    }

    // Unknown entity and wrong connection look the same.
    let a = r
        .session
        .describe(&ctx(), &desc("Nope", "erp-finance"))
        .await
        .unwrap_err();
    let b = r
        .session
        .describe(&ctx(), &desc("Invoice", "other-conn"))
        .await
        .unwrap_err();
    assert_eq!(a, b);
    assert_eq!(a.category, ErrorCategory::NotFound);

    // Filtering discovery to an unknown entity yields nothing.
    let none = r
        .session
        .discover(
            &ctx(),
            &DiscoverRequest {
                connection_id: ConnectionId::new("erp-finance").unwrap(),
                entities: Some(vec![FieldName::new("Nope").unwrap()]),
            },
        )
        .await
        .unwrap();
    assert!(none.entities.is_empty());

    // The fingerprint moves when the schema label or mapping does.
    let mut changed = invoice_catalog();
    changed.schema_version = "2026-12-b".into();
    let driver = ScriptedDriver::new(Dialect::Postgres, table(1));
    let c2 = connector_with(changed, &driver);
    let s2 = c2
        .connect(&ctx(), &config(), SecretValue::new("x"))
        .await
        .unwrap();
    let after = s2
        .describe(&ctx(), &desc("Invoice", "erp-finance"))
        .await
        .unwrap();
    assert_ne!(after.fingerprint, s.fingerprint);
    assert_eq!(after.schema_version, "2026-12-b");
    let _ = &r.connector;
}

#[tokio::test]
async fn health_reports_state_and_diagnostic_code_only() {
    let r = rig(1).await;
    let h = r.session.health(&ctx()).await.unwrap();
    assert_eq!(h.state, HealthState::Healthy);
    assert!(h.diagnostic_code.is_none());
    assert!(r.driver.statements().is_empty(), "health runs no row query");

    for (err, code) in [
        (SqlError::Unavailable, "source_unavailable"),
        (SqlError::AuthFailed, "source_auth_failed"),
        (SqlError::Timeout, "source_timeout"),
    ] {
        r.driver.set_ping(Err(err));
        let h = r.session.health(&ctx()).await.unwrap();
        assert_eq!(h.state, HealthState::Unavailable);
        assert_eq!(h.diagnostic_code.as_deref(), Some(code));
    }
}

#[test]
fn the_connector_refuses_a_catalog_that_is_not_phase_one_valid() {
    let mut c = invoice_catalog();
    c.views.clear();
    let driver = ScriptedDriver::new(Dialect::Postgres, table(0));
    assert!(SqlConnector::new(c, Arc::new(driver)).is_err());
}
