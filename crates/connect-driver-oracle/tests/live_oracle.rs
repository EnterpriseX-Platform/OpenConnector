//! Tests against a real Oracle Database (12c or later; written for Oracle
//! Database Free). Ignored by default so `cargo test` needs no database.
//!
//! **These tests have not been run.** The driver was built without a database
//! to test against; run them against a throwaway instance (never a shared
//! one: setup drops and recreates the `FINANCE` and `CONNECT_RO` users):
//!
//! ```text
//! CONNECT_TEST_ORA_PORT=1521 CONNECT_TEST_ORA_SERVICE=FREEPDB1 \
//!   CONNECT_TEST_ORA_SYSTEM_PASSWORD=... \
//!   cargo test -p connect-driver-oracle --test live_oracle -- --ignored
//! ```

use connect_adapter_sql::{SqlCatalog, SqlConnector};
use connect_contracts::manifest::AuthMode;
use connect_contracts::*;
use connect_driver_oracle::OracleDriver;
use connect_sdk::*;
use oracledb::Config;
use serde_json::{json, Value};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

const RO_USER: &str = "CONNECT_RO";
const RO_PASSWORD: &str = "Ro_test_password_1";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name} to run the live Oracle tests"))
}
fn port() -> u16 {
    env("CONNECT_TEST_ORA_PORT").parse().unwrap()
}
fn service() -> String {
    env("CONNECT_TEST_ORA_SERVICE")
}

// ---- fixture ---------------------------------------------------------------------

const SETUP_SQL: &[&str] = &[
    "BEGIN EXECUTE IMMEDIATE 'DROP USER FINANCE CASCADE'; EXCEPTION WHEN OTHERS THEN NULL; END;",
    "BEGIN EXECUTE IMMEDIATE 'DROP USER CONNECT_RO CASCADE'; EXCEPTION WHEN OTHERS THEN NULL; END;",
    "CREATE USER FINANCE IDENTIFIED BY \"Fin_test_password_1\" QUOTA UNLIMITED ON USERS",
    "CREATE USER CONNECT_RO IDENTIFIED BY \"Ro_test_password_1\"",
    "GRANT CREATE SESSION TO CONNECT_RO",
    "GRANT CREATE SESSION, CREATE TABLE, CREATE VIEW TO FINANCE",
    "CREATE TABLE FINANCE.INVOICES (
        INVOICE_NO     VARCHAR2(20) PRIMARY KEY,
        SUPPLIER       VARCHAR2(100) NOT NULL,
        AMOUNT         NUMBER(18,2) NOT NULL,
        CURRENCY       CHAR(3) NOT NULL,
        PAYMENT_STATUS VARCHAR2(20) NOT NULL,
        DUE_DATE       DATE NULL,
        POSTED_AT      TIMESTAMP(3) WITH TIME ZONE NOT NULL,
        IS_DISPUTED    NUMBER(1) NOT NULL,
        LINE_COUNT     NUMBER NULL)",
    "INSERT INTO FINANCE.INVOICES
       SELECT 'INV-' || LPAD(TO_CHAR(i), 4, '0'),
              'Supplier ' || MOD(i, 5),
              1000 + i * 37.5,
              CASE WHEN MOD(i, 2) = 0 THEN 'THB' ELSE 'USD' END,
              CASE MOD(i, 3) WHEN 0 THEN 'open' WHEN 1 THEN 'paid' ELSE 'overdue' END,
              CASE WHEN MOD(i, 10) = 0 THEN NULL ELSE DATE '2026-12-01' + i END,
              TIMESTAMP '2026-11-01 00:00:00 +07:00' + NUMTODSINTERVAL(i, 'HOUR'),
              CASE WHEN MOD(i, 7) = 0 THEN 1 ELSE 0 END,
              CASE WHEN MOD(i, 13) = 0 THEN NULL ELSE MOD(i, 5) END
       FROM (SELECT LEVEL AS i FROM DUAL CONNECT BY LEVEL <= 60)",
    "COMMIT",
    "CREATE VIEW FINANCE.V_INVOICES AS SELECT * FROM FINANCE.INVOICES",
    "CREATE VIEW FINANCE.V_SLOW AS
       SELECT TO_CHAR(DBMS_RANDOM.RANDOM) AS INVOICE_NO
       FROM FINANCE.INVOICES A, FINANCE.INVOICES B, FINANCE.INVOICES C,
            FINANCE.INVOICES D, FINANCE.INVOICES E",
    "GRANT SELECT ON FINANCE.V_INVOICES TO CONNECT_RO",
    "GRANT SELECT ON FINANCE.V_SLOW TO CONNECT_RO",
];

fn setup() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let cfg = Config::default()
            .set_credentials("SYSTEM", &env("CONNECT_TEST_ORA_SYSTEM_PASSWORD"))
            .set_connect_string(&format!("127.0.0.1:{}/{}", port(), service()))
            .unwrap();
        let admin = oracledb::connect(cfg).expect("admin connection");
        for stmt in SETUP_SQL {
            admin
                .execute(stmt, &[])
                .unwrap_or_else(|e| panic!("setup failed: {e:?}\n{stmt}"));
        }
    });
}

// ---- helpers ---------------------------------------------------------------------

fn catalog(relation: &str, entity_fields: Value) -> SqlCatalog {
    SqlCatalog::from_json(
        &json!({
            "connector_id": "sql.view", "version": "1.0.0", "schema_version": "live-1",
            "views": [{
                "capability": "invoices.read", "version": "1", "entity": "Invoice",
                "relation": relation, "columns": entity_fields,
                "key_fields": ["invoice_no"],
                "filters": ["eq", "in", "range", "and", "or"],
                "max_page_size": 200, "required_scope": "invoices:read"
            }]
        })
        .to_string(),
    )
    .unwrap()
}

fn invoice_columns() -> Value {
    json!({
        "invoice_no":     {"column": "INVOICE_NO",     "type": "string"},
        "supplier":       {"column": "SUPPLIER",       "type": "string"},
        "amount":         {"column": "AMOUNT",         "type": "decimal"},
        "currency":       {"column": "CURRENCY",       "type": "string"},
        "payment_status": {"column": "PAYMENT_STATUS", "type": "string"},
        "due_date":       {"column": "DUE_DATE",       "type": "date"},
        "posted_at":      {"column": "POSTED_AT",      "type": "timestamp"},
        "is_disputed":    {"column": "IS_DISPUTED",    "type": "boolean"},
        "line_count":     {"column": "LINE_COUNT",     "type": "integer"}
    })
}

fn key_only() -> Value {
    json!({"invoice_no": {"column": "INVOICE_NO", "type": "string"}})
}

fn endpoint(port: u16, user: &str) -> Value {
    json!({"host": "127.0.0.1", "port": port, "service_name": service(), "user": user, "tls": "disable"})
}

fn config(connector: &SqlConnector, endpoint: Value) -> ConnectionConfig {
    ConnectionConfig {
        connection_id: ConnectionId::new("erp-finance").unwrap(),
        connector: connector.connector_ref(),
        endpoint,
        secret_ref: SecretRef::new("vault://finance/erp-ro").unwrap(),
        auth_mode: AuthMode::ServiceAccount,
        revision: 1,
    }
}

fn ctx(deadline_ms: u32) -> ExecutionContext {
    ExecutionContext {
        tenant: TenantId::new("avalant").unwrap(),
        subject: SubjectId::new("user-1").unwrap(),
        grant_version: 1,
        request_id: RequestId::new("req-1").unwrap(),
        trace_id: "t-1".into(),
        deadline: Deadline::after_ms(deadline_ms),
        cancel: CancellationToken::new(),
        quotas: Quotas::default(),
    }
}

struct Live {
    session: Box<dyn Session>,
    cap: CapabilityDefinition,
}

async fn open_with(
    cat: SqlCatalog,
    endpoint_json: Value,
    password: &str,
) -> Result<Live, ConnectError> {
    let connector = SqlConnector::new(cat, Arc::new(OracleDriver)).unwrap();
    let cfg = config(&connector, endpoint_json);
    let session = connector
        .connect(&ctx(5_000), &cfg, SecretValue::new(password))
        .await?;
    let cap = connector.manifest().capabilities[0].clone();
    Ok(Live { session, cap })
}

async fn open() -> Live {
    setup();
    open_with(
        catalog("finance.v_invoices", invoice_columns()),
        endpoint(port(), RO_USER),
        RO_PASSWORD,
    )
    .await
    .expect("open")
}

fn query(v: Value) -> Query {
    serde_json::from_value(v).unwrap()
}

impl Live {
    async fn read(&self, q: &Query) -> Result<ReadPage, ConnectError> {
        self.read_in(&ctx(5_000), q).await
    }
    async fn read_in(&self, c: &ExecutionContext, q: &Query) -> Result<ReadPage, ConnectError> {
        self.cap.check_query(q)?;
        let page = self.session.read(c, &self.cap, q).await?;
        let rr = ReadRequest {
            connection_id: ConnectionId::new("erp-finance").unwrap(),
            capability: self.cap.id.clone(),
            capability_version: self.cap.version.clone(),
            entity: self.cap.entity.clone(),
            query: q.clone(),
            deadline_ms: None,
            allow_partial: false,
        };
        verify_page(&self.cap, &rr, &page)?;
        Ok(page)
    }
    async fn keys(&self, q: Value) -> Vec<String> {
        let page = self.read(&query(q)).await.unwrap();
        page.rows.iter().map(|r| r.source_ref.key.clone()).collect()
    }
}

fn cell(p: &ReadPage, row: usize, f: &str) -> Cell {
    p.rows[row].values[&FieldName::new(f).unwrap()].clone()
}
fn s(v: &str) -> Cell {
    Cell::Value(Scalar::String(v.into()))
}

// Expected values, computed from the same formulas as the seed data.
fn amount(i: usize) -> String {
    // Trailing zeros are dropped: 1037.50 reads 1037.5, 1075.00 reads 1075.
    if i.is_multiple_of(2) {
        format!("{}", 1000 + i * 75 / 2)
    } else {
        format!("{}.5", 1000 + i * 75 / 2)
    }
}
fn status(i: usize) -> &'static str {
    ["open", "paid", "overdue"][i % 3]
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn spec_read_returns_every_type() {
    let live = open().await;
    let page = live
        .read(&query(json!({
            "select": ["invoice_no", "amount", "currency", "payment_status", "due_date",
                       "posted_at", "is_disputed", "line_count"],
            "filter": {"field": "invoice_no", "op": "in", "values": ["INV-0001", "INV-0007", "INV-0010"]},
            "sort": [{"field": "invoice_no", "direction": "asc"}],
            "limit": 10
        })))
        .await
        .unwrap();
    assert_eq!(page.rows.len(), 3);
    assert_eq!(cell(&page, 0, "amount"), s(&amount(1)));
    assert_eq!(cell(&page, 0, "payment_status"), s(status(1)));
    assert_eq!(cell(&page, 0, "due_date"), s("2026-12-02"));
    // 2026-11-01 00:00 +07:00 plus one hour, in UTC.
    assert_eq!(
        cell(&page, 0, "posted_at"),
        s("2026-10-31T18:00:00.000000Z")
    );
    assert_eq!(
        cell(&page, 0, "is_disputed"),
        Cell::Value(Scalar::Bool(false))
    );
    assert_eq!(
        cell(&page, 1, "is_disputed"),
        Cell::Value(Scalar::Bool(true))
    );
    assert_eq!(cell(&page, 2, "due_date"), Cell::Null);
    assert_eq!(
        cell(&page, 0, "line_count"),
        Cell::Value(Scalar::Integer(1))
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn filters_pages_and_nulls() {
    let live = open().await;
    let mut all = Vec::new();
    let mut cursor: Option<Cursor> = None;
    loop {
        let mut q = json!({
            "select": ["invoice_no"],
            "sort": [{"field": "due_date", "direction": "asc"}],
            "limit": 7
        });
        if let Some(c) = &cursor {
            q["cursor"] = json!(c.as_str());
        }
        let page = live.read(&query(q)).await.unwrap();
        all.extend(page.rows.iter().map(|r| r.source_ref.key.clone()));
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(all.len(), 60);
    // Nulls sort lowest: the six rows without a due date come first.
    assert!(all[..6].iter().all(|k| {
        let n: usize = k[4..].parse().unwrap();
        n.is_multiple_of(10)
    }));
    let ks = live
        .keys(json!({
            "select": ["invoice_no"],
            "filter": {"op": "and", "filters": [
                {"field": "currency", "op": "eq", "value": "THB"},
                {"field": "amount", "op": "range", "gte": "1500", "lt": "1700.5"},
                {"field": "posted_at", "op": "range", "gte": "2026-11-01T00:00:00Z"}
            ]},
            "sort": [{"field": "invoice_no", "direction": "asc"}],
            "limit": 50
        }))
        .await;
    assert!(!ks.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn hostile_values_are_data() {
    let live = open().await;
    for v in [
        "x' OR '1'='1",
        "'; DROP TABLE FINANCE.INVOICES; --",
        "\" OR 1=1 --",
    ] {
        let page = live
            .read(&query(json!({
                "select": ["invoice_no"],
                "filter": {"field": "payment_status", "op": "eq", "value": v},
                "limit": 5
            })))
            .await
            .unwrap();
        assert!(page.rows.is_empty(), "{v}");
    }
    assert_eq!(
        live.keys(json!({"select": ["invoice_no"], "limit": 5}))
            .await
            .len(),
        5
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn the_login_cannot_reach_what_it_was_not_granted() {
    setup();
    let r = open_with(
        catalog("FINANCE.INVOICES", key_only()),
        endpoint(port(), RO_USER),
        RO_PASSWORD,
    )
    .await;
    let live = match r {
        Ok(l) => l,
        Err(e) => panic!("open should succeed, the grant is checked on read: {e:?}"),
    };
    let err = live
        .read(&query(json!({"select": ["invoice_no"], "limit": 5})))
        .await
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::SchemaChanged);
    let text = format!("{err:?}");
    for leak in ["INVOICES", "ORA-", "FINANCE", RO_PASSWORD] {
        assert!(!text.contains(leak), "{leak} leaked: {text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn connection_failures_are_classified() {
    setup();
    let bad = open_with(
        catalog("FINANCE.V_INVOICES", invoice_columns()),
        endpoint(port(), RO_USER),
        "wrong-password",
    )
    .await;
    assert_eq!(bad.err().unwrap().category, ErrorCategory::Unauthenticated);
    let closed = open_with(
        catalog("FINANCE.V_INVOICES", invoice_columns()),
        endpoint(1, RO_USER),
        RO_PASSWORD,
    )
    .await;
    assert_eq!(closed.err().unwrap().code, "source_unavailable");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn the_deadline_releases_the_caller_and_the_session_recovers() {
    setup();
    let live = open_with(
        catalog("FINANCE.V_SLOW", key_only()),
        endpoint(port(), RO_USER),
        RO_PASSWORD,
    )
    .await
    .unwrap();
    let started = Instant::now();
    let err = live
        .read_in(
            &ctx(1_000),
            &query(json!({
                "select": ["invoice_no"],
                "sort": [{"field": "invoice_no", "direction": "asc"}],
                "limit": 5
            })),
        )
        .await
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::DeadlineExceeded);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    // Oracle cancels the call server-side; a fresh session serves the next read.
    let healthy = open().await;
    assert_eq!(
        healthy
            .keys(json!({"select": ["invoice_no"], "limit": 3}))
            .await
            .len(),
        3
    );
}
