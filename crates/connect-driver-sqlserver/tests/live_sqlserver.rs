//! Tests against a real SQL Server. Ignored by default so `cargo test` needs
//! no database. Run against a throwaway server (never a shared one: setup drops
//! and recreates the `connect_test` database):
//!
//! ```text
//! CONNECT_TEST_MS_PORT=51433 CONNECT_TEST_MS_SA_PASSWORD=... \
//!   cargo test -p connect-driver-sqlserver --test live_sqlserver -- --ignored
//! ```
//!
//! The TLS tests additionally need `CONNECT_TEST_MS_TLS_PORT` and
//! `CONNECT_TEST_MS_TLS_CA` (a PEM file with the single issuing CA) for a
//! server whose certificate names `localhost` and `127.0.0.1`, and
//! `CONNECT_TEST_MS_BADNAME_PORT` for one whose certificate (same CA) names
//! only `other.example`. Both servers need the same SA password.

use connect_adapter_sql::{SqlCatalog, SqlConnector};
use connect_contracts::manifest::AuthMode;
use connect_contracts::*;
use connect_driver_sqlserver::SqlServerDriver;
use connect_sdk::*;
use serde_json::{json, Value};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};
use tiberius::{AuthMethod, Client, Config, EncryptionLevel};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

const RO_USER: &str = "connect_ro";
const RO_PASSWORD: &str = "Ro-test-password-1!";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name} to run the live SQL Server tests"))
}
fn port() -> u16 {
    env("CONNECT_TEST_MS_PORT").parse().unwrap()
}

// ---- fixture ---------------------------------------------------------------------

/// Batches separated by `GO` lines, as in sqlcmd.
const SETUP_SQL: &str = r#"
IF DB_ID('connect_test') IS NOT NULL
BEGIN
  ALTER DATABASE connect_test SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
  DROP DATABASE connect_test;
END
GO
CREATE DATABASE connect_test
GO
USE connect_test
GO
CREATE SCHEMA finance
GO
CREATE TABLE finance.invoices (
  invoice_no     varchar(20) PRIMARY KEY,
  supplier       nvarchar(100) NOT NULL,
  amount         decimal(18,2) NOT NULL,
  currency       char(3) NOT NULL,
  payment_status varchar(20) NOT NULL,
  due_date       date NULL,
  posted_at      datetimeoffset(3) NOT NULL,
  is_disputed    bit NOT NULL,
  line_count     int NULL
)
GO
WITH n AS (SELECT 1 AS i UNION ALL SELECT i + 1 FROM n WHERE i < 60)
INSERT INTO finance.invoices
SELECT 'INV-' + RIGHT('0000' + CAST(i AS varchar(4)), 4),
       'Supplier ' + CAST(i % 5 AS varchar(2)),
       1000 + i * 37.5,
       CASE WHEN i % 2 = 0 THEN 'THB' ELSE 'USD' END,
       CASE i % 3 WHEN 0 THEN 'open' WHEN 1 THEN 'paid' ELSE 'overdue' END,
       CASE WHEN i % 10 = 0 THEN NULL ELSE DATEADD(day, i, CAST('2026-12-01' AS date)) END,
       DATEADD(hour, i, CAST('2026-11-01T00:00:00+07:00' AS datetimeoffset(3))),
       CASE WHEN i % 7 = 0 THEN 1 ELSE 0 END,
       CASE WHEN i % 13 = 0 THEN NULL ELSE i % 5 END
FROM n
GO
CREATE VIEW finance.v_invoices AS SELECT * FROM finance.invoices
GO
CREATE VIEW finance.v_naive AS
  SELECT invoice_no,
         CAST(SWITCHOFFSET(posted_at, '+00:00') AS datetime2(3)) AS posted_at
  FROM finance.invoices
GO
CREATE VIEW finance.v_slow AS
  SELECT CONVERT(varchar(20), ABS(CHECKSUM(NEWID()))) AS invoice_no
  FROM finance.invoices a, finance.invoices b, finance.invoices c,
       finance.invoices d, finance.invoices e
GO
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'connect_ro')
  CREATE LOGIN connect_ro WITH PASSWORD = 'Ro-test-password-1!', CHECK_POLICY = OFF
GO
CREATE USER connect_ro FOR LOGIN connect_ro
GO
GRANT SELECT ON finance.v_invoices TO connect_ro;
GRANT SELECT ON finance.v_naive TO connect_ro;
GRANT SELECT ON finance.v_slow TO connect_ro;
"#;

type Admin = Client<Compat<TcpStream>>;

async fn admin_on(port: u16) -> Admin {
    let mut cfg = Config::new();
    cfg.host("127.0.0.1");
    cfg.port(port);
    cfg.authentication(AuthMethod::sql_server(
        "sa",
        env("CONNECT_TEST_MS_SA_PASSWORD"),
    ));
    cfg.encryption(EncryptionLevel::Off);
    cfg.trust_cert(); // test-only admin connection to a throwaway server
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.expect("tcp");
    Client::connect(cfg, tcp.compat_write())
        .await
        .expect("admin")
}

async fn run_batches(a: &mut Admin, sql: &str) {
    for batch in sql.split("\nGO\n") {
        if batch.trim().is_empty() {
            continue;
        }
        a.simple_query(batch.trim())
            .await
            .unwrap_or_else(|e| panic!("setup batch failed: {e}\n{batch}"))
            .into_results()
            .await
            .unwrap_or_else(|e| panic!("setup batch failed: {e}\n{batch}"));
    }
}

async fn count(a: &mut Admin, sql: &str) -> i64 {
    let row = a
        .simple_query(sql)
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    row.get::<i32, _>(0).unwrap() as i64
}

fn setup() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        std::thread::spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let mut a = admin_on(port()).await;
                run_batches(&mut a, SETUP_SQL).await;
            });
        })
        .join()
        .unwrap();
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
        "invoice_no":     {"column": "invoice_no",     "type": "string"},
        "supplier":       {"column": "supplier",       "type": "string"},
        "amount":         {"column": "amount",         "type": "decimal"},
        "currency":       {"column": "currency",       "type": "string"},
        "payment_status": {"column": "payment_status", "type": "string"},
        "due_date":       {"column": "due_date",       "type": "date"},
        "posted_at":      {"column": "posted_at",      "type": "timestamp"},
        "is_disputed":    {"column": "is_disputed",    "type": "boolean"},
        "line_count":     {"column": "line_count",     "type": "integer"}
    })
}

fn key_only() -> Value {
    json!({"invoice_no": {"column": "invoice_no", "type": "string"}})
}

fn endpoint(port: u16, user: &str) -> Value {
    json!({"host": "127.0.0.1", "port": port, "database": "connect_test", "user": user, "tls": "disable"})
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
    let connector = SqlConnector::new(cat, Arc::new(SqlServerDriver)).unwrap();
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
fn inv(i: usize) -> String {
    format!("INV-{i:04}")
}

// Expected values, computed from the same formulas as the seed data.
fn amount(i: usize) -> String {
    format!("{:.2}", 1000.0 + i as f64 * 37.5)
}
fn currency(i: usize) -> &'static str {
    if i.is_multiple_of(2) {
        "THB"
    } else {
        "USD"
    }
}
fn status(i: usize) -> &'static str {
    ["open", "paid", "overdue"][i % 3]
}
fn due_date(i: usize) -> Option<String> {
    // 2026-12-01 + i days; December plus up to 60 days crosses into Jan/Feb.
    (!i.is_multiple_of(10)).then(|| {
        let (mut y, mut m, mut day) = (2026, 12, 1 + i as u32);
        let dim = |m: u32| match m {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            2 => 28,
            _ => 30,
        };
        while day > dim(m) {
            day -= dim(m);
            m += 1;
            if m > 12 {
                m = 1;
                y += 1;
            }
        }
        format!("{y:04}-{m:02}-{day:02}")
    })
}

// ---- tests -----------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs a live SQL Server; see module docs"]
async fn spec_read_against_real_sql_server() {
    let l = open().await;
    let q = query(json!({
        "select": ["invoice_no", "amount", "currency", "payment_status", "due_date"],
        "filter": {"field": "payment_status", "op": "eq", "value": "open"},
        "sort": [{"field": "due_date", "direction": "asc"}],
        "limit": 100
    }));
    let page = l.read(&q).await.unwrap();
    let mut want: Vec<usize> = vec![30, 60];
    want.extend((1..=20).map(|k| k * 3).filter(|i| i % 10 != 0));
    let got: Vec<_> = page.rows.iter().map(|r| r.source_ref.key.clone()).collect();
    assert_eq!(got, want.iter().map(|i| inv(*i)).collect::<Vec<_>>());
    assert_eq!(cell(&page, 0, "due_date"), Cell::Null);
    assert_eq!(cell(&page, 2, "due_date"), s(&due_date(3).unwrap()));
    assert_eq!(cell(&page, 2, "amount"), s(&amount(3)));
    assert_eq!(cell(&page, 2, "currency"), s(currency(3)));
    assert!(page.complete && page.next_cursor.is_none());
}

#[tokio::test]
#[ignore = "needs a live SQL Server; see module docs"]
async fn every_registered_type_round_trips() {
    let l = open().await;
    let all = [
        "invoice_no",
        "supplier",
        "amount",
        "currency",
        "payment_status",
        "due_date",
        "posted_at",
        "is_disputed",
        "line_count",
    ];
    for (i, null_lines) in [(1, false), (10, false), (13, true)] {
        let page = l
            .read(&query(json!({
                "select": all,
                "filter": {"field": "invoice_no", "op": "eq", "value": inv(i)}
            })))
            .await
            .unwrap();
        assert_eq!(page.rows.len(), 1, "INV {i}");
        assert_eq!(
            cell(&page, 0, "supplier"),
            s(&format!("Supplier {}", i % 5))
        );
        assert_eq!(cell(&page, 0, "amount"), s(&amount(i)));
        assert_eq!(cell(&page, 0, "currency"), s(currency(i)));
        assert_eq!(cell(&page, 0, "payment_status"), s(status(i)));
        assert_eq!(
            cell(&page, 0, "due_date"),
            due_date(i).map_or(Cell::Null, |d| s(&d)),
            "due_date {i}"
        );
        assert_eq!(
            cell(&page, 0, "is_disputed"),
            Cell::Value(Scalar::Bool(i % 7 == 0))
        );
        assert_eq!(
            cell(&page, 0, "line_count"),
            if null_lines {
                Cell::Null
            } else {
                Cell::Value(Scalar::Integer((i % 5) as i64))
            }
        );
    }
    // 2026-11-01 00:00 +07:00 is 2026-10-31T17:00:00Z; plus 1h and 8h.
    let p = l
        .read(&query(json!({
            "select": ["posted_at"],
            "filter": {"field": "invoice_no", "op": "in", "values": [inv(1), inv(8)]},
            "sort": [{"field": "posted_at", "direction": "asc"}]
        })))
        .await
        .unwrap();
    assert_eq!(cell(&p, 0, "posted_at"), s("2026-10-31T18:00:00.000000Z"));
    assert_eq!(cell(&p, 1, "posted_at"), s("2026-11-01T01:00:00.000000Z"));
}

#[tokio::test]
#[ignore = "needs a live SQL Server; see module docs"]
async fn a_naive_datetime2_column_is_read_as_utc() {
    setup();
    let l = open_with(
        catalog(
            "finance.v_naive",
            json!({
                "invoice_no": {"column": "invoice_no", "type": "string"},
                "posted_at":  {"column": "posted_at",  "type": "timestamp"}
            }),
        ),
        endpoint(port(), RO_USER),
        RO_PASSWORD,
    )
    .await
    .unwrap();
    let p = l
        .read(&query(json!({
            "select": ["posted_at"],
            "filter": {"field": "posted_at", "op": "range",
                       "gte": "2026-10-31T18:00:00Z", "lt": "2026-10-31T20:00:00Z"},
            "sort": [{"field": "posted_at", "direction": "asc"}]
        })))
        .await
        .unwrap();
    assert_eq!(p.rows.len(), 2);
    assert_eq!(cell(&p, 0, "posted_at"), s("2026-10-31T18:00:00.000000Z"));
    assert_eq!(cell(&p, 1, "posted_at"), s("2026-10-31T19:00:00.000000Z"));
}

#[tokio::test]
#[ignore = "needs a live SQL Server; see module docs"]
async fn filters_select_exactly_the_expected_rows() {
    let l = open().await;
    let ids = |f: &dyn Fn(usize) -> bool| -> Vec<String> {
        (1..=60).filter(|i| f(*i)).map(inv).collect()
    };
    let sel = |filter: Value| json!({"select": ["invoice_no"], "filter": filter, "limit": 200});
    let cases: Vec<(&str, Value, Vec<String>)> = vec![
        (
            "eq string",
            json!({"field": "currency", "op": "eq", "value": "THB"}),
            ids(&|i| i % 2 == 0),
        ),
        (
            "in",
            json!({"field": "supplier", "op": "in", "values": ["Supplier 0", "Supplier 3"]}),
            ids(&|i| i % 5 == 0 || i % 5 == 3),
        ),
        (
            "decimal range",
            json!({"field": "amount", "op": "range", "gte": "2000", "lt": "2500"}),
            ids(&|i| (27..=39).contains(&i)),
        ),
        (
            "decimal eq numeric-equal",
            json!({"field": "amount", "op": "eq", "value": "1075"}),
            ids(&|i| i == 2),
        ),
        (
            "boolean",
            json!({"field": "is_disputed", "op": "eq", "value": true}),
            ids(&|i| i % 7 == 0),
        ),
        (
            "integer",
            json!({"field": "line_count", "op": "eq", "value": 3}),
            ids(&|i| i % 13 != 0 && i % 5 == 3),
        ),
        (
            "date range skips nulls",
            json!({"field": "due_date", "op": "range", "gte": "2026-12-05", "lte": "2026-12-09"}),
            ids(&|i| (4..=8).contains(&i)),
        ),
        (
            "timestamp range",
            json!({"field": "posted_at", "op": "range", "gt": "2026-10-31T18:00:00Z", "lte": "2026-10-31T21:00:00Z"}),
            ids(&|i| (2..=4).contains(&i)),
        ),
        (
            "and/or nesting",
            json!({"op": "and", "filters": [
                {"field": "currency", "op": "eq", "value": "THB"},
                {"op": "or", "filters": [
                    {"field": "payment_status", "op": "eq", "value": "open"},
                    {"field": "is_disputed", "op": "eq", "value": true}]}]}),
            ids(&|i| i % 2 == 0 && (i % 3 == 0 || i % 7 == 0)),
        ),
    ];
    for (name, filter, want) in cases {
        let got = l.keys(sel(filter)).await;
        assert_eq!(got, want, "{name}");
    }
}

#[tokio::test]
#[ignore = "needs a live SQL Server; see module docs"]
async fn nulls_sort_lowest_in_both_directions() {
    let l = open().await;
    let asc = l
        .keys(json!({"select": ["invoice_no"], "sort": [{"field": "due_date", "direction": "asc"}], "limit": 3}))
        .await;
    assert_eq!(asc[..2], [inv(10), inv(20)], "nulls first ascending");
    let desc = l
        .keys(json!({"select": ["invoice_no"], "sort": [{"field": "due_date", "direction": "desc"}], "limit": 200}))
        .await;
    let n = desc.len();
    assert_eq!(n, 60);
    assert_eq!(
        desc[n - 6..],
        [10, 20, 30, 40, 50, 60].map(inv),
        "nulls last descending"
    );
}

#[tokio::test]
#[ignore = "needs a live SQL Server; see module docs"]
async fn paging_walks_every_row_once_in_order() {
    let l = open().await;
    let base = json!({
        "select": ["invoice_no"],
        "sort": [{"field": "amount", "direction": "desc"}],
        "limit": 7
    });
    let mut q = base.clone();
    let mut seen = vec![];
    for _ in 0..20 {
        let page = l.read(&query(q.clone())).await.unwrap();
        seen.extend(page.rows.iter().map(|r| r.source_ref.key.clone()));
        match page.next_cursor {
            Some(c) => q["cursor"] = json!(c.as_str()),
            None => break,
        }
    }
    assert_eq!(seen, (1..=60).rev().map(inv).collect::<Vec<_>>());
}

#[tokio::test]
#[ignore = "needs a live SQL Server; see module docs"]
async fn hostile_values_are_just_data() {
    let l = open().await;
    for h in [
        "x'; DROP TABLE finance.invoices; --",
        "' OR '1'='1",
        "\" OR \"1\"=\"1",
        "\\'; DELETE FROM finance.invoices; --",
        "open' UNION SELECT SUSER_NAME() --",
        "x'; WAITFOR DELAY '00:00:05'; --",
        "%",
        "",
    ] {
        let q = json!({"select": ["invoice_no"], "filter": {"op": "or", "filters": [
            {"field": "payment_status", "op": "eq", "value": h},
            {"field": "supplier", "op": "in", "values": [h, "no-such"]}]}});
        let started = Instant::now();
        assert!(l.keys(q).await.is_empty(), "{h:?} matched rows");
        assert!(started.elapsed() < Duration::from_secs(3), "{h:?} executed");
    }
    let mut a = admin_on(port()).await;
    a.simple_query("USE connect_test")
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    assert_eq!(
        count(&mut a, "SELECT COUNT(*) FROM finance.invoices").await,
        60
    );
}

#[tokio::test]
#[ignore = "needs a live SQL Server; see module docs"]
async fn the_login_cannot_reach_anything_but_registered_views() {
    setup();
    // The base table is not granted: reads look like a schema change, with no
    // server text.
    let l = open_with(
        catalog("finance.invoices", key_only()),
        endpoint(port(), RO_USER),
        RO_PASSWORD,
    )
    .await
    .unwrap();
    let e = l
        .read(&query(json!({"select": ["invoice_no"]})))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::SchemaChanged);
    let shown = serde_json::to_string(&e).unwrap().to_lowercase();
    for secret in ["finance", "invoices", "permission", "denied", RO_PASSWORD] {
        assert!(
            !shown.contains(&secret.to_lowercase()),
            "leaked {secret}: {shown}"
        );
    }
}

/// The two tests that run the slow view must not overlap.
static SLOW_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Kill statements on the slow view, and only those.
async fn kill_slow_statements(a: &mut Admin) {
    let rows = a
        .simple_query(
            "SELECT r.session_id FROM sys.dm_exec_requests r \
             CROSS APPLY sys.dm_exec_sql_text(r.sql_handle) t \
             WHERE r.session_id <> @@SPID AND t.text LIKE '%v[_]slow%'",
        )
        .await
        .unwrap()
        .into_first_result()
        .await
        .unwrap();
    for row in rows {
        let id: i16 = row.get(0).unwrap();
        a.simple_query(format!("KILL {id}"))
            .await
            .unwrap()
            .into_results()
            .await
            .unwrap();
    }
}

async fn running_slow_statements(a: &mut Admin) -> i64 {
    count(
        a,
        "SELECT COUNT(*) FROM sys.dm_exec_requests r \
         CROSS APPLY sys.dm_exec_sql_text(r.sql_handle) t \
         WHERE r.session_id <> @@SPID AND t.text LIKE '%v[_]slow%'",
    )
    .await
}

/// SQL Server cannot cancel from this client, so the caller is released at the
/// deadline while a CPU-bound statement keeps running. This test documents that
/// limit by observation; `max_query_cost` (next test) is the mitigation.
#[tokio::test]
#[ignore = "needs a live SQL Server; see module docs"]
async fn the_deadline_releases_the_caller_and_the_session_recovers() {
    let _serial = SLOW_LOCK.lock().await;
    setup();
    let l = open_with(
        catalog("finance.v_slow", key_only()),
        endpoint(port(), RO_USER),
        RO_PASSWORD,
    )
    .await
    .unwrap();
    let started = Instant::now();
    let e = l
        .read_in(&ctx(500), &query(json!({"select": ["invoice_no"]})))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::DeadlineExceeded);
    assert!(
        started.elapsed() < Duration::from_millis(2_000),
        "{:?}",
        started.elapsed()
    );
    // The same session reconnects and works afterwards.
    l.session.health(&ctx(5_000)).await.unwrap();
    // Clean up the statement the server is still running.
    let mut a = admin_on(port()).await;
    let n = running_slow_statements(&mut a).await;
    eprintln!("statements still running on the server after the deadline: {n}");
    kill_slow_statements(&mut a).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(running_slow_statements(&mut a).await, 0);
}

#[tokio::test]
#[ignore = "needs a live SQL Server; see module docs"]
async fn the_cost_governor_refuses_an_expensive_statement_before_it_starts() {
    let _serial = SLOW_LOCK.lock().await;
    setup();
    let with_cost = |cost: u32| {
        let mut ep = endpoint(port(), RO_USER);
        ep["max_query_cost"] = json!(cost);
        ep
    };
    let slow = open_with(
        catalog("finance.v_slow", key_only()),
        with_cost(5),
        RO_PASSWORD,
    )
    .await
    .unwrap();
    let started = Instant::now();
    let e = slow
        .read(&query(json!({"select": ["invoice_no"]})))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::DeadlineExceeded);
    assert!(started.elapsed() < Duration::from_secs(2));
    let mut a = admin_on(port()).await;
    assert_eq!(running_slow_statements(&mut a).await, 0, "never started");

    // An ordinary read is well under the same limit, and the limit is applied
    // by the login itself (no extra permission needed).
    let ok = open_with(
        catalog("finance.v_invoices", invoice_columns()),
        with_cost(5),
        RO_PASSWORD,
    )
    .await
    .unwrap();
    let page = ok
        .read(&query(json!({"select": ["invoice_no"], "limit": 5})))
        .await
        .unwrap();
    assert_eq!(page.rows.len(), 5);
}

#[tokio::test]
#[ignore = "needs a live SQL Server; see module docs"]
async fn source_failures_map_to_categories_without_leaking() {
    setup();
    let cat = || catalog("finance.v_invoices", invoice_columns());

    let e = open_with(cat(), endpoint(port(), RO_USER), "wrong")
        .await
        .err()
        .unwrap();
    assert_eq!(e.category, ErrorCategory::Unauthenticated);

    let e = open_with(cat(), endpoint(1, RO_USER), RO_PASSWORD)
        .await
        .err()
        .unwrap();
    assert_eq!(e.category, ErrorCategory::SourceUnavailable);

    // A view dropped after the session opened.
    let mut a = admin_on(port()).await;
    run_batches(
        &mut a,
        "USE connect_test\nGO\nCREATE OR ALTER VIEW finance.v_tmp AS SELECT invoice_no FROM finance.invoices\nGO\nGRANT SELECT ON finance.v_tmp TO connect_ro",
    )
    .await;
    let gone = open_with(
        catalog("finance.v_tmp", key_only()),
        endpoint(port(), RO_USER),
        RO_PASSWORD,
    )
    .await
    .unwrap();
    let q = query(json!({"select": ["invoice_no"]}));
    assert!(gone.read(&q).await.is_ok());
    run_batches(&mut a, "DROP VIEW finance.v_tmp").await;
    let e = gone.read(&q).await.unwrap_err();
    assert_eq!(e.category, ErrorCategory::SchemaChanged);
    let shown = serde_json::to_string(&e).unwrap().to_lowercase();
    for secret in ["v_tmp", "invalid object", "finance", RO_PASSWORD] {
        assert!(
            !shown.contains(&secret.to_lowercase()),
            "leaked {secret}: {shown}"
        );
    }
}

#[tokio::test]
#[ignore = "needs a live SQL Server; see module docs"]
async fn health_and_describe_work_on_a_live_session() {
    let l = open().await;
    let h = l.session.health(&ctx(2_000)).await.unwrap();
    assert_eq!(h.state, HealthState::Healthy);
    let d = l
        .session
        .describe(
            &ctx(2_000),
            &DescribeRequest {
                connection_id: ConnectionId::new("erp-finance").unwrap(),
                entity: FieldName::new("Invoice").unwrap(),
            },
        )
        .await
        .unwrap();
    assert_eq!(d.fields.len(), 9);
}

#[tokio::test]
#[ignore = "needs a live SQL Server; see module docs"]
async fn concurrent_reads_on_one_session_do_not_interleave() {
    let l = Arc::new(open().await);
    let mut tasks = vec![];
    for n in 0..8 {
        let l = l.clone();
        tasks.push(tokio::spawn(async move {
            let want = if n % 2 == 0 { "THB" } else { "USD" };
            let q = query(json!({"select": ["invoice_no", "currency"],
                "filter": {"field": "currency", "op": "eq", "value": want}, "limit": 100}));
            let page = l.read(&q).await.unwrap();
            assert_eq!(page.rows.len(), 30);
            assert!(page
                .rows
                .iter()
                .all(|r| r.values[&FieldName::new("currency").unwrap()] == s(want)));
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
}

// ---- TLS -------------------------------------------------------------------------

fn tls_endpoint(host: &str, port: u16, ca: Option<String>) -> Value {
    let mut v = json!({
        "host": host, "port": port,
        "database": "connect_test", "user": RO_USER, "tls": "require"
    });
    if let Some(ca) = ca {
        v["ca_pem"] = json!(ca);
    }
    v
}

fn tls_ca() -> String {
    std::fs::read_to_string(env("CONNECT_TEST_MS_TLS_CA")).unwrap()
}

async fn setup_on(port: u16) {
    let mut a = admin_on(port).await;
    let n = count(
        &mut a,
        "SELECT COUNT(*) FROM sys.databases WHERE name = 'connect_test'",
    )
    .await;
    if n == 0 {
        run_batches(&mut a, SETUP_SQL).await;
    }
}

#[tokio::test]
#[ignore = "needs a live SQL Server with TLS; see module docs"]
async fn tls_verifies_the_server_certificate_and_host_name() {
    let tls_port: u16 = env("CONNECT_TEST_MS_TLS_PORT").parse().unwrap();
    setup_on(tls_port).await;
    let cat = || catalog("finance.v_invoices", invoice_columns());
    let q = query(json!({"select": ["invoice_no"], "limit": 3}));

    // Trusted CA and matching name: works, and the connection is encrypted.
    let ok = open_with(
        cat(),
        tls_endpoint("localhost", tls_port, Some(tls_ca())),
        RO_PASSWORD,
    )
    .await
    .unwrap();
    assert_eq!(ok.read(&q).await.unwrap().rows.len(), 3);
    let mut a = admin_on(tls_port).await;
    let enc = count(
        &mut a,
        "SELECT COUNT(*) FROM sys.dm_exec_connections c \
         JOIN sys.dm_exec_sessions s ON s.session_id = c.session_id \
         WHERE s.program_name = 'enterprisex-connect' AND c.encrypt_option = 'TRUE'",
    )
    .await;
    assert!(enc >= 1, "the session is TLS-encrypted");
    let ip = open_with(
        cat(),
        tls_endpoint("127.0.0.1", tls_port, Some(tls_ca())),
        RO_PASSWORD,
    )
    .await
    .unwrap();
    assert!(ip.read(&q).await.is_ok());

    // Certificate not trusted (OS roots do not include the test CA): refused.
    let e = open_with(
        cat(),
        tls_endpoint("localhost", tls_port, None),
        RO_PASSWORD,
    )
    .await
    .err()
    .unwrap();
    assert_eq!(e.category, ErrorCategory::SourceUnavailable);
}

#[tokio::test]
#[ignore = "needs a live SQL Server with a mismatched certificate; see module docs"]
async fn tls_rejects_a_trusted_certificate_issued_for_another_name() {
    let port: u16 = env("CONNECT_TEST_MS_BADNAME_PORT").parse().unwrap();
    setup_on(port).await;
    for host in ["localhost", "127.0.0.1"] {
        let e = open_with(
            catalog("finance.v_invoices", invoice_columns()),
            tls_endpoint(host, port, Some(tls_ca())),
            RO_PASSWORD,
        )
        .await
        .err()
        .expect("must not connect");
        assert_eq!(e.category, ErrorCategory::SourceUnavailable, "{host}");
    }
}
