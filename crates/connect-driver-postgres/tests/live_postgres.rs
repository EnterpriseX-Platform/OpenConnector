//! Tests against a real PostgreSQL. Ignored by default so `cargo test` needs
//! no database. Run against a throwaway server (never a shared one: setup
//! drops and recreates the `finance` schema):
//!
//! ```text
//! CONNECT_TEST_PG_PORT=55432 CONNECT_TEST_PG_ADMIN_PASSWORD=... \
//!   cargo test -p connect-driver-postgres --test live_postgres -- --ignored
//! ```
//!
//! The TLS tests additionally need `CONNECT_TEST_PG_TLS_PORT` and
//! `CONNECT_TEST_PG_TLS_CA` (a PEM file) for a server with `ssl=on` whose
//! certificate names `localhost` and `127.0.0.1`.

use connect_adapter_sql::{PoolConfig, SqlCatalog, SqlConnector};
use connect_contracts::manifest::AuthMode;
use connect_contracts::*;
use connect_driver_postgres::PostgresDriver;
use connect_sdk::*;
use serde_json::{json, Value};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

const RO_USER: &str = "connect_ro";
const RO_PASSWORD: &str = "ro-test-password-1";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name} to run the live PostgreSQL tests"))
}
fn port() -> u16 {
    env("CONNECT_TEST_PG_PORT").parse().unwrap()
}

// ---- fixture ---------------------------------------------------------------------

const SETUP_SQL: &str = r#"
DROP SCHEMA IF EXISTS finance CASCADE;
CREATE SCHEMA finance;
CREATE TABLE finance.invoices (
  invoice_no     varchar(20) PRIMARY KEY,
  supplier       text NOT NULL,
  amount         numeric(18,2) NOT NULL,
  currency       char(3) NOT NULL,
  payment_status text NOT NULL,
  due_date       date,
  posted_at      timestamptz NOT NULL,
  is_disputed    boolean NOT NULL,
  line_count     integer
);
INSERT INTO finance.invoices
SELECT 'INV-' || lpad(i::text, 4, '0'),
       'Supplier ' || (i % 5),
       1000 + i * 37.5,
       CASE WHEN i % 2 = 0 THEN 'THB' ELSE 'USD' END,
       CASE i % 3 WHEN 0 THEN 'open' WHEN 1 THEN 'paid' ELSE 'overdue' END,
       CASE WHEN i % 10 = 0 THEN NULL ELSE DATE '2026-12-01' + i END,
       TIMESTAMPTZ '2026-11-01 00:00:00+07' + i * interval '1 hour',
       i % 7 = 0,
       CASE WHEN i % 13 = 0 THEN NULL ELSE i % 5 END
FROM generate_series(1, 60) AS i;
CREATE VIEW finance.v_invoices AS SELECT * FROM finance.invoices;
CREATE TABLE finance.audit_log (id serial PRIMARY KEY);
CREATE FUNCTION finance.log_hit() RETURNS int LANGUAGE sql VOLATILE AS
  $$ INSERT INTO finance.audit_log DEFAULT VALUES RETURNING id $$;
CREATE VIEW finance.v_writer AS
  SELECT invoice_no, finance.log_hit()::text AS note FROM finance.invoices;
CREATE VIEW finance.v_slow AS
  SELECT invoice_no FROM finance.invoices, pg_sleep(3);
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'connect_ro') THEN
    CREATE ROLE connect_ro LOGIN;
  END IF;
END $$;
ALTER ROLE connect_ro PASSWORD 'ro-test-password-1';
GRANT USAGE ON SCHEMA finance TO connect_ro;
GRANT SELECT ON finance.v_invoices, finance.v_writer, finance.v_slow TO connect_ro;
-- Deliberately able to write, to prove the *session* is what blocks it.
GRANT INSERT ON finance.audit_log TO connect_ro;
GRANT USAGE ON SEQUENCE finance.audit_log_id_seq TO connect_ro;
GRANT EXECUTE ON FUNCTION finance.log_hit() TO connect_ro;
-- For the connection reuse tests.
CREATE VIEW finance.v_session AS SELECT pg_backend_pid()::text AS invoice_no;
CREATE FUNCTION finance.take_lock() RETURNS text LANGUAGE sql VOLATILE AS
  $$ SELECT pg_backend_pid()::text FROM pg_advisory_lock(4242) $$;
CREATE VIEW finance.v_locker AS SELECT finance.take_lock() AS invoice_no;
GRANT SELECT ON finance.v_session, finance.v_locker TO connect_ro;
GRANT EXECUTE ON FUNCTION finance.take_lock() TO connect_ro;
"#;

async fn admin() -> tokio_postgres::Client {
    let (client, conn) = tokio_postgres::connect(
        &format!(
            "host=127.0.0.1 port={} user=postgres password={} dbname=postgres",
            port(),
            env("CONNECT_TEST_PG_ADMIN_PASSWORD")
        ),
        tokio_postgres::NoTls,
    )
    .await
    .expect("admin connection");
    tokio::spawn(conn);
    client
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
                admin().await.batch_execute(SETUP_SQL).await.expect("setup");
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
    json!({"host": "127.0.0.1", "port": port, "database": "postgres", "user": user, "tls": "disable"})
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
    let connector = SqlConnector::new(cat, Arc::new(PostgresDriver)).unwrap();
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
#[ignore = "needs a live PostgreSQL; see module docs"]
async fn spec_read_against_real_postgres() {
    let l = open().await;
    let q = query(json!({
        "select": ["invoice_no", "amount", "currency", "payment_status", "due_date"],
        "filter": {"field": "payment_status", "op": "eq", "value": "open"},
        "sort": [{"field": "due_date", "direction": "asc"}],
        "limit": 100
    }));
    let page = l.read(&q).await.unwrap();
    // Open invoices are every third one: 3, 6, ... 60. Null due dates (30, 60)
    // sort first, then by date, which is ascending in i.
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
#[ignore = "needs a live PostgreSQL; see module docs"]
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
    for (i, null_due, null_lines) in [(1, false, false), (10, true, false), (13, false, true)] {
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
        // `char(3)` stays exactly three characters.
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
        assert_eq!(null_due, cell(&page, 0, "due_date") == Cell::Null);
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
#[ignore = "needs a live PostgreSQL; see module docs"]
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
            // 1000 + 37.5 i >= 2000 and < 2500  =>  i in 27 ..= 39
            "decimal range, no trailing zeros in the bound",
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
            // 2026-12-01 + i days: 12-05 is invoice 4 ... 12-09 is invoice 8.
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
#[ignore = "needs a live PostgreSQL; see module docs"]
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
    // Six null due dates (10,20,...,60) last; ties broken by key ascending.
    assert_eq!(
        desc[n - 6..],
        [10, 20, 30, 40, 50, 60].map(inv),
        "nulls last descending"
    );
}

#[tokio::test]
#[ignore = "needs a live PostgreSQL; see module docs"]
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
#[ignore = "needs a live PostgreSQL; see module docs"]
async fn hostile_values_are_just_data() {
    let l = open().await;
    for h in [
        "x'; DROP TABLE finance.invoices; --",
        "' OR '1'='1",
        "\" OR \"1\"=\"1",
        "\\'; DELETE FROM finance.invoices; --",
        "open' UNION SELECT current_user --",
        "%",
        "",
    ] {
        let q = json!({"select": ["invoice_no"], "filter": {"op": "or", "filters": [
            {"field": "payment_status", "op": "eq", "value": h},
            {"field": "supplier", "op": "in", "values": [h, "no-such"]}]}});
        assert!(l.keys(q).await.is_empty(), "{h:?} matched rows");
    }
    // The data is intact, and nothing was written.
    let a = admin().await;
    let n: i64 = a
        .query_one("SELECT count(*) FROM finance.invoices", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 60);
    let n: i64 = a
        .query_one("SELECT count(*) FROM finance.audit_log", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 0);
}

#[tokio::test]
#[ignore = "needs a live PostgreSQL; see module docs"]
async fn a_view_that_writes_is_stopped_by_the_read_only_transaction() {
    setup();
    let l = open_with(
        catalog("finance.v_writer", key_only()),
        endpoint(port(), RO_USER),
        RO_PASSWORD,
    )
    .await
    .unwrap();
    let e = l
        .read(&query(json!({"select": ["invoice_no"]})))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::Internal);
    assert_eq!(e.message, "Internal error.");
    let n: i64 = admin()
        .await
        .query_one("SELECT count(*) FROM finance.audit_log", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 0, "the write was blocked, not merely hidden");
}

#[tokio::test]
#[ignore = "needs a live PostgreSQL; see module docs"]
async fn the_deadline_stops_the_database_not_just_the_caller() {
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
    assert!(started.elapsed() < Duration::from_millis(1_500));

    // statement_timeout fires on the server shortly after; nothing keeps running.
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let running: i64 = admin()
        .await
        .query_one(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE usename = 'connect_ro' AND state = 'active' AND query LIKE '%v_slow%'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(running, 0, "the slow query was cancelled server-side");
    // The same session is still usable afterwards.
    l.session.health(&ctx(2_000)).await.unwrap();
}

#[tokio::test]
#[ignore = "needs a live PostgreSQL; see module docs"]
async fn source_failures_map_to_categories_without_leaking() {
    setup();
    let cat = || catalog("finance.v_invoices", invoice_columns());
    let q = query(json!({"select": ["invoice_no"]}));

    // Wrong password.
    let e = open_with(cat(), endpoint(port(), RO_USER), "wrong")
        .await
        .err()
        .unwrap();
    assert_eq!(e.category, ErrorCategory::Unauthenticated);

    // Nothing listening.
    let e = open_with(cat(), endpoint(1, RO_USER), RO_PASSWORD)
        .await
        .err()
        .unwrap();
    assert_eq!(e.category, ErrorCategory::SourceUnavailable);

    // A view that no longer exists, and one the role may not read, both look
    // like a schema change, with no database text.
    let a = admin().await;
    a.batch_execute(
        "CREATE OR REPLACE VIEW finance.v_tmp AS SELECT invoice_no FROM finance.invoices;
         GRANT SELECT ON finance.v_tmp TO connect_ro;",
    )
    .await
    .unwrap();
    let gone = open_with(
        catalog("finance.v_tmp", key_only()),
        endpoint(port(), RO_USER),
        RO_PASSWORD,
    )
    .await
    .unwrap();
    assert!(gone.read(&q).await.is_ok());
    a.batch_execute("DROP VIEW finance.v_tmp").await.unwrap();
    let denied_table = open_with(
        catalog("finance.invoices", key_only()),
        endpoint(port(), RO_USER),
        RO_PASSWORD,
    )
    .await
    .unwrap();
    for l in [gone, denied_table] {
        let e = l.read(&q).await.unwrap_err();
        assert_eq!(e.category, ErrorCategory::SchemaChanged);
        let shown = serde_json::to_string(&e).unwrap().to_lowercase();
        for secret in [
            "finance",
            "v_tmp",
            "permission",
            "relation",
            "invoices",
            RO_PASSWORD,
        ] {
            assert!(!shown.contains(secret), "leaked {secret}: {shown}");
        }
    }
}

#[tokio::test]
#[ignore = "needs a live PostgreSQL; see module docs"]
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
#[ignore = "needs a live PostgreSQL; see module docs"]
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

fn tls_endpoint(host: &str, ca: Option<String>) -> Value {
    let mut v = json!({
        "host": host,
        "port": env("CONNECT_TEST_PG_TLS_PORT").parse::<u16>().unwrap(),
        "database": "postgres", "user": RO_USER, "tls": "require"
    });
    if let Some(ca) = ca {
        v["ca_pem"] = json!(ca);
    }
    v
}

fn tls_ca() -> String {
    std::fs::read_to_string(env("CONNECT_TEST_PG_TLS_CA")).unwrap()
}

#[tokio::test]
#[ignore = "needs a live PostgreSQL with TLS; see module docs"]
async fn tls_verifies_the_server_certificate_and_host_name() {
    setup_tls().await;
    let cat = || catalog("finance.v_invoices", invoice_columns());
    let q = query(json!({"select": ["invoice_no"], "limit": 3}));

    // Trusted CA and matching name: works, and the connection is encrypted.
    let ok = open_with(
        cat(),
        tls_endpoint("localhost", Some(tls_ca())),
        RO_PASSWORD,
    )
    .await
    .unwrap();
    assert_eq!(ok.read(&q).await.unwrap().rows.len(), 3);
    let ssl: i64 = tls_admin()
        .await
        .query_one(
            "SELECT count(*) FROM pg_stat_activity a JOIN pg_stat_ssl s USING (pid) \
             WHERE a.application_name = 'enterprisex-connect' AND s.ssl",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(ssl >= 1, "the session is TLS-encrypted");
    let ip = open_with(
        cat(),
        tls_endpoint("127.0.0.1", Some(tls_ca())),
        RO_PASSWORD,
    )
    .await
    .unwrap();
    assert!(ip.read(&q).await.is_ok());

    // Certificate not trusted (OS roots do not include the test CA): refused.
    let e = open_with(cat(), tls_endpoint("localhost", None), RO_PASSWORD)
        .await
        .err()
        .unwrap();
    assert_eq!(e.category, ErrorCategory::SourceUnavailable);
}

async fn tls_admin() -> tokio_postgres::Client {
    let (client, conn) = tokio_postgres::connect(
        &format!(
            "host=127.0.0.1 port={} user=postgres password={} dbname=postgres",
            env("CONNECT_TEST_PG_TLS_PORT"),
            env("CONNECT_TEST_PG_ADMIN_PASSWORD")
        ),
        tokio_postgres::NoTls,
    )
    .await
    .expect("tls server admin connection");
    tokio::spawn(conn);
    client
}

async fn setup_tls() {
    let a = tls_admin().await;
    let n: i64 = a
        .query_one(
            "SELECT count(*) FROM pg_namespace WHERE nspname = 'finance'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    if n == 0 {
        a.batch_execute(SETUP_SQL).await.expect("tls setup");
    }
}

/// A reachable server, a CA we trust, but a certificate issued to another
/// name: the connection must still be refused. Needs a server on
/// `CONNECT_TEST_PG_BADNAME_PORT` whose certificate (also given in
/// `CONNECT_TEST_PG_BADNAME_CA`) does not name `localhost` or `127.0.0.1`.
#[tokio::test]
#[ignore = "needs a live PostgreSQL with a mismatched certificate; see module docs"]
async fn tls_rejects_a_trusted_certificate_issued_for_another_name() {
    setup();
    let ca = std::fs::read_to_string(env("CONNECT_TEST_PG_BADNAME_CA")).unwrap();
    let port: u16 = env("CONNECT_TEST_PG_BADNAME_PORT").parse().unwrap();
    for host in ["localhost", "127.0.0.1"] {
        let ep = json!({"host": host, "port": port, "database": "postgres",
                        "user": RO_USER, "tls": "require", "ca_pem": ca});
        let e = open_with(
            catalog("finance.v_invoices", invoice_columns()),
            ep,
            RO_PASSWORD,
        )
        .await
        .err()
        .expect("must not connect");
        assert_eq!(e.category, ErrorCategory::SourceUnavailable, "{host}");
    }
    // Control: the same server is reachable and speaks TLS; only the name check stops us.
    let admin = tokio_postgres::connect(
        &format!(
            "host=127.0.0.1 port={port} user=postgres password={} dbname=postgres",
            env("CONNECT_TEST_PG_ADMIN_PASSWORD")
        ),
        tokio_postgres::NoTls,
    )
    .await;
    assert!(admin.is_ok(), "server is reachable");
}

// ---- connection reuse ------------------------------------------------------------

fn pooled(relation: &str, idle: Duration) -> SqlConnector {
    let limits = PoolConfig {
        idle_timeout: idle,
        ..PoolConfig::default()
    };
    SqlConnector::new(catalog(relation, key_only()), Arc::new(PostgresDriver))
        .unwrap()
        .with_pool(limits)
        .unwrap()
}

/// One request: connect, read the first key, close.
async fn one_request(c: &SqlConnector) -> Result<String, ConnectError> {
    let cfg = config(c, endpoint(port(), RO_USER));
    let ctx = ctx(5_000);
    let session = c.connect(&ctx, &cfg, SecretValue::new(RO_PASSWORD)).await?;
    let q = query(json!({"select": ["invoice_no"], "limit": 1}));
    let page = session.read(&ctx, &c.manifest().capabilities[0], &q).await;
    session.close().await;
    Ok(page?.rows[0].source_ref.key.clone())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a live PostgreSQL; see module docs"]
async fn reuse_keeps_one_session_and_survives_a_killed_one() {
    setup();
    let c = pooled("finance.v_session", Duration::from_secs(60));
    let first = one_request(&c).await.unwrap();
    for _ in 0..5 {
        assert_eq!(one_request(&c).await.unwrap(), first, "same server session");
    }
    assert_eq!(c.pool_stats().unwrap().opened, 1);
    // The server drops the idle session; the caller must not notice.
    kill(&first).await;
    let next = one_request(&c).await.unwrap();
    assert_eq!(c.pool_stats().unwrap().opened, 2);
    assert_eq!(one_request(&c).await.unwrap(), next);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a live PostgreSQL; see module docs"]
async fn reuse_is_faster_than_reconnecting() {
    setup();
    let c = pooled("finance.v_invoices", Duration::from_secs(60));
    let fresh = SqlConnector::new(
        catalog("finance.v_invoices", key_only()),
        Arc::new(PostgresDriver),
    );
    let fresh = fresh.unwrap();
    one_request(&c).await.unwrap();
    let mut took = [Duration::ZERO; 2];
    for (t, conn) in took.iter_mut().zip([&fresh, &c]) {
        let started = Instant::now();
        for _ in 0..50 {
            one_request(conn).await.unwrap();
        }
        *t = started.elapsed() / 50;
    }
    println!(
        "per request: new connection {:?}, reused {:?}",
        took[0], took[1]
    );
    assert_eq!(c.pool_stats().unwrap().opened, 1);
    assert!(took[1] < took[0]);
}

async fn kill(session: &str) {
    let killed: bool = admin()
        .await
        .query_one("SELECT pg_terminate_backend($1::text::int)", &[&session])
        .await
        .unwrap()
        .get(0);
    assert!(killed);
    tokio::time::sleep(Duration::from_millis(200)).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a live PostgreSQL; see module docs"]
async fn reuse_starts_from_a_clean_read_only_session() {
    setup();
    // This view leaves a session-level lock behind, which a rollback keeps.
    let c = pooled("finance.v_locker", Duration::from_secs(60));
    let admin = admin().await;
    let locks = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = 4242";
    let pid = one_request(&c).await.unwrap();
    let held: i64 = admin.query_one(locks, &[]).await.unwrap().get(0);
    assert_eq!(
        held, 1,
        "the lock outlives the request, so reset has work to do"
    );

    // Same connection, reset on checkout and not used further.
    let cfg = config(&c, endpoint(port(), RO_USER));
    let session = c
        .connect(&ctx(5_000), &cfg, SecretValue::new(RO_PASSWORD))
        .await
        .unwrap();
    assert_eq!(c.pool_stats().unwrap().reused, 1, "session {pid}");
    let held: i64 = admin.query_one(locks, &[]).await.unwrap().get(0);
    assert_eq!(held, 0);
    session.close().await;

    // Read-only still holds on a reused session: the write is refused.
    let columns = json!({
        "invoice_no": {"column": "invoice_no", "type": "string"},
        "note": {"column": "note", "type": "string"}
    });
    let c = SqlConnector::new(
        catalog("finance.v_writer", columns),
        Arc::new(PostgresDriver),
    )
    .unwrap()
    .with_pool(PoolConfig::default())
    .unwrap();
    let cfg = config(&c, endpoint(port(), RO_USER));
    c.connect(&ctx(5_000), &cfg, SecretValue::new(RO_PASSWORD))
        .await
        .unwrap()
        .close()
        .await;
    let session = c
        .connect(&ctx(5_000), &cfg, SecretValue::new(RO_PASSWORD))
        .await
        .unwrap();
    assert_eq!(c.pool_stats().unwrap().reused, 1);
    let q = query(json!({"select": ["invoice_no", "note"], "limit": 1}));
    let cap = &c.manifest().capabilities[0];
    assert!(session.read(&ctx(5_000), cap, &q).await.is_err());
    session.close().await;
    assert_eq!(c.pool_stats().unwrap().idle, 0, "closed after the error");
    let n: i64 = admin
        .query_one("SELECT count(*) FROM finance.audit_log", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 0);
}

// ---- the shared conformance kit ---------------------------------------------------

const KIT_USER: &str = "connect_kit";
const KIT_PASSWORD: &str = "kit-test-password-1";

/// The kit's own copy of the data and its own login, so its fault hooks
/// (blocking the login, locking the table) cannot disturb the other tests.
const KIT_SQL: &str = r#"
CREATE TABLE finance.kit_invoices AS SELECT * FROM finance.invoices;
CREATE VIEW finance.v_kit_invoices AS SELECT * FROM finance.kit_invoices;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'connect_kit') THEN
    CREATE ROLE connect_kit LOGIN;
  END IF;
END $$;
ALTER ROLE connect_kit LOGIN PASSWORD 'kit-test-password-1';
GRANT USAGE ON SCHEMA finance TO connect_kit;
GRANT SELECT ON finance.v_kit_invoices TO connect_kit;
"#;

/// Run admin SQL from a synchronous hook, on a thread with its own runtime.
fn admin_now(sql: &'static str) {
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async { admin().await.batch_execute(sql).await.expect(sql) });
    })
    .join()
    .unwrap();
}

/// Holds an exclusive lock on the kit's table until dropped, so reads wait.
struct TableLock {
    stop: std::sync::mpsc::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}

impl TableLock {
    fn take() -> Self {
        let (stop, stopped) = std::sync::mpsc::channel();
        let (ready, is_ready) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let a = admin().await;
                    a.batch_execute(
                        "BEGIN; LOCK TABLE finance.kit_invoices IN ACCESS EXCLUSIVE MODE",
                    )
                    .await
                    .expect("lock");
                    ready.send(()).unwrap();
                    let _ = stopped.recv();
                    a.batch_execute("ROLLBACK").await.expect("unlock");
                });
        });
        is_ready.recv().expect("lock taken");
        Self { stop, thread }
    }
    fn release(self) {
        let _ = self.stop.send(());
        self.thread.join().unwrap();
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL"]
async fn postgres_passes_the_conformance_kit() {
    setup();
    admin_now(KIT_SQL);
    let connector = SqlConnector::new(
        catalog("finance.v_kit_invoices", invoice_columns()),
        Arc::new(PostgresDriver),
    )
    .unwrap();
    let cfg = config(&connector, endpoint(port(), KIT_USER));
    let lock = Arc::new(std::sync::Mutex::new(None::<TableLock>));
    let subject = connect_conformance::Subject {
        name: "sql.view on PostgreSQL".into(),
        connector: Arc::new(connector),
        config: cfg,
        credential: KIT_PASSWORD.into(),
        invalid_credential: Some("not-the-kit-password".into()),
        evaluates_queries: true,
        hooks: connect_conformance::Hooks {
            fail_source: Some(Box::new(|on| {
                admin_now(if on {
                    "ALTER ROLE connect_kit NOLOGIN; \
                     SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                     WHERE usename = 'connect_kit'"
                } else {
                    "ALTER ROLE connect_kit LOGIN"
                })
            })),
            slow_source: Some(Box::new(move |on| {
                let mut held = lock.lock().unwrap();
                if on {
                    *held = Some(TableLock::take());
                } else if let Some(l) = held.take() {
                    l.release();
                }
            })),
            // The connector's schema fingerprint comes from its catalog, so
            // a change in the database alone is not a schema change to it.
            drift_schema: None,
        },
    };
    let report = connect_conformance::run(&subject).await;
    println!("{report}");
    report.assert_conforms(&["fault.schema_drift"]);
}
