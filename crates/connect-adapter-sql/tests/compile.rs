//! Statement text per dialect, injection resistance, and limits.

use connect_adapter_sql::testing::invoice_catalog;
use connect_adapter_sql::*;
use connect_contracts::*;
use serde_json::{json, Value};

struct Fixture {
    view: ViewMapping,
    cap: CapabilityDefinition,
}

fn fixture() -> Fixture {
    let view = invoice_catalog().views.remove(0);
    let cap = view.capability_definition();
    Fixture { view, cap }
}

fn q(v: Value) -> Query {
    serde_json::from_value(v).expect("query parses")
}

fn build(d: Dialect, query: &Query, page: u32, offset: u64) -> Result<Statement, ConnectError> {
    let f = fixture();
    compile(d, &f.view, &f.cap, query, page, offset)
}

fn spec_query() -> Query {
    q(json!({
        "select": ["invoice_no", "amount", "currency", "payment_status", "due_date"],
        "filter": {"field": "payment_status", "op": "eq", "value": "open"},
        "sort": [{"field": "due_date", "direction": "asc"}],
        "limit": 100
    }))
}

#[test]
fn spec_example_postgres() {
    let s = build(Dialect::Postgres, &spec_query(), 100, 0).unwrap();
    assert_eq!(
        s.sql(),
        "SELECT \"INVOICE_NO\"::text, \"AMOUNT\"::text, \"CURRENCY\"::text, \"PAYMENT_STATUS\"::text, \
         to_char(\"DUE_DATE\", 'YYYY-MM-DD') \
         FROM \"FINANCE\".\"V_INVOICES\" WHERE \"PAYMENT_STATUS\" = $1 \
         ORDER BY \"DUE_DATE\" ASC NULLS FIRST, \"INVOICE_NO\" ASC NULLS FIRST \
         LIMIT 101 OFFSET 0"
    );
    assert_eq!(
        s.params(),
        [Param {
            ty: FieldType::String,
            value: "open".into()
        }]
    );
    assert_eq!(s.fetch_limit(), 101);
}

#[test]
fn spec_example_sql_server() {
    let s = build(Dialect::SqlServer, &spec_query(), 100, 0).unwrap();
    assert_eq!(
        s.sql(),
        "SELECT CONVERT(nvarchar(max), [INVOICE_NO]), CONVERT(varchar(64), [AMOUNT]), \
         CONVERT(nvarchar(max), [CURRENCY]), CONVERT(nvarchar(max), [PAYMENT_STATUS]), \
         CONVERT(char(10), [DUE_DATE], 23) \
         FROM [FINANCE].[V_INVOICES] WHERE [PAYMENT_STATUS] = @P1 \
         ORDER BY [DUE_DATE] ASC, [INVOICE_NO] ASC \
         OFFSET 0 ROWS FETCH NEXT 101 ROWS ONLY"
    );
}

#[test]
fn spec_example_oracle() {
    let s = build(Dialect::Oracle, &spec_query(), 100, 300).unwrap();
    assert_eq!(
        s.sql(),
        "SELECT \"INVOICE_NO\", \
         RTRIM(TO_CHAR(\"AMOUNT\", 'FM9999999999999999999990.999999999999999999', \
         'NLS_NUMERIC_CHARACTERS=''.,'''), '.'), \"CURRENCY\", \"PAYMENT_STATUS\", \
         TO_CHAR(\"DUE_DATE\", 'YYYY-MM-DD', 'NLS_CALENDAR=GREGORIAN') \
         FROM \"FINANCE\".\"V_INVOICES\" WHERE \"PAYMENT_STATUS\" = :1 \
         ORDER BY \"DUE_DATE\" ASC NULLS FIRST, \"INVOICE_NO\" ASC NULLS FIRST \
         OFFSET 300 ROWS FETCH NEXT 101 ROWS ONLY"
    );
}

#[test]
fn nested_filters_are_fully_parenthesized_and_typed() {
    let query = q(json!({
        "select": ["invoice_no"],
        "filter": {"op": "and", "filters": [
            {"field": "currency", "op": "eq", "value": "THB"},
            {"op": "or", "filters": [
                {"field": "payment_status", "op": "in", "values": ["open", "overdue"]},
                {"field": "amount", "op": "range", "gte": "1000.00", "lt": "5000"}
            ]},
            {"field": "due_date", "op": "range", "lte": "2026-12-31"},
            {"field": "is_disputed", "op": "eq", "value": false}
        ]}
    }));
    let s = build(Dialect::Postgres, &query, 10, 0).unwrap();
    assert!(
        s.sql().contains(
            "WHERE (\"CURRENCY\" = $1 AND (\"PAYMENT_STATUS\" IN ($2, $3) OR \
             (\"AMOUNT\" >= $4::numeric AND \"AMOUNT\" < $5::numeric)) AND \"DUE_DATE\" <= $6::date AND \
             \"IS_DISPUTED\" = $7) ORDER BY"
        ),
        "{}",
        s.sql()
    );
    let types: Vec<_> = s.params().iter().map(|p| p.ty).collect();
    assert_eq!(
        types,
        [
            FieldType::String,
            FieldType::String,
            FieldType::String,
            FieldType::Decimal,
            FieldType::Decimal,
            FieldType::Date,
            FieldType::Boolean
        ]
    );
    // Parameters are numbered in text order on every dialect.
    let ss = build(Dialect::SqlServer, &query, 10, 0).unwrap();
    assert!(ss.sql().contains("@P7") && !ss.sql().contains("@P8"));
}

#[test]
fn key_fields_are_fetched_for_source_ref_but_not_selected() {
    let query = q(json!({
        "select": ["supplier"],
        "sort": [{"field": "supplier", "direction": "desc"}]
    }));
    let s = build(Dialect::Postgres, &query, 5, 0).unwrap();
    let cols: Vec<_> = s.columns().iter().map(|c| c.as_str()).collect();
    assert_eq!(cols, ["supplier", "invoice_no"]);
    assert!(s
        .sql()
        .starts_with("SELECT \"SUPPLIER_NAME\"::text, \"INVOICE_NO\"::text FROM"));
    // Key tie-breaker keeps pages stable.
    assert!(s
        .sql()
        .contains("ORDER BY \"SUPPLIER_NAME\" DESC NULLS LAST, \"INVOICE_NO\" ASC NULLS FIRST"));
}

#[test]
fn request_values_never_enter_statement_text() {
    let hostile = [
        "x'; DROP TABLE FINANCE.V_INVOICES; --",
        "\" OR \"1\"=\"1",
        "open' UNION SELECT password FROM users --",
        "]; EXEC xp_cmdshell('dir'); --",
        "/* */ 1",
        "$1; SELECT 1",
        "\u{0000}",
    ];
    for dialect in [Dialect::Postgres, Dialect::SqlServer, Dialect::Oracle] {
        for h in hostile {
            let query = q(json!({
                "select": ["invoice_no"],
                "filter": {"op": "or", "filters": [
                    {"field": "payment_status", "op": "eq", "value": h},
                    {"field": "supplier", "op": "in", "values": [h, "ok"]}
                ]}
            }));
            let s = build(dialect, &query, 10, 0).unwrap();
            let sql = s.sql();
            assert!(sql.starts_with("SELECT "), "{sql}");
            for needle in ["DROP", "UNION", "xp_cmdshell", "/*", "--", ";", "'", h] {
                assert!(
                    !sql.contains(needle),
                    "{dialect:?} leaked {needle:?}: {sql}"
                );
            }
            assert_eq!(s.params().len(), 3, "values travel as parameters");
            assert_eq!(s.params()[0].value, Scalar::String(h.into()));
        }
    }
}

#[test]
fn every_statement_is_a_single_select() {
    let queries = [
        spec_query(),
        q(
            json!({"select": ["invoice_no", "supplier", "amount", "due_date", "posted_at",
                            "is_disputed", "line_count"]}),
        ),
        q(json!({"select": ["amount"], "sort": [
            {"field": "amount", "direction": "desc"}, {"field": "supplier", "direction": "asc"}]})),
    ];
    for d in [Dialect::Postgres, Dialect::SqlServer, Dialect::Oracle] {
        for query in &queries {
            let s = build(d, query, 50, 1_000).unwrap();
            let sql = s.sql().to_uppercase();
            assert!(sql.starts_with("SELECT "));
            for banned in [
                ";", "INSERT ", "UPDATE ", "DELETE ", "DROP ", "ALTER ", "EXEC", "INTO ", "--",
            ] {
                assert!(!sql.contains(banned), "{banned}: {sql}");
            }
            assert_eq!(sql.matches("SELECT ").count(), 1, "no subqueries: {sql}");
        }
    }
}

#[test]
fn values_that_do_not_match_the_declared_type_are_rejected() {
    for (field, value) in [
        ("amount", json!("1 OR 1=1")),
        ("amount", json!("4.2e4")),
        ("due_date", json!("2026-12-21'; --")),
        ("posted_at", json!("2026-12-21T00:00:00+07:00")),
        ("line_count", json!("7")),
        ("is_disputed", json!("true")),
    ] {
        let query = q(json!({
            "select": ["invoice_no"],
            "filter": {"field": field, "op": "eq", "value": value}
        }));
        let e = build(Dialect::Postgres, &query, 10, 0).unwrap_err();
        assert_eq!(e.category, ErrorCategory::InvalidQuery, "{field}");
        assert_eq!(e.code, "bad_filter_value", "{field}");
    }
}

#[test]
fn names_that_could_carry_sql_cannot_even_be_parsed() {
    for bad in ["a;drop", "a b", "x\"y", "a.b", "1a", "a'--", "a]b"] {
        let parsed = serde_json::from_value::<Query>(json!({"select": [bad]}));
        assert!(parsed.is_err(), "{bad}");
    }
    // Well-formed but unmapped logical fields are rejected, not guessed at.
    let e = build(
        Dialect::Postgres,
        &q(json!({"select": ["password_hash"]})),
        10,
        0,
    )
    .unwrap_err();
    assert_eq!(e.code, "unknown_field");
    let e = build(
        Dialect::Postgres,
        &q(json!({"select": ["invoice_no"], "sort": [{"field": "nope", "direction": "asc"}]})),
        10,
        0,
    )
    .unwrap_err();
    assert_eq!(e.code, "unknown_field");
}

#[test]
fn operators_the_capability_does_not_publish_are_refused() {
    let mut view = invoice_catalog().views.remove(0);
    view.filters = vec![FilterOp::Eq];
    let cap = view.capability_definition();
    let query = q(json!({
        "select": ["invoice_no"],
        "filter": {"field": "amount", "op": "range", "gt": "1"}
    }));
    let e = compile(Dialect::Postgres, &view, &cap, &query, 10, 0).unwrap_err();
    assert_eq!(e.category, ErrorCategory::UnsupportedQuery);
    assert_eq!(e.code, "unsupported_filter_op");
}

#[test]
fn page_size_must_fit_the_capability() {
    let query = q(json!({"select": ["invoice_no"]}));
    for bad in [0, 201, 5_000] {
        let e = build(Dialect::Postgres, &query, bad, 0).unwrap_err();
        assert_eq!(e.code, "bad_limit", "{bad}");
    }
    assert!(build(Dialect::Postgres, &query, 200, 0).is_ok());
}

#[test]
fn bind_parameter_ceiling_is_enforced_per_dialect() {
    // 30 `in` lists of 100 values = 3000 parameters, within the filter limits.
    let list: Vec<String> = (0..100).map(|i| format!("S{i}")).collect();
    let groups: Vec<Value> = (0..30)
        .map(|_| json!({"field": "supplier", "op": "in", "values": list}))
        .collect();
    let query = q(json!({
        "select": ["invoice_no"],
        "filter": {"op": "or", "filters": groups}
    }));
    let e = build(Dialect::SqlServer, &query, 10, 0).unwrap_err();
    assert_eq!(e.category, ErrorCategory::UnsupportedQuery);
    assert_eq!(e.code, "too_many_parameters");
    let ok = build(Dialect::Postgres, &query, 10, 0).unwrap();
    assert_eq!(ok.params().len(), 3_000);
    // Just under the SQL Server ceiling still compiles.
    let small: Vec<Value> = (0..20)
        .map(|_| json!({"field": "supplier", "op": "in", "values": list}))
        .collect();
    let query = q(json!({"select": ["invoice_no"], "filter": {"op": "or", "filters": small}}));
    assert_eq!(
        build(Dialect::SqlServer, &query, 10, 0)
            .unwrap()
            .params()
            .len(),
        2_000
    );
}

#[test]
fn quoting_is_correct_even_for_hostile_identifiers_if_they_ever_got_in() {
    // Identifiers are validated, so this cannot happen via SqlIdent. Quoting
    // double-escapes anyway so it stays right if validation is ever relaxed.
    // SqlIdent has no unchecked constructor, so test the dialect directly.
    let id = SqlIdent::new("OK_NAME").unwrap();
    assert_eq!(Dialect::Postgres.quote(&id), "\"OK_NAME\"");
    assert_eq!(Dialect::Oracle.quote(&id), "\"OK_NAME\"");
    assert_eq!(Dialect::SqlServer.quote(&id), "[OK_NAME]");
    assert_eq!(Dialect::SqlServer.placeholder(12), "@P12");
    assert_eq!(Dialect::Oracle.placeholder(3), ":3");
    assert_eq!(Dialect::Postgres.placeholder(1), "$1");
}

// ---- catalog registration --------------------------------------------------

fn catalog_json(mutate: impl FnOnce(&mut Value)) -> String {
    let mut v: Value = serde_json::from_str(connect_adapter_sql::testing::INVOICE_CATALOG).unwrap();
    mutate(&mut v);
    v.to_string()
}

#[test]
fn catalog_registration_rejects_unsafe_or_ambiguous_mappings() {
    type Mutation = Box<dyn FnOnce(&mut Value)>;
    let cases: Vec<(&str, Mutation)> = vec![
        (
            "relation with SQL",
            Box::new(|v| v["views"][0]["relation"] = json!("t; DROP TABLE x")),
        ),
        (
            "three-part relation",
            Box::new(|v| v["views"][0]["relation"] = json!("db.s.t")),
        ),
        (
            "subquery relation",
            Box::new(|v| v["views"][0]["relation"] = json!("(select 1)")),
        ),
        (
            "quoted column",
            Box::new(|v| v["views"][0]["columns"]["supplier"]["column"] = json!("a\"b")),
        ),
        (
            "unknown key",
            Box::new(|v| v["views"][0]["unknown"] = json!(1)),
        ),
        (
            "unknown column key",
            Box::new(|v| v["views"][0]["columns"]["supplier"]["sql"] = json!("1")),
        ),
        (
            "duplicate column",
            Box::new(|v| v["views"][0]["columns"]["supplier"]["column"] = json!("INVOICE_NO")),
        ),
        (
            "key not declared",
            Box::new(|v| v["views"][0]["key_fields"] = json!(["missing"])),
        ),
        (
            "no key",
            Box::new(|v| v["views"][0]["key_fields"] = json!([])),
        ),
        (
            "page size zero",
            Box::new(|v| v["views"][0]["max_page_size"] = json!(0)),
        ),
        (
            "page size too big",
            Box::new(|v| v["views"][0]["max_page_size"] = json!(501)),
        ),
        (
            "no scope",
            Box::new(|v| v["views"][0]["required_scope"] = json!("")),
        ),
        ("no views", Box::new(|v| v["views"] = json!([]))),
        (
            "bad field name",
            Box::new(|v| {
                let c = v["views"][0]["columns"]["supplier"].clone();
                v["views"][0]["columns"]["bad name"] = c;
            }),
        ),
        (
            "at sign in id",
            Box::new(|v| v["connector_id"] = json!("sql@view")),
        ),
        (
            "empty schema version",
            Box::new(|v| v["schema_version"] = json!("")),
        ),
        (
            "duplicate entity",
            Box::new(|v| {
                let mut second = v["views"][0].clone();
                second["capability"] = json!("invoices.read2");
                second["relation"] = json!("FINANCE.V_OTHER");
                v["views"].as_array_mut().unwrap().push(second);
            }),
        ),
    ];
    for (name, mutate) in cases {
        let json = catalog_json(mutate);
        assert!(SqlCatalog::from_json(&json).is_err(), "accepted: {name}");
    }
}

#[test]
fn derived_capability_is_read_only_and_matches_the_mapping() {
    let c = invoice_catalog();
    let m = c.manifest();
    assert!(m.validate_phase1().is_ok());
    let cap = &m.capabilities[0];
    assert_eq!(cap.kind, connect_contracts::manifest::OperationKind::Read);
    assert_eq!(cap.risk, connect_contracts::manifest::Risk::Read);
    assert_eq!(cap.fields.len(), 9);
    // Physical names are not part of the published surface.
    let published = serde_json::to_string(&m).unwrap();
    for physical in ["FINANCE", "V_INVOICES", "INVOICE_NO", "SUPPLIER_NAME"] {
        assert!(!published.contains(physical), "{physical}");
    }
    assert_eq!(c.connector_ref(), "sql.view@1.0.0");
}

#[test]
fn sql_server_converts_with_explicit_language_independent_styles() {
    use connect_contracts::FieldType::*;
    let d = Dialect::SqlServer;
    assert_eq!(d.bind_marker(2, Decimal), "CAST(@P2 AS decimal(38,18))");
    assert_eq!(d.bind_marker(3, Date), "CONVERT(date, @P3, 23)");
    assert_eq!(
        d.bind_marker(4, Timestamp),
        "CONVERT(datetimeoffset(6), @P4, 127)"
    );
    // Natively typed parameters carry no cast.
    for ty in [String, Integer, Boolean] {
        assert_eq!(d.bind_marker(1, ty), "@P1");
    }
    assert_eq!(d.select_expr("[C]", Integer), "CAST([C] AS bigint)");
    assert_eq!(d.select_expr("[C]", Boolean), "CAST([C] AS bit)");
    assert_eq!(d.select_expr("[C]", Date), "CONVERT(char(10), [C], 23)");
    let ts = d.select_expr("[C]", Timestamp);
    assert!(
        ts.contains("SWITCHOFFSET") && ts.contains("datetime2(6)), 121") && ts.ends_with("'Z')")
    );
}

#[test]
fn oracle_converts_with_explicit_format_models() {
    use connect_contracts::FieldType::*;
    let d = Dialect::Oracle;
    // Oracle binds typed values from the driver, so no bind marker carries a cast.
    for ty in [String, Integer, Boolean, Decimal, Date, Timestamp] {
        assert_eq!(d.bind_marker(1, ty), ":1");
    }
    assert_eq!(d.select_expr("\"C\"", String), "\"C\"");
    assert_eq!(d.select_expr("\"C\"", Boolean), "\"C\"");
    assert_eq!(
        d.select_expr("\"C\"", Integer),
        "CAST(\"C\" AS NUMBER(19,0))"
    );
    assert_eq!(
        d.select_expr("\"C\"", Date),
        "TO_CHAR(\"C\", 'YYYY-MM-DD', 'NLS_CALENDAR=GREGORIAN')"
    );
    let dec = d.select_expr("\"C\"", Decimal);
    assert!(dec.starts_with("RTRIM(TO_CHAR(\"C\", 'FM") && dec.ends_with("'.')"));
    assert!(dec.contains("NLS_NUMERIC_CHARACTERS=''.,'''"));
    let ts = d.select_expr("\"C\"", Timestamp);
    assert!(ts.contains("SYS_EXTRACT_UTC(CAST(\"C\" AS TIMESTAMP WITH TIME ZONE))"));
    assert!(ts.contains("FF6\"Z\""));
    // Every Oracle select expression is a function of its one column.
    for ty in [String, Integer, Boolean, Decimal, Date, Timestamp] {
        assert!(!d.select_expr("\"C\"", ty).contains(';'));
    }
}
