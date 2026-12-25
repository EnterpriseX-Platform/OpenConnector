//! Keeps `openapi.json` honest: every claim it makes that can be checked
//! against the real types, routes and constants is checked here.

use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use connect_adapter_mock::MockErp;
use connect_contracts::*;
use connect_policy::*;
use connect_runtime::defaults::*;
use connect_runtime::*;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use tower::ServiceExt;

fn doc() -> Value {
    serde_json::from_str(connect_api::OPENAPI_JSON).expect("openapi.json is valid JSON")
}

fn app() -> Router {
    let clock = Arc::new(FixedClock::new(1_800_000_000));
    let principal = Principal {
        tenant: TenantId::new("avalant").unwrap(),
        subject: SubjectId::new("user-1").unwrap(),
        scopes: ["finance.invoice.read".to_string()].into(),
    };
    let names = |v: &[&str]| -> BTreeSet<FieldName> {
        v.iter().map(|s| FieldName::new(*s).unwrap()).collect()
    };
    let grant = Grant {
        grant_id: "gr-1".into(),
        revision: 1,
        state: GrantState::Active,
        tenant: TenantId::new("avalant").unwrap(),
        subject: SubjectId::new("user-1").unwrap(),
        connection: ConnectionId::new("erp-finance").unwrap(),
        capability: CapabilityId::new("invoices.read").unwrap(),
        capability_version: "1".into(),
        scope: "finance.invoice.read".into(),
        read_fields: names(&["invoice_id", "amount", "currency", "payment_status"]),
        query_fields: names(&["invoice_id", "payment_status", "currency", "amount"]),
        row_constraint: None,
        quotas: GrantQuotas::default(),
        expires_at: 1_800_003_600,
    };
    let rt = Runtime::builder()
        .authenticator(Arc::new(
            StaticKeyAuthenticator::new().with_key("k", principal),
        ))
        .policy_source(Arc::new(StaticPolicySource::new(
            clock.clone(),
            1,
            60,
            vec![grant],
        )))
        .secrets(Arc::new(
            StaticSecretResolver::new().with("vault://demo/mock-erp", "ok"),
        ))
        .audit(Arc::new(MemoryAuditSink::new()))
        .registry(Arc::new(StaticRegistry::new().with(
            TenantId::new("avalant").unwrap(),
            ConnectionRecord {
                config: MockErp::demo_config("erp-finance"),
                state: ConnectionState::Active,
            },
        )))
        .clock(clock)
        .cursor_signer(connect_runtime::CursorSigner::ephemeral().unwrap())
        .connector(Arc::new(MockErp::new()))
        .build()
        .unwrap();
    connect_api::router(Arc::new(rt))
}

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn authed(method: Method, uri: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, "Bearer k")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// Resolve `#/components/...` pointers.
fn resolve<'a>(d: &'a Value, r: &str) -> &'a Value {
    d.pointer(r.strip_prefix('#').expect("local ref"))
        .unwrap_or_else(|| panic!("dangling $ref {r}"))
}

fn walk(v: &Value, f: &mut impl FnMut(&Value)) {
    f(v);
    match v {
        Value::Object(m) => m.values().for_each(|x| walk(x, f)),
        Value::Array(a) => a.iter().for_each(|x| walk(x, f)),
        _ => {}
    }
}

fn schema<'a>(d: &'a Value, name: &str) -> &'a Value {
    &d["components"]["schemas"][name]
}

fn enum_of(v: &Value) -> BTreeSet<String> {
    v["enum"]
        .as_array()
        .expect("enum")
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect()
}

fn serde_names<T: serde::Serialize>(items: &[T]) -> BTreeSet<String> {
    items
        .iter()
        .map(|i| {
            serde_json::to_value(i)
                .unwrap()
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect()
}

// ---- structure ----------------------------------------------------------------

#[test]
fn it_is_openapi_3_1_and_every_ref_resolves() {
    let d = doc();
    assert_eq!(d["openapi"], "3.1.0");
    let mut refs = 0;
    walk(&d, &mut |v| {
        if let Some(r) = v.get("$ref").and_then(Value::as_str) {
            refs += 1;
            resolve(&d, r);
        }
    });
    assert!(refs > 40, "suspiciously few refs: {refs}");
    for m in d["components"]["schemas"]["Filter"]["discriminator"]["mapping"]
        .as_object()
        .unwrap()
        .values()
    {
        resolve(&d, m.as_str().unwrap());
    }
}

#[test]
fn every_operation_has_an_id_and_security_is_explicit() {
    let d = doc();
    let mut ids = BTreeSet::new();
    for (path, item) in d["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            let id = op["operationId"]
                .as_str()
                .unwrap_or_else(|| panic!("{method} {path}"));
            assert!(ids.insert(id.to_string()), "duplicate operationId {id}");
            // either an explicit empty list (public) or a bearer requirement
            assert!(
                op["security"].is_array(),
                "{method} {path} must state its security"
            );
        }
    }
    let public: BTreeSet<&str> = d["paths"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, i)| {
            i.as_object()
                .unwrap()
                .values()
                .all(|o| o["security"].as_array().unwrap().is_empty())
        })
        .map(|(p, _)| p.as_str())
        .collect();
    assert_eq!(
        public,
        BTreeSet::from(["/healthz", "/openapi.json"]),
        "only these may be unauthenticated"
    );
}

// ---- routes -------------------------------------------------------------------

#[tokio::test]
async fn documented_routes_exist_and_are_the_only_ones() {
    let d = doc();
    let documented: BTreeSet<(String, String)> = d["paths"]
        .as_object()
        .unwrap()
        .iter()
        .flat_map(|(p, i)| {
            i.as_object()
                .unwrap()
                .keys()
                .map(move |m| (m.to_uppercase(), p.clone()))
        })
        .collect();
    let expected: BTreeSet<(String, String)> = [
        ("GET", "/healthz"),
        ("GET", "/openapi.json"),
        ("POST", "/v1/read"),
        ("POST", "/v1/discover"),
        ("POST", "/v1/describe"),
        ("GET", "/v1/connections/{id}/health"),
    ]
    .iter()
    .map(|(m, p)| (m.to_string(), p.to_string()))
    .collect();
    assert_eq!(
        documented, expected,
        "update openapi.json and this list together"
    );

    // Each documented route answers: never the router's own 404 or 405 for an unauthenticated probe.
    let a = app();
    for (m, p) in &documented {
        let uri = p.replace("{id}", "erp-finance");
        let req = Request::builder()
            .method(m.as_str())
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let (status, _) = call(&a, req).await;
        assert!(
            status != StatusCode::NOT_FOUND && status != StatusCode::METHOD_NOT_ALLOWED,
            "{m} {p} -> {status}"
        );
    }
}

#[tokio::test]
async fn the_document_is_served_unauthenticated_and_matches_the_file() {
    let res = app()
        .oneshot(Request::get("/openapi.json").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CONTENT_TYPE], "application/json");
    let served: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
    assert_eq!(served, doc());
}

// ---- examples are real -------------------------------------------------------------

fn example(d: &Value, ptr: &str) -> Value {
    d.pointer(ptr)
        .unwrap_or_else(|| panic!("missing {ptr}"))
        .clone()
}

#[test]
fn examples_parse_into_the_real_types_and_round_trip() {
    let d = doc();
    let op = |p: &str| format!("/paths/~1v1~1{p}/post");

    let req = example(
        &d,
        &format!(
            "{}/requestBody/content/application~1json/example",
            op("read")
        ),
    );
    let parsed: ReadRequest = serde_json::from_value(req.clone()).unwrap();
    parsed.validate().unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), req);

    let resp = example(
        &d,
        &format!(
            "{}/responses/200/content/application~1json/example",
            op("read")
        ),
    );
    let parsed: ReadResponse = serde_json::from_value(resp.clone()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), resp);

    for (p, req_ty) in [("discover", 0), ("describe", 1)] {
        let req = example(
            &d,
            &format!("{}/requestBody/content/application~1json/example", op(p)),
        );
        if req_ty == 0 {
            serde_json::from_value::<DiscoverRequest>(req).unwrap();
        } else {
            serde_json::from_value::<DescribeRequest>(req).unwrap();
        }
    }
    serde_json::from_value::<DiscoverResponse>(example(
        &d,
        &format!(
            "{}/responses/200/content/application~1json/example",
            op("discover")
        ),
    ))
    .unwrap();
    serde_json::from_value::<EntitySchema>(example(
        &d,
        &format!(
            "{}/responses/200/content/application~1json/example",
            op("describe")
        ),
    ))
    .unwrap();
    serde_json::from_value::<HealthReport>(example(&d, "/paths/~1v1~1connections~1{id}~1health/get/responses/200/content/application~1json/example")).unwrap();
}

#[test]
fn every_error_example_is_a_real_envelope_with_the_right_status() {
    let d = doc();
    let by_status: Vec<(&str, &str)> = vec![
        ("InvalidBody", "400"),
        ("Unauthenticated", "401"),
        ("Denied", "403"),
        ("NotFound", "404"),
        ("Conflict", "409"),
        ("TooLarge", "413"),
        ("UnsupportedMedia", "415"),
        ("Unsupported", "422"),
        ("RateLimited", "429"),
        ("Cancelled", "499"),
        ("Internal", "500"),
        ("Unavailable", "503"),
        ("Timeout", "504"),
    ];
    for (name, status) in by_status {
        let ex = example(
            &d,
            &format!("/components/responses/{name}/content/application~1json/example"),
        );
        let env: ErrorEnvelope =
            serde_json::from_value(ex).unwrap_or_else(|e| panic!("{name}: {e}"));
        // body-validation examples may override the category's status; everything else must match
        if !matches!(name, "TooLarge" | "UnsupportedMedia") {
            assert_eq!(env.error.http_status().to_string(), status, "{name}");
        }
    }
}

// ---- enums and limits track the code ---------------------------------------------------

/// Adding a variant breaks this match, which forces the OpenAPI enum to be revisited.
fn all_categories() -> Vec<ErrorCategory> {
    use ErrorCategory::*;
    let all = vec![
        InvalidQuery,
        UnsupportedQuery,
        Unauthenticated,
        Denied,
        NotFound,
        Conflict,
        SchemaChanged,
        BudgetExceeded,
        RateLimited,
        SourceUnavailable,
        DeadlineExceeded,
        Cancelled,
        ExecutionUnknown,
        Internal,
    ];
    for c in &all {
        match c {
            InvalidQuery | UnsupportedQuery | Unauthenticated | Denied | NotFound | Conflict
            | SchemaChanged | BudgetExceeded | RateLimited | SourceUnavailable
            | DeadlineExceeded | Cancelled | ExecutionUnknown | Internal => {}
        }
    }
    all
}

#[test]
fn enums_match_what_the_code_serializes() {
    let d = doc();
    assert_eq!(
        enum_of(schema(&d, "ErrorCategory")),
        serde_names(&all_categories())
    );
    assert_eq!(
        enum_of(schema(&d, "FieldType")),
        serde_names(&[
            FieldType::String,
            FieldType::Integer,
            FieldType::Boolean,
            FieldType::Decimal,
            FieldType::Date,
            FieldType::Timestamp
        ])
    );
    assert_eq!(
        enum_of(schema(&d, "FilterOp")),
        serde_names(&[
            FilterOp::Eq,
            FilterOp::In,
            FilterOp::Range,
            FilterOp::And,
            FilterOp::Or
        ])
    );
    assert_eq!(
        enum_of(schema(&d, "Direction")),
        serde_names(&[Direction::Asc, Direction::Desc])
    );
    assert_eq!(
        enum_of(schema(&d, "HealthState")),
        serde_names(&[
            HealthState::Healthy,
            HealthState::Degraded,
            HealthState::Unavailable
        ])
    );
}

#[test]
fn every_status_the_code_can_emit_is_documented_for_read() {
    let d = doc();
    let documented: BTreeSet<String> = d["paths"]["/v1/read"]["post"]["responses"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    for c in all_categories() {
        // ExecutionUnknown is Phase 3 and cannot occur on a read.
        if c == ErrorCategory::ExecutionUnknown {
            continue;
        }
        assert!(
            documented.contains(&c.http_status().to_string()),
            "{c:?} -> {}",
            c.http_status()
        );
    }
    for extra in ["200", "400", "413", "415"] {
        assert!(documented.contains(extra), "{extra}");
    }
}

#[test]
fn documented_limits_equal_the_constants() {
    let d = doc();
    let q = &schema(&d, "Query")["properties"];
    assert_eq!(q["limit"]["maximum"], limits::MAX_PAGE_SIZE);
    assert_eq!(q["limit"]["default"], limits::DEFAULT_PAGE_SIZE);
    assert_eq!(q["select"]["maxItems"], limits::MAX_SELECT_FIELDS);
    assert_eq!(q["sort"]["maxItems"], limits::MAX_SORT_FIELDS);
    assert_eq!(
        schema(&d, "FilterIn")["properties"]["values"]["maxItems"],
        filter::MAX_IN_VALUES
    );
    assert_eq!(
        schema(&d, "ConnectError")["properties"]["retry_after_ms"]["maximum"],
        error::MAX_RETRY_AFTER_MS
    );
    let info = d["info"]["description"].as_str().unwrap();
    assert!(
        info.contains("max 500")
            && info.contains("2 MiB")
            && info.contains("2 s")
            && info.contains("64 KiB")
    );
    assert_eq!(limits::MAX_RESPONSE_BYTES, 2 * 1024 * 1024);
    assert_eq!(limits::SOURCE_DEADLINE_MS, 2_000);
    assert_eq!(filter::MAX_FILTER_DEPTH, 8);
    assert_eq!(filter::MAX_FILTER_NODES, 64);
}

#[test]
fn identifier_patterns_accept_what_the_code_accepts() {
    // Cheap regex-free check: every sample the code accepts matches the documented charset rules.
    let d = doc();
    assert_eq!(
        schema(&d, "FieldName")["pattern"],
        r"^[A-Za-z_][A-Za-z0-9_]{0,63}$"
    );
    assert_eq!(
        schema(&d, "ConnectionId")["pattern"],
        r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$"
    );
    assert!(FieldName::new("a".repeat(64)).is_ok() && FieldName::new("a".repeat(65)).is_err());
    assert!(
        ConnectionId::new("a".repeat(64)).is_ok() && ConnectionId::new("a".repeat(65)).is_err()
    );
    assert!(ConnectionId::new("-a").is_err() && ConnectionId::new("a.b:c_d-e").is_ok());
}

// ---- real responses have exactly the documented shape ----------------------------------------

fn assert_shape(d: &Value, schema_name: &str, actual: &Value) {
    let s = schema(d, schema_name);
    let props: BTreeSet<&str> = s["properties"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let got: BTreeSet<&str> = actual
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert!(
        got.is_subset(&props),
        "{schema_name}: undocumented keys {:?}",
        got.difference(&props).collect::<Vec<_>>()
    );
    for r in s["required"].as_array().unwrap() {
        assert!(
            got.contains(r.as_str().unwrap()),
            "{schema_name}: missing required {r}"
        );
    }
}

#[tokio::test]
async fn live_responses_match_their_schemas() {
    let d = doc();
    let a = app();
    let read = json!({"connection_id":"erp-finance","capability":"invoices.read","capability_version":"1",
        "entity":"Invoice","query":{"select":["invoice_id","amount"],"limit":3}});
    let (s, body) = call(&a, authed(Method::POST, "/v1/read", &read)).await;
    assert_eq!(s, StatusCode::OK);
    assert_shape(&d, "ReadResponse", &body);
    assert_shape(&d, "Row", &body["rows"][0]);
    assert_shape(&d, "SourceRef", &body["rows"][0]["source_ref"]);
    assert!(body["next_cursor"].is_string());

    let (_, body) = call(
        &a,
        authed(
            Method::POST,
            "/v1/discover",
            &json!({"connection_id":"erp-finance"}),
        ),
    )
    .await;
    assert_shape(&d, "DiscoverResponse", &body);
    assert_shape(&d, "EntitySummary", &body["entities"][0]);

    let (_, body) = call(
        &a,
        authed(
            Method::POST,
            "/v1/describe",
            &json!({"connection_id":"erp-finance","entity":"Invoice"}),
        ),
    )
    .await;
    assert_shape(&d, "EntitySchema", &body);

    let (_, body) = call(
        &a,
        authed(
            Method::GET,
            "/v1/connections/erp-finance/health",
            &json!(null),
        ),
    )
    .await;
    assert_shape(&d, "HealthReport", &body);

    let (s, body) = call(&a, authed(Method::POST, "/v1/read", &json!({"nope": 1}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_shape(&d, "ErrorEnvelope", &body);
    assert_shape(&d, "ConnectError", &body["error"]);
}

#[tokio::test]
async fn documented_response_headers_are_really_sent() {
    let a = app();
    let res = a
        .clone()
        .oneshot(
            Request::post("/v1/read")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(res.headers().contains_key("x-request-id"));
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    let res = a
        .oneshot(authed(Method::POST, "/v1/read", &json!({"x":1})))
        .await
        .unwrap();
    assert!(res.headers().contains_key("x-request-id"));
    let d = doc();
    assert!(
        d["components"]["responses"]["Unauthenticated"]["headers"]["WWW-Authenticate"].is_object()
    );
    assert!(d["components"]["responses"]["RateLimited"]["headers"]["Retry-After"].is_object());
}
