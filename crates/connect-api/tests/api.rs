use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use connect_adapter_mock::{FaultHandle, MockErp};
use connect_contracts::*;
use connect_policy::*;
use connect_runtime::defaults::*;
use connect_runtime::*;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use tower::ServiceExt;

const NOW: u64 = 1_800_000_000;
const KEY: &str = "key-alice";

fn fnames(v: &[&str]) -> BTreeSet<FieldName> {
    v.iter().map(|s| FieldName::new(*s).unwrap()).collect()
}

fn grant() -> Grant {
    Grant {
        grant_id: "gr-1".into(),
        revision: 1,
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

struct Rig {
    app: Router,
    audit: Arc<MemoryAuditSink>,
    faults: FaultHandle,
}

fn rig_with(g: Grant, config: RuntimeConfig, api: connect_api::ApiConfig) -> Rig {
    let clock = Arc::new(FixedClock::new(NOW));
    let mock = MockErp::new();
    let faults = mock.faults();
    let audit = Arc::new(MemoryAuditSink::new());
    let principal = Principal {
        tenant: TenantId::new("avalant").unwrap(),
        subject: SubjectId::new("user-1").unwrap(),
        scopes: ["finance.invoice.read".to_string()].into(),
    };
    let rt = Runtime::builder()
        .authenticator(Arc::new(
            StaticKeyAuthenticator::new().with_key(KEY, principal),
        ))
        .policy_source(Arc::new(StaticPolicySource::new(
            clock.clone(),
            7,
            60,
            vec![g],
        )))
        .secrets(Arc::new(
            StaticSecretResolver::new().with("vault://demo/mock-erp", "ok"),
        ))
        .audit(audit.clone())
        .registry(Arc::new(StaticRegistry::new().with(
            TenantId::new("avalant").unwrap(),
            ConnectionRecord {
                config: MockErp::demo_config("erp-finance"),
                state: ConnectionState::Active,
            },
        )))
        .clock(clock)
        .cursor_signer(connect_runtime::CursorSigner::ephemeral().unwrap())
        .connector(Arc::new(mock))
        .config(config)
        .build()
        .unwrap();
    Rig {
        app: connect_api::router_with(Arc::new(rt), api),
        audit,
        faults,
    }
}
fn rig() -> Rig {
    rig_with(
        grant(),
        RuntimeConfig::default(),
        connect_api::ApiConfig::default(),
    )
}

struct Resp {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    json: Value,
    raw: String,
}

async fn send(app: &Router, req: Request<Body>) -> Resp {
    let res = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = res.into_parts();
    let bytes = to_bytes(body, 10 * 1024 * 1024).await.unwrap();
    let raw = String::from_utf8_lossy(&bytes).to_string();
    Resp {
        status: parts.status,
        headers: parts.headers,
        json: serde_json::from_str(&raw).unwrap_or(Value::Null),
        raw,
    }
}

fn post(path: &str, body: &Value) -> axum::http::request::Builder {
    let _ = body;
    Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {KEY}"))
}
async fn post_json(app: &Router, path: &str, body: Value) -> Resp {
    send(
        app,
        post(path, &body)
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

fn read_body() -> Value {
    json!({
        "connection_id": "erp-finance", "capability": "invoices.read",
        "capability_version": "1", "entity": "Invoice",
        "query": {
            "select": ["invoice_id", "amount", "currency"],
            "filter": {"field": "payment_status", "op": "eq", "value": "open"},
            "sort": [{"field": "invoice_id", "direction": "asc"}], "limit": 25
        },
        "deadline_ms": 2000, "allow_partial": false
    })
}

// ---- happy path --------------------------------------------------------------

#[tokio::test]
async fn healthz_is_open_and_reveals_nothing() {
    let r = rig();
    let res = send(
        &r.app,
        Request::get("/healthz").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(
        (res.status, res.json),
        (StatusCode::OK, json!({"status": "ok"}))
    );
}

#[tokio::test]
async fn read_returns_the_spec_response_with_safe_headers() {
    let r = rig();
    let res = post_json(&r.app, "/v1/read", read_body()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(
        res.json["rows"][0]["values"],
        json!({"invoice_id":"INV-DEMO-001","amount":"42000.00","currency":"THB"})
    );
    assert_eq!(res.json["next_cursor"], Value::Null);
    assert_eq!(res.json["complete"], true);
    assert_eq!(res.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(res.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let rid = res.headers["x-request-id"].to_str().unwrap();
    assert_eq!(res.json["request_id"], rid);
    assert_eq!(r.audit.events()[0].request_id, rid);
}

#[tokio::test]
async fn caller_request_id_is_honoured_only_when_well_formed() {
    let r = rig();
    let b = read_body();
    let mk = |id: &str| {
        post("/v1/read", &b)
            .header("x-request-id", id)
            .body(Body::from(b.to_string()))
            .unwrap()
    };
    assert_eq!(
        send(&r.app, mk("trace-abc.123")).await.headers["x-request-id"],
        "trace-abc.123"
    );
    let replaced = send(&r.app, mk("bad id with spaces <script>")).await;
    let id = replaced.headers["x-request-id"].to_str().unwrap();
    assert!(id.starts_with("req-"), "{id}");
    // two minted ids differ
    let other = send(&r.app, mk("!!")).await;
    assert_ne!(
        other.headers["x-request-id"],
        replaced.headers["x-request-id"]
    );
}

// ---- authentication and body handling -------------------------------------------

#[tokio::test]
async fn missing_or_wrong_credentials_are_401_with_challenge() {
    let r = rig();
    let b = read_body();
    for auth in [None, Some("Bearer nope"), Some("Basic abc")] {
        let mut req = Request::post("/v1/read").header(header::CONTENT_TYPE, "application/json");
        if let Some(a) = auth {
            req = req.header(header::AUTHORIZATION, a);
        }
        let res = send(&r.app, req.body(Body::from(b.to_string())).unwrap()).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
        assert_eq!(res.headers[header::WWW_AUTHENTICATE], "Bearer");
        assert_eq!(res.json["error"]["code"], "unauthenticated");
    }
}

#[tokio::test]
async fn tenant_in_the_body_is_rejected_and_not_echoed() {
    let r = rig();
    for extra in ["tenant_id", "tenant", "subject"] {
        let mut b = read_body();
        b[extra] = json!("someone-else-SECRETMARKER");
        let res = post_json(&r.app, "/v1/read", b).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{extra}");
        assert!(
            !res.raw.contains("SECRETMARKER") && !res.raw.contains(extra),
            "{}",
            res.raw
        );
    }
    assert!(
        r.audit.events().is_empty(),
        "rejected before reaching the runtime"
    );
}

#[tokio::test]
async fn malformed_wrong_type_and_oversized_bodies() {
    let r = rig_with(
        grant(),
        RuntimeConfig::default(),
        connect_api::ApiConfig {
            max_body_bytes: 512,
        },
    );
    let auth = format!("Bearer {KEY}");

    let res = send(
        &r.app,
        Request::post("/v1/read")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, &auth)
            .body(Body::from("{not json"))
            .unwrap(),
    )
    .await;
    assert_eq!(
        (res.status, res.json["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_body"))
    );

    let res = send(
        &r.app,
        Request::post("/v1/read")
            .header(header::CONTENT_TYPE, "text/plain")
            .header(header::AUTHORIZATION, &auth)
            .body(Body::from(read_body().to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let res = send(
        &r.app,
        Request::post("/v1/read")
            .header(header::AUTHORIZATION, &auth)
            .body(Body::from(read_body().to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "content type is required"
    );

    let big = json!({"pad": "x".repeat(2_000)});
    let res = send(
        &r.app,
        Request::post("/v1/read")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, &auth)
            .body(Body::from(big.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status, StatusCode::PAYLOAD_TOO_LARGE);
}

// ---- policy and not-found mapping ------------------------------------------------

#[tokio::test]
async fn hidden_and_ghost_fields_produce_identical_403_bodies() {
    let mut g = grant();
    g.read_fields = fnames(&["invoice_id"]);
    g.query_fields = fnames(&["invoice_id"]);
    let r = rig_with(
        g,
        RuntimeConfig::default(),
        connect_api::ApiConfig::default(),
    );
    let mut hidden = read_body();
    hidden["query"] = json!({"select": ["amount"]});
    let mut ghost = read_body();
    ghost["query"] = json!({"select": ["no_such_column"]});
    let (a, b) = (
        post_json(&r.app, "/v1/read", hidden).await,
        post_json(&r.app, "/v1/read", ghost).await,
    );
    assert_eq!(
        (a.status, b.status),
        (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN)
    );
    assert_eq!(a.json["error"], b.json["error"]);
    assert!(!a.raw.contains("amount") && !b.raw.contains("no_such_column"));
}

#[tokio::test]
async fn unknown_connection_and_routes_are_404_envelopes() {
    let r = rig();
    let mut b = read_body();
    b["connection_id"] = json!("nope");
    let res = post_json(&r.app, "/v1/read", b).await;
    assert_eq!(
        (res.status, res.json["error"]["category"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );

    let res = send(
        &r.app,
        Request::get("/v1/anything").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(
        (res.status, res.json["error"]["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
    assert!(res.json["request_id"].is_string());

    let res = send(
        &r.app,
        Request::get("/v1/read").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(res.status, StatusCode::METHOD_NOT_ALLOWED);
}

// ---- source and budget failures -----------------------------------------------------

#[tokio::test]
async fn source_failures_map_to_the_specified_statuses() {
    let r = rig();
    r.faults
        .update(|f| f.error = Some(ConnectError::source_unavailable()));
    assert_eq!(
        post_json(&r.app, "/v1/read", read_body()).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );

    r.faults.update(|f| {
        f.error = None;
        f.latency_ms = 5_000;
    });
    let mut b = read_body();
    b["deadline_ms"] = json!(60);
    let res = post_json(&r.app, "/v1/read", b).await;
    assert_eq!(res.status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(res.json["error"]["category"], "deadline_exceeded");
    assert!(
        res.json.get("rows").is_none(),
        "a timeout is never an empty result"
    );

    r.faults.update(|f| {
        f.latency_ms = 0;
        f.schema_version = Some("demo-8".into());
    });
    // fresh query still works after drift (only cursors are invalidated)
    assert_eq!(
        post_json(&r.app, "/v1/read", read_body()).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn rate_limiting_returns_429_with_retry_after() {
    let r = rig_with(
        grant(),
        RuntimeConfig {
            max_in_flight_per_connection: 1,
            rate_limit_retry_ms: 1_500,
            ..RuntimeConfig::default()
        },
        connect_api::ApiConfig::default(),
    );
    r.faults.update(|f| f.latency_ms = 300);
    let (a, b) = tokio::join!(
        post_json(&r.app, "/v1/read", read_body()),
        post_json(&r.app, "/v1/read", read_body())
    );
    let (ok, limited) = if a.status == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        limited.headers[header::RETRY_AFTER],
        "2",
        "1500ms rounds up to whole seconds"
    );
    assert_eq!(limited.json["error"]["retry_after_ms"], 1_500);
}

// ---- discover / describe / health -------------------------------------------------------

#[tokio::test]
async fn discover_describe_and_health_routes() {
    let r = rig();
    let d = post_json(
        &r.app,
        "/v1/discover",
        json!({"connection_id": "erp-finance"}),
    )
    .await;
    assert_eq!(d.status, StatusCode::OK, "{}", d.raw);
    assert_eq!(d.json["entities"][0]["entity"], "Invoice");

    let s = post_json(
        &r.app,
        "/v1/describe",
        json!({"connection_id": "erp-finance", "entity": "Invoice"}),
    )
    .await;
    assert_eq!(s.status, StatusCode::OK, "{}", s.raw);
    assert_eq!(s.json["fields"]["amount"], "decimal");
    assert!(
        s.json["fields"].get("due_date").is_none(),
        "ungranted field hidden"
    );

    let h = send(
        &r.app,
        Request::get("/v1/connections/erp-finance/health")
            .header(header::AUTHORIZATION, format!("Bearer {KEY}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        (h.status, h.json["state"].as_str()),
        (StatusCode::OK, Some("healthy"))
    );

    // health requires auth and hides unknown connections
    let h = send(
        &r.app,
        Request::get("/v1/connections/erp-finance/health")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(h.status, StatusCode::UNAUTHORIZED);
    let h = send(
        &r.app,
        Request::get("/v1/connections/ghost/health")
            .header(header::AUTHORIZATION, format!("Bearer {KEY}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(h.status, StatusCode::NOT_FOUND);
    let h = send(
        &r.app,
        Request::get("/v1/connections/bad%20id/health")
            .header(header::AUTHORIZATION, format!("Bearer {KEY}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(h.status, StatusCode::BAD_REQUEST);
}

// ---- disconnects ----------------------------------------------------------------------

#[tokio::test]
async fn client_disconnect_cancels_the_call_and_it_is_still_audited() {
    let r = rig();
    r.faults.update(|f| f.latency_ms = 10_000);
    let app = r.app.clone();
    let body = read_body();
    let handle = tokio::spawn(async move { post_json(&app, "/v1/read", body).await });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    handle.abort(); // the client goes away mid-request

    // The runtime task finishes on its own (cancelled) and records the request.
    let mut found = None;
    for _ in 0..50 {
        if let Some(e) = r.audit.events().first() {
            found = Some(e.clone());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }
    let e = found.expect("aborted request must still be audited");
    assert_eq!(
        e.outcome,
        Outcome::Error {
            category: ErrorCategory::Cancelled,
            code: "cancelled".into()
        }
    );
}

// ---- nothing sensitive in errors ------------------------------------------------------------

#[tokio::test]
async fn error_bodies_never_contain_secrets_or_references() {
    let r = rig();
    r.faults
        .update(|f| f.error = Some(ConnectError::source_unavailable()));
    let res = post_json(&r.app, "/v1/read", read_body()).await;
    for leak in ["vault://", "key-alice", "mock-erp", "Bearer"] {
        assert!(!res.raw.contains(leak), "{leak}: {}", res.raw);
    }
}
