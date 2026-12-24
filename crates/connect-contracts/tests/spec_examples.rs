//! The JSON examples from Engineering Design v1.0 §4 and §6, verbatim in shape.

use connect_contracts::*;
use serde_json::{json, Value};

const REQUEST: &str = r#"{
  "connection_id": "erp-finance",
  "capability": "invoices.read",
  "capability_version": "1",
  "entity": "Invoice",
  "query": {
    "select": ["invoice_id", "amount", "currency"],
    "filter": {"field": "payment_status", "op": "eq", "value": "open"},
    "sort": [{"field": "invoice_id", "direction": "asc"}],
    "limit": 25
  },
  "deadline_ms": 2000,
  "allow_partial": false
}"#;

const RESPONSE: &str = r#"{
  "request_id": "req-demo-001",
  "connection_id": "erp-finance",
  "capability_version": "1",
  "schema_version": "demo-7",
  "rows": [{
    "values": {"invoice_id": "INV-DEMO-001", "amount": "42000.00", "currency": "THB"},
    "source_ref": {"entity": "Invoice", "key": "INV-DEMO-001"},
    "observed_at": "2026-12-21T02:00:00Z"
  }],
  "complete": true,
  "next_cursor": null,
  "warnings": []
}"#;

// JSON rendering of the spec's YAML manifest excerpt.
pub const MANIFEST: &str = r#"{
  "connector_id": "mock.erp",
  "version": "1.0.0",
  "sdk_api": "1",
  "authentication": ["service_account"],
  "capabilities": [{
    "id": "invoices.read",
    "version": "1",
    "kind": "read",
    "entity": "Invoice",
    "key_fields": ["invoice_id"],
    "fields": {
      "invoice_id": "string", "amount": "decimal", "currency": "string",
      "payment_status": "string", "due_date": "date"
    },
    "filters": ["eq", "in", "range", "and", "or"],
    "max_page_size": 500,
    "required_scope": "finance.invoice.read",
    "risk": "read"
  }]
}"#;

fn same_json(a: &str, b: &impl serde::Serialize) {
    assert_eq!(
        serde_json::from_str::<Value>(a).unwrap(),
        serde_json::to_value(b).unwrap()
    );
}

fn manifest() -> ConnectorManifest {
    serde_json::from_str(MANIFEST).unwrap()
}

#[test]
fn request_round_trips_exactly() {
    let r: ReadRequest = serde_json::from_str(REQUEST).unwrap();
    assert!(r.validate().is_ok());
    same_json(REQUEST, &r);
}

#[test]
fn response_round_trips_exactly_and_keeps_null_cursor() {
    let r: ReadResponse = serde_json::from_str(RESPONSE).unwrap();
    assert!(r.rows[0].observed_at_is_valid());
    let v = serde_json::to_value(&r).unwrap();
    assert!(v.get("next_cursor").is_some_and(Value::is_null));
    same_json(RESPONSE, &r);
}

#[test]
fn manifest_parses_and_passes_phase1() {
    let m = manifest();
    m.validate_phase1().unwrap();
    same_json(MANIFEST, &m);
}

#[test]
fn spec_request_is_valid_against_spec_capability() {
    let m = manifest();
    let r: ReadRequest = serde_json::from_str(REQUEST).unwrap();
    let cap = m.capability(&r.capability, &r.capability_version).unwrap();
    cap.check_request(&r).unwrap();
}

#[test]
fn tenant_or_subject_in_body_is_rejected() {
    for extra in ["tenant_id", "tenant", "subject", "user_id"] {
        let mut v: Value = serde_json::from_str(REQUEST).unwrap();
        v[extra] = json!("someone-else");
        assert!(serde_json::from_value::<ReadRequest>(v).is_err(), "{extra}");
    }
}

fn check(mutate: impl FnOnce(&mut Value)) -> ConnectError {
    let mut v: Value = serde_json::from_str(REQUEST).unwrap();
    mutate(&mut v);
    let r: ReadRequest = serde_json::from_value(v).expect("parses");
    let m = manifest();
    m.capabilities[0].check_request(&r).unwrap_err()
}

#[test]
fn query_is_validated_against_capability() {
    let e = check(|v| v["query"]["select"] = json!(["invoice_id", "secret_col"]));
    assert_eq!(
        (e.category, e.code.as_str()),
        (ErrorCategory::InvalidQuery, "unknown_field")
    );

    // filter on a field that is not selected still has to exist
    let e = check(|v| v["query"]["filter"]["field"] = json!("ghost"));
    assert_eq!(e.code, "unknown_field");

    let e = check(|v| v["query"]["sort"] = json!([{"field": "ghost", "direction": "asc"}]));
    assert_eq!(e.code, "unknown_field");

    let e = check(|v| v["query"]["limit"] = json!(501));
    assert_eq!(e.code, "bad_limit");

    let e = check(|v| v["query"]["select"] = json!([]));
    assert_eq!(e.code, "empty_select");

    let e = check(|v| v["capability_version"] = json!("2"));
    assert_eq!(e.code, "capability_mismatch");

    // decimal-typed field must be compared with a decimal string
    let e =
        check(|v| v["query"]["filter"] = json!({"field": "amount", "op": "eq", "value": "1e3"}));
    assert_eq!(e.code, "bad_filter_value");
    let e = check(|v| v["query"]["filter"] = json!({"field": "amount", "op": "eq", "value": 1000}));
    assert_eq!(e.code, "bad_filter_value");
}

#[test]
fn undeclared_operator_is_unsupported_not_silently_ignored() {
    let mut m = manifest();
    m.capabilities[0].filters = vec![FilterOp::Eq];
    let mut v: Value = serde_json::from_str(REQUEST).unwrap();
    v["query"]["filter"] = json!({"field": "currency", "op": "in", "values": ["THB"]});
    let r: ReadRequest = serde_json::from_value(v).unwrap();
    let e = m.capabilities[0].check_request(&r).unwrap_err();
    assert_eq!(e.category, ErrorCategory::UnsupportedQuery);
    assert_eq!(e.http_status(), 422);
}

#[test]
fn sort_gets_deterministic_key_tiebreaker() {
    let m = manifest();
    let mut v: Value = serde_json::from_str(REQUEST).unwrap();
    v["query"]["sort"] = json!([{"field": "amount", "direction": "desc"}]);
    let r: ReadRequest = serde_json::from_value(v).unwrap();
    let s = m.capabilities[0].effective_sort(&r.query);
    let got: Vec<_> = s.iter().map(|s| (s.field.as_str(), s.direction)).collect();
    assert_eq!(
        got,
        [("amount", Direction::Desc), ("invoice_id", Direction::Asc)]
    );

    // already sorted by key: no duplicate
    let r: ReadRequest = serde_json::from_str(REQUEST).unwrap();
    assert_eq!(m.capabilities[0].effective_sort(&r.query).len(), 1);
}

#[test]
fn deadline_can_be_shortened_never_extended() {
    let mut r: ReadRequest = serde_json::from_str(REQUEST).unwrap();
    r.deadline_ms = Some(500);
    assert_eq!(r.effective_deadline_ms(), 500);
    r.deadline_ms = Some(60_000);
    assert_eq!(r.effective_deadline_ms(), limits::SOURCE_DEADLINE_MS);
    r.deadline_ms = None;
    assert_eq!(r.effective_deadline_ms(), limits::SOURCE_DEADLINE_MS);
    r.deadline_ms = Some(0);
    assert!(r.validate().is_err());
}

#[test]
fn phase1_rejects_non_read_capabilities() {
    let mut m = manifest();
    m.capabilities[0].kind = OperationKind::Invoke;
    assert_eq!(m.validate_phase1().unwrap_err().code, "not_read_only");
    let mut m = manifest();
    m.capabilities[0].risk = manifest::Risk::Write;
    assert_eq!(m.validate_phase1().unwrap_err().code, "not_read_only");
}

use connect_contracts::manifest::OperationKind;

#[test]
fn error_envelope_wire_shape() {
    let env = ErrorEnvelope {
        error: ConnectError::rate_limited(1500),
        request_id: Some("req-1".into()),
    };
    assert_eq!(
        serde_json::to_value(&env).unwrap(),
        json!({"error": {"category": "rate_limited", "code": "rate_limited",
               "message": "Rate limit reached.", "retry_after_ms": 1500}, "request_id": "req-1"})
    );
}
