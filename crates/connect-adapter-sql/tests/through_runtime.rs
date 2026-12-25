//! The SQL connector behind the real runtime: authentication, policy, audit.
//! These tests show that what policy decides is what reaches the database.

use connect_adapter_sql::testing::{invoice_catalog, ScriptedDriver};
use connect_adapter_sql::*;
use connect_contracts::manifest::AuthMode;
use connect_contracts::*;
use connect_policy::*;
use connect_runtime::defaults::*;
use connect_runtime::*;
use connect_sdk::ConnectionConfig;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;

const NOW: u64 = 1_800_000_000;
const KEY: &str = "key-alice";
const SECRET_REF: &str = "vault://finance/erp-ro";
const DB_PASSWORD: &str = "db-password-xyz";

fn fields(v: &[&str]) -> BTreeSet<FieldName> {
    v.iter().map(|s| FieldName::new(*s).unwrap()).collect()
}

fn grant(row_constraint: Option<Filter>) -> Grant {
    Grant {
        grant_id: "gr-1".into(),
        revision: 1,
        state: GrantState::Active,
        tenant: TenantId::new("avalant").unwrap(),
        subject: SubjectId::new("user-1").unwrap(),
        connection: ConnectionId::new("erp-finance").unwrap(),
        capability: CapabilityId::new("invoices.read").unwrap(),
        capability_version: "1".into(),
        scope: "invoices:read".into(),
        read_fields: fields(&["invoice_no", "amount", "currency", "payment_status"]),
        query_fields: fields(&["invoice_no", "payment_status", "currency", "amount"]),
        row_constraint,
        quotas: GrantQuotas::default(),
        expires_at: NOW + 3_600,
    }
}

struct Rig {
    rt: Runtime,
    audit: Arc<MemoryAuditSink>,
    driver: ScriptedDriver,
}

fn rig(driver: ScriptedDriver, grants: Vec<Grant>) -> Rig {
    let clock = Arc::new(FixedClock::new(NOW));
    let audit = Arc::new(MemoryAuditSink::new());
    let connector = SqlConnector::new(invoice_catalog(), Arc::new(driver.clone())).unwrap();
    let config = ConnectionConfig {
        connection_id: ConnectionId::new("erp-finance").unwrap(),
        connector: connector.connector_ref(),
        endpoint: json!({"host": "db.internal"}),
        secret_ref: SecretRef::new(SECRET_REF).unwrap(),
        auth_mode: AuthMode::ServiceAccount,
        revision: 1,
    };
    let rt = Runtime::builder()
        .authenticator(Arc::new(StaticKeyAuthenticator::new().with_key(
            KEY,
            Principal {
                tenant: TenantId::new("avalant").unwrap(),
                subject: SubjectId::new("user-1").unwrap(),
                scopes: ["invoices:read".to_string()].into(),
            },
        )))
        .policy_source(Arc::new(StaticPolicySource::new(
            clock.clone(),
            7,
            60,
            grants,
        )))
        .secrets(Arc::new(
            StaticSecretResolver::new().with(SECRET_REF, DB_PASSWORD),
        ))
        .audit(audit.clone())
        .registry(Arc::new(StaticRegistry::new().with(
            TenantId::new("avalant").unwrap(),
            ConnectionRecord {
                config,
                state: ConnectionState::Active,
            },
        )))
        .clock(clock)
        .cursor_signer(connect_runtime::CursorSigner::ephemeral().unwrap())
        .connector(Arc::new(connector))
        .config(RuntimeConfig::default())
        .build()
        .unwrap();
    Rig { rt, audit, driver }
}

fn invoices(total: usize) -> ScriptedDriver {
    ScriptedDriver::new(Dialect::Postgres, move |s| {
        let off: usize = s
            .sql()
            .split("OFFSET ")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let end = total.min(off + s.fetch_limit() as usize);
        Ok((off..end)
            .map(|n| {
                s.columns()
                    .iter()
                    .map(|c| match c.as_str() {
                        "invoice_no" => SqlValue::Text(format!("INV-{:04}", n + 1)),
                        "amount" => SqlValue::Text("42000.00".into()),
                        "currency" => SqlValue::Text("THB".into()),
                        "payment_status" => SqlValue::Text("open".into()),
                        "supplier" => SqlValue::Text("Acme Co".into()),
                        other => panic!("column {other} should not have been fetched"),
                    })
                    .collect()
            })
            .collect())
    })
}

fn creds() -> Credentials {
    Credentials {
        authorization: Some(format!("Bearer {KEY}")),
    }
}

async fn read(r: &Rig, query: Value) -> Result<ReadResponse, ConnectError> {
    let rq: ReadRequest = serde_json::from_value(json!({
        "connection_id": "erp-finance", "capability": "invoices.read",
        "capability_version": "1", "entity": "Invoice", "query": query
    }))
    .unwrap();
    r.rt.read(
        &creds(),
        rq,
        CallControl::new(RequestId::new("req-1").unwrap()),
    )
    .await
}

#[tokio::test]
async fn spec_request_flows_end_to_end() {
    let r = rig(invoices(3), vec![grant(None)]);
    let resp = read(
        &r,
        json!({
            "select": ["invoice_no", "amount", "currency"],
            "filter": {"field": "payment_status", "op": "eq", "value": "open"},
            "sort": [{"field": "invoice_no", "direction": "asc"}],
            "limit": 25
        }),
    )
    .await
    .unwrap();
    assert_eq!(resp.rows.len(), 3);
    assert!(resp.complete && resp.next_cursor.is_none());
    let v = serde_json::to_value(&resp).unwrap();
    assert_eq!(v["rows"][0]["values"]["amount"], "42000.00");
    assert_eq!(v["rows"][0]["source_ref"]["key"], "INV-0001");
    assert_eq!(r.driver.statements().len(), 1);
}

#[tokio::test]
async fn the_grants_row_constraint_reaches_the_database_query() {
    let constraint = Filter::Eq {
        field: FieldName::new("currency").unwrap(),
        value: "THB".into(),
    };
    let r = rig(invoices(2), vec![grant(Some(constraint))]);
    read(
        &r,
        json!({
            "select": ["invoice_no"],
            "filter": {"field": "payment_status", "op": "eq", "value": "open"}
        }),
    )
    .await
    .unwrap();
    let s = &r.driver.statements()[0];
    // Both the caller's filter and the grant's constraint are in the WHERE.
    assert!(s.sql().contains("\"PAYMENT_STATUS\" ="), "{}", s.sql());
    assert!(s.sql().contains("\"CURRENCY\" ="), "{}", s.sql());
    assert!(s.sql().contains(" AND "), "{}", s.sql());
    let bound: Vec<_> = s.params().iter().map(|p| p.value.clone()).collect();
    assert!(bound.contains(&Scalar::String("THB".into())));
    assert!(bound.contains(&Scalar::String("open".into())));
}

#[tokio::test]
async fn fields_outside_the_grant_never_reach_the_database() {
    let r = rig(invoices(2), vec![grant(None)]);
    // `supplier` exists in the view but this grant cannot read, filter or sort by it.
    let hidden = [
        json!({"select": ["supplier"]}),
        json!({"select": ["invoice_no"], "filter": {"field": "supplier", "op": "eq", "value": "Acme Co"}}),
        json!({"select": ["invoice_no"], "sort": [{"field": "supplier", "direction": "asc"}]}),
    ];
    let mut errors = vec![];
    for q in hidden {
        errors.push(read(&r, q).await.unwrap_err());
    }
    // A field that does not exist at all must look exactly the same.
    let missing = read(&r, json!({"select": ["no_such_field"]}))
        .await
        .unwrap_err();
    for e in &errors {
        assert_eq!(e.category, ErrorCategory::Denied);
        assert_eq!((e.category, &e.code), (missing.category, &missing.code));
        assert_eq!(e.message, missing.message);
    }
    assert!(
        r.driver.statements().is_empty(),
        "nothing was sent to the source"
    );
}

#[tokio::test]
async fn the_audit_trail_has_no_sql_credentials_or_row_values() {
    let r = rig(invoices(3), vec![grant(None)]);
    read(&r, json!({"select": ["invoice_no", "amount"]}))
        .await
        .unwrap();
    let _ = read(&r, json!({"select": ["supplier"]})).await;
    let events = r.audit.events();
    assert_eq!(events.len(), 2);
    for e in events {
        let line = serde_json::to_string(&e).unwrap();
        for leak in [
            "INV-0001",
            "42000",
            "Acme",
            "SELECT",
            "FINANCE",
            "V_INVOICES",
            "INVOICE_NO",
            DB_PASSWORD,
            SECRET_REF,
            "db.internal",
            KEY,
        ] {
            assert!(!line.contains(leak), "audit leaks {leak}: {line}");
        }
    }
}

#[tokio::test]
async fn pagination_works_through_the_runtime() {
    let r = rig(invoices(7), vec![grant(None)]);
    let base = json!({"select": ["invoice_no"], "limit": 3});
    let mut seen = vec![];
    let mut q = base.clone();
    for _ in 0..5 {
        let page = read(&r, q.clone()).await.unwrap();
        seen.extend(page.rows.iter().map(|x| x.source_ref.key.clone()));
        match page.next_cursor {
            Some(c) => q["cursor"] = json!(c.as_str()),
            None => break,
        }
    }
    assert_eq!(seen.len(), 7);
    assert_eq!(seen.first().unwrap(), "INV-0001");
    assert_eq!(seen.last().unwrap(), "INV-0007");
    let unique: BTreeSet<_> = seen.iter().collect();
    assert_eq!(unique.len(), 7, "no duplicates across pages");
}

#[tokio::test]
async fn source_failures_reach_the_caller_sanitized() {
    let down = ScriptedDriver::new(Dialect::Postgres, |_| Err(SqlError::Unavailable));
    let r = rig(down, vec![grant(None)]);
    let e = read(&r, json!({"select": ["invoice_no"]}))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::SourceUnavailable);

    // A rejected database credential is never reported as the caller's auth failure.
    let r = rig(invoices(1), vec![grant(None)]);
    r.driver.fail_open(Some(SqlError::AuthFailed));
    let e = read(&r, json!({"select": ["invoice_no"]}))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::SourceUnavailable);
    assert_eq!(e.code, "source_auth_failed");
    let shown = serde_json::to_string(&e).unwrap();
    assert!(!shown.contains(DB_PASSWORD) && !shown.contains(SECRET_REF));
}

#[tokio::test]
async fn a_driver_returning_an_unexpected_value_is_stopped_by_the_runtime_checks() {
    // Extra rows beyond the page bound must never be delivered.
    let greedy = ScriptedDriver::new(Dialect::Postgres, |s| {
        Ok((0..s.fetch_limit() as usize + 1)
            .map(|n| {
                s.columns()
                    .iter()
                    .map(|_| SqlValue::Text(format!("v{n}")))
                    .collect()
            })
            .collect())
    });
    let r = rig(greedy, vec![grant(None)]);
    let e = read(&r, json!({"select": ["invoice_no"], "limit": 2}))
        .await
        .unwrap_err();
    assert_eq!(e.category, ErrorCategory::Internal);
    assert_eq!(e.message, "Internal error.");
}
