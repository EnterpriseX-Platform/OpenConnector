use async_trait::async_trait;
use connect_contracts::manifest::AuthMode;
use connect_contracts::*;
use connect_sdk::*;
use std::collections::BTreeMap;
use std::time::Duration;

fn manifest() -> ConnectorManifest {
    serde_json::from_str(include_str!("manifest.json")).unwrap()
}

fn ctx(deadline_ms: u32) -> ExecutionContext {
    ExecutionContext {
        tenant: TenantId::new("avalant").unwrap(),
        subject: SubjectId::new("user-1").unwrap(),
        grant_version: 7,
        request_id: RequestId::new("req-1").unwrap(),
        trace_id: "trace-1".into(),
        deadline: Deadline::after_ms(deadline_ms),
        cancel: CancellationToken::new(),
        quotas: Quotas::default(),
    }
}

fn request(select: &[&str], limit: u32, allow_partial: bool) -> ReadRequest {
    serde_json::from_value(serde_json::json!({
        "connection_id": "erp-finance", "capability": "invoices.read",
        "capability_version": "1", "entity": "Invoice",
        "query": {"select": select, "limit": limit},
        "allow_partial": allow_partial
    }))
    .unwrap()
}

fn row(values: &[(&str, Cell)]) -> Row {
    Row {
        values: values
            .iter()
            .map(|(k, v)| (FieldName::new(*k).unwrap(), v.clone()))
            .collect(),
        source_ref: SourceRef {
            entity: FieldName::new("Invoice").unwrap(),
            key: "INV-1".into(),
        },
        observed_at: "2026-12-21T02:00:00Z".into(),
    }
}

fn s(v: &str) -> Cell {
    Cell::Value(Scalar::String(v.into()))
}

fn page(rows: Vec<Row>) -> ReadPage {
    ReadPage {
        schema_version: "demo-7".into(),
        rows,
        next_cursor: None,
        complete: true,
        warnings: vec![],
    }
}

fn verify(req: &ReadRequest, p: &ReadPage) -> Result<(), ConnectError> {
    verify_page(&manifest().capabilities[0], req, p)
}

#[test]
fn good_page_passes() {
    let req = request(&["invoice_id", "amount"], 10, false);
    let p = page(vec![row(&[
        ("invoice_id", s("INV-1")),
        ("amount", s("42000.00")),
    ])]);
    verify(&req, &p).unwrap();
}

#[test]
fn extra_missing_or_mistyped_cells_are_adapter_bugs() {
    let req = request(&["invoice_id", "amount"], 10, false);
    let code = |p: ReadPage| verify(&req, &p).unwrap_err();

    // extra, unrequested field would leak data
    let e = code(page(vec![row(&[
        ("invoice_id", s("1")),
        ("amount", s("1.00")),
        ("currency", s("THB")),
    ])]));
    assert_eq!(
        (e.category, e.code.as_str()),
        (ErrorCategory::Internal, "projection_mismatch")
    );
    // missing field
    assert_eq!(
        code(page(vec![row(&[("invoice_id", s("1"))])])).code,
        "projection_mismatch"
    );
    // decimal must be a decimal string, not a float-ish or integer
    let e = code(page(vec![row(&[
        ("invoice_id", s("1")),
        ("amount", s("4.2e4")),
    ])]));
    assert_eq!(e.code, "bad_cell_type");
    let e = code(page(vec![row(&[
        ("invoice_id", s("1")),
        ("amount", Cell::Value(Scalar::Integer(5))),
    ])]));
    assert_eq!(e.code, "bad_cell_type");
}

#[test]
fn null_and_unavailable_cells_are_allowed_and_distinct() {
    let req = request(&["invoice_id", "amount"], 10, false);
    let p = page(vec![row(&[
        ("invoice_id", s("1")),
        ("amount", Cell::Unavailable),
    ])]);
    verify(&req, &p).unwrap();
    let p = page(vec![row(&[("invoice_id", s("1")), ("amount", Cell::Null)])]);
    verify(&req, &p).unwrap();
}

#[test]
fn row_count_source_ref_and_timestamp_are_enforced() {
    let req = request(&["invoice_id"], 1, false);
    let r = row(&[("invoice_id", s("1"))]);
    assert_eq!(
        verify(&req, &page(vec![r.clone(), r.clone()]))
            .unwrap_err()
            .code,
        "too_many_rows"
    );

    let mut bad = r.clone();
    bad.source_ref.entity = FieldName::new("Other").unwrap();
    assert_eq!(
        verify(&req, &page(vec![bad])).unwrap_err().code,
        "bad_source_ref"
    );

    let mut bad = r.clone();
    bad.source_ref.key.clear();
    assert_eq!(
        verify(&req, &page(vec![bad])).unwrap_err().code,
        "bad_source_ref"
    );

    let mut bad = r;
    bad.observed_at = "2026-12-21 02:00".into();
    assert_eq!(
        verify(&req, &page(vec![bad])).unwrap_err().code,
        "bad_observed_at"
    );
}

#[test]
fn partial_results_need_explicit_opt_in_and_a_warning() {
    let r = row(&[("invoice_id", s("1"))]);
    let mut p = page(vec![r]);
    p.complete = false;
    assert_eq!(
        verify(&request(&["invoice_id"], 5, false), &p)
            .unwrap_err()
            .code,
        "unrequested_partial"
    );
    assert_eq!(
        verify(&request(&["invoice_id"], 5, true), &p)
            .unwrap_err()
            .code,
        "partial_without_warning"
    );
    p.warnings.push(Warning {
        code: "partial_result".into(),
        message: "Source timed out mid-page.".into(),
    });
    verify(&request(&["invoice_id"], 5, true), &p).unwrap();
}

#[test]
fn oversized_response_is_budget_exceeded() {
    let req = request(&["invoice_id"], 500, false);
    let big = "x".repeat(10_000);
    let rows = (0..300).map(|_| row(&[("invoice_id", s(&big))])).collect();
    let e = verify(&req, &page(rows)).unwrap_err();
    assert_eq!(e.category, ErrorCategory::BudgetExceeded);
}

#[test]
fn secret_value_never_prints() {
    let secret = SecretValue::new("hunter2-very-secret");
    assert!(!format!("{secret:?}").contains("hunter2"));
    assert_eq!(secret.expose(), "hunter2-very-secret");
}

#[tokio::test]
async fn guard_turns_a_slow_source_into_deadline_exceeded_not_empty() {
    let c = ctx(50);
    let r: Result<Vec<Row>, _> = c
        .guard(async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(vec![])
        })
        .await;
    assert_eq!(r.unwrap_err().category, ErrorCategory::DeadlineExceeded);
}

#[tokio::test]
async fn guard_stops_on_cancel_and_passes_results_through() {
    let c = ctx(5_000);
    assert_eq!(c.guard(async { Ok(3) }).await.unwrap(), 3);

    let token = c.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        token.cancel();
    });
    let r: Result<(), _> = c.guard(std::future::pending()).await;
    assert_eq!(r.unwrap_err().category, ErrorCategory::Cancelled);

    // already cancelled: fails before touching the source
    assert_eq!(c.check().unwrap_err().category, ErrorCategory::Cancelled);
}

#[tokio::test]
async fn guard_propagates_source_errors_unchanged() {
    let c = ctx(5_000);
    let r: Result<(), _> = c
        .guard(async { Err(ConnectError::source_unavailable()) })
        .await;
    assert_eq!(r.unwrap_err().category, ErrorCategory::SourceUnavailable);
}

// ---- the traits are implementable and object-safe -------------------------

struct Fake(ConnectorManifest);
struct FakeSession;

#[async_trait]
impl Connector for Fake {
    fn manifest(&self) -> &ConnectorManifest {
        &self.0
    }
    async fn connect(
        &self,
        _ctx: &ExecutionContext,
        config: &ConnectionConfig,
        credential: SecretValue,
    ) -> Result<Box<dyn Session>, ConnectError> {
        assert!(!credential.expose().is_empty());
        assert_eq!(config.secret_ref.as_str(), "vault://finance/erp-svc");
        Ok(Box::new(FakeSession))
    }
}

#[async_trait]
impl Session for FakeSession {
    async fn discover(
        &self,
        _: &ExecutionContext,
        req: &DiscoverRequest,
    ) -> Result<DiscoverResponse, ConnectError> {
        Ok(DiscoverResponse {
            connection_id: req.connection_id.clone(),
            entities: vec![],
        })
    }
    async fn describe(
        &self,
        _: &ExecutionContext,
        _: &DescribeRequest,
    ) -> Result<EntitySchema, ConnectError> {
        Err(ConnectError::not_found())
    }
    async fn read(
        &self,
        c: &ExecutionContext,
        cap: &CapabilityDefinition,
        q: &Query,
    ) -> Result<ReadPage, ConnectError> {
        c.guard(async {
            let mut values = BTreeMap::new();
            for f in &q.select {
                values.insert(f.clone(), s("INV-1"));
            }
            Ok(ReadPage {
                schema_version: "demo-7".into(),
                rows: vec![Row {
                    values,
                    source_ref: SourceRef {
                        entity: cap.entity.clone(),
                        key: "INV-1".into(),
                    },
                    observed_at: "2026-12-21T02:00:00Z".into(),
                }],
                next_cursor: None,
                complete: true,
                warnings: vec![],
            })
        })
        .await
    }
    async fn health(&self, _: &ExecutionContext) -> Result<HealthReport, ConnectError> {
        Ok(HealthReport {
            state: HealthState::Healthy,
            latency_ms: Some(3),
            diagnostic_code: None,
        })
    }
    async fn close(self: Box<Self>) {}
}

#[tokio::test]
async fn connector_and_session_work_through_trait_objects() {
    let connector: Box<dyn Connector> = Box::new(Fake(manifest()));
    let config = ConnectionConfig {
        connection_id: ConnectionId::new("erp-finance").unwrap(),
        connector: "mock.erp@1.0.0".into(),
        endpoint: serde_json::json!({"base": "mock"}),
        secret_ref: SecretRef::new("vault://finance/erp-svc").unwrap(),
        auth_mode: AuthMode::ServiceAccount,
        revision: 1,
    };
    let c = ctx(2_000);
    let session = connector
        .connect(&c, &config, SecretValue::new("x"))
        .await
        .unwrap();

    let req = request(&["invoice_id"], 5, false);
    let cap = &connector.manifest().capabilities[0];
    cap.check_request(&req).unwrap();
    let page = session.read(&c, cap, &req.query).await.unwrap();
    verify_page(cap, &req, &page).unwrap();

    assert_eq!(
        session.health(&c).await.unwrap().state,
        HealthState::Healthy
    );
    assert_eq!(
        session
            .describe(
                &c,
                &DescribeRequest {
                    connection_id: config.connection_id.clone(),
                    entity: FieldName::new("Invoice").unwrap(),
                }
            )
            .await
            .unwrap_err()
            .category,
        ErrorCategory::NotFound
    );
    session.close().await;
}
