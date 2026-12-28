use async_trait::async_trait;
use connect_adapter_mock::{FaultHandle, Misbehave, MockErp};
use connect_contracts::*;
use connect_policy::*;
use connect_runtime::defaults::*;
use connect_runtime::*;
use connect_sdk::SecretValue;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const NOW: u64 = 1_800_000_000;
const KEY_A: &str = "key-alice";
const KEY_B: &str = "key-bob";
const KEY_C: &str = "key-carol";

fn fnames(v: &[&str]) -> BTreeSet<FieldName> {
    v.iter().map(|s| FieldName::new(*s).unwrap()).collect()
}
fn tenant(s: &str) -> TenantId {
    TenantId::new(s).unwrap()
}
fn principal(t: &str, sub: &str) -> Principal {
    Principal {
        tenant: tenant(t),
        subject: SubjectId::new(sub).unwrap(),
        scopes: ["finance.invoice.read".to_string()].into(),
    }
}
fn grant(t: &str, sub: &str) -> Grant {
    Grant {
        grant_id: format!("gr-{t}-{sub}"),
        revision: 1,
        state: GrantState::Active,
        tenant: tenant(t),
        subject: SubjectId::new(sub).unwrap(),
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
    rt: Runtime,
    audit: Arc<MemoryAuditSink>,
    faults: FaultHandle,
    clock: Arc<FixedClock>,
}

struct Opts {
    grants: Vec<Grant>,
    state: ConnectionState,
    policy: Option<Arc<dyn PolicySource>>,
    audit: Option<Arc<dyn AuditSink>>,
    config: RuntimeConfig,
    secret: &'static str,
}
impl Default for Opts {
    fn default() -> Self {
        Self {
            grants: vec![grant("avalant", "user-1")],
            state: ConnectionState::Active,
            policy: None,
            audit: None,
            config: RuntimeConfig::default(),
            secret: "ok",
        }
    }
}

fn rig(o: Opts) -> Rig {
    let clock = Arc::new(FixedClock::new(NOW));
    let mock = MockErp::new();
    let faults = mock.faults();
    let audit = Arc::new(MemoryAuditSink::new());
    let record = |t: &str| {
        (
            tenant(t),
            ConnectionRecord {
                config: MockErp::demo_config("erp-finance"),
                state: o.state,
            },
        )
    };
    let (ta, ra) = record("avalant");
    let (tb, rb) = record("demo-bank-th");
    let rt = Runtime::builder()
        .authenticator(Arc::new(
            StaticKeyAuthenticator::new()
                .with_key(KEY_A, principal("avalant", "user-1"))
                .with_key(KEY_C, principal("avalant", "user-2"))
                .with_key(KEY_B, principal("demo-bank-th", "user-9")),
        ))
        .policy_source(o.policy.unwrap_or_else(|| {
            Arc::new(StaticPolicySource::new(
                clock.clone(),
                7,
                60,
                o.grants.clone(),
            ))
        }))
        .secrets(Arc::new(
            StaticSecretResolver::new().with("vault://demo/mock-erp", o.secret),
        ))
        .audit(o.audit.unwrap_or_else(|| audit.clone()))
        // Only avalant has the connection registered.
        .registry(Arc::new(StaticRegistry::new().with(ta, ra)))
        .clock(clock.clone())
        .cursor_signer(connect_runtime::CursorSigner::ephemeral().unwrap())
        .connector(Arc::new(mock))
        .config(o.config)
        .build()
        .unwrap();
    let _ = (tb, rb);
    Rig {
        rt,
        audit,
        faults,
        clock,
    }
}

fn creds(key: &str) -> Credentials {
    Credentials {
        authorization: Some(format!("Bearer {key}")),
    }
}
fn ctl() -> CallControl {
    CallControl::new(RequestId::new("req-demo-001").unwrap())
}
fn req(query: Value) -> ReadRequest {
    serde_json::from_value(json!({
        "connection_id": "erp-finance", "capability": "invoices.read",
        "capability_version": "1", "entity": "Invoice", "query": query
    }))
    .unwrap()
}
fn spec_req() -> ReadRequest {
    req(json!({
        "select": ["invoice_id", "amount", "currency"],
        "filter": {"field": "payment_status", "op": "eq", "value": "open"},
        "sort": [{"field": "invoice_id", "direction": "asc"}], "limit": 25
    }))
}
async fn read(r: &Rig, rq: ReadRequest) -> Result<ReadResponse, ConnectError> {
    r.rt.read(&creds(KEY_A), rq, ctl()).await
}

// ---- builder ----------------------------------------------------------------

#[test]
fn builder_requires_every_extension_point() {
    let e = Runtime::builder().build().err().unwrap();
    assert_eq!(e.code, "runtime_misconfigured");
}

// ---- the happy path ---------------------------------------------------------

#[tokio::test]
async fn spec_request_returns_the_spec_response() {
    let r = rig(Opts::default());
    let resp = read(&r, spec_req()).await.unwrap();
    let v = serde_json::to_value(&resp).unwrap();
    assert_eq!(v["request_id"], "req-demo-001");
    assert_eq!(v["connection_id"], "erp-finance");
    assert_eq!(v["schema_version"], "demo-7");
    assert_eq!(
        v["rows"][0]["values"],
        json!({"invoice_id":"INV-DEMO-001","amount":"42000.00","currency":"THB"})
    );
    assert_eq!(
        v["rows"][0]["source_ref"],
        json!({"entity":"Invoice","key":"INV-DEMO-001"})
    );
    assert_eq!(v["complete"], true);
    assert!(v["warnings"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn success_is_audited_without_any_payload() {
    let r = rig(Opts::default());
    let resp = read(&r, spec_req()).await.unwrap();
    let events = r.audit.events();
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(e.outcome, Outcome::Ok);
    assert_eq!(
        (e.tenant.as_deref(), e.subject.as_deref()),
        (Some("avalant"), Some("user-1"))
    );
    assert_eq!(
        (e.grant_id.as_deref(), e.grant_revision, e.policy_version),
        (Some("gr-avalant-user-1"), Some(1), Some(7))
    );
    assert_eq!(e.rows as usize, resp.rows.len());
    assert!(e.response_bytes > 0);
    let line = serde_json::to_string(e).unwrap();
    for leak in [
        "INV-DEMO",
        "42000",
        "THB",
        "open",
        "vault://",
        "key-alice",
        "mock-erp",
    ] {
        assert!(!line.contains(leak), "audit event leaks {leak}: {line}");
    }
}

#[tokio::test]
async fn pagination_works_through_the_runtime() {
    let r = rig(Opts::default());
    let base = json!({"select": ["invoice_id"], "limit": 25});
    let p1 = read(&r, req(base.clone())).await.unwrap();
    assert_eq!(p1.rows.len(), 25);
    let mut q = base.clone();
    q["cursor"] = json!(p1.next_cursor.as_ref().unwrap().as_str());
    let p2 = read(&r, req(q.clone())).await.unwrap();
    let p3 = read(
        &r,
        req({
            q["cursor"] = json!(p2.next_cursor.as_ref().unwrap().as_str());
            q
        }),
    )
    .await
    .unwrap();
    assert_eq!(p1.rows.len() + p2.rows.len() + p3.rows.len(), 60);
    assert!(p3.next_cursor.is_none());
}

async fn first_cursor(r: &Rig, q: &Value) -> Cursor {
    read(r, req(q.clone())).await.unwrap().next_cursor.unwrap()
}
fn with_cursor(q: &Value, c: &str) -> ReadRequest {
    let mut q = q.clone();
    q["cursor"] = json!(c);
    req(q)
}

#[tokio::test]
async fn forged_cursors_never_reach_the_source() {
    let r = rig(Opts::default());
    let q = json!({"select": ["invoice_id"], "limit": 5});
    let token = first_cursor(&r, &q).await;
    let token = token.as_str();
    assert!(token.starts_with("c1."));
    // What an adapter would accept on its own: the raw cursor inside.
    let raw = token.splitn(5, '.').nth(4).unwrap();
    assert!(raw.starts_with("mock1.5."));
    let skipped = token.replace("mock1.5.", "mock1.50.");
    // Were one of these passed on, the outage would show instead.
    r.faults
        .update(|f| f.error = Some(ConnectError::source_unavailable()));
    for forged in [raw, skipped.as_str(), "garbage", ""] {
        let e = read(&r, with_cursor(&q, forged)).await.unwrap_err();
        assert_eq!(e.code, "bad_cursor", "{forged}");
        assert_eq!(e.http_status(), 400);
    }
    let e = read(&r, with_cursor(&q, token)).await.unwrap_err();
    assert_eq!(e.category, ErrorCategory::SourceUnavailable);
}

#[tokio::test]
async fn a_cursor_is_refused_for_another_subject_or_query() {
    let other = grant("avalant", "user-2");
    let r = rig(Opts {
        grants: vec![grant("avalant", "user-1"), other],
        ..Opts::default()
    });
    let q = json!({"select": ["invoice_id"], "limit": 5});
    let token = first_cursor(&r, &q).await;
    // Same tenant and an equal grant: only the subject differs.
    assert!(r
        .rt
        .read(&creds(KEY_C), req(q.clone()), ctl())
        .await
        .is_ok());
    let e =
        r.rt.read(&creds(KEY_C), with_cursor(&q, token.as_str()), ctl())
            .await
            .unwrap_err();
    assert_eq!(e.code, "bad_cursor");
    let q2 = json!({"select": ["invoice_id", "amount"], "limit": 5});
    let e = read(&r, with_cursor(&q2, token.as_str()))
        .await
        .unwrap_err();
    assert_eq!(e.code, "bad_cursor");
}

#[tokio::test]
async fn cursors_expire_and_each_page_renews_the_time() {
    let r = rig(Opts::default());
    let q = json!({"select": ["invoice_id"], "limit": 5});
    let t1 = first_cursor(&r, &q).await;
    r.clock.advance(899);
    let p2 = read(&r, with_cursor(&q, t1.as_str())).await.unwrap();
    r.clock.advance(1);
    let e = read(&r, with_cursor(&q, t1.as_str())).await.unwrap_err();
    assert_eq!(e.code, "cursor_expired");
    assert_eq!(e.http_status(), 409);
    let t2 = p2.next_cursor.unwrap();
    r.clock.advance(800);
    assert!(read(&r, with_cursor(&q, t2.as_str())).await.is_ok());
}

// ---- authentication and tenancy ----------------------------------------------

#[tokio::test]
async fn bad_or_missing_credentials_are_unauthenticated_and_audited() {
    let r = rig(Opts::default());
    for c in [
        Credentials::default(),
        creds("wrong"),
        Credentials {
            authorization: Some("Basic abc".into()),
        },
    ] {
        let e = r.rt.read(&c, spec_req(), ctl()).await.unwrap_err();
        assert_eq!(e.category, ErrorCategory::Unauthenticated);
        assert_eq!(e.http_status(), 401);
    }
    let ev = r.audit.events();
    assert_eq!(ev.len(), 3);
    assert!(ev.iter().all(|e| e.tenant.is_none()
        && e.outcome
            == Outcome::Denied {
                code: "unauthenticated".into()
            }));
}

#[tokio::test]
async fn another_tenants_connection_looks_like_a_missing_one() {
    let r = rig(Opts::default());
    // bob (demo-bank-th) asks for avalant's connection id: not registered for his tenant
    let theirs =
        r.rt.read(&creds(KEY_B), spec_req(), ctl())
            .await
            .unwrap_err();
    let mut ghost = spec_req();
    ghost.connection_id = ConnectionId::new("does-not-exist").unwrap();
    let missing = r.rt.read(&creds(KEY_A), ghost, ctl()).await.unwrap_err();
    assert_eq!(theirs, ConnectError::not_found());
    assert_eq!(theirs, missing);
}

#[tokio::test]
async fn unknown_capability_looks_like_any_missing_resource() {
    let r = rig(Opts::default());
    let mut q = spec_req();
    q.capability = CapabilityId::new("payments.read").unwrap();
    assert_eq!(read(&r, q).await.unwrap_err(), ConnectError::not_found());
}

// ---- policy enforcement -----------------------------------------------------

#[tokio::test]
async fn hidden_fields_and_ghost_fields_get_the_same_denial() {
    let mut g = grant("avalant", "user-1");
    g.read_fields = fnames(&["invoice_id"]);
    g.query_fields = fnames(&["invoice_id"]);
    let r = rig(Opts {
        grants: vec![g],
        ..Opts::default()
    });
    let hidden = read(&r, req(json!({"select": ["amount"]})))
        .await
        .unwrap_err();
    let ghost = read(&r, req(json!({"select": ["nope"]})))
        .await
        .unwrap_err();
    assert_eq!(hidden, ghost);
    assert_eq!(hidden.category, ErrorCategory::Denied);
    let ev = r.audit.events();
    assert!(ev.iter().all(|e| e.outcome
        == Outcome::Denied {
            code: "field_not_permitted".into()
        }));
}

#[tokio::test]
async fn row_constraint_limits_rows_the_runtime_returns() {
    let mut g = grant("avalant", "user-1");
    g.row_constraint = Some(
        serde_json::from_value(json!({"field": "currency", "op": "eq", "value": "THB"})).unwrap(),
    );
    let r = rig(Opts {
        grants: vec![g],
        ..Opts::default()
    });
    let resp = read(
        &r,
        req(json!({"select": ["invoice_id", "currency"], "limit": 100})),
    )
    .await
    .unwrap();
    assert!(!resp.rows.is_empty() && resp.rows.len() < 60);
    let c = FieldName::new("currency").unwrap();
    assert!(resp
        .rows
        .iter()
        .all(|row| row.values[&c] == Cell::Value(Scalar::String("THB".into()))));
}

#[tokio::test]
async fn grant_page_size_clamps_the_response() {
    let mut g = grant("avalant", "user-1");
    g.quotas.max_page_size = 10;
    let r = rig(Opts {
        grants: vec![g],
        ..Opts::default()
    });
    let resp = read(&r, req(json!({"select": ["invoice_id"], "limit": 200})))
        .await
        .unwrap();
    assert_eq!(resp.rows.len(), 10);
    assert!(resp.next_cursor.is_some());
}

#[tokio::test]
async fn non_active_connections_do_not_serve() {
    for st in [
        ConnectionState::RestrictedTest,
        ConnectionState::Suspended,
        ConnectionState::Revoked,
    ] {
        let r = rig(Opts {
            state: st,
            ..Opts::default()
        });
        assert_eq!(
            read(&r, spec_req()).await.unwrap_err().category,
            ErrorCategory::Denied,
            "{st:?}"
        );
    }
}

struct Stale(Arc<FixedClock>, Vec<Grant>);
#[async_trait]
impl PolicySource for Stale {
    async fn snapshot(&self, t: &TenantId) -> Result<Arc<PolicySnapshot>, ConnectError> {
        // issued long before "now": a replica that stopped syncing
        PolicySnapshot::new(t.clone(), 1, self.0.now_unix() - 3_600, 60, self.1.clone())
            .map(Arc::new)
    }
}
struct Broken;
#[async_trait]
impl PolicySource for Broken {
    async fn snapshot(&self, _: &TenantId) -> Result<Arc<PolicySnapshot>, ConnectError> {
        Err(ConnectError::internal())
    }
}

#[tokio::test]
async fn stale_or_unreachable_policy_fails_closed() {
    let clock = Arc::new(FixedClock::new(NOW));
    let r = rig(Opts {
        policy: Some(Arc::new(Stale(clock, vec![grant("avalant", "user-1")]))),
        ..Opts::default()
    });
    let e = read(&r, spec_req()).await.unwrap_err();
    assert_eq!(
        (e.category, e.code.as_str()),
        (ErrorCategory::Denied, "policy_stale")
    );
    assert_eq!(
        r.audit.events()[0].outcome,
        Outcome::Denied {
            code: "policy_stale".into()
        }
    );

    let r = rig(Opts {
        policy: Some(Arc::new(Broken)),
        ..Opts::default()
    });
    let e = read(&r, spec_req()).await.unwrap_err();
    assert_eq!(
        (e.category, e.code.as_str()),
        (ErrorCategory::Denied, "policy_stale")
    );
    assert_eq!(
        r.audit.events()[0].outcome,
        Outcome::Denied {
            code: "policy_unavailable".into()
        }
    );
}

/// Revokes the grant after the first snapshot, i.e. while the read is in flight.
struct RevokeAfterFirst(AtomicUsize, Arc<FixedClock>, Grant);
#[async_trait]
impl PolicySource for RevokeAfterFirst {
    async fn snapshot(&self, t: &TenantId) -> Result<Arc<PolicySnapshot>, ConnectError> {
        let n = self.0.fetch_add(1, Ordering::SeqCst);
        let mut g = self.2.clone();
        if n >= 1 {
            g.state = GrantState::Revoked;
        }
        PolicySnapshot::new(t.clone(), 1, self.1.now_unix(), 60, vec![g]).map(Arc::new)
    }
}

#[tokio::test]
async fn grant_revoked_mid_read_withholds_the_rows() {
    let clock = Arc::new(FixedClock::new(NOW));
    let src = RevokeAfterFirst(AtomicUsize::new(0), clock, grant("avalant", "user-1"));
    let r = rig(Opts {
        policy: Some(Arc::new(src)),
        ..Opts::default()
    });
    let e = read(&r, spec_req()).await.unwrap_err();
    assert_eq!(e.category, ErrorCategory::Denied);
    let ev = r.audit.events();
    assert_eq!(
        ev[0].outcome,
        Outcome::Denied {
            code: "revoked_during_read".into()
        }
    );
    assert_eq!(ev[0].rows, 0, "no rows may be reported as delivered");
}

/// Bumps the grant revision after the first snapshot (e.g. it was narrowed).
struct NarrowAfterFirst(AtomicUsize, Arc<FixedClock>, Grant);
#[async_trait]
impl PolicySource for NarrowAfterFirst {
    async fn snapshot(&self, t: &TenantId) -> Result<Arc<PolicySnapshot>, ConnectError> {
        let mut g = self.2.clone();
        g.revision += self.0.fetch_add(1, Ordering::SeqCst) as u64;
        PolicySnapshot::new(t.clone(), 1, self.1.now_unix(), 60, vec![g]).map(Arc::new)
    }
}

#[tokio::test]
async fn grant_changed_mid_read_is_also_withheld() {
    let clock = Arc::new(FixedClock::new(NOW));
    let r = rig(Opts {
        policy: Some(Arc::new(NarrowAfterFirst(
            AtomicUsize::new(0),
            clock,
            grant("avalant", "user-1"),
        ))),
        ..Opts::default()
    });
    assert_eq!(
        read(&r, spec_req()).await.unwrap_err().category,
        ErrorCategory::Denied
    );
}

// ---- source behaviour -------------------------------------------------------

#[tokio::test]
async fn source_outage_is_an_error_never_an_empty_result() {
    let r = rig(Opts::default());
    r.faults
        .update(|f| f.error = Some(ConnectError::source_unavailable()));
    let e = read(&r, spec_req()).await.unwrap_err();
    assert_eq!(
        (e.category, e.http_status()),
        (ErrorCategory::SourceUnavailable, 503)
    );
    assert_eq!(
        r.audit.events()[0].outcome,
        Outcome::Error {
            category: ErrorCategory::SourceUnavailable,
            code: "source_unavailable".into()
        }
    );
}

#[tokio::test]
async fn slow_source_hits_the_deadline_and_the_caller_can_shorten_it() {
    let r = rig(Opts::default());
    r.faults.update(|f| f.latency_ms = 5_000);
    let mut q = spec_req();
    q.deadline_ms = Some(80);
    let started = std::time::Instant::now();
    let e = read(&r, q).await.unwrap_err();
    assert_eq!(e.category, ErrorCategory::DeadlineExceeded);
    assert!(started.elapsed().as_millis() < 1_000);
}

#[tokio::test]
async fn audit_separates_source_time_from_connects_own() {
    let r = rig(Opts::default());
    r.faults.update(|f| f.latency_ms = 30);
    read(&r, spec_req()).await.unwrap();
    let e = &r.audit.events()[0];
    // The mock sleeps 30 ms in the read; nothing outside it does.
    assert!(e.source_us >= 30_000, "source_us {}", e.source_us);
    assert!(e.duration_us >= e.source_us);
    assert!(e.duration_us - e.source_us < 25_000, "{e:?}");
    assert_eq!(e.duration_ms, e.duration_us / 1000);
}

#[tokio::test]
async fn grant_deadline_wins_over_a_longer_request() {
    let mut g = grant("avalant", "user-1");
    g.quotas.max_deadline_ms = 60;
    let r = rig(Opts {
        grants: vec![g],
        ..Opts::default()
    });
    r.faults.update(|f| f.latency_ms = 5_000);
    let mut q = spec_req();
    q.deadline_ms = Some(2_000);
    let started = std::time::Instant::now();
    assert_eq!(
        read(&r, q).await.unwrap_err().category,
        ErrorCategory::DeadlineExceeded
    );
    assert!(started.elapsed().as_millis() < 1_000);
}

#[tokio::test]
async fn caller_disconnect_cancels_the_read() {
    let r = rig(Opts::default());
    r.faults.update(|f| f.latency_ms = 5_000);
    let c = ctl();
    let token = c.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        token.cancel();
    });
    let e = r.rt.read(&creds(KEY_A), spec_req(), c).await.unwrap_err();
    assert_eq!(e.category, ErrorCategory::Cancelled);
}

#[tokio::test]
async fn misbehaving_adapter_output_never_reaches_the_caller() {
    let r = rig(Opts::default());
    r.faults
        .update(|f| f.misbehave = Some(Misbehave::ExtraColumn));
    let e = read(&r, spec_req()).await.unwrap_err();
    assert_eq!(
        (e.category, e.code.as_str()),
        (ErrorCategory::Internal, "projection_mismatch")
    );
    assert_eq!(e.message, "Internal error.");
    r.faults
        .update(|f| f.misbehave = Some(Misbehave::BadDecimal));
    assert_eq!(
        read(&r, spec_req()).await.unwrap_err().code,
        "bad_cell_type"
    );
}

#[tokio::test]
async fn grant_response_budget_is_enforced() {
    let mut g = grant("avalant", "user-1");
    g.quotas.max_response_bytes = 200;
    let r = rig(Opts {
        grants: vec![g],
        ..Opts::default()
    });
    let e = read(
        &r,
        req(json!({"select": ["invoice_id", "amount"], "limit": 50})),
    )
    .await
    .unwrap_err();
    assert_eq!(
        (e.category, e.code.as_str()),
        (ErrorCategory::BudgetExceeded, "response_too_large")
    );
}

#[tokio::test]
async fn source_credential_rejection_is_not_the_callers_auth_failure() {
    let r = rig(Opts {
        secret: "invalid",
        ..Opts::default()
    });
    let e = read(&r, spec_req()).await.unwrap_err();
    assert_eq!(
        (e.category, e.code.as_str()),
        (ErrorCategory::SourceUnavailable, "source_auth_failed")
    );
}

#[tokio::test]
async fn unresolvable_secret_is_reported_without_naming_it() {
    let clock = Arc::new(FixedClock::new(NOW));
    let rt = Runtime::builder()
        .authenticator(Arc::new(
            StaticKeyAuthenticator::new().with_key(KEY_A, principal("avalant", "user-1")),
        ))
        .policy_source(Arc::new(StaticPolicySource::new(
            clock.clone(),
            1,
            60,
            vec![grant("avalant", "user-1")],
        )))
        .secrets(Arc::new(StaticSecretResolver::new())) // knows nothing
        .audit(Arc::new(MemoryAuditSink::new()))
        .registry(Arc::new(StaticRegistry::new().with(
            tenant("avalant"),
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
    let e = rt.read(&creds(KEY_A), spec_req(), ctl()).await.unwrap_err();
    assert_eq!(e.code, "secret_unavailable");
    assert!(!e.message.contains("vault") && !e.message.contains("mock-erp"));
}

// ---- admission --------------------------------------------------------------

#[tokio::test]
async fn excess_concurrency_is_rejected_fast_and_released_afterwards() {
    let r = rig(Opts {
        config: RuntimeConfig {
            max_in_flight_per_connection: 2,
            ..RuntimeConfig::default()
        },
        ..Opts::default()
    });
    r.faults.update(|f| f.latency_ms = 300);
    let c = creds(KEY_A);
    let one = || r.rt.read(&c, spec_req(), ctl());
    let (a, b, c, d) = tokio::join!(one(), one(), one(), one());
    let results = [a, b, c, d];
    let ok = results.iter().filter(|x| x.is_ok()).count();
    let limited: Vec<_> = results.iter().filter_map(|x| x.as_ref().err()).collect();
    assert_eq!(ok, 2);
    assert_eq!(limited.len(), 2);
    assert!(limited
        .iter()
        .all(|e| e.category == ErrorCategory::RateLimited && e.retry_after_ms == Some(250)));

    // permits are released: the next call succeeds
    r.faults.clear();
    assert!(read(&r, spec_req()).await.is_ok());
}

// ---- audit failure modes ----------------------------------------------------

struct FailingSink;
#[async_trait]
impl AuditSink for FailingSink {
    async fn record(&self, _: &AuditEvent) -> Result<(), ConnectError> {
        Err(ConnectError::internal())
    }
}

#[tokio::test]
async fn failed_audit_withholds_data_by_default_and_can_be_relaxed() {
    let r = rig(Opts {
        audit: Some(Arc::new(FailingSink)),
        ..Opts::default()
    });
    let e = read(&r, spec_req()).await.unwrap_err();
    assert_eq!(e.code, "audit_unavailable");

    let r = rig(Opts {
        audit: Some(Arc::new(FailingSink)),
        config: RuntimeConfig {
            audit_failure: AuditFailureMode::BestEffort,
            ..RuntimeConfig::default()
        },
        ..Opts::default()
    });
    assert!(read(&r, spec_req()).await.is_ok());
}

// ---- discover / describe / health -------------------------------------------

fn cid() -> ConnectionId {
    ConnectionId::new("erp-finance").unwrap()
}

#[tokio::test]
async fn discover_describe_health_respect_grants() {
    let mut g = grant("avalant", "user-1");
    g.read_fields = fnames(&["invoice_id", "amount"]);
    g.query_fields = fnames(&["invoice_id"]);
    let r = rig(Opts {
        grants: vec![g],
        ..Opts::default()
    });
    let c = creds(KEY_A);

    let d =
        r.rt.discover(
            &c,
            DiscoverRequest {
                connection_id: cid(),
                entities: None,
            },
            ctl(),
        )
        .await
        .unwrap();
    assert_eq!(d.entities.len(), 1);

    let s =
        r.rt.describe(
            &c,
            DescribeRequest {
                connection_id: cid(),
                entity: FieldName::new("Invoice").unwrap(),
            },
            ctl(),
        )
        .await
        .unwrap();
    let names: Vec<&str> = s.fields.keys().map(|k| k.as_str()).collect();
    assert_eq!(
        names,
        ["amount", "invoice_id"],
        "ungranted fields are hidden from the schema"
    );

    assert_eq!(
        r.rt.health(&c, cid(), ctl()).await.unwrap().state,
        HealthState::Healthy
    );

    // an entity with no grant is indistinguishable from a nonexistent one
    let a =
        r.rt.describe(
            &c,
            DescribeRequest {
                connection_id: cid(),
                entity: FieldName::new("Payment").unwrap(),
            },
            ctl(),
        )
        .await
        .unwrap_err();
    assert_eq!(a, ConnectError::not_found());
}

#[tokio::test]
async fn without_a_grant_nothing_is_visible() {
    let r = rig(Opts {
        grants: vec![],
        ..Opts::default()
    });
    let c = creds(KEY_A);
    assert_eq!(
        r.rt.discover(
            &c,
            DiscoverRequest {
                connection_id: cid(),
                entities: None
            },
            ctl()
        )
        .await
        .unwrap_err(),
        ConnectError::not_found()
    );
    assert_eq!(
        r.rt.health(&c, cid(), ctl()).await.unwrap_err(),
        ConnectError::not_found()
    );
}

#[tokio::test]
async fn health_reports_a_source_outage_honestly() {
    let r = rig(Opts::default());
    r.faults
        .update(|f| f.error = Some(ConnectError::source_unavailable()));
    // the mock reports its own state; the runtime must not convert it to Healthy
    assert_eq!(
        r.rt.health(&creds(KEY_A), cid(), ctl())
            .await
            .unwrap()
            .state,
        HealthState::Unavailable
    );
    let _ = &r.clock;
}

// ---- defaults ---------------------------------------------------------------

#[tokio::test]
async fn env_secret_resolver() {
    std::env::set_var("CONNECT_TEST_SECRET_X", "abc");
    let t = tenant("avalant");
    let ok = EnvSecretResolver
        .resolve(&t, &SecretRef::new("env://CONNECT_TEST_SECRET_X").unwrap())
        .await
        .unwrap();
    assert_eq!(ok.expose(), "abc");
    for bad in ["env://CONNECT_TEST_NOPE", "vault://x/y", "env://a/b"] {
        let e = EnvSecretResolver
            .resolve(&t, &SecretRef::new(bad).unwrap())
            .await
            .err()
            .unwrap();
        assert_eq!(e.code, "secret_unavailable", "{bad}");
    }
    let _: Option<SecretValue> = None;
}

#[tokio::test]
async fn static_policy_source_loads_json_and_scopes_by_tenant() {
    let clock = Arc::new(FixedClock::new(NOW));
    let file = json!({"version": 5, "grants": [grant("avalant", "user-1")]}).to_string();
    let src = StaticPolicySource::from_json(clock.clone(), 60, &file).unwrap();
    let a = src.snapshot(&tenant("avalant")).await.unwrap();
    assert_eq!((a.version, a.grants().len(), a.is_fresh(NOW)), (5, 1, true));
    assert!(src
        .snapshot(&tenant("demo-bank-th"))
        .await
        .unwrap()
        .grants()
        .is_empty());
    assert!(
        StaticPolicySource::from_json(clock, 60, "{\"version\":1,\"grants\":[],\"x\":1}").is_err()
    );
}

#[tokio::test]
async fn jsonl_sink_writes_one_json_object_per_event() {
    let buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    struct W(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for W {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let r = rig(Opts {
        audit: Some(Arc::new(JsonlAuditSink::new(W(buf.clone())))),
        ..Opts::default()
    });
    read(&r, spec_req()).await.unwrap();
    read(&r, spec_req()).await.unwrap();
    let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    let v: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(v["operation"], "read");
    assert_eq!(v["outcome"], json!({"status": "ok"}));
}
