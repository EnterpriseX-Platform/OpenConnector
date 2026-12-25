//! `connect-demo`: the API over the mock ERP adapter, for trying the contract.
//!
//! **Demo only.** It uses a well-known bearer key (`demo-key`), so it binds to
//! loopback and offers no way to listen elsewhere. Real deployments build a
//! `Runtime` with their own `Authenticator`, `PolicySource` and secrets.
//!
//!   curl -s localhost:8080/v1/read -H "Authorization: Bearer demo-key" \
//!        -H "Content-Type: application/json" -d @request.json

mod sql_demo;

use connect_adapter_mock::MockErp;
use connect_contracts::*;
use connect_policy::{Grant, GrantQuotas, GrantState, Principal};
use connect_runtime::defaults::*;
use connect_runtime::{Clock, ConnectionRecord, Runtime};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

fn names(v: &[&str]) -> BTreeSet<FieldName> {
    v.iter()
        .map(|s| FieldName::new(*s).expect("valid field"))
        .collect()
}

fn fail(msg: &str) -> ! {
    eprintln!("connect-demo: {msg}");
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("CONNECT_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080);
    let clock = Arc::new(SystemClock);
    let tenant = TenantId::new("demo").expect("valid tenant");
    let subject = SubjectId::new("demo-user").expect("valid subject");

    // The mock ERP by default; a real SQL source when CONNECT_DEMO_SQL is set.
    let sql = std::env::var("CONNECT_DEMO_SQL").ok().map(|path| {
        let password = std::env::var("CONNECT_DEMO_SQL_PASSWORD")
            .unwrap_or_else(|_| fail("set CONNECT_DEMO_SQL_PASSWORD (the database password)"));
        sql_demo::load(&path, password).unwrap_or_else(|e| fail(&e))
    });
    let (connection, capability, version, scope, fields, connector, record, secrets) = match sql {
        Some(s) => {
            let cap = s.capability.clone();
            (
                s.config.connection_id.clone(),
                cap.id.clone(),
                cap.version.clone(),
                cap.required_scope.clone(),
                cap.fields.keys().cloned().collect::<BTreeSet<_>>(),
                s.connector,
                ConnectionRecord {
                    config: s.config,
                    state: ConnectionState::Active,
                },
                StaticSecretResolver::new().with(&s.secret_ref, &s.password),
            )
        }
        None => (
            ConnectionId::new("erp-finance").expect("valid id"),
            CapabilityId::new("invoices.read").expect("valid id"),
            "1".to_string(),
            "finance.invoice.read".to_string(),
            names(&[
                "invoice_id",
                "amount",
                "currency",
                "payment_status",
                "due_date",
            ]),
            Arc::new(MockErp::new()) as Arc<dyn connect_sdk::Connector>,
            ConnectionRecord {
                config: MockErp::demo_config("erp-finance"),
                state: ConnectionState::Active,
            },
            StaticSecretResolver::new().with("vault://demo/mock-erp", "demo"),
        ),
    };

    let grant = Grant {
        grant_id: "gr-demo".into(),
        revision: 1,
        state: GrantState::Active,
        tenant: tenant.clone(),
        subject: subject.clone(),
        connection,
        capability,
        capability_version: version,
        scope: scope.clone(),
        read_fields: fields.clone(),
        query_fields: fields,
        row_constraint: None,
        quotas: GrantQuotas::default(),
        expires_at: clock.now_unix() + 24 * 3600,
    };
    let principal = Principal {
        tenant: tenant.clone(),
        subject,
        scopes: [scope].into(),
    };

    let runtime = Runtime::builder()
        .authenticator(Arc::new(
            StaticKeyAuthenticator::new().with_key("demo-key", principal),
        ))
        .policy_source(Arc::new(StaticPolicySource::new(
            clock.clone(),
            1,
            60,
            vec![grant],
        )))
        .secrets(Arc::new(secrets))
        .audit(Arc::new(JsonlAuditSink::stdout()))
        .registry(Arc::new(StaticRegistry::new().with(tenant, record)))
        .clock(clock)
        .cursor_signer(connect_runtime::CursorSigner::ephemeral().expect("system randomness"))
        .connector(connector)
        .build()
        .expect("demo runtime is complete");

    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind loopback port");
    eprintln!("connect-demo listening on http://{addr} (demo key; loopback only)");
    axum::serve(listener, connect_api::router(Arc::new(runtime)))
        .await
        .expect("server");
}
