//! The shared conformance kit against the mock ERP, with every fault hook.

use connect_adapter_mock::{MockErp, INVALID_CREDENTIAL};
use connect_conformance::{run, Hooks, Subject};
use connect_contracts::ConnectError;
use std::sync::Arc;

#[tokio::test]
async fn mock_erp_passes_the_conformance_kit() {
    let mock = MockErp::new();
    let (a, b, c) = (mock.faults(), mock.faults(), mock.faults());
    let subject = Subject {
        name: "mock.erp".into(),
        connector: Arc::new(mock),
        config: MockErp::demo_config("erp-finance"),
        credential: "conformance-credential-value".into(),
        invalid_credential: Some(INVALID_CREDENTIAL.into()),
        evaluates_queries: true,
        hooks: Hooks {
            fail_source: Some(Box::new(move |on| {
                a.update(|f| f.error = on.then(ConnectError::source_unavailable))
            })),
            slow_source: Some(Box::new(move |on| {
                b.update(|f| f.latency_ms = if on { 3_000 } else { 0 })
            })),
            drift_schema: Some(Box::new(move |on| {
                c.update(|f| f.schema_version = on.then(|| "conformance-drift".into()))
            })),
        },
    };
    let report = run(&subject).await;
    println!("{report}");
    report.assert_conforms(&[]);
}
