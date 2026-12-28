//! The shared conformance kit against the SQL connector on a scripted driver.
//!
//! The scripted driver answers every query with no rows, so the data checks
//! are skipped here; they run against a real PostgreSQL in the driver's live
//! tests. Everything else runs, with and without connection reuse.

use connect_adapter_sql::testing::{invoice_catalog, ScriptedDriver};
use connect_adapter_sql::{Dialect, PoolConfig, SqlConnector, SqlError};
use connect_conformance::{run, Hooks, Subject};
use connect_contracts::manifest::AuthMode;
use connect_contracts::*;
use connect_sdk::ConnectionConfig;
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Skipped because a scripted source has no data and no way to change schema.
const EXPECTED_SKIPS: &[&str] = &[
    "connect.invalid_credential",
    "data.full_read",
    "data.deterministic",
    "data.projection",
    "data.sort",
    "data.filters",
    "data.pagination",
    "data.quota",
    "data.cursor_binding",
    "fault.schema_drift",
];

fn subject(reuse: bool) -> Subject {
    let failing = Arc::new(AtomicBool::new(false));
    let f = failing.clone();
    let driver = ScriptedDriver::new(Dialect::Postgres, move |_| {
        if f.load(Ordering::SeqCst) {
            Err(SqlError::Unavailable)
        } else {
            Ok(vec![])
        }
    });
    let driver = if reuse { driver.reusable() } else { driver };
    let mut connector = SqlConnector::new(invoice_catalog(), Arc::new(driver.clone())).unwrap();
    if reuse {
        connector = connector.with_pool(PoolConfig::default()).unwrap();
    }
    let config = ConnectionConfig {
        connection_id: ConnectionId::new("erp-finance").unwrap(),
        connector: connector.connector_ref(),
        endpoint: json!({"host": "db.internal"}),
        secret_ref: SecretRef::new("vault://finance/erp-ro").unwrap(),
        auth_mode: AuthMode::ServiceAccount,
        revision: 1,
    };
    let (fail, slow) = (driver.clone(), driver);
    Subject {
        name: format!("sql.view on a scripted driver (reuse {reuse})"),
        connector: Arc::new(connector),
        config,
        credential: "conformance-db-password".into(),
        invalid_credential: None,
        evaluates_queries: false,
        hooks: Hooks {
            fail_source: Some(Box::new(move |on| {
                failing.store(on, Ordering::SeqCst);
                fail.set_ping(if on {
                    Err(SqlError::Unavailable)
                } else {
                    Ok(())
                });
            })),
            slow_source: Some(Box::new(move |on| {
                slow.set_delay(if on {
                    Duration::from_secs(3)
                } else {
                    Duration::ZERO
                })
            })),
            drift_schema: None,
        },
    }
}

#[tokio::test]
async fn sql_connector_passes_the_contract_checks() {
    let report = run(&subject(false)).await;
    println!("{report}");
    report.assert_conforms(EXPECTED_SKIPS);
}

#[tokio::test]
async fn sql_connector_with_connection_reuse_passes_the_contract_checks() {
    let report = run(&subject(true)).await;
    println!("{report}");
    report.assert_conforms(EXPECTED_SKIPS);
}
