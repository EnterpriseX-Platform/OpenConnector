//! Connection reuse: who may get an idle connection, and when it is closed.

use connect_adapter_sql::testing::{invoice_catalog, ScriptedDriver};
use connect_adapter_sql::*;
use connect_contracts::manifest::AuthMode;
use connect_contracts::*;
use connect_sdk::*;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

const PW: &str = "s3cret-db-password";

fn ctx_for(tenant: &str) -> ExecutionContext {
    ExecutionContext {
        tenant: TenantId::new(tenant).unwrap(),
        subject: SubjectId::new("user-1").unwrap(),
        grant_version: 1,
        request_id: RequestId::new("req-1").unwrap(),
        trace_id: "t-1".into(),
        deadline: Deadline::after_ms(2_000),
        cancel: CancellationToken::new(),
        quotas: Quotas::default(),
    }
}
fn config() -> ConnectionConfig {
    ConnectionConfig {
        connection_id: ConnectionId::new("erp-finance").unwrap(),
        connector: "sql.view@1.0.0".into(),
        endpoint: json!({"host": "db.internal", "database": "erp"}),
        secret_ref: SecretRef::new("vault://finance/erp-ro").unwrap(),
        auth_mode: AuthMode::ServiceAccount,
        revision: 1,
    }
}

struct Rig {
    driver: ScriptedDriver,
    connector: SqlConnector,
}

fn rig_with(driver: ScriptedDriver, pool: PoolConfig) -> Rig {
    let connector = SqlConnector::new(invoice_catalog(), Arc::new(driver.clone()))
        .unwrap()
        .with_pool(pool)
        .unwrap();
    Rig { driver, connector }
}
fn empty() -> ScriptedDriver {
    ScriptedDriver::new(Dialect::Postgres, |_| Ok(vec![])).reusable()
}
fn rig() -> Rig {
    rig_with(empty(), PoolConfig::default())
}

impl Rig {
    async fn open_as(&self, tenant: &str, cfg: &ConnectionConfig, pw: &str) -> Box<dyn Session> {
        self.connector
            .connect(&ctx_for(tenant), cfg, SecretValue::new(pw))
            .await
            .unwrap()
    }
    async fn open(&self) -> Box<dyn Session> {
        self.open_as("avalant", &config(), PW).await
    }
    async fn read(&self, s: &dyn Session) -> Result<ReadPage, ConnectError> {
        let q: Query = serde_json::from_value(json!({"select": ["invoice_no"]})).unwrap();
        let cap = &self.connector.manifest().capabilities[0];
        s.read(&ctx_for("avalant"), cap, &q).await
    }
    /// (opened, reused, idle)
    fn stats(&self) -> (u64, u64, usize) {
        let s = self.connector.pool_stats().unwrap();
        (s.opened, s.reused, s.idle)
    }
}

#[tokio::test]
async fn a_clean_connection_is_reused() {
    let r = rig();
    for _ in 0..3 {
        let s = r.open().await;
        r.read(&*s).await.unwrap();
        s.close().await;
    }
    assert_eq!(r.stats(), (1, 2, 1));
    assert_eq!(r.driver.live(), 1);
}

#[tokio::test]
async fn sessions_in_use_at_once_never_share_a_connection() {
    let r = rig();
    let (a, b) = (r.open().await, r.open().await);
    assert_eq!(r.stats(), (2, 0, 0));
    a.close().await;
    b.close().await;
    assert_eq!(r.stats(), (2, 0, 2));
}

#[tokio::test]
async fn never_shared_across_tenants_even_with_identical_settings() {
    let r = rig();
    r.open_as("avalant", &config(), PW).await.close().await;
    let other = r.open_as("demo-bank-th", &config(), PW).await;
    assert_eq!(r.stats(), (2, 0, 1));
    other.close().await;
    // Each tenant gets its own back, and the session still checks the tenant.
    let mine = r.open_as("avalant", &config(), PW).await;
    assert_eq!(r.stats(), (2, 1, 1));
    let e = mine.health(&ctx_for("demo-bank-th")).await.unwrap_err();
    assert_eq!(e.category, ErrorCategory::Denied);
}

#[tokio::test]
async fn never_shared_across_connections() {
    let r = rig();
    r.open().await.close().await;
    let mut other = config();
    other.connection_id = ConnectionId::new("erp-hr").unwrap();
    r.open_as("avalant", &other, PW).await.close().await;
    assert_eq!(r.stats(), (2, 0, 2));
}

#[tokio::test]
async fn a_changed_credential_or_config_discards_the_old_connections() {
    let r = rig();
    r.open().await.close().await;
    let s = r.open_as("avalant", &config(), "rotated").await;
    assert_eq!(r.stats(), (2, 0, 0));
    assert_eq!(r.driver.live(), 1, "the old connection is closed");
    s.close().await;

    let mut changes = [config(), config(), config()];
    changes[0].endpoint = json!({"host": "other.internal", "database": "erp"});
    changes[1].revision = 2;
    changes[2].secret_ref = SecretRef::new("vault://finance/other").unwrap();
    for (i, cfg) in changes.iter().enumerate() {
        r.open_as("avalant", cfg, "rotated").await.close().await;
        assert_eq!(r.stats(), (3 + i as u64, 0, 1), "change {i}");
    }
}

#[tokio::test]
async fn a_connection_opened_with_an_old_credential_is_not_kept() {
    let r = rig();
    let old = r.open().await;
    r.open_as("avalant", &config(), "rotated")
        .await
        .close()
        .await;
    old.close().await;
    assert_eq!(r.stats(), (2, 0, 1));
    r.open_as("avalant", &config(), "rotated").await;
    assert_eq!(r.stats(), (2, 1, 0));
}

#[tokio::test]
async fn a_failed_statement_closes_the_connection() {
    for e in [
        SqlError::Timeout,
        SqlError::Unavailable,
        SqlError::ObjectMissing,
        SqlError::Other,
    ] {
        let driver = ScriptedDriver::new(Dialect::Postgres, move |_| Err(e)).reusable();
        let r = rig_with(driver, PoolConfig::default());
        let s = r.open().await;
        assert!(r.read(&*s).await.is_err());
        s.close().await;
        assert_eq!((r.stats(), r.driver.live()), ((1, 0, 0), 0), "{e:?}");
    }
}

#[tokio::test]
async fn an_abandoned_statement_closes_the_connection() {
    let r = rig();
    r.driver.set_delay(Duration::from_secs(5));
    let s = r.open().await;
    // The caller goes away mid-query, then the session is closed normally.
    let cut = tokio::time::timeout(Duration::from_millis(20), r.read(&*s)).await;
    assert!(cut.is_err());
    s.close().await;
    assert_eq!((r.stats(), r.driver.live()), ((1, 0, 0), 0));
}

#[tokio::test]
async fn a_dropped_session_is_closed_not_reused() {
    let r = rig();
    drop(r.open().await);
    assert_eq!((r.stats(), r.driver.live()), ((1, 0, 0), 0));
}

#[tokio::test]
async fn a_failed_reset_opens_a_fresh_connection_and_drops_the_rest() {
    let r = rig();
    let (a, b) = (r.open().await, r.open().await);
    a.close().await;
    b.close().await;
    r.driver.set_reset(Err(SqlError::Unavailable));
    let s = r.open().await;
    r.read(&*s).await.unwrap();
    assert_eq!((r.stats(), r.driver.live()), ((3, 0, 0), 1));
}

#[tokio::test]
async fn a_driver_that_does_not_opt_in_is_never_reused() {
    let driver = ScriptedDriver::new(Dialect::Oracle, |_| Ok(vec![]));
    let r = rig_with(driver, PoolConfig::default());
    r.open().await.close().await;
    r.open().await.close().await;
    assert_eq!((r.stats(), r.driver.live()), ((2, 0, 0), 0));
}

#[tokio::test]
async fn idle_connections_are_capped() {
    let limits = PoolConfig {
        max_idle_per_connection: 2,
        max_idle_total: 3,
        ..PoolConfig::default()
    };
    let r = rig_with(empty(), limits);
    for tenant in ["avalant", "demo-bank-th"] {
        let mut open = Vec::new();
        for _ in 0..3 {
            open.push(r.open_as(tenant, &config(), PW).await);
        }
        for s in open {
            s.close().await;
        }
    }
    // Two for the first tenant, then only one more fits in total.
    assert_eq!((r.stats(), r.driver.live()), ((6, 0, 3), 3));

    let none = PoolConfig {
        max_idle_per_connection: 0,
        ..PoolConfig::default()
    };
    let r = rig_with(empty(), none);
    r.open().await.close().await;
    assert_eq!((r.stats(), r.driver.live()), ((1, 0, 0), 0));
}

#[tokio::test(start_paused = true)]
async fn idle_connections_are_closed_without_further_traffic() {
    let r = rig();
    r.open().await.close().await;
    tokio::time::sleep(Duration::from_secs(59)).await;
    assert_eq!(r.driver.live(), 1);
    tokio::time::sleep(Duration::from_secs(32)).await;
    assert_eq!((r.stats().2, r.driver.live()), (0, 0));
    // And the reaper starts again for the next one.
    r.open().await.close().await;
    tokio::time::sleep(Duration::from_secs(91)).await;
    assert_eq!(r.driver.live(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_busy_connection_is_still_replaced_at_its_maximum_age() {
    let r = rig();
    for _ in 0..11 {
        r.open().await.close().await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
    // Ten uses in the first 300 seconds, then a new connection.
    assert_eq!((r.stats().0, r.stats().1), (2, 9));
}
