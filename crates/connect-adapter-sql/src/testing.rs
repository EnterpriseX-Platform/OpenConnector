//! Test support: a sample catalog and a scripted driver.
//!
//! Public so driver crates can reuse the catalog in their own conformance
//! tests. Nothing here talks to a database.

use crate::compile::Statement;
use crate::dialect::Dialect;
use crate::exec::{SqlDriver, SqlError, SqlExecutor, SqlValue};
use crate::mapping::SqlCatalog;
use async_trait::async_trait;
use connect_sdk::{ConnectionConfig, SecretValue};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// One registered view over a finance invoices table; Oracle-style upper-case
/// physical names behind lower-case logical fields.
pub const INVOICE_CATALOG: &str = r#"{
  "connector_id": "sql.view",
  "version": "1.0.0",
  "schema_version": "2026-12-a",
  "views": [{
    "capability": "invoices.read",
    "version": "1",
    "entity": "Invoice",
    "relation": "FINANCE.V_INVOICES",
    "columns": {
      "invoice_no":     {"column": "INVOICE_NO",     "type": "string"},
      "supplier":       {"column": "SUPPLIER_NAME",  "type": "string"},
      "amount":         {"column": "AMOUNT",         "type": "decimal"},
      "currency":       {"column": "CURRENCY",       "type": "string"},
      "payment_status": {"column": "PAYMENT_STATUS", "type": "string"},
      "due_date":       {"column": "DUE_DATE",       "type": "date"},
      "posted_at":      {"column": "POSTED_AT",      "type": "timestamp"},
      "is_disputed":    {"column": "IS_DISPUTED",    "type": "boolean"},
      "line_count":     {"column": "LINE_COUNT",     "type": "integer"}
    },
    "key_fields": ["invoice_no"],
    "filters": ["eq", "in", "range", "and", "or"],
    "max_page_size": 200,
    "required_scope": "invoices:read"
  }]
}"#;

pub fn invoice_catalog() -> SqlCatalog {
    SqlCatalog::from_json(INVOICE_CATALOG).expect("embedded catalog is valid")
}

pub type Handler = dyn Fn(&Statement) -> Result<Vec<Vec<SqlValue>>, SqlError> + Send + Sync;

/// A driver whose executors record every statement and answer from a closure.
#[derive(Clone)]
pub struct ScriptedDriver {
    dialect: Dialect,
    handler: Arc<Handler>,
    log: Arc<Mutex<Vec<Statement>>>,
    open_error: Arc<Mutex<Option<SqlError>>>,
    ping_result: Arc<Mutex<Result<(), SqlError>>>,
    delay: Arc<Mutex<Duration>>,
    reuse: bool,
    reset_result: Arc<Mutex<Result<(), SqlError>>>,
    live: Arc<AtomicUsize>,
}

impl ScriptedDriver {
    pub fn new(
        dialect: Dialect,
        handler: impl Fn(&Statement) -> Result<Vec<Vec<SqlValue>>, SqlError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            dialect,
            handler: Arc::new(handler),
            log: Arc::default(),
            open_error: Arc::default(),
            ping_result: Arc::new(Mutex::new(Ok(()))),
            delay: Arc::default(),
            reuse: false,
            reset_result: Arc::new(Mutex::new(Ok(()))),
            live: Arc::default(),
        }
    }

    /// Let a pool reuse the executors.
    pub fn reusable(mut self) -> Self {
        self.reuse = true;
        self
    }
    pub fn set_reset(&self, r: Result<(), SqlError>) {
        *self.reset_result.lock().unwrap() = r;
    }
    /// Executors that exist right now, idle ones included.
    pub fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// Every statement executed so far, oldest first.
    pub fn statements(&self) -> Vec<Statement> {
        self.log.lock().unwrap().clone()
    }
    pub fn fail_open(&self, e: Option<SqlError>) {
        *self.open_error.lock().unwrap() = e;
    }
    pub fn set_ping(&self, r: Result<(), SqlError>) {
        *self.ping_result.lock().unwrap() = r;
    }
    /// Make every query take this long before answering.
    pub fn set_delay(&self, d: Duration) {
        *self.delay.lock().unwrap() = d;
    }
}

struct ScriptedExecutor(ScriptedDriver);

impl Drop for ScriptedExecutor {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl SqlDriver for ScriptedDriver {
    async fn open(
        &self,
        _config: &ConnectionConfig,
        _credential: SecretValue,
    ) -> Result<Box<dyn SqlExecutor>, SqlError> {
        if let Some(e) = *self.open_error.lock().unwrap() {
            return Err(e);
        }
        self.live.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(ScriptedExecutor(self.clone())))
    }
}

#[async_trait]
impl SqlExecutor for ScriptedExecutor {
    fn dialect(&self) -> Dialect {
        self.0.dialect
    }

    async fn query(
        &self,
        stmt: &Statement,
        _timeout: Duration,
    ) -> Result<Vec<Vec<SqlValue>>, SqlError> {
        self.0.log.lock().unwrap().push(stmt.clone());
        let delay = *self.0.delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        (self.0.handler)(stmt)
    }

    async fn ping(&self, _timeout: Duration) -> Result<(), SqlError> {
        *self.0.ping_result.lock().unwrap()
    }

    fn supports_reuse(&self) -> bool {
        self.0.reuse
    }

    async fn reset(&self, _timeout: Duration) -> Result<(), SqlError> {
        *self.0.reset_result.lock().unwrap()
    }

    async fn close(self: Box<Self>) {}
}
