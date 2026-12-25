//! PostgreSQL driver for the SQL view connector.
//!
//! Implements [`SqlDriver`] / [`SqlExecutor`] for the statements
//! `connect-adapter-sql` compiles. What it adds on top of the compiler's
//! guarantees:
//!
//! * **Read-only twice over:** the session starts with
//!   `default_transaction_read_only=on`, and every query runs inside an
//!   explicit `BEGIN READ ONLY`. A view that tries to write fails in the
//!   database. Still give the connection a role that can only `SELECT` the
//!   registered views; that role is the real wall.
//! * **Server-side timeout:** each query sets `statement_timeout` from the
//!   remaining request deadline, so the database stops work the caller no
//!   longer waits for.
//! * **TLS by default:** `tls` is `require` unless the host is loopback. The
//!   certificate chain and host name are verified, against `ca_pem` if given
//!   or the operating system's roots otherwise.
//! * **Bound parameters only.** Strings, integers and booleans bind natively;
//!   decimals, dates and timestamps bind as text and are cast by the
//!   statement (see `Dialect::bind_marker`).
//! * **Canonical results:** columns come back as text, `bigint` or boolean
//!   per their registered type, with timestamps rendered in UTC.
//! * **Payload-free errors:** database messages never leave this crate; only
//!   a [`SqlError`] kind does.
//!
//! One connection per session. `SqlConnector::with_pool` reuses them after
//! `DISCARD ALL`, which returns a session to its login state.
//!
//! Register the connection with an endpoint like
//! `{"host": "db.internal", "port": 5432, "database": "erp", "user": "connect_ro"}`.
//! The password comes from the resolved secret, never from the endpoint.

pub mod endpoint;

use async_trait::async_trait;
use connect_adapter_sql::{Dialect, SqlDriver, SqlError, SqlExecutor, SqlValue, Statement};
use connect_contracts::FieldType;
use connect_sdk::{ConnectionConfig, SecretValue};
use endpoint::{PgEndpoint, TlsMode};
use std::error::Error as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_postgres::types::{ToSql, Type};
use tokio_postgres::{Client, NoTls, Row};

/// Largest amount of text one statement may return, as a memory guard. The
/// response budget is enforced later and is smaller.
const MAX_RESULT_BYTES: usize = 8 * 1024 * 1024;
/// Extra time the client waits beyond the server-side timeout before giving up.
const CLIENT_GRACE: Duration = Duration::from_millis(500);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Default)]
pub struct PostgresDriver;

/// Classify a failure. SQLSTATE classes are documented by PostgreSQL; anything
/// unrecognized is `Other` and surfaces as a generic internal error.
fn classify(e: &tokio_postgres::Error, connecting: bool) -> SqlError {
    if let Some(state) = e.code() {
        let c = state.code();
        return match c {
            "28P01" | "28000" => SqlError::AuthFailed,
            "57014" => SqlError::Timeout,
            // undefined_table, undefined_column, invalid_schema_name,
            // insufficient_privilege.
            "42P01" | "42703" | "3F000" | "42501" => SqlError::ObjectMissing,
            // connection exceptions, operator intervention (shutdown), too many connections.
            _ if c.starts_with("08") || c.starts_with("57P") || c == "53300" => {
                SqlError::Unavailable
            }
            _ => SqlError::Other,
        };
    }
    let io = e
        .source()
        .is_some_and(|s| s.downcast_ref::<std::io::Error>().is_some());
    if connecting || io || e.is_closed() {
        SqlError::Unavailable
    } else {
        SqlError::Other
    }
}

#[cfg(feature = "tls")]
fn tls_connector(
    ca_pem: Option<&str>,
) -> Result<tokio_postgres_rustls::MakeRustlsConnect, SqlError> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    use std::sync::Arc;

    let mut roots = rustls::RootCertStore::empty();
    match ca_pem {
        Some(pem) => {
            for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                let cert = cert.map_err(|_| SqlError::Other)?;
                roots.add(cert).map_err(|_| SqlError::Other)?;
            }
        }
        None => {
            for cert in rustls_native_certs::load_native_certs().certs {
                // Skip roots rustls cannot parse rather than failing every connection.
                let _ = roots.add(cert);
            }
        }
    }
    if roots.is_empty() {
        return Err(SqlError::Other);
    }
    // `ring` offers classical TLS 1.2/1.3 only (no post-quantum key exchange),
    // which rustls flags as deprecated. Switching to `aws-lc-rs` adds that, at
    // the cost of a heavier native build; a deployment decision, not yet made.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| SqlError::Other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_postgres_rustls::MakeRustlsConnect::new(config))
}

#[async_trait]
impl SqlDriver for PostgresDriver {
    async fn open(
        &self,
        config: &ConnectionConfig,
        credential: SecretValue,
    ) -> Result<Box<dyn SqlExecutor>, SqlError> {
        let ep = PgEndpoint::from_config(config)?;
        let mut pg = tokio_postgres::Config::new();
        pg.host(&ep.host)
            .port(ep.port)
            .dbname(&ep.database)
            .user(&ep.user)
            .password(credential.expose())
            .application_name("enterprisex-connect")
            .connect_timeout(CONNECT_TIMEOUT)
            .options("-c default_transaction_read_only=on -c TimeZone=UTC");

        let (client, task) = match ep.tls {
            TlsMode::Disable => {
                let (client, conn) = pg.connect(NoTls).await.map_err(|e| classify(&e, true))?;
                (
                    client,
                    tokio::spawn(async move {
                        let _ = conn.await;
                    }),
                )
            }
            TlsMode::Require => {
                #[cfg(feature = "tls")]
                {
                    let tls = tls_connector(ep.ca_pem.as_deref())?;
                    let (client, conn) = pg.connect(tls).await.map_err(|e| classify(&e, true))?;
                    (
                        client,
                        tokio::spawn(async move {
                            let _ = conn.await;
                        }),
                    )
                }
                // Built without TLS: refuse rather than silently downgrade.
                #[cfg(not(feature = "tls"))]
                {
                    return Err(SqlError::Other);
                }
            }
        };
        Ok(Box::new(PgExecutor {
            client,
            task,
            gate: Mutex::new(()),
            dirty: AtomicBool::new(false),
        }))
    }
}

struct PgExecutor {
    client: Client,
    task: JoinHandle<()>,
    /// One transaction at a time on this connection.
    gate: Mutex<()>,
    /// Set while a transaction may be open; a cancelled query leaves it set.
    dirty: AtomicBool,
}

fn param_type(ty: FieldType) -> Type {
    match ty {
        FieldType::Integer => Type::INT8,
        FieldType::Boolean => Type::BOOL,
        // Decimal, date and timestamp are cast in the statement.
        FieldType::String | FieldType::Decimal | FieldType::Date | FieldType::Timestamp => {
            Type::TEXT
        }
    }
}

fn to_sql_param(p: &connect_adapter_sql::Param) -> Result<Box<dyn ToSql + Sync + Send>, SqlError> {
    use connect_contracts::Scalar;
    Ok(match (&p.value, p.ty) {
        (Scalar::Integer(i), FieldType::Integer) => Box::new(*i),
        (Scalar::Bool(b), FieldType::Boolean) => Box::new(*b),
        (Scalar::String(s), FieldType::Integer | FieldType::Boolean) => {
            // Cannot happen: the compiler validates value against type.
            let _ = s;
            return Err(SqlError::Other);
        }
        (Scalar::String(s), _) => Box::new(s.clone()),
        _ => return Err(SqlError::Other),
    })
}

fn decode(row: &Row, i: usize, ty: FieldType, budget: &mut usize) -> Result<SqlValue, SqlError> {
    let bad = |_| SqlError::Other;
    Ok(match ty {
        FieldType::Integer => row
            .try_get::<_, Option<i64>>(i)
            .map_err(bad)?
            .map_or(SqlValue::Null, SqlValue::Integer),
        FieldType::Boolean => row
            .try_get::<_, Option<bool>>(i)
            .map_err(bad)?
            .map_or(SqlValue::Null, SqlValue::Bool),
        _ => match row.try_get::<_, Option<String>>(i).map_err(bad)? {
            None => SqlValue::Null,
            Some(s) => {
                *budget = budget.checked_sub(s.len()).ok_or(SqlError::Other)?;
                SqlValue::Text(s)
            }
        },
    })
}

impl PgExecutor {
    async fn run(&self, stmt: &Statement, timeout_ms: u64) -> Result<Vec<Vec<SqlValue>>, SqlError> {
        let q = |e: tokio_postgres::Error| classify(&e, false);
        self.client
            .batch_execute("BEGIN READ ONLY")
            .await
            .map_err(q)?;
        // Per-transaction settings, bound rather than interpolated.
        self.client
            .query_one(
                "SELECT set_config('statement_timeout', $1, true), \
                        set_config('TimeZone', 'UTC', true)",
                &[&timeout_ms.to_string()],
            )
            .await
            .map_err(q)?;

        let types: Vec<Type> = stmt.params().iter().map(|p| param_type(p.ty)).collect();
        let prepared = self
            .client
            .prepare_typed(stmt.sql(), &types)
            .await
            .map_err(q)?;
        let owned = stmt
            .params()
            .iter()
            .map(to_sql_param)
            .collect::<Result<Vec<_>, _>>()?;
        let refs: Vec<&(dyn ToSql + Sync)> = owned
            .iter()
            .map(|b| b.as_ref() as &(dyn ToSql + Sync))
            .collect();
        let rows = self.client.query(&prepared, &refs).await.map_err(q)?;

        let mut budget = MAX_RESULT_BYTES;
        let out = rows
            .iter()
            .map(|row| {
                stmt.column_types()
                    .iter()
                    .enumerate()
                    .map(|(i, ty)| decode(row, i, *ty, &mut budget))
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.client.batch_execute("ROLLBACK").await.map_err(q)?;
        Ok(out)
    }
}

#[async_trait]
impl SqlExecutor for PgExecutor {
    fn dialect(&self) -> Dialect {
        Dialect::Postgres
    }

    async fn query(
        &self,
        stmt: &Statement,
        timeout: Duration,
    ) -> Result<Vec<Vec<SqlValue>>, SqlError> {
        let _one_at_a_time = self.gate.lock().await;
        // A previous query that was cancelled mid-flight may have left a
        // transaction open; clear it before starting another.
        if self.dirty.swap(false, Ordering::SeqCst) {
            let _ = self.client.batch_execute("ROLLBACK").await;
        }
        let ms = timeout.as_millis().clamp(1, 600_000) as u64;
        self.dirty.store(true, Ordering::SeqCst);
        let result =
            tokio::time::timeout(Duration::from_millis(ms) + CLIENT_GRACE, self.run(stmt, ms))
                .await
                .unwrap_or(Err(SqlError::Timeout));
        // Only a completed round trip proves the transaction is closed.
        if result.is_ok() {
            self.dirty.store(false, Ordering::SeqCst);
        } else {
            let _ = self.client.batch_execute("ROLLBACK").await;
            self.dirty.store(false, Ordering::SeqCst);
        }
        result
    }

    async fn ping(&self, timeout: Duration) -> Result<(), SqlError> {
        let _one_at_a_time = self.gate.lock().await;
        tokio::time::timeout(timeout.max(Duration::from_millis(1)), async {
            self.client
                .simple_query("SELECT 1")
                .await
                .map(|_| ())
                .map_err(|e| classify(&e, false))
        })
        .await
        .unwrap_or(Err(SqlError::Timeout))
    }

    fn supports_reuse(&self) -> bool {
        true
    }

    /// `DISCARD ALL` resets settings to the login defaults (read-only among
    /// them), and drops prepared statements, temporary tables and session
    /// locks. It fails inside a transaction, so a leftover one is caught too.
    async fn reset(&self, timeout: Duration) -> Result<(), SqlError> {
        let _one_at_a_time = self.gate.lock().await;
        match tokio::time::timeout(timeout, self.client.batch_execute("DISCARD ALL")).await {
            Ok(r) => r.map_err(|e| classify(&e, false)),
            Err(_elapsed) => Err(SqlError::Timeout),
        }
    }

    async fn close(self: Box<Self>) {
        drop(self.client);
        self.task.abort();
    }
}
