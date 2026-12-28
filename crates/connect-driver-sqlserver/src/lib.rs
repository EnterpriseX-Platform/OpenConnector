//! SQL Server driver for the SQL view connector.
//!
//! Implements [`SqlDriver`] / [`SqlExecutor`] for the statements
//! `connect-adapter-sql` compiles (`Dialect::SqlServer`), over TDS using the
//! pure-Rust `tiberius` client. What it adds on top of the compiler's
//! guarantees:
//!
//! * **No engine-level read-only switch exists in SQL Server.** The wall is
//!   the login: give the registered account `SELECT` on the registered views
//!   and nothing else. On top of that, the login declares
//!   `ApplicationIntent=ReadOnly`, and every query runs inside a transaction
//!   that is always rolled back, with `XACT_ABORT ON`.
//! * **Timeouts are enforced by the client, and cannot stop the server.**
//!   SQL Server has no per-statement timeout setting and this client cannot
//!   send a TDS attention. When the deadline passes the caller is released and
//!   the connection is dropped, but a CPU-bound statement keeps running on the
//!   server until it finishes (measured: still running 30 s later). Bound the
//!   damage on the server: a Resource Governor workload group for the login
//!   (`REQUEST_MAX_CPU_TIME_SEC`), and/or the endpoint's `max_query_cost`,
//!   which refuses statements whose estimated cost is too high before they
//!   start. `LOCK_TIMEOUT` bounds time spent waiting on locks.
//! * **Encrypted by default:** `tls` is `require` (the whole connection, not
//!   only the login) unless the host is loopback. The certificate chain and
//!   host name are verified against the operating system's roots, plus
//!   `ca_pem` if given. `ca_pem` adds a CA; it does not replace the system's
//!   (see `Endpoint::ca_pem`).
//! * **Bound parameters only.** Integers and booleans bind natively; decimals,
//!   dates and timestamps bind as `nvarchar` and are converted by the
//!   statement with explicit styles (see `Dialect::bind_marker`), so session
//!   language and `DATEFORMAT` can never change a value's meaning.
//! * **Canonical results**, again by the statement (`Dialect::select_expr`).
//! * **Payload-free errors:** server messages never leave this crate; only a
//!   [`SqlError`] kind does.
//!
//! One connection per session. This driver does not opt in to connection reuse:
//! its session reset would first need testing against a real database.
//!
//! Register the connection with an endpoint like
//! `{"host": "db.internal", "port": 1433, "database": "erp", "user": "connect_ro"}`.
//! The password comes from the resolved secret, never from the endpoint.

pub mod endpoint;

use async_trait::async_trait;
use connect_adapter_sql::{Dialect, Param, SqlDriver, SqlError, SqlExecutor, SqlValue, Statement};
use connect_contracts::{FieldType, Scalar};
use connect_sdk::{ConnectionConfig, SecretValue};
use endpoint::{MsEndpoint, TlsMode};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tiberius::{AuthMethod, Client, Config, EncryptionLevel, Query, Row};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

type Conn = Client<Compat<TcpStream>>;

/// Largest amount of text one statement may return, as a memory guard.
const MAX_RESULT_BYTES: usize = 8 * 1024 * 1024;
/// Extra time the client waits beyond the deadline before giving up.
const CLIENT_GRACE: Duration = Duration::from_millis(500);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Default)]
pub struct SqlServerDriver;

/// Classify a failure by SQL Server error number. Anything unrecognized is
/// `Other` and surfaces as a generic internal error.
fn classify(e: &tiberius::error::Error) -> SqlError {
    use tiberius::error::Error as E;
    match e {
        E::Server(t) => match t.code() {
            // Login failed / password expired or must change.
            18456 | 18452 | 18451 | 18487 | 18488 => SqlError::AuthFailed,
            // Cannot open database at login; invalid object; invalid column;
            // permission denied on object, column or database.
            4060 | 208 | 207 | 229 | 230 | 262 | 297 | 916 => SqlError::ObjectMissing,
            // Lock request time out period exceeded; query cancelled.
            // 8649: estimated cost exceeds QUERY_GOVERNOR_COST_LIMIT.
            1222 | 3617 | 8649 => SqlError::Timeout,
            // Server shutting down / restarting, out of connections.
            6005 | 6006 | 10928 | 10929 | 40197 | 40501 | 40613 => SqlError::Unavailable,
            _ => SqlError::Other,
        },
        E::Io { .. } | E::Tls(_) | E::Routing { .. } => SqlError::Unavailable,
        _ => SqlError::Other,
    }
}

fn is_server_error(e: &tiberius::error::Error) -> bool {
    matches!(e, tiberius::error::Error::Server(_))
}

/// A private, short-lived file holding the public CA certificate, because the
/// TDS client reads its trust anchor only from a path. Removed on drop.
struct CaFile(std::path::PathBuf);

static CA_SEQ: AtomicU64 = AtomicU64::new(0);

impl CaFile {
    fn create(pem: &str) -> Result<Self, SqlError> {
        use std::io::Write;
        let name = format!(
            "connect-ca-{}-{}-{}.pem",
            std::process::id(),
            CA_SEQ.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let path = std::env::temp_dir().join(name);
        // `create_new` refuses to follow a pre-planted file or link.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|_| SqlError::Other)?;
        let file = Self(path);
        f.write_all(pem.as_bytes()).map_err(|_| SqlError::Other)?;
        Ok(file)
    }
}

impl Drop for CaFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn connect(ep: &MsEndpoint, password: &str) -> Result<Conn, SqlError> {
    let mut cfg = Config::new();
    cfg.host(&ep.host);
    cfg.port(ep.port);
    cfg.database(&ep.database);
    cfg.application_name("enterprisex-connect");
    cfg.authentication(AuthMethod::sql_server(&ep.user, password));
    cfg.readonly(true);
    let ca = match ep.tls {
        TlsMode::Disable => {
            cfg.encryption(EncryptionLevel::NotSupported);
            None
        }
        TlsMode::Require => {
            // `Required` encrypts the whole connection and fails if the
            // server cannot; never a silent downgrade.
            cfg.encryption(EncryptionLevel::Required);
            match &ep.ca_pem {
                Some(pem) => {
                    let f = CaFile::create(pem)?;
                    cfg.trust_cert_ca(f.0.to_string_lossy());
                    Some(f)
                }
                None => None,
            }
        }
    };
    let (host, port) = (ep.host.clone(), ep.port);
    // The TDS client may panic while loading platform roots; run it on its own
    // task so a panic becomes an error instead of unwinding into the caller.
    let task = tokio::spawn(async move {
        let tcp = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|_| SqlError::Unavailable)?;
        let _ = tcp.set_nodelay(true);
        Client::connect(cfg, tcp.compat_write())
            .await
            .map_err(|e| classify(&e))
    });
    let result = tokio::time::timeout(CONNECT_TIMEOUT, task).await;
    drop(ca);
    match result {
        Err(_) => Err(SqlError::Timeout),
        Ok(Err(_panicked_or_cancelled)) => Err(SqlError::Other),
        Ok(Ok(r)) => r,
    }
}

#[async_trait]
impl SqlDriver for SqlServerDriver {
    async fn open(
        &self,
        config: &ConnectionConfig,
        credential: SecretValue,
    ) -> Result<Box<dyn SqlExecutor>, SqlError> {
        let ep = MsEndpoint::from_config(config)?;
        let client = connect(&ep, credential.expose()).await?;
        Ok(Box::new(MsExecutor {
            ep,
            credential,
            conn: Mutex::new(Some(client)),
        }))
    }
}

struct MsExecutor {
    ep: MsEndpoint,
    /// Kept so a dropped connection can be re-established. Held in memory only.
    credential: SecretValue,
    /// One statement at a time; `None` after a failure that left the
    /// connection in an unknown state.
    conn: Mutex<Option<Conn>>,
}

fn bind_all(q: &mut Query<'_>, params: &[Param]) -> Result<(), SqlError> {
    for p in params {
        match (&p.value, p.ty) {
            (Scalar::Integer(i), FieldType::Integer) => q.bind(*i),
            (Scalar::Bool(b), FieldType::Boolean) => q.bind(*b),
            (Scalar::String(s), FieldType::Integer | FieldType::Boolean) => {
                // Cannot happen: the compiler validates value against type.
                let _ = s;
                return Err(SqlError::Other);
            }
            (Scalar::String(s), _) => q.bind(s.clone()),
            _ => return Err(SqlError::Other),
        }
    }
    Ok(())
}

fn decode(row: &Row, i: usize, ty: FieldType, budget: &mut usize) -> Result<SqlValue, SqlError> {
    let bad = |_| SqlError::Other;
    Ok(match ty {
        FieldType::Integer => row
            .try_get::<i64, _>(i)
            .map_err(bad)?
            .map_or(SqlValue::Null, SqlValue::Integer),
        FieldType::Boolean => row
            .try_get::<bool, _>(i)
            .map_err(bad)?
            .map_or(SqlValue::Null, SqlValue::Bool),
        _ => match row.try_get::<&str, _>(i).map_err(bad)? {
            None => SqlValue::Null,
            Some(s) => {
                *budget = budget.checked_sub(s.len()).ok_or(SqlError::Other)?;
                SqlValue::Text(s.to_owned())
            }
        },
    })
}

/// Wrap the compiled `SELECT` so it always runs in a transaction that is
/// rolled back. `ms` and nothing else is interpolated, and it is a number.
fn wrap(sql: &str, lock_timeout_ms: u64, cost_limit: Option<u32>) -> String {
    let governor = cost_limit.map_or(String::new(), |c| {
        format!("SET QUERY_GOVERNOR_COST_LIMIT {c}; ")
    });
    format!(
        "SET NOCOUNT ON; SET XACT_ABORT ON; SET LOCK_TIMEOUT {lock_timeout_ms}; {governor}\
         BEGIN TRAN; {sql}; ROLLBACK TRAN;"
    )
}

impl MsExecutor {
    async fn run(
        conn: &mut Conn,
        stmt: &Statement,
        ms: u64,
        cost_limit: Option<u32>,
    ) -> Result<Vec<Vec<SqlValue>>, tiberius::error::Error> {
        let sql = wrap(stmt.sql(), ms, cost_limit);
        let mut q = Query::new(sql);
        // Failure here is a driver/contract bug; surface it as a protocol error.
        bind_all(&mut q, stmt.params())
            .map_err(|_| tiberius::error::Error::Conversion("parameter".into()))?;
        let rows = q.query(conn).await?.into_first_result().await?;
        let mut budget = MAX_RESULT_BYTES;
        rows.iter()
            .map(|row| {
                stmt.column_types()
                    .iter()
                    .enumerate()
                    .map(|(i, ty)| decode(row, i, *ty, &mut budget))
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| tiberius::error::Error::Conversion("row".into()))
    }

    /// Connect again if the previous connection was dropped.
    async fn ensure<'a>(&self, slot: &'a mut Option<Conn>) -> Result<&'a mut Conn, SqlError> {
        if slot.is_none() {
            *slot = Some(connect(&self.ep, self.credential.expose()).await?);
        }
        slot.as_mut().ok_or(SqlError::Unavailable)
    }
}

#[async_trait]
impl SqlExecutor for MsExecutor {
    fn dialect(&self) -> Dialect {
        Dialect::SqlServer
    }

    async fn query(
        &self,
        stmt: &Statement,
        timeout: Duration,
    ) -> Result<Vec<Vec<SqlValue>>, SqlError> {
        let ms = timeout.as_millis().clamp(1, 600_000) as u64;
        let mut slot = self.conn.lock().await;
        let started = tokio::time::Instant::now();
        let conn = tokio::time::timeout(
            timeout.max(Duration::from_millis(1)),
            self.ensure(&mut slot),
        )
        .await
        .unwrap_or(Err(SqlError::Timeout))?;
        // Time spent reconnecting counts against the same deadline.
        let left = Duration::from_millis(ms).saturating_sub(started.elapsed());
        let left_ms = (left.as_millis() as u64).max(1);
        let outcome = tokio::time::timeout(
            left + CLIENT_GRACE,
            Self::run(conn, stmt, left_ms, self.ep.max_query_cost),
        )
        .await;
        match outcome {
            Ok(Ok(rows)) => Ok(rows),
            Ok(Err(e)) => {
                // A server error under XACT_ABORT leaves the connection clean;
                // anything else may not, so start over next time.
                if !is_server_error(&e) {
                    *slot = None;
                }
                Err(classify(&e))
            }
            Err(_elapsed) => {
                // Dropping the connection aborts the statement server-side.
                *slot = None;
                Err(SqlError::Timeout)
            }
        }
    }

    async fn ping(&self, timeout: Duration) -> Result<(), SqlError> {
        let mut slot = self.conn.lock().await;
        let r = tokio::time::timeout(timeout.max(Duration::from_millis(1)), async {
            let conn = self.ensure(&mut slot).await?;
            let stream = conn
                .simple_query("SELECT 1")
                .await
                .map_err(|e| classify(&e))?;
            stream
                .into_first_result()
                .await
                .map(|_| ())
                .map_err(|e| classify(&e))
        })
        .await;
        match r {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                *slot = None;
                Err(e)
            }
            Err(_) => {
                *slot = None;
                Err(SqlError::Timeout)
            }
        }
    }

    async fn close(self: Box<Self>) {
        drop(self.conn.lock().await.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapper_always_rolls_back_and_interpolates_only_a_number() {
        let w = wrap("SELECT 1", 1500, None);
        assert!(w.contains("SET XACT_ABORT ON"));
        assert!(w.contains("SET LOCK_TIMEOUT 1500;"));
        assert!(w.contains("BEGIN TRAN; SELECT 1; ROLLBACK TRAN;"));
        assert!(!w.contains("GOVERNOR"));
        let g = wrap("SELECT 1", 1500, Some(30));
        assert!(g.contains("SET QUERY_GOVERNOR_COST_LIMIT 30; BEGIN TRAN;"));
    }

    #[test]
    fn ca_file_is_removed_and_never_reused() {
        let path;
        {
            let a = CaFile::create("x").unwrap();
            let b = CaFile::create("y").unwrap();
            assert_ne!(a.0, b.0);
            path = a.0.clone();
            assert!(path.exists());
        }
        assert!(!path.exists());
    }
}
