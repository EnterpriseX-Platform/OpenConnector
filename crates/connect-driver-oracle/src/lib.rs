//! Oracle driver for the SQL view connector.
//!
//! Implements [`SqlDriver`] / [`SqlExecutor`] for the statements
//! `connect-adapter-sql` compiles (`Dialect::Oracle`, Oracle 12c or later),
//! using Oracle's own pure-Rust `oracledb` client: no Oracle Client libraries
//! are installed or loaded. What this crate adds on top of the compiler's
//! guarantees:
//!
//! * **Read-only transactions.** Every statement runs as
//!   `SET TRANSACTION READ ONLY; <select>; ROLLBACK`. Oracle then refuses any
//!   write in that transaction (`ORA-01456`). The wall is still the account:
//!   give it `SELECT` on the registered views and nothing else.
//! * **Timeouts the server honours.** The client's *call timeout* is set to the
//!   request's remaining time. When it expires the client sends a break and
//!   resets the call, so the statement is cancelled on the server, unlike the
//!   SQL Server driver. The connection is dropped afterwards regardless, and
//!   re-opened on next use.
//! * **Encrypted by default:** `tls` is `require` (`tcps`; certificate chain
//!   and host name verified) unless the host is loopback. **The Oracle client
//!   always trusts the built-in public roots**; `ca_pem` adds your own CA to
//!   them but cannot replace them. If that matters, pin the endpoint to a
//!   host only your CA's certificate can name.
//! * **Bound parameters only, typed natively.** Integers bind as numbers,
//!   booleans as `1`/`0`, decimals as `NUMBER`, dates as `TIMESTAMP` and
//!   timestamps as `TIMESTAMP WITH TIME ZONE` in UTC. Values are parsed here,
//!   so no format model or session NLS setting can change what they mean.
//! * **Canonical results**, by the statement (`Dialect::select_expr`), with
//!   the session time zone pinned to UTC at connect.
//! * **Payload-free errors:** server messages never leave this crate; only a
//!   [`SqlError`] kind does.
//!
//! One connection per session. This driver does not opt in to connection reuse:
//! its session reset would first need testing against a real database.
//!
//! Register the connection with an endpoint like
//! `{"host": "db.internal", "service_name": "FREEPDB1", "user": "CONNECT_RO"}`.
//! The password comes from the resolved secret, never from the endpoint.
//!
//! # Schema conventions
//!
//! * Strings: `VARCHAR2`/`CHAR`/`NVARCHAR2` (not `CLOB`; cast it in the view).
//! * Booleans: `NUMBER(1)` holding `0`/`1`. Filters bind `1`/`0`, so a native
//!   23ai `BOOLEAN` column must be exposed as a number by the view.
//! * Decimals: `NUMBER`. Up to 20 integer and 18 fraction digits are returned
//!   (more is refused as `schema_changed`, or rounded past 18 fraction digits);
//!   trailing zeros are dropped, so `42000.50` reads `42000.5`.
//! * Dates: a `DATE` carries a time of day. Filters bind midnight, so expose
//!   date-only columns with `TRUNC()` in the view.
//! * Timestamps: a naive `DATE`/`TIMESTAMP` is read as UTC.
//! * Oracle treats an empty string as `NULL`.

pub mod endpoint;

use async_trait::async_trait;
use connect_adapter_sql::{Dialect, Param, SqlDriver, SqlError, SqlExecutor, SqlValue, Statement};
use connect_contracts::{FieldType, Scalar};
use connect_sdk::{ConnectionConfig, SecretValue};
use endpoint::{OraEndpoint, TlsMode};
use oracledb::{Config, Connection, ErrorKind, OracleNumber, OracleTimestamp, Row, ToDbValue};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::Mutex;

/// Largest amount of text one statement may return, as a memory guard.
const MAX_RESULT_BYTES: usize = 8 * 1024 * 1024;
/// Extra time the caller waits beyond the call timeout before giving up on the
/// worker thread.
const CLIENT_GRACE: Duration = Duration::from_millis(500);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Default)]
pub struct OracleDriver;

// ---- errors ----------------------------------------------------------------------

/// Classify by `ORA-` number. Anything unrecognized is `Other` and surfaces as
/// a generic internal error.
fn classify_ora(code: usize) -> SqlError {
    match code {
        // Invalid user/password; account locked; password expired or must
        // change; missing CREATE SESSION; null password.
        1005 | 1017 | 1045 | 28000 | 28001 | 28002 | 28009 | 28011 => SqlError::AuthFailed,
        // Table or view does not exist (also what a missing grant looks
        // like); invalid identifier; insufficient privileges; view has errors.
        904 | 942 | 1031 | 1039 | 4063 | 4043 => SqlError::ObjectMissing,
        // User cancelled the call; CPU or elapsed call limit from the profile.
        1013 | 2393 | 2394 | 2396 | 30006 => SqlError::Timeout,
        // Instance starting up, not available or shutting down; connection
        // lost; listener and network (TNS) failures.
        1033 | 1034 | 1089 | 1090 | 3113 | 3114 | 3135 | 12154 | 12170 | 12500 | 12505 | 12514
        | 12516 | 12518 | 12519 | 12520 | 12526 | 12527 | 12528 | 12537 | 12541 | 12543 | 12547
        | 12560 | 28547 => SqlError::Unavailable,
        _ => SqlError::Other,
    }
}

fn classify_kind(kind: &ErrorKind) -> SqlError {
    match kind {
        ErrorKind::DbError(e) => classify_ora(e.code()),
        ErrorKind::CallTimeoutExceeded => SqlError::Timeout,
        ErrorKind::DeadConnection
        | ErrorKind::NotConnected
        | ErrorKind::ListenerRefusedConnection(..)
        | ErrorKind::InvalidServiceName(..)
        | ErrorKind::InvalidSid(..)
        | ErrorKind::TlsOperation => SqlError::Unavailable,
        _ => SqlError::Other,
    }
}

fn classify(e: &oracledb::Error) -> SqlError {
    let c = classify_kind(e.kind());
    if c != SqlError::Other {
        return c;
    }
    // A socket failure (refused, reset, unreachable) carries an I/O error.
    let mut src = std::error::Error::source(e);
    while let Some(s) = src {
        if s.is::<std::io::Error>() {
            return SqlError::Unavailable;
        }
        src = s.source();
    }
    SqlError::Other
}

/// May the connection be reused after this error? Only for a database error
/// that says nothing is wrong with the session itself.
fn keeps_connection(e: &oracledb::Error) -> bool {
    matches!(e.kind(), ErrorKind::DbError(_))
        && !matches!(classify(e), SqlError::Unavailable | SqlError::Timeout)
}

// ---- connecting --------------------------------------------------------------------

/// A private, short-lived directory holding `ewallet.pem` with only the
/// public CA certificates, because the client reads extra trust anchors from a
/// wallet path. Removed on drop.
struct CaWallet(std::path::PathBuf);

static CA_SEQ: AtomicU64 = AtomicU64::new(0);

impl CaWallet {
    fn create(pem: &str) -> Result<Self, SqlError> {
        use std::io::Write;
        let name = format!(
            "connect-ora-ca-{}-{}-{}",
            std::process::id(),
            CA_SEQ.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let dir = std::env::temp_dir().join(name);
        // `create_dir` and `create_new` refuse a pre-planted path or link.
        std::fs::create_dir(&dir).map_err(|_| SqlError::Other)?;
        let wallet = Self(dir);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(wallet.0.join("ewallet.pem"))
            .map_err(|_| SqlError::Other)?;
        f.write_all(pem.as_bytes()).map_err(|_| SqlError::Other)?;
        Ok(wallet)
    }
}

impl Drop for CaWallet {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0.join("ewallet.pem"));
        let _ = std::fs::remove_dir(&self.0);
    }
}

fn build_config(ep: &OraEndpoint, password: &str) -> Result<Config, SqlError> {
    Config::default()
        .set_credentials(&ep.user, password)
        .set_connect_string(&ep.descriptor())
        .map_err(|_| SqlError::Other)
        .map(|c| c.set_transport_connect_timeout(Some(CONNECT_TIMEOUT)))
}

/// Blocking: opens and prepares one session.
fn connect_blocking(ep: &OraEndpoint, password: &str) -> Result<Connection, SqlError> {
    let mut cfg = build_config(ep, password)?;
    let wallet = match (&ep.tls, &ep.ca_pem) {
        (TlsMode::Require, Some(pem)) => {
            let w = CaWallet::create(pem)?;
            cfg = cfg.set_wallet_location(w.0.to_string_lossy().into_owned());
            Some(w)
        }
        _ => None,
    };
    let conn = oracledb::connect(cfg).map_err(|e| classify(&e));
    drop(wallet);
    let conn = conn?;
    // Pin the time zone so a naive DATE/TIMESTAMP means UTC, whatever the
    // server or the client machine is set to.
    conn.execute("ALTER SESSION SET TIME_ZONE = '+00:00'", &[])
        .map_err(|e| classify(&e))?;
    // Best effort: shows up in the database's session views for operators.
    let _ = conn.set_module("enterprisex-connect");
    Ok(conn)
}

#[async_trait]
impl SqlDriver for OracleDriver {
    async fn open(
        &self,
        config: &ConnectionConfig,
        credential: SecretValue,
    ) -> Result<Box<dyn SqlExecutor>, SqlError> {
        let ep = OraEndpoint::from_config(config)?;
        let conn = connect(&ep, &credential).await?;
        Ok(Box::new(OraExecutor {
            ep,
            credential,
            conn: Mutex::new(Some(conn)),
        }))
    }
}

/// Connect on a worker thread (the client is blocking). A panic inside the
/// client becomes an error instead of unwinding into the caller.
async fn connect(ep: &OraEndpoint, credential: &SecretValue) -> Result<Connection, SqlError> {
    let (ep, password) = (ep.clone(), credential.expose().to_owned());
    let task = tokio::task::spawn_blocking(move || connect_blocking(&ep, &password));
    match tokio::time::timeout(CONNECT_TIMEOUT + CLIENT_GRACE, task).await {
        Err(_) => Err(SqlError::Timeout),
        Ok(Err(_panicked_or_cancelled)) => Err(SqlError::Other),
        Ok(Ok(r)) => r,
    }
}

// ---- binding and decoding ------------------------------------------------------------

/// One bound value, owned so it can move to the worker thread.
enum Bound {
    Int(i64),
    Text(String),
    Number(OracleNumber),
    Stamp(OracleTimestamp),
}

impl Bound {
    fn as_db(&self) -> &dyn ToDbValue {
        match self {
            Bound::Int(v) => v,
            Bound::Text(v) => v,
            Bound::Number(v) => v,
            Bound::Stamp(v) => v,
        }
    }
}

fn digits(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// `YYYY-MM-DD`, already shape-checked by the contract.
fn parse_date(s: &str) -> Result<(i16, u8, u8), SqlError> {
    let (y, m, d) = (s.get(0..4), s.get(5..7), s.get(8..10));
    match (y.and_then(digits), m.and_then(digits), d.and_then(digits)) {
        (Some(y), Some(m), Some(d)) if s.len() == 10 => Ok((y as i16, m as u8, d as u8)),
        _ => Err(SqlError::Other),
    }
}

/// `YYYY-MM-DDTHH:MM:SS(.f{1,9})?Z`, already shape-checked by the contract.
fn parse_timestamp(s: &str) -> Result<OracleTimestamp, SqlError> {
    let rest = s.strip_suffix('Z').ok_or(SqlError::Other)?;
    let (date, time) = rest.split_once('T').ok_or(SqlError::Other)?;
    let (y, mo, d) = parse_date(date)?;
    let (hms, frac) = match time.split_once('.') {
        Some((h, f)) => (h, Some(f)),
        None => (time, None),
    };
    let nanos = match frac {
        None => 0,
        Some(f) if (1..=9).contains(&f.len()) => {
            // Right-pad to nine digits: ".5" is 500 000 000 ns.
            digits(&format!("{f:0<9}")).ok_or(SqlError::Other)?
        }
        _ => return Err(SqlError::Other),
    };
    let p: Vec<Option<u32>> = hms.split(':').map(digits).collect();
    match p[..] {
        [Some(h), Some(mi), Some(sec)] => {
            OracleTimestamp::new_utc_timestamp(y, mo, d, h as u8, mi as u8, sec as u8, nanos)
                .map_err(|_| SqlError::Other)
        }
        _ => Err(SqlError::Other),
    }
}

fn bind_all(params: &[Param]) -> Result<Vec<Bound>, SqlError> {
    params
        .iter()
        .map(|p| match (&p.value, p.ty) {
            (Scalar::Integer(i), FieldType::Integer) => Ok(Bound::Int(*i)),
            (Scalar::Bool(b), FieldType::Boolean) => Ok(Bound::Int(i64::from(*b))),
            (Scalar::String(s), FieldType::Decimal) => s
                .parse::<OracleNumber>()
                .map(Bound::Number)
                .map_err(|_| SqlError::Other),
            (Scalar::String(s), FieldType::Date) => {
                let (y, m, d) = parse_date(s)?;
                OracleTimestamp::new_date(y, m, d)
                    .map(Bound::Stamp)
                    .map_err(|_| SqlError::Other)
            }
            (Scalar::String(s), FieldType::Timestamp) => parse_timestamp(s).map(Bound::Stamp),
            (Scalar::String(s), FieldType::String) => Ok(Bound::Text(s.clone())),
            // Cannot happen: the compiler validates every value against its type.
            _ => Err(SqlError::Other),
        })
        .collect()
}

fn decode(row: &Row, i: usize, ty: FieldType, budget: &mut usize) -> Result<SqlValue, SqlError> {
    let bad = |_| SqlError::Other;
    Ok(match ty {
        FieldType::Integer => row
            .get::<Option<i64>>(i)
            .map_err(bad)?
            .map_or(SqlValue::Null, SqlValue::Integer),
        FieldType::Boolean => {
            // A `NUMBER(1)` holding 0/1, or a native boolean. Anything else
            // is not a boolean and is refused.
            if let Ok(b) = row.get::<Option<bool>>(i) {
                b.map_or(SqlValue::Null, SqlValue::Bool)
            } else {
                match row.get::<Option<i64>>(i).map_err(bad)? {
                    None => SqlValue::Null,
                    Some(0) => SqlValue::Bool(false),
                    Some(1) => SqlValue::Bool(true),
                    Some(_) => return Err(SqlError::Other),
                }
            }
        }
        _ => match row.get::<Option<String>>(i).map_err(bad)? {
            None => SqlValue::Null,
            Some(s) => {
                *budget = budget.checked_sub(s.len()).ok_or(SqlError::Other)?;
                SqlValue::Text(s)
            }
        },
    })
}

// ---- executing -----------------------------------------------------------------------

/// Blocking: one read-only transaction around one compiled `SELECT`.
fn run_blocking(
    conn: &Connection,
    stmt: &Statement,
    binds: &[Bound],
    call_timeout: Duration,
) -> Result<Vec<Vec<SqlValue>>, RunError> {
    conn.set_call_timeout(Some(call_timeout))?;
    conn.execute("SET TRANSACTION READ ONLY", &[])?;
    let outcome = (|| -> Result<Vec<Vec<SqlValue>>, RunError> {
        let refs: Vec<&dyn ToDbValue> = binds.iter().map(Bound::as_db).collect();
        let cursor = conn.query(stmt.sql(), &refs)?;
        let mut budget = MAX_RESULT_BYTES;
        let mut out = Vec::new();
        for row in cursor.take(stmt.fetch_limit() as usize) {
            let row = row?;
            let cells = stmt
                .column_types()
                .iter()
                .enumerate()
                .map(|(i, ty)| decode(&row, i, *ty, &mut budget))
                .collect::<Result<Vec<_>, _>>();
            match cells {
                Ok(c) => out.push(c),
                // A value that cannot be decoded is a contract problem, not a
                // database one; the caller sees a generic internal error.
                Err(_) => return Err(RunError::Decode),
            }
        }
        Ok(out)
    })();
    // Always end the read-only transaction, whatever happened.
    let rolled = conn.rollback();
    let rows = outcome?;
    rolled?;
    Ok(rows)
}

/// Why one statement failed: the database said so, or a returned value did
/// not fit its declared type.
enum RunError {
    Ora(oracledb::Error),
    Decode,
}

impl From<oracledb::Error> for RunError {
    fn from(e: oracledb::Error) -> Self {
        RunError::Ora(e)
    }
}

impl RunError {
    fn class(&self) -> SqlError {
        match self {
            RunError::Ora(e) => classify(e),
            RunError::Decode => SqlError::Other,
        }
    }

    /// A value that did not decode leaves the session fine.
    fn keeps_connection(&self) -> bool {
        match self {
            RunError::Ora(e) => keeps_connection(e),
            RunError::Decode => true,
        }
    }
}

struct OraExecutor {
    ep: OraEndpoint,
    /// Kept so a dropped connection can be re-established. Held in memory only.
    credential: SecretValue,
    /// One statement at a time. `None` after a failure that left the session
    /// in an unknown state, or while a worker thread still holds it.
    conn: Mutex<Option<Connection>>,
}

#[async_trait]
impl SqlExecutor for OraExecutor {
    fn dialect(&self) -> Dialect {
        Dialect::Oracle
    }

    async fn query(
        &self,
        stmt: &Statement,
        timeout: Duration,
    ) -> Result<Vec<Vec<SqlValue>>, SqlError> {
        let deadline = timeout.max(Duration::from_millis(1));
        let binds = bind_all(stmt.params())?;
        let mut slot = self.conn.lock().await;
        let started = tokio::time::Instant::now();
        if slot.is_none() {
            let c = tokio::time::timeout(deadline, connect(&self.ep, &self.credential))
                .await
                .unwrap_or(Err(SqlError::Timeout))?;
            *slot = Some(c);
        }
        let conn = slot.take().ok_or(SqlError::Unavailable)?;
        // Time spent reconnecting counts against the same deadline.
        let left = deadline
            .saturating_sub(started.elapsed())
            .max(Duration::from_millis(1));
        let stmt = stmt.clone();
        let task = tokio::task::spawn_blocking(move || {
            let r = run_blocking(&conn, &stmt, &binds, left);
            (conn, r)
        });
        match tokio::time::timeout(left + CLIENT_GRACE, task).await {
            Ok(Ok((conn, Ok(rows)))) => {
                *slot = Some(conn);
                Ok(rows)
            }
            Ok(Ok((conn, Err(e)))) => {
                let class = e.class();
                if e.keeps_connection() {
                    *slot = Some(conn);
                }
                Err(class)
            }
            Ok(Err(_panicked)) => Err(SqlError::Other),
            // The worker still owns the connection and ends by itself when its
            // call timeout fires; the slot stays empty, so the next call opens
            // a fresh session.
            Err(_elapsed) => Err(SqlError::Timeout),
        }
    }

    async fn ping(&self, timeout: Duration) -> Result<(), SqlError> {
        let deadline = timeout.max(Duration::from_millis(1));
        let mut slot = self.conn.lock().await;
        if slot.is_none() {
            let c = tokio::time::timeout(deadline, connect(&self.ep, &self.credential))
                .await
                .unwrap_or(Err(SqlError::Timeout))?;
            *slot = Some(c);
        }
        let conn = slot.take().ok_or(SqlError::Unavailable)?;
        let task = tokio::task::spawn_blocking(move || {
            let r = conn
                .set_call_timeout(Some(deadline))
                .and_then(|()| conn.ping());
            (conn, r)
        });
        match tokio::time::timeout(deadline + CLIENT_GRACE, task).await {
            Ok(Ok((conn, Ok(())))) => {
                *slot = Some(conn);
                Ok(())
            }
            Ok(Ok((_conn, Err(e)))) => Err(classify(&e)),
            Ok(Err(_panicked)) => Err(SqlError::Other),
            Err(_elapsed) => Err(SqlError::Timeout),
        }
    }

    async fn close(self: Box<Self>) {
        let conn = self.conn.lock().await.take();
        if let Some(mut c) = conn {
            // Logging off is a round trip; do not let it block the caller.
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                tokio::task::spawn_blocking(move || {
                    let _ = c.close();
                }),
            )
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ora_codes_map_to_the_right_class() {
        for (code, want) in [
            (1017, SqlError::AuthFailed),
            (28000, SqlError::AuthFailed),
            (28001, SqlError::AuthFailed),
            (1045, SqlError::AuthFailed),
            (942, SqlError::ObjectMissing),
            (904, SqlError::ObjectMissing),
            (1031, SqlError::ObjectMissing),
            (1013, SqlError::Timeout),
            (2393, SqlError::Timeout),
            (3113, SqlError::Unavailable),
            (12541, SqlError::Unavailable),
            (12514, SqlError::Unavailable),
            (1034, SqlError::Unavailable),
            (936, SqlError::Other),
            (1456, SqlError::Other),
            (0, SqlError::Other),
        ] {
            assert_eq!(classify_ora(code), want, "ORA-{code:05}");
        }
    }

    #[test]
    fn kinds_without_a_database_code_map_sensibly() {
        assert_eq!(
            classify_kind(&ErrorKind::CallTimeoutExceeded),
            SqlError::Timeout
        );
        assert_eq!(
            classify_kind(&ErrorKind::DeadConnection),
            SqlError::Unavailable
        );
        assert_eq!(classify_kind(&ErrorKind::NoCredentials), SqlError::Other);
    }

    #[test]
    fn the_client_accepts_our_descriptor() {
        // The client parses the connect string offline, so this checks that a
        // descriptor we build is one it understands, and that the security
        // clause survives the round trip.
        let ep = OraEndpoint {
            host: "db.internal".into(),
            port: 2484,
            service_name: "FREEPDB1".into(),
            user: "CONNECT_RO".into(),
            tls: TlsMode::Require,
            ca_pem: None,
        };
        let cfg = build_config(&ep, "x").unwrap();
        let d = cfg.get_connect_descriptor();
        for part in [
            "PROTOCOL=tcps",
            "HOST=db.internal",
            "PORT=2484",
            "SERVICE_NAME=FREEPDB1",
            "SSL_SERVER_DN_MATCH=ON",
        ] {
            assert!(d.contains(part), "{part} missing from {d}");
        }
        assert_eq!(cfg.user(), Some("CONNECT_RO"));
        let plain = OraEndpoint {
            host: "127.0.0.1".into(),
            tls: TlsMode::Disable,
            ..ep
        };
        let d = build_config(&plain, "x").unwrap().get_connect_descriptor();
        assert!(d.contains("PROTOCOL=tcp)"), "{d}");
        assert!(!d.contains("SSL_SERVER_DN_MATCH"), "{d}");
    }

    #[test]
    fn dates_and_timestamps_parse_exactly() {
        assert_eq!(parse_date("2026-10-31").unwrap(), (2026, 10, 31));
        assert!(parse_date("2026-1x-31").is_err());
        let t = parse_timestamp("2026-10-31T18:00:00Z").unwrap();
        assert_eq!(
            (
                t.year(),
                t.month(),
                t.day(),
                t.hour(),
                t.minute(),
                t.second()
            ),
            (2026, 10, 31, 18, 0, 0)
        );
        assert_eq!(t.nanoseconds(), 0);
        assert!(t.is_utc());
        let t = parse_timestamp("2026-10-31T18:00:01.5Z").unwrap();
        assert_eq!(t.nanoseconds(), 500_000_000);
        let t = parse_timestamp("2026-10-31T18:00:01.000000123Z").unwrap();
        assert_eq!(t.nanoseconds(), 123);
        for bad in [
            "2026-10-31T18:00:01+07:00",
            "2026-10-31T18:00:01",
            "2026-10-31 18:00:01Z",
            "2026-13-31T18:00:01Z",
            "2026-10-31T24:00:01Z",
            "2026-10-31T18:00:01.Z",
            "2026-10-31T18:00:01.1234567890Z",
        ] {
            assert!(parse_timestamp(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_parameter_type_binds() {
        let p = |ty, value| Param { ty, value };
        let s = |t: &str| Scalar::String(t.to_owned());
        let binds = bind_all(&[
            p(FieldType::Integer, Scalar::Integer(-7)),
            p(FieldType::Boolean, Scalar::Bool(true)),
            p(FieldType::Boolean, Scalar::Bool(false)),
            p(FieldType::Decimal, s("-12345678901234567890.123456789")),
            p(FieldType::Date, s("2026-12-31")),
            p(FieldType::Timestamp, s("2026-12-31T23:59:59.999999Z")),
            p(FieldType::String, s("Robert'); DROP TABLE x;--")),
        ])
        .unwrap();
        assert_eq!(binds.len(), 7);
        assert!(matches!(binds[1], Bound::Int(1)));
        assert!(matches!(binds[2], Bound::Int(0)));
        assert!(matches!(&binds[6], Bound::Text(t) if t.starts_with("Robert")));
        // A value that does not match its type is refused, never coerced.
        assert!(bind_all(&[p(FieldType::Integer, s("1"))]).is_err());
        assert!(bind_all(&[p(FieldType::Decimal, s("1e5"))]).is_err());
        assert!(bind_all(&[p(FieldType::Decimal, s("abc"))]).is_err());
    }

    #[test]
    fn ca_wallet_is_removed_and_never_reused() {
        let path;
        {
            let a = CaWallet::create("x").unwrap();
            let b = CaWallet::create("y").unwrap();
            assert_ne!(a.0, b.0);
            assert_eq!(
                std::fs::read_to_string(a.0.join("ewallet.pem")).unwrap(),
                "x"
            );
            path = a.0.clone();
            assert!(path.exists());
        }
        assert!(!path.exists());
    }
}
