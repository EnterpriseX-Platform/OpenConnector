//! The boundary to a database driver.
//!
//! This crate never opens a socket. A driver crate implements [`SqlDriver`]
//! and [`SqlExecutor`] for one product; everything security-relevant (what SQL
//! is built, how rows are checked) stays on this side of the line.
//!
//! # What a driver must do
//!
//! * Open the connection read-only where the product allows it (PostgreSQL
//!   `default_transaction_read_only`, SQL Server `ApplicationIntent=ReadOnly`
//!   or a read-only login, an Oracle read-only user), and use a credential
//!   that can only `SELECT` the registered views. Defence in depth: this
//!   crate only builds `SELECT`, but the database account is the real wall.
//! * Bind every [`Param`] as a bound parameter, typed by `Param::ty`
//!   (`Decimal` as an exact numeric, `Date` as a date, `Timestamp` as a UTC
//!   instant, `Boolean` as the product's boolean or bit). Never interpolate.
//! * Apply the timeout, and return at most `Statement::fetch_limit` rows.
//! * Return decimals as plain strings (`42000.00`, no exponent), dates as
//!   `YYYY-MM-DD`, timestamps as UTC RFC 3339 (`...Z`), booleans as `Bool`.
//!   Values that do not conform are rejected as `schema_changed`.
//! * Report failures as a bare [`SqlError`]. It carries no text on purpose:
//!   driver messages can contain hostnames, SQL and data.

use crate::compile::Statement;
use crate::dialect::Dialect;
use async_trait::async_trait;
use connect_contracts::{ConnectError, ErrorCategory};
use connect_sdk::{ConnectionConfig, SecretValue};
use std::time::Duration;

/// One source value in normalized form. Which variant is valid for a column is
/// decided by its declared `FieldType`; see the module docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqlValue {
    Null,
    Bool(bool),
    Integer(i64),
    Text(String),
}

/// Why a source call failed. No payload, so nothing upstream can leak.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlError {
    /// The source rejected the credential.
    AuthFailed,
    /// Cannot connect, connection lost, or the server is shutting down.
    Unavailable,
    /// The statement or connection attempt timed out.
    Timeout,
    /// The registered view or a mapped column no longer exists, or the login
    /// lost access to it.
    ObjectMissing,
    /// Anything else. Logged by the driver, never surfaced.
    Other,
}

impl From<SqlError> for ConnectError {
    fn from(e: SqlError) -> Self {
        match e {
            SqlError::AuthFailed => ConnectError::new(
                ErrorCategory::Unauthenticated,
                "source_auth_failed",
                "The source rejected the credential.",
            ),
            SqlError::Unavailable => ConnectError::source_unavailable(),
            SqlError::Timeout => ConnectError::deadline_exceeded(),
            SqlError::ObjectMissing => ConnectError::new(
                ErrorCategory::SchemaChanged,
                "source_schema_changed",
                "The source object is no longer available as registered.",
            ),
            SqlError::Other => ConnectError::internal(),
        }
    }
}

impl SqlError {
    /// Stable diagnostic code for health reports.
    pub fn code(self) -> &'static str {
        match self {
            SqlError::AuthFailed => "source_auth_failed",
            SqlError::Unavailable => "source_unavailable",
            SqlError::Timeout => "source_timeout",
            SqlError::ObjectMissing => "source_schema_changed",
            SqlError::Other => "source_error",
        }
    }
}

/// An open, scoped database connection for one tenant.
#[async_trait]
pub trait SqlExecutor: Send + Sync {
    fn dialect(&self) -> Dialect;

    /// Run one compiled statement. Rows are positional: the columns of
    /// `Statement::columns()` in order.
    async fn query(
        &self,
        stmt: &Statement,
        timeout: Duration,
    ) -> Result<Vec<Vec<SqlValue>>, SqlError>;

    /// Cheapest round trip that proves the connection works.
    async fn ping(&self, timeout: Duration) -> Result<(), SqlError>;

    /// Whether this connection may serve another request of the same tenant,
    /// connection and credential after [`reset`](Self::reset). Off unless the
    /// driver opts in.
    fn supports_reuse(&self) -> bool {
        false
    }

    /// Clear everything a previous request could have left in the session and
    /// prove the connection is alive. An error means "do not reuse". Must not
    /// reconnect.
    async fn reset(&self, _timeout: Duration) -> Result<(), SqlError> {
        Err(SqlError::Other)
    }

    async fn close(self: Box<Self>);
}

/// Opens executors from a connection config and a resolved credential.
#[async_trait]
pub trait SqlDriver: Send + Sync {
    async fn open(
        &self,
        config: &ConnectionConfig,
        credential: SecretValue,
    ) -> Result<Box<dyn SqlExecutor>, SqlError>;
}
