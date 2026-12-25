//! Read-only SQL view connector (`sql.view`).
//!
//! Exposes registered tables and views through the Connect read contract. It
//! is **driver-agnostic**: this crate compiles typed queries into
//! parameterized `SELECT` statements for PostgreSQL, SQL Server and Oracle and
//! checks what comes back, while a separate driver crate implements
//! [`SqlDriver`] / [`SqlExecutor`] for the product and does the network I/O.
//!
//! Guardrails, all enforced here rather than left to callers:
//!
//! * **Read-only:** the only statement this crate can build is `SELECT`, and a
//!   driver can only receive a [`Statement`] this crate constructed.
//! * **No arbitrary SQL:** callers name logical fields; physical names come
//!   from an administrator-registered [`SqlCatalog`], are validated, and are
//!   always quoted. There is no raw-expression path.
//! * **Values are parameters:** request values never enter statement text.
//! * **Bounded:** page size, parameter count and returned rows are capped, and
//!   every source call runs under the request deadline.
//! * **No leaked internals:** driver failures are payload-free [`SqlError`]s;
//!   a source value that does not match its registered type is a
//!   `schema_changed` error and is never echoed.
//!
//! Wire it up with [`SqlConnector::new`], a catalog, and a driver.

pub mod compile;
pub mod connector;
pub mod dialect;
pub mod exec;
pub mod mapping;
pub mod pool;
pub mod testing;

pub use compile::{compile, Param, Statement};
pub use connector::{SqlConnector, SqlSession};
pub use dialect::Dialect;
pub use exec::{SqlDriver, SqlError, SqlExecutor, SqlValue};
pub use mapping::{ColumnMapping, Relation, SqlCatalog, SqlIdent, ViewMapping};
pub use pool::{PoolConfig, PoolStats};
