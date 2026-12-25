//! Admission, enforcement and adapter hosting.
//!
//! The runtime owns the read path from spec §6: authenticate, resolve tenant
//! and connection, check policy, admit within concurrency bounds, resolve the
//! secret, run the adapter under a deadline, verify its output, re-check
//! authorization, audit, and only then return rows.
//!
//! Everything environment-specific sits behind the five traits in [`ext`].
//! This crate ships simple defaults for each in [`defaults`]; other editions
//! plug in their own without changing the runtime.

pub mod audit;
pub mod cursor;
pub mod defaults;
pub mod ext;
mod runtime;

pub use audit::{AuditEvent, Operation, Outcome};
pub use cursor::CursorSigner;
pub use ext::{
    AuditSink, Authenticator, Clock, ConnectionRecord, ConnectionRegistry, Credentials,
    PolicySource, SecretResolver,
};
pub use runtime::{AuditFailureMode, CallControl, Runtime, RuntimeBuilder, RuntimeConfig};
