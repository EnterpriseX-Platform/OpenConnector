//! Connector SDK for EnterpriseX Connect (Phase 1: read-only).
//!
//! A [`Connector`] is the factory; a [`Session`] is the scoped client it
//! opens. Phase 1 exposes only discover / describe / read / health / close.
//! Event and action methods will arrive as *separate* traits in Phase 2 / 3,
//! so a read-only adapter cannot accidentally gain a write surface.

pub mod adapter;
pub mod context;
pub mod cursor;
pub mod verify;

pub use adapter::{ConnectionConfig, Connector, ReadPage, Session};
pub use context::{CancellationToken, Deadline, ExecutionContext, Quotas, SecretValue};
pub use verify::{verify_page, verify_page_with_budget};
