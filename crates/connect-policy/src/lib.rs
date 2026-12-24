//! Read authorization for EnterpriseX Connect (Phase 1).
//!
//! Pure and synchronous: no I/O, no clock (callers pass `now`), no globals.
//! That makes every decision reproducible in tests and safe to run on the hot
//! path. The rules, all of which fail closed:
//!
//! * Tenant comes from the authenticated [`Principal`], never the request.
//! * A stale or unverifiable [`PolicySnapshot`] denies everything.
//! * Connect policy **intersects** with the source's: a [`Grant`] can only
//!   narrow what the capability and the caller's token already allow.
//! * Fields in `select`, `filter` and `sort` are each authorized, so a filter
//!   on a hidden field is denied even if it is never returned.
//! * Field checks run *before* capability validation, so an unknown field and
//!   a hidden field produce the same answer and discovery cannot be probed.
//! * The grant's row constraint is ANDed into the query the adapter sees.

pub mod authorize;
pub mod decision;
pub mod model;

pub use authorize::{authorize_describe, authorize_discover, authorize_read, PolicyContext};
pub use decision::{Allowed, Decision, Denial, DenyReason, FieldUse};
pub use model::{Grant, GrantQuotas, GrantState, PolicySnapshot, Principal};
