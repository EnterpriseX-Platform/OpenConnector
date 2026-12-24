//! Wire contracts for EnterpriseX Connect (Phase 1: read-only).
//!
//! Language-neutral by design: every type here is plain serde JSON so another
//! language can implement an isolated worker against the same schema.
//! No I/O and no async in this crate.

pub mod discovery;
pub mod error;
pub mod filter;
pub mod ids;
pub mod lifecycle;
pub mod manifest;
pub mod read;
pub mod value;

pub use discovery::*;
pub use error::{ConnectError, ErrorCategory, ErrorEnvelope};
pub use filter::{Filter, FilterOp};
pub use ids::{
    CapabilityId, ConnectionId, FieldName, IdError, RequestId, SecretRef, SubjectId, TenantId,
};
pub use lifecycle::ConnectionState;
pub use manifest::{CapabilityDefinition, ConnectorManifest};
pub use read::{
    limits, Cursor, Direction, Query, ReadRequest, ReadResponse, Row, Sort, SourceRef, Warning,
};
pub use value::{Cell, FieldType, Scalar};
