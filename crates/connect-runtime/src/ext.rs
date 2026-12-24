//! Extension points. Each trait has a default in [`crate::defaults`].

use crate::audit::AuditEvent;
use async_trait::async_trait;
use connect_contracts::*;
use connect_policy::{PolicySnapshot, Principal};
use connect_sdk::{ConnectionConfig, SecretValue};
use std::sync::Arc;

/// Transport-agnostic request credentials. The HTTP layer fills this in.
#[derive(Clone, Default)]
pub struct Credentials {
    /// Raw `Authorization` header value, e.g. `Bearer <token>`.
    pub authorization: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials([redacted])")
    }
}

/// Turns credentials into a verified [`Principal`]. This is the only place a
/// tenant can originate; it is never read from a request body or header.
#[async_trait]
pub trait Authenticator: Send + Sync {
    /// Failure must be `Unauthenticated` and must not say why.
    async fn authenticate(&self, creds: &Credentials) -> Result<Principal, ConnectError>;
}

/// Supplies the tenant's current policy snapshot. An error means policy is
/// unverifiable, and the runtime then refuses the request (fail closed).
#[async_trait]
pub trait PolicySource: Send + Sync {
    async fn snapshot(&self, tenant: &TenantId) -> Result<Arc<PolicySnapshot>, ConnectError>;
}

/// Resolves a secret reference into a credential, just in time.
#[async_trait]
pub trait SecretResolver: Send + Sync {
    async fn resolve(
        &self,
        tenant: &TenantId,
        secret: &SecretRef,
    ) -> Result<SecretValue, ConnectError>;
}

/// Receives audit events. See [`crate::AuditFailureMode`] for what happens
/// when it fails.
#[async_trait]
pub trait AuditSink: Send + Sync {
    async fn record(&self, event: &AuditEvent) -> Result<(), ConnectError>;
}

#[derive(Clone, Debug, PartialEq)]
pub struct ConnectionRecord {
    pub config: ConnectionConfig,
    pub state: ConnectionState,
}

/// Tenant-scoped connection lookup. A connection that belongs to another
/// tenant must be indistinguishable from one that does not exist.
#[async_trait]
pub trait ConnectionRegistry: Send + Sync {
    async fn get(
        &self,
        tenant: &TenantId,
        id: &ConnectionId,
    ) -> Result<ConnectionRecord, ConnectError>;
}

/// Injected time (unix seconds), so decisions are reproducible in tests.
pub trait Clock: Send + Sync {
    fn now_unix(&self) -> u64;
}
