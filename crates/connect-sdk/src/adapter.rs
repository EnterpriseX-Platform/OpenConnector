//! Adapter traits.

use crate::context::{ExecutionContext, SecretValue};
use async_trait::async_trait;
use connect_contracts::manifest::AuthMode;
use connect_contracts::*;
use serde::{Deserialize, Serialize};

/// A tenant's configured connection as the adapter sees it. Holds the secret
/// *reference* only; the resolved credential is passed to `connect` separately.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectionConfig {
    pub connection_id: ConnectionId,
    /// `mock.erp@1.0.0`-style connector reference.
    pub connector: String,
    /// Registered source endpoint settings. Adapters may not reach any other.
    pub endpoint: serde_json::Value,
    pub secret_ref: SecretRef,
    pub auth_mode: AuthMode,
    pub revision: u64,
}

/// One page of normalized rows from the source. The runtime wraps it in a
/// [`ReadResponse`] and runs [`crate::verify_page`] first.
#[derive(Clone, Debug, PartialEq)]
pub struct ReadPage {
    pub schema_version: String,
    pub rows: Vec<Row>,
    pub next_cursor: Option<Cursor>,
    pub complete: bool,
    pub warnings: Vec<Warning>,
}

/// Factory for scoped sessions. Trusted first-party connectors implement this
/// in Rust; other languages implement the same wire contracts out of process.
#[async_trait]
pub trait Connector: Send + Sync {
    /// Exact operation kinds, schemas, limits and scopes. Immutable per version.
    fn manifest(&self) -> &ConnectorManifest;

    /// Validate configuration and open a scoped client. The runtime resolves
    /// the credential; the adapter never fetches secrets itself.
    async fn connect(
        &self,
        ctx: &ExecutionContext,
        config: &ConnectionConfig,
        credential: SecretValue,
    ) -> Result<Box<dyn Session>, ConnectError>;
}

/// A scoped source client. Every method must be side-effect free apart from
/// unavoidable source-side logging; a capability that cannot guarantee
/// read-only behaviour is not published as a read.
///
/// Return normalized DTOs and stable error categories, never raw upstream
/// errors or stack traces.
#[async_trait]
pub trait Session: Send + Sync {
    /// Approved entity metadata only, no rows.
    async fn discover(
        &self,
        ctx: &ExecutionContext,
        req: &DiscoverRequest,
    ) -> Result<DiscoverResponse, ConnectError>;

    async fn describe(
        &self,
        ctx: &ExecutionContext,
        req: &DescribeRequest,
    ) -> Result<EntitySchema, ConnectError>;

    /// Bounded typed read. The query has already been validated against
    /// `capability` and authorized; the adapter must translate it through
    /// parameterized source requests, must honour the effective sort
    /// (`CapabilityDefinition::effective_sort`), and must return
    /// `UnsupportedQuery` rather than fall back to an unbounded scan.
    async fn read(
        &self,
        ctx: &ExecutionContext,
        capability: &CapabilityDefinition,
        query: &Query,
    ) -> Result<ReadPage, ConnectError>;

    /// Connectivity and latency only: no secrets, no record values.
    async fn health(&self, ctx: &ExecutionContext) -> Result<HealthReport, ConnectError>;

    /// Release resources and cancel outstanding work.
    async fn close(self: Box<Self>);
}
