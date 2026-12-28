//! The runtime: builder and the four operations.

use crate::audit::{AuditEvent, Operation, Outcome};
use crate::cursor::CursorSigner;
use crate::ext::*;
use connect_contracts::*;
use connect_policy::{
    authorize_describe, authorize_discover, authorize_read, Allowed, Denial, DenyReason,
    PolicyContext, PolicySnapshot, Principal,
};
use connect_sdk::{
    verify_page_with_budget, CancellationToken, Connector, Deadline, ExecutionContext, Quotas,
    Session,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// What to do when the audit sink fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditFailureMode {
    /// Withhold the result: no audit record, no data. The default for
    /// regulated deployments.
    FailClosed,
    /// Return the result and carry on. Failed denials are never turned into
    /// successes either way.
    BestEffort,
}

#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    /// Concurrent source calls allowed per connection. Excess requests get
    /// `RateLimited` immediately instead of queueing without bound.
    pub max_in_flight_per_connection: usize,
    pub rate_limit_retry_ms: u32,
    pub audit_failure: AuditFailureMode,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            max_in_flight_per_connection: 32,
            rate_limit_retry_ms: 250,
            audit_failure: AuditFailureMode::FailClosed,
        }
    }
}

/// Per-call identifiers and cancellation, supplied by the transport layer.
#[derive(Clone)]
pub struct CallControl {
    pub request_id: RequestId,
    pub trace_id: String,
    /// Trip this when the caller disconnects.
    pub cancel: CancellationToken,
}

impl CallControl {
    pub fn new(request_id: RequestId) -> Self {
        Self {
            trace_id: request_id.to_string(),
            request_id,
            cancel: CancellationToken::new(),
        }
    }
}

/// An internal failure: the caller-facing error plus the audit code.
struct Fail {
    error: ConnectError,
    code: String,
    denied: bool,
}

impl Fail {
    fn error(error: ConnectError) -> Self {
        Self {
            code: error.code.clone(),
            error,
            denied: false,
        }
    }
    fn denial(d: Denial) -> Self {
        // Malformed requests are errors, not authorization refusals.
        let denied = d.reason != DenyReason::BadRequest;
        Self {
            code: d.reason.audit_code().into(),
            error: d.error,
            denied,
        }
    }
    fn denied(code: &str, error: ConnectError) -> Self {
        Self {
            code: code.into(),
            error,
            denied: true,
        }
    }
}

#[derive(Default)]
struct Trail {
    tenant: Option<String>,
    subject: Option<String>,
    capability: Option<String>,
    grant_id: Option<String>,
    grant_revision: Option<u64>,
    policy_version: Option<u64>,
    rows: u32,
    bytes: u64,
    /// Time spent inside the connector (connect, calls and close), so
    /// Connect's own share of a request can be measured.
    source: Duration,
}

struct Resolved {
    record: ConnectionRecord,
    connector: Arc<dyn Connector>,
    snapshot: Arc<PolicySnapshot>,
}

struct ReadAdmission {
    resolved: Resolved,
    cap: CapabilityDefinition,
    allowed: Allowed,
}

pub struct Runtime {
    authenticator: Arc<dyn Authenticator>,
    policy: Arc<dyn PolicySource>,
    secrets: Arc<dyn SecretResolver>,
    audit: Arc<dyn AuditSink>,
    registry: Arc<dyn ConnectionRegistry>,
    clock: Arc<dyn Clock>,
    cursors: CursorSigner,
    connectors: HashMap<String, Arc<dyn Connector>>,
    config: RuntimeConfig,
    gates: Mutex<HashMap<(TenantId, ConnectionId), Arc<Semaphore>>>,
}

#[derive(Default)]
pub struct RuntimeBuilder {
    authenticator: Option<Arc<dyn Authenticator>>,
    policy: Option<Arc<dyn PolicySource>>,
    secrets: Option<Arc<dyn SecretResolver>>,
    audit: Option<Arc<dyn AuditSink>>,
    registry: Option<Arc<dyn ConnectionRegistry>>,
    clock: Option<Arc<dyn Clock>>,
    cursors: Option<CursorSigner>,
    connectors: Vec<Arc<dyn Connector>>,
    config: RuntimeConfig,
}

impl RuntimeBuilder {
    pub fn authenticator(mut self, v: Arc<dyn Authenticator>) -> Self {
        self.authenticator = Some(v);
        self
    }
    pub fn policy_source(mut self, v: Arc<dyn PolicySource>) -> Self {
        self.policy = Some(v);
        self
    }
    pub fn secrets(mut self, v: Arc<dyn SecretResolver>) -> Self {
        self.secrets = Some(v);
        self
    }
    pub fn audit(mut self, v: Arc<dyn AuditSink>) -> Self {
        self.audit = Some(v);
        self
    }
    pub fn registry(mut self, v: Arc<dyn ConnectionRegistry>) -> Self {
        self.registry = Some(v);
        self
    }
    pub fn clock(mut self, v: Arc<dyn Clock>) -> Self {
        self.clock = Some(v);
        self
    }
    /// Signs pagination tokens. Required, so that running several instances
    /// with different keys is a visible choice and not a silent default.
    pub fn cursor_signer(mut self, v: CursorSigner) -> Self {
        self.cursors = Some(v);
        self
    }
    /// Register a connector, addressed as `<connector_id>@<version>`.
    pub fn connector(mut self, v: Arc<dyn Connector>) -> Self {
        self.connectors.push(v);
        self
    }
    pub fn config(mut self, c: RuntimeConfig) -> Self {
        self.config = c;
        self
    }

    pub fn build(self) -> Result<Runtime, ConnectError> {
        fn missing(what: &str) -> ConnectError {
            ConnectError::new(
                ErrorCategory::Internal,
                "runtime_misconfigured",
                format!("{what} is required."),
            )
        }
        let mut connectors = HashMap::new();
        for c in self.connectors {
            c.manifest().validate_phase1()?;
            let m = c.manifest();
            let key = format!("{}@{}", m.connector_id, m.version);
            if connectors.insert(key, c).is_some() {
                return Err(ConnectError::new(
                    ErrorCategory::Internal,
                    "runtime_misconfigured",
                    "Duplicate connector registration.",
                ));
            }
        }
        if self.config.max_in_flight_per_connection == 0 {
            return Err(missing("max_in_flight_per_connection > 0"));
        }
        Ok(Runtime {
            authenticator: self
                .authenticator
                .ok_or_else(|| missing("an Authenticator"))?,
            policy: self.policy.ok_or_else(|| missing("a PolicySource"))?,
            secrets: self.secrets.ok_or_else(|| missing("a SecretResolver"))?,
            audit: self.audit.ok_or_else(|| missing("an AuditSink"))?,
            registry: self
                .registry
                .ok_or_else(|| missing("a ConnectionRegistry"))?,
            clock: self.clock.ok_or_else(|| missing("a Clock"))?,
            cursors: self.cursors.ok_or_else(|| missing("a CursorSigner"))?,
            connectors,
            config: self.config,
            gates: Mutex::new(HashMap::new()),
        })
    }
}

/// Adapter errors are trusted to be safe, but two need translating: a source
/// that rejects *our* credential is not the caller's authentication failure
/// (and must not make them re-authenticate), and internal detail stays inside.
fn sanitize(e: ConnectError) -> ConnectError {
    match e.category {
        ErrorCategory::Unauthenticated => ConnectError::new(
            ErrorCategory::SourceUnavailable,
            "source_auth_failed",
            "The data source rejected the connection credentials.",
        ),
        ErrorCategory::Internal => {
            ConnectError::new(ErrorCategory::Internal, &e.code, "Internal error.")
        }
        _ => e,
    }
}

impl Runtime {
    pub fn builder() -> RuntimeBuilder {
        RuntimeBuilder::default()
    }

    // ---- shared steps ---------------------------------------------------------

    async fn authenticate(
        &self,
        creds: &Credentials,
        trail: &mut Trail,
    ) -> Result<Principal, Fail> {
        let p = self
            .authenticator
            .authenticate(creds)
            .await
            .map_err(|e| Fail::denied("unauthenticated", e))?;
        trail.tenant = Some(p.tenant.to_string());
        trail.subject = Some(p.subject.to_string());
        Ok(p)
    }

    /// Tenant-scoped connection, its connector, and the current policy.
    async fn resolve(&self, p: &Principal, connection: &ConnectionId) -> Result<Resolved, Fail> {
        let record = self
            .registry
            .get(&p.tenant, connection)
            .await
            .map_err(Fail::error)?;
        let connector = self
            .connectors
            .get(&record.config.connector)
            .cloned()
            .ok_or_else(|| {
                Fail::error(ConnectError::new(
                    ErrorCategory::Internal,
                    "connector_unavailable",
                    "Internal error.",
                ))
            })?;
        // No verifiable policy means no access (fail closed).
        let snapshot = self.policy.snapshot(&p.tenant).await.map_err(|_| {
            Fail::denied(
                "policy_unavailable",
                ConnectError::new(
                    ErrorCategory::Denied,
                    "policy_stale",
                    "Authorization policy is not current; request refused.",
                ),
            )
        })?;
        Ok(Resolved {
            record,
            connector,
            snapshot,
        })
    }

    fn policy_context<'a>(&self, r: &'a Resolved) -> PolicyContext<'a> {
        PolicyContext {
            snapshot: &r.snapshot,
            now: self.clock.now_unix(),
            connection_state: r.record.state,
        }
    }

    async fn admit_read(
        &self,
        p: &Principal,
        req: &ReadRequest,
        trail: &mut Trail,
    ) -> Result<ReadAdmission, Fail> {
        let resolved = self.resolve(p, &req.connection_id).await?;
        trail.policy_version = Some(resolved.snapshot.version);
        // Unknown capability looks like any other missing resource.
        let cap = resolved
            .connector
            .manifest()
            .capability(&req.capability, &req.capability_version)
            .cloned()
            .ok_or_else(|| Fail::error(ConnectError::not_found()))?;
        trail.capability = Some(cap.id.to_string());
        let allowed = authorize_read(&self.policy_context(&resolved), p, req, &cap)
            .into_result()
            .map_err(Fail::denial)?;
        trail.grant_id = Some(allowed.grant_id.clone());
        trail.grant_revision = Some(allowed.grant_revision);
        Ok(ReadAdmission {
            resolved,
            cap,
            allowed,
        })
    }

    fn acquire(
        &self,
        tenant: &TenantId,
        connection: &ConnectionId,
    ) -> Result<OwnedSemaphorePermit, Fail> {
        let gate = {
            let mut gates = self.gates.lock().expect("gate lock");
            gates
                .entry((tenant.clone(), connection.clone()))
                .or_insert_with(|| {
                    Arc::new(Semaphore::new(self.config.max_in_flight_per_connection))
                })
                .clone()
        };
        gate.try_acquire_owned()
            .map_err(|_| Fail::error(ConnectError::rate_limited(self.config.rate_limit_retry_ms)))
    }

    /// Resolve the secret and open a scoped session under the deadline.
    async fn open(
        &self,
        p: &Principal,
        resolved: &Resolved,
        ctl: &CallControl,
        deadline_ms: u32,
        quotas: Quotas,
        trail: &mut Trail,
    ) -> Result<(ExecutionContext, Box<dyn Session>), Fail> {
        let ctx = ExecutionContext {
            tenant: p.tenant.clone(),
            subject: p.subject.clone(),
            grant_version: resolved.snapshot.version,
            request_id: ctl.request_id.clone(),
            trace_id: ctl.trace_id.clone(),
            deadline: Deadline::after_ms(deadline_ms),
            cancel: ctl.cancel.clone(),
            quotas,
        };
        let secret = self
            .secrets
            .resolve(&p.tenant, &resolved.record.config.secret_ref)
            .await
            .map_err(Fail::error)?;
        let t = Instant::now();
        let session = ctx
            .guard(
                resolved
                    .connector
                    .connect(&ctx, &resolved.record.config, secret),
            )
            .await;
        trail.source += t.elapsed();
        let session = session.map_err(|e| Fail::error(sanitize(e)))?;
        Ok((ctx, session))
    }

    /// Record the outcome. Returns the result unless auditing is fail-closed
    /// and failed on a success.
    async fn finish<T>(
        &self,
        op: Operation,
        ctl: &CallControl,
        connection: &ConnectionId,
        trail: Trail,
        started: Instant,
        result: Result<T, Fail>,
    ) -> Result<T, ConnectError> {
        let outcome = match &result {
            Ok(_) => Outcome::Ok,
            Err(f) if f.denied => Outcome::Denied {
                code: f.code.clone(),
            },
            Err(f) => Outcome::Error {
                category: f.error.category,
                code: f.code.clone(),
            },
        };
        let took = started.elapsed();
        let event = AuditEvent {
            timestamp: self.clock.now_unix(),
            operation: op,
            request_id: ctl.request_id.to_string(),
            trace_id: ctl.trace_id.clone(),
            tenant: trail.tenant,
            subject: trail.subject,
            connection_id: connection.to_string(),
            capability: trail.capability,
            grant_id: trail.grant_id,
            grant_revision: trail.grant_revision,
            policy_version: trail.policy_version,
            outcome,
            duration_ms: millis(took),
            duration_us: micros(took),
            source_us: micros(trail.source),
            rows: trail.rows,
            response_bytes: trail.bytes,
        };
        let audited = self.audit.record(&event).await;
        match result {
            Err(f) => Err(f.error),
            Ok(v) => match (audited, self.config.audit_failure) {
                (Err(_), AuditFailureMode::FailClosed) => Err(ConnectError::new(
                    ErrorCategory::Internal,
                    "audit_unavailable",
                    "The request could not be recorded and was withheld.",
                )),
                _ => Ok(v),
            },
        }
    }

    // ---- read -----------------------------------------------------------------

    pub async fn read(
        &self,
        creds: &Credentials,
        req: ReadRequest,
        ctl: CallControl,
    ) -> Result<ReadResponse, ConnectError> {
        let started = Instant::now();
        let mut trail = Trail::default();
        let result = self.read_inner(creds, &req, &ctl, &mut trail).await;
        self.finish(
            Operation::Read,
            &ctl,
            &req.connection_id,
            trail,
            started,
            result,
        )
        .await
    }

    async fn read_inner(
        &self,
        creds: &Credentials,
        req: &ReadRequest,
        ctl: &CallControl,
        trail: &mut Trail,
    ) -> Result<ReadResponse, Fail> {
        let principal = self.authenticate(creds, trail).await?;
        let adm = self.admit_read(&principal, req, trail).await?;
        // Unwrap the caller's token before any source work. The adapter only
        // ever sees a cursor it minted itself.
        let mut query = adm.allowed.query.clone();
        if let Some(token) = &req.query.cursor {
            let inner = self
                .cursors
                .open(&principal, req, token, self.clock.now_unix())
                .map_err(Fail::error)?;
            query.cursor = Some(inner);
        }
        // Held until the response is built.
        let _permit = self.acquire(&principal.tenant, &req.connection_id)?;

        let quotas = Quotas {
            max_rows: adm.allowed.page_size,
            max_response_bytes: adm.allowed.max_response_bytes,
        };
        let (ctx, session) = self
            .open(
                &principal,
                &adm.resolved,
                ctl,
                adm.allowed.deadline_ms,
                quotas,
                trail,
            )
            .await?;

        // The runtime enforces the deadline itself; it never relies on the
        // adapter to be well behaved.
        let t = Instant::now();
        let read = ctx.guard(session.read(&ctx, &adm.cap, &query)).await;
        session.close().await;
        trail.source += t.elapsed();
        let page = read.map_err(|e| Fail::error(sanitize(e)))?;

        // Verify against what was actually authorized (clamped limit, caller's projection).
        let effective = ReadRequest {
            query,
            ..req.clone()
        };
        verify_page_with_budget(&adm.cap, &effective, &page, adm.allowed.max_response_bytes)
            .map_err(|e| Fail::error(sanitize(e)))?;

        // Re-check authorization before data leaves: a grant revoked, narrowed
        // or replaced while the read was in flight must not still deliver rows.
        let still = self
            .admit_read(&principal, req, &mut Trail::default())
            .await;
        match still {
            Ok(a)
                if a.allowed.grant_id == adm.allowed.grant_id
                    && a.allowed.grant_revision == adm.allowed.grant_revision => {}
            _ => return Err(Fail::denied("revoked_during_read", ConnectError::denied())),
        }

        let next_cursor = page
            .next_cursor
            .as_ref()
            .map(|c| self.cursors.seal(&principal, req, c, self.clock.now_unix()))
            .transpose()
            .map_err(Fail::error)?;

        trail.rows = page.rows.len() as u32;
        trail.bytes = serde_json::to_vec(&page.rows)
            .map(|b| b.len() as u64)
            .unwrap_or(0);
        Ok(ReadResponse {
            request_id: ctl.request_id.clone(),
            connection_id: req.connection_id.clone(),
            capability_version: req.capability_version.clone(),
            schema_version: page.schema_version,
            rows: page.rows,
            complete: page.complete,
            next_cursor,
            warnings: page.warnings,
        })
    }

    // ---- discover / describe / health ------------------------------------------

    /// Capabilities the caller holds a live grant for on this connection.
    /// Empty means "nothing visible" and is reported as `NotFound`.
    fn granted(
        &self,
        p: &Principal,
        r: &Resolved,
        connection: &ConnectionId,
    ) -> Result<Vec<CapabilityRef>, Fail> {
        let granted = authorize_discover(
            &self.policy_context(r),
            p,
            r.connector.manifest(),
            connection,
        )
        .map_err(Fail::denial)?;
        if granted.is_empty() {
            return Err(Fail::error(ConnectError::not_found()));
        }
        Ok(granted)
    }

    pub async fn discover(
        &self,
        creds: &Credentials,
        req: DiscoverRequest,
        ctl: CallControl,
    ) -> Result<DiscoverResponse, ConnectError> {
        let started = Instant::now();
        let mut trail = Trail::default();
        let result = self.discover_inner(creds, &req, &ctl, &mut trail).await;
        self.finish(
            Operation::Discover,
            &ctl,
            &req.connection_id,
            trail,
            started,
            result,
        )
        .await
    }

    async fn discover_inner(
        &self,
        creds: &Credentials,
        req: &DiscoverRequest,
        ctl: &CallControl,
        trail: &mut Trail,
    ) -> Result<DiscoverResponse, Fail> {
        let p = self.authenticate(creds, trail).await?;
        let r = self.resolve(&p, &req.connection_id).await?;
        trail.policy_version = Some(r.snapshot.version);
        let granted = self.granted(&p, &r, &req.connection_id)?;
        let (ctx, session) = self
            .open(
                &p,
                &r,
                ctl,
                limits::SOURCE_DEADLINE_MS,
                Quotas::default(),
                trail,
            )
            .await?;
        let t = Instant::now();
        let resp = ctx.guard(session.discover(&ctx, req)).await;
        session.close().await;
        trail.source += t.elapsed();
        let mut resp = resp.map_err(|e| Fail::error(sanitize(e)))?;
        // Only what the caller is granted; entities with nothing left vanish.
        for e in &mut resp.entities {
            e.capabilities.retain(|c| granted.contains(c));
        }
        resp.entities.retain(|e| !e.capabilities.is_empty());
        Ok(resp)
    }

    pub async fn describe(
        &self,
        creds: &Credentials,
        req: DescribeRequest,
        ctl: CallControl,
    ) -> Result<EntitySchema, ConnectError> {
        let started = Instant::now();
        let mut trail = Trail::default();
        let result = self.describe_inner(creds, &req, &ctl, &mut trail).await;
        self.finish(
            Operation::Describe,
            &ctl,
            &req.connection_id,
            trail,
            started,
            result,
        )
        .await
    }

    async fn describe_inner(
        &self,
        creds: &Credentials,
        req: &DescribeRequest,
        ctl: &CallControl,
        trail: &mut Trail,
    ) -> Result<EntitySchema, Fail> {
        let p = self.authenticate(creds, trail).await?;
        let r = self.resolve(&p, &req.connection_id).await?;
        trail.policy_version = Some(r.snapshot.version);
        let granted = self.granted(&p, &r, &req.connection_id)?;
        // Refuse before touching the source if no granted capability covers
        // the entity; unknown and ungranted entities look identical.
        let manifest = r.connector.manifest();
        let covered = manifest.capabilities.iter().any(|c| {
            c.entity == req.entity
                && granted
                    .iter()
                    .any(|g| g.id == c.id && g.version == c.version)
        });
        if !covered {
            return Err(Fail::error(ConnectError::not_found()));
        }
        let (ctx, session) = self
            .open(
                &p,
                &r,
                ctl,
                limits::SOURCE_DEADLINE_MS,
                Quotas::default(),
                trail,
            )
            .await?;
        let t = Instant::now();
        let schema = ctx.guard(session.describe(&ctx, req)).await;
        session.close().await;
        trail.source += t.elapsed();
        let schema = schema.map_err(|e| Fail::error(sanitize(e)))?;
        authorize_describe(
            &self.policy_context(&r),
            &p,
            manifest,
            &req.connection_id,
            &schema,
        )
        .map_err(Fail::denial)
    }

    pub async fn health(
        &self,
        creds: &Credentials,
        connection: ConnectionId,
        ctl: CallControl,
    ) -> Result<HealthReport, ConnectError> {
        let started = Instant::now();
        let mut trail = Trail::default();
        let result = self
            .health_inner(creds, &connection, &ctl, &mut trail)
            .await;
        self.finish(Operation::Health, &ctl, &connection, trail, started, result)
            .await
    }

    async fn health_inner(
        &self,
        creds: &Credentials,
        connection: &ConnectionId,
        ctl: &CallControl,
        trail: &mut Trail,
    ) -> Result<HealthReport, Fail> {
        let p = self.authenticate(creds, trail).await?;
        let r = self.resolve(&p, connection).await?;
        trail.policy_version = Some(r.snapshot.version);
        // Status is only for callers who can use the connection at all.
        self.granted(&p, &r, connection)?;
        let (ctx, session) = self
            .open(
                &p,
                &r,
                ctl,
                limits::SOURCE_DEADLINE_MS,
                Quotas::default(),
                trail,
            )
            .await?;
        let t = Instant::now();
        let report = ctx.guard(session.health(&ctx)).await;
        session.close().await;
        trail.source += t.elapsed();
        report.map_err(|e| Fail::error(sanitize(e)))
    }
}

fn millis(d: Duration) -> u64 {
    d.as_millis().min(u64::MAX as u128) as u64
}

fn micros(d: Duration) -> u64 {
    d.as_micros().min(u64::MAX as u128) as u64
}
