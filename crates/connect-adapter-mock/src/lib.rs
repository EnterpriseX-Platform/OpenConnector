//! Mock ERP adapter (`mock.erp@1.0.0`).
//!
//! Serves 60 deterministic synthetic Invoices through the real SDK traits,
//! with a typed query engine and fault injection. It is the reference
//! implementation the runtime is built against and the fixture handed to the
//! Ontology team; it is not a claim about any vendor's schema.

pub mod faults;
pub mod fixtures;
pub mod query;

pub use faults::{FaultHandle, Faults, Misbehave};

use async_trait::async_trait;
use connect_contracts::manifest::AuthMode;
use connect_contracts::*;
use connect_sdk::*;
use fixtures::Record;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

pub const CONNECTOR_REF: &str = "mock.erp@1.0.0";
pub const DEFAULT_SCHEMA_VERSION: &str = "demo-7";
pub const OBSERVED_AT: &str = "2026-12-21T02:00:00Z";
/// Credential value the mock rejects as `Unauthenticated`.
pub const INVALID_CREDENTIAL: &str = "invalid";

pub struct MockErp {
    manifest: ConnectorManifest,
    data: Arc<Vec<Record>>,
    faults: FaultHandle,
}

impl Default for MockErp {
    fn default() -> Self {
        Self::new()
    }
}

impl MockErp {
    pub fn new() -> Self {
        let manifest: ConnectorManifest =
            serde_json::from_str(include_str!("manifest.json")).expect("embedded manifest parses");
        manifest
            .validate_phase1()
            .expect("embedded manifest is a valid Phase 1 manifest");
        Self {
            manifest,
            data: Arc::new(fixtures::invoices()),
            faults: FaultHandle::default(),
        }
    }

    /// Handle for injecting faults into every session of this connector.
    pub fn faults(&self) -> FaultHandle {
        self.faults.clone()
    }

    /// A ready-made connection config for tests and demos.
    pub fn demo_config(connection_id: &str) -> ConnectionConfig {
        ConnectionConfig {
            connection_id: ConnectionId::new(connection_id).expect("valid connection id"),
            connector: CONNECTOR_REF.into(),
            endpoint: serde_json::json!({ "mode": "mock" }),
            secret_ref: SecretRef::new("vault://demo/mock-erp").expect("valid ref"),
            auth_mode: AuthMode::ServiceAccount,
            revision: 1,
        }
    }
}

#[async_trait]
impl Connector for MockErp {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    async fn connect(
        &self,
        ctx: &ExecutionContext,
        config: &ConnectionConfig,
        credential: SecretValue,
    ) -> Result<Box<dyn Session>, ConnectError> {
        ctx.check()?;
        if config.connector != CONNECTOR_REF {
            return Err(ConnectError::invalid_query(
                "wrong_connector",
                "Config targets a different connector.",
            ));
        }
        if !self.manifest.authentication.contains(&config.auth_mode) {
            return Err(ConnectError::invalid_query(
                "unsupported_auth_mode",
                "Auth mode not supported.",
            ));
        }
        if credential.expose().is_empty() {
            return Err(ConnectError::invalid_query(
                "missing_credential",
                "No credential was provided.",
            ));
        }
        if credential.expose() == INVALID_CREDENTIAL {
            // Never retried with another credential (spec §6).
            return Err(ConnectError::new(
                ErrorCategory::Unauthenticated,
                "source_auth_failed",
                "The source rejected the credential.",
            ));
        }
        Ok(Box::new(MockSession {
            // Session is bound to the tenant that opened it.
            tenant: ctx.tenant.clone(),
            connection_id: config.connection_id.clone(),
            manifest: self.manifest.clone(),
            data: self.data.clone(),
            faults: self.faults.clone(),
        }))
    }
}

pub struct MockSession {
    tenant: TenantId,
    connection_id: ConnectionId,
    manifest: ConnectorManifest,
    data: Arc<Vec<Record>>,
    faults: FaultHandle,
}

impl MockSession {
    fn authorize_context(&self, ctx: &ExecutionContext) -> Result<(), ConnectError> {
        ctx.check()?;
        // A session must never serve a different tenant than the one that opened it.
        if ctx.tenant != self.tenant {
            return Err(ConnectError::denied());
        }
        Ok(())
    }

    /// Apply latency and injected errors under the request's deadline.
    async fn simulate_source(&self, ctx: &ExecutionContext) -> Result<Faults, ConnectError> {
        let faults = self.faults.snapshot();
        let delay = faults.latency_ms;
        ctx.guard(async {
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            Ok(())
        })
        .await?;
        if let Some(e) = &faults.error {
            return Err(e.clone());
        }
        Ok(faults)
    }

    fn schema_version(faults: &Faults) -> String {
        faults
            .schema_version
            .clone()
            .unwrap_or_else(|| DEFAULT_SCHEMA_VERSION.into())
    }

    fn schema_fingerprint(cap: &CapabilityDefinition, schema_version: &str) -> u64 {
        let shape = serde_json::to_string(&cap.fields).unwrap_or_default();
        query::fnv(&[schema_version, &shape])
    }
}

#[async_trait]
impl Session for MockSession {
    async fn discover(
        &self,
        ctx: &ExecutionContext,
        req: &DiscoverRequest,
    ) -> Result<DiscoverResponse, ConnectError> {
        self.authorize_context(ctx)?;
        self.simulate_source(ctx).await?;
        if req.connection_id != self.connection_id {
            return Err(ConnectError::not_found());
        }
        let mut by_entity: BTreeMap<FieldName, Vec<CapabilityRef>> = BTreeMap::new();
        for c in &self.manifest.capabilities {
            by_entity
                .entry(c.entity.clone())
                .or_default()
                .push(CapabilityRef {
                    id: c.id.clone(),
                    version: c.version.clone(),
                });
        }
        let entities = by_entity
            .into_iter()
            .filter(|(e, _)| req.entities.as_ref().is_none_or(|want| want.contains(e)))
            .map(|(entity, capabilities)| EntitySummary {
                entity,
                capabilities,
            })
            .collect();
        Ok(DiscoverResponse {
            connection_id: self.connection_id.clone(),
            entities,
        })
    }

    async fn describe(
        &self,
        ctx: &ExecutionContext,
        req: &DescribeRequest,
    ) -> Result<EntitySchema, ConnectError> {
        self.authorize_context(ctx)?;
        let faults = self.simulate_source(ctx).await?;
        let cap = self
            .manifest
            .capabilities
            .iter()
            .find(|c| c.entity == req.entity)
            .filter(|_| req.connection_id == self.connection_id)
            .ok_or_else(ConnectError::not_found)?;
        let sv = Self::schema_version(&faults);
        Ok(EntitySchema {
            entity: cap.entity.clone(),
            fingerprint: format!("{:016x}", Self::schema_fingerprint(cap, &sv)),
            schema_version: sv,
            fields: cap.fields.clone(),
            key_fields: cap.key_fields.clone(),
            supported_filters: cap.filters.clone(),
        })
    }

    async fn read(
        &self,
        ctx: &ExecutionContext,
        capability: &CapabilityDefinition,
        query: &Query,
    ) -> Result<ReadPage, ConnectError> {
        self.authorize_context(ctx)?;
        // Only capabilities this connector actually publishes.
        let published = self
            .manifest
            .capability(&capability.id, &capability.version);
        if published != Some(capability) {
            return Err(ConnectError::unsupported_query(
                "unknown_capability",
                "Capability is not published.",
            ));
        }
        // Defence in depth: the runtime validated already, adapters re-check.
        capability.check_query(query)?;

        let faults = self.simulate_source(ctx).await?;
        let schema_version = Self::schema_version(&faults);
        let schema_fp = Self::schema_fingerprint(capability, &schema_version);

        let mut unbound = query.clone();
        unbound.cursor = None;
        let qjson = serde_json::to_string(&unbound).map_err(|_| ConnectError::internal())?;
        let query_fp = query::fnv(&[
            self.tenant.as_str(),
            ctx.subject.as_str(),
            capability.id.as_str(),
            &capability.version,
            &qjson,
        ]);
        let offset = match &query.cursor {
            Some(c) => query::decode_cursor(c, query_fp, schema_fp)?,
            None => 0,
        };

        // Filter, then sort by the requested order plus the key tie-breaker.
        let mut hits: Vec<&Record> = self
            .data
            .iter()
            .filter(|r| {
                query
                    .filter
                    .as_ref()
                    .is_none_or(|f| query::matches(f, r, &capability.fields))
            })
            .collect();
        let sort = capability.effective_sort(query);
        hits.sort_by(|a, b| query::compare_records(a, b, &sort, &capability.fields));

        let page_size = query.page_size().min(ctx.quotas.max_rows) as usize;
        let end = (offset + page_size).min(hits.len());
        let window = hits.get(offset..end).unwrap_or(&[]);

        let rows = window
            .iter()
            .map(|r| self.project(r, query, capability, &faults))
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor =
            (end < hits.len()).then(|| query::encode_cursor(end, query_fp, schema_fp));

        Ok(ReadPage {
            schema_version,
            rows,
            next_cursor,
            complete: true,
            warnings: vec![],
        })
    }

    async fn health(&self, ctx: &ExecutionContext) -> Result<HealthReport, ConnectError> {
        self.authorize_context(ctx)?;
        let f = self.faults.snapshot();
        let state = match &f.error {
            Some(e) if e.category == ErrorCategory::SourceUnavailable => HealthState::Unavailable,
            Some(_) => HealthState::Degraded,
            None if f.latency_ms > 500 => HealthState::Degraded,
            None => HealthState::Healthy,
        };
        Ok(HealthReport {
            state,
            latency_ms: Some(f.latency_ms.min(u32::MAX as u64) as u32 + 2),
            diagnostic_code: f.error.map(|e| e.code),
        })
    }

    async fn close(self: Box<Self>) {}
}

impl MockSession {
    fn project(
        &self,
        rec: &Record,
        query: &Query,
        cap: &CapabilityDefinition,
        faults: &Faults,
    ) -> Result<Row, ConnectError> {
        let mut values = BTreeMap::new();
        for f in &query.select {
            let cell = if faults.unavailable_fields.contains(f) {
                Cell::Unavailable
            } else {
                match rec.get(f) {
                    Some(Some(v)) => Cell::Value(v.clone()),
                    _ => Cell::Null,
                }
            };
            values.insert(f.clone(), cell);
        }
        match faults.misbehave {
            Some(Misbehave::ExtraColumn) => {
                let extra =
                    FieldName::new("debug_internal_id").map_err(|_| ConnectError::internal())?;
                values.insert(extra, Cell::Value(Scalar::String("leak".into())));
            }
            Some(Misbehave::BadDecimal) => {
                if let Ok(a) = FieldName::new("amount") {
                    if values.contains_key(&a) {
                        values.insert(a, Cell::Value(Scalar::String("4.2e4".into())));
                    }
                }
            }
            None => {}
        }
        let key = match rec.get(&cap.key_fields[0]) {
            Some(Some(Scalar::String(k))) => k.clone(),
            _ => return Err(ConnectError::internal()),
        };
        Ok(Row {
            values,
            source_ref: SourceRef {
                entity: cap.entity.clone(),
                key,
            },
            observed_at: OBSERVED_AT.into(),
        })
    }
}
