//! `SqlConnector`: the SDK `Connector` / `Session` over a [`SqlDriver`].

use crate::compile::{compile, Statement};
use crate::exec::{SqlDriver, SqlExecutor, SqlValue};
use crate::mapping::{SqlCatalog, ViewMapping};
use crate::pool::{Pool, PoolConfig, PoolStats};
use async_trait::async_trait;
use connect_contracts::*;
use connect_sdk::cursor::{decode_offset, encode_offset, fnv};
use connect_sdk::*;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const CURSOR_TAG: &str = "sql1";
/// Round trips slower than this report `degraded`.
const SLOW_PING_MS: u32 = 500;

type Clock = Arc<dyn Fn() -> String + Send + Sync>;

struct View {
    mapping: ViewMapping,
    cap: CapabilityDefinition,
    /// Binds cursors and fingerprints to the schema label and the mapping.
    schema_fp: u64,
}

pub struct SqlConnector {
    catalog: Arc<SqlCatalog>,
    manifest: ConnectorManifest,
    views: Arc<Vec<View>>,
    driver: Arc<dyn SqlDriver>,
    pool: Option<Arc<Pool>>,
    clock: Clock,
}

impl SqlConnector {
    /// Fails if the catalog is not a valid Phase 1 (read-only) registration.
    pub fn new(catalog: SqlCatalog, driver: Arc<dyn SqlDriver>) -> Result<Self, ConnectError> {
        catalog.validate()?;
        let manifest = catalog.manifest();
        let views = catalog
            .views
            .iter()
            .map(|m| {
                let cap = m.capability_definition();
                let mapping_json =
                    serde_json::to_string(m).map_err(|_| ConnectError::internal())?;
                Ok(View {
                    schema_fp: fnv(&[&catalog.schema_version, &mapping_json]),
                    mapping: m.clone(),
                    cap,
                })
            })
            .collect::<Result<Vec<_>, ConnectError>>()?;
        Ok(Self {
            catalog: Arc::new(catalog),
            manifest,
            views: Arc::new(views),
            driver,
            pool: None,
            clock: Arc::new(|| rfc3339_utc(unix_now())),
        })
    }

    /// Replace the clock that stamps `observed_at` (tests, replays).
    pub fn with_clock(mut self, clock: impl Fn() -> String + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Keep idle connections for reuse; see [`crate::pool`] for the rules.
    /// Without this, every session opens its own connection.
    pub fn with_pool(mut self, config: PoolConfig) -> Result<Self, ConnectError> {
        self.pool = Some(Pool::new(config)?);
        Ok(self)
    }

    /// `None` without a pool.
    pub fn pool_stats(&self) -> Option<PoolStats> {
        self.pool.as_ref().map(|p| p.stats())
    }

    pub fn connector_ref(&self) -> String {
        self.catalog.connector_ref()
    }
}

#[async_trait]
impl Connector for SqlConnector {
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
        if config.connector != self.catalog.connector_ref() {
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
        let executor = ctx
            .guard(async {
                match &self.pool {
                    Some(pool) => {
                        pool.checkout(&*self.driver, &ctx.tenant, config, credential)
                            .await
                    }
                    None => self.driver.open(config, credential).await,
                }
                .map_err(ConnectError::from)
            })
            .await?;
        Ok(Box::new(SqlSession {
            // Bound to the tenant that opened it, like every session.
            tenant: ctx.tenant.clone(),
            connection_id: config.connection_id.clone(),
            catalog: self.catalog.clone(),
            views: self.views.clone(),
            executor,
            clock: self.clock.clone(),
        }))
    }
}

pub struct SqlSession {
    tenant: TenantId,
    connection_id: ConnectionId,
    catalog: Arc<SqlCatalog>,
    views: Arc<Vec<View>>,
    executor: Box<dyn SqlExecutor>,
    clock: Clock,
}

impl SqlSession {
    fn authorize_context(&self, ctx: &ExecutionContext) -> Result<(), ConnectError> {
        ctx.check()?;
        if ctx.tenant != self.tenant {
            return Err(ConnectError::denied());
        }
        Ok(())
    }

    fn view_for_entity(&self, entity: &FieldName) -> Option<&View> {
        self.views.iter().find(|v| &v.mapping.entity == entity)
    }

    /// Only capabilities this connector actually publishes, exactly as published.
    fn published(&self, cap: &CapabilityDefinition) -> Result<&View, ConnectError> {
        self.views.iter().find(|v| &v.cap == cap).ok_or_else(|| {
            ConnectError::unsupported_query("unknown_capability", "Capability is not published.")
        })
    }

    fn build_row(
        view: &View,
        stmt: &Statement,
        query: &Query,
        raw: Vec<SqlValue>,
        observed_at: &str,
    ) -> Result<Row, ConnectError> {
        if raw.len() != stmt.columns().len() {
            return Err(ConnectError::internal());
        }
        let cells = stmt
            .columns()
            .iter()
            .zip(raw)
            .map(|(f, v)| {
                let ty = view.mapping.columns[f].ty;
                Ok((f.clone(), to_cell(ty, v)?))
            })
            .collect::<Result<BTreeMap<FieldName, Cell>, ConnectError>>()?;

        // `source_ref` uses key columns even when the caller did not select them.
        let key_parts = view
            .mapping
            .key_fields
            .iter()
            .map(|k| match cells.get(k) {
                Some(Cell::Value(s)) => Ok(scalar_text(s)),
                _ => Err(ConnectError::new(
                    ErrorCategory::SchemaChanged,
                    "null_key",
                    "The source returned a record without its declared key.",
                )),
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Only the projection goes out; key-only columns stay in `source_ref`.
        let values = query
            .select
            .iter()
            .map(|f| (f.clone(), cells[f].clone()))
            .collect();
        Ok(Row {
            values,
            source_ref: SourceRef {
                entity: view.mapping.entity.clone(),
                key: join_key(&key_parts),
            },
            observed_at: observed_at.to_owned(),
        })
    }
}

#[async_trait]
impl Session for SqlSession {
    async fn discover(
        &self,
        ctx: &ExecutionContext,
        req: &DiscoverRequest,
    ) -> Result<DiscoverResponse, ConnectError> {
        self.authorize_context(ctx)?;
        if req.connection_id != self.connection_id {
            return Err(ConnectError::not_found());
        }
        let entities = self
            .views
            .iter()
            .filter(|v| {
                req.entities
                    .as_ref()
                    .is_none_or(|want| want.contains(&v.mapping.entity))
            })
            .map(|v| EntitySummary {
                entity: v.mapping.entity.clone(),
                capabilities: vec![CapabilityRef {
                    id: v.cap.id.clone(),
                    version: v.cap.version.clone(),
                }],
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
        let view = self
            .view_for_entity(&req.entity)
            .filter(|_| req.connection_id == self.connection_id)
            .ok_or_else(ConnectError::not_found)?;
        Ok(EntitySchema {
            entity: view.cap.entity.clone(),
            schema_version: self.catalog.schema_version.clone(),
            fingerprint: format!("{:016x}", view.schema_fp),
            fields: view.cap.fields.clone(),
            key_fields: view.cap.key_fields.clone(),
            supported_filters: view.cap.filters.clone(),
        })
    }

    async fn read(
        &self,
        ctx: &ExecutionContext,
        capability: &CapabilityDefinition,
        query: &Query,
    ) -> Result<ReadPage, ConnectError> {
        self.authorize_context(ctx)?;
        let view = self.published(capability)?;
        // Defence in depth: the runtime validated already, adapters re-check.
        capability.check_query(query)?;

        if ctx.quotas.max_rows == 0 {
            return Err(ConnectError::new(
                ErrorCategory::BudgetExceeded,
                "row_quota_exhausted",
                "The row quota for this request is zero.",
            ));
        }
        let page_size = query
            .page_size()
            .min(capability.max_page_size)
            .min(ctx.quotas.max_rows);

        let mut unbound = query.clone();
        unbound.cursor = None;
        let qjson = serde_json::to_string(&unbound).map_err(|_| ConnectError::internal())?;
        let query_fp = fnv(&[
            self.tenant.as_str(),
            ctx.subject.as_str(),
            capability.id.as_str(),
            &capability.version,
            &qjson,
        ]);
        let offset = match &query.cursor {
            Some(c) => decode_offset(CURSOR_TAG, c, query_fp, view.schema_fp)? as u64,
            None => 0,
        };

        let stmt = compile(
            self.executor.dialect(),
            &view.mapping,
            &view.cap,
            query,
            page_size,
            offset,
        )?;

        let mut rows = ctx
            .guard(async {
                self.executor
                    .query(&stmt, ctx.deadline.remaining())
                    .await
                    .map_err(ConnectError::from)
            })
            .await?;
        ctx.check()?;

        // The bound is ours to enforce; a driver that ignored it is a bug.
        if rows.len() > stmt.fetch_limit() as usize {
            return Err(ConnectError::internal());
        }
        let has_more = rows.len() > page_size as usize;
        rows.truncate(page_size as usize);

        let observed_at = (self.clock)();
        let out = rows
            .into_iter()
            .map(|r| Self::build_row(view, &stmt, query, r, &observed_at))
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = has_more.then(|| {
            encode_offset(
                CURSOR_TAG,
                (offset + page_size as u64) as usize,
                query_fp,
                view.schema_fp,
            )
        });

        Ok(ReadPage {
            schema_version: self.catalog.schema_version.clone(),
            rows: out,
            next_cursor,
            complete: true,
            warnings: vec![],
        })
    }

    async fn health(&self, ctx: &ExecutionContext) -> Result<HealthReport, ConnectError> {
        self.authorize_context(ctx)?;
        let started = Instant::now();
        let result = ctx
            .guard(async { Ok(self.executor.ping(ctx.deadline.remaining()).await) })
            .await?;
        let latency_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
        Ok(match result {
            Ok(()) => HealthReport {
                state: if latency_ms > SLOW_PING_MS {
                    HealthState::Degraded
                } else {
                    HealthState::Healthy
                },
                latency_ms: Some(latency_ms),
                diagnostic_code: None,
            },
            Err(e) => HealthReport {
                state: HealthState::Unavailable,
                latency_ms: Some(latency_ms),
                diagnostic_code: Some(e.code().into()),
            },
        })
    }

    async fn close(self: Box<Self>) {
        self.executor.close().await;
    }
}

/// Check a source value against its declared type. A mismatch means the source
/// no longer looks like what was registered, so it is a schema change; the
/// offending value is never echoed.
fn to_cell(ty: FieldType, v: SqlValue) -> Result<Cell, ConnectError> {
    let scalar = match v {
        SqlValue::Null => return Ok(Cell::Null),
        SqlValue::Bool(b) => Scalar::Bool(b),
        SqlValue::Integer(i) => Scalar::Integer(i),
        SqlValue::Text(s) => Scalar::String(s),
    };
    if ty.accepts(&scalar) {
        Ok(Cell::Value(scalar))
    } else {
        Err(ConnectError::new(
            ErrorCategory::SchemaChanged,
            "source_type_mismatch",
            "The source returned a value that does not match its registered type.",
        ))
    }
}

fn scalar_text(s: &Scalar) -> String {
    match s {
        Scalar::String(s) => s.clone(),
        Scalar::Integer(i) => i.to_string(),
        Scalar::Bool(b) => b.to_string(),
    }
}

/// One key part is used as is. Composite keys are joined with `|`, escaping
/// `\` and `|` inside parts so distinct keys never collide.
fn join_key(parts: &[String]) -> String {
    match parts {
        [one] => one.clone(),
        many => many
            .iter()
            .map(|p| p.replace('\\', "\\\\").replace('|', "\\|"))
            .collect::<Vec<_>>()
            .join("|"),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Seconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ` (proleptic
/// Gregorian, days-from-civil inverse).
pub(crate) fn rfc3339_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_conversion_matches_known_instants() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(1_000_000_000), "2001-09-09T01:46:40Z");
        assert_eq!(rfc3339_utc(1_709_164_799), "2024-02-28T23:59:59Z");
        assert_eq!(rfc3339_utc(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(1_709_251_200), "2024-03-01T00:00:00Z");
        assert!(connect_contracts::value::is_utc_timestamp(&rfc3339_utc(
            unix_now()
        )));
    }

    #[test]
    fn composite_keys_do_not_collide() {
        let a = join_key(&["a|b".into(), "c".into()]);
        let b = join_key(&["a".into(), "b|c".into()]);
        assert_ne!(a, b);
        assert_eq!(join_key(&["INV-1".into()]), "INV-1");
    }
}
