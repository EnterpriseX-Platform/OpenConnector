//! Default implementations of the extension traits: file/env/static based,
//! suitable for a single organization. They contain nothing edition-specific.

use crate::audit::AuditEvent;
use crate::ext::*;
use async_trait::async_trait;
use connect_contracts::*;
use connect_policy::{Grant, PolicySnapshot, Principal};
use connect_sdk::SecretValue;
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

// ---- clocks ----------------------------------------------------------------

pub struct SystemClock;
impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// A settable clock for tests and demos.
#[derive(Default)]
pub struct FixedClock(AtomicU64);
impl FixedClock {
    pub fn new(now: u64) -> Self {
        Self(AtomicU64::new(now))
    }
    pub fn set(&self, now: u64) {
        self.0.store(now, Ordering::SeqCst);
    }
    pub fn advance(&self, secs: u64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}
impl Clock for FixedClock {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

// ---- authentication ----------------------------------------------------------

/// Static bearer keys mapped to principals, for a single organization.
/// Comparison is constant-time and scans every key, so timing does not
/// reveal which prefix matched.
#[derive(Default)]
pub struct StaticKeyAuthenticator {
    keys: Vec<(String, Principal)>,
}

impl StaticKeyAuthenticator {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_key(mut self, key: impl Into<String>, principal: Principal) -> Self {
        self.keys.push((key.into(), principal));
        self
    }
}

impl std::fmt::Debug for StaticKeyAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StaticKeyAuthenticator({} keys)", self.keys.len())
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

fn unauthenticated() -> ConnectError {
    ConnectError::new(
        ErrorCategory::Unauthenticated,
        "unauthenticated",
        "Authentication required.",
    )
}

#[async_trait]
impl Authenticator for StaticKeyAuthenticator {
    async fn authenticate(&self, creds: &Credentials) -> Result<Principal, ConnectError> {
        let token = creds
            .authorization
            .as_deref()
            .and_then(|h| h.strip_prefix("Bearer "))
            .ok_or_else(unauthenticated)?;
        let mut found: Option<&Principal> = None;
        for (key, principal) in &self.keys {
            if ct_eq(key.as_bytes(), token.as_bytes()) {
                found = Some(principal);
            }
        }
        found.cloned().ok_or_else(unauthenticated)
    }
}

// ---- policy ------------------------------------------------------------------

/// Grants from a static list or JSON file. The file is the authority, so each
/// call issues a snapshot stamped with the current time; staleness then means
/// "the source stopped answering", which `PolicySource` errors already cover.
pub struct StaticPolicySource {
    clock: Arc<dyn Clock>,
    version: u64,
    max_age_secs: u64,
    by_tenant: HashMap<TenantId, Vec<Grant>>,
}

impl StaticPolicySource {
    pub fn new(clock: Arc<dyn Clock>, version: u64, max_age_secs: u64, grants: Vec<Grant>) -> Self {
        let mut by_tenant: HashMap<TenantId, Vec<Grant>> = HashMap::new();
        for g in grants {
            by_tenant.entry(g.tenant.clone()).or_default().push(g);
        }
        Self {
            clock,
            version,
            max_age_secs,
            by_tenant,
        }
    }

    /// `{"version": 3, "grants": [ ... ]}`
    pub fn from_json(
        clock: Arc<dyn Clock>,
        max_age_secs: u64,
        json: &str,
    ) -> Result<Self, ConnectError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct File {
            version: u64,
            grants: Vec<Grant>,
        }
        let f: File = serde_json::from_str(json).map_err(|_| {
            ConnectError::invalid_query("bad_policy_file", "Policy file is not valid.")
        })?;
        Ok(Self::new(clock, f.version, max_age_secs, f.grants))
    }
}

#[async_trait]
impl PolicySource for StaticPolicySource {
    async fn snapshot(&self, tenant: &TenantId) -> Result<Arc<PolicySnapshot>, ConnectError> {
        let grants = self.by_tenant.get(tenant).cloned().unwrap_or_default();
        PolicySnapshot::new(
            tenant.clone(),
            self.version,
            self.clock.now_unix(),
            self.max_age_secs,
            grants,
        )
        .map(Arc::new)
    }
}

// ---- secrets -----------------------------------------------------------------

fn secret_unavailable() -> ConnectError {
    // Deliberately says nothing about the reference or the provider.
    ConnectError::new(
        ErrorCategory::SourceUnavailable,
        "secret_unavailable",
        "A credential is unavailable.",
    )
}

/// `env://VAR_NAME` resolved from the process environment.
pub struct EnvSecretResolver;

#[async_trait]
impl SecretResolver for EnvSecretResolver {
    async fn resolve(
        &self,
        _tenant: &TenantId,
        secret: &SecretRef,
    ) -> Result<SecretValue, ConnectError> {
        let name = secret
            .as_str()
            .strip_prefix("env://")
            .ok_or_else(secret_unavailable)?;
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(secret_unavailable());
        }
        match std::env::var(name) {
            Ok(v) if !v.is_empty() => Ok(SecretValue::new(v)),
            _ => Err(secret_unavailable()),
        }
    }
}

/// Reference → value map, for tests and demos only.
#[derive(Default)]
pub struct StaticSecretResolver(BTreeMap<String, String>);
impl StaticSecretResolver {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with(mut self, reference: &str, value: &str) -> Self {
        self.0.insert(reference.into(), value.into());
        self
    }
}

#[async_trait]
impl SecretResolver for StaticSecretResolver {
    async fn resolve(
        &self,
        _tenant: &TenantId,
        secret: &SecretRef,
    ) -> Result<SecretValue, ConnectError> {
        self.0
            .get(secret.as_str())
            .map(|v| SecretValue::new(v.clone()))
            .ok_or_else(secret_unavailable)
    }
}

// ---- audit -------------------------------------------------------------------

/// One JSON object per line.
pub struct JsonlAuditSink<W: Write + Send> {
    out: Mutex<W>,
}

impl<W: Write + Send> JsonlAuditSink<W> {
    pub fn new(out: W) -> Self {
        Self {
            out: Mutex::new(out),
        }
    }
}

impl JsonlAuditSink<std::io::Stdout> {
    pub fn stdout() -> Self {
        Self::new(std::io::stdout())
    }
}

#[async_trait]
impl<W: Write + Send> AuditSink for JsonlAuditSink<W> {
    async fn record(&self, event: &AuditEvent) -> Result<(), ConnectError> {
        let mut line = serde_json::to_vec(event).map_err(|_| ConnectError::internal())?;
        line.push(b'\n');
        let mut out = self.out.lock().map_err(|_| ConnectError::internal())?;
        out.write_all(&line).and_then(|_| out.flush()).map_err(|_| {
            ConnectError::new(
                ErrorCategory::Internal,
                "audit_unavailable",
                "Audit sink failed.",
            )
        })
    }
}

#[derive(Default)]
pub struct MemoryAuditSink(Mutex<Vec<AuditEvent>>);
impl MemoryAuditSink {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn events(&self) -> Vec<AuditEvent> {
        self.0.lock().expect("audit lock").clone()
    }
}

#[async_trait]
impl AuditSink for MemoryAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<(), ConnectError> {
        self.0
            .lock()
            .map_err(|_| ConnectError::internal())?
            .push(event.clone());
        Ok(())
    }
}

// ---- registry ----------------------------------------------------------------

#[derive(Default)]
pub struct StaticRegistry(HashMap<(TenantId, ConnectionId), ConnectionRecord>);
impl StaticRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with(mut self, tenant: TenantId, record: ConnectionRecord) -> Self {
        self.0
            .insert((tenant, record.config.connection_id.clone()), record);
        self
    }
}

#[async_trait]
impl ConnectionRegistry for StaticRegistry {
    async fn get(
        &self,
        tenant: &TenantId,
        id: &ConnectionId,
    ) -> Result<ConnectionRecord, ConnectError> {
        // Keyed by tenant: another tenant's connection is simply absent.
        self.0
            .get(&(tenant.clone(), id.clone()))
            .cloned()
            .ok_or_else(ConnectError::not_found)
    }
}
