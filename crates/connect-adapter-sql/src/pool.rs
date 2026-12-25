//! Reuse of idle database connections between requests.
//!
//! Opening a connection costs several round trips (TCP, TLS, login) out of a
//! small request deadline. The pool keeps a few idle connections so that the
//! next request on the same connection can skip that. The rules:
//!
//! * **Never shared across tenants, connections or credentials.** Idle
//!   connections are filed under tenant and connection id, and handed out only
//!   if the whole registered config *and* the credential are the ones they
//!   were opened with. The first request with a changed config or a rotated
//!   credential discards the old ones.
//! * **Clean or closed.** A connection is kept only if everything run on it
//!   succeeded and its session was closed normally. After an error, a timeout
//!   or a cancelled request it is closed.
//! * **Reset before reuse.** The driver clears session state and proves the
//!   connection is alive ([`SqlExecutor::reset`]). If that fails, every idle
//!   connection for that source is discarded and a fresh one is opened.
//! * **Bounded in number and age.** `max_lifetime` also bounds how long a
//!   connection can outlive a change made only in the database, such as a
//!   password change or a disabled login: databases check those at login.
//!   Removed object permissions still apply to the next statement.
//! * **Drivers opt in** ([`SqlExecutor::supports_reuse`]).
//!
//! The pool does not limit how many connections are open; the runtime's
//! per-connection concurrency limit does.

use crate::compile::Statement;
use crate::dialect::Dialect;
use crate::exec::{SqlDriver, SqlError, SqlExecutor, SqlValue};
use async_trait::async_trait;
use connect_contracts::{ConnectError, ConnectionId, TenantId};
use connect_sdk::{ConnectionConfig, SecretValue};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolConfig {
    /// Idle connections kept per tenant and connection.
    pub max_idle_per_connection: usize,
    /// Idle connections kept in total.
    pub max_idle_total: usize,
    pub idle_timeout: Duration,
    /// Age at which a connection is closed however busy it is.
    pub max_lifetime: Duration,
    /// How long a reset may take before a fresh connection is opened instead.
    pub reset_timeout: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_idle_per_connection: 4,
            max_idle_total: 128,
            idle_timeout: Duration::from_secs(60),
            max_lifetime: Duration::from_secs(5 * 60),
            reset_timeout: Duration::from_millis(500),
        }
    }
}

/// Counters for metrics and tests. No tenant or connection detail.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolStats {
    pub opened: u64,
    pub reused: u64,
    pub idle: usize,
}

type Key = (TenantId, ConnectionId);
type Fingerprint = [u8; 32];

struct Idle {
    executor: Box<dyn SqlExecutor>,
    opened_at: Instant,
    idle_since: Instant,
}

struct Slot {
    fingerprint: Fingerprint,
    /// Most recently used last.
    idle: Vec<Idle>,
}

#[derive(Default)]
struct State {
    slots: HashMap<Key, Slot>,
    reaping: bool,
}

impl State {
    fn idle(&self) -> usize {
        self.slots.values().map(|s| s.idle.len()).sum()
    }
}

pub(crate) struct Pool {
    config: PoolConfig,
    /// Per-process, so a fingerprint is useless outside this pool.
    salt: [u8; 32],
    state: Mutex<State>,
    opened: AtomicU64,
    reused: AtomicU64,
}

impl Pool {
    pub(crate) fn new(config: PoolConfig) -> Result<Arc<Self>, ConnectError> {
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(|_| ConnectError::internal())?;
        Ok(Arc::new(Self {
            config,
            salt,
            state: Mutex::default(),
            opened: AtomicU64::new(0),
            reused: AtomicU64::new(0),
        }))
    }

    pub(crate) fn stats(&self) -> PoolStats {
        PoolStats {
            opened: self.opened.load(Ordering::Relaxed),
            reused: self.reused.load(Ordering::Relaxed),
            idle: self.state().idle(),
        }
    }

    /// No code panics while holding this, and the map stays valid regardless.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn fingerprint(
        &self,
        config: &ConnectionConfig,
        credential: &SecretValue,
    ) -> Result<Fingerprint, SqlError> {
        let config = serde_json::to_vec(config).map_err(|_| SqlError::Other)?;
        let mut h = Sha256::new();
        h.update(self.salt);
        // Length-prefixed, so config and credential cannot run together.
        h.update((config.len() as u64).to_be_bytes());
        h.update(&config);
        h.update(credential.expose().as_bytes());
        Ok(h.finalize().into())
    }

    fn expired(&self, i: &Idle, now: Instant) -> bool {
        now.duration_since(i.idle_since) >= self.config.idle_timeout
            || now.duration_since(i.opened_at) >= self.config.max_lifetime
    }

    /// An idle connection opened for exactly this tenant, config and
    /// credential, or a new one.
    pub(crate) async fn checkout(
        self: &Arc<Self>,
        driver: &dyn SqlDriver,
        tenant: &TenantId,
        config: &ConnectionConfig,
        credential: SecretValue,
    ) -> Result<Box<dyn SqlExecutor>, SqlError> {
        let key = (tenant.clone(), config.connection_id.clone());
        let fingerprint = self.fingerprint(config, &credential)?;

        if let Some(idle) = self.take(&key, &fingerprint) {
            let reset = tokio::time::timeout(
                self.config.reset_timeout,
                idle.executor.reset(self.config.reset_timeout),
            )
            .await;
            if matches!(reset, Ok(Ok(()))) {
                self.reused.fetch_add(1, Ordering::Relaxed);
                return Ok(self.lease(idle.executor, idle.opened_at, key, fingerprint));
            }
            // The source probably restarted or dropped us; its other idle
            // connections are no better.
            self.discard(&key);
        }

        let opened_at = Instant::now();
        let executor = driver.open(config, credential).await?;
        self.opened.fetch_add(1, Ordering::Relaxed);
        if !executor.supports_reuse() {
            return Ok(executor);
        }
        Ok(self.lease(executor, opened_at, key, fingerprint))
    }

    fn lease(
        self: &Arc<Self>,
        executor: Box<dyn SqlExecutor>,
        opened_at: Instant,
        key: Key,
        fingerprint: Fingerprint,
    ) -> Box<dyn SqlExecutor> {
        Box::new(Lease {
            executor,
            opened_at,
            key,
            fingerprint,
            started: AtomicUsize::new(0),
            succeeded: AtomicUsize::new(0),
            pool: self.clone(),
        })
    }

    /// Newest idle connection, so surplus ones age out.
    fn take(&self, key: &Key, fingerprint: &Fingerprint) -> Option<Idle> {
        let now = Instant::now();
        // Dropped after the lock is released.
        let mut stale = Vec::new();
        let mut state = self.state();
        let slot = state.slots.get_mut(key)?;
        if &slot.fingerprint != fingerprint {
            stale.extend(state.slots.remove(key));
            return None;
        }
        let found = slot.idle.pop().filter(|i| !self.expired(i, now));
        if slot.idle.is_empty() {
            state.slots.remove(key);
        }
        drop(state);
        found
    }

    fn discard(&self, key: &Key) {
        let removed = self.state().slots.remove(key);
        drop(removed);
    }

    /// Keep a clean connection. Hands it back if there is no room for it.
    fn put(self: &Arc<Self>, lease: Lease) -> Option<Box<dyn SqlExecutor>> {
        let now = Instant::now();
        let idle = Idle {
            executor: lease.executor,
            opened_at: lease.opened_at,
            idle_since: now,
        };
        if self.expired(&idle, now) {
            return Some(idle.executor);
        }
        let mut state = self.state();
        if state.idle() >= self.config.max_idle_total {
            return Some(idle.executor);
        }
        match state.slots.get_mut(&lease.key) {
            Some(slot)
                if slot.fingerprint != lease.fingerprint
                    || slot.idle.len() >= self.config.max_idle_per_connection =>
            {
                return Some(idle.executor);
            }
            Some(slot) => slot.idle.push(idle),
            None if self.config.max_idle_per_connection == 0 => return Some(idle.executor),
            None => {
                state.slots.insert(
                    lease.key,
                    Slot {
                        fingerprint: lease.fingerprint,
                        idle: vec![idle],
                    },
                );
            }
        }
        if !std::mem::replace(&mut state.reaping, true) {
            tokio::spawn(reap(
                Arc::downgrade(self),
                (self.config.idle_timeout / 2).max(Duration::from_millis(10)),
            ));
        }
        None
    }

    /// Drop expired connections. Returns false once nothing is idle.
    fn sweep(&self) -> bool {
        let now = Instant::now();
        let mut expired = Vec::new();
        let mut state = self.state();
        state.slots.retain(|_, slot| {
            let (old, keep): (Vec<Idle>, Vec<Idle>) = std::mem::take(&mut slot.idle)
                .into_iter()
                .partition(|i| self.expired(i, now));
            slot.idle = keep;
            expired.extend(old);
            !slot.idle.is_empty()
        });
        state.reaping = !state.slots.is_empty();
        let more = state.reaping;
        drop(state);
        more
    }
}

/// Runs only while something is idle, and ends with the pool.
async fn reap(pool: Weak<Pool>, every: Duration) {
    loop {
        tokio::time::sleep(every).await;
        match pool.upgrade() {
            Some(p) if p.sweep() => {}
            _ => return,
        }
    }
}

/// A connection on loan. Only [`SqlExecutor::close`] can return it; dropping
/// it (a cancelled request) closes the connection.
struct Lease {
    executor: Box<dyn SqlExecutor>,
    opened_at: Instant,
    key: Key,
    fingerprint: Fingerprint,
    /// Calls begun and calls that succeeded. They differ after an error and
    /// after a call that was abandoned halfway.
    started: AtomicUsize,
    succeeded: AtomicUsize,
    pool: Arc<Pool>,
}

impl Lease {
    async fn track<T>(
        &self,
        call: impl std::future::Future<Output = Result<T, SqlError>>,
    ) -> Result<T, SqlError> {
        self.started.fetch_add(1, Ordering::SeqCst);
        let r = call.await;
        if r.is_ok() {
            self.succeeded.fetch_add(1, Ordering::SeqCst);
        }
        r
    }
}

#[async_trait]
impl SqlExecutor for Lease {
    fn dialect(&self) -> Dialect {
        self.executor.dialect()
    }

    async fn query(
        &self,
        stmt: &Statement,
        timeout: Duration,
    ) -> Result<Vec<Vec<SqlValue>>, SqlError> {
        self.track(self.executor.query(stmt, timeout)).await
    }

    async fn ping(&self, timeout: Duration) -> Result<(), SqlError> {
        self.track(self.executor.ping(timeout)).await
    }

    async fn close(self: Box<Self>) {
        let clean = self.started.load(Ordering::SeqCst) == self.succeeded.load(Ordering::SeqCst);
        let surplus = if clean {
            let pool = self.pool.clone();
            pool.put(*self)
        } else {
            Some(self.executor)
        };
        if let Some(executor) = surplus {
            executor.close().await;
        }
    }
}
