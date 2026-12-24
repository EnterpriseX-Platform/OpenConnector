//! Execution context handed to every adapter call (spec §5).

use connect_contracts::{ConnectError, RequestId, SubjectId, TenantId};
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// A resolved credential. Never serializable, never printed, never cloned.
/// The runtime resolves it from a secret reference; callers never see it.
/// TODO(security review): zeroize on drop once a zeroizing crate is approved.
pub struct SecretValue(String);

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
    /// Deliberately named so every use is greppable.
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([redacted])")
    }
}
/// Absolute point in time after which work must stop.
#[derive(Clone, Copy, Debug)]
pub struct Deadline(Instant);

impl Deadline {
    pub fn after_ms(ms: u32) -> Self {
        Self(Instant::now() + Duration::from_millis(ms as u64))
    }
    pub fn remaining(&self) -> Duration {
        self.0.saturating_duration_since(Instant::now())
    }
    pub fn is_expired(&self) -> bool {
        self.remaining().is_zero()
    }
}

#[derive(Default)]
struct CancelInner {
    flag: AtomicBool,
    notify: Notify,
}

/// Cooperative cancellation: tripped on caller disconnect or grant revocation.
#[derive(Clone, Default)]
pub struct CancellationToken(Arc<CancelInner>);

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.0.flag.store(true, Ordering::SeqCst);
        self.0.notify.notify_waiters();
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.flag.load(Ordering::SeqCst)
    }
    pub async fn cancelled(&self) {
        loop {
            // Created before the check, so a concurrent cancel() cannot be missed.
            let notified = self.0.notify.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// Per-request ceilings, already intersected with the grant's limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quotas {
    pub max_rows: u32,
    pub max_response_bytes: usize,
}

impl Default for Quotas {
    fn default() -> Self {
        Self {
            max_rows: connect_contracts::limits::MAX_PAGE_SIZE,
            max_response_bytes: connect_contracts::limits::MAX_RESPONSE_BYTES,
        }
    }
}

/// Verified identity and budget for one request. Built by the runtime from
/// the authenticated principal, never from the request body.
#[derive(Clone)]
pub struct ExecutionContext {
    pub tenant: TenantId,
    pub subject: SubjectId,
    /// Grant snapshot the request was admitted under; adapters may log it.
    pub grant_version: u64,
    pub request_id: RequestId,
    pub trace_id: String,
    pub deadline: Deadline,
    pub cancel: CancellationToken,
    pub quotas: Quotas,
}

impl ExecutionContext {
    /// Fail fast between steps of a multi-call adapter operation.
    pub fn check(&self) -> Result<(), ConnectError> {
        if self.cancel.is_cancelled() {
            Err(ConnectError::cancelled())
        } else if self.deadline.is_expired() {
            Err(ConnectError::deadline_exceeded())
        } else {
            Ok(())
        }
    }

    /// Run a source call under the deadline and cancellation. Timing out is an
    /// error, never an empty result.
    pub async fn guard<T>(
        &self,
        fut: impl Future<Output = Result<T, ConnectError>>,
    ) -> Result<T, ConnectError> {
        self.check()?;
        tokio::select! {
            r = fut => r,
            _ = tokio::time::sleep(self.deadline.remaining()) => Err(ConnectError::deadline_exceeded()),
            _ = self.cancel.cancelled() => Err(ConnectError::cancelled()),
        }
    }
}
