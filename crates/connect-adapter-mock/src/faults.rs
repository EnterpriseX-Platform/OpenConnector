//! Fault injection, so the runtime and conformance tests can provoke every
//! failure mode deterministically.

use connect_contracts::{ConnectError, FieldName};
use std::sync::{Arc, Mutex};

/// Ways an adapter can misbehave. The runtime must catch each via `verify_page`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Misbehave {
    /// Return an unrequested column.
    ExtraColumn,
    /// Return `amount` as a non-decimal string.
    BadDecimal,
}

#[derive(Clone, Debug, Default)]
pub struct Faults {
    /// Fail every read/health call with this error.
    pub error: Option<ConnectError>,
    /// Delay each source call (subject to the request deadline).
    pub latency_ms: u64,
    /// Fields returned as `unavailable` rather than a value.
    pub unavailable_fields: Vec<FieldName>,
    /// Simulate schema drift: changes the schema version and fingerprint.
    pub schema_version: Option<String>,
    pub misbehave: Option<Misbehave>,
}

/// Shared handle: tests keep one and flip faults on a live connection.
#[derive(Clone, Default)]
pub struct FaultHandle(Arc<Mutex<Faults>>);

impl FaultHandle {
    pub fn set(&self, f: Faults) {
        *self.0.lock().expect("fault lock") = f;
    }
    pub fn update(&self, f: impl FnOnce(&mut Faults)) {
        f(&mut self.0.lock().expect("fault lock"));
    }
    pub fn clear(&self) {
        self.set(Faults::default());
    }
    pub fn snapshot(&self) -> Faults {
        self.0.lock().expect("fault lock").clone()
    }
}
