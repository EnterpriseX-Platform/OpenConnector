//! Validated identifier newtypes.
//!
//! Every identifier that reaches a source query (field names) or a routing
//! decision (connection, capability, tenant) is validated at the wire
//! boundary, so downstream code never handles free-form strings.

use serde::{Deserialize, Serialize};
use std::fmt;

/// An identifier failed validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind}: {reason}")]
pub struct IdError {
    pub kind: &'static str,
    pub reason: &'static str,
}

fn check(
    kind: &'static str,
    s: &str,
    max: usize,
    allowed: impl Fn(char) -> bool,
    first: impl Fn(char) -> bool,
) -> Result<(), IdError> {
    let mut chars = s.chars();
    let Some(c0) = chars.next() else {
        return Err(IdError {
            kind,
            reason: "must not be empty",
        });
    };
    if s.len() > max {
        return Err(IdError {
            kind,
            reason: "too long",
        });
    }
    if !first(c0) {
        return Err(IdError {
            kind,
            reason: "invalid first character",
        });
    }
    if !s.chars().all(allowed) {
        return Err(IdError {
            kind,
            reason: "contains a disallowed character",
        });
    }
    Ok(())
}

macro_rules! id_type {
    ($(#[$m:meta])* $name:ident, $kind:literal, $max:expr, $allowed:expr, $first:expr) => {
        $(#[$m])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
                let value = value.into();
                check($kind, &value, $max, $allowed, $first)?;
                Ok(Self(value))
            }
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl TryFrom<String> for $name {
            type Error = IdError;
            fn try_from(value: String) -> Result<Self, IdError> {
                Self::new(value)
            }
        }
        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

fn ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':')
}
fn alnum(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

id_type!(
    /// Tenant, always derived from authenticated identity, never from a request body.
    TenantId, "tenant id", 64, ident_char, alnum
);
id_type!(
    /// Stable connection identifier, e.g. `erp-finance`.
    ConnectionId, "connection id", 64, ident_char, alnum
);
id_type!(
    /// Stable capability identifier, e.g. `invoices.read`.
    CapabilityId, "capability id", 64, ident_char, alnum
);
id_type!(
    /// Request identifier used for tracing and audit.
    RequestId, "request id", 64, ident_char, alnum
);
id_type!(
    /// Authenticated caller (delegated user or service principal).
    SubjectId, "subject id", 128, ident_char, alnum
);

id_type!(
    /// A source entity or field name. Restricted to `[A-Za-z_][A-Za-z0-9_]{0,63}`
    /// so it can never carry SQL, path or URL fragments.
    FieldName, "field name", 64,
    |c: char| c.is_ascii_alphanumeric() || c == '_',
    |c: char| c.is_ascii_alphabetic() || c == '_'
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_spec_identifiers() {
        for s in ["erp-finance", "invoices.read", "req-demo-001"] {
            assert!(ConnectionId::new(s).is_ok(), "{s}");
        }
        assert!(FieldName::new("payment_status").is_ok());
    }

    #[test]
    fn rejects_injection_shaped_field_names() {
        for s in [
            "",
            "a b",
            "x;drop table t",
            "a.b",
            "1abc",
            "a'--",
            "../x",
            "https://x",
        ] {
            assert!(FieldName::new(s).is_err(), "{s:?}");
        }
        assert!(FieldName::new("a".repeat(65)).is_err());
    }

    #[test]
    fn deserialization_validates() {
        assert!(serde_json::from_str::<FieldName>("\"ok_1\"").is_ok());
        assert!(serde_json::from_str::<FieldName>("\"bad name\"").is_err());
    }
}

/// Reference to a credential held by a secret provider, e.g.
/// `vault://finance/erp-svc`. Connect stores and shows only the reference,
/// never the secret value.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SecretRef(String);

impl SecretRef {
    pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
        let value = value.into();
        let err = |reason| {
            Err(IdError {
                kind: "secret reference",
                reason,
            })
        };
        let Some((scheme, path)) = value.split_once("://") else {
            return err("must look like scheme://path");
        };
        if value.len() > 256 || scheme.is_empty() || path.is_empty() {
            return err("empty scheme or path, or too long");
        }
        if !scheme
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return err("invalid scheme");
        }
        if !path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':'))
        {
            return err("path contains a disallowed character");
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for SecretRef {
    type Error = IdError;
    fn try_from(v: String) -> Result<Self, IdError> {
        Self::new(v)
    }
}
impl From<SecretRef> for String {
    fn from(v: SecretRef) -> String {
        v.0
    }
}

#[cfg(test)]
mod secret_ref_tests {
    use super::*;

    #[test]
    fn accepts_references_rejects_raw_secrets() {
        assert!(SecretRef::new("vault://finance/erp-svc").is_ok());
        for bad in [
            "hunter2",
            "p@ss word",
            "://x",
            "vault://",
            "VAULT://x",
            "vault://a b",
        ] {
            assert!(SecretRef::new(bad).is_err(), "{bad}");
        }
    }
}
