//! Registered view mappings: the only place physical names enter the system.
//!
//! A mapping is administrator-registered configuration, never request input.
//! Callers name *logical* fields ([`FieldName`]); the compiler looks the
//! physical column up here. Both sides are validated identifiers, so neither a
//! request nor a mapping can smuggle SQL into a statement.

use connect_contracts::manifest::{
    AuthMode, CapabilityDefinition, ConnectorManifest, OperationKind, Risk, SDK_API_VERSION,
};
use connect_contracts::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// One segment of a physical name: `[A-Za-z_][A-Za-z0-9_]{0,127}`.
///
/// Deliberately narrower than what databases allow (no `$`, `#`, spaces or
/// non-ASCII). A legacy column that needs more is exposed through a view that
/// renames it. Names are emitted *quoted and case-exact*: on Oracle, where
/// unquoted names are stored upper-case, register the upper-case name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SqlIdent(String);

impl SqlIdent {
    pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
        let value = value.into();
        let err = |reason| {
            Err(IdError {
                kind: "sql identifier",
                reason,
            })
        };
        let mut chars = value.chars();
        let Some(first) = chars.next() else {
            return err("must not be empty");
        };
        if value.len() > 128 {
            return err("too long");
        }
        if !(first.is_ascii_alphabetic() || first == '_') {
            return err("invalid first character");
        }
        if !value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return err("contains a disallowed character");
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for SqlIdent {
    type Error = IdError;
    fn try_from(v: String) -> Result<Self, IdError> {
        Self::new(v)
    }
}
impl From<SqlIdent> for String {
    fn from(v: SqlIdent) -> String {
        v.0
    }
}
impl fmt::Display for SqlIdent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `name` or `schema.name`. Always a table or view; never a query.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Relation {
    pub schema: Option<SqlIdent>,
    pub name: SqlIdent,
}

impl TryFrom<String> for Relation {
    type Error = IdError;
    fn try_from(v: String) -> Result<Self, IdError> {
        match v.split_once('.') {
            None => Ok(Relation {
                schema: None,
                name: SqlIdent::new(v)?,
            }),
            // A second dot (database.schema.name) is rejected by SqlIdent.
            Some((s, n)) => Ok(Relation {
                schema: Some(SqlIdent::new(s)?),
                name: SqlIdent::new(n)?,
            }),
        }
    }
}
impl From<Relation> for String {
    fn from(r: Relation) -> String {
        match r.schema {
            Some(s) => format!("{s}.{}", r.name),
            None => r.name.0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnMapping {
    pub column: SqlIdent,
    #[serde(rename = "type")]
    pub ty: FieldType,
}

/// One capability served from one table or view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewMapping {
    pub capability: CapabilityId,
    pub version: String,
    /// Logical entity name exposed to callers (one view per entity).
    pub entity: FieldName,
    pub relation: Relation,
    /// Logical field -> physical column and declared type.
    pub columns: BTreeMap<FieldName, ColumnMapping>,
    pub key_fields: Vec<FieldName>,
    pub filters: Vec<FilterOp>,
    pub max_page_size: u32,
    pub required_scope: String,
}

impl ViewMapping {
    /// The published capability. Always a read with `risk: read`.
    pub fn capability_definition(&self) -> CapabilityDefinition {
        CapabilityDefinition {
            id: self.capability.clone(),
            version: self.version.clone(),
            kind: OperationKind::Read,
            entity: self.entity.clone(),
            key_fields: self.key_fields.clone(),
            fields: self
                .columns
                .iter()
                .map(|(f, c)| (f.clone(), c.ty))
                .collect(),
            filters: self.filters.clone(),
            max_page_size: self.max_page_size,
            required_scope: self.required_scope.clone(),
            risk: Risk::Read,
        }
    }
}

/// Everything a deployment registers for one SQL connector instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlCatalog {
    /// e.g. `sql.view`. The connector reference is `<connector_id>@<version>`.
    pub connector_id: String,
    pub version: String,
    /// Administrator-set label for the registered mapping. Bump it when the
    /// source schema or a mapping changes; open cursors then fail with
    /// `schema_changed` instead of paging across the change.
    pub schema_version: String,
    pub views: Vec<ViewMapping>,
}

impl SqlCatalog {
    pub fn from_json(json: &str) -> Result<Self, ConnectError> {
        let c: Self = serde_json::from_str(json).map_err(|_| {
            ConnectError::invalid_query("bad_catalog", "SQL catalog could not be parsed.")
        })?;
        c.validate()?;
        Ok(c)
    }

    pub fn connector_ref(&self) -> String {
        format!("{}@{}", self.connector_id, self.version)
    }

    /// Registration-time checks. A catalog that fails here is never served.
    pub fn validate(&self) -> Result<(), ConnectError> {
        let bad = |code: &str, msg: &str| Err(ConnectError::invalid_query(code, msg));
        if self.connector_id.is_empty() || self.version.is_empty() || self.schema_version.is_empty()
        {
            return bad(
                "bad_catalog",
                "connector_id, version and schema_version are required.",
            );
        }
        if self.connector_id.contains('@') || self.version.contains('@') {
            return bad(
                "bad_catalog",
                "connector_id and version must not contain `@`.",
            );
        }
        if self.views.is_empty() {
            return bad("empty_catalog", "A catalog needs at least one view.");
        }
        let mut entities = BTreeSet::new();
        for v in &self.views {
            if !entities.insert(&v.entity) {
                return bad("duplicate_entity", "Each entity maps to exactly one view.");
            }
            let mut physical = BTreeSet::new();
            if !v.columns.values().all(|c| physical.insert(&c.column)) {
                return bad(
                    "duplicate_column",
                    "Two fields map to the same physical column.",
                );
            }
        }
        self.manifest().validate_phase1()
    }

    /// The connector manifest derived from the registered views.
    pub fn manifest(&self) -> ConnectorManifest {
        ConnectorManifest {
            connector_id: self.connector_id.clone(),
            version: self.version.clone(),
            sdk_api: SDK_API_VERSION.into(),
            authentication: vec![AuthMode::ServiceAccount],
            capabilities: self
                .views
                .iter()
                .map(ViewMapping::capability_definition)
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_reject_anything_that_is_not_a_plain_name() {
        for ok in ["INVOICE_NO", "v_invoices", "_x", "a1"] {
            assert!(SqlIdent::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "1a", "a b", "a-b", "a.b", "a\"b", "a]b", "a;b", "a--", "a'b", "é", "a$b", "a#b",
        ] {
            assert!(SqlIdent::new(bad).is_err(), "{bad:?}");
        }
        assert!(SqlIdent::new("a".repeat(129)).is_err());
        assert!(SqlIdent::new("a".repeat(128)).is_ok());
    }

    #[test]
    fn relations_are_one_or_two_segments() {
        let r = Relation::try_from("finance.v_invoices".to_string()).unwrap();
        assert_eq!(String::from(r), "finance.v_invoices");
        assert!(Relation::try_from("v_invoices".to_string()).is_ok());
        for bad in ["a.b.c", ".a", "a.", "a b", "a;b.c", "(select 1)"] {
            assert!(Relation::try_from(bad.to_string()).is_err(), "{bad:?}");
        }
    }
}
