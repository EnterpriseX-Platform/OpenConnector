//! Optional SQL source for `connect-demo`, selected with `CONNECT_DEMO_SQL`.
//!
//! The variable names a JSON file:
//!
//! ```json
//! { "driver": "postgres" | "sqlserver" | "oracle",
//!   "connection_id": "sql-source",
//!   "catalog": { ...a SqlCatalog: the views and columns to expose... },
//!   "endpoint": { ...the driver's endpoint: host, port, user, tls... } }
//! ```
//!
//! The database password comes from `CONNECT_DEMO_SQL_PASSWORD`, never from
//! the file. The demo user is granted every field of the catalog's first
//! capability, so what it can read is decided by the catalog and, above all,
//! by what the database account may `SELECT`. Use a read-only account.

use connect_adapter_sql::{PoolConfig, SqlCatalog, SqlConnector, SqlDriver};
use connect_contracts::manifest::AuthMode;
use connect_contracts::*;
use connect_sdk::{ConnectionConfig, Connector};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DemoSql {
    driver: String,
    #[serde(default = "default_connection_id")]
    connection_id: String,
    catalog: serde_json::Value,
    endpoint: serde_json::Value,
}

fn default_connection_id() -> String {
    "sql-source".into()
}

/// Everything `main` needs to register the SQL source.
pub struct SqlSource {
    pub connector: Arc<dyn Connector>,
    pub config: ConnectionConfig,
    pub secret_ref: String,
    pub password: String,
    pub capability: CapabilityDefinition,
}

fn driver_for(name: &str) -> Result<Arc<dyn SqlDriver>, String> {
    match name {
        #[cfg(feature = "postgres")]
        "postgres" => Ok(Arc::new(connect_driver_postgres::PostgresDriver)),
        #[cfg(feature = "sqlserver")]
        "sqlserver" => Ok(Arc::new(connect_driver_sqlserver::SqlServerDriver)),
        #[cfg(feature = "oracle")]
        "oracle" => Ok(Arc::new(connect_driver_oracle::OracleDriver)),
        #[allow(unreachable_patterns)]
        "postgres" | "sqlserver" | "oracle" => Err(format!(
            "driver `{name}` is not compiled in; rebuild with `--features {name}`"
        )),
        _ => Err("`driver` must be postgres, sqlserver or oracle".into()),
    }
}

/// `reuse`: keep idle connections for the next request (the default; set
/// `CONNECT_DEMO_SQL_POOL=off` to log in on every request, e.g. to compare).
pub fn load(path: &str, password: String, reuse: bool) -> Result<SqlSource, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let demo: DemoSql = serde_json::from_str(&text)
        .map_err(|e| format!("{path} is not a valid demo config: {e}"))?;
    let driver = driver_for(&demo.driver)?;
    let catalog = SqlCatalog::from_json(&demo.catalog.to_string())
        .map_err(|e| format!("catalog rejected: {}", e.code))?;
    let connector =
        SqlConnector::new(catalog, driver).map_err(|e| format!("catalog rejected: {}", e.code))?;
    let connector = if reuse {
        connector
            .with_pool(PoolConfig::default())
            .map_err(|e| format!("cannot set up connection reuse: {}", e.code))?
    } else {
        connector
    };
    let capability = connector
        .manifest()
        .capabilities
        .first()
        .cloned()
        .ok_or("the catalog defines no capability")?;
    let secret_ref = "vault://demo/sql-source".to_string();
    let config = ConnectionConfig {
        connection_id: ConnectionId::new(demo.connection_id).map_err(|_| "bad connection_id")?,
        connector: connector.connector_ref(),
        endpoint: demo.endpoint,
        secret_ref: SecretRef::new(secret_ref.clone()).map_err(|_| "bad secret ref")?,
        auth_mode: AuthMode::ServiceAccount,
        revision: 1,
    };
    Ok(SqlSource {
        connector: Arc::new(connector),
        config,
        secret_ref,
        password,
        capability,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(name: &str, body: &str) -> String {
        let p =
            std::env::temp_dir().join(format!("connect-demo-{}-{name}.json", std::process::id()));
        std::fs::write(&p, body).unwrap();
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn a_missing_file_an_unknown_driver_and_unknown_keys_are_refused() {
        assert!(load("/no/such/file.json", "x".into(), true).is_err());
        let unknown = write(
            "unknown",
            r#"{"driver":"mysql","catalog":{},"endpoint":{}}"#,
        );
        assert!(load(&unknown, "x".into(), true)
            .err()
            .unwrap()
            .contains("must be"));
        let extra = write(
            "extra",
            r#"{"driver":"postgres","catalog":{},"endpoint":{},"password":"inline"}"#,
        );
        assert!(load(&extra, "x".into(), true).is_err());
        for p in [unknown, extra] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn a_driver_that_is_not_compiled_in_says_how_to_enable_it() {
        #[cfg(not(feature = "oracle"))]
        {
            let p = write(
                "oracle",
                r#"{"driver":"oracle","catalog":{},"endpoint":{}}"#,
            );
            let e = load(&p, "x".into(), true).err().unwrap();
            assert!(e.contains("--features oracle"), "{e}");
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn an_invalid_catalog_is_rejected_before_anything_connects() {
        #[cfg(feature = "postgres")]
        {
            let p = write(
                "badcat",
                r#"{"driver":"postgres","catalog":{},"endpoint":{}}"#,
            );
            assert!(load(&p, "x".into(), true)
                .err()
                .unwrap()
                .contains("catalog rejected"));
            let _ = std::fs::remove_file(p);
        }
    }
}
