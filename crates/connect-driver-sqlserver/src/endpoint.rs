//! Registered SQL Server endpoint settings (`ConnectionConfig::endpoint`).
//!
//! This is administrator-registered configuration, never request input. It is
//! still validated tightly: the driver may reach exactly the host it names
//! and nothing else, and a plaintext connection is only possible to loopback.

use connect_adapter_sql::SqlError;
use connect_sdk::ConnectionConfig;
use serde::Deserialize;

const MAX_CA_PEM_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// TLS with certificate and host name verification. The default.
    #[default]
    Require,
    /// Plaintext. Accepted only when the host is loopback.
    Disable,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MsEndpoint {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub database: String,
    pub user: String,
    #[serde(default)]
    pub tls: TlsMode,
    /// PEM of one CA certificate to trust *in addition to* the operating
    /// system's store (public certificate only, never a key). Unlike the
    /// PostgreSQL driver this does not pin the server to that CA: the TDS
    /// client cannot leave the system's CAs out, so a public CA that issued a
    /// certificate for the same host name is accepted too. The host name is
    /// always checked.
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// Optional `QUERY_GOVERNOR_COST_LIMIT` for every statement. SQL Server
    /// cannot cancel a running statement from this client (see the crate
    /// docs), so this refuses statements whose *estimated* cost is too high
    /// before they start. Units are the optimizer's cost, roughly seconds on a
    /// reference machine. Unset means no limit from this driver.
    #[serde(default)]
    pub max_query_cost: Option<u32>,
}

fn default_port() -> u16 {
    1433
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

fn name_ok(s: &str, max: usize, extra: &[char]) -> bool {
    !s.is_empty()
        && s.len() <= max
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(&c))
}

impl MsEndpoint {
    pub fn from_config(config: &ConnectionConfig) -> Result<Self, SqlError> {
        let ep: MsEndpoint =
            serde_json::from_value(config.endpoint.clone()).map_err(|_| SqlError::Other)?;
        ep.validate()?;
        Ok(ep)
    }

    pub fn validate(&self) -> Result<(), SqlError> {
        // Letters, digits, dots, hyphens and colons (IPv6): no paths, so no
        // Unix sockets; no whitespace or quotes, so nothing to inject.
        let ok = name_ok(&self.host, 253, &['.', '-', ':'])
            && self.port != 0
            && self
                .max_query_cost
                .is_none_or(|c| (1..=1_000_000).contains(&c))
            && name_ok(&self.database, 128, &['_', '-', '.'])
            && name_ok(&self.user, 128, &['_', '-', '.'])
            && self
                .ca_pem
                .as_ref()
                .is_none_or(|p| !p.is_empty() && p.len() <= MAX_CA_PEM_BYTES);
        if !ok {
            return Err(SqlError::Other);
        }
        // Fail closed: never send a password in clear across a network.
        if let Some(pem) = &self.ca_pem {
            if pem.matches("-----BEGIN CERTIFICATE-----").count() != 1
                || pem.contains("PRIVATE KEY")
            {
                return Err(SqlError::Other);
            }
        }
        if self.tls == TlsMode::Disable && !is_loopback(&self.host) {
            return Err(SqlError::Other);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn parse(v: Value) -> Result<MsEndpoint, SqlError> {
        let ep: MsEndpoint = serde_json::from_value(v).map_err(|_| SqlError::Other)?;
        ep.validate()?;
        Ok(ep)
    }

    #[test]
    fn defaults_are_secure() {
        let ep =
            parse(json!({"host": "db.internal", "database": "erp", "user": "connect_ro"})).unwrap();
        assert_eq!(ep.port, 1433);
        assert_eq!(ep.tls, TlsMode::Require);
    }

    #[test]
    fn plaintext_is_loopback_only() {
        for host in ["localhost", "127.0.0.1", "::1"] {
            let v = json!({"host": host, "database": "d", "user": "u", "tls": "disable"});
            assert!(parse(v).is_ok(), "{host}");
        }
        for host in [
            "db.internal",
            "10.0.0.5",
            "127.0.0.1.evil.com",
            "localhost.evil.com",
        ] {
            let v = json!({"host": host, "database": "d", "user": "u", "tls": "disable"});
            assert!(parse(v).is_err(), "{host}");
        }
    }

    #[test]
    fn hostile_or_malformed_endpoints_are_rejected() {
        let base = || json!({"host": "db.internal", "database": "erp", "user": "u"});
        let mut cases: Vec<Value> = vec![];
        for (k, v) in [
            ("host", "/var/opt/mssql"),
            ("host", "db host"),
            ("host", "db;rm"),
            ("host", "-oProxy"),
            ("host", ""),
            ("database", "erp dbname=x"),
            ("database", "a'b"),
            ("user", "u password=x"),
            ("user", ""),
            ("user", "-c"),
        ] {
            let mut b = base();
            b[k] = json!(v);
            cases.push(b);
        }
        let mut b = base();
        b["port"] = json!(0);
        cases.push(b);
        let mut b = base();
        b["options"] = json!("-c search_path=evil");
        cases.push(b);
        let mut b = base();
        b["password"] = json!("inline-secret");
        cases.push(b);
        let mut b = base();
        b["ca_pem"] = json!("");
        cases.push(b);
        let mut b = base();
        b["ca_pem"] = json!("-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----");
        cases.push(b);
        for bad in [0, 1_000_001] {
            let mut b = base();
            b["max_query_cost"] = json!(bad);
            cases.push(b);
        }
        let mut b = base();
        b["tls"] = json!("prefer");
        cases.push(b);
        for c in cases {
            assert!(parse(c.clone()).is_err(), "accepted {c}");
        }
    }
}
