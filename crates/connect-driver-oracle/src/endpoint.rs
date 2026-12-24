//! Registered Oracle endpoint settings (`ConnectionConfig::endpoint`).
//!
//! This is administrator-registered configuration, never request input. It is
//! still validated tightly: the connect descriptor is assembled from these
//! fields, so none of them may contain a character that is meaningful in a
//! descriptor, and a plaintext connection is only possible to loopback.

use connect_adapter_sql::SqlError;
use connect_sdk::ConnectionConfig;
use serde::Deserialize;

const MAX_CA_PEM_BYTES: usize = 64 * 1024;
const MAX_CA_CERTS: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// TLS (`tcps`) with certificate and host name verification. The default.
    #[default]
    Require,
    /// Plaintext. Accepted only when the host is loopback.
    Disable,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OraEndpoint {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// The database service name (for a pluggable database, its service).
    pub service_name: String,
    pub user: String,
    #[serde(default)]
    pub tls: TlsMode,
    /// PEM of CA certificates to trust *in addition to* the built-in public
    /// roots (public certificates only, never a key). The Oracle client always
    /// trusts the public roots and cannot be told otherwise.
    #[serde(default)]
    pub ca_pem: Option<String>,
}

fn default_port() -> u16 {
    1521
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

impl OraEndpoint {
    pub fn from_config(config: &ConnectionConfig) -> Result<Self, SqlError> {
        let ep: OraEndpoint =
            serde_json::from_value(config.endpoint.clone()).map_err(|_| SqlError::Other)?;
        ep.validate()?;
        Ok(ep)
    }

    pub fn validate(&self) -> Result<(), SqlError> {
        // Letters, digits, dots, hyphens and colons (IPv6): no parentheses,
        // equals signs, quotes or whitespace, so nothing can alter the
        // descriptor or reach a path.
        let ok = name_ok(&self.host, 253, &['.', '-', ':'])
            && self.port != 0
            && name_ok(&self.service_name, 128, &['_', '-', '.'])
            // No `[`: the client reads `user[proxy]` as a proxy login.
            && name_ok(&self.user, 128, &['_', '-', '.', '$', '#'])
            && self
                .ca_pem
                .as_ref()
                .is_none_or(|p| !p.is_empty() && p.len() <= MAX_CA_PEM_BYTES);
        if !ok {
            return Err(SqlError::Other);
        }
        if let Some(pem) = &self.ca_pem {
            let certs = pem.matches("-----BEGIN CERTIFICATE-----").count();
            if certs == 0 || certs > MAX_CA_CERTS || pem.contains("PRIVATE KEY") {
                return Err(SqlError::Other);
            }
        }
        // Fail closed: never send a password in clear across a network.
        if self.tls == TlsMode::Disable && !is_loopback(&self.host) {
            return Err(SqlError::Other);
        }
        Ok(())
    }

    /// The connect descriptor. Every interpolated field was validated above.
    pub fn descriptor(&self) -> String {
        let proto = match self.tls {
            TlsMode::Require => "tcps",
            TlsMode::Disable => "tcp",
        };
        let security = match self.tls {
            TlsMode::Require => "(SECURITY=(SSL_SERVER_DN_MATCH=ON))",
            TlsMode::Disable => "",
        };
        format!(
            "(DESCRIPTION=(ADDRESS=(PROTOCOL={proto})(HOST={})(PORT={}))\
             (CONNECT_DATA=(SERVICE_NAME={})){security})",
            self.host, self.port, self.service_name
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn parse(v: Value) -> Result<OraEndpoint, SqlError> {
        let ep: OraEndpoint = serde_json::from_value(v).map_err(|_| SqlError::Other)?;
        ep.validate()?;
        Ok(ep)
    }

    fn base() -> Value {
        json!({"host": "db.internal", "service_name": "FREEPDB1", "user": "CONNECT_RO"})
    }

    #[test]
    fn defaults_are_secure() {
        let ep = parse(base()).unwrap();
        assert_eq!(ep.port, 1521);
        assert_eq!(ep.tls, TlsMode::Require);
        assert_eq!(
            ep.descriptor(),
            "(DESCRIPTION=(ADDRESS=(PROTOCOL=tcps)(HOST=db.internal)(PORT=1521))\
             (CONNECT_DATA=(SERVICE_NAME=FREEPDB1))(SECURITY=(SSL_SERVER_DN_MATCH=ON)))"
        );
    }

    #[test]
    fn plaintext_is_loopback_only() {
        for host in ["localhost", "127.0.0.1", "::1"] {
            let mut v = base();
            v["host"] = json!(host);
            v["tls"] = json!("disable");
            let ep = parse(v).unwrap();
            assert!(ep.descriptor().contains("PROTOCOL=tcp)"), "{host}");
            assert!(!ep.descriptor().contains("SECURITY"), "{host}");
        }
        for host in [
            "db.internal",
            "10.0.0.5",
            "127.0.0.1.evil.com",
            "localhost.evil.com",
        ] {
            let mut v = base();
            v["host"] = json!(host);
            v["tls"] = json!("disable");
            assert!(parse(v).is_err(), "{host}");
        }
    }

    #[test]
    fn nothing_can_alter_the_descriptor() {
        let mut cases: Vec<Value> = vec![];
        for (k, v) in [
            ("host", "db)(PORT=1"),
            ("host", "db host"),
            ("host", "db;rm"),
            ("host", "-oProxy"),
            ("host", ""),
            ("host", "a=b"),
            ("service_name", "X)(SECURITY=(SSL_SERVER_DN_MATCH=OFF"),
            ("service_name", "X Y"),
            ("service_name", ""),
            ("user", "u[proxy]"),
            ("user", "u/p"),
            ("user", "u@db"),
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
        for extra in [
            ("password", json!("inline-secret")),
            ("connect_string", json!("(DESCRIPTION=...)")),
            ("wallet_location", json!("/etc")),
            ("tls", json!("prefer")),
            ("ca_pem", json!("")),
            ("ca_pem", json!("no certificate here")),
            (
                "ca_pem",
                json!("-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----"),
            ),
            (
                "ca_pem",
                json!(format!(
                    "{}-----BEGIN PRIVATE KEY-----\nx\n",
                    "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"
                )),
            ),
            (
                "ca_pem",
                json!("-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n".repeat(9)),
            ),
        ] {
            let mut b = base();
            b[extra.0] = extra.1;
            cases.push(b);
        }
        for c in cases {
            assert!(parse(c.clone()).is_err(), "accepted {c}");
        }
    }

    #[test]
    fn ordinary_oracle_names_are_accepted() {
        for (svc, user) in [
            ("orcl.example.com", "SCOTT"),
            ("FREEPDB1", "connect_ro"),
            ("sales-eu_1", "APP$RO"),
        ] {
            let mut b = base();
            b["service_name"] = json!(svc);
            b["user"] = json!(user);
            assert!(parse(b).is_ok(), "{svc} {user}");
        }
    }
}
