//! Signed, expiring pagination tokens.
//!
//! Adapters mint their own cursors, but those never reach a caller. The
//! runtime wraps each one in a token that carries an expiry and an
//! HMAC-SHA256 over the caller's identity and request, and unwraps it before
//! the adapter sees it. A caller therefore cannot forge a position, move a
//! token to another tenant, subject, connection or query, or keep it alive
//! past its lifetime.
//!
//! Token: `c1.<key id>.<expiry, unix seconds>.<mac, hex>.<adapter cursor>`.
//!
//! Tokens are signed, not encrypted: the adapter cursor is readable, so
//! adapters must not put record values or secrets in one. A token can be used
//! more than once until it expires (retrying a page is legitimate), and every
//! use is authorized again from scratch.

use connect_contracts::{ConnectError, Cursor, ErrorCategory, Query, ReadRequest};
use connect_policy::Principal;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

const VERSION: &str = "c1";
/// Shortest accepted key: the HMAC-SHA256 output size.
pub const MIN_KEY_BYTES: usize = 32;
/// Default token lifetime. Each page returns a fresh token, so this bounds
/// the pause between two pages, not the length of a whole listing.
pub const DEFAULT_CURSOR_TTL_SECS: u64 = 15 * 60;

struct Key {
    id: String,
    mac: Hmac<Sha256>,
}

/// Signs and verifies pagination tokens. Every runtime instance that serves
/// the same callers needs the same keys.
pub struct CursorSigner {
    /// Signs new tokens; also verifies.
    current: Key,
    /// Verify only, so tokens survive a key rotation.
    previous: Vec<Key>,
    ttl_secs: u64,
}

impl std::fmt::Debug for CursorSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CursorSigner({}, ttl {}s, [redacted])",
            self.current.id, self.ttl_secs
        )
    }
}

fn misconfigured(what: &str) -> ConnectError {
    ConnectError::new(ErrorCategory::Internal, "runtime_misconfigured", what)
}

fn bad_cursor() -> ConnectError {
    ConnectError::invalid_query("bad_cursor", "Cursor is invalid for this request.")
}

impl Key {
    fn new(id: &str, key: &[u8]) -> Result<Self, ConnectError> {
        let id_ok = (1..=32).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !id_ok {
            return Err(misconfigured(
                "A cursor key id must be 1 to 32 letters, digits, `-` or `_`.",
            ));
        }
        if key.len() < MIN_KEY_BYTES {
            return Err(misconfigured("A cursor key must be at least 32 bytes."));
        }
        Ok(Self {
            id: id.into(),
            mac: Hmac::new_from_slice(key).map_err(|_| misconfigured("Invalid cursor key."))?,
        })
    }

    /// Length-prefixed fields, so no two different inputs share an encoding.
    fn mac(
        &self,
        expires_at: u64,
        p: &Principal,
        req: &ReadRequest,
        inner: &str,
    ) -> Result<Hmac<Sha256>, ConnectError> {
        let unpaged = Query {
            cursor: None,
            ..req.query.clone()
        };
        let query = serde_json::to_vec(&unpaged).map_err(|_| ConnectError::internal())?;
        let mut mac = self.mac.clone();
        for part in [
            VERSION.as_bytes(),
            self.id.as_bytes(),
            &expires_at.to_be_bytes(),
            p.tenant.as_str().as_bytes(),
            p.subject.as_str().as_bytes(),
            req.connection_id.as_str().as_bytes(),
            req.capability.as_str().as_bytes(),
            req.capability_version.as_bytes(),
            req.entity.as_str().as_bytes(),
            &query,
            inner.as_bytes(),
        ] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        Ok(mac)
    }
}

impl CursorSigner {
    /// `key` must be at least 32 random bytes, kept with your other secrets.
    pub fn new(key_id: &str, key: &[u8]) -> Result<Self, ConnectError> {
        Ok(Self {
            current: Key::new(key_id, key)?,
            previous: Vec::new(),
            ttl_secs: DEFAULT_CURSOR_TTL_SECS,
        })
    }

    /// A random key that lives only in this process. Tokens stop working on
    /// restart and are not accepted by other instances, so this is for tests,
    /// demos and single-instance use.
    pub fn ephemeral() -> Result<Self, ConnectError> {
        let mut key = [0u8; MIN_KEY_BYTES];
        getrandom::fill(&mut key).map_err(|_| misconfigured("No system randomness."))?;
        Self::new("ephemeral", &key)
    }

    /// Also accept tokens signed with a retired key. To rotate across several
    /// instances, first add the new key here everywhere, then make it current.
    pub fn accept_previous(mut self, key_id: &str, key: &[u8]) -> Result<Self, ConnectError> {
        if self.key(key_id).is_some() {
            return Err(misconfigured("Duplicate cursor key id."));
        }
        self.previous.push(Key::new(key_id, key)?);
        Ok(self)
    }

    pub fn ttl_secs(mut self, ttl: u64) -> Result<Self, ConnectError> {
        if ttl == 0 {
            return Err(misconfigured("The cursor lifetime must be positive."));
        }
        self.ttl_secs = ttl;
        Ok(self)
    }

    fn key(&self, id: &str) -> Option<&Key> {
        std::iter::once(&self.current)
            .chain(&self.previous)
            .find(|k| k.id == id)
    }

    /// Wrap an adapter cursor for the caller.
    pub(crate) fn seal(
        &self,
        p: &Principal,
        req: &ReadRequest,
        inner: &Cursor,
        now: u64,
    ) -> Result<Cursor, ConnectError> {
        let expires_at = now.saturating_add(self.ttl_secs);
        let key = &self.current;
        let tag = key.mac(expires_at, p, req, inner.as_str())?.finalize();
        let hex: String = tag
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(Cursor::new(format!(
            "{VERSION}.{}.{expires_at}.{hex}.{}",
            key.id,
            inner.as_str()
        )))
    }

    /// Verify a caller's token and return the adapter cursor inside it.
    /// Expiry is reported only for a genuine token.
    pub(crate) fn open(
        &self,
        p: &Principal,
        req: &ReadRequest,
        token: &Cursor,
        now: u64,
    ) -> Result<Cursor, ConnectError> {
        let parts: Vec<&str> = token.as_str().splitn(5, '.').collect();
        let [VERSION, key_id, expiry, tag, inner] = parts[..] else {
            return Err(bad_cursor());
        };
        let key = self.key(key_id).ok_or_else(bad_cursor)?;
        let expires_at: u64 = expiry.parse().map_err(|_| bad_cursor())?;
        let tag = unhex(tag).ok_or_else(bad_cursor)?;
        // Constant-time comparison.
        key.mac(expires_at, p, req, inner)?
            .verify_slice(&tag)
            .map_err(|_| bad_cursor())?;
        if now >= expires_at {
            return Err(ConnectError::new(
                ErrorCategory::Conflict,
                "cursor_expired",
                "The cursor has expired; restart the query.",
            ));
        }
        Ok(Cursor::new(inner))
    }
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        *o = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use connect_contracts::{SubjectId, TenantId};
    use serde_json::json;

    const NOW: u64 = 1_000_000;
    const K1: [u8; 32] = [1; 32];
    const K2: [u8; 32] = [2; 32];

    fn who(tenant: &str, subject: &str) -> Principal {
        Principal {
            tenant: TenantId::new(tenant).unwrap(),
            subject: SubjectId::new(subject).unwrap(),
            scopes: Default::default(),
        }
    }
    fn body() -> serde_json::Value {
        json!({
            "connection_id": "erp", "capability": "invoices.read",
            "capability_version": "1", "entity": "Invoice",
            "query": {"select": ["invoice_id"], "limit": 5}
        })
    }
    fn req(v: serde_json::Value) -> ReadRequest {
        serde_json::from_value(v).unwrap()
    }
    fn inner() -> Cursor {
        Cursor::new("sql1.5.aa.bb")
    }

    #[test]
    fn round_trip_keeps_an_inner_cursor_that_contains_dots() {
        let s = CursorSigner::new("k1", &K1).unwrap();
        let (p, r) = (who("t1", "u1"), req(body()));
        let t = s.seal(&p, &r, &inner(), NOW).unwrap();
        assert_eq!(s.open(&p, &r, &t, NOW).unwrap(), inner());
        // The next request carries the token itself; that must not matter.
        let mut next = r.clone();
        next.query.cursor = Some(t.clone());
        assert_eq!(s.open(&p, &next, &t, NOW).unwrap(), inner());
    }

    #[test]
    fn changing_any_character_is_refused() {
        let s = CursorSigner::new("k1", &K1).unwrap();
        let (p, r) = (who("t1", "u1"), req(body()));
        let t = s.seal(&p, &r, &inner(), NOW).unwrap();
        for i in 0..t.as_str().len() {
            let mut b = t.as_str().as_bytes().to_vec();
            b[i] = if b[i] == b'7' { b'8' } else { b'7' };
            let forged = Cursor::new(String::from_utf8(b).unwrap());
            let e = s.open(&p, &r, &forged, NOW).unwrap_err();
            assert_eq!(e.code, "bad_cursor", "position {i}");
        }
        for junk in ["", "c1", "c1....", "sql1.5.aa.bb", "c1.k1.x.y.z", "é.é.é.é"] {
            let e = s.open(&p, &r, &Cursor::new(junk), NOW).unwrap_err();
            assert_eq!(e.code, "bad_cursor", "{junk}");
        }
    }

    #[test]
    fn bound_to_identity_and_every_part_of_the_request() {
        let s = CursorSigner::new("k1", &K1).unwrap();
        let (p, r) = (who("t1", "u1"), req(body()));
        let t = s.seal(&p, &r, &inner(), NOW).unwrap();
        for other in [who("t2", "u1"), who("t1", "u2"), who("t1u", "1")] {
            assert!(s.open(&other, &r, &t, NOW).is_err());
        }
        for (key, value) in [
            ("connection_id", json!("crm")),
            ("capability", json!("orders.read")),
            ("capability_version", json!("2")),
            ("entity", json!("Order")),
            ("query", json!({"select": ["amount"], "limit": 5})),
            ("query", json!({"select": ["invoice_id"], "limit": 6})),
        ] {
            let mut b = body();
            b[key] = value;
            let e = s.open(&p, &req(b), &t, NOW).unwrap_err();
            assert_eq!(e.code, "bad_cursor", "{key}");
        }
    }

    #[test]
    fn expires_exactly_at_its_lifetime() {
        let s = CursorSigner::new("k1", &K1).unwrap().ttl_secs(60).unwrap();
        let (p, r) = (who("t1", "u1"), req(body()));
        let t = s.seal(&p, &r, &inner(), NOW).unwrap();
        assert!(s.open(&p, &r, &t, NOW + 59).is_ok());
        let e = s.open(&p, &r, &t, NOW + 60).unwrap_err();
        assert_eq!(
            (e.category, e.code.as_str()),
            (ErrorCategory::Conflict, "cursor_expired")
        );
        // A forged expiry does not extend it.
        let longer = t
            .as_str()
            .replace(&(NOW + 60).to_string(), &(NOW + 9999).to_string());
        let e = s.open(&p, &r, &Cursor::new(longer), NOW + 60).unwrap_err();
        assert_eq!(e.code, "bad_cursor");
    }

    #[test]
    fn rotation_accepts_the_retired_key_until_it_is_dropped() {
        let (p, r) = (who("t1", "u1"), req(body()));
        let old = CursorSigner::new("k1", &K1).unwrap();
        let t = old.seal(&p, &r, &inner(), NOW).unwrap();
        let both = CursorSigner::new("k2", &K2)
            .unwrap()
            .accept_previous("k1", &K1)
            .unwrap();
        assert!(both.open(&p, &r, &t, NOW).is_ok());
        let new_token = both.seal(&p, &r, &inner(), NOW).unwrap();
        assert!(new_token.as_str().starts_with("c1.k2."));
        let only_new = CursorSigner::new("k2", &K2).unwrap();
        assert!(only_new.open(&p, &r, &t, NOW).is_err());
        // Same id, different key: refused.
        let imposter = CursorSigner::new("k1", &K2).unwrap();
        assert!(imposter.open(&p, &r, &t, NOW).is_err());
    }

    #[test]
    fn weak_configuration_is_refused_and_keys_never_print() {
        assert!(CursorSigner::new("k1", &[1; 31]).is_err());
        assert!(CursorSigner::new("a.b", &K1).is_err());
        assert!(CursorSigner::new("", &K1).is_err());
        let s = CursorSigner::new("k1", &K1).unwrap();
        assert!(s.ttl_secs(0).is_err());
        let s = CursorSigner::new("k1", &K1).unwrap();
        assert!(s.accept_previous("k1", &K2).is_err());
        let s = CursorSigner::new("k1", &K1).unwrap();
        assert_eq!(format!("{s:?}"), "CursorSigner(k1, ttl 900s, [redacted])");
        // Two processes do not share an ephemeral key.
        let (p, r) = (who("t1", "u1"), req(body()));
        let t = CursorSigner::ephemeral()
            .unwrap()
            .seal(&p, &r, &inner(), NOW)
            .unwrap();
        let other = CursorSigner::ephemeral().unwrap();
        assert!(other.open(&p, &r, &t, NOW).is_err());
    }
}
