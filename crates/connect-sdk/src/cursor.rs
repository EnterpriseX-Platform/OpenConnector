//! Offset cursors bound to a query and a schema.
//!
//! Shared by first-party adapters so the binding rules live in one place.
//! A cursor is `<tag>.<offset>.<query binding>.<schema binding>`. The query
//! binding covers tenant, subject, capability and the query minus its cursor,
//! so a token cannot be replayed against a different request. A schema binding
//! mismatch reports `schema_changed` so callers restart instead of paging
//! across a shape change.
//!
//! The binding is a non-cryptographic hash that catches mistakes, not
//! attacks, and these cursors do not expire. Signing and expiry are the
//! runtime's job: it wraps every adapter cursor in a signed token and unwraps
//! it again, so callers never handle one of these directly. The wrapper is
//! signed, not encrypted, so keep record values and secrets out of a cursor.

use connect_contracts::{ConnectError, Cursor, ErrorCategory};

/// Stable 64-bit FNV-1a over length-delimited parts.
pub fn fnv(parts: &[&str]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for p in parts {
        for b in p.bytes().chain([0xff]) {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    h
}

/// `tag` identifies the adapter family and must not contain `.`.
pub fn encode_offset(tag: &str, offset: usize, query_fp: u64, schema_fp: u64) -> Cursor {
    debug_assert!(!tag.contains('.'));
    Cursor::new(format!("{tag}.{offset}.{query_fp:016x}.{schema_fp:016x}"))
}

pub fn decode_offset(
    tag: &str,
    c: &Cursor,
    query_fp: u64,
    schema_fp: u64,
) -> Result<usize, ConnectError> {
    let bad = || ConnectError::invalid_query("bad_cursor", "Cursor is invalid for this request.");
    let p: Vec<&str> = c.as_str().split('.').collect();
    let [t, off, q, s] = p[..] else {
        return Err(bad());
    };
    if t != tag {
        return Err(bad());
    }
    let q = u64::from_str_radix(q, 16).map_err(|_| bad())?;
    let s = u64::from_str_radix(s, 16).map_err(|_| bad())?;
    if s != schema_fp {
        return Err(ConnectError::new(
            ErrorCategory::SchemaChanged,
            "schema_changed",
            "The source schema changed; restart the query.",
        ));
    }
    if q != query_fp {
        return Err(bad());
    }
    off.parse().map_err(|_| bad())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_binding() {
        let c = encode_offset("t1", 40, 1, 2);
        assert_eq!(decode_offset("t1", &c, 1, 2).unwrap(), 40);
        assert_eq!(
            decode_offset("t1", &c, 9, 2).unwrap_err().code,
            "bad_cursor"
        );
        assert_eq!(
            decode_offset("t1", &c, 1, 9).unwrap_err().category,
            ErrorCategory::SchemaChanged
        );
        // A cursor minted by another adapter family is not accepted.
        assert_eq!(
            decode_offset("t2", &c, 1, 2).unwrap_err().code,
            "bad_cursor"
        );
        assert!(decode_offset("t1", &Cursor::new("garbage"), 1, 2).is_err());
        assert!(decode_offset("t1", &Cursor::new("t1.-1.0.0"), 1, 2).is_err());
    }

    #[test]
    fn fnv_separates_parts() {
        assert_ne!(fnv(&["ab", "c"]), fnv(&["a", "bc"]));
    }
}
