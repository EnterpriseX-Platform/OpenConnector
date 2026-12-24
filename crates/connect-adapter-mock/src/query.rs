//! Query engine over fixtures: typed comparison, filter evaluation, sorting
//! and cursors. Semantics are documented because adapters must define them
//! (spec §6: "Define null and collation behavior").
//!
//! * **Collation:** strings compare by byte order (binary, case-sensitive).
//! * **Decimals:** compared numerically, so `42000` equals `42000.00`.
//! * **Null:** never matches `eq`, `in` or `range`; sorts lowest (first in
//!   ascending, last in descending).

use crate::fixtures::Record;
use connect_contracts::*;
use std::cmp::Ordering;
use std::collections::BTreeMap;

type Types = BTreeMap<FieldName, FieldType>;

fn split_decimal(s: &str) -> (bool, &str, &str) {
    let (neg, body) = match s.strip_prefix('-') {
        Some(b) => (true, b),
        None => (false, s),
    };
    let (int, frac) = body.split_once('.').unwrap_or((body, ""));
    let int = int.trim_start_matches('0');
    let frac = frac.trim_end_matches('0');
    let zero = int.is_empty() && frac.is_empty();
    (neg && !zero, int, frac)
}

pub fn cmp_decimal(a: &str, b: &str) -> Ordering {
    let (an, ai, af) = split_decimal(a);
    let (bn, bi, bf) = split_decimal(b);
    match (an, bn) {
        (true, false) => return Ordering::Less,
        (false, true) => return Ordering::Greater,
        _ => {}
    }
    let mag = ai
        .len()
        .cmp(&bi.len())
        .then_with(|| ai.cmp(bi))
        .then_with(|| af.cmp(bf));
    if an {
        mag.reverse()
    } else {
        mag
    }
}

/// Order two present values of a field type. Types were validated upstream.
pub fn cmp_values(t: FieldType, a: &Scalar, b: &Scalar) -> Ordering {
    match (t, a, b) {
        (FieldType::Decimal, Scalar::String(x), Scalar::String(y)) => cmp_decimal(x, y),
        (_, Scalar::String(x), Scalar::String(y)) => x.cmp(y),
        (_, Scalar::Integer(x), Scalar::Integer(y)) => x.cmp(y),
        (_, Scalar::Bool(x), Scalar::Bool(y)) => x.cmp(y),
        _ => Ordering::Equal,
    }
}

fn get<'a>(r: &'a Record, f: &FieldName) -> Option<&'a Scalar> {
    r.get(f).and_then(Option::as_ref)
}

pub fn matches(f: &Filter, r: &Record, types: &Types) -> bool {
    let ty = |field: &FieldName| types[field];
    match f {
        Filter::Eq { field, value } => {
            get(r, field).is_some_and(|v| cmp_values(ty(field), v, value) == Ordering::Equal)
        }
        Filter::In { field, values } => get(r, field).is_some_and(|v| {
            values
                .iter()
                .any(|c| cmp_values(ty(field), v, c) == Ordering::Equal)
        }),
        Filter::Range {
            field,
            gt,
            gte,
            lt,
            lte,
        } => get(r, field).is_some_and(|v| {
            let t = ty(field);
            gt.as_ref()
                .is_none_or(|b| cmp_values(t, v, b) == Ordering::Greater)
                && gte
                    .as_ref()
                    .is_none_or(|b| cmp_values(t, v, b) != Ordering::Less)
                && lt
                    .as_ref()
                    .is_none_or(|b| cmp_values(t, v, b) == Ordering::Less)
                && lte
                    .as_ref()
                    .is_none_or(|b| cmp_values(t, v, b) != Ordering::Greater)
        }),
        Filter::And { filters } => filters.iter().all(|x| matches(x, r, types)),
        Filter::Or { filters } => filters.iter().any(|x| matches(x, r, types)),
    }
}

pub fn compare_records(a: &Record, b: &Record, sort: &[Sort], types: &Types) -> Ordering {
    for s in sort {
        let ord = match (get(a, &s.field), get(b, &s.field)) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            (Some(x), Some(y)) => cmp_values(types[&s.field], x, y),
        };
        let ord = if s.direction == Direction::Desc {
            ord.reverse()
        } else {
            ord
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

// ---- cursors ---------------------------------------------------------------

pub use connect_sdk::cursor::fnv;

const CURSOR_TAG: &str = "mock1";

/// Cursor: `mock1.<offset>.<query binding>.<schema binding>`; see
/// [`connect_sdk::cursor`] for the binding rules.
pub fn encode_cursor(offset: usize, query_fp: u64, schema_fp: u64) -> Cursor {
    connect_sdk::cursor::encode_offset(CURSOR_TAG, offset, query_fp, schema_fp)
}

pub fn decode_cursor(c: &Cursor, query_fp: u64, schema_fp: u64) -> Result<usize, ConnectError> {
    connect_sdk::cursor::decode_offset(CURSOR_TAG, c, query_fp, schema_fp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals_compare_numerically() {
        use Ordering::*;
        for (a, b, o) in [
            ("42000", "42000.00", Equal),
            ("9", "10", Less),
            ("-1", "1", Less),
            ("-2", "-10", Greater),
            ("0.5", "0.25", Greater),
            ("-0", "0.00", Equal),
            ("007.10", "7.1", Equal),
            ("1.05", "1.5", Less),
        ] {
            assert_eq!(cmp_decimal(a, b), o, "{a} vs {b}");
            assert_eq!(cmp_decimal(b, a), o.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn cursor_binding() {
        let c = encode_cursor(40, 1, 2);
        assert_eq!(decode_cursor(&c, 1, 2).unwrap(), 40);
        assert_eq!(decode_cursor(&c, 9, 2).unwrap_err().code, "bad_cursor");
        assert_eq!(
            decode_cursor(&c, 1, 9).unwrap_err().category,
            ErrorCategory::SchemaChanged
        );
        assert!(decode_cursor(&Cursor::new("garbage"), 1, 2).is_err());
    }
}
