//! The kit's own reading of the contract: value order and filter matching.

use connect_contracts::*;
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// Compare two decimal strings numerically (`"9.5" < "10"`, `"1.50" == "1.5"`).
pub fn cmp_decimal(a: &str, b: &str) -> Ordering {
    fn parts(s: &str) -> (bool, &str, &str) {
        let (neg, body) = match s.strip_prefix('-') {
            Some(b) => (true, b),
            None => (false, s),
        };
        let (int, frac) = body.split_once('.').unwrap_or((body, ""));
        (neg, int.trim_start_matches('0'), frac.trim_end_matches('0'))
    }
    let (an, ai, af) = parts(a);
    let (bn, bi, bf) = parts(b);
    let zero = |i: &str, f: &str| i.is_empty() && f.is_empty();
    let (an, bn) = (an && !zero(ai, af), bn && !zero(bi, bf));
    let magnitude = ai
        .len()
        .cmp(&bi.len())
        .then_with(|| ai.cmp(bi))
        .then_with(|| af.cmp(bf));
    match (an, bn) {
        (false, true) => Ordering::Greater,
        (true, false) => Ordering::Less,
        (false, false) => magnitude,
        (true, true) => magnitude.reverse(),
    }
}

/// Split `...THH:MM:SS(.f)Z` so that fractions of different lengths compare
/// numerically.
fn cmp_timestamp(a: &str, b: &str) -> Ordering {
    let split = |s: &str| {
        let s = s.trim_end_matches('Z');
        let (main, frac) = s.split_once('.').unwrap_or((s, ""));
        (main.to_string(), frac.trim_end_matches('0').to_string())
    };
    let (am, af) = split(a);
    let (bm, bf) = split(b);
    am.cmp(&bm).then_with(|| {
        let w = af.len().max(bf.len());
        format!("{af:0<w$}").cmp(&format!("{bf:0<w$}"))
    })
}

/// Order of two non-null values of one field, or `None` for text, whose order
/// is the source's collation.
pub fn cmp_scalar(ty: FieldType, a: &Scalar, b: &Scalar) -> Option<Ordering> {
    match (ty, a, b) {
        (FieldType::Integer, Scalar::Integer(x), Scalar::Integer(y)) => Some(x.cmp(y)),
        (FieldType::Boolean, Scalar::Bool(x), Scalar::Bool(y)) => Some(x.cmp(y)),
        (FieldType::Decimal, Scalar::String(x), Scalar::String(y)) => Some(cmp_decimal(x, y)),
        (FieldType::Date, Scalar::String(x), Scalar::String(y)) => Some(x.cmp(y)),
        (FieldType::Timestamp, Scalar::String(x), Scalar::String(y)) => Some(cmp_timestamp(x, y)),
        _ => None,
    }
}

/// Is this type ordered by the contract (not by collation)?
pub fn orderable(ty: FieldType) -> bool {
    !matches!(ty, FieldType::String)
}

/// Equality as the contract means it: decimals and timestamps numerically.
pub fn same(ty: FieldType, a: &Scalar, b: &Scalar) -> bool {
    match cmp_scalar(ty, a, b) {
        Some(o) => o == Ordering::Equal,
        None => a == b,
    }
}

/// Does `row` match `filter`? Nulls and unavailable cells match nothing.
pub fn matches(
    fields: &BTreeMap<FieldName, FieldType>,
    row: &BTreeMap<FieldName, Cell>,
    filter: &Filter,
) -> bool {
    let value = |f: &FieldName| match row.get(f) {
        Some(Cell::Value(v)) => Some(v),
        _ => None,
    };
    match filter {
        Filter::Eq { field, value: want } => {
            value(field).is_some_and(|v| same(fields[field], v, want))
        }
        Filter::In { field, values } => {
            value(field).is_some_and(|v| values.iter().any(|w| same(fields[field], v, w)))
        }
        Filter::Range {
            field,
            gt,
            gte,
            lt,
            lte,
        } => {
            let ty = fields[field];
            let Some(v) = value(field) else {
                return false;
            };
            let c = |bound: &Scalar| cmp_scalar(ty, v, bound);
            gt.as_ref().is_none_or(|b| c(b) == Some(Ordering::Greater))
                && gte.as_ref().is_none_or(|b| c(b).is_some_and(|o| o.is_ge()))
                && lt.as_ref().is_none_or(|b| c(b) == Some(Ordering::Less))
                && lte.as_ref().is_none_or(|b| c(b).is_some_and(|o| o.is_le()))
        }
        Filter::And { filters } => filters.iter().all(|f| matches(fields, row, f)),
        Filter::Or { filters } => filters.iter().any(|f| matches(fields, row, f)),
    }
}

/// A valid value of this type that is very unlikely to be in any data set.
pub fn absent(ty: FieldType) -> Option<Scalar> {
    Some(match ty {
        FieldType::String => Scalar::String("zz-conformance-absent-value".into()),
        FieldType::Integer => Scalar::Integer(-987_654_321),
        FieldType::Decimal => Scalar::String("-987654321.123".into()),
        FieldType::Date => Scalar::String("1901-02-03".into()),
        FieldType::Timestamp => Scalar::String("1901-02-03T04:05:06Z".into()),
        FieldType::Boolean => return None,
    })
}

/// A value of the wrong type for this field, for malformed-input checks.
pub fn wrong_type(ty: FieldType) -> Scalar {
    match ty {
        FieldType::String => Scalar::Integer(1),
        FieldType::Integer | FieldType::Boolean => Scalar::String("not-a-number".into()),
        FieldType::Decimal | FieldType::Date | FieldType::Timestamp => {
            Scalar::String("not-a-value".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn decimals_compare_numerically() {
        use Ordering::*;
        for (a, b, o) in [
            ("9.5", "10", Less),
            ("1.50", "1.5", Equal),
            ("-2", "-10", Greater),
            ("-0.00", "0", Equal),
            ("0.001", "0.01", Less),
            ("42000.00", "42000", Equal),
            ("-1", "1", Less),
            ("007", "7", Equal),
        ] {
            assert_eq!(cmp_decimal(a, b), o, "{a} vs {b}");
            assert_eq!(cmp_decimal(b, a), o.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn timestamps_compare_across_fraction_lengths() {
        assert_eq!(
            cmp_timestamp("2026-01-01T00:00:00.5Z", "2026-01-01T00:00:00.50Z"),
            Ordering::Equal
        );
        assert_eq!(
            cmp_timestamp("2026-01-01T00:00:00Z", "2026-01-01T00:00:00.001Z"),
            Ordering::Less
        );
    }

    #[test]
    fn filters_follow_the_null_and_numeric_rules() {
        let f = |s: &str| FieldName::new(s).unwrap();
        let fields: BTreeMap<_, _> = [
            (f("amount"), FieldType::Decimal),
            (f("who"), FieldType::String),
        ]
        .into();
        let row = |amount: Cell| -> BTreeMap<FieldName, Cell> {
            [(f("amount"), amount), (f("who"), Cell::Value("a".into()))].into()
        };
        let parse = |v: serde_json::Value| serde_json::from_value::<Filter>(v).unwrap();
        let eq = parse(json!({"field":"amount","op":"eq","value":"42000"}));
        let range = parse(json!({"field":"amount","op":"range","gte":"9000","lt":"42000"}));
        assert!(matches(&fields, &row(Cell::Value("42000.00".into())), &eq));
        assert!(matches(&fields, &row(Cell::Value("9500".into())), &range));
        assert!(!matches(&fields, &row(Cell::Value("42000".into())), &range));
        for cell in [Cell::Null, Cell::Unavailable] {
            assert!(!matches(&fields, &row(cell.clone()), &eq));
            assert!(!matches(&fields, &row(cell), &range));
        }
        let or = parse(json!({"op":"or","filters":[
            {"field":"who","op":"eq","value":"b"},
            {"field":"who","op":"in","values":["a","c"]}]}));
        assert!(matches(&fields, &row(Cell::Null), &or));
    }
}
