//! Scalar values, decimals-as-strings, UTC timestamps, and the
//! null / unknown / unavailable cell states (spec §6).

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

/// A scalar usable in a filter or a returned cell. No floats: money and other
/// exact numbers travel as decimal *strings*.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Scalar {
    Bool(bool),
    Integer(i64),
    String(String),
}

impl From<&str> for Scalar {
    fn from(s: &str) -> Self {
        Scalar::String(s.into())
    }
}

/// Field value types a connector may declare.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
    String,
    Integer,
    Boolean,
    /// Exact decimal, carried as a string such as `"42000.00"`.
    Decimal,
    /// `YYYY-MM-DD`.
    Date,
    /// RFC 3339 UTC, e.g. `2026-12-21T02:00:00Z`.
    Timestamp,
}

impl FieldType {
    /// Does `s` conform to this type's string format? Non-string types return
    /// `true` here because they are checked by [`FieldType::accepts`].
    pub fn accepts(self, v: &Scalar) -> bool {
        match (self, v) {
            (FieldType::String, Scalar::String(_)) => true,
            (FieldType::Integer, Scalar::Integer(_)) => true,
            (FieldType::Boolean, Scalar::Bool(_)) => true,
            (FieldType::Decimal, Scalar::String(s)) => is_decimal(s),
            (FieldType::Date, Scalar::String(s)) => is_date(s),
            (FieldType::Timestamp, Scalar::String(s)) => is_utc_timestamp(s),
            _ => false,
        }
    }
}

/// `-?digits(.digits)?`, at most 38 digits total. No exponent, no whitespace.
pub fn is_decimal(s: &str) -> bool {
    let body = s.strip_prefix('-').unwrap_or(s);
    let (int, frac) = match body.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (body, None),
    };
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    digits(int) && frac.is_none_or(digits) && body.len() <= 39
}

/// `YYYY-MM-DD` with plausible month/day ranges.
pub fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num = |r: std::ops::Range<usize>| s.get(r).and_then(|x| x.parse::<u32>().ok());
    matches!(
        (num(0..4), num(5..7), num(8..10)),
        (Some(_), Some(1..=12), Some(1..=31))
    )
}

/// `YYYY-MM-DDTHH:MM:SS(.fff)?Z`: UTC only.
pub fn is_utc_timestamp(s: &str) -> bool {
    let Some(rest) = s.strip_suffix('Z') else {
        return false;
    };
    let Some((date, time)) = rest.split_once('T') else {
        return false;
    };
    if !is_date(date) {
        return false;
    }
    let (hms, frac) = match time.split_once('.') {
        Some((h, f)) => (h, Some(f)),
        None => (time, None),
    };
    if frac.is_some_and(|f| f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit())) {
        return false;
    }
    let parts: Vec<&str> = hms.split(':').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.len() != 2) {
        return false;
    }
    let n: Vec<Option<u32>> = parts.iter().map(|p| p.parse().ok()).collect();
    matches!(n[..], [Some(h), Some(m), Some(sec)] if h < 24 && m < 60 && sec < 61)
}

/// A returned cell. Null, unavailable and a real value are distinct states
/// (spec: "Unknown, null and unavailable are distinct").
///
/// Wire form: JSON `null`; `{"unavailable": true}`; or a scalar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cell {
    Null,
    Unavailable,
    Value(Scalar),
}

impl Serialize for Cell {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Cell::Null => s.serialize_none(),
            Cell::Unavailable => serde_json::json!({ "unavailable": true }).serialize(s),
            Cell::Value(v) => v.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for Cell {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            Value::Null => Ok(Cell::Null),
            Value::Object(m)
                if m.len() == 1 && m.get("unavailable") == Some(&Value::Bool(true)) =>
            {
                Ok(Cell::Unavailable)
            }
            v @ (Value::Bool(_) | Value::String(_) | Value::Number(_)) => {
                serde_json::from_value::<Scalar>(v)
                    .map(Cell::Value)
                    .map_err(D::Error::custom)
            }
            _ => Err(D::Error::custom(
                "cell must be a scalar, null or {\"unavailable\": true}",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals() {
        for ok in ["42000.00", "-1", "0.5", "123"] {
            assert!(is_decimal(ok), "{ok}");
        }
        for bad in ["", "1e3", ".5", "5.", "1,000", " 1", "--1", "1.2.3", "NaN"] {
            assert!(!is_decimal(bad), "{bad}");
        }
    }

    #[test]
    fn timestamps_and_dates() {
        assert!(is_utc_timestamp("2026-12-21T02:00:00Z"));
        assert!(is_utc_timestamp("2026-12-21T02:00:00.123Z"));
        assert!(!is_utc_timestamp("2026-12-21T02:00:00+07:00"));
        assert!(!is_utc_timestamp("2026-12-21 02:00:00Z"));
        assert!(!is_utc_timestamp("2026-13-21T02:00:00Z"));
        assert!(is_date("2026-12-21"));
        assert!(!is_date("2026-12-32"));
    }

    #[test]
    fn floats_are_rejected_as_scalars() {
        assert!(serde_json::from_str::<Scalar>("1.5").is_err());
        assert!(serde_json::from_str::<Scalar>("\"1.5\"").is_ok());
    }

    #[test]
    fn cell_states_round_trip_distinctly() {
        for (json, cell) in [
            ("null", Cell::Null),
            ("{\"unavailable\":true}", Cell::Unavailable),
            ("\"x\"", Cell::Value(Scalar::String("x".into()))),
            ("7", Cell::Value(Scalar::Integer(7))),
        ] {
            assert_eq!(serde_json::from_str::<Cell>(json).unwrap(), cell);
            assert_eq!(serde_json::to_string(&cell).unwrap(), json);
        }
        assert!(serde_json::from_str::<Cell>("{\"a\":1}").is_err());
        assert!(serde_json::from_str::<Cell>("[1]").is_err());
    }
}
