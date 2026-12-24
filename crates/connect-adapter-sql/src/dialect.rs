//! The few places SQL dialects differ for the statements this crate emits.

use crate::mapping::{Relation, SqlIdent};
use connect_contracts::FieldType;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dialect {
    Postgres,
    SqlServer,
    /// Oracle 12c or later (`OFFSET ... FETCH`).
    Oracle,
}

impl Dialect {
    /// Quote one identifier. Validated identifiers cannot contain the quote
    /// character; it is doubled anyway so quoting stays correct on its own.
    pub fn quote(self, id: &SqlIdent) -> String {
        match self {
            Dialect::Postgres | Dialect::Oracle => {
                format!("\"{}\"", id.as_str().replace('"', "\"\""))
            }
            Dialect::SqlServer => format!("[{}]", id.as_str().replace(']', "]]")),
        }
    }

    pub fn quote_relation(self, r: &Relation) -> String {
        match &r.schema {
            Some(s) => format!("{}.{}", self.quote(s), self.quote(&r.name)),
            None => self.quote(&r.name),
        }
    }

    /// Bind marker for the `n`th parameter, 1-based.
    pub fn placeholder(self, n: usize) -> String {
        match self {
            Dialect::Postgres => format!("${n}"),
            Dialect::SqlServer => format!("@P{n}"),
            Dialect::Oracle => format!(":{n}"),
        }
    }

    /// Bind marker for a parameter of declared type `ty`.
    ///
    /// PostgreSQL drivers bind decimals, dates and timestamps as text and the
    /// statement casts them, so correctness never depends on how a driver
    /// encodes those types. Other dialects bind typed parameters natively.
    pub fn bind_marker(self, n: usize, ty: FieldType) -> String {
        let marker = self.placeholder(n);
        match (self, ty) {
            (Dialect::Postgres, FieldType::Decimal) => format!("{marker}::numeric"),
            (Dialect::Postgres, FieldType::Date) => format!("{marker}::date"),
            (Dialect::Postgres, FieldType::Timestamp) => format!("{marker}::timestamptz"),
            // SQL Server: strings are bound as `nvarchar` and converted with an
            // explicit, language-independent style (23 = ISO `YYYY-MM-DD`,
            // 127 = ISO 8601 with offset), so session language and DATEFORMAT
            // never change what a value means.
            (Dialect::SqlServer, FieldType::Decimal) => {
                format!("CAST({marker} AS decimal(38,18))")
            }
            (Dialect::SqlServer, FieldType::Date) => format!("CONVERT(date, {marker}, 23)"),
            (Dialect::SqlServer, FieldType::Timestamp) => {
                format!("CONVERT(datetimeoffset(6), {marker}, 127)")
            }
            _ => marker,
        }
    }

    /// Select-list expression for a column of declared type `ty`.
    ///
    /// PostgreSQL, SQL Server and Oracle return canonical text (or `bigint`/`boolean`) regardless of
    /// the column's storage type: decimals as plain `numeric` text, dates as
    /// `YYYY-MM-DD`, timestamps as UTC RFC 3339. A naive `timestamp` column is
    /// read as UTC. Values that still do not fit (NaN, infinity, exponent
    /// forms) are rejected by the adapter as `schema_changed`.
    pub fn select_expr(self, quoted_col: &str, ty: FieldType) -> String {
        match (self, ty) {
            (Dialect::Postgres, FieldType::String | FieldType::Decimal) => {
                format!("{quoted_col}::text")
            }
            (Dialect::Postgres, FieldType::Integer) => format!("{quoted_col}::bigint"),
            (Dialect::Postgres, FieldType::Date) => {
                format!("to_char({quoted_col}, 'YYYY-MM-DD')")
            }
            (Dialect::Postgres, FieldType::Timestamp) => format!(
                "to_char(({quoted_col})::timestamptz AT TIME ZONE 'UTC', \
                 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')"
            ),
            // SQL Server: canonical text regardless of storage type. Decimals
            // keep the column's declared scale; a naive `datetime2` is read as
            // UTC, an offset-carrying value is moved to UTC.
            (Dialect::SqlServer, FieldType::String) => {
                format!("CONVERT(nvarchar(max), {quoted_col})")
            }
            (Dialect::SqlServer, FieldType::Decimal) => {
                format!("CONVERT(varchar(64), {quoted_col})")
            }
            (Dialect::SqlServer, FieldType::Integer) => format!("CAST({quoted_col} AS bigint)"),
            (Dialect::SqlServer, FieldType::Boolean) => format!("CAST({quoted_col} AS bit)"),
            (Dialect::SqlServer, FieldType::Date) => {
                format!("CONVERT(char(10), {quoted_col}, 23)")
            }
            // Style 121 keeps all six fractional digits, like PostgreSQL's `US`.
            (Dialect::SqlServer, FieldType::Timestamp) => format!(
                "CONCAT(REPLACE(CONVERT(varchar(26), CAST(SWITCHOFFSET(\
                 CAST({quoted_col} AS datetimeoffset(6)), '+00:00') AS datetime2(6)), 121), \
                 ' ', 'T'), 'Z')"
            ),
            // Oracle: explicit format models, so session NLS settings cannot
            // change a value's meaning. Decimals keep up to 20 integer and 18
            // fraction digits (anything wider prints as `#` and is rejected by
            // the adapter) with trailing zeros dropped. Timestamps are moved
            // to UTC; the driver pins the session time zone to UTC, so a naive
            // `DATE`/`TIMESTAMP` is read as UTC.
            (Dialect::Oracle, FieldType::Decimal) => format!(
                "RTRIM(TO_CHAR({quoted_col}, 'FM9999999999999999999990.999999999999999999', \
                 'NLS_NUMERIC_CHARACTERS=''.,'''), '.')"
            ),
            (Dialect::Oracle, FieldType::Integer) => {
                format!("CAST({quoted_col} AS NUMBER(19,0))")
            }
            (Dialect::Oracle, FieldType::Date) => {
                format!("TO_CHAR({quoted_col}, 'YYYY-MM-DD', 'NLS_CALENDAR=GREGORIAN')")
            }
            (Dialect::Oracle, FieldType::Timestamp) => format!(
                "TO_CHAR(SYS_EXTRACT_UTC(CAST({quoted_col} AS TIMESTAMP WITH TIME ZONE)), \
                 'YYYY-MM-DD\"T\"HH24:MI:SS.FF6\"Z\"', 'NLS_CALENDAR=GREGORIAN')"
            ),
            _ => quoted_col.to_owned(),
        }
    }

    /// Ceiling on bind parameters per statement, below each product's hard
    /// limit (SQL Server allows 2100). A filter that needs more is refused,
    /// never split or inlined.
    pub fn max_params(self) -> usize {
        match self {
            Dialect::SqlServer => 2000,
            Dialect::Postgres | Dialect::Oracle => 30_000,
        }
    }

    /// Order clause for one key. Nulls sort *lowest* on every dialect (first
    /// ascending, last descending), matching the mock adapter. SQL Server
    /// already behaves that way and has no `NULLS` syntax.
    pub fn order_item(self, quoted_col: &str, descending: bool) -> String {
        match (self, descending) {
            (Dialect::SqlServer, false) => format!("{quoted_col} ASC"),
            (Dialect::SqlServer, true) => format!("{quoted_col} DESC"),
            (_, false) => format!("{quoted_col} ASC NULLS FIRST"),
            (_, true) => format!("{quoted_col} DESC NULLS LAST"),
        }
    }

    /// Row window. Both numbers come from this crate's own arithmetic, never
    /// from request text, so they are written inline. Requires an ORDER BY.
    pub fn paginate(self, limit: u32, offset: u64) -> String {
        match self {
            Dialect::Postgres => format!("LIMIT {limit} OFFSET {offset}"),
            Dialect::SqlServer | Dialect::Oracle => {
                format!("OFFSET {offset} ROWS FETCH NEXT {limit} ROWS ONLY")
            }
        }
    }
}
