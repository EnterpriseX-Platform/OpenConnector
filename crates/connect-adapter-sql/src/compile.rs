//! Typed query -> parameterized `SELECT`.
//!
//! The statement text is assembled only from three kinds of input:
//!
//! 1. fixed keywords and operators written in this file;
//! 2. identifiers taken from the registered [`ViewMapping`], validated and
//!    quoted by the [`Dialect`];
//! 3. bind markers (`$1`, `@P1`, `:1`) and two integers (row window) computed
//!    here.
//!
//! Request values never reach the text; they travel as [`Param`]s. There is no
//! raw-expression path in the filter AST to reach it either.
//!
//! Semantics (spec §6 asks adapters to define them):
//!
//! * **Null:** never matches `eq`, `in` or `range` (SQL three-valued logic);
//!   sorts lowest on every dialect.
//! * **Strings:** equality and ordering follow the *source column's
//!   collation*. This crate does not override it, so results can differ from
//!   the mock's byte order on case-insensitive databases.
//! * **Decimals, dates, timestamps:** compared by the database as their native
//!   types, because the driver binds them typed.
//! * **Pagination:** `OFFSET`, with the capability's key fields appended to the
//!   sort as a tie-breaker. Pages are stable only while the underlying rows
//!   are; a row inserted or removed between pages can shift later pages.

use crate::dialect::Dialect;
use crate::mapping::ViewMapping;
use connect_contracts::*;

/// A value to bind, with the type the driver must bind it as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    pub ty: FieldType,
    pub value: Scalar,
}

/// A compiled, read-only statement. Only this crate can construct one, so a
/// driver cannot be handed text that did not come from the compiler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    sql: String,
    params: Vec<Param>,
    columns: Vec<FieldName>,
    column_types: Vec<FieldType>,
    fetch_limit: u32,
}

impl Statement {
    pub fn sql(&self) -> &str {
        &self.sql
    }
    pub fn params(&self) -> &[Param] {
        &self.params
    }
    /// Logical names of the result columns, in order: the query's `select`
    /// fields, then any key fields that were not selected.
    pub fn columns(&self) -> &[FieldName] {
        &self.columns
    }
    /// Declared types of the result columns, in the same order.
    pub fn column_types(&self) -> &[FieldType] {
        &self.column_types
    }
    /// The most rows the driver may return.
    pub fn fetch_limit(&self) -> u32 {
        self.fetch_limit
    }
}

struct Builder<'a> {
    dialect: Dialect,
    view: &'a ViewMapping,
    params: Vec<Param>,
}

fn unknown_field(f: &FieldName) -> ConnectError {
    ConnectError::invalid_query("unknown_field", format!("Unknown field `{f}`."))
}

impl Builder<'_> {
    fn column(&self, f: &FieldName) -> Result<(String, FieldType), ConnectError> {
        let m = self.view.columns.get(f).ok_or_else(|| unknown_field(f))?;
        Ok((self.dialect.quote(&m.column), m.ty))
    }

    fn bind(&mut self, ty: FieldType, value: &Scalar) -> Result<String, ConnectError> {
        if !ty.accepts(value) {
            return Err(ConnectError::invalid_query(
                "bad_filter_value",
                "A filter value does not match its field's declared type.",
            ));
        }
        if self.params.len() >= self.dialect.max_params() {
            return Err(ConnectError::unsupported_query(
                "too_many_parameters",
                "The filter needs more bind parameters than this source allows.",
            ));
        }
        self.params.push(Param {
            ty,
            value: value.clone(),
        });
        Ok(self.dialect.bind_marker(self.params.len(), ty))
    }

    fn compare(
        &mut self,
        field: &FieldName,
        op: &str,
        value: &Scalar,
    ) -> Result<String, ConnectError> {
        let (col, ty) = self.column(field)?;
        let marker = self.bind(ty, value)?;
        Ok(format!("{col} {op} {marker}"))
    }

    fn filter(&mut self, f: &Filter) -> Result<String, ConnectError> {
        match f {
            Filter::Eq { field, value } => self.compare(field, "=", value),
            Filter::In { field, values } => {
                let (col, ty) = self.column(field)?;
                let markers = values
                    .iter()
                    .map(|v| self.bind(ty, v))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(format!("{col} IN ({})", markers.join(", ")))
            }
            Filter::Range {
                field,
                gt,
                gte,
                lt,
                lte,
            } => {
                let mut parts = Vec::new();
                for (op, bound) in [(">", gt), (">=", gte), ("<", lt), ("<=", lte)] {
                    if let Some(v) = bound {
                        parts.push(self.compare(field, op, v)?);
                    }
                }
                Ok(match parts.len() {
                    1 => parts.remove(0),
                    _ => format!("({})", parts.join(" AND ")),
                })
            }
            Filter::And { filters } => self.group(filters, " AND "),
            Filter::Or { filters } => self.group(filters, " OR "),
        }
    }

    fn group(&mut self, filters: &[Filter], joiner: &str) -> Result<String, ConnectError> {
        let parts = filters
            .iter()
            .map(|f| self.filter(f))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(format!("({})", parts.join(joiner)))
    }
}

/// Compile one page request.
///
/// `page_size` is the row count the caller will return (already clamped by
/// capability, grant and quota); one extra row is fetched so the caller can
/// tell whether another page exists without a count query. The query is
/// re-validated against `cap` here, so this function is safe on its own.
pub fn compile(
    dialect: Dialect,
    view: &ViewMapping,
    cap: &CapabilityDefinition,
    query: &Query,
    page_size: u32,
    offset: u64,
) -> Result<Statement, ConnectError> {
    cap.check_query(query)?;
    if page_size == 0 || page_size > cap.max_page_size {
        return Err(ConnectError::invalid_query(
            "bad_limit",
            "Page size is outside the capability's range.",
        ));
    }
    let mut b = Builder {
        dialect,
        view,
        params: Vec::new(),
    };

    // Result columns: the projection, then key fields needed for `source_ref`.
    let mut columns: Vec<FieldName> = query.select.clone();
    for k in &view.key_fields {
        if !columns.contains(k) {
            columns.push(k.clone());
        }
    }
    let mut column_types = Vec::with_capacity(columns.len());
    let mut exprs = Vec::with_capacity(columns.len());
    for f in &columns {
        let (col, ty) = b.column(f)?;
        exprs.push(dialect.select_expr(&col, ty));
        column_types.push(ty);
    }
    let select = exprs.join(", ");

    let mut sql = format!(
        "SELECT {select} FROM {}",
        dialect.quote_relation(&view.relation)
    );
    if let Some(f) = &query.filter {
        let w = b.filter(f)?;
        sql.push_str(" WHERE ");
        sql.push_str(&w);
    }

    let order = cap
        .effective_sort(query)
        .iter()
        .map(|s| {
            b.column(&s.field)
                .map(|(c, _)| dialect.order_item(&c, s.direction == Direction::Desc))
        })
        .collect::<Result<Vec<_>, _>>()?
        .join(", ");
    sql.push_str(" ORDER BY ");
    sql.push_str(&order);

    let fetch_limit = page_size + 1;
    sql.push(' ');
    sql.push_str(&dialect.paginate(fetch_limit, offset));

    Ok(Statement {
        sql,
        params: b.params,
        columns,
        column_types,
        fetch_limit,
    })
}
