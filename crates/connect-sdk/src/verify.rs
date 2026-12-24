//! Output verification the runtime applies to every adapter page before it
//! reaches a caller (spec §6: "validate response types, projections and
//! source_refs before returning them").
//!
//! A violation is an *adapter bug*, so it surfaces as `Internal`, never as a
//! client error and never as an empty page.

use crate::adapter::ReadPage;
use connect_contracts::*;
use std::collections::BTreeSet;

fn violation(code: &str) -> ConnectError {
    ConnectError::new(
        ErrorCategory::Internal,
        code,
        "Adapter returned an invalid page.",
    )
}

pub fn verify_page(
    cap: &CapabilityDefinition,
    req: &ReadRequest,
    page: &ReadPage,
) -> Result<(), ConnectError> {
    verify_page_with_budget(cap, req, page, limits::MAX_RESPONSE_BYTES)
}

/// As [`verify_page`], with a response-size budget a grant may have tightened.
/// The budget can only lower the platform maximum, never raise it.
pub fn verify_page_with_budget(
    cap: &CapabilityDefinition,
    req: &ReadRequest,
    page: &ReadPage,
    max_response_bytes: usize,
) -> Result<(), ConnectError> {
    let max_response_bytes = max_response_bytes.min(limits::MAX_RESPONSE_BYTES);
    if page.rows.len() > req.query.page_size() as usize {
        return Err(violation("too_many_rows"));
    }
    if !page.complete && !req.allow_partial {
        return Err(violation("unrequested_partial"));
    }
    if !page.complete && page.warnings.is_empty() {
        return Err(violation("partial_without_warning"));
    }
    let selected: BTreeSet<&FieldName> = req.query.select.iter().collect();

    for row in &page.rows {
        let got: BTreeSet<&FieldName> = row.values.keys().collect();
        if got != selected {
            // Extra fields would leak unrequested data; missing ones would hide a drift.
            return Err(violation("projection_mismatch"));
        }
        for (name, cell) in &row.values {
            if let Cell::Value(v) = cell {
                match cap.fields.get(name) {
                    Some(t) if t.accepts(v) => {}
                    _ => return Err(violation("bad_cell_type")),
                }
            }
        }
        if row.source_ref.entity != cap.entity || row.source_ref.key.is_empty() {
            return Err(violation("bad_source_ref"));
        }
        if !row.observed_at_is_valid() {
            return Err(violation("bad_observed_at"));
        }
    }

    let size = serde_json::to_vec(&page.rows)
        .map(|b| b.len())
        .unwrap_or(usize::MAX);
    if size > max_response_bytes {
        return Err(ConnectError::new(
            ErrorCategory::BudgetExceeded,
            "response_too_large",
            "Response exceeds the size budget; reduce `select` or `limit`.",
        ));
    }
    Ok(())
}
