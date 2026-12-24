//! Deterministic synthetic Invoice fixtures. No randomness, no clock: the same
//! 60 rows every run, so Ontology and runtime tests can assert on them.

use connect_contracts::{FieldName, Scalar};
use std::collections::BTreeMap;

pub const INVOICE_COUNT: usize = 60;

/// One source record. `None` is a genuine null.
pub type Record = BTreeMap<FieldName, Option<Scalar>>;

const CURRENCIES: [&str; 3] = ["THB", "USD", "SGD"];
const STATUSES: [&str; 4] = ["open", "paid", "overdue", "void"];

fn name(s: &str) -> FieldName {
    FieldName::new(s).expect("fixture field names are valid")
}

fn money(cents: i64) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

pub fn invoices() -> Vec<Record> {
    (1..=INVOICE_COUNT as i64)
        .map(|i| {
            let (amount, currency, status) = if i == 1 {
                // The spec's example row, verbatim.
                ("42000.00".to_string(), "THB", "open")
            } else {
                let cents = ((i * 7919) % 90_000 + 1_000) * 100 + (i * 37) % 100;
                (
                    money(cents),
                    CURRENCIES[(i % 3) as usize],
                    STATUSES[(i % 4) as usize],
                )
            };
            let due = if i % 10 == 0 {
                None // every tenth invoice has no due date: exercises null semantics
            } else {
                Some(Scalar::String(format!(
                    "2027-{:02}-{:02}",
                    (i % 12) + 1,
                    (i % 28) + 1
                )))
            };
            let mut r = Record::new();
            r.insert(
                name("invoice_id"),
                Some(Scalar::String(format!("INV-DEMO-{i:03}"))),
            );
            r.insert(name("amount"), Some(Scalar::String(amount)));
            r.insert(name("currency"), Some(Scalar::String(currency.into())));
            r.insert(name("payment_status"), Some(Scalar::String(status.into())));
            r.insert(name("due_date"), due);
            r
        })
        .collect()
}
