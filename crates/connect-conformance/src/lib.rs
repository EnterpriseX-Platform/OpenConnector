//! Conformance kit: the checks every Connect adapter must pass.
//!
//! Point [`run`] at a [`Connector`] with a working configuration and it
//! exercises the adapter through the same [`Session`] interface the runtime
//! uses, returning a [`Report`] of named checks. An adapter's own test then
//! calls [`Report::assert_conforms`] with the checks it is *expected* to skip,
//! so coverage can never shrink silently.
//!
//! Three groups of checks:
//!
//! * **Contract** (`manifest`, `connect.*`, `input.*`, `isolation.tenant`,
//!   `deadline.*`, `cancel.*`, `metadata`, `health`, `read.contract`,
//!   `redaction`): need no particular data, so they run everywhere, including
//!   against a scripted source that does not evaluate queries.
//! * **Data** (`data.*`): read the whole data set once, then check that
//!   projection, sorting, filtering, paging, quotas and cursor binding agree
//!   with the kit's own evaluation of the same query over that data. They need
//!   a source that really evaluates queries ([`Subject::evaluates_queries`]),
//!   at least three rows, and a data set that fits in one page.
//! * **Faults** (`fault.*`): need the subject's [`Hooks`] to make the source
//!   fail, slow down or change its schema.
//!
//! Rules the kit enforces that adapters only stated before: nulls never match
//! `eq`, `in` or `range`, and sort lowest (first ascending, last descending);
//! decimals compare numerically; text order is the source's collation, so for
//! text only consistency is checked (descending is ascending reversed).

mod checks;
mod eval;

use connect_sdk::{ConnectionConfig, Connector};
use std::fmt;
use std::sync::Arc;

/// What a check needs to make the source misbehave. Each hook takes `true` to
/// start the fault and `false` to end it. A missing hook skips its checks.
#[derive(Default)]
pub struct Hooks {
    /// Every source call fails as unavailable (reads, and health's probe).
    pub fail_source: Option<Box<dyn Fn(bool) + Send + Sync>>,
    /// Every source call takes at least two seconds.
    pub slow_source: Option<Box<dyn Fn(bool) + Send + Sync>>,
    /// The source's schema changes, as after a migration.
    pub drift_schema: Option<Box<dyn Fn(bool) + Send + Sync>>,
}

/// The adapter under test, configured for one working connection.
pub struct Subject {
    /// Shown in the report.
    pub name: String,
    pub connector: Arc<dyn Connector>,
    pub config: ConnectionConfig,
    /// A credential `connect` accepts.
    pub credential: String,
    /// A credential the source refuses, if the adapter can tell; checked to be
    /// `Unauthenticated` and never echoed. Skipped when `None`.
    pub invalid_credential: Option<String>,
    /// `true` if reads return the source's real answer to each query, so the
    /// data checks can compare it with the kit's own evaluation.
    pub evaluates_queries: bool,
    pub hooks: Hooks,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail(String),
    Skip(String),
}

#[derive(Clone, Debug)]
pub struct Entry {
    /// Stable name, such as `data.filters`.
    pub check: &'static str,
    pub capability: String,
    pub outcome: Outcome,
}

#[derive(Clone, Debug)]
pub struct Report {
    pub subject: String,
    pub entries: Vec<Entry>,
}

impl Report {
    pub fn failures(&self) -> Vec<&Entry> {
        self.entries
            .iter()
            .filter(|e| matches!(e.outcome, Outcome::Fail(_)))
            .collect()
    }

    /// Names of skipped checks, sorted and without repeats.
    pub fn skipped(&self) -> Vec<&'static str> {
        let mut v: Vec<_> = self
            .entries
            .iter()
            .filter(|e| matches!(e.outcome, Outcome::Skip(_)))
            .map(|e| e.check)
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Panics, printing the report, if any check failed or if the skipped
    /// checks are not exactly `expected_skips`.
    pub fn assert_conforms(&self, expected_skips: &[&str]) {
        let mut want: Vec<&str> = expected_skips.to_vec();
        want.sort_unstable();
        want.dedup();
        let skipped = self.skipped();
        if !self.failures().is_empty() || skipped != want {
            panic!(
                "{} does not conform.\nexpected skips: {want:?}\nactual skips:   {skipped:?}\n\n{self}",
                self.subject
            );
        }
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (mut pass, mut fail, mut skip) = (0, 0, 0);
        writeln!(f, "conformance: {}", self.subject)?;
        for e in &self.entries {
            let (tag, why) = match &e.outcome {
                Outcome::Pass => {
                    pass += 1;
                    ("pass", String::new())
                }
                Outcome::Fail(w) => {
                    fail += 1;
                    ("FAIL", format!(": {w}"))
                }
                Outcome::Skip(w) => {
                    skip += 1;
                    ("skip", format!(": {w}"))
                }
            };
            writeln!(f, "  {tag}  {:<30} {}{why}", e.check, e.capability)?;
        }
        write!(f, "{pass} passed, {fail} failed, {skip} skipped")
    }
}

/// Run every check against every read capability the connector publishes.
pub async fn run(subject: &Subject) -> Report {
    let mut entries = Vec::new();
    let manifest = subject.connector.manifest();
    entries.push(Entry {
        check: "manifest",
        capability: format!("{}@{}", manifest.connector_id, manifest.version),
        outcome: match manifest.validate_phase1() {
            Ok(()) => Outcome::Pass,
            Err(e) => Outcome::Fail(format!("manifest rejected: {}", e.code)),
        },
    });
    for cap in manifest.capabilities.clone() {
        entries.extend(checks::for_capability(subject, cap).await);
    }
    Report {
        subject: subject.name.clone(),
        entries,
    }
}
