//! The checks. Each returns `Ok(outcome)` or `Err(reason)` for a failure.

use crate::eval;
use crate::{Entry, Outcome, Subject};
use connect_contracts::manifest::AuthMode;
use connect_contracts::*;
use connect_sdk::*;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::sync::Mutex;
use std::time::{Duration, Instant};

type Check = Result<Outcome, String>;

macro_rules! ensure {
    ($cond:expr, $($why:tt)+) => {
        if !$cond {
            return Err(format!($($why)+));
        }
    };
}

const TENANT: &str = "conformance-a";
const OTHER_TENANT: &str = "conformance-b";
const SUBJECT: &str = "conformance-user";

struct Kit<'a> {
    s: &'a Subject,
    cap: CapabilityDefinition,
    /// Checks during which a credential appeared in an adapter's output.
    leaks: Mutex<BTreeSet<&'static str>>,
}

fn ctx(tenant: &str, subject: &str, deadline_ms: u32) -> ExecutionContext {
    ExecutionContext {
        tenant: TenantId::new(tenant).expect("valid tenant"),
        subject: SubjectId::new(subject).expect("valid subject"),
        grant_version: 1,
        request_id: RequestId::new("conformance-1").expect("valid id"),
        trace_id: "conformance".into(),
        deadline: Deadline::after_ms(deadline_ms),
        cancel: CancellationToken::new(),
        quotas: Quotas::default(),
    }
}

fn base() -> ExecutionContext {
    ctx(TENANT, SUBJECT, 10_000)
}

fn cat(e: &ConnectError) -> String {
    format!("{:?} ({})", e.category, e.code)
}

/// A row as compared across reads: `observed_at` is allowed to change.
type Seen = (String, BTreeMap<FieldName, Cell>);

fn seen(rows: &[Row]) -> Vec<Seen> {
    rows.iter()
        .map(|r| (r.source_ref.key.clone(), r.values.clone()))
        .collect()
}

fn keys(rows: &[Row]) -> Vec<String> {
    rows.iter().map(|r| r.source_ref.key.clone()).collect()
}

impl Kit<'_> {
    fn label(&self) -> String {
        format!("{}@{}", self.cap.id, self.cap.version)
    }

    fn fields(&self) -> Vec<FieldName> {
        self.cap.fields.keys().cloned().collect()
    }

    fn query(&self, select: Vec<FieldName>) -> Query {
        Query {
            select,
            filter: None,
            sort: vec![],
            limit: Some(self.cap.max_page_size),
            cursor: None,
        }
    }

    fn all(&self) -> Query {
        self.query(self.fields())
    }

    fn request(&self, q: &Query) -> ReadRequest {
        ReadRequest {
            connection_id: self.s.config.connection_id.clone(),
            capability: self.cap.id.clone(),
            capability_version: self.cap.version.clone(),
            entity: self.cap.entity.clone(),
            query: q.clone(),
            deadline_ms: None,
            allow_partial: false,
        }
    }

    fn scrub(&self, check: &'static str, v: &impl Debug) {
        let text = format!("{v:?}");
        let mut secrets = vec![self.s.credential.as_str()];
        if let Some(bad) = self
            .s
            .invalid_credential
            .as_deref()
            .filter(|b| b.len() >= 8)
        {
            secrets.push(bad);
        }
        if secrets.iter().any(|s| !s.is_empty() && text.contains(s)) {
            self.leaks.lock().expect("leak lock").insert(check);
        }
    }

    async fn connect_with(
        &self,
        check: &'static str,
        c: &ExecutionContext,
        config: &ConnectionConfig,
        credential: &str,
    ) -> Result<Box<dyn Session>, ConnectError> {
        let r = self
            .s
            .connector
            .connect(c, config, SecretValue::new(credential))
            .await;
        if let Err(e) = &r {
            self.scrub(check, e);
        }
        r
    }

    async fn session(&self, check: &'static str) -> Result<Box<dyn Session>, String> {
        self.connect_with(check, &base(), &self.s.config, &self.s.credential)
            .await
            .map_err(|e| format!("connect with the working credential failed: {}", cat(&e)))
    }

    /// As the runtime does it: check the request, read, verify the page.
    async fn read(
        &self,
        check: &'static str,
        sess: &dyn Session,
        c: &ExecutionContext,
        q: &Query,
    ) -> Result<ReadPage, ConnectError> {
        let r = self.request(q);
        self.cap.check_request(&r)?;
        let page = sess.read(c, &self.cap, q).await;
        self.scrub(check, &page);
        let page = page?;
        verify_page(&self.cap, &r, &page)?;
        Ok(page)
    }

    // ---- contract ----------------------------------------------------------

    async fn connect_validation(&self) -> Check {
        const C: &str = "connect.validation";
        let c = base();
        ensure!(
            self.session(C).await.is_ok(),
            "connect with the working credential failed"
        );
        ensure!(
            self.connect_with(C, &c, &self.s.config, "").await.is_err(),
            "an empty credential was accepted"
        );
        let mut other = self.s.config.clone();
        other.connector = "conformance.other@9.9.9".into();
        ensure!(
            self.connect_with(C, &c, &other, &self.s.credential)
                .await
                .is_err(),
            "a config for another connector was accepted"
        );
        let supported = &self.s.connector.manifest().authentication;
        if let Some(mode) = [
            AuthMode::ServiceAccount,
            AuthMode::Oauth2ClientCredentials,
            AuthMode::ApiKey,
        ]
        .into_iter()
        .find(|m| !supported.contains(m))
        {
            let mut other = self.s.config.clone();
            other.auth_mode = mode;
            ensure!(
                self.connect_with(C, &c, &other, &self.s.credential)
                    .await
                    .is_err(),
                "auth mode {mode:?}, which the manifest does not list, was accepted"
            );
        }
        Ok(Outcome::Pass)
    }

    async fn invalid_credential(&self) -> Check {
        const C: &str = "connect.invalid_credential";
        let Some(bad) = &self.s.invalid_credential else {
            return Ok(Outcome::Skip("no invalid credential given".into()));
        };
        match self.connect_with(C, &base(), &self.s.config, bad).await {
            Ok(_) => Err("an invalid credential was accepted".into()),
            Err(e) => {
                ensure!(
                    e.category == ErrorCategory::Unauthenticated,
                    "an invalid credential gave {}, not Unauthenticated",
                    cat(&e)
                );
                ensure!(
                    bad.len() < 8 || !format!("{e:?}").contains(bad.as_str()),
                    "the error repeats the credential"
                );
                Ok(Outcome::Pass)
            }
        }
    }

    async fn read_contract(&self) -> Check {
        const C: &str = "read.contract";
        let sess = self.session(C).await?;
        let mut q = self.all();
        q.limit = Some(1);
        match self.read(C, &*sess, &base(), &q).await {
            Ok(p) => {
                ensure!(p.rows.len() <= 1, "limit 1 returned {} rows", p.rows.len());
                ensure!(p.complete, "an ordinary read was marked partial");
                Ok(Outcome::Pass)
            }
            Err(e) => Err(format!("a valid read failed: {}", cat(&e))),
        }
    }

    async fn input_rechecked(&self) -> Check {
        const C: &str = "input.rechecked";
        let sess = self.session(C).await?;
        let ghost = FieldName::new("conformance_ghost").expect("valid name");
        let (field, ty) = self
            .cap
            .fields
            .iter()
            .next()
            .map(|(f, t)| (f.clone(), *t))
            .ok_or("the capability has no fields")?;
        let mut bad: Vec<(&str, Query)> = Vec::new();
        bad.push(("unknown select field", self.query(vec![ghost.clone()])));
        let mut q = self.all();
        q.sort = vec![Sort {
            field: ghost.clone(),
            direction: Direction::Asc,
        }];
        bad.push(("unknown sort field", q));
        let mut q = self.all();
        q.limit = Some(if self.cap.max_page_size < limits::MAX_PAGE_SIZE {
            self.cap.max_page_size + 1
        } else {
            0
        });
        bad.push(("limit beyond the capability", q));
        let mut q = self.all();
        q.filter = Some(Filter::Eq {
            field: field.clone(),
            value: eval::wrong_type(ty),
        });
        bad.push(("filter value of the wrong type", q));
        let mut q = self.all();
        q.filter = Some(Filter::Eq {
            field: ghost,
            value: Scalar::Integer(1),
        });
        bad.push(("filter on an unknown field", q));
        let leaf = |op| match op {
            FilterOp::Eq => Some(Filter::Eq {
                field: field.clone(),
                value: Scalar::Integer(1),
            }),
            FilterOp::In => Some(Filter::In {
                field: field.clone(),
                values: vec![Scalar::Integer(1)],
            }),
            FilterOp::Range => Some(Filter::Range {
                field: field.clone(),
                gt: None,
                gte: Some(Scalar::Integer(1)),
                lt: None,
                lte: None,
            }),
            _ => None,
        };
        for op in [FilterOp::Eq, FilterOp::In, FilterOp::Range] {
            if !self.cap.filters.contains(&op) {
                let mut q = self.all();
                q.filter = leaf(op);
                bad.push(("an operator the capability does not declare", q));
            }
        }
        for (what, q) in bad {
            // Straight to the session, as if the runtime had forgotten to check.
            let r = sess.read(&base(), &self.cap, &q).await;
            self.scrub(C, &r);
            match r {
                Ok(p) => return Err(format!("{what}: returned {} rows", p.rows.len())),
                Err(e) => ensure!(
                    matches!(
                        e.category,
                        ErrorCategory::InvalidQuery | ErrorCategory::UnsupportedQuery
                    ),
                    "{what}: gave {}, not InvalidQuery or UnsupportedQuery",
                    cat(&e)
                ),
            }
        }
        Ok(Outcome::Pass)
    }

    async fn unpublished_capability(&self) -> Check {
        const C: &str = "input.unpublished_capability";
        let sess = self.session(C).await?;
        let mut altered = self.cap.clone();
        altered.max_page_size = if altered.max_page_size > 1 {
            altered.max_page_size - 1
        } else {
            2
        };
        let mut renamed = self.cap.clone();
        renamed.id = CapabilityId::new("conformance.unpublished").expect("valid id");
        for (what, cap) in [("altered", altered), ("unknown", renamed)] {
            let mut q = self.all();
            q.limit = Some(1);
            match sess.read(&base(), &cap, &q).await {
                Ok(_) => return Err(format!("an {what} capability was served")),
                Err(e) => ensure!(
                    e.category == ErrorCategory::UnsupportedQuery,
                    "an {what} capability gave {}, not UnsupportedQuery",
                    cat(&e)
                ),
            }
        }
        Ok(Outcome::Pass)
    }

    async fn tenant_isolation(&self) -> Check {
        const C: &str = "isolation.tenant";
        let sess = self.session(C).await?;
        let other = ctx(OTHER_TENANT, SUBJECT, 10_000);
        let mut q = self.all();
        q.limit = Some(1);
        let denied = |what: &str, r: Result<(), ConnectError>| match r {
            Ok(()) => Err(format!("{what} succeeded for another tenant")),
            Err(e) if e.category == ErrorCategory::Denied => Ok(()),
            Err(e) => Err(format!(
                "{what} for another tenant gave {}, not Denied",
                cat(&e)
            )),
        };
        denied("read", sess.read(&other, &self.cap, &q).await.map(|_| ()))?;
        denied("health", sess.health(&other).await.map(|_| ()))?;
        denied(
            "discover",
            sess.discover(
                &other,
                &DiscoverRequest {
                    connection_id: self.s.config.connection_id.clone(),
                    entities: None,
                },
            )
            .await
            .map(|_| ()),
        )?;
        denied(
            "describe",
            sess.describe(
                &other,
                &DescribeRequest {
                    connection_id: self.s.config.connection_id.clone(),
                    entity: self.cap.entity.clone(),
                },
            )
            .await
            .map(|_| ()),
        )?;
        Ok(Outcome::Pass)
    }

    async fn deadline_expired(&self) -> Check {
        const C: &str = "deadline.expired";
        let expired = ctx(TENANT, SUBJECT, 0);
        match self
            .connect_with(C, &expired, &self.s.config, &self.s.credential)
            .await
        {
            Ok(_) => return Err("connect ran after its deadline".into()),
            Err(e) => ensure!(
                e.category == ErrorCategory::DeadlineExceeded,
                "connect after the deadline gave {}",
                cat(&e)
            ),
        }
        let sess = self.session(C).await?;
        match sess.read(&expired, &self.cap, &self.all()).await {
            Ok(_) => Err("a read ran after its deadline".into()),
            Err(e) if e.category == ErrorCategory::DeadlineExceeded => Ok(Outcome::Pass),
            Err(e) => Err(format!("a read after the deadline gave {}", cat(&e))),
        }
    }

    async fn cancel_before_start(&self) -> Check {
        const C: &str = "cancel.before_start";
        let cancelled = base();
        cancelled.cancel.cancel();
        match self
            .connect_with(C, &cancelled, &self.s.config, &self.s.credential)
            .await
        {
            Ok(_) => return Err("connect ran although cancelled".into()),
            Err(e) => ensure!(
                e.category == ErrorCategory::Cancelled,
                "a cancelled connect gave {}",
                cat(&e)
            ),
        }
        let sess = self.session(C).await?;
        match sess.read(&cancelled, &self.cap, &self.all()).await {
            Ok(_) => Err("a read ran although cancelled".into()),
            Err(e) if e.category == ErrorCategory::Cancelled => Ok(Outcome::Pass),
            Err(e) => Err(format!("a cancelled read gave {}", cat(&e))),
        }
    }

    async fn metadata(&self) -> Check {
        const C: &str = "metadata";
        let sess = self.session(C).await?;
        let c = base();
        let id = self.s.config.connection_id.clone();
        let d = sess
            .discover(
                &c,
                &DiscoverRequest {
                    connection_id: id.clone(),
                    entities: None,
                },
            )
            .await
            .map_err(|e| format!("discover failed: {}", cat(&e)))?;
        let want = CapabilityRef {
            id: self.cap.id.clone(),
            version: self.cap.version.clone(),
        };
        ensure!(
            d.entities
                .iter()
                .any(|e| e.entity == self.cap.entity && e.capabilities.contains(&want)),
            "discover does not list {} with {}",
            self.cap.entity,
            self.label()
        );
        let ghost = FieldName::new("ConformanceGhost").expect("valid name");
        let none = sess
            .discover(
                &c,
                &DiscoverRequest {
                    connection_id: id.clone(),
                    entities: Some(vec![ghost.clone()]),
                },
            )
            .await
            .map_err(|e| format!("narrowed discover failed: {}", cat(&e)))?;
        ensure!(
            none.entities.is_empty(),
            "discover narrowed to an unknown entity listed {} entities",
            none.entities.len()
        );
        let s = sess
            .describe(
                &c,
                &DescribeRequest {
                    connection_id: id.clone(),
                    entity: self.cap.entity.clone(),
                },
            )
            .await
            .map_err(|e| format!("describe failed: {}", cat(&e)))?;
        ensure!(
            s.fields == self.cap.fields,
            "describe's fields differ from the capability's"
        );
        ensure!(
            s.key_fields == self.cap.key_fields,
            "describe's key fields differ from the capability's"
        );
        let ops = |v: &[FilterOp]| v.iter().copied().collect::<BTreeSet<_>>();
        ensure!(
            ops(&s.supported_filters) == ops(&self.cap.filters),
            "describe's filters differ from the capability's"
        );
        ensure!(!s.fingerprint.is_empty(), "describe has no fingerprint");
        let unknown = sess
            .describe(
                &c,
                &DescribeRequest {
                    connection_id: id,
                    entity: ghost,
                },
            )
            .await;
        let elsewhere = sess
            .describe(
                &c,
                &DescribeRequest {
                    connection_id: ConnectionId::new("conformance-elsewhere").expect("valid id"),
                    entity: self.cap.entity.clone(),
                },
            )
            .await;
        match (unknown, elsewhere) {
            (Err(a), Err(b)) => {
                ensure!(
                    a.category == ErrorCategory::NotFound,
                    "describing an unknown entity gave {}",
                    cat(&a)
                );
                ensure!(
                    a == b,
                    "an unknown entity and another connection give different errors, which reveals what exists"
                );
            }
            _ => return Err("describing an unknown entity or connection succeeded".into()),
        }
        Ok(Outcome::Pass)
    }

    async fn health(&self) -> Check {
        let sess = self.session("health").await?;
        match sess.health(&base()).await {
            Ok(h) if h.state != HealthState::Unavailable => Ok(Outcome::Pass),
            Ok(h) => Err(format!("a working source reports {:?}", h.state)),
            Err(e) => Err(format!("health failed: {}", cat(&e))),
        }
    }

    // ---- data --------------------------------------------------------------

    /// Every row in one page, or why the data checks cannot run.
    async fn full(&self, sess: &dyn Session) -> Result<Result<Vec<Row>, String>, String> {
        if !self.s.evaluates_queries {
            return Ok(Err("the source does not evaluate queries".into()));
        }
        let p = self
            .read("data.full_read", sess, &base(), &self.all())
            .await
            .map_err(|e| format!("reading every field failed: {}", cat(&e)))?;
        if p.next_cursor.is_some() {
            return Ok(Err(format!(
                "the data set is larger than one page of {}",
                self.cap.max_page_size
            )));
        }
        if p.rows.len() < 3 {
            return Ok(Err(format!(
                "needs at least 3 rows, the source has {}",
                p.rows.len()
            )));
        }
        let ks = keys(&p.rows);
        ensure!(
            ks.iter().collect::<BTreeSet<_>>().len() == ks.len(),
            "two rows share a source_ref key"
        );
        Ok(Ok(p.rows))
    }

    async fn deterministic(&self, sess: &dyn Session, full: &[Row]) -> Check {
        let again = self
            .read("data.deterministic", sess, &base(), &self.all())
            .await
            .map_err(|e| format!("second read failed: {}", cat(&e)))?;
        ensure!(
            seen(&again.rows) == seen(full),
            "the same read returned different rows"
        );
        Ok(Outcome::Pass)
    }

    async fn projection(&self, sess: &dyn Session, full: &[Row]) -> Check {
        let by_key: BTreeMap<_, _> = full.iter().map(|r| (&r.source_ref.key, r)).collect();
        let fields = self.fields();
        let mut selections: Vec<Vec<FieldName>> = fields.iter().map(|f| vec![f.clone()]).collect();
        selections.push(fields.iter().rev().cloned().collect());
        for select in selections {
            let p = self
                .read(
                    "data.projection",
                    sess,
                    &base(),
                    &self.query(select.clone()),
                )
                .await
                .map_err(|e| format!("selecting {select:?} failed: {}", cat(&e)))?;
            ensure!(
                keys(&p.rows) == keys(full),
                "selecting {select:?} returned other rows, or in another order"
            );
            for row in &p.rows {
                let whole = by_key[&row.source_ref.key];
                for f in &select {
                    ensure!(
                        row.values.get(f) == whole.values.get(f),
                        "`{f}` of {} differs when selected alone",
                        row.source_ref.key
                    );
                }
            }
        }
        Ok(Outcome::Pass)
    }

    async fn sort(&self, sess: &dyn Session, full: &[Row]) -> Check {
        let all: BTreeSet<_> = keys(full).into_iter().collect();
        for (field, ty) in &self.cap.fields {
            let mut runs: Vec<Vec<Scalar>> = Vec::new();
            for direction in [Direction::Asc, Direction::Desc] {
                let mut q = self.all();
                q.sort = vec![Sort {
                    field: field.clone(),
                    direction,
                }];
                let p = self
                    .read("data.sort", sess, &base(), &q)
                    .await
                    .map_err(|e| format!("sorting by `{field}` failed: {}", cat(&e)))?;
                ensure!(
                    keys(&p.rows).into_iter().collect::<BTreeSet<_>>() == all,
                    "sorting by `{field}` changed which rows came back"
                );
                let cells: Vec<&Cell> = p.rows.iter().map(|r| &r.values[field]).collect();
                if cells.iter().any(|c| matches!(c, Cell::Unavailable)) {
                    continue;
                }
                let nulls = cells.iter().filter(|c| matches!(c, Cell::Null)).count();
                let (head, tail) = match direction {
                    Direction::Asc => (&cells[..nulls], &cells[nulls..]),
                    Direction::Desc => {
                        (&cells[cells.len() - nulls..], &cells[..cells.len() - nulls])
                    }
                };
                ensure!(
                    head.iter().all(|c| matches!(c, Cell::Null)),
                    "nulls of `{field}` do not sort lowest ({direction:?})"
                );
                let values: Vec<&Scalar> = tail
                    .iter()
                    .map(|c| match c {
                        Cell::Value(v) => v,
                        _ => unreachable!("nulls are in the head"),
                    })
                    .collect();
                if eval::orderable(*ty) {
                    for w in values.windows(2) {
                        let o = eval::cmp_scalar(*ty, w[0], w[1]).unwrap_or(Ordering::Equal);
                        let ok = match direction {
                            Direction::Asc => o.is_le(),
                            Direction::Desc => o.is_ge(),
                        };
                        ensure!(
                            ok,
                            "`{field}` {direction:?}: {:?} comes before {:?}",
                            w[0],
                            w[1]
                        );
                    }
                }
                // Distinct values in order; for text this is the source's collation.
                let mut run: Vec<Scalar> = Vec::new();
                for v in values {
                    if run.last().is_none_or(|l| !eval::same(*ty, l, v)) {
                        run.push(v.clone());
                    }
                }
                let distinct = run
                    .iter()
                    .map(|v| serde_json::to_string(v).unwrap_or_default())
                    .collect::<BTreeSet<_>>();
                ensure!(
                    distinct.len() == run.len(),
                    "equal values of `{field}` are not together ({direction:?})"
                );
                runs.push(run);
            }
            if let [asc, desc] = &runs[..] {
                let reversed: Vec<_> = desc.iter().rev().cloned().collect();
                ensure!(
                    asc.len() == reversed.len()
                        && asc
                            .iter()
                            .zip(&reversed)
                            .all(|(a, b)| eval::same(*ty, a, b)),
                    "descending order of `{field}` is not ascending reversed"
                );
            }
        }
        Ok(Outcome::Pass)
    }

    /// Filters built from values that are really in the data.
    fn filters(&self, full: &[Row]) -> Vec<Filter> {
        let ops = &self.cap.filters;
        let mut out = Vec::new();
        let mut leaves: Vec<Filter> = Vec::new();
        for (field, ty) in &self.cap.fields {
            let mut values: Vec<Scalar> = Vec::new();
            for r in full {
                if let Some(Cell::Value(v)) = r.values.get(field) {
                    if !values.iter().any(|w| eval::same(*ty, w, v)) {
                        values.push(v.clone());
                    }
                }
            }
            if values.is_empty() {
                continue;
            }
            if eval::orderable(*ty) {
                values.sort_by(|a, b| eval::cmp_scalar(*ty, a, b).unwrap_or(Ordering::Equal));
            }
            let first = values[0].clone();
            let mid = values[values.len() / 2].clone();
            let last = values[values.len() - 1].clone();
            if ops.contains(&FilterOp::Eq) {
                let eq = |value: Scalar| Filter::Eq {
                    field: field.clone(),
                    value,
                };
                leaves.push(eq(mid.clone()));
                out.push(eq(first.clone()));
                if let Some(a) = eval::absent(*ty) {
                    out.push(eq(a));
                }
                // `eq` on a decimal is numeric: "1.5" finds "1.50".
                if let (FieldType::Decimal, Scalar::String(s)) = (ty, &mid) {
                    let longer = if s.contains('.') {
                        format!("{s}0")
                    } else {
                        format!("{s}.00")
                    };
                    out.push(eq(Scalar::String(longer)));
                }
            }
            if ops.contains(&FilterOp::In) && values.len() > 1 {
                out.push(Filter::In {
                    field: field.clone(),
                    values: vec![first.clone(), last.clone()],
                });
            }
            if ops.contains(&FilterOp::Range) && eval::orderable(*ty) {
                let range = |gt, gte, lt, lte| Filter::Range {
                    field: field.clone(),
                    gt,
                    gte,
                    lt,
                    lte,
                };
                out.push(range(None, Some(mid.clone()), None, None));
                out.push(range(Some(first.clone()), None, None, Some(mid.clone())));
                out.push(range(None, None, Some(mid.clone()), None));
                leaves.push(range(None, Some(mid.clone()), None, None));
            }
        }
        out.extend(leaves.iter().cloned());
        let two_fields = leaves.iter().enumerate().find_map(|(i, a)| {
            leaves[i + 1..]
                .iter()
                .find(|b| b.fields() != a.fields())
                .map(|b| (a.clone(), b.clone()))
        });
        if let Some((a, b)) = two_fields {
            if ops.contains(&FilterOp::And) {
                out.push(Filter::And {
                    filters: vec![a.clone(), b.clone()],
                });
            }
            if ops.contains(&FilterOp::Or) {
                out.push(Filter::Or {
                    filters: vec![a.clone(), b.clone()],
                });
                if ops.contains(&FilterOp::And) {
                    out.push(Filter::And {
                        filters: vec![
                            Filter::Or {
                                filters: vec![a, b.clone()],
                            },
                            b,
                        ],
                    });
                }
            }
        }
        out
    }

    async fn filtering(&self, sess: &dyn Session, full: &[Row]) -> Check {
        let filters = self.filters(full);
        ensure!(
            !filters.is_empty(),
            "no filter could be built from the data"
        );
        for filter in &filters {
            let shown = serde_json::to_string(filter).unwrap_or_default();
            let want: BTreeSet<String> = full
                .iter()
                .filter(|r| eval::matches(&self.cap.fields, &r.values, filter))
                .map(|r| r.source_ref.key.clone())
                .collect();
            let mut q = self.all();
            q.filter = Some(filter.clone());
            let p = self
                .read("data.filters", sess, &base(), &q)
                .await
                .map_err(|e| format!("{shown} failed: {}", cat(&e)))?;
            ensure!(
                p.next_cursor.is_none(),
                "{shown}: a subset did not fit one page"
            );
            let got: BTreeSet<String> = keys(&p.rows).into_iter().collect();
            if got != want {
                let extra = got.difference(&want).next();
                let missing = want.difference(&got).next();
                return Err(format!(
                    "{shown}: expected {} rows, got {} (unexpected {extra:?}, missing {missing:?})",
                    want.len(),
                    got.len()
                ));
            }
        }
        Ok(Outcome::Pass)
    }

    async fn pagination(&self, sess: &dyn Session, full: &[Row]) -> Check {
        let limit = (full.len() as u32 / 3).max(1);
        let sorted_by = self
            .cap
            .fields
            .keys()
            .find(|f| !self.cap.key_fields.contains(f))
            .cloned();
        let mut orders = vec![vec![]];
        if let Some(f) = sorted_by {
            orders.push(vec![Sort {
                field: f,
                direction: Direction::Desc,
            }]);
        }
        for sort in orders {
            let mut whole = self.all();
            whole.sort = sort.clone();
            let reference = self
                .read("data.pagination", sess, &base(), &whole)
                .await
                .map_err(|e| format!("unpaged read failed: {}", cat(&e)))?;
            let mut got: Vec<String> = Vec::new();
            let mut cursor = None;
            let mut pages = 0;
            loop {
                let mut q = whole.clone();
                q.limit = Some(limit);
                q.cursor = cursor.take();
                let p = self
                    .read("data.pagination", sess, &base(), &q)
                    .await
                    .map_err(|e| format!("page {} failed: {}", pages + 1, cat(&e)))?;
                ensure!(
                    p.rows.len() <= limit as usize,
                    "a page of limit {limit} returned {} rows",
                    p.rows.len()
                );
                pages += 1;
                got.extend(keys(&p.rows));
                match p.next_cursor {
                    Some(c) => {
                        ensure!(!p.rows.is_empty(), "an empty page still returned a cursor");
                        cursor = Some(c)
                    }
                    None => break,
                }
                ensure!(pages <= full.len() + 1, "paging never ended");
            }
            ensure!(
                got.iter().collect::<BTreeSet<_>>().len() == got.len(),
                "a row came back on two pages (sort {sort:?})"
            );
            ensure!(
                got == keys(&reference.rows),
                "pages joined together differ from one unpaged read (sort {sort:?})"
            );
        }
        Ok(Outcome::Pass)
    }

    async fn quota(&self, sess: &dyn Session) -> Check {
        let mut c = base();
        c.quotas.max_rows = 1;
        let mut q = self.all();
        q.limit = Some(2);
        let p = self
            .read("data.quota", sess, &c, &q)
            .await
            .map_err(|e| format!("a read under a row quota failed: {}", cat(&e)))?;
        ensure!(
            p.rows.len() <= 1,
            "a row quota of 1 returned {} rows",
            p.rows.len()
        );
        ensure!(
            p.next_cursor.is_some(),
            "a page cut short by the quota gave no cursor for the rest"
        );
        Ok(Outcome::Pass)
    }

    async fn cursor_binding(&self, sess: &dyn Session, full: &[Row]) -> Check {
        const C: &str = "data.cursor_binding";
        let mut q = self.all();
        q.limit = Some(1);
        let first = self
            .read(C, sess, &base(), &q)
            .await
            .map_err(|e| format!("first page failed: {}", cat(&e)))?;
        let cursor = first
            .next_cursor
            .ok_or("no cursor after the first of several rows")?;
        let mut next = q.clone();
        next.cursor = Some(cursor.clone());
        let p = self
            .read(C, sess, &base(), &next)
            .await
            .map_err(|e| format!("the cursor did not work for its own query: {}", cat(&e)))?;
        ensure!(
            keys(&p.rows) == keys(&full[1..2]),
            "the second page does not start where the first ended"
        );

        let mut other = next.clone();
        if other.select.len() > 1 {
            other.select.pop();
        } else {
            other.limit = Some(2);
        }
        // Change one character at the end, and one in the middle.
        let flip = |at: usize| {
            let mut chars: Vec<char> = cursor.as_str().chars().collect();
            let at = at.min(chars.len().saturating_sub(1));
            chars[at] = if chars[at] == '0' { '1' } else { '0' };
            let mut q = next.clone();
            q.cursor = Some(Cursor::new(chars.into_iter().collect::<String>()));
            q
        };
        let len = cursor.as_str().chars().count();
        let mut garbage = next.clone();
        garbage.cursor = Some(Cursor::new("conformance-not-a-cursor"));
        // An adapter cannot tell a changed schema fingerprint inside an
        // unsigned cursor from a real schema change, so SchemaChanged is a
        // correct refusal too. (The runtime signs the cursors callers see.)
        let refused = [ErrorCategory::InvalidQuery, ErrorCategory::SchemaChanged];
        for (what, query, allowed) in [
            ("for another query", other, &refused[..1]),
            ("changed at the end", flip(len - 1), &refused[..]),
            ("changed in the middle", flip(len / 2), &refused[..]),
            ("made up", garbage, &refused[..1]),
        ] {
            match sess.read(&base(), &self.cap, &query).await {
                Ok(_) => return Err(format!("a cursor {what} was accepted")),
                Err(e) => ensure!(
                    allowed.contains(&e.category),
                    "a cursor {what} gave {}, not {allowed:?}",
                    cat(&e)
                ),
            }
        }
        match sess
            .read(
                &ctx(TENANT, "conformance-other-user", 10_000),
                &self.cap,
                &next,
            )
            .await
        {
            Ok(_) => Err("another subject could use the cursor".into()),
            Err(e)
                if matches!(
                    e.category,
                    ErrorCategory::InvalidQuery | ErrorCategory::Denied
                ) =>
            {
                Ok(Outcome::Pass)
            }
            Err(e) => Err(format!(
                "another subject's use of the cursor gave {}",
                cat(&e)
            )),
        }
    }

    // ---- faults ------------------------------------------------------------

    async fn source_error(&self) -> Check {
        const C: &str = "fault.source_error";
        let Some(hook) = &self.s.hooks.fail_source else {
            return Ok(Outcome::Skip("no fail_source hook".into()));
        };
        let sess = self.session(C).await?;
        hook(true);
        let read = self.read(C, &*sess, &base(), &self.all()).await;
        let health = sess.health(&base()).await;
        hook(false);
        match read {
            Ok(p) => return Err(format!("a failing source returned {} rows", p.rows.len())),
            Err(e) => ensure!(
                e.category == ErrorCategory::SourceUnavailable,
                "a failing source gave {}, not SourceUnavailable",
                cat(&e)
            ),
        }
        match health {
            Ok(h) => ensure!(
                h.state == HealthState::Unavailable,
                "health of a failing source says {:?}",
                h.state
            ),
            Err(e) => ensure!(
                e.category == ErrorCategory::SourceUnavailable,
                "health of a failing source gave {}",
                cat(&e)
            ),
        }
        let sess = self.session(C).await?;
        self.read(C, &*sess, &base(), &self.all())
            .await
            .map_err(|e| format!("reads did not recover after the fault: {}", cat(&e)))?;
        Ok(Outcome::Pass)
    }

    async fn slow_source(&self) -> Check {
        const C: &str = "fault.slow_source";
        let Some(hook) = &self.s.hooks.slow_source else {
            return Ok(Outcome::Skip("no slow_source hook".into()));
        };
        let sess = self.session(C).await?;
        hook(true);
        let started = Instant::now();
        let timed = self
            .read(C, &*sess, &ctx(TENANT, SUBJECT, 150), &self.all())
            .await;
        let timed_took = started.elapsed();
        let c = base();
        let token = c.cancel.clone();
        let started = Instant::now();
        let everything = self.all();
        let (cancelled, ()) = tokio::join!(self.read(C, &*sess, &c, &everything), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            token.cancel();
        });
        let cancel_took = started.elapsed();
        hook(false);
        match timed {
            Ok(_) => {
                return Err("a slow read finished within 150 ms, so the hook did nothing".into())
            }
            Err(e) => ensure!(
                e.category == ErrorCategory::DeadlineExceeded,
                "a read past its deadline gave {}",
                cat(&e)
            ),
        }
        ensure!(
            timed_took < Duration::from_millis(1_500),
            "the deadline was only enforced after {timed_took:?}"
        );
        match cancelled {
            Ok(_) => return Err("a cancelled slow read still returned rows".into()),
            Err(e) => ensure!(
                e.category == ErrorCategory::Cancelled,
                "a read cancelled in flight gave {}",
                cat(&e)
            ),
        }
        ensure!(
            cancel_took < Duration::from_millis(1_500),
            "cancellation took {cancel_took:?}"
        );
        Ok(Outcome::Pass)
    }

    async fn schema_drift(&self) -> Check {
        const C: &str = "fault.schema_drift";
        let Some(hook) = &self.s.hooks.drift_schema else {
            return Ok(Outcome::Skip("no drift_schema hook".into()));
        };
        let sess = self.session(C).await?;
        let req = DescribeRequest {
            connection_id: self.s.config.connection_id.clone(),
            entity: self.cap.entity.clone(),
        };
        let c = base();
        let describe = || sess.describe(&c, &req);
        let before = describe()
            .await
            .map_err(|e| format!("describe failed: {}", cat(&e)))?;
        let mut q = self.all();
        q.limit = Some(1);
        let first = self
            .read(C, &*sess, &base(), &q)
            .await
            .map_err(|e| format!("first page failed: {}", cat(&e)))?;
        let Some(cursor) = first.next_cursor else {
            return Ok(Outcome::Skip("needs two rows for a cursor".into()));
        };
        hook(true);
        let after = describe().await;
        q.cursor = Some(cursor);
        let resumed = sess.read(&base(), &self.cap, &q).await;
        hook(false);
        let after = after.map_err(|e| format!("describe after the change failed: {}", cat(&e)))?;
        ensure!(
            after.fingerprint != before.fingerprint,
            "the schema changed but its fingerprint did not"
        );
        match resumed {
            Ok(_) => Err("a cursor from before the change still worked".into()),
            Err(e) if e.category == ErrorCategory::SchemaChanged => Ok(Outcome::Pass),
            Err(e) => Err(format!(
                "a cursor from before the change gave {}, not SchemaChanged",
                cat(&e)
            )),
        }
    }
}

pub async fn for_capability(s: &Subject, cap: CapabilityDefinition) -> Vec<Entry> {
    let k = Kit {
        s,
        cap,
        leaks: Mutex::default(),
    };
    let label = k.label();
    let mut out = Vec::new();
    let mut push = |check: &'static str, r: Check| {
        out.push(Entry {
            check,
            capability: label.clone(),
            outcome: r.unwrap_or_else(Outcome::Fail),
        })
    };

    push("connect.validation", k.connect_validation().await);
    push("connect.invalid_credential", k.invalid_credential().await);
    push("read.contract", k.read_contract().await);
    push("input.rechecked", k.input_rechecked().await);
    push(
        "input.unpublished_capability",
        k.unpublished_capability().await,
    );
    push("isolation.tenant", k.tenant_isolation().await);
    push("deadline.expired", k.deadline_expired().await);
    push("cancel.before_start", k.cancel_before_start().await);
    push("metadata", k.metadata().await);
    push("health", k.health().await);

    const DATA: [&str; 7] = [
        "data.deterministic",
        "data.projection",
        "data.sort",
        "data.filters",
        "data.pagination",
        "data.quota",
        "data.cursor_binding",
    ];
    match k.session("data.full_read").await {
        Err(why) => {
            push("data.full_read", Err(why));
            for c in DATA {
                push(c, Ok(Outcome::Skip("needs data.full_read".into())));
            }
        }
        Ok(sess) => match k.full(&*sess).await {
            Err(why) => {
                push("data.full_read", Err(why));
                for c in DATA {
                    push(c, Ok(Outcome::Skip("needs data.full_read".into())));
                }
            }
            Ok(Err(why)) => {
                push("data.full_read", Ok(Outcome::Skip(why.clone())));
                for c in DATA {
                    push(c, Ok(Outcome::Skip(why.clone())));
                }
            }
            Ok(Ok(full)) => {
                push("data.full_read", Ok(Outcome::Pass));
                push("data.deterministic", k.deterministic(&*sess, &full).await);
                push("data.projection", k.projection(&*sess, &full).await);
                push("data.sort", k.sort(&*sess, &full).await);
                push("data.filters", k.filtering(&*sess, &full).await);
                push("data.pagination", k.pagination(&*sess, &full).await);
                push("data.quota", k.quota(&*sess).await);
                push("data.cursor_binding", k.cursor_binding(&*sess, &full).await);
            }
        },
    }

    push("fault.source_error", k.source_error().await);
    push("fault.slow_source", k.slow_source().await);
    push("fault.schema_drift", k.schema_drift().await);

    let leaks = k.leaks.lock().expect("leak lock").clone();
    push(
        "redaction",
        if leaks.is_empty() {
            Ok(Outcome::Pass)
        } else {
            Err(format!("a credential appeared in output during {leaks:?}"))
        },
    );
    out
}
