//! The kit must fail adapters that break the contract. Each case wraps the
//! (conforming) mock in one deliberate bug and expects a named check to fail.

use async_trait::async_trait;
use connect_adapter_mock::MockErp;
use connect_conformance::{run, Hooks, Outcome, Subject};
use connect_contracts::*;
use connect_sdk::*;
use std::sync::Arc;

#[derive(Clone, Copy, Debug)]
enum Bug {
    /// Serves any tenant on a session opened for another.
    NoTenantCheck,
    /// Drops the filter: every read returns everything.
    IgnoresFilter,
    /// Sorts ascending whatever was asked.
    IgnoresDirection,
    /// Runs past an expired deadline.
    IgnoresDeadline,
    /// Puts the credential in a warning.
    LeaksCredential,
}

struct Buggy {
    inner: MockErp,
    bug: Bug,
}

struct BuggySession {
    inner: Box<dyn Session>,
    bug: Bug,
    tenant: TenantId,
    credential: String,
}

impl BuggySession {
    fn ctx(&self, ctx: &ExecutionContext) -> ExecutionContext {
        let mut c = ctx.clone();
        match self.bug {
            Bug::NoTenantCheck => c.tenant = self.tenant.clone(),
            Bug::IgnoresDeadline => c.deadline = Deadline::after_ms(10_000),
            _ => {}
        }
        c
    }
}

#[async_trait]
impl Connector for Buggy {
    fn manifest(&self) -> &ConnectorManifest {
        self.inner.manifest()
    }
    async fn connect(
        &self,
        ctx: &ExecutionContext,
        config: &ConnectionConfig,
        credential: SecretValue,
    ) -> Result<Box<dyn Session>, ConnectError> {
        let mut c = ctx.clone();
        if matches!(self.bug, Bug::IgnoresDeadline) {
            c.deadline = Deadline::after_ms(10_000);
        }
        let text = credential.expose().to_string();
        Ok(Box::new(BuggySession {
            inner: self.inner.connect(&c, config, credential).await?,
            bug: self.bug,
            tenant: ctx.tenant.clone(),
            credential: text,
        }))
    }
}

#[async_trait]
impl Session for BuggySession {
    async fn discover(
        &self,
        ctx: &ExecutionContext,
        req: &DiscoverRequest,
    ) -> Result<DiscoverResponse, ConnectError> {
        self.inner.discover(&self.ctx(ctx), req).await
    }
    async fn describe(
        &self,
        ctx: &ExecutionContext,
        req: &DescribeRequest,
    ) -> Result<EntitySchema, ConnectError> {
        self.inner.describe(&self.ctx(ctx), req).await
    }
    async fn read(
        &self,
        ctx: &ExecutionContext,
        cap: &CapabilityDefinition,
        query: &Query,
    ) -> Result<ReadPage, ConnectError> {
        let mut q = query.clone();
        match self.bug {
            Bug::IgnoresFilter => q.filter = None,
            Bug::IgnoresDirection => {
                for s in &mut q.sort {
                    s.direction = Direction::Asc;
                }
            }
            _ => {}
        }
        let mut page = self.inner.read(&self.ctx(ctx), cap, &q).await?;
        if matches!(self.bug, Bug::LeaksCredential) {
            page.warnings.push(Warning {
                code: "debug".into(),
                message: format!("connected with {}", self.credential),
            });
        }
        Ok(page)
    }
    async fn health(&self, ctx: &ExecutionContext) -> Result<HealthReport, ConnectError> {
        self.inner.health(&self.ctx(ctx)).await
    }
    async fn close(self: Box<Self>) {
        self.inner.close().await
    }
}

async fn failures(bug: Bug) -> Vec<&'static str> {
    let subject = Subject {
        name: format!("mock with {bug:?}"),
        connector: Arc::new(Buggy {
            inner: MockErp::new(),
            bug,
        }),
        config: MockErp::demo_config("erp-finance"),
        credential: "conformance-credential-value".into(),
        invalid_credential: None,
        evaluates_queries: true,
        hooks: Hooks::default(),
    };
    let report = run(&subject).await;
    report
        .entries
        .iter()
        .filter(|e| matches!(e.outcome, Outcome::Fail(_)))
        .map(|e| e.check)
        .collect()
}

#[tokio::test]
async fn each_bug_fails_its_check() {
    for (bug, check) in [
        (Bug::NoTenantCheck, "isolation.tenant"),
        (Bug::IgnoresFilter, "data.filters"),
        (Bug::IgnoresDirection, "data.sort"),
        (Bug::IgnoresDeadline, "deadline.expired"),
        (Bug::LeaksCredential, "redaction"),
    ] {
        let failed = failures(bug).await;
        assert!(
            failed.contains(&check),
            "{bug:?} should fail {check}, but failed {failed:?}"
        );
    }
}

#[tokio::test]
async fn the_unwrapped_mock_fails_nothing() {
    let subject = Subject {
        name: "mock".into(),
        connector: Arc::new(MockErp::new()),
        config: MockErp::demo_config("erp-finance"),
        credential: "conformance-credential-value".into(),
        invalid_credential: None,
        evaluates_queries: true,
        hooks: Hooks::default(),
    };
    run(&subject).await.assert_conforms(&[
        "connect.invalid_credential",
        "fault.schema_drift",
        "fault.slow_source",
        "fault.source_error",
    ]);
}
