# OpenConnector

A read-only connector runtime for enterprise data. A client asks for a named
capability ("read `invoices.read`, these fields, this filter"); Connect checks
the caller's grant, compiles the request into one bounded, parameterised query
against an approved source, and returns typed rows with a cursor for the next
page. It never takes SQL, URLs or free-form commands from a client.

> **Status: early (0.1).** Phase 1 only: read, discover, describe and health.
> There are no writes. APIs and wire formats may still change.

## What it guarantees

- **Read-only.** The wire contract has no write operation, and every SQL driver
  runs each query in a read-only or always-rolled-back transaction.
- **No arbitrary queries.** An administrator registers a catalog that maps
  logical fields to columns. Clients name fields and filters; the compiler
  emits a single `SELECT` with every value bound as a parameter.
- **Fail closed.** Missing, stale or unreadable policy denies the request.
  Source and Connect policy combine by intersection, never union.
- **Tenant from identity.** The tenant comes from the authenticated principal,
  never from the request body.
- **Signed cursors.** Paging tokens are HMAC-signed, expire (15 minutes by
  default) and work only for the caller and query they were issued to.
- **Secrets by reference.** Connection records hold a reference, not a
  password. Errors and logs carry no payload data and no secret material.
- **No data at rest.** Connect stores no business payloads.

## Crates

| Crate | Role |
|---|---|
| `connect-contracts` | Wire types: read request and response, filter AST, errors, manifests. Plain serde JSON. |
| `connect-sdk` | Connector traits, execution context, cursor helpers, response verification. |
| `connect-policy` | Grants and read authorization. Pure and synchronous. |
| `connect-runtime` | Admission, enforcement and hosting, with traits for authentication, policy, secrets, audit and the connection registry. |
| `connect-api` | Axum HTTP/JSON API and the loopback-only `connect-demo` server. |
| `connect-adapter-mock` | Deterministic mock ERP with fault injection, for conformance tests. |
| `connect-adapter-sql` | Driver-agnostic SQL view connector (`sql.view`): catalog, compiler, dialects. |
| `connect-driver-postgres` | PostgreSQL driver. |
| `connect-driver-sqlserver` | SQL Server driver. |
| `connect-driver-oracle` | Oracle driver (pure Rust). |
| `connect-bench` | Load generator: Connect-added read latency under concurrency. |
| `connect-conformance` | Conformance kit: the checks every adapter must pass, run against any `Connector`. |

## Build and test

Requires a recent stable Rust toolchain (1.89 or later, because the Oracle
driver's dependency needs it) and, for the Oracle driver's TLS stack, a C
compiler and CMake.

```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

CI pins the Rust version in `.github/workflows/ci.yml`; another `rustfmt` may
format slightly differently.

Tests that need a real database are marked `#[ignore]` and are skipped by
default. Each driver's `tests/live_*.rs` documents the environment variables
it needs and creates its own fixture.

| Driver | Run against a real database |
|---|---|
| PostgreSQL | Verified in development |
| SQL Server | Verified in development |
| Oracle | **Not yet verified.** It builds and passes its unit and golden tests, but its live tests have never run against an Oracle database. |

## Try it

`connect-demo` serves the API on loopback with a fixed demo key. **It is for
trying the contract, not for deployment**: it binds to `127.0.0.1` only and
cannot be told to listen elsewhere.

With no configuration it serves a mock ERP:

```sh
cargo run -p connect-api --bin connect-demo
```

```sh
curl -s localhost:8080/v1/read \
  -H "Authorization: Bearer demo-key" -H "Content-Type: application/json" \
  -d '{"connection_id":"erp-finance","capability":"invoices.read",
       "capability_version":"1","entity":"Invoice",
       "query":{"select":["invoice_id","amount","currency"],
                "filter":{"field":"payment_status","op":"eq","value":"open"},
                "sort":[{"field":"invoice_id","direction":"asc"}],"limit":25},
       "deadline_ms":2000,"allow_partial":false}'
```

Other endpoints: `GET /healthz`, `GET /openapi.json`, `POST /v1/discover`,
`POST /v1/describe`, `GET /v1/connections/{id}/health`.

### Against your own database

Drivers are Cargo features of `connect-api` and none is on by default:
`postgres`, `sqlserver`, `oracle`. Point `CONNECT_DEMO_SQL` at a JSON file and
pass the password in `CONNECT_DEMO_SQL_PASSWORD`. The file never holds a
password, and an unknown key (such as `password`) is rejected.

```json
{
  "driver": "postgres",
  "connection_id": "erp-finance",
  "catalog": {
    "connector_id": "sql.view", "version": "1.0.0", "schema_version": "v1",
    "views": [{
      "capability": "invoices.read", "version": "1", "entity": "Invoice",
      "relation": "finance.v_invoices",
      "columns": {
        "invoice_no": {"column": "invoice_no", "type": "string"},
        "amount":     {"column": "amount",     "type": "decimal"},
        "due_date":   {"column": "due_date",   "type": "date"}
      },
      "key_fields": ["invoice_no"],
      "filters": ["eq", "in", "range", "and", "or"],
      "max_page_size": 200, "required_scope": "invoices:read"
    }]
  },
  "endpoint": {"host": "127.0.0.1", "port": 5432, "database": "postgres",
               "user": "connect_ro", "tls": "disable"}
}
```

```sh
CONNECT_DEMO_SQL=demo-sql.json CONNECT_DEMO_SQL_PASSWORD=... \
  cargo run -p connect-api --bin connect-demo --features postgres
```

The demo principal may read every field of the catalog's first capability, so
what a request can reach is decided by the catalog and by what the database
account may `SELECT`. **Use a read-only account**, and expose views, not base
tables. Plaintext connections are accepted only to loopback addresses; any
other host requires TLS.

An endpoint's `ca_pem` works differently per driver. PostgreSQL trusts only
that CA. SQL Server and Oracle trust it **as well as** public CAs (the
operating system's for SQL Server, the client's built-in list for Oracle),
because their clients cannot leave those out: a server whose host name has a
certificate from a public CA is accepted even if that CA is not `ca_pem`. Give
such a server that uses a private CA a host name no public CA will certify,
such as an internal-only name. The host name is always checked.

## Using the crates

`connect-api` and `connect-demo` use fixed demo implementations of
authentication, policy and secrets. A real deployment builds a
`connect_runtime::Runtime` with its own `Authenticator`, `PolicySource`,
`SecretResolver`, `AuditSink`, `ConnectionRegistry` and `CursorSigner`. Give
every instance the same cursor key; `CursorSigner::ephemeral()` suits a single
process only. See the crate docs for each.

### Connection reuse

`SqlConnector::with_pool(PoolConfig::default())` keeps idle database
connections for the next request instead of logging in every time;
`connect-demo` turns it on. A connection is reused only for the same tenant,
connection, configuration and credential, only if everything run on it
succeeded, and only after its session is checked. By default it is closed after
60 seconds idle or 5 minutes in all, so a login disabled only in the database
can keep reading for up to 5 minutes. Only the PostgreSQL driver
supports this so far; the SQL Server and Oracle drivers open a connection per
request.

## Conformance kit

`connect-conformance` runs the same checks against any `Connector`: input is
re-checked by the adapter, tenants are isolated, deadlines and cancellation
are honoured, discover and describe agree with the capability, credentials
never appear in output, and source faults map to the right error. Given real
data it also checks projection, sort (nulls lowest, decimals by value),
filters against its own evaluation, paging and cursor binding.

```rust
let report = connect_conformance::run(&subject).await;
println!("{report}");
report.assert_conforms(&[/* checks this subject is expected to skip */]);
```

It runs in CI on the mock adapter and on the SQL connector with a scripted
driver (contract checks only, with and without connection reuse), and
against a real PostgreSQL in that driver's live tests. Its own tests wrap the
mock in deliberate bugs to show that each one is caught.

## Benchmarks

`connect-bench` drives concurrent reads against a running server and, from
its audit log, separates Connect's own time from the source's. Every audit
event records `duration_us` and `source_us` for that. How to run it, and the
first (non-reference) results, are in
[crates/connect-bench/README.md](crates/connect-bench/README.md).

## Security

Please do not open a public issue for a vulnerability. Contact the maintainers
privately through GitHub's "Report a vulnerability" option on this repository.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
