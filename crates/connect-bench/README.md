# connect-bench

Load generator for the Connect HTTP API. It measures what the pilot gate asks
for: **Connect-added latency** under concurrent reads, separated from the time
the source itself takes.

## How it measures

Each worker sends a `POST /v1/read`, waits for the whole response, and sends
the next one (a closed loop), for `--duration` seconds after a `--warmup`.
Every request carries its own `X-Request-Id`, so afterwards each one is matched
to its event in the server's audit log, which records `duration_us` (the
runtime's total) and `source_us` (the part spent inside the connector:
opening the source session, the source calls and closing it).

| Figure | Meaning |
|---|---|
| client latency | request sent to response body read, as the caller sees it |
| source time | `source_us` from the audit event |
| **Connect-added** | client latency − source time: the gate's metric |
| Connect in-process | `duration_us` − `source_us`: the runtime alone, no HTTP |

The gate passes when Connect-added p95 is at most `--gate-ms` (150 by default),
every request succeeded, and every success had an audit event. With 100
workers in a closed loop, latency is mostly queueing (workers ÷ throughput),
so the gate really tests throughput.

Only loopback `http://` URLs are accepted, because the bearer token is not
encrypted. The token is `CONNECT_BENCH_TOKEN` (default: the demo's key).

## Running it

```sh
cargo build --release -p connect-api --bin connect-demo -p connect-bench

# Mock source, 100 workers. Raise the per-connection limit (32 by default),
# or most requests are refused as rate_limited, which is the limit working.
CONNECT_MAX_IN_FLIGHT=200 target/release/connect-demo > audit.jsonl &
target/release/connect-bench --concurrency 100 --duration 60 \
    --audit audit.jsonl --out report.json --label "mock, 100 workers"

# What plain HTTP costs on this host, for comparison.
target/release/connect-bench --get /healthz --concurrency 100 --duration 10
```

Demo settings for load tests:

| Variable | Effect |
|---|---|
| `CONNECT_MAX_IN_FLIGHT` | concurrent source calls per connection (default 32) |
| `CONNECT_DEMO_MOCK_LATENCY_MS` | simulated source time per mock call |
| `CONNECT_DEMO_SQL_POOL` | `off` to open a database connection per request |

Use `--request FILE` for another read body (for example against
`CONNECT_DEMO_SQL`), `--duration 3600` for a soak, and `--interval` for the
timeline, whose rows show whether p95 drifts during the run.

## First results (28 Dec 2026)

**Not from the reference host** (8 vCPU, 32 GB, Linux). They come from a
12-thread laptop, and each environment had a limit of its own, so treat them as
the method working and a rough picture, not as the gate's evidence.

| Run | Workers | Reads/s | Connect-added p95 | Connect in-process p50 | Source p95 |
|---|---:|---:|---:|---:|---:|
| Mock, Windows 11 | 100 | 1,459 | 150.3 ms | 0.10 ms | 0.12 ms |
| Mock, Linux container (8 CPUs), musl build | 100 | 2,360 | 70.1 ms | 1.64 ms | 1.35 ms |
| PostgreSQL 16, reuse on, Windows | 4 | 354 | 4.9 ms | 0.12 ms | 12.5 ms |
| PostgreSQL 16, reuse off, Windows | 4 | 151 | 7.2 ms | 0.15 ms | 35.7 ms |
| PostgreSQL 16, reuse on, Windows | 16 | 548 | 18.6 ms | 0.17 ms | 43.8 ms |
| PostgreSQL 16, reuse off, Windows | 16 | 257 | 15.1 ms | 0.19 ms | 80.8 ms |

What they show:

- **The runtime itself is cheap.** Called directly (no HTTP), a read took about
  0.07 ms, and 8 tasks reached 35,000 reads/s natively on Windows.
- **This Windows host's loopback limits HTTP**: even `/healthz` peaked at about
  4,000 requests/s, against 65,000/s in a Linux container on the same machine.
  The Windows mock run's 150 ms is queueing behind that.
- **A static musl build needs another memory allocator.** In the Linux
  container, throughput did not grow from 1 to 8 workers and Connect's own time
  rose from 0.12 ms to 1.7 ms. The same code scaled natively, so the cause is
  musl's allocator, not Connect. Ship glibc builds, or a scalable allocator.
- **Connection reuse** served 2.3× the reads with 4 workers, and cut source time
  by about two thirds. With 16 workers the gain is smaller, because the pool
  keeps at most 4 idle connections by default (`PoolConfig::max_idle_per_connection`).

Still to do for the gate: a glibc build on the reference host, the 60-minute
soak, and the same runs against the pilot's real source.
