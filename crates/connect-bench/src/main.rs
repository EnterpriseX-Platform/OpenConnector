//! `connect-bench`: closed-loop load against `POST /v1/read` of a running
//! Connect server, reporting latency percentiles and, from the server's audit
//! log, how much of each request was Connect's own time.
//!
//! Each worker sends one read, waits for the whole response, and sends the
//! next, for `--duration` seconds after a `--warmup`. Every request carries its
//! own `X-Request-Id`. With `--audit` pointing at the server's JSONL audit log,
//! each request is matched to its audit event:
//!
//! * **Connect-added** = latency seen by the client − time inside the source
//!   (the event's `source_us`). This is the pilot's performance metric.
//! * **Connect in-process** = the server's own total (`duration_us`) − source
//!   time, i.e. without HTTP and the network.
//!
//! The bearer token travels in plain HTTP, so only loopback URLs are accepted.
//! The token is `CONNECT_BENCH_TOKEN`, default `demo-key` (the demo's key).
//!
//! ```text
//! CONNECT_MAX_IN_FLIGHT=200 connect-demo > audit.jsonl
//! connect-bench --concurrency 100 --duration 60 --audit audit.jsonl --out report.json
//! ```

mod report;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{header, Method, Request, Uri};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use report::{Run, Sample};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const USAGE: &str = "\
usage: connect-bench [options]

  --url URL          server base URL, loopback only   [http://127.0.0.1:8080]
  --concurrency N    workers, each with one request in flight       [100]
  --duration S       measured seconds                              [60]
  --warmup S         seconds of load before measuring               [5]
  --interval S       seconds per row of the timeline               [10]
  --request FILE     JSON body for /v1/read          [mock invoice read]
  --get PATH         GET this path instead, e.g. /healthz, to measure
                     what plain HTTP costs on this host (no audit)
  --audit FILE       the server's JSONL audit log, to subtract source time
  --out FILE         also write the report as JSON
  --label TEXT       name for this run in the report
  --gate-ms MS       pass if Connect-added p95 is at most this     [150]

The bearer token is read from CONNECT_BENCH_TOKEN (default: demo-key).";

/// The demo's mock ERP: first page of invoices.
const DEFAULT_BODY: &str = r#"{"connection_id":"erp-finance","capability":"invoices.read","capability_version":"1","entity":"Invoice","query":{"select":["invoice_id","amount","currency","payment_status"],"sort":[{"field":"invoice_id","direction":"asc"}],"limit":25},"deadline_ms":2000}"#;

pub struct Args {
    url: Uri,
    pub concurrency: usize,
    pub duration: Duration,
    pub warmup: Duration,
    pub interval: Duration,
    request: Option<String>,
    get: Option<String>,
    audit: Option<String>,
    out: Option<String>,
    pub label: String,
    pub gate_ms: f64,
}

fn fail(msg: &str) -> ! {
    eprintln!("connect-bench: {msg}");
    std::process::exit(2);
}

fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut a = Args {
        url: Uri::from_static("http://127.0.0.1:8080"),
        concurrency: 100,
        duration: Duration::from_secs(60),
        warmup: Duration::from_secs(5),
        interval: Duration::from_secs(10),
        request: None,
        get: None,
        audit: None,
        out: None,
        label: "run".into(),
        gate_ms: 150.0,
    };
    fn secs(v: &str, min: u64, max: u64) -> Result<Duration, String> {
        v.parse::<u64>()
            .ok()
            .filter(|n| (min..=max).contains(n))
            .map(Duration::from_secs)
            .ok_or_else(|| format!("expected whole seconds from {min} to {max}, got {v:?}"))
    }
    while let Some(flag) = it.next() {
        if flag == "--help" || flag == "-h" {
            return Err(USAGE.into());
        }
        let v = it
            .next()
            .ok_or_else(|| format!("{flag} needs a value\n\n{USAGE}"))?;
        match flag.as_str() {
            "--url" => a.url = loopback_url(&v)?,
            "--concurrency" => {
                a.concurrency = v
                    .parse()
                    .ok()
                    .filter(|n| (1..=10_000).contains(n))
                    .ok_or("--concurrency must be 1 to 10000")?
            }
            "--duration" => a.duration = secs(&v, 1, 7 * 24 * 3600)?,
            "--warmup" => a.warmup = secs(&v, 0, 3600)?,
            "--interval" => a.interval = secs(&v, 1, 3600)?,
            "--request" => a.request = Some(v),
            "--get" => {
                if !v.starts_with('/') || v.starts_with("//") || v.contains(['?', '#', ' ']) {
                    return Err("--get takes a path such as /healthz".into());
                }
                a.get = Some(v)
            }
            "--audit" => a.audit = Some(v),
            "--out" => a.out = Some(v),
            "--label" => a.label = v,
            "--gate-ms" => {
                a.gate_ms = v
                    .parse()
                    .ok()
                    .filter(|n: &f64| *n > 0.0)
                    .ok_or("--gate-ms must be a positive number")?
            }
            _ => return Err(format!("unknown option {flag}\n\n{USAGE}")),
        }
    }
    if a.get.is_some() && (a.audit.is_some() || a.request.is_some()) {
        return Err("--get measures plain HTTP: it takes no --audit or --request".into());
    }
    Ok(a)
}

/// `http://` to 127.0.0.1, localhost or [::1] only: the token is not encrypted.
fn loopback_url(s: &str) -> Result<Uri, String> {
    let u: Uri = s
        .trim_end_matches('/')
        .parse()
        .map_err(|_| format!("not a URL: {s:?}"))?;
    let loopback = matches!(u.host(), Some("127.0.0.1" | "localhost" | "[::1]"));
    if u.scheme_str() != Some("http") || !loopback || u.path() != "/" || u.query().is_some() {
        return Err(format!(
            "--url must be http:// to 127.0.0.1, localhost or [::1], with no path: {s:?}"
        ));
    }
    Ok(u)
}

#[tokio::main]
async fn main() {
    let args = parse_args(std::env::args().skip(1)).unwrap_or_else(|e| fail(&e));
    let token = std::env::var("CONNECT_BENCH_TOKEN").unwrap_or_else(|_| "demo-key".into());
    let body = match &args.request {
        Some(p) => std::fs::read_to_string(p).unwrap_or_else(|e| fail(&format!("{p}: {e}"))),
        None => DEFAULT_BODY.into(),
    };
    serde_json::from_str::<serde_json::Value>(&body)
        .unwrap_or_else(|e| fail(&format!("request body is not JSON: {e}")));

    let started_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let prefix = format!("bench-{started_unix:x}");
    let authority = args.url.authority().expect("checked by loopback_url");
    let path = args.get.clone().unwrap_or_else(|| "/v1/read".into());
    let method = if args.get.is_some() {
        Method::GET
    } else {
        Method::POST
    };
    let target: Uri = format!("http://{authority}{path}")
        .parse()
        .expect("base URL plus a fixed path");

    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(args.concurrency)
        .build(connector);

    eprintln!(
        "connect-bench: {} workers against {target}, {} s warm-up, {} s measured",
        args.concurrency,
        args.warmup.as_secs(),
        args.duration.as_secs()
    );
    let begin = Instant::now();
    let measure_from = begin + args.warmup;
    let end = measure_from + args.duration;
    let seq = Arc::new(AtomicU64::new(0));
    let body = Bytes::from(body);
    let auth = format!("Bearer {token}");

    let mut workers = Vec::with_capacity(args.concurrency);
    for _ in 0..args.concurrency {
        let (client, target, body, auth, prefix, seq, method) = (
            client.clone(),
            target.clone(),
            body.clone(),
            auth.clone(),
            prefix.clone(),
            seq.clone(),
            method.clone(),
        );
        workers.push(tokio::spawn(async move {
            let mut out = Vec::new();
            while Instant::now() < end {
                let n = seq.fetch_add(1, Ordering::Relaxed);
                let req = Request::builder()
                    .method(method.clone())
                    .uri(target.clone())
                    .header(header::AUTHORIZATION, auth.as_str())
                    .header("x-request-id", format!("{prefix}-{n:x}"));
                let req = if method == Method::POST {
                    req.header(header::CONTENT_TYPE, "application/json")
                        .body(Full::new(body.clone()))
                } else {
                    req.body(Full::new(Bytes::new()))
                }
                .expect("request parts are valid");
                let t = Instant::now();
                let status = match client.request(req).await {
                    Ok(res) => {
                        let s = res.status().as_u16();
                        match res.into_body().collect().await {
                            Ok(_) => s,
                            Err(_) => 0,
                        }
                    }
                    Err(_) => 0,
                };
                let took = t.elapsed();
                if t >= measure_from {
                    out.push(Sample {
                        at_ms: (t - measure_from).as_millis() as u32,
                        micros: took.as_micros().min(u32::MAX as u128) as u32,
                        status,
                        seq: n,
                    });
                }
                if status == 0 {
                    // Server gone or refusing connections: don't spin.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            out
        }));
    }
    let mut samples = Vec::new();
    for w in workers {
        samples.extend(w.await.expect("worker panicked"));
    }
    let wall = Instant::now().saturating_duration_since(measure_from);

    let audit = args
        .audit
        .as_deref()
        .map(|p| read_audit(p, &prefix).unwrap_or_else(|e| fail(&format!("audit log {p}: {e}"))));
    let run = Run {
        args: &args,
        target: target.to_string(),
        started_unix_ms: started_unix as u64,
        wall,
        samples,
        audit,
    };
    let rep = run.report();
    eprintln!("{}", report::text(&rep));
    if let Some(p) = &args.out {
        let json = serde_json::to_string_pretty(&rep).expect("report serializes");
        std::fs::write(p, json + "\n").unwrap_or_else(|e| fail(&format!("{p}: {e}")));
        eprintln!("report written to {p}");
    }
}

/// `(duration_us, source_us)` of this run's read events, by request sequence.
fn read_audit(path: &str, prefix: &str) -> std::io::Result<HashMap<u64, (u64, u64)>> {
    let text = std::fs::read_to_string(path)?;
    let want = format!("{prefix}-");
    let mut out = HashMap::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(n) = v["request_id"]
            .as_str()
            .and_then(|id| id.strip_prefix(&want))
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        else {
            continue;
        };
        if v["operation"] == "read" {
            let us = |k: &str| v[k].as_u64().unwrap_or(0);
            out.insert(n, (us("duration_us"), us("source_us")));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Result<Args, String> {
        parse_args(v.iter().map(|s| s.to_string()))
    }

    #[test]
    fn only_loopback_http_urls() {
        for ok in [
            "http://127.0.0.1:8080",
            "http://localhost:9000/",
            "http://[::1]:8080",
        ] {
            assert!(loopback_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "https://127.0.0.1:8080",
            "http://10.0.0.5:8080",
            "http://example.com",
            "http://127.0.0.1.example.com",
            "http://127.0.0.1:8080/v1",
            "http://127.0.0.1:8080/?x=1",
            "http://user@evil.example",
        ] {
            assert!(loopback_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_flags_and_rejects_bad_values() {
        let a = args(&["--concurrency", "8", "--duration", "2", "--warmup", "0"]).unwrap();
        assert_eq!(
            (a.concurrency, a.duration.as_secs(), a.warmup.as_secs()),
            (8, 2, 0)
        );
        assert!(args(&["--concurrency", "0"]).is_err());
        assert!(args(&["--duration", "0"]).is_err());
        assert!(args(&["--gate-ms", "-1"]).is_err());
        assert!(args(&["--nope", "1"]).is_err());
        assert!(args(&["--url"]).is_err());
        assert_eq!(
            args(&["--get", "/healthz"]).unwrap().get.as_deref(),
            Some("/healthz")
        );
        for bad in ["healthz", "//evil.example/x", "/a?b=1"] {
            assert!(args(&["--get", bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn audit_matches_only_this_runs_reads() {
        let dir = std::env::temp_dir().join(format!("connect-bench-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("audit.jsonl");
        std::fs::write(
            &p,
            [
                r#"{"operation":"read","request_id":"bench-1-a","duration_us":900,"source_us":400}"#,
                r#"{"operation":"health","request_id":"bench-1-b","duration_us":5,"source_us":1}"#,
                r#"{"operation":"read","request_id":"bench-2-c","duration_us":5,"source_us":1}"#,
                "not json",
            ]
            .join("\n"),
        )
        .unwrap();
        let m = read_audit(p.to_str().unwrap(), "bench-1").unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[&10], (900, 400));
    }
}
