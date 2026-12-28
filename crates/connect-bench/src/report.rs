//! Percentiles, the timeline and the report, in text and JSON.

use crate::Args;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

/// One measured request.
#[derive(Clone, Copy, Debug)]
pub struct Sample {
    /// Start time, from the end of the warm-up.
    pub at_ms: u32,
    /// Latency seen by the client: request sent to response body read.
    pub micros: u32,
    /// HTTP status, or 0 if the request failed without one.
    pub status: u16,
    pub seq: u64,
}

pub struct Run<'a> {
    pub args: &'a Args,
    pub target: String,
    pub started_unix_ms: u64,
    pub wall: Duration,
    pub samples: Vec<Sample>,
    /// `(duration_us, source_us)` by sequence, when an audit log was given.
    pub audit: Option<HashMap<u64, (u64, u64)>>,
}

/// Milliseconds.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Dist {
    pub count: usize,
    pub mean: f64,
    pub p50: f64,
    pub p90: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
}

/// Nearest-rank percentiles of microsecond values, reported in milliseconds.
pub fn dist(mut us: Vec<u64>) -> Option<Dist> {
    if us.is_empty() {
        return None;
    }
    us.sort_unstable();
    let n = us.len();
    let rank = |p: f64| us[((p * n as f64).ceil() as usize).clamp(1, n) - 1] as f64 / 1000.0;
    Some(Dist {
        count: n,
        mean: us.iter().sum::<u64>() as f64 / n as f64 / 1000.0,
        p50: rank(0.50),
        p90: rank(0.90),
        p95: rank(0.95),
        p99: rank(0.99),
        max: us[n - 1] as f64 / 1000.0,
    })
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub label: String,
    pub target: String,
    pub started_unix_ms: u64,
    pub host: Host,
    pub concurrency: usize,
    pub warmup_s: u64,
    pub measured_s: f64,
    pub requests: usize,
    pub throughput_per_s: f64,
    /// HTTP status (0 = no response) to count.
    pub statuses: BTreeMap<u16, usize>,
    /// Successful (200) requests only, from here down.
    pub client_ms: Option<Dist>,
    pub source_ms: Option<Dist>,
    pub connect_added_ms: Option<Dist>,
    pub connect_in_process_ms: Option<Dist>,
    /// Successful requests with no audit event of this run.
    pub unmatched: usize,
    pub timeline: Vec<Slice>,
    pub gate: Gate,
}

#[derive(Debug, Serialize)]
pub struct Host {
    pub os: &'static str,
    pub arch: &'static str,
    pub cpus: usize,
    /// How connect-bench itself was built; the server's build is the label's job.
    pub bench_build: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Slice {
    pub from_s: u64,
    pub requests: usize,
    pub errors: usize,
    pub client_p95_ms: Option<f64>,
    pub connect_added_p95_ms: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct Gate {
    pub limit_p95_ms: f64,
    /// `None` without an audit log: Connect-added latency is then unknown.
    pub passed: Option<bool>,
    pub reason: String,
}

impl Run<'_> {
    pub fn report(&self) -> Report {
        let ok: Vec<&Sample> = self.samples.iter().filter(|s| s.status == 200).collect();
        let mut statuses = BTreeMap::new();
        for s in &self.samples {
            *statuses.entry(s.status).or_insert(0) += 1;
        }
        let audit_of = |s: &Sample| self.audit.as_ref().and_then(|a| a.get(&s.seq)).copied();
        let added = |s: &Sample| audit_of(s).map(|(_, src)| (s.micros as u64).saturating_sub(src));

        let client_ms = dist(ok.iter().map(|s| s.micros as u64).collect());
        let (source_ms, connect_added_ms, connect_in_process_ms, unmatched) = match &self.audit {
            None => (None, None, None, 0),
            Some(_) => {
                let matched: Vec<(&Sample, (u64, u64))> = ok
                    .iter()
                    .filter_map(|s| audit_of(s).map(|a| (*s, a)))
                    .collect();
                (
                    dist(matched.iter().map(|(_, (_, src))| *src).collect()),
                    dist(matched.iter().map(|(s, _)| added(s).unwrap_or(0)).collect()),
                    dist(
                        matched
                            .iter()
                            .map(|(_, (total, src))| total.saturating_sub(*src))
                            .collect(),
                    ),
                    ok.len() - matched.len(),
                )
            }
        };

        let step = self.args.interval.as_millis().max(1) as u32;
        let mut slices: BTreeMap<u32, Vec<&Sample>> = BTreeMap::new();
        for s in &self.samples {
            slices.entry(s.at_ms / step).or_default().push(s);
        }
        let timeline = slices
            .into_iter()
            .map(|(k, v)| {
                let good: Vec<&&Sample> = v.iter().filter(|s| s.status == 200).collect();
                Slice {
                    from_s: k as u64 * step as u64 / 1000,
                    requests: v.len(),
                    errors: v.len() - good.len(),
                    client_p95_ms: dist(good.iter().map(|s| s.micros as u64).collect())
                        .map(|d| d.p95),
                    connect_added_p95_ms: self
                        .audit
                        .as_ref()
                        .and_then(|_| dist(good.iter().filter_map(|s| added(s)).collect()))
                        .map(|d| d.p95),
                }
            })
            .collect();

        let errors = self.samples.len() - ok.len();
        let limit = self.args.gate_ms;
        let gate = match (&connect_added_ms, self.audit.is_some()) {
            (_, false) => Gate {
                limit_p95_ms: limit,
                passed: None,
                reason: "no --audit log, so Connect-added latency is unknown".into(),
            },
            (None, true) => Gate {
                limit_p95_ms: limit,
                passed: Some(false),
                reason: "no successful request matched an audit event".into(),
            },
            (Some(d), true) => {
                let mut why = Vec::new();
                if d.p95 > limit {
                    why.push(format!("Connect-added p95 {:.1} ms > {limit} ms", d.p95));
                }
                if errors > 0 {
                    why.push(format!("{errors} requests did not succeed"));
                }
                if unmatched > 0 {
                    why.push(format!("{unmatched} successes had no audit event"));
                }
                Gate {
                    limit_p95_ms: limit,
                    passed: Some(why.is_empty()),
                    reason: if why.is_empty() {
                        format!(
                            "Connect-added p95 {:.1} ms <= {limit} ms, every request succeeded",
                            d.p95
                        )
                    } else {
                        why.join("; ")
                    },
                }
            }
        };

        let measured_s = self.wall.as_secs_f64();
        Report {
            label: self.args.label.clone(),
            target: self.target.clone(),
            started_unix_ms: self.started_unix_ms,
            host: Host {
                os: std::env::consts::OS,
                arch: std::env::consts::ARCH,
                cpus: std::thread::available_parallelism().map_or(0, |n| n.get()),
                bench_build: if cfg!(debug_assertions) {
                    "debug"
                } else {
                    "release"
                },
            },
            concurrency: self.args.concurrency,
            warmup_s: self.args.warmup.as_secs(),
            measured_s,
            requests: self.samples.len(),
            throughput_per_s: if measured_s > 0.0 {
                ok.len() as f64 / measured_s
            } else {
                0.0
            },
            statuses,
            client_ms,
            source_ms,
            connect_added_ms,
            connect_in_process_ms,
            unmatched,
            timeline,
            gate,
        }
    }
}

pub fn text(r: &Report) -> String {
    let mut o = String::new();
    let line = |o: &mut String, s: String| {
        o.push_str(&s);
        o.push('\n');
    };
    line(
        &mut o,
        format!(
            "\n{}: {} workers, {:.0} s measured after {} s warm-up, {} CPUs, {} {}",
            r.label, r.concurrency, r.measured_s, r.warmup_s, r.host.cpus, r.host.os, r.host.arch
        ),
    );
    let statuses: Vec<String> = r
        .statuses
        .iter()
        .map(|(s, n)| match s {
            0 => format!("no response {n}"),
            200 => format!("ok {n}"),
            429 => format!("rate_limited {n}"),
            s => format!("HTTP {s} {n}"),
        })
        .collect();
    line(
        &mut o,
        format!(
            "requests {}  ({:.0} ok/s)   {}",
            r.requests,
            r.throughput_per_s,
            statuses.join("  ")
        ),
    );
    line(
        &mut o,
        format!(
            "{:<22}{:>9}{:>9}{:>9}{:>9}{:>9}{:>9}   (ms, successful requests)",
            "", "mean", "p50", "p90", "p95", "p99", "max"
        ),
    );
    for (name, d, note) in [
        ("client latency", &r.client_ms, ""),
        ("source time", &r.source_ms, "  from the audit log"),
        ("Connect-added", &r.connect_added_ms, "  = client - source"),
        (
            "Connect in-process",
            &r.connect_in_process_ms,
            "  = server total - source",
        ),
    ] {
        if let Some(d) = d {
            line(
                &mut o,
                format!(
                    "{name:<22}{:>9.2}{:>9.2}{:>9.2}{:>9.2}{:>9.2}{:>9.2}{note}",
                    d.mean, d.p50, d.p90, d.p95, d.p99, d.max
                ),
            );
        }
    }
    if r.unmatched > 0 {
        line(
            &mut o,
            format!("{} successes had no audit event", r.unmatched),
        );
    }
    let fmt = |v: Option<f64>| v.map_or("-".to_string(), |v| format!("{v:.1}"));
    let tl: Vec<String> = r
        .timeline
        .iter()
        .map(|s| {
            format!(
                "{}s {}/{}{}",
                s.from_s,
                fmt(s.client_p95_ms),
                fmt(s.connect_added_p95_ms),
                if s.errors > 0 {
                    format!(" ({} err)", s.errors)
                } else {
                    String::new()
                }
            )
        })
        .collect();
    line(
        &mut o,
        format!("p95 client/Connect-added by interval: {}", tl.join(" | ")),
    );
    let verdict = match r.gate.passed {
        Some(true) => "PASS",
        Some(false) => "FAIL",
        None => "not judged",
    };
    line(
        &mut o,
        format!(
            "gate: {verdict}: {} (this host; the pilot's reference host is 8 vCPU / 32 GB)",
            r.gate.reason
        ),
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_percentiles() {
        let d = dist((1..=100).map(|i| i * 1000).collect()).unwrap();
        assert_eq!(
            (d.count, d.p50, d.p90, d.p95, d.p99, d.max),
            (100, 50.0, 90.0, 95.0, 99.0, 100.0)
        );
        assert_eq!(d.mean, 50.5);
        let one = dist(vec![2500]).unwrap();
        assert_eq!((one.p50, one.p99, one.max), (2.5, 2.5, 2.5));
        assert!(dist(vec![]).is_none());
    }

    fn args() -> Args {
        crate::parse_args(["--interval", "1"].iter().map(|s| s.to_string())).unwrap()
    }

    fn sample(at_ms: u32, ms: u32, status: u16, seq: u64) -> Sample {
        Sample {
            at_ms,
            micros: ms * 1000,
            status,
            seq,
        }
    }

    #[test]
    fn subtracts_source_time_and_judges_the_gate() {
        let a = args();
        let samples = vec![
            sample(0, 30, 200, 1),
            sample(10, 40, 200, 2),
            sample(1500, 50, 200, 3),
        ];
        // Source took 25 ms of each; the server's own total was 28 ms.
        let audit = (1..=3).map(|n| (n, (28_000, 25_000))).collect();
        let r = Run {
            args: &a,
            target: "t".into(),
            started_unix_ms: 0,
            wall: Duration::from_secs(2),
            samples,
            audit: Some(audit),
        }
        .report();
        assert_eq!(r.connect_added_ms.as_ref().unwrap().max, 25.0);
        assert_eq!(r.connect_in_process_ms.as_ref().unwrap().p50, 3.0);
        assert_eq!(r.timeline.len(), 2);
        assert_eq!(r.timeline[1].connect_added_p95_ms, Some(25.0));
        assert_eq!(r.gate.passed, Some(true));
        assert!(text(&r).contains("PASS"));
    }

    #[test]
    fn errors_unmatched_requests_or_no_audit_do_not_pass() {
        let a = args();
        let run = |samples: Vec<Sample>, audit: Option<HashMap<u64, (u64, u64)>>| {
            Run {
                args: &a,
                target: "t".into(),
                started_unix_ms: 0,
                wall: Duration::from_secs(1),
                samples,
                audit,
            }
            .report()
        };
        let audit: HashMap<_, _> = [(1, (1000, 0))].into();
        let r = run(
            vec![sample(0, 1, 200, 1), sample(0, 1, 429, 2)],
            Some(audit.clone()),
        );
        assert_eq!(r.gate.passed, Some(false));
        assert_eq!(r.statuses[&429], 1);
        let r = run(
            vec![sample(0, 1, 200, 1), sample(0, 1, 200, 9)],
            Some(audit),
        );
        assert_eq!((r.gate.passed, r.unmatched), (Some(false), 1));
        let r = run(vec![sample(0, 1, 200, 1)], None);
        assert_eq!(r.gate.passed, None);
        let slow: HashMap<_, _> = [(1, (1000, 0))].into();
        let r = run(vec![sample(0, 200, 200, 1)], Some(slow));
        assert_eq!(r.gate.passed, Some(false));
    }
}
