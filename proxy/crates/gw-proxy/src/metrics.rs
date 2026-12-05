//! Prometheus metrics, served in the text format at `/metrics` on
//! `GW_METRICS_PORT`.
//!
//! Written here rather than taken from a crate: Pingora 0.9 has no Prometheus
//! support, and the proxy needs only counters, two gauges and one histogram.
//! A series is created the first time its labels are seen. Labels are the
//! listener port, the route and the backend, which the controller bounds, and
//! the status code. Series of a deleted route stay until the pod restarts.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use pingora::apps::http_app::ServeHttp;
use pingora::protocols::http::ServerSession;

use crate::limit;

pub static METRICS: LazyLock<Metrics> = LazyLock::new(Metrics::new);

/// Upper bounds of the latency buckets, in seconds.
const BUCKETS: [f64; 14] = [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];

pub struct Metrics {
    /// HTTP requests answered, by port, route, backend and status code. Code
    /// 0 means no response was sent: the client went away first.
    pub requests: Family<Counter>,
    /// Time from the request header to the end of the response, by port and route.
    pub duration: Family<Histogram>,
    /// Response body bytes sent to clients, by port and route.
    pub response_bytes: Family<Counter>,
    /// Requests, connections and UDP sessions refused because the in-flight
    /// limit was reached, by port and kind ("http", "tls", "tcp" or "udp").
    pub rejected: Family<Counter>,
    /// Connections to TLS and TCP ports and UDP sessions, by port, mode
    /// ("passthrough", "terminate", "tcp", "udp"; "tls" before the SNI is
    /// known) and outcome.
    pub connections: Family<Counter>,
    /// Request copies sent to mirror backends, by backend and result: "sent"
    /// (response read), "error", or skipped as "overloaded" or "no_endpoint".
    pub mirrors: Family<Counter>,
    /// Configuration updates from the controller, by result ("applied" or "refused").
    pub config_updates: Family<Counter>,
    /// When the last update was applied, in seconds since the epoch.
    pub config_applied_at: Counter,
    /// Access log lines dropped because stdout was not read fast enough.
    pub access_log_dropped: Counter,
}

impl Metrics {
    fn new() -> Self {
        Self {
            requests: Family::new("gw_http_requests_total", "HTTP requests answered.", "counter"),
            duration: Family::new(
                "gw_http_request_duration_seconds",
                "Time from the request header to the end of the response.",
                "histogram",
            ),
            response_bytes: Family::new("gw_http_response_body_bytes_total", "Response body bytes sent to clients.", "counter"),
            rejected: Family::new(
                "gw_overload_rejected_total",
                "Requests (503), connections (closed) and UDP sessions (dropped) refused at the in-flight limit.",
                "counter",
            ),
            connections: Family::new(
                "gw_stream_connections_total",
                "Connections to TLS and TCP ports and UDP sessions, by mode and outcome.",
                "counter",
            ),
            mirrors: Family::new("gw_mirror_requests_total", "Request copies sent to mirror backends.", "counter"),
            config_updates: Family::new("gw_config_updates_total", "Configuration updates from the controller.", "counter"),
            config_applied_at: Counter::default(),
            access_log_dropped: Counter::default(),
        }
    }

    pub fn config_applied(&self) {
        self.config_updates.with(&labels(&[("result", "applied")])).inc();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        self.config_applied_at.0.store(now, Relaxed);
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(16 * 1024);
        self.requests.render(&mut out);
        self.duration.render(&mut out);
        self.response_bytes.render(&mut out);
        self.rejected.render(&mut out);
        self.connections.render(&mut out);
        self.mirrors.render(&mut out);
        self.config_updates.render(&mut out);
        let _ = write!(
            out,
            "# HELP gw_access_log_dropped_total Access log lines dropped because stdout was not read fast enough.\n\
             # TYPE gw_access_log_dropped_total counter\ngw_access_log_dropped_total {}\n",
            self.access_log_dropped.get()
        );
        let (in_flight, max) = limit::state();
        gauge(&mut out, "gw_in_flight", "HTTP requests, TLS and TCP connections and UDP sessions in progress.", in_flight);
        gauge(&mut out, "gw_in_flight_limit", "In-flight limit; 0 means none.", max);
        gauge(
            &mut out,
            "gw_config_last_applied_timestamp_seconds",
            "When the last configuration update was applied.",
            self.config_applied_at.get(),
        );
        out
    }
}

fn gauge(out: &mut String, name: &str, help: &str, v: u64) {
    let _ = write!(out, "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {v}\n");
}

/// Renders a label set, e.g. `port="80",code="200"`.
pub fn labels(pairs: &[(&str, &str)]) -> String {
    let mut s = String::new();
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(k);
        s.push_str("=\"");
        for c in v.chars() {
            match c {
                '\\' => s.push_str("\\\\"),
                '"' => s.push_str("\\\""),
                '\n' => s.push_str("\\n"),
                c => s.push(c),
            }
        }
        s.push('"');
    }
    s
}

#[derive(Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn inc(&self) {
        self.add(1);
    }
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Relaxed);
    }
    fn get(&self) -> u64 {
        self.0.load(Relaxed)
    }
}

#[derive(Default)]
pub struct Histogram {
    /// Observations per bucket, not cumulative; the last is above every bound.
    buckets: [AtomicU64; BUCKETS.len() + 1],
    sum_micros: AtomicU64,
}

impl Histogram {
    pub fn observe(&self, d: Duration) {
        let s = d.as_secs_f64();
        let i = BUCKETS.iter().position(|b| s <= *b).unwrap_or(BUCKETS.len());
        self.buckets[i].fetch_add(1, Relaxed);
        self.sum_micros.fetch_add(d.as_micros() as u64, Relaxed);
    }
}

/// The series of one metric, keyed by their rendered labels.
pub struct Family<V> {
    name: &'static str,
    help: &'static str,
    kind: &'static str,
    series: RwLock<BTreeMap<String, Arc<V>>>,
}

impl<V: Default + Render> Family<V> {
    fn new(name: &'static str, help: &'static str, kind: &'static str) -> Self {
        Self { name, help, kind, series: RwLock::default() }
    }

    /// The series with these labels (from [`labels`]), created if new.
    pub fn with(&self, labels: &str) -> Arc<V> {
        if let Some(v) = self.series.read().unwrap_or_else(|e| e.into_inner()).get(labels) {
            return v.clone();
        }
        self.series.write().unwrap_or_else(|e| e.into_inner()).entry(labels.to_string()).or_default().clone()
    }

    fn render(&self, out: &mut String) {
        let _ = write!(out, "# HELP {} {}\n# TYPE {} {}\n", self.name, self.help, self.name, self.kind);
        for (labels, v) in self.series.read().unwrap_or_else(|e| e.into_inner()).iter() {
            v.render(self.name, labels, out);
        }
    }
}

pub trait Render {
    fn render(&self, name: &str, labels: &str, out: &mut String);
}

impl Render for Counter {
    fn render(&self, name: &str, labels: &str, out: &mut String) {
        let _ = writeln!(out, "{name}{{{labels}}} {}", self.get());
    }
}

impl Render for Histogram {
    fn render(&self, name: &str, labels: &str, out: &mut String) {
        let sep = if labels.is_empty() { "" } else { "," };
        let mut total = 0;
        for (i, b) in self.buckets.iter().enumerate() {
            total += b.load(Relaxed);
            let le = BUCKETS.get(i).map_or("+Inf".to_string(), |b| b.to_string());
            let _ = writeln!(out, "{name}_bucket{{{labels}{sep}le=\"{le}\"}} {total}");
        }
        let sum = self.sum_micros.load(Relaxed) as f64 / 1e6;
        let _ = writeln!(out, "{name}_sum{{{labels}}} {sum}");
        let _ = writeln!(out, "{name}_count{{{labels}}} {total}");
    }
}

/// Serves `/metrics`; every other path is 404.
pub struct MetricsApp;

#[async_trait]
impl ServeHttp for MetricsApp {
    async fn response(&self, session: &mut ServerSession) -> http::Response<Vec<u8>> {
        let (status, body, kind) = if session.req_header().uri.path() == "/metrics" {
            (200, METRICS.render().into_bytes(), "text/plain; version=0.0.4")
        } else {
            (404, b"not found\n".to_vec(), "text/plain")
        };
        http::Response::builder()
            .status(status)
            .header(http::header::CONTENT_TYPE, kind)
            .header(http::header::CONTENT_LENGTH, body.len())
            .body(body)
            .expect("valid response")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_counters_and_cumulative_buckets() {
        let f: Family<Counter> = Family::new("t_total", "Test.", "counter");
        f.with(&labels(&[("port", "80"), ("route", "ns/a\"b")])).add(3);
        let h: Family<Histogram> = Family::new("t_seconds", "Test.", "histogram");
        let s = h.with(&labels(&[("port", "80")]));
        s.observe(Duration::from_micros(500));
        s.observe(Duration::from_millis(30));
        s.observe(Duration::from_secs(60));
        let mut out = String::new();
        f.render(&mut out);
        h.render(&mut out);
        assert!(out.contains("t_total{port=\"80\",route=\"ns/a\\\"b\"} 3\n"), "{out}");
        assert!(out.contains("t_seconds_bucket{port=\"80\",le=\"0.001\"} 1\n"), "{out}");
        assert!(out.contains("t_seconds_bucket{port=\"80\",le=\"0.05\"} 2\n"), "{out}");
        assert!(out.contains("t_seconds_bucket{port=\"80\",le=\"30\"} 2\n"), "{out}");
        assert!(out.contains("t_seconds_bucket{port=\"80\",le=\"+Inf\"} 3\n"), "{out}");
        assert!(out.contains("t_seconds_count{port=\"80\"} 3\n"), "{out}");
    }
}
