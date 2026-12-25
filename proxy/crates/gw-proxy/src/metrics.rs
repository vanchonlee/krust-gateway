//! Prometheus metrics, served in the text format at `/metrics` on
//! `GW_METRICS_PORT`.
//!
//! Written here rather than taken from a crate: Pingora 0.9 has no Prometheus
//! support, and the proxy needs only counters, gauges and histograms.
//! A series is created the first time its labels are seen. Labels are the
//! listener port, the route and the backend, which the controller bounds, and
//! the status code. Series of a deleted route stay until the pod restarts.
//! docs/metrics.md lists every metric.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use pingora::apps::http_app::ServeHttp;
use pingora::protocols::http::ServerSession;

use crate::limit;

pub static METRICS: LazyLock<Metrics> = LazyLock::new(Metrics::new);

/// Buckets per histogram, not counting the one above every bound.
const BUCKETS: usize = 14;

/// What a histogram measures: the upper bounds of its buckets.
pub trait Bounds {
    const BOUNDS: [f64; BUCKETS];
}

/// Latency, in seconds.
#[derive(Default)]
pub struct Seconds;
impl Bounds for Seconds {
    const BOUNDS: [f64; BUCKETS] = [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];
}

/// Short times, in seconds: the WAF's rules on one request.
#[derive(Default)]
pub struct ShortSeconds;
impl Bounds for ShortSeconds {
    const BOUNDS: [f64; BUCKETS] =
        [0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0];
}

/// How many of something: requests on a connection, streams open at once.
#[derive(Default)]
pub struct Count;
impl Bounds for Count {
    const BOUNDS: [f64; BUCKETS] =
        [1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1000.0, 2000.0, 5000.0, 10000.0, 100000.0];
}

pub struct Metrics {
    /// HTTP requests answered, by port, route, backend and status code. Code
    /// 0 means no response was sent: the client went away first.
    pub requests: Family<Counter>,
    /// Time from the request header to the end of the response, by port and route.
    pub duration: Family<Histogram<Seconds>>,
    /// Response body bytes sent to clients, by port and route.
    pub response_bytes: Family<Counter>,
    /// HTTP requests by port and the protocol the client spoke ("HTTP/1.1"
    /// or "HTTP/2"); see [`Metrics::protocols`].
    protocols: Family<Counter>,
    /// Client connections accepted on HTTP and HTTPS ports, by port; on an
    /// HTTPS port before the TLS handshake.
    pub client_connections: Family<Counter>,
    /// Client connections open now, by port.
    pub client_connections_open: Family<Gauge>,
    /// Connections the proxy closed, for a limit or a failed TLS
    /// handshake, by port and reason.
    pub client_connections_closed: Family<Counter>,
    /// Requests served on a client connection, by port and protocol ("none"
    /// when it closed without one), recorded when the connection closes.
    pub connection_requests: Family<Histogram<Count>>,
    /// Most streams open at once on an HTTP/2 connection, by port, recorded
    /// when the connection closes.
    pub http2_peak_streams: Family<Histogram<Count>>,
    /// Attempts after the first, by port and route.
    pub retries: Family<Counter>,
    /// Backend connections taken for a request attempt, by backend and
    /// whether the connection was reused ("true") or opened for it ("false").
    upstream_connections: Family<Counter>,
    /// Attempts that failed before a backend connection was ready (refused,
    /// timed out, TLS handshake failed, certificate not the one the
    /// BackendTLSPolicy asks for), by backend.
    pub upstream_connect_failures: Family<Counter>,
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
    /// Requests of route rules with a WAF profile, by port, route and
    /// result: "allowed", "denied", "detected" (DetectionOnly: would have
    /// been denied), "unavailable" (the profile is not compiled: 503) or
    /// "error" (the rules engine panicked: 500, forwarded in DetectionOnly).
    pub waf_requests: Family<Counter>,
    /// Requests each rule matched, by rule ID and the request's result.
    pub waf_rule_matches: Family<Counter>,
    /// Request bodies forwarded uninspected, by port, route and reason
    /// ("too_large" or "unknown_length").
    pub waf_bodies_not_inspected: Family<Counter>,
    /// Time spent running the rules on a request, by port and route.
    pub waf_duration: Family<Histogram<ShortSeconds>>,
    /// Requests that WAF rules being tried out were run on, by how their
    /// verdict compares with that of the rules in force: "same",
    /// "newly_denied", "no_longer_denied" or "error".
    pub waf_trial_requests: Family<Counter>,
    /// Looks for a new WAF rule bundle, by result: "updated", "unchanged",
    /// "refused" (its signature, age or rules) or "error" (not fetched).
    pub waf_bundle_fetches: Family<Counter>,
    /// The WAF rules in force and being tried out: labels, and when they
    /// were signed.
    waf_rule_sets: RwLock<Vec<(String, u64)>>,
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
            protocols: Family::new(
                "gw_http_requests_by_protocol_total",
                "HTTP requests by the protocol the client spoke.",
                "counter",
            ),
            client_connections: Family::new(
                "gw_http_connections_total",
                "Client connections accepted on HTTP and HTTPS ports, before the TLS handshake if there is one.",
                "counter",
            ),
            client_connections_open: Family::new("gw_http_connections_open", "Client connections open now.", "gauge"),
            client_connections_closed: Family::new(
                "gw_http_connections_closed_total",
                "Client connections the proxy closed: no request in time, idle, a header without end, a request that stalled, evicted to make room, or a failed TLS handshake.",
                "counter",
            ),
            connection_requests: Family::new(
                "gw_http_connection_requests",
                "Requests (HTTP/2: streams) served on a client connection, recorded when it closes.",
                "histogram",
            ),
            http2_peak_streams: Family::new(
                "gw_http2_connection_peak_streams",
                "Most streams open at once on an HTTP/2 client connection, recorded when it closes.",
                "histogram",
            ),
            retries: Family::new("gw_http_retries_total", "Attempts after a request's first.", "counter"),
            upstream_connections: Family::new(
                "gw_upstream_connections_total",
                "Backend connections taken for a request attempt: opened for it (reused=\"false\") or reused.",
                "counter",
            ),
            upstream_connect_failures: Family::new(
                "gw_upstream_connect_failures_total",
                "Attempts that failed before a backend connection was ready.",
                "counter",
            ),
            rejected: Family::new(
                "gw_overload_rejected_total",
                "Requests (503), connections (closed) and UDP sessions (dropped) refused at the in-flight or connection limit.",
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
            waf_requests: Family::new("gw_waf_requests_total", "Requests the WAF inspected, by result.", "counter"),
            waf_rule_matches: Family::new(
                "gw_waf_rule_matches_total",
                "Requests a WAF rule matched, by rule ID and the request's result.",
                "counter",
            ),
            waf_bodies_not_inspected: Family::new(
                "gw_waf_bodies_not_inspected_total",
                "Request bodies forwarded without the WAF reading them: too large, or of unknown length.",
                "counter",
            ),
            waf_duration: Family::new(
                "gw_waf_inspection_duration_seconds",
                "Time spent running the WAF's rules on a request, not counting waiting for its body.",
                "histogram",
            ),
            waf_trial_requests: Family::new(
                "gw_waf_trial_requests_total",
                "Requests WAF rules being tried out were run on, by verdict compared with the rules in force.",
                "counter",
            ),
            waf_bundle_fetches: Family::new("gw_waf_bundle_fetches_total", "Looks for a new WAF rule bundle, by result.", "counter"),
            waf_rule_sets: RwLock::default(),
        }
    }

    /// The request counters of a port's two protocols, HTTP/1.1 first, for
    /// the port's proxy to keep: they count every request.
    pub fn protocols(&self, port: u16) -> [Arc<Counter>; 2] {
        let port = port.to_string();
        ["HTTP/1.1", "HTTP/2"].map(|p| self.protocols.with(&labels(&[("port", &port), ("protocol", p)])))
    }

    /// Counts a backend connection taken for an attempt. Called for every
    /// attempt, so each thread keeps the two counters of a backend at hand
    /// rather than building the labels and looking them up.
    pub fn upstream_connection(&self, backend: &str, reused: bool) {
        thread_local! {
            static BY_BACKEND: RefCell<HashMap<String, [Arc<Counter>; 2]>> = RefCell::default();
        }
        BY_BACKEND.with_borrow_mut(|m| {
            if let Some(c) = m.get(backend) {
                return c[usize::from(reused)].inc();
            }
            let series = |reused| self.upstream_connections.with(&labels(&[("backend", backend), ("reused", reused)]));
            let c = [series("false"), series("true")];
            c[usize::from(reused)].inc();
            m.insert(backend.to_string(), c);
        });
    }

    /// Replaces the WAF rule sets shown.
    #[cfg(feature = "waf")]
    pub fn set_waf_rule_sets(&self, sets: Vec<(String, u64)>) {
        *self.waf_rule_sets.write().unwrap_or_else(|e| e.into_inner()) = sets;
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
        self.protocols.render(&mut out);
        self.client_connections.render(&mut out);
        self.client_connections_open.render(&mut out);
        self.client_connections_closed.render(&mut out);
        self.connection_requests.render(&mut out);
        self.http2_peak_streams.render(&mut out);
        self.retries.render(&mut out);
        self.upstream_connections.render(&mut out);
        self.upstream_connect_failures.render(&mut out);
        self.rejected.render(&mut out);
        self.connections.render(&mut out);
        self.mirrors.render(&mut out);
        self.config_updates.render(&mut out);
        self.waf_requests.render(&mut out);
        self.waf_rule_matches.render(&mut out);
        self.waf_bodies_not_inspected.render(&mut out);
        self.waf_duration.render(&mut out);
        self.waf_trial_requests.render(&mut out);
        self.waf_bundle_fetches.render(&mut out);
        out.push_str(
            "# HELP gw_waf_rule_set_created_timestamp_seconds When the WAF rules were signed; 0 for the image's.\n\
             # TYPE gw_waf_rule_set_created_timestamp_seconds gauge\n",
        );
        for (labels, created) in self.waf_rule_sets.read().unwrap_or_else(|e| e.into_inner()).iter() {
            let _ = writeln!(out, "gw_waf_rule_set_created_timestamp_seconds{{{labels}}} {created}");
        }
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

/// A value that goes up and down.
#[derive(Default)]
pub struct Gauge(AtomicU64);

impl Gauge {
    pub fn inc(&self) {
        self.0.fetch_add(1, Relaxed);
    }
    /// Must follow an `inc`.
    pub fn dec(&self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

#[derive(Default)]
pub struct Histogram<B> {
    /// Observations per bucket, not cumulative; the last is above every bound.
    buckets: [AtomicU64; BUCKETS + 1],
    /// Sum of the observations, in millionths.
    sum_micros: AtomicU64,
    bounds: PhantomData<B>,
}

impl<B: Bounds> Histogram<B> {
    fn add(&self, v: f64, micros: u64) {
        let i = B::BOUNDS.iter().position(|b| v <= *b).unwrap_or(BUCKETS);
        self.buckets[i].fetch_add(1, Relaxed);
        self.sum_micros.fetch_add(micros, Relaxed);
    }
}

/// Bounds in seconds.
pub trait Time: Bounds {}
impl Time for Seconds {}
impl Time for ShortSeconds {}

impl<B: Time> Histogram<B> {
    pub fn observe(&self, d: Duration) {
        self.add(d.as_secs_f64(), d.as_micros() as u64);
    }
}

impl Histogram<Count> {
    pub fn observe(&self, n: u64) {
        self.add(n as f64, n.saturating_mul(1_000_000));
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

impl Render for Gauge {
    fn render(&self, name: &str, labels: &str, out: &mut String) {
        let _ = writeln!(out, "{name}{{{labels}}} {}", self.0.load(Relaxed));
    }
}

impl<B: Bounds> Render for Histogram<B> {
    fn render(&self, name: &str, labels: &str, out: &mut String) {
        let sep = if labels.is_empty() { "" } else { "," };
        let mut total = 0;
        for (i, b) in self.buckets.iter().enumerate() {
            total += b.load(Relaxed);
            let le = B::BOUNDS.get(i).map_or("+Inf".to_string(), |b| b.to_string());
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
        let h: Family<Histogram<Seconds>> = Family::new("t_seconds", "Test.", "histogram");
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

    #[test]
    fn renders_gauges_and_counts() {
        let g: Family<Gauge> = Family::new("t_open", "Test.", "gauge");
        let open = g.with(&labels(&[("port", "80")]));
        open.inc();
        open.inc();
        open.dec();
        let h: Family<Histogram<Count>> = Family::new("t_requests", "Test.", "histogram");
        let s = h.with(&labels(&[("port", "80")]));
        for n in [0, 1, 3, 250_000] {
            s.observe(n);
        }
        let mut out = String::new();
        g.render(&mut out);
        h.render(&mut out);
        assert!(out.contains("# TYPE t_open gauge\nt_open{port=\"80\"} 1\n"), "{out}");
        assert!(out.contains("t_requests_bucket{port=\"80\",le=\"1\"} 2\n"), "{out}");
        assert!(out.contains("t_requests_bucket{port=\"80\",le=\"5\"} 3\n"), "{out}");
        assert!(out.contains("t_requests_bucket{port=\"80\",le=\"100000\"} 3\n"), "{out}");
        assert!(out.contains("t_requests_bucket{port=\"80\",le=\"+Inf\"} 4\n"), "{out}");
        assert!(out.contains("t_requests_sum{port=\"80\"} 250004\n"), "{out}");
    }
}
