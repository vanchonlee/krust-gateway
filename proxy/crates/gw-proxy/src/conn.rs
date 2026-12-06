//! Client connections to HTTP and HTTPS ports: how many are open, and how
//! many requests each one served.
//!
//! Pingora's proxy hooks see requests, not connections. So the proxy app of
//! a port is wrapped in [`Counted`]: Pingora calls its `process_new` once per
//! accepted connection (after the TLS handshake, if there is one) and that
//! call returns when the connection is done, whether it spoke HTTP/1.1 or
//! HTTP/2.
//!
//! A request then has to find its connection. HTTP/1.1 requests are served
//! by the task that runs `process_new`, so the connection is a task-local
//! there. HTTP/2 streams get tasks of their own and look the connection up
//! by its socket digest, which Pingora shares between a connection and every
//! request on it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, RwLock};

use async_trait::async_trait;
use pingora::apps::ServerApp;
use pingora::protocols::{Digest, Stream};
use pingora::server::ShutdownWatch;

use crate::metrics::{METRICS, labels};

/// The connections in progress, by the address of their socket digest;
/// `process_new` holds the digest, so the address is not reused meanwhile.
static OPEN: LazyLock<RwLock<HashMap<usize, Arc<Conn>>>> = LazyLock::new(RwLock::default);

tokio::task_local! {
    /// The connection the task is serving.
    static CURRENT: Arc<Conn>;
}

/// One client connection. Its totals are recorded when the connection and
/// the last request on it are gone.
struct Conn {
    port: u16,
    requests: AtomicU64,
    /// Requests in progress, and the most there were at once.
    active: AtomicU64,
    peak: AtomicU64,
    http2: AtomicBool,
}

impl Conn {
    fn new(port: u16) -> Self {
        Self {
            port,
            requests: AtomicU64::new(0),
            active: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            http2: AtomicBool::new(false),
        }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let port = self.port.to_string();
        let requests = self.requests.load(Relaxed);
        let http2 = self.http2.load(Relaxed);
        let protocol = match (requests, http2) {
            (0, _) => "none",
            (_, true) => "HTTP/2",
            (_, false) => "HTTP/1.1",
        };
        METRICS.connection_requests.with(&labels(&[("port", &port), ("protocol", protocol)])).observe(requests);
        if http2 {
            METRICS.http2_peak_streams.with(&labels(&[("port", &port)])).observe(self.peak.load(Relaxed));
        }
    }
}

/// A request in progress on a tracked connection; dropped when it ends.
pub struct Request(Arc<Conn>);

impl Drop for Request {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}

/// Counts a request on its connection. None when the connection is not
/// tracked: it has no socket digest, or it closed before the request's task
/// got here.
pub fn request(digest: Option<&Digest>, http2: bool) -> Option<Request> {
    let conn = if http2 {
        let key = Arc::as_ptr(digest?.socket_digest.as_ref()?) as usize;
        OPEN.read().unwrap_or_else(|e| e.into_inner()).get(&key)?.clone()
    } else {
        CURRENT.try_with(Arc::clone).ok()?
    };
    conn.requests.fetch_add(1, Relaxed);
    if http2 {
        conn.http2.store(true, Relaxed);
    }
    let active = conn.active.fetch_add(1, Relaxed) + 1;
    conn.peak.fetch_max(active, Relaxed);
    Some(Request(conn))
}

/// Takes a connection out of [`OPEN`] when Pingora is done with it, also
/// when its task is cancelled at shutdown.
struct Closing {
    key: usize,
    port: u16,
}

impl Drop for Closing {
    fn drop(&mut self) {
        OPEN.write().unwrap_or_else(|e| e.into_inner()).remove(&self.key);
        METRICS.client_connections_open.with(&labels(&[("port", &self.port.to_string())])).dec();
    }
}

/// An app that counts the connections Pingora hands to it.
pub struct Counted<A> {
    port: u16,
    app: Arc<A>,
}

impl<A> Counted<A> {
    pub fn new(port: u16, app: A) -> Self {
        Self { port, app: Arc::new(app) }
    }
}

#[async_trait]
impl<A: ServerApp + Send + Sync + 'static> ServerApp for Counted<A> {
    async fn process_new(self: &Arc<Self>, stream: Stream, shutdown: &ShutdownWatch) -> Option<Stream> {
        let port = labels(&[("port", &self.port.to_string())]);
        METRICS.client_connections.with(&port).inc();
        // Held until the connection is done: see OPEN.
        let Some(digest) = stream.get_socket_digest() else {
            return self.app.process_new(stream, shutdown).await;
        };
        let conn = Arc::new(Conn::new(self.port));
        let key = Arc::as_ptr(&digest) as usize;
        OPEN.write().unwrap_or_else(|e| e.into_inner()).insert(key, conn.clone());
        METRICS.client_connections_open.with(&port).inc();
        let _closing = Closing { key, port: self.port };
        CURRENT.scope(conn, self.app.process_new(stream, shutdown)).await
    }

    async fn cleanup(&self) {
        self.app.cleanup().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingora::protocols::SocketDigest;

    fn digest() -> Digest {
        Digest { socket_digest: Some(Arc::new(SocketDigest::from_raw_fd(-1))), ..Digest::default() }
    }

    fn track(d: &Digest, port: u16) -> Closing {
        let key = Arc::as_ptr(d.socket_digest.as_ref().unwrap()) as usize;
        OPEN.write().unwrap().insert(key, Arc::new(Conn::new(port)));
        METRICS.client_connections_open.with(&labels(&[("port", &port.to_string())])).inc();
        Closing { key, port }
    }

    #[test]
    fn records_requests_and_peak_when_the_connection_and_its_requests_are_gone() {
        let d = digest();
        let closing = track(&d, 60001);
        let a = request(Some(&d), true).expect("tracked");
        let b = request(Some(&d), true).expect("tracked");
        drop(a);
        let c = request(Some(&d), true).expect("tracked");
        drop(closing);
        assert!(request(Some(&d), true).is_none(), "the connection is closed");
        let out = METRICS.render();
        assert!(out.contains("gw_http_connections_open{port=\"60001\"} 0\n"), "{out}");
        assert!(!out.contains("gw_http_connection_requests_count{port=\"60001\""), "recorded with requests in progress");
        drop((b, c));
        let out = METRICS.render();
        assert!(out.contains("gw_http_connection_requests_sum{port=\"60001\",protocol=\"HTTP/2\"} 3\n"), "{out}");
        assert!(out.contains("gw_http2_connection_peak_streams_bucket{port=\"60001\",le=\"2\"} 1\n"), "{out}");
        assert!(out.contains("gw_http2_connection_peak_streams_bucket{port=\"60001\",le=\"1\"} 0\n"), "{out}");
    }

    #[test]
    fn a_connection_without_requests_has_no_protocol() {
        let d = digest();
        drop(track(&d, 60002));
        let out = METRICS.render();
        assert!(out.contains("gw_http_connection_requests_count{port=\"60002\",protocol=\"none\"} 1\n"), "{out}");
        assert!(!out.contains("gw_http2_connection_peak_streams_count{port=\"60002\""), "{out}");
    }

    #[test]
    fn an_http1_request_counts_on_the_connection_of_its_task() {
        CURRENT.sync_scope(Arc::new(Conn::new(60003)), || {
            drop(request(None, false).expect("tracked"));
            drop(request(None, false).expect("tracked"));
        });
        let out = METRICS.render();
        assert!(out.contains("gw_http_connection_requests_sum{port=\"60003\",protocol=\"HTTP/1.1\"} 2\n"), "{out}");
        assert!(!out.contains("gw_http2_connection_peak_streams_count{port=\"60003\""), "{out}");
    }

    #[test]
    fn a_request_without_a_tracked_connection_is_not_counted() {
        assert!(request(None, false).is_none());
        assert!(request(None, true).is_none());
        assert!(request(Some(&Digest::default()), true).is_none());
        assert!(request(Some(&digest()), true).is_none());
    }
}
