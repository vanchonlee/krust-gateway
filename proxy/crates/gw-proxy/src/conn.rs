//! Client connections to HTTP and HTTPS ports: how many are open, and how
//! many requests each one served.
//!
//! Pingora's proxy hooks see requests, not connections. So the proxy app of
//! a port is wrapped in [`Counted`]: Pingora calls its `process_new` once per
//! accepted connection (after the TLS handshake, if there is one) and that
//! call returns when the connection is done, whether it spoke HTTP/1.1 or
//! HTTP/2.
//!
//! The wrapper also decides what a connection to a plain port speaks, see
//! [`first_bytes`], and how long a connection may stay and how many there
//! may be, see [`Limits`]: Pingora leaves both to the application.
//!
//! A request then has to find its connection. HTTP/1.1 requests are served
//! by the task that runs `process_new`, so the connection is a task-local
//! there. HTTP/2 streams get tasks of their own and look the connection up
//! by its socket digest, which Pingora shares between a connection and every
//! request on it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use log::debug;
use pingora::apps::ServerApp;
use pingora::protocols::l4::stream::Stream as TcpStream;
use pingora::protocols::{Digest, Stream};
use pingora::server::ShutdownWatch;
use tokio::io::AsyncReadExt;
use tokio::sync::Notify;

use crate::metrics::{METRICS, labels};

/// The connections in progress, by the address of their socket digest;
/// `process_new` holds the digest, so the address is not reused meanwhile.
static OPEN: LazyLock<RwLock<HashMap<usize, Arc<Conn>>>> = LazyLock::new(RwLock::default);

tokio::task_local! {
    /// The connection the task is serving.
    static CURRENT: Arc<Conn>;
}

/// What client connections are allowed. A connection costs memory whether
/// it does anything or not (about 64 KiB, most of it Pingora's read
/// buffer), and Pingora neither closes one that is quiet nor counts them.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// How long a new connection has for the header of its first request.
    /// Zero for no limit.
    pub first_request: Duration,
    /// How long an HTTP/1.1 connection may be without a request in
    /// progress after its first. Zero for no limit. HTTP/2 connections have
    /// Pingora's idle timeout instead, which tells the client (GOAWAY).
    pub idle: Duration,
    /// Most connections open at once, over all ports; 0 for no limit.
    pub max: usize,
}

/// Memory allowed per connection for the default of [`Limits::max`]: four
/// times what a quiet one was measured to take (20,000 of them: 1.2 GiB),
/// because the requests of the in-flight limit need their share too.
pub const BYTES_PER_CONNECTION: u64 = 256 * 1024;

/// The default for [`Limits::max`] for a container memory limit; no limit
/// without one.
pub fn default_max(memory_limit: Option<u64>) -> usize {
    memory_limit.map_or(0, |m| (m / BYTES_PER_CONNECTION).max(1) as usize)
}

/// A clock in milliseconds. It starts an hour in, so that tests can write a
/// time before the process started.
fn now() -> u64 {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    3_600_000 + START.elapsed().as_millis() as u64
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
    /// When the connection last went from a request in progress to none, or
    /// was accepted: see [`now`].
    quiet_since: AtomicU64,
    /// Chosen to make room for a new connection, and how it is told.
    evicted: AtomicBool,
    evict: Notify,
}

impl Conn {
    fn new(port: u16) -> Self {
        Self {
            port,
            requests: AtomicU64::new(0),
            active: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            http2: AtomicBool::new(false),
            quiet_since: AtomicU64::new(now()),
            evicted: AtomicBool::new(false),
            evict: Notify::new(),
        }
    }

    /// How long the connection has had no request in progress; None while
    /// it has one.
    fn quiet(&self) -> Option<Duration> {
        let since = self.quiet_since.load(Relaxed);
        (self.active.load(Relaxed) == 0).then(|| Duration::from_millis(now().saturating_sub(since)))
    }

    /// Resolves when the connection has had no request in progress for
    /// longer than `limits` allow, with the reason for the metrics. It is
    /// dropped with the connection otherwise.
    ///
    /// A request counts from the end of its header, so this is also the
    /// limit for a client that sends a header a byte at a time: Pingora's
    /// own timeout starts again with every byte.
    async fn overstays(&self, limits: Limits) -> &'static str {
        loop {
            let (limit, reason) = match self.requests.load(Relaxed) {
                0 => (limits.first_request, "no_request"),
                _ if self.http2.load(Relaxed) => return std::future::pending().await,
                _ => (limits.idle, "idle"),
            };
            let wait = match self.quiet() {
                // Nothing to enforce now; look again when that may have changed.
                _ if limit.is_zero() => RECHECK,
                Some(quiet) if quiet >= limit => return reason,
                Some(quiet) => limit - quiet,
                None => limit,
            };
            tokio::time::sleep(wait).await;
        }
    }
}

/// How often a connection without a limit is looked at again: its first
/// request ends the time of one limit and starts the other's.
const RECHECK: Duration = Duration::from_secs(30);

/// How long a connection must have been quiet before it can be closed to
/// make room: a client that just connected, or just got its response, is
/// about to send a request.
const SETTLED: Duration = Duration::from_secs(1);

/// Closes one connection that has no request in progress, to make room for
/// a new one. False when every connection is busy or has only just come.
fn evict_one() -> bool {
    let open = OPEN.read().unwrap_or_else(|e| e.into_inner());
    let victim = open.values().find(|c| c.quiet().is_some_and(|q| q >= SETTLED) && !c.evicted.swap(true, Relaxed));
    victim.is_some_and(|c| {
        c.evict.notify_one();
        true
    })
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
        // Before the count: nobody may see "quiet" with the old time.
        self.0.quiet_since.store(now(), Relaxed);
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

/// For [`first_bytes`] when its caller ends the wait.
const NO_LIMIT: Duration = Duration::from_secs(24 * 3600);

/// What an HTTP/2 connection opens with.
const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Reads the start of a connection to a plain port and says whether it is
/// the HTTP/2 preface; what was read is put back for the app to read again.
/// An error when the client sends nothing within `limit`.
///
/// Pingora can tell the two apart itself, but it waits for 24 bytes to do
/// so, without a time limit: a client that sends nothing keeps its
/// connection forever, and a request shorter than the preface, such as
/// `GET / HTTP/1.0` without headers, is never answered. Here the wait ends
/// with the first byte that is not the preface's.
async fn first_bytes(stream: &mut TcpStream, limit: Duration) -> std::io::Result<bool> {
    let mut buf = [0; PREFACE.len()];
    let mut n = 0;
    let read = async {
        while n < buf.len() && buf[..n] == PREFACE[..n] {
            match stream.read(&mut buf[n..]).await? {
                0 => break,
                more => n += more,
            }
        }
        Ok::<_, std::io::Error>(())
    };
    let result = tokio::time::timeout(limit, read).await;
    stream.rewind(&buf[..n]);
    result.map_err(|_| std::io::ErrorKind::TimedOut)??;
    Ok(buf[..n] == PREFACE[..])
}

/// An app that counts the connections Pingora hands to it, and keeps them
/// within [`Limits`].
pub struct Counted<A> {
    port: u16,
    app: Arc<A>,
    /// On a plain port: the app for connections that open with the HTTP/2
    /// preface, while `app` gets the others.
    h2c: Option<Arc<A>>,
    limits: Limits,
}

impl<A: ServerApp + Send + Sync + 'static> Counted<A> {
    /// For a port where TLS says what a connection speaks.
    pub fn new(port: u16, app: A, limits: Limits) -> Self {
        Self { port, app: Arc::new(app), h2c: None, limits }
    }

    /// For a plain port. `http1` must not look for HTTP/2 itself and `h2c`
    /// must: each gets only connections of its kind.
    pub fn plain(port: u16, http1: A, h2c: A, limits: Limits) -> Self {
        Self { port, app: Arc::new(http1), h2c: Some(Arc::new(h2c)), limits }
    }

    /// Hands the connection to the app for what it speaks.
    async fn serve(&self, stream: Stream, shutdown: &ShutdownWatch) -> Option<Stream> {
        let Some(h2c) = &self.h2c else {
            return self.app.process_new(stream, shutdown).await;
        };
        // Connections to a plain port are TCP streams; anything else is
        // left to Pingora's own check.
        if !stream.as_any().is::<TcpStream>() {
            return h2c.process_new(stream, shutdown).await;
        }
        let mut tcp = stream.into_any().downcast::<TcpStream>().ok()?;
        // The caller ends the wait at the limit for the first request.
        let http2 = match first_bytes(&mut tcp, NO_LIMIT).await {
            Ok(http2) => http2,
            Err(e) => {
                debug!("port {}: connection closed before a request: {e}", self.port);
                return None;
            }
        };
        let app = if http2 { h2c } else { &self.app };
        app.process_new(tcp, shutdown).await
    }
}

#[async_trait]
impl<A: ServerApp + Send + Sync + 'static> ServerApp for Counted<A> {
    async fn process_new(self: &Arc<Self>, stream: Stream, shutdown: &ShutdownWatch) -> Option<Stream> {
        let number = self.port.to_string();
        let port = labels(&[("port", &number)]);
        METRICS.client_connections.with(&port).inc();
        // Held until the connection is done: see OPEN.
        let Some(digest) = stream.get_socket_digest() else {
            return self.serve(stream, shutdown).await;
        };
        // At the limit a connection that does nothing goes, so that quiet
        // connections, however many a client opens, keep nobody out. Only
        // when all are busy is the new one refused.
        let open = OPEN.read().unwrap_or_else(|e| e.into_inner()).len();
        if self.limits.max > 0 && open >= self.limits.max && !evict_one() {
            METRICS.rejected.with(&labels(&[("port", &number), ("kind", "connection")])).inc();
            return None;
        }
        let conn = Arc::new(Conn::new(self.port));
        let key = Arc::as_ptr(&digest) as usize;
        OPEN.write().unwrap_or_else(|e| e.into_inner()).insert(key, conn.clone());
        METRICS.client_connections_open.with(&port).inc();
        let _closing = Closing { key, port: self.port };
        let reason = tokio::select! {
            done = CURRENT.scope(conn.clone(), self.serve(stream, shutdown)) => return done,
            reason = conn.overstays(self.limits) => reason,
            () = conn.evict.notified() => "evicted",
        };
        // The connection's task ends here, and its socket closes.
        debug!("port {}: connection closed: {reason}", self.port);
        METRICS.client_connections_closed.with(&labels(&[("port", &number), ("reason", reason)])).inc();
        None
    }

    async fn cleanup(&self) {
        self.app.cleanup().await;
        if let Some(h2c) = &self.h2c {
            h2c.cleanup().await;
        }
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

    /// A connected pair: the client's end, and the proxy's as Pingora has it.
    async fn pair() -> (tokio::net::TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        (client, listener.accept().await.unwrap().0.into())
    }

    /// What `first_bytes` says of a client that sends `sent`, and what the
    /// app can read afterwards.
    async fn sniff(sent: &[u8]) -> (std::io::Result<bool>, Vec<u8>) {
        use tokio::io::AsyncWriteExt;
        let (mut client, mut server) = pair().await;
        client.write_all(sent).await.unwrap();
        let result = first_bytes(&mut server, Duration::from_millis(200)).await;
        drop(client);
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.unwrap();
        (result, rest)
    }

    #[tokio::test]
    async fn tells_http2_from_http1_by_the_first_bytes_and_puts_them_back() {
        let (http2, rest) = sniff(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0").await;
        assert!(http2.unwrap());
        assert_eq!(rest, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0");

        // Shorter than the preface: answered without waiting for more.
        let (http2, rest) = sniff(b"GET / HTTP/1.0\r\n\r\n").await;
        assert!(!http2.unwrap());
        assert_eq!(rest, b"GET / HTTP/1.0\r\n\r\n");

        // Starts like the preface, then differs.
        let (http2, rest) = sniff(b"PRI * HTTP/1.1\r\nHost: a\r\n\r\n").await;
        assert!(!http2.unwrap());
        assert_eq!(rest, b"PRI * HTTP/1.1\r\nHost: a\r\n\r\n");
    }

    #[tokio::test]
    async fn gives_up_on_a_client_that_sends_too_little() {
        for sent in [&b""[..], b"PRI * HT"] {
            let (result, rest) = sniff(sent).await;
            assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut, "{sent:?}");
            assert_eq!(rest, sent);
        }
    }

    #[tokio::test]
    async fn a_client_that_closes_at_once_is_not_http2() {
        let (client, mut server) = pair().await;
        drop(client);
        assert!(!first_bytes(&mut server, Duration::from_secs(5)).await.unwrap());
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

    const NEVER: Limits = Limits { first_request: Duration::ZERO, idle: Duration::ZERO, max: 0 };

    /// Whether `conn` overstays `limits` within `within`, and why.
    async fn overstays_within(conn: &Conn, limits: Limits, within: Duration) -> Option<&'static str> {
        tokio::time::timeout(within, conn.overstays(limits)).await.ok()
    }

    #[tokio::test]
    async fn a_connection_must_send_its_first_request_in_time() {
        let ms = Duration::from_millis;
        let limits = Limits { first_request: ms(60), ..NEVER };
        let conn = Arc::new(Conn::new(60010));
        assert_eq!(overstays_within(&conn, limits, ms(30)).await, None, "too early");
        assert_eq!(overstays_within(&conn, limits, ms(500)).await, Some("no_request"));

        // With a request in progress it stays, however long that takes;
        // afterwards the other limit applies, and here there is none.
        let conn = Arc::new(Conn::new(60010));
        let request = CURRENT.sync_scope(conn.clone(), || request(None, false)).expect("tracked");
        assert_eq!(overstays_within(&conn, limits, ms(200)).await, None);
        drop(request);
        assert_eq!(overstays_within(&conn, limits, ms(200)).await, None);
    }

    #[tokio::test]
    async fn an_http1_connection_may_only_be_idle_for_so_long() {
        let ms = Duration::from_millis;
        let limits = Limits { idle: ms(80), ..NEVER };
        let conn = Arc::new(Conn::new(60011));
        assert_eq!(overstays_within(&conn, limits, ms(200)).await, None, "the limit is for after the first request");

        let request = CURRENT.sync_scope(conn.clone(), || request(None, false)).expect("tracked");
        assert_eq!(overstays_within(&conn, limits, ms(200)).await, None, "not idle: a request is in progress");
        drop(request);
        // The time counts from the end of the request, not from its start.
        assert_eq!(overstays_within(&conn, limits, ms(40)).await, None, "too early");
        assert_eq!(overstays_within(&conn, limits, ms(500)).await, Some("idle"));
    }

    #[tokio::test]
    async fn an_http2_connection_that_served_a_request_is_left_to_pingora() {
        let ms = Duration::from_millis;
        let limits = Limits { first_request: ms(40), idle: ms(40), max: 0 };
        let d = digest();
        let _closing = track(&d, 60012);
        let key = Arc::as_ptr(d.socket_digest.as_ref().unwrap()) as usize;
        let conn = OPEN.read().unwrap().get(&key).unwrap().clone();
        drop(request(Some(&d), true).expect("tracked"));
        assert_eq!(overstays_within(&conn, limits, ms(200)).await, None);

        // One that never opened a stream has the limit of any new connection.
        let conn = Conn::new(60012);
        assert_eq!(overstays_within(&conn, limits, ms(500)).await, Some("no_request"));
    }

    #[test]
    fn only_a_settled_connection_without_a_request_is_evicted() {
        let since = |c: &Conn, ago: Duration| c.quiet_since.store(now().saturating_sub(ago.as_millis() as u64), Relaxed);
        let evictable = |c: &Conn| c.quiet().is_some_and(|q| q >= SETTLED);

        let fresh = Conn::new(60013);
        assert!(!evictable(&fresh), "just accepted: its request is on the way");
        since(&fresh, SETTLED * 2);
        assert!(evictable(&fresh));

        let busy = Arc::new(Conn::new(60013));
        since(&busy, SETTLED * 2);
        let request = CURRENT.sync_scope(busy.clone(), || request(None, false)).expect("tracked");
        assert!(!evictable(&busy), "a request is in progress");
        drop(request);
        assert!(!evictable(&busy), "just answered: the next request may be on the way");
    }

    #[tokio::test]
    async fn evicting_tells_one_connection_once() {
        // Other tests' connections are in OPEN too, and may be chosen; this
        // one is settled, so evicting until nothing is left reaches it.
        let d = digest();
        let _closing = track(&d, 60014);
        let key = Arc::as_ptr(d.socket_digest.as_ref().unwrap()) as usize;
        let conn = OPEN.read().unwrap().get(&key).unwrap().clone();
        conn.quiet_since.store(0, Relaxed);
        std::thread::sleep(Duration::from_millis(5));
        while !conn.evicted.load(Relaxed) {
            assert!(evict_one(), "a settled connection is open");
        }
        tokio::time::timeout(Duration::from_secs(1), conn.evict.notified()).await.expect("told to go");
        // It is not chosen again while it closes.
        conn.quiet_since.store(0, Relaxed);
        let others = OPEN.read().unwrap().values().filter(|c| !c.evicted.load(Relaxed)).count();
        for _ in 0..others {
            evict_one();
        }
        assert!(!evict_one(), "every connection was told already");
    }

    #[test]
    fn the_default_connection_limit_follows_the_memory_limit() {
        assert_eq!(default_max(Some(1 << 30)), 4096);
        assert_eq!(default_max(Some(256 << 20)), 1024);
        assert_eq!(default_max(Some(1)), 1);
        assert_eq!(default_max(None), 0);
    }

    #[test]
    fn a_request_without_a_tracked_connection_is_not_counted() {
        assert!(request(None, false).is_none());
        assert!(request(None, true).is_none());
        assert!(request(Some(&Digest::default()), true).is_none());
        assert!(request(Some(&digest()), true).is_none());
    }
}
