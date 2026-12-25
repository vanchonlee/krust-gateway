//! The proxy binary: Pingora applying the routes in a [`Config`] snapshot.
//!
//! Per request: route with gw-route, then either answer (404, 500, 503,
//! redirect) or forward to a round-robin endpoint of the chosen backend, with
//! the rule's header and URL edits. HTTPS ports terminate TLS with the
//! certificate matching the client's SNI. Timeouts and retries follow the
//! rule (see gw_route::attempts); a timeout answers 504. Backends with a
//! BackendTLSPolicy are reached over TLS (see `upstream_tls`). Mirror
//! backends get a fire-and-forget copy of the request (see `mirror`). CORS
//! preflights are answered by gw-route; WebSocket upgrades are passed
//! through by Pingora. Not applied yet: ExternalAuth (fails closed),
//! session persistence.
//!
//! TLS ports pass connections through to the TLSRoute backend chosen by SNI,
//! or terminate TLS and forward plain TCP, per SNI; TCP ports forward to
//! their TCPRoute backend (see `stream`). UDP ports relay datagrams to their
//! UDPRoute backend (see `udp`).
//!
//! The snapshot comes from the controller over delta xDS (gw-xds-client), on
//! a thread of its own. No listener port is opened before the first complete
//! snapshot, so the pod is not ready, and no connection is accepted, while
//! the proxy has no routes or certificates. Settings come from the
//! environment, since Pingora owns the command line:
//!
//! - `GW_XDS_ADDRESS`: controller xDS address, default "http://127.0.0.1:18000";
//!   "https://…" in a cluster
//! - `GW_XDS_CA`: PEM CA certificate the controller's certificate must chain
//!   to; required with an https address. Set by the controller.
//! - `GW_XDS_TOKEN_FILE`: file holding the ServiceAccount token sent to the
//!   controller as a bearer token, read again on every connection. Set by the
//!   controller to a projected token for the xDS audience.
//! - `GW_NODE_ID`: "<namespace>/<gateway>", required
//! - `GW_LISTEN_PORTS`: comma-separated Gateway listener ports, each followed
//!   by what it serves unless it is HTTP: "/https", "/tls" (TLSRoute),
//!   "/tcp" or "/udp", e.g. "80,443/https,8443/tls,53/udp"; default "8080".
//! - `GW_THREADS`: worker threads per listener port; default the CPUs the
//!   container may use (its cgroup CPU limit, else the machine's).
//!   The controller sets them from the Gateway; a port change restarts the pod.
//! - `GW_MAX_IN_FLIGHT`: requests, connections and UDP sessions handled at
//!   once; past it requests get 503 (see `limit`). Default from the
//!   container's memory limit; 0 means none.
//! - `GW_METRICS_PORT`: port serving Prometheus `/metrics` (see `metrics`);
//!   default 9091, 0 turns it off. Off as well when a TCP-based listener
//!   uses that port.
//! - `GW_ACCESS_LOG`: "off" turns off the JSON access log on stdout (see
//!   `access_log`).
//! - `GW_MAX_CONNECTIONS`: client connections to HTTP and HTTPS ports open
//!   at once; at the limit a connection without a request in progress is
//!   closed for each new one, and the new one only if there is none (see
//!   `conn`). Default from the container's memory limit; 0 means none.
//! - `GW_HEADER_SECONDS`: how long a new connection has for the header of
//!   its first request; default 60, 0 means no limit.
//! - `GW_HEADER_BYTES`: how long the header of an HTTP/1.1 request may be;
//!   a longer one is answered 431. Default 65536; 0 means Pingora's limit
//!   of 1 MiB. HTTP/2 requests have Pingora's limit of 64 KiB.
//! - `GW_IDLE_SECONDS`: how long a client connection may have no request in
//!   progress before the proxy closes it; default 3600, 0 means no limit.
//!   `GW_H2_IDLE_SECONDS` sets it for HTTP/2 connections alone.
//! - `GW_SEND_SECONDS`: how long the proxy waits for a client to take more
//!   of a response before it gives the request up; default 60, 0 means
//!   no limit.
//! - `GW_DRAIN_SECONDS`, `GW_GRACE_SECONDS`: after SIGTERM, how long new
//!   connections are still accepted, then how long requests in flight get
//!   once the listeners are closed; default 5 and 15 (see `shutdown`).
//! - `GW_STREAM_IDLE_SECONDS`: how long a request may go without anything
//!   moving in either direction; default 300, 0 means no limit.
//! - `GW_CONNECT_SECONDS`: how long a connection to a backend may take;
//!   default 10, 0 means no limit.
//! - `GW_HEADERS_WITH_UNDERSCORES`: "reject" (400, the default), "drop" or
//!   "allow" a request header with an underscore in its name.
//! - `GW_ESCAPED_SLASHES`: what becomes of `%2F` and `%5C` in a path:
//!   "redirect" (decoded, and the client sent to the normalized path with a
//!   307; the default), "reject" (400), "forward" (decoded) or "keep" (left
//!   as they are). See `gw_match::path`.
//! - `GW_MERGE_SLASHES`: "false" leaves `//` in paths as it is; by default
//!   it becomes `/`.
//! - `GW_WAF_BUNDLE_URL` and the `GW_WAF_*` settings that go with it: where
//!   the WAF's rules are updated from (see `waf_bundle`).

mod access_log;
mod conn;
mod limit;
mod metrics;
mod mirror;
mod sanitize;
mod shutdown;
mod stream;
mod tls;
mod udp;
mod upstream_tls;
#[cfg(feature = "waf")]
mod waf;
#[cfg(feature = "waf")]
mod waf_bundle;

use std::ffi::{c_int, c_long};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use gw_match::path;
use gw_model::v1alpha1::{AppProtocol, Backend, Cert, EndpointSet, HttpRouteTable, L4RouteTable, Listener, TlsRouteTable};
use gw_route::attempts::{Attempts, Failure};
use gw_route::{Config, Decision, EditHeaders, EditRequest, Forward, Response, Scheme};
use gw_xds_client::{Client, Resources};
use http::{HeaderName, HeaderValue, Uri};
use log::{info, warn};
use pingora::apps::HttpServerOptions;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::protocols::Digest;
use pingora::proxy::FailToProxy;
use pingora::{ErrorSource, ErrorType};
use pingora::prelude::*;
use pingora::services::background::background_service;
use metrics::{METRICS, labels};
use tls::{CertStore, SniCerts};
use upstream_tls::{SanVerdict, UpstreamTls, UpstreamTlsStore};

// The proxy allocates on one thread and frees on another all the time
// (requests move between worker threads), which glibc's malloc handles
// with locks; see docs/benchmark.md.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// mimalloc 3's `mi_option_page_reclaim_on_free`, which the crate has no
/// name for. A test checks that the number still means that option.
const PAGE_RECLAIM_ON_FREE: c_int = 35;

unsafe extern "C" {
    fn mi_option_set(option: c_int, value: c_long);
    fn mi_collect(force: bool);
}

/// Stops memory from piling up with threads that have no use for it. Call
/// before the worker threads start.
///
/// To mimalloc a page of memory belongs to the thread that allocated from it
/// first, and a full page is left to whoever frees its blocks. By default a
/// thread that frees a block in a page it once owned takes the page back.
/// The proxy frees on other threads than it allocates on all the time, so
/// after every wave of connections more half-empty pages sat with threads
/// that were not the ones to allocate next: 4,000 connections at a time,
/// opened and closed sixteen times, grew the proxy from 390 MiB to 1.3 GiB
/// with nothing left allocated. With the option at -1 such a page stays
/// with the arena all threads allocate from, and the same test stays at
/// 400 MiB. `MIMALLOC_PAGE_RECLAIM_ON_FREE` in the environment overrides it.
fn tune_allocator() {
    if std::env::var_os("MIMALLOC_PAGE_RECLAIM_ON_FREE").is_none() {
        unsafe { mi_option_set(PAGE_RECLAIM_ON_FREE, -1) };
    }
}

/// How often [`return_memory`] looks for memory to hand back.
const RETURN_MEMORY_EVERY: Duration = Duration::from_secs(10);

/// Hands memory the proxy no longer uses back to the system while it is
/// quiet.
///
/// mimalloc gives freed memory back a moment after it was freed, but only
/// as part of serving a later allocation or free. After a wave of
/// connections followed by silence there is no later one: 8,000 connections
/// opened and closed left the proxy at 396 MiB for as long as nothing
/// happened, where two seconds of requests brought it to 51 MiB. A thread
/// that asks every few seconds does the same without the requests. Not
/// forced: only what mimalloc had already set aside to return goes.
fn return_memory() {
    let look = || {
        // mimalloc does nothing for a thread that has not allocated yet.
        drop(std::hint::black_box(Vec::<u8>::with_capacity(64)));
        loop {
            std::thread::sleep(RETURN_MEMORY_EVERY);
            unsafe { mi_collect(false) };
        }
    };
    std::thread::Builder::new().name("return-memory".into()).spawn(look).expect("thread to return memory");
}

/// Everything the controller sent, as one unit: a request or connection
/// takes one snapshot and never sees two configurations.
#[derive(Default)]
pub struct Snapshot {
    pub routes: Config,
    pub upstream_tls: UpstreamTlsStore,
    /// The WAF profiles the routes name, compiled.
    #[cfg(feature = "waf")]
    pub waf: waf::Profiles,
}

struct GatewayProxy {
    port: u16,
    scheme: Scheme,
    config: Arc<ArcSwap<Snapshot>>,
    access_log: bool,
    /// See [`SEND_TIMEOUT`]; None for no limit.
    send_timeout: Option<Duration>,
    /// See [`HEADER_BYTES`]; 0 for no limit of the proxy's own.
    header_bytes: usize,
    /// What becomes of a request with an underscore in a header's name.
    underscores: sanitize::Underscores,
    /// How request paths are normalized before routing.
    paths: path::Options,
    /// See [`STREAM_IDLE_TIMEOUT`]; None for no limit.
    stream_idle: Option<Duration>,
    /// See [`CONNECT_TIMEOUT`]; None for no limit.
    connect_timeout: Option<Duration>,
    /// Counters of the port's requests over HTTP/1.1 and HTTP/2.
    protocols: [Arc<metrics::Counter>; 2],
}

/// Per-request state. The snapshot is taken once at the start, so a request
/// never sees two configurations, retries included.
struct Ctx {
    config: Arc<Snapshot>,
    forward: Option<Forward>,
    attempts: Option<Attempts>,
    /// End of the current attempt, when it has a time limit.
    attempt_deadline: Option<Instant>,
    /// Set once the response header goes downstream: no retry after that.
    responded: bool,
    /// When the request header was read.
    start: Instant,
    /// The place under the in-flight limit; None when refused, or before
    /// request_filter.
    admitted: Option<limit::Admitted>,
    /// The request as the client sent it, before route edits, for the access log.
    method: String,
    authority: String,
    path: String,
    /// Endpoint of the last attempt, and how many attempts were made.
    upstream: Option<SocketAddr>,
    tries: u32,
    /// Copies the request body to the request's mirrors, if any.
    mirror: Option<mirror::Tee>,
    /// The request's place on its client connection, for the metrics.
    conn: Option<conn::Request>,
    /// `namespace/name` of the route that matched, for the metrics and the
    /// access log; empty when none did.
    route: String,
    /// What the WAF made of the request, if its rule has a WAF profile: the
    /// result, as in `gw_waf_requests_total`, and the rules that matched.
    waf: Option<(&'static str, Vec<String>)>,
    /// The request target as the client sent it, when normalizing the path
    /// changed it: what the WAF inspects.
    #[cfg(feature = "waf")]
    original_uri: Option<http::Uri>,
}

/// The error a response filter raises to have Pingora retry the request.
const RETRY_STATUS: ErrorType = ErrorType::Custom("retry on status");

/// How long a client connection may have no request in progress before the
/// proxy closes it, unless GW_IDLE_SECONDS says otherwise. Pingora has no
/// limit of its own: the connection of a client that went away without
/// closing it would stay for good. Long enough for the load balancers that
/// keep connections to their backends (they expect ten minutes or more).
const IDLE_TIMEOUT: Duration = Duration::from_secs(3600);

/// How long a new connection has for the header of its first request,
/// unless GW_HEADER_SECONDS says otherwise.
const HEADER_TIMEOUT: Duration = Duration::from_secs(60);

/// How long the header of an HTTP/1.1 request may be, unless
/// GW_HEADER_BYTES says otherwise: what load balancers and other proxies
/// commonly allow (Envoy 60 KiB, AWS ALB 64 KiB). Pingora's limit is 1 MiB,
/// held in memory for every connection that sends as much.
const HEADER_BYTES: usize = 64 * 1024;

/// How long a client may leave the proxy unable to write more of a
/// response, unless GW_SEND_SECONDS says otherwise. Pingora waits without
/// a limit: a client that asks for a large response and does not read it
/// would keep its request, a backend connection and a place under the
/// in-flight limit for as long as it liked.
const SEND_TIMEOUT: Duration = Duration::from_secs(60);

/// How long nothing may move on a request, unless GW_STREAM_IDLE_SECONDS
/// says otherwise: Envoy's stream idle timeout, five minutes there as well.
/// Between proxy and an HTTP/1.1 backend the request is answered 504 then
/// (see `upstream_peer` for HTTP/2 backends). Between client and proxy Pingora has a limit of its own for the body of an
/// HTTP/1.1 request (a minute); for a request that takes bytes from the
/// client otherwise, an HTTP/2 request body or a WebSocket, the proxy
/// closes the connection.
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// How long connecting to a backend may take, its TLS handshake included,
/// unless GW_CONNECT_SECONDS says otherwise: what Envoy Gateway allows.
/// Pingora waits for as long as the system keeps trying, two minutes for
/// an address nothing answers at. A request timeout of the route that is
/// shorter comes first.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Highest number of attempts per request Pingora allows; each rule's own
/// limit applies below it.
const MAX_ATTEMPTS: usize = 64;

impl GatewayProxy {
    /// Runs the rule's WAF profile on the request: the status to answer
    /// with, or None to forward it. Without the profile compiled, or
    /// without the waf feature, the answer is 503: the request is not
    /// forwarded with fewer rules than its policy asks for. Records the
    /// result in the metrics and in `ctx` for the access log.
    async fn waf(&self, session: &mut Session, ctx: &mut Ctx, profile: &gw_model::v1alpha1::WafProfile) -> Result<Option<http::StatusCode>> {
        let port = self.port.to_string();
        let result_labels = |result| labels(&[("port", &port), ("route", &ctx.route), ("result", result)]);
        #[cfg(feature = "waf")]
        if let Some(slot) = ctx.config.waf.get(&profile.name).cloned()
            && let Some(w) = slot.active()
        {
            let i = w.inspect(session, self.port, ctx.original_uri.as_ref()).await?;
            if let Some(trial) = slot.trial() {
                waf::compare(trial, session, self.port, ctx.original_uri.as_ref(), &i);
            }
            let (result, status) = match i.verdict {
                waf::Verdict::Pass => ("allowed", None),
                // The rules did not finish: DetectionOnly forwards, as it
                // promises not to block; Enforce does not forward a request
                // it could not inspect.
                waf::Verdict::Failed if w.detection_only => ("error", None),
                waf::Verdict::Failed => ("error", Some(http::StatusCode::INTERNAL_SERVER_ERROR)),
                waf::Verdict::Deny { .. } if w.detection_only => ("detected", None),
                // Never in DetectionOnly: it passes large bodies.
                waf::Verdict::TooLarge => ("too_large", Some(http::StatusCode::PAYLOAD_TOO_LARGE)),
                waf::Verdict::Deny { status, .. } => {
                    ("denied", Some(http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::FORBIDDEN)))
                }
            };
            if result == "denied" || result == "detected" {
                let req = session.req_header();
                let what = if result == "denied" { "denied" } else { "would deny" };
                info!("waf {what} {} {}: rules {}", req.method, req.uri.path(), i.matched.join(","));
            }
            METRICS.waf_requests.with(&result_labels(result)).inc();
            for id in &i.matched {
                METRICS.waf_rule_matches.with(&labels(&[("rule", id), ("result", result)])).inc();
            }
            let by_route = labels(&[("port", &port), ("route", &ctx.route)]);
            METRICS.waf_duration.with(&by_route).observe(i.engine_time);
            if let Some(reason) = i.body_skipped {
                let l = labels(&[("port", &port), ("route", &ctx.route), ("reason", reason)]);
                METRICS.waf_bodies_not_inspected.with(&l).inc();
            }
            ctx.waf = Some((result, i.matched));
            return Ok(status);
        }
        let _ = (session, profile);
        METRICS.waf_requests.with(&result_labels("unavailable")).inc();
        ctx.waf = Some(("unavailable", Vec::new()));
        Ok(Some(http::StatusCode::SERVICE_UNAVAILABLE))
    }
}

#[async_trait]
impl ProxyHttp for GatewayProxy {
    type CTX = Ctx;

    fn new_ctx(&self) -> Ctx {
        Ctx {
            config: self.config.load_full(),
            forward: None,
            attempts: None,
            attempt_deadline: None,
            responded: false,
            start: Instant::now(),
            admitted: None,
            method: String::new(),
            authority: String::new(),
            path: String::new(),
            upstream: None,
            tries: 0,
            mirror: None,
            conn: None,
            route: String::new(),
            waf: None,
            #[cfg(feature = "waf")]
            original_uri: None,
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        ctx.conn = conn::request(session.digest(), session.is_http2());
        // Pingora gives up an HTTP/1.1 body that stops arriving, but waits
        // for one over HTTP/2 without a limit.
        if session.is_http2()
            && !session.is_body_done()
            && let Some(c) = &mut ctx.conn
        {
            c.takes_more();
        }
        session.set_write_timeout(self.send_timeout);
        if self.access_log {
            let req = session.req_header();
            ctx.method = req.method.to_string();
            ctx.authority = authority(req).to_string();
            ctx.path = req.uri.path().to_string();
        }
        let header = session.as_downstream().as_http1().map_or(0, |h| h.get_headers_raw_bytes().len());
        if self.header_bytes > 0 && header > self.header_bytes {
            // The body, if there is one, is not worth reading.
            session.set_keepalive(None);
            respond(session, Response::status(http::StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)).await?;
            return Ok(true);
        }
        if !sanitize::host(session.req_header()) || !sanitize::underscores(session.req_header_mut(), self.underscores) {
            respond(session, Response::status(http::StatusCode::BAD_REQUEST)).await?;
            return Ok(true);
        }
        // A reference to the same bytes: nothing is copied.
        #[cfg(feature = "waf")]
        let before = session.req_header().uri.clone();
        match sanitize::path(session.req_header_mut(), self.paths) {
            sanitize::Path::Go => {
                // The WAF sees the path as the client sent it, as ModSecurity
                // does in nginx: an evasion the normalization undoes (`//`,
                // `/./`, `%61`) is still the client's, and the rules look
                // for it.
                #[cfg(feature = "waf")]
                if session.req_header().uri != before {
                    ctx.original_uri = Some(before);
                }
            }
            sanitize::Path::Redirect(location) => {
                let mut r = Response::status(http::StatusCode::TEMPORARY_REDIRECT);
                r.headers.push((http::header::LOCATION, location));
                respond(session, r).await?;
                return Ok(true);
            }
            sanitize::Path::Refuse => {
                respond(session, Response::status(http::StatusCode::BAD_REQUEST)).await?;
                return Ok(true);
            }
        }
        let client = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
        sanitize::request(session.req_header_mut(), client, self.scheme == Scheme::Https);
        ctx.admitted = limit::try_admit();
        if ctx.admitted.is_none() {
            METRICS.rejected.with(&labels(&[("port", &self.port.to_string()), ("kind", "http")])).inc();
            let mut header = ResponseHeader::build(503, Some(2))?;
            header.insert_header(http::header::RETRY_AFTER, "1")?;
            header.insert_header(http::header::CONTENT_LENGTH, "0")?;
            session.write_response_header(Box::new(header), true).await?;
            return Ok(true);
        }
        let sni = session.digest().and_then(|d| d.ssl_digest.as_ref()).and_then(|t| t.extension.get::<tls::Sni>());
        if ctx.config.routes.misdirected(self.port, sni.map(|s| s.0.as_str()), session.req_header()) {
            respond(session, Response::status(http::StatusCode::MISDIRECTED_REQUEST)).await?;
            return Ok(true);
        }
        match ctx.config.routes.decide(self.port, self.scheme, session.req_header(), fastrand::u64(..)) {
            Decision::Respond(r) => {
                respond(session, r).await?;
                Ok(true)
            }
            Decision::Forward(f) => {
                if let Some(r) = &f.rule().source {
                    ctx.route = format!("{}/{}", r.namespace, r.name);
                }
                if let Some(profile) = &f.rule().waf
                    && let Some(status) = self.waf(session, ctx, profile).await?
                {
                    // The body may be unread: not worth reading.
                    session.set_keepalive(None);
                    respond(session, Response::status(status)).await?;
                    return Ok(true);
                }
                // Edits to the downstream header carry over to the upstream
                // request Pingora builds from it.
                f.edit_request(&mut ReqHeader(session.req_header_mut()));
                let mirrors = f.mirrors(|| fastrand::u64(..));
                if !mirrors.is_empty() {
                    let has_body = !session.as_mut().is_body_empty();
                    ctx.mirror = Some(mirror::start(&ctx.config, mirrors, session.req_header(), has_body));
                }
                if f.rule().retry.is_some() {
                    // Keep the request body so a retry can send it again.
                    session.as_mut().enable_retry_buffering();
                }
                ctx.attempts = Some(Attempts::new(f.rule(), Instant::now()));
                ctx.forward = Some(f);
                Ok(false)
            }
        }
    }

    async fn upstream_peer(&self, _session: &mut Session, ctx: &mut Ctx) -> Result<Box<HttpPeer>> {
        let (Some(f), Some(attempts)) = (&ctx.forward, &mut ctx.attempts) else {
            return Error::e_explain(ErrorType::InternalError, "no route decision");
        };
        let Ok((wait, limit)) = attempts.begin(Instant::now()) else {
            return Error::e_explain(ErrorType::HTTPStatus(504), "request timeout");
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        let Some(addr) = f.upstream.pick() else {
            return Error::e_explain(ErrorType::HTTPStatus(503), format!("backend {} has no ready endpoint", f.upstream.backend.name));
        };
        ctx.upstream = Some(addr);
        ctx.tries += 1;
        if let Some(t) = &mut ctx.mirror {
            t.restart();
        }
        let mut peer = new_peer(&ctx.config, &f.upstream.backend, addr)?;
        ctx.attempt_deadline = limit.map(|l| Instant::now() + l);
        let http2 = matches!(f.upstream.backend.app_protocol(), AppProtocol::H2c | AppProtocol::H2);
        let o = &mut peer.options;
        // How long nothing may move between proxy and backend. With an
        // HTTP/1.1 backend Pingora starts the time again whenever the
        // request's body moves too, so a backend that says nothing during
        // a long upload is not cut off. With an HTTP/2 backend it does
        // not: the limit would end a gRPC call whose client streams for
        // longer before the backend answers, so there is none.
        //
        // The limit is not free: Pingora sets a timer each time it starts
        // to wait for the backend, which measured 5 µs of CPU per request
        // (200 to 205 at a fixed 3,000 requests a second), with its own
        // timers and with Tokio's alike.
        if !http2 {
            o.read_timeout = self.stream_idle;
            o.write_timeout = self.stream_idle;
        }
        o.connection_timeout = self.connect_timeout;
        o.total_connection_timeout = self.connect_timeout;
        if let Some(l) = limit {
            // Each I/O step gets the whole remaining time at most; the body
            // filter checks the total.
            let step = |own: Option<Duration>| Some(own.map_or(l, |o| o.min(l)));
            o.connection_timeout = step(o.connection_timeout);
            o.total_connection_timeout = step(o.total_connection_timeout);
            o.read_timeout = step(o.read_timeout);
            o.write_timeout = step(o.write_timeout);
        }
        Ok(Box::new(peer))
    }

    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
        ctx: &mut Ctx,
    ) -> Result<()> {
        if let Some(t) = &mut ctx.mirror {
            t.chunk(body.as_ref(), end_of_stream);
        }
        if let Some(c) = &mut ctx.conn {
            c.moved(end_of_stream);
        }
        Ok(())
    }

    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        reused: bool,
        peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::unix::io::RawFd,
        #[cfg(windows)] _sock: std::os::windows::io::RawSocket,
        digest: Option<&Digest>,
        ctx: &mut Ctx,
    ) -> Result<()> {
        let checked = check_san(peer, digest);
        if let Some(f) = &ctx.forward {
            let backend = &f.upstream.backend.name;
            if checked.is_ok() {
                METRICS.upstream_connection(backend, reused);
            } else {
                // The certificate's names fail the BackendTLSPolicy: the
                // connection is as useless as one that was never made.
                METRICS.upstream_connect_failures.with(&labels(&[("backend", backend)])).inc();
            }
        }
        checked
    }

    async fn upstream_response_filter(&self, session: &mut Session, upstream: &mut ResponseHeader, ctx: &mut Ctx) -> Result<()> {
        let status = upstream.status.as_u16();
        if status == 101 && session.is_upgrade_req() {
            // What the client sends from here on is no request body, and
            // Pingora's limit for one would close a WebSocket on which
            // nothing was said for a minute.
            session.set_read_timeout(None);
            if let Some(c) = &mut ctx.conn {
                c.takes_more();
            }
        }
        if let Some(a) = &mut ctx.attempts
            && a.retry_status(status, Instant::now())
        {
            // Nothing has gone downstream yet: fail this attempt so Pingora
            // calls upstream_peer again.
            let mut e = Error::explain(RETRY_STATUS, format!("upstream answered {status}"));
            e.set_retry(true);
            return Err(e.into_up());
        }
        Ok(())
    }

    async fn response_filter(&self, _session: &mut Session, upstream: &mut ResponseHeader, ctx: &mut Ctx) -> Result<()> {
        ctx.responded = true;
        if let Some(f) = &ctx.forward {
            f.edit_response(&mut RespHeader(upstream));
        }
        Ok(())
    }

    fn upstream_response_body_filter(
        &self,
        _session: &mut Session,
        _body: &mut Option<bytes::Bytes>,
        _end: bool,
        ctx: &mut Ctx,
    ) -> Result<Option<Duration>> {
        // Read timeouts bound each read; this bounds the whole attempt.
        let now = Instant::now();
        if ctx.attempt_deadline.is_some_and(|d| now >= d) {
            return Error::e_explain(ErrorType::ReadTimedout, "backend request timeout").map_err(|e| e.into_up());
        }
        if let Some(c) = &mut ctx.conn {
            c.moved(false);
        }
        Ok(None)
    }

    fn fail_to_connect(&self, _session: &mut Session, _peer: &HttpPeer, ctx: &mut Ctx, mut e: Box<Error>) -> Box<Error> {
        if let Some(f) = &ctx.forward {
            METRICS.upstream_connect_failures.with(&labels(&[("backend", &f.upstream.backend.name)])).inc();
        }
        let retry = ctx.attempts.as_mut().is_some_and(|a| a.retry_failure(failure(&e), Instant::now()));
        e.set_retry(retry);
        e
    }

    fn error_while_proxy(&self, peer: &HttpPeer, session: &mut Session, e: Box<Error>, ctx: &mut Ctx, _reused: bool) -> Box<Error> {
        let mut e = e.more_context(format!("Peer: {peer}"));
        // Retrying is only safe while nothing went downstream and the whole
        // request body is still at hand.
        let retry = !ctx.responded
            && !session.as_ref().retry_buffer_truncated()
            && (*e.etype() == RETRY_STATUS
                || ctx.attempts.as_mut().is_some_and(|a| a.retry_failure(failure(&e), Instant::now())));
        e.set_retry(retry);
        e
    }

    async fn fail_to_proxy(&self, session: &mut Session, e: &Error, ctx: &mut Ctx) -> FailToProxy {
        let code = match (e.etype(), e.esource()) {
            (ErrorType::HTTPStatus(code), _) => *code,
            (_, ErrorSource::Upstream) if failure(e) == Failure::Timeout => 504,
            _ if ctx.attempts.as_ref().is_some_and(|a| a.expired(Instant::now())) => 504,
            (_, ErrorSource::Upstream) => 502,
            (ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed, ErrorSource::Downstream) => 0,
            (_, ErrorSource::Downstream) => 400,
            _ => 500,
        };
        // A response already started cannot be replaced; the connection is
        // dropped instead.
        if code > 0
            && !ctx.responded
            && let Err(err) = session.respond_error(code).await
        {
            warn!("sending error response: {err}");
        }
        FailToProxy { error_code: code, can_reuse_downstream: false }
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Ctx) {
        let duration = ctx.start.elapsed();
        let status = session.as_ref().response_written().map_or(0, |r| r.status.as_u16());
        let bytes_sent = session.as_ref().body_bytes_sent();
        let route = &ctx.route;
        let backend = ctx.forward.as_ref().map_or("", |f| f.upstream.backend.name.as_str());
        let port = self.port.to_string();
        let code = status.to_string();
        METRICS.requests.with(&labels(&[("port", &port), ("route", route), ("backend", backend), ("code", &code)])).inc();
        let by_route = labels(&[("port", &port), ("route", route)]);
        METRICS.duration.with(&by_route).observe(duration);
        METRICS.response_bytes.with(&by_route).add(bytes_sent as u64);
        if ctx.tries > 1 {
            METRICS.retries.with(&by_route).add(u64::from(ctx.tries - 1));
        }
        let http2 = session.as_ref().is_http2();
        self.protocols[usize::from(http2)].inc();
        let proto = if http2 { "HTTP/2" } else { "HTTP/1.1" };
        if self.access_log {
            access_log::Entry {
                port: self.port,
                client: session.as_ref().client_addr().map(|a| a.to_string()),
                method: &ctx.method,
                authority: &ctx.authority,
                path: &ctx.path,
                proto,
                request_id: session.req_header().headers.get(sanitize::X_REQUEST_ID).and_then(|id| id.to_str().ok()).unwrap_or(""),
                status,
                duration,
                bytes_sent,
                route,
                backend,
                upstream: ctx.upstream.map(|a| a.to_string()),
                attempts: ctx.tries,
                error: match e {
                    Some(e) => Some(e.etype().as_str().to_string()),
                    None if ctx.admitted.is_none() => Some("overloaded".into()),
                    None => None,
                },
                waf: ctx.waf.as_ref().map(|(result, rules)| (*result, rules.as_slice())),
            }
            .write();
        }
    }
}

/// The peer for one endpoint of a backend: TLS from its BackendTLSPolicy,
/// HTTP version from its appProtocol.
fn new_peer(snapshot: &Snapshot, backend: &Backend, addr: SocketAddr) -> Result<HttpPeer> {
    let mut peer = match snapshot.upstream_tls.get(&backend.name) {
        None => HttpPeer::new(addr, false, String::new()),
        Some(UpstreamTls::Unusable) => {
            return Error::e_explain(
                ErrorType::HTTPStatus(500),
                format!("backend {}: BackendTLSPolicy has no usable CA", backend.name),
            );
        }
        Some(UpstreamTls::Tls(t)) => t.peer(addr),
    };
    if matches!(backend.app_protocol(), AppProtocol::H2c | AppProtocol::H2) {
        // HTTP/2 only: prior knowledge in plaintext, ALPN h2 over TLS.
        peer.options.set_http_version(2, 2);
    }
    Ok(peer)
}

/// Fails a connection whose certificate the BackendTLSPolicy subjectAltNames
/// rejected. A pooled connection keeps the verdict of its handshake.
fn check_san(peer: &HttpPeer, digest: Option<&Digest>) -> Result<()> {
    if peer.options.upstream_tls_handshake_complete_hook.is_some() {
        let verdict = digest.and_then(|d| d.ssl_digest.as_ref()).and_then(|t| t.extension.get::<SanVerdict>());
        if verdict != Some(&SanVerdict(true)) {
            // An upstream error, so the client gets 502 as for any other
            // certificate the policy rejects.
            return Err(Error::explain(
                ErrorType::TLSHandshakeFailure,
                format!("{peer}: certificate matches none of the BackendTLSPolicy subjectAltNames"),
            )
            .into_up());
        }
    }
    Ok(())
}

/// The request's host: the URI authority (HTTP/2), else the Host header.
fn authority(req: &RequestHeader) -> &str {
    req.uri
        .authority()
        .map(|a| a.as_str())
        .or_else(|| req.headers.get(http::header::HOST).and_then(|h| h.to_str().ok()))
        .unwrap_or("")
}

async fn respond(session: &mut Session, r: Response) -> Result<()> {
    let mut header = ResponseHeader::build(r.status, Some(r.headers.len() + 1))?;
    for (name, value) in r.headers {
        header.insert_header(name, value)?;
    }
    header.insert_header(http::header::CONTENT_LENGTH, "0")?;
    session.write_response_header(Box::new(header), true).await
}

/// Lets gw-route edit Pingora's request header. Values were validated when
/// the config was built, so a failed edit means a bug and is only logged.
struct ReqHeader<'a>(&'a mut RequestHeader);

impl EditHeaders for ReqHeader<'_> {
    fn set_header(&mut self, name: &HeaderName, value: &HeaderValue) {
        if let Err(e) = self.0.insert_header(name.clone(), value.clone()) {
            warn!("set request header {name}: {e}");
        }
    }
    fn append_header(&mut self, name: &HeaderName, value: &HeaderValue) {
        if let Err(e) = self.0.append_header(name.clone(), value.clone()) {
            warn!("append request header {name}: {e}");
        }
    }
    fn remove_header(&mut self, name: &HeaderName) {
        self.0.remove_header(name);
    }
}

impl EditRequest for ReqHeader<'_> {
    fn uri(&self) -> &Uri {
        &self.0.uri
    }
    fn set_uri(&mut self, uri: Uri) {
        self.0.set_uri(uri);
    }
}

struct RespHeader<'a>(&'a mut ResponseHeader);

impl EditHeaders for RespHeader<'_> {
    fn set_header(&mut self, name: &HeaderName, value: &HeaderValue) {
        if let Err(e) = self.0.insert_header(name.clone(), value.clone()) {
            warn!("set response header {name}: {e}");
        }
    }
    fn append_header(&mut self, name: &HeaderName, value: &HeaderValue) {
        if let Err(e) = self.0.append_header(name.clone(), value.clone()) {
            warn!("append response header {name}: {e}");
        }
    }
    fn remove_header(&mut self, name: &HeaderName) {
        self.0.remove_header(name);
    }
}

/// Keeps the shared snapshots in sync with the controller, on a thread of
/// its own for the life of the process. `first` is sent once, after the
/// first snapshot is stored.
fn run_xds(
    client: Client,
    config: Arc<ArcSwap<Snapshot>>,
    certs: Arc<ArcSwap<CertStore>>,
    first: tokio::sync::oneshot::Sender<()>,
) {
    let mut first = Some(first);
    #[cfg(feature = "waf")]
    let current = config.clone();
    // Both are built before either is stored, so a refused update changes
    // nothing.
    let build = move |res: &Resources| -> Result<(Snapshot, CertStore), String> {
        let tls_tables = res.all::<TlsRouteTable>()?;
        let l4_tables = res.all::<L4RouteTable>()?;
        let listeners = res.all::<Listener>()?;
        let http_tables = res.all::<HttpRouteTable>()?;
        #[cfg(feature = "waf")]
        let waf = waf::Profiles::build(&http_tables, &current.load().waf);
        let routes = Config::new(http_tables, res.all::<Backend>()?, res.all::<EndpointSet>()?)
            .and_then(|c| c.with_tls(tls_tables))
            .and_then(|c| c.with_l4(l4_tables))
            .map_err(|e| e.to_string())?
            .with_listeners(&listeners);
        let certs = res.all::<Cert>()?;
        let upstream_tls = UpstreamTlsStore::new(&res.all::<Backend>()?, &certs);
        let cert_store = CertStore::new(&listeners, certs)?;
        Ok((
            Snapshot {
                routes,
                upstream_tls,
                #[cfg(feature = "waf")]
                waf,
            },
            cert_store,
        ))
    };
    let apply = move |res: &Resources| {
        let (snapshot, cert_store) = build(res).inspect_err(|_| {
            METRICS.config_updates.with(&labels(&[("result", "refused")])).inc();
        })?;
        #[cfg(feature = "waf")]
        let profiles = snapshot.waf.compiled();
        #[cfg(not(feature = "waf"))]
        let profiles = 0;
        limit::set_waf_profiles(profiles);
        config.store(Arc::new(snapshot));
        certs.store(Arc::new(cert_store));
        METRICS.config_applied();
        if let Some(first) = first.take() {
            // The receiver is gone only when the process is exiting.
            let _ = first.send(());
        }
        Ok(())
    };
    std::thread::Builder::new()
        .name("xds".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("xDS runtime");
            rt.block_on(client.run(apply));
        })
        .expect("xDS thread");
}

/// Blocks until the first snapshot is stored. SIGTERM and SIGINT end the
/// process meanwhile: Pingora handles them only once it runs, and a process
/// that is PID 1 in its container ignores signals it has no handler for.
fn wait_for_first_snapshot(first: tokio::sync::oneshot::Receiver<()>) {
    use tokio::signal::unix::{SignalKind, signal};
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("startup runtime");
    rt.block_on(async {
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        let mut int = signal(SignalKind::interrupt()).expect("SIGINT handler");
        tokio::select! {
            r = first => r.expect("xDS thread stopped"),
            _ = term.recv() => std::process::exit(0),
            _ = int.recv() => std::process::exit(0),
        }
    });
}

fn main() {
    env_logger::init();
    let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let node_id = env("GW_NODE_ID").expect("GW_NODE_ID must be <namespace>/<gateway>");
    let endpoint = env("GW_XDS_ADDRESS").unwrap_or_else(|| "http://127.0.0.1:18000".into());
    let ports: Vec<(u16, Port)> = env("GW_LISTEN_PORTS")
        .unwrap_or_else(|| "8080".into())
        .split(',')
        .map(|p| parse_port(p).expect("GW_LISTEN_PORTS must be comma-separated ports, each optionally followed by /https, /tls, /tcp or /udp"))
        .collect();

    tune_allocator();
    return_memory();
    let mut server = Server::new(Some(Opt::parse_args())).expect("server config");
    let conf = Arc::get_mut(&mut server.configuration).expect("server config is not shared yet");
    conf.max_retries = MAX_ATTEMPTS;
    // Pingora runs one thread per service unless told otherwise.
    conf.threads = env("GW_THREADS")
        .map(|t| t.parse().expect("GW_THREADS must be a positive number"))
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
        .max(1);
    let threads = conf.threads;
    let drain = shutdown::seconds(env("GW_DRAIN_SECONDS"), "GW_DRAIN_SECONDS", shutdown::DEFAULT_DRAIN);
    let grace = shutdown::seconds(env("GW_GRACE_SECONDS"), "GW_GRACE_SECONDS", shutdown::DEFAULT_GRACE);
    shutdown::configure(conf, grace);
    server.bootstrap();

    match env("GW_MAX_IN_FLIGHT") {
        Some(v) => limit::set_max(v.parse().expect("GW_MAX_IN_FLIGHT must be a number, 0 for no limit")),
        None => limit::follow_memory(limit::memory_limit()),
    }
    let max_in_flight = limit::state().1;
    let access_log = env("GW_ACCESS_LOG").is_none_or(|v| v != "off");
    let idle = shutdown::seconds(env("GW_IDLE_SECONDS"), "GW_IDLE_SECONDS", IDLE_TIMEOUT);
    let h2_idle = shutdown::seconds(env("GW_H2_IDLE_SECONDS"), "GW_H2_IDLE_SECONDS", idle);
    let send = shutdown::seconds(env("GW_SEND_SECONDS"), "GW_SEND_SECONDS", SEND_TIMEOUT);
    let stream_idle = shutdown::seconds(env("GW_STREAM_IDLE_SECONDS"), "GW_STREAM_IDLE_SECONDS", STREAM_IDLE_TIMEOUT);
    let limits = conn::Limits {
        first_request: shutdown::seconds(env("GW_HEADER_SECONDS"), "GW_HEADER_SECONDS", HEADER_TIMEOUT),
        idle,
        max: match env("GW_MAX_CONNECTIONS") {
            Some(v) => v.parse().expect("GW_MAX_CONNECTIONS must be a number, 0 for no limit"),
            None => conn::default_max(limit::memory_limit()),
        },
        header_bytes: env("GW_HEADER_BYTES")
            .map_or(HEADER_BYTES, |v| v.parse().expect("GW_HEADER_BYTES must be a number, 0 for no limit")),
        // A second after the limit between proxy and backend, which ends
        // the one request and is the one to act wherever it can.
        stream_idle: if stream_idle.is_zero() { stream_idle } else { stream_idle + Duration::from_secs(1) },
    };
    let connect = shutdown::seconds(env("GW_CONNECT_SECONDS"), "GW_CONNECT_SECONDS", CONNECT_TIMEOUT);
    let underscores = env("GW_HEADERS_WITH_UNDERSCORES").map_or(sanitize::Underscores::Reject, |v| {
        sanitize::Underscores::parse(&v).expect("GW_HEADERS_WITH_UNDERSCORES must be reject, drop or allow")
    });
    let paths = path::Options {
        escaped_slashes: env("GW_ESCAPED_SLASHES").map_or(path::EscapedSlashes::Redirect, |v| {
            path::EscapedSlashes::parse(&v).expect("GW_ESCAPED_SLASHES must be redirect, reject, forward or keep")
        }),
        merge_slashes: env("GW_MERGE_SLASHES").is_none_or(|v| v != "false"),
    };
    if access_log {
        access_log::start();
    }
    let metrics_port: u16 = env("GW_METRICS_PORT").map_or(9091, |p| p.parse().expect("GW_METRICS_PORT must be a port"));

    let config = Arc::new(ArcSwap::from_pointee(Snapshot::default()));
    let certs = Arc::new(ArcSwap::from_pointee(CertStore::default()));
    let (first_tx, first_rx) = tokio::sync::oneshot::channel();
    let client = Client {
        endpoint: endpoint.clone(),
        node_id,
        token_file: env("GW_XDS_TOKEN_FILE").map(Into::into),
        ca_pem: env("GW_XDS_CA").map(String::into_bytes),
    };
    if let Err(e) = client.check() {
        panic!("{e}: set GW_XDS_CA");
    }
    #[cfg(feature = "waf")]
    if let Some(settings) = waf_bundle::Settings::from_env() {
        waf_bundle::start(settings);
    }
    run_xds(client, config.clone(), certs.clone(), first_tx);

    // One service per port, so each knows the listener port it serves.
    for &(port, kind) in &ports {
        let addr = format!("0.0.0.0:{port}");
        let scheme = match kind {
            Port::Http => Scheme::Http,
            Port::Https => Scheme::Https,
            Port::Tls => {
                let app = stream::TlsPort::new(port, config.clone(), certs.clone());
                let mut svc = pingora::services::listening::Service::new(format!("tls {port}"), app);
                svc.add_tcp(&addr);
                server.add_service(svc);
                continue;
            }
            Port::Tcp => {
                let app = stream::TcpPort { port, config: config.clone() };
                let mut svc = pingora::services::listening::Service::new(format!("tcp {port}"), app);
                svc.add_tcp(&addr);
                server.add_service(svc);
                continue;
            }
            Port::Udp => {
                let mut svc = background_service(&format!("udp {port}"), udp::UdpPort { port, config: config.clone() });
                svc.threads = Some(threads);
                server.add_service(svc);
                continue;
            }
        };
        let app = |h2c: bool| {
            let proxy = GatewayProxy {
                port,
                scheme,
                config: config.clone(),
                access_log,
                send_timeout: (!send.is_zero()).then_some(send),
                header_bytes: limits.header_bytes,
                underscores,
                paths,
                stream_idle: (!stream_idle.is_zero()).then_some(stream_idle),
                connect_timeout: (!connect.is_zero()).then_some(connect),
                protocols: METRICS.protocols(port),
            };
            let mut app = http_proxy(&server.configuration, proxy);
            let mut opts = HttpServerOptions::default();
            opts.h2c = h2c;
            opts.h2_idle_timeout = (!h2_idle.is_zero()).then_some(h2_idle);
            app.server_options = Some(opts);
            app
        };
        let counted = match scheme {
            // HTTP/2 with prior knowledge as well as HTTP/1, for gRPC over
            // plaintext; `Counted` tells them apart by the preface.
            Scheme::Http => conn::Counted::plain(port, app(false), app(true), limits),
            // TLS is `Counted`'s to do, so that its limits hold from the
            // moment a connection is accepted.
            Scheme::Https => {
                let certs = Box::new(SniCerts { port, store: certs.clone() });
                conn::Counted::tls(port, app(false), tls::https_acceptor(), certs, limits)
            }
        };
        let mut svc = pingora::services::listening::Service::new(format!("http {port}"), counted);
        svc.add_tcp(&addr);
        server.add_service(svc);
    }

    if ports.iter().any(|&(p, kind)| p == metrics_port && kind != Port::Udp) {
        warn!("metrics port {metrics_port} is also a listener port: no metrics served; set GW_METRICS_PORT");
    } else if metrics_port > 0 {
        let mut svc = pingora::services::listening::Service::new("metrics".into(), metrics::MetricsApp);
        svc.add_tcp(&format!("0.0.0.0:{metrics_port}"));
        server.add_service(svc);
    }

    info!("waiting for the first configuration from {endpoint}");
    wait_for_first_snapshot(first_rx);
    let or_none = |n: u64| if n == 0 { "no limit".to_string() } else { n.to_string() };
    info!(
        "gw-proxy listening on ports {ports:?}, {threads} threads each; in flight: {}; connections: {}; \
         metrics port: {metrics_port}; on SIGTERM: drain {}s, grace {}s",
        or_none(max_in_flight),
        or_none(limits.max as u64),
        drain.as_secs(),
        grace.as_secs()
    );
    server.run(pingora::server::RunArgs { shutdown_signal: Box::new(shutdown::Draining { drain }) });
    access_log::flush();
    info!("gw-proxy stopped");
}

/// Classifies an attempt's error for the retry policy.
fn failure(e: &Error) -> Failure {
    match e.etype() {
        ErrorType::ConnectTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout => Failure::Timeout,
        _ => Failure::Connection,
    }
}

/// What a listener port serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Port {
    Http,
    Https,
    /// TLSRoute, routed by SNI: passthrough or terminate.
    Tls,
    /// TCPRoute.
    Tcp,
    /// UDPRoute; served outside Pingora.
    Udp,
}

/// Parses "80", "443/https", "443/tls", "5432/tcp" or "53/udp".
fn parse_port(s: &str) -> Option<(u16, Port)> {
    let s = s.trim();
    let (port, kind) = match s.split_once('/') {
        None => (s, Port::Http),
        Some((port, "https")) => (port, Port::Https),
        Some((port, "tls")) => (port, Port::Tls),
        Some((port, "tcp")) => (port, Port::Tcp),
        Some((port, "udp")) => (port, Port::Udp),
        Some(_) => return None,
    };
    Some((port.parse().ok()?, kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" {
        fn mi_option_get(option: c_int) -> c_long;
    }

    /// The options of mimalloc have numbers, not names. The neighbours of
    /// the one the proxy sets have defaults no other option has.
    #[test]
    fn the_allocator_option_is_the_one_meant() {
        unsafe {
            assert_eq!(mi_option_get(PAGE_RECLAIM_ON_FREE - 1), 10000, "generic_collect");
            assert_eq!(mi_option_get(PAGE_RECLAIM_ON_FREE + 1), 2, "page_full_retain");
            tune_allocator();
            assert_eq!(mi_option_get(PAGE_RECLAIM_ON_FREE), -1);
        }
    }

    #[test]
    fn parses_listen_ports() {
        assert_eq!(parse_port("80"), Some((80, Port::Http)));
        assert_eq!(parse_port(" 443/https"), Some((443, Port::Https)));
        assert_eq!(parse_port("8443/tls"), Some((8443, Port::Tls)));
        assert_eq!(parse_port("5432/tcp"), Some((5432, Port::Tcp)));
        assert_eq!(parse_port("53/udp"), Some((53, Port::Udp)));
        assert!(parse_port("443/quic").is_none());
        assert!(parse_port("x").is_none());
    }
}
