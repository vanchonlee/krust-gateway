//! What the proxy does with a request once routes are known: answer it
//! (404, 500, redirect) or forward it, to which upstream, with which edits.
//!
//! A [`Config`] is built from the resources the controller sends. As in
//! gw-match, everything that can be invalid is checked while building, so
//! [`Config::decide`] and the edits it returns cannot fail.
//!
//! Filters applied here: request and response header modifiers, URL rewrite
//! and redirect, on rules and on backendRefs; CORS on rules (see [`cors`]);
//! for request mirrors, which mirror backends get a copy of a request
//! (gw-proxy sends it). ExternalAuth is not applied yet and must not be
//! skipped, so a rule that uses it answers 500.
//!
//! Connections to TLS, TCP and UDP ports are routed by [`Config::tls_route`]
//! and [`Config::l4_route`] (see `stream`).

pub mod attempts;
mod cors;
mod misdirected;
pub mod sni;
mod stream;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use gw_match::{BuildError, Router, host_of};
use gw_model::v1alpha1::http_filter::Kind;
use gw_model::v1alpha1::path_rewrite::Kind as RewriteKind;
use gw_model::v1alpha1::{
    Backend, EndpointSet, HeaderModifier, HttpFilter, HttpRouteTable, HttpRule, PathMatchType, PathRewrite,
    L4RouteTable, Listener, Protocol, RequestMirror, RequestRedirect, TlsMode, TlsRouteTable,
};
use http::header::{HOST, LOCATION};
use http::uri::PathAndQuery;
use http::{HeaderName, HeaderValue, StatusCode, Uri};

/// The scheme a listener serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
}

/// Everything a proxy needs to route requests, built from one set of
/// resources and then read-only.
#[derive(Debug, Default)]
pub struct Config {
    router: Router<Arc<RuleActions>>,
    upstreams: HashMap<String, Arc<Upstream>>,
    tls: stream::TlsTables,
    l4: stream::L4Tables,
    listener_hosts: misdirected::ListenerHosts,
}

/// The outcome of routing one request.
#[derive(Debug)]
pub enum Decision {
    /// Answer without contacting a backend.
    Respond(Response),
    Forward(Forward),
}

/// A response the proxy sends itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: StatusCode,
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

impl Response {
    /// A response with only a status.
    pub fn status(status: StatusCode) -> Self {
        Response { status, headers: Vec::new() }
    }
}

/// A request to forward. It owns what it needs, so it can live in
/// per-request state for the whole request.
#[derive(Debug, Clone)]
pub struct Forward {
    /// Where to send it. [`Upstream::pick`] returns `None` when the backend
    /// has no usable endpoint, which is a 503.
    pub upstream: Arc<Upstream>,
    actions: Arc<RuleActions>,
    choice: usize,
    /// CORS headers for the response of an actual cross-origin request.
    cors: Vec<(HeaderName, HeaderValue)>,
}

/// One Backend and its endpoints.
#[derive(Debug)]
pub struct Upstream {
    pub backend: Backend,
    ready: Vec<SocketAddr>,
    /// Serving but terminating endpoints, used only when none is ready.
    fallback: Vec<SocketAddr>,
    next: AtomicUsize,
}

impl Upstream {
    /// The next endpoint, round robin.
    pub fn pick(&self) -> Option<SocketAddr> {
        let list = if self.ready.is_empty() { &self.fallback } else { &self.ready };
        if list.is_empty() {
            return None;
        }
        Some(list[self.next.fetch_add(1, Ordering::Relaxed) % list.len()])
    }
}

/// Header edits, implemented by whatever holds request or response headers.
pub trait EditHeaders {
    fn set_header(&mut self, name: &HeaderName, value: &HeaderValue);
    fn append_header(&mut self, name: &HeaderName, value: &HeaderValue);
    fn remove_header(&mut self, name: &HeaderName);
}

/// Request edits: headers plus the URI.
pub trait EditRequest: EditHeaders {
    fn uri(&self) -> &Uri;
    fn set_uri(&mut self, uri: Uri);
}

impl EditHeaders for http::HeaderMap {
    fn set_header(&mut self, name: &HeaderName, value: &HeaderValue) {
        self.insert(name.clone(), value.clone());
    }
    fn append_header(&mut self, name: &HeaderName, value: &HeaderValue) {
        self.append(name.clone(), value.clone());
    }
    fn remove_header(&mut self, name: &HeaderName) {
        self.remove(name);
    }
}

impl EditHeaders for http::request::Parts {
    fn set_header(&mut self, name: &HeaderName, value: &HeaderValue) {
        self.headers.set_header(name, value);
    }
    fn append_header(&mut self, name: &HeaderName, value: &HeaderValue) {
        self.headers.append_header(name, value);
    }
    fn remove_header(&mut self, name: &HeaderName) {
        self.headers.remove_header(name);
    }
}

impl EditRequest for http::request::Parts {
    fn uri(&self) -> &Uri {
        &self.uri
    }
    fn set_uri(&mut self, uri: Uri) {
        self.uri = uri;
    }
}

#[derive(Debug)]
struct RuleActions {
    source: HttpRule,
    filters: Vec<Filter>,
    choices: Vec<Choice>,
    total_weight: u64,
    /// The rule's path prefix without a trailing slash, for
    /// ReplacePrefixMatch. Set only for prefix matches.
    prefix: Option<String>,
}

#[derive(Debug)]
struct Choice {
    /// None when the backendRef did not resolve or one of its filters cannot
    /// be applied: its share of traffic answers 500.
    backend: Option<String>,
    weight: u64,
    filters: Vec<Filter>,
}

#[derive(Debug)]
enum Filter {
    RequestHeaders(HeaderEdit),
    ResponseHeaders(HeaderEdit),
    Redirect(Redirect),
    Rewrite { host: Option<HeaderValue>, path: Option<Rewrite> },
    /// Applied on rules only: a preflight is answered before a backend is
    /// chosen.
    Cors(cors::Cors),
    Mirror(Mirror),
    /// A filter that is not applied yet and must not be skipped.
    FailClosed,
}

#[derive(Debug, Default)]
struct HeaderEdit {
    set: Vec<(HeaderName, HeaderValue)>,
    add: Vec<(HeaderName, HeaderValue)>,
    remove: Vec<HeaderName>,
}

/// A RequestMirror filter, its Backend looked up when the config is built.
#[derive(Debug)]
struct Mirror {
    /// None when the Backend has not been received: nothing to copy to,
    /// which never changes what the client gets.
    upstream: Option<Arc<Upstream>>,
    /// Share of requests copied, numerator and denominator; None copies all.
    fraction: Option<(u64, u64)>,
}

#[derive(Debug)]
struct Redirect {
    scheme: Option<String>,
    hostname: Option<String>,
    path: Option<Rewrite>,
    port: Option<u16>,
    status: StatusCode,
}

#[derive(Debug)]
enum Rewrite {
    Full(String),
    Prefix(String),
}

impl Config {
    /// Builds a config. Any invalid resource rejects the whole set.
    pub fn new(
        tables: impl IntoIterator<Item = HttpRouteTable>,
        backends: impl IntoIterator<Item = Backend>,
        endpoints: impl IntoIterator<Item = EndpointSet>,
    ) -> Result<Self, BuildError> {
        let mut sets: HashMap<String, EndpointSet> = endpoints.into_iter().map(|e| (e.name.clone(), e)).collect();
        let mut upstreams = HashMap::new();
        for backend in backends {
            let set = sets.remove(&backend.name).unwrap_or_default();
            let fail = |reason: String| BuildError { table: backend.name.clone(), reason };
            let mut ready = Vec::new();
            let mut fallback = Vec::new();
            for e in &set.endpoints {
                let ip = IpAddr::from_str(&e.address).map_err(|_| fail(format!("bad endpoint address {:?}", e.address)))?;
                let port = u16::try_from(e.port).map_err(|_| fail(format!("bad endpoint port {}", e.port)))?;
                let addr = SocketAddr::new(ip, port);
                if e.ready {
                    ready.push(addr);
                } else if e.serving && e.terminating {
                    fallback.push(addr);
                }
            }
            let name = backend.name.clone();
            upstreams.insert(name, Arc::new(Upstream { backend, ready, fallback, next: AtomicUsize::new(0) }));
        }
        let router = Router::with_data(tables, |r| RuleActions::new(r, &upstreams).map(Arc::new))?;
        Ok(Config { router, upstreams, tls: Default::default(), l4: Default::default(), listener_hosts: Default::default() })
    }

    /// Adds the TLS route tables. Any invalid table rejects the set.
    pub fn with_tls(mut self, tables: impl IntoIterator<Item = TlsRouteTable>) -> Result<Self, BuildError> {
        self.tls = stream::TlsTables::new(tables)?;
        Ok(self)
    }

    /// Adds the TCP and UDP route tables. Any invalid table rejects the set.
    pub fn with_l4(mut self, tables: impl IntoIterator<Item = L4RouteTable>) -> Result<Self, BuildError> {
        self.l4 = stream::L4Tables::new(tables)?;
        Ok(self)
    }

    /// Adds the listener hostnames of the HTTPS ports, for [`Config::misdirected`].
    pub fn with_listeners(mut self, listeners: &[Listener]) -> Self {
        self.listener_hosts = misdirected::ListenerHosts::new(listeners);
        self
    }

    /// Whether a request on an HTTPS port must be answered 421 (Misdirected
    /// Request): its Host selects another of the port's listeners than the
    /// SNI of its connection's handshake did.
    pub fn misdirected(&self, port: u16, sni: Option<&str>, req: &http::request::Parts) -> bool {
        self.listener_hosts.misdirected(port, sni, host_of(req).as_deref())
    }

    /// Where a connection to a TLS port goes, from the port and the
    /// ClientHello's SNI, and whether the proxy terminates TLS or passes it
    /// through. `None` closes the connection: no table, no resolved backend,
    /// or a Backend not received yet.
    pub fn tls_route(&self, port: u16, sni: Option<&str>, random: u64) -> Option<(TlsMode, Arc<Upstream>)> {
        let (mode, name) = self.tls.route(port, sni, random)?;
        Some((mode, self.upstreams.get(name)?.clone()))
    }

    /// Where a connection or datagram on a TCP or UDP port goes. `None`
    /// closes or drops it, as for [`Config::tls_route`].
    pub fn l4_route(&self, port: u16, protocol: Protocol, random: u64) -> Option<Arc<Upstream>> {
        let name = self.l4.backend(port, protocol, random)?;
        self.upstreams.get(name).cloned()
    }

    /// Routes one request. `port` and `scheme` are the listener's; `random`
    /// is any random number, used for weighted backend choice.
    pub fn decide(&self, port: u16, scheme: Scheme, req: &http::request::Parts, random: u64) -> Decision {
        let Some(m) = self.router.lookup(port, req) else {
            return Decision::Respond(Response::status(StatusCode::NOT_FOUND));
        };
        let actions = m.data;
        // A preflight is answered before any other filter: browsers do not
        // follow redirects or send credentials on it.
        let mut cors_headers = Vec::new();
        if let Some(c) = actions.filters.iter().find_map(|f| if let Filter::Cors(c) = f { Some(c) } else { None }) {
            match c.outcome(req) {
                cors::Outcome::Preflight(headers) => return Decision::Respond(Response { status: StatusCode::OK, headers }),
                cors::Outcome::Actual(headers) => cors_headers = headers,
                cors::Outcome::None => {}
            }
        }
        for f in &actions.filters {
            match f {
                Filter::FailClosed => return Decision::Respond(Response::status(StatusCode::INTERNAL_SERVER_ERROR)),
                Filter::Redirect(r) => return Decision::Respond(r.response(actions.prefix.as_deref(), port, scheme, req)),
                _ => {}
            }
        }
        let Some(choice) = actions.choose(random) else {
            return Decision::Respond(Response::status(StatusCode::INTERNAL_SERVER_ERROR));
        };
        let Some(name) = &actions.choices[choice].backend else {
            return Decision::Respond(Response::status(StatusCode::INTERNAL_SERVER_ERROR));
        };
        // The route may arrive before its Backend: unavailable, not broken.
        let Some(upstream) = self.upstreams.get(name) else {
            return Decision::Respond(Response::status(StatusCode::SERVICE_UNAVAILABLE));
        };
        Decision::Forward(Forward { upstream: upstream.clone(), actions: actions.clone(), choice, cors: cors_headers })
    }
}

impl Forward {
    /// The rule being applied, for its timeouts, retry policy and source.
    pub fn rule(&self) -> &HttpRule {
        &self.actions.source
    }

    /// Applies the rule's and the backendRef's request filters.
    pub fn edit_request(&self, req: &mut impl EditRequest) {
        for f in self.filters() {
            match f {
                Filter::RequestHeaders(e) => e.apply(req),
                Filter::Rewrite { host, path } => {
                    if let Some(h) = host {
                        req.set_header(&HOST, h);
                    }
                    if let Some(p) = path {
                        let new = p.apply(self.actions.prefix.as_deref(), req.uri().path());
                        if let Some(uri) = with_path(req.uri(), &new) {
                            req.set_uri(uri);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Applies the rule's and the backendRef's response filters, then the
    /// CORS headers, which replace any the backend sent.
    pub fn edit_response(&self, resp: &mut impl EditHeaders) {
        for f in self.filters() {
            if let Filter::ResponseHeaders(e) = f {
                e.apply(resp);
            }
        }
        for (n, v) in &self.cors {
            resp.set_header(n, v);
        }
    }

    /// The mirror backends that get a copy of this request: those of the
    /// rule's and the backendRef's mirror filters that sample it. `random`
    /// gives an independent random number per sampled filter.
    pub fn mirrors(&self, mut random: impl FnMut() -> u64) -> Vec<Arc<Upstream>> {
        self.filters()
            .filter_map(|f| match f {
                Filter::Mirror(m) => m.upstream.as_ref().filter(|_| m.samples(&mut random)).cloned(),
                _ => None,
            })
            .collect()
    }

    fn filters(&self) -> impl Iterator<Item = &Filter> {
        self.actions.filters.iter().chain(&self.actions.choices[self.choice].filters)
    }
}

impl RuleActions {
    fn new(rule: &HttpRule, upstreams: &HashMap<String, Arc<Upstream>>) -> Result<Self, String> {
        let prefix = rule
            .r#match
            .as_ref()
            .and_then(|m| m.path.as_ref())
            .filter(|p| p.r#type() == PathMatchType::Prefix)
            .map(|p| p.value.trim_end_matches('/').to_string());
        let filters = filters(&rule.filters, prefix.is_some(), upstreams)?;
        let mut choices = Vec::new();
        for b in &rule.backends {
            let filters = filters_of_backend(&b.filters, prefix.is_some(), upstreams)?;
            let fail_closed = filters.iter().any(|f| matches!(f, Filter::FailClosed));
            choices.push(Choice {
                backend: (!b.backend_name.is_empty() && !fail_closed).then(|| b.backend_name.clone()),
                weight: u64::from(b.weight),
                filters,
            });
        }
        let total_weight = choices.iter().map(|c| c.weight).sum();
        Ok(RuleActions { source: rule.clone(), filters, choices, total_weight, prefix })
    }

    /// Index of the weighted choice for `random`.
    fn choose(&self, random: u64) -> Option<usize> {
        if self.total_weight == 0 {
            return None;
        }
        let mut point = random % self.total_weight;
        for (i, c) in self.choices.iter().enumerate() {
            if point < c.weight {
                return Some(i);
            }
            point -= c.weight;
        }
        None
    }
}

fn filters_of_backend(
    fs: &[HttpFilter],
    has_prefix: bool,
    upstreams: &HashMap<String, Arc<Upstream>>,
) -> Result<Vec<Filter>, String> {
    let out = filters(fs, has_prefix, upstreams)?;
    if out.iter().any(|f| matches!(f, Filter::Redirect(_))) {
        return Err("a backendRef filter cannot redirect".into());
    }
    Ok(out)
}

fn filters(fs: &[HttpFilter], has_prefix: bool, upstreams: &HashMap<String, Arc<Upstream>>) -> Result<Vec<Filter>, String> {
    let mut out = Vec::new();
    for f in fs {
        let Some(kind) = &f.kind else { return Err("filter without a kind".into()) };
        out.push(match kind {
            Kind::RequestHeaderModifier(m) => Filter::RequestHeaders(HeaderEdit::new(m)?),
            Kind::ResponseHeaderModifier(m) => Filter::ResponseHeaders(HeaderEdit::new(m)?),
            Kind::RequestRedirect(r) => Filter::Redirect(Redirect::new(r, has_prefix)?),
            Kind::UrlRewrite(r) => Filter::Rewrite {
                host: if r.hostname.is_empty() { None } else { Some(header_value(&r.hostname)?) },
                path: Rewrite::new(r.path.as_ref(), has_prefix)?,
            },
            Kind::RequestMirror(m) => Filter::Mirror(Mirror::new(m, upstreams)?),
            Kind::ExternalAuth(_) => Filter::FailClosed,
            Kind::Cors(c) => Filter::Cors(cors::Cors::new(c)?),
        });
    }
    Ok(out)
}

impl HeaderEdit {
    fn new(m: &HeaderModifier) -> Result<Self, String> {
        let pair = |h: &gw_model::v1alpha1::Header| Ok((header_name(&h.name)?, header_value(&h.value)?));
        Ok(HeaderEdit {
            set: m.set.iter().map(pair).collect::<Result<_, String>>()?,
            add: m.add.iter().map(pair).collect::<Result<_, String>>()?,
            remove: m.remove.iter().map(|n| header_name(n)).collect::<Result<_, _>>()?,
        })
    }

    fn apply(&self, h: &mut impl EditHeaders) {
        for (n, v) in &self.set {
            h.set_header(n, v);
        }
        for (n, v) in &self.add {
            h.append_header(n, v);
        }
        for n in &self.remove {
            h.remove_header(n);
        }
    }
}

impl Mirror {
    fn new(m: &RequestMirror, upstreams: &HashMap<String, Arc<Upstream>>) -> Result<Self, String> {
        let fraction = match (m.numerator, m.denominator) {
            (0, 0) => None,
            (n, d) if d > 0 && n <= d => Some((u64::from(n), u64::from(d))),
            (n, d) => return Err(format!("mirror fraction {n}/{d} is not valid")),
        };
        Ok(Mirror { upstream: upstreams.get(&m.backend_name).cloned(), fraction })
    }

    /// Whether this request is copied, each one independently.
    fn samples(&self, random: &mut impl FnMut() -> u64) -> bool {
        self.fraction.is_none_or(|(n, d)| random() % d < n)
    }
}

impl Redirect {
    fn new(r: &RequestRedirect, has_prefix: bool) -> Result<Self, String> {
        let status = match r.status_code {
            0 => StatusCode::FOUND,
            301 | 302 | 303 | 307 | 308 => StatusCode::from_u16(r.status_code as u16).map_err(|e| e.to_string())?,
            other => return Err(format!("redirect status {other} is not allowed")),
        };
        let port = match r.port {
            0 => None,
            p => Some(u16::try_from(p).map_err(|_| format!("redirect port {p} is out of range"))?),
        };
        let scheme = match r.scheme.as_str() {
            "" => None,
            "http" | "https" => Some(r.scheme.clone()),
            other => return Err(format!("redirect scheme {other:?} is not supported")),
        };
        Ok(Redirect {
            scheme,
            hostname: (!r.hostname.is_empty()).then(|| r.hostname.clone()),
            path: Rewrite::new(r.path.as_ref(), has_prefix)?,
            port,
            status,
        })
    }

    /// The redirect response. Gateway API port rules: an explicit port wins;
    /// a changed scheme uses its well-known port; otherwise the listener's.
    /// The port is left out when it is the scheme's well-known one.
    fn response(&self, prefix: Option<&str>, listener_port: u16, scheme: Scheme, req: &http::request::Parts) -> Response {
        let scheme = self.scheme.as_deref().unwrap_or(scheme.as_str());
        let default_port = if scheme == "https" { 443 } else { 80 };
        let port = match (self.port, &self.scheme) {
            (Some(p), _) => p,
            (None, Some(_)) => default_port,
            (None, None) => listener_port,
        };
        let host = self.hostname.clone().or_else(|| host_of(req)).unwrap_or_default();
        let path = match &self.path {
            Some(p) => p.apply(prefix, req.uri.path()),
            None => req.uri.path().to_string(),
        };
        let mut location = format!("{scheme}://{host}");
        if port != default_port {
            location.push_str(&format!(":{port}"));
        }
        location.push_str(&path);
        if let Some(q) = req.uri.query() {
            location.push('?');
            location.push_str(q);
        }
        let headers = HeaderValue::from_str(&location).map(|v| vec![(LOCATION, v)]).unwrap_or_default();
        Response { status: self.status, headers }
    }
}

impl Rewrite {
    fn new(p: Option<&PathRewrite>, has_prefix: bool) -> Result<Option<Self>, String> {
        let Some(kind) = p.and_then(|p| p.kind.as_ref()) else { return Ok(None) };
        let (rewrite, value) = match kind {
            RewriteKind::ReplaceFullPath(v) => (Rewrite::Full(v.clone()), v),
            RewriteKind::ReplacePrefixMatch(v) => {
                if !has_prefix {
                    return Err("ReplacePrefixMatch needs a PathPrefix match".into());
                }
                (Rewrite::Prefix(v.clone()), v)
            }
        };
        if !value.starts_with('/') || PathAndQuery::from_str(value).is_err() {
            return Err(format!("bad path {value:?}"));
        }
        Ok(Some(rewrite))
    }

    /// The new path. `prefix` is the matched prefix without trailing slash;
    /// the request path starts with it, element-wise.
    fn apply(&self, prefix: Option<&str>, path: &str) -> String {
        match self {
            Rewrite::Full(v) => v.clone(),
            Rewrite::Prefix(v) => {
                let rest = path.get(prefix.unwrap_or("").len()..).unwrap_or("");
                let out = format!("{}{rest}", v.trim_end_matches('/'));
                if out.is_empty() { "/".to_string() } else { out }
            }
        }
    }
}

/// The URI with a new path and the same query.
fn with_path(uri: &Uri, path: &str) -> Option<Uri> {
    let pq = match uri.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    };
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(PathAndQuery::from_str(&pq).ok()?);
    Uri::from_parts(parts).ok()
}

fn header_name(n: &str) -> Result<HeaderName, String> {
    HeaderName::from_bytes(n.as_bytes()).map_err(|_| format!("bad header name {n:?}"))
}

fn header_value(v: &str) -> Result<HeaderValue, String> {
    HeaderValue::from_str(v).map_err(|_| format!("bad header value {v:?}"))
}

#[cfg(test)]
mod tests;

