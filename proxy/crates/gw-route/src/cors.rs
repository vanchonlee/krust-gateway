//! The HTTPRoute CORS filter: answers preflight requests itself and adds the
//! CORS response headers to actual requests from an allowed origin.
//!
//! The allowed origin is always echoed rather than answered with "*": Gateway
//! API allows either without credentials and requires the echo with them, and
//! echoing is what every browser accepts. Wildcard methods and headers are
//! answered the same way, with what the preflight asked for.

use gw_model::v1alpha1::CorsPolicy;
use http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE, ACCESS_CONTROL_REQUEST_HEADERS,
    ACCESS_CONTROL_REQUEST_METHOD, ORIGIN, VARY,
};
use http::{HeaderName, HeaderValue, Method};

/// Gateway API default for `maxAge`.
const DEFAULT_MAX_AGE: u32 = 5;

#[derive(Debug)]
pub(crate) struct Cors {
    origins: Origins,
    credentials: bool,
    methods: List,
    headers: List,
    /// Joined `exposeHeaders`, None when empty (or "*" with credentials,
    /// which the header cannot say).
    expose: Option<HeaderValue>,
    max_age: HeaderValue,
}

#[derive(Debug)]
enum Origins {
    Any,
    Some(Vec<OriginPattern>),
}

/// Configured methods or headers: "*", or a list sent joined.
#[derive(Debug)]
enum List {
    Any,
    Some(Option<HeaderValue>),
}

#[derive(Debug, PartialEq, Eq)]
struct OriginPattern {
    scheme: String,
    /// Lowercase host. With `wildcard`, the suffix after the "*" (".bar.com").
    host: String,
    wildcard: bool,
    port: u16,
}

/// What the filter does with a request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Not a CORS request, or its origin is not allowed: nothing to add.
    None,
    /// A preflight: answer it with these headers, without a backend.
    Preflight(Vec<(HeaderName, HeaderValue)>),
    /// An actual request from an allowed origin: add these to the response.
    Actual(Vec<(HeaderName, HeaderValue)>),
}

impl Cors {
    pub(crate) fn new(p: &CorsPolicy) -> Result<Self, String> {
        let origins = if p.allow_origins.iter().any(|o| o == "*") {
            Origins::Any
        } else {
            Origins::Some(
                p.allow_origins
                    .iter()
                    .map(|o| OriginPattern::parse(o).ok_or_else(|| format!("bad CORS origin {o:?}")))
                    .collect::<Result<_, _>>()?,
            )
        };
        let list = |items: &[String], what: &str| -> Result<List, String> {
            if items.iter().any(|i| i == "*") {
                return Ok(List::Any);
            }
            Ok(List::Some(join(items).map_err(|_| format!("bad CORS {what} {items:?}"))?))
        };
        let expose = if p.allow_credentials && p.expose_headers.iter().any(|h| h == "*") {
            None
        } else {
            join(&p.expose_headers).map_err(|_| format!("bad CORS exposeHeaders {:?}", p.expose_headers))?
        };
        let max_age = if p.max_age_seconds == 0 { DEFAULT_MAX_AGE } else { p.max_age_seconds };
        Ok(Cors {
            origins,
            credentials: p.allow_credentials,
            methods: list(&p.allow_methods, "allowMethods")?,
            headers: list(&p.allow_headers, "allowHeaders")?,
            expose,
            max_age: HeaderValue::from(max_age),
        })
    }

    /// Decides what to do with a request.
    pub(crate) fn outcome(&self, req: &http::request::Parts) -> Outcome {
        let Some(origin) = req.headers.get(ORIGIN) else { return Outcome::None };
        let preflight = req.method == Method::OPTIONS && req.headers.contains_key(ACCESS_CONTROL_REQUEST_METHOD);
        if !self.allows(origin) {
            // A preflight is still answered here, without CORS headers, so
            // the browser refuses the request and the backend never sees it.
            return if preflight { Outcome::Preflight(vec![(VARY, HeaderValue::from_static("Origin"))]) } else { Outcome::None };
        }
        let mut h = vec![(ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone()), (VARY, HeaderValue::from_static("Origin"))];
        if self.credentials {
            h.push((ACCESS_CONTROL_ALLOW_CREDENTIALS, HeaderValue::from_static("true")));
        }
        if !preflight {
            if let Some(e) = &self.expose {
                h.push((ACCESS_CONTROL_EXPOSE_HEADERS, e.clone()));
            }
            return Outcome::Actual(h);
        }
        let echo = |name: &HeaderName| req.headers.get(name).cloned();
        let methods = match &self.methods {
            List::Any => echo(&ACCESS_CONTROL_REQUEST_METHOD),
            List::Some(v) => v.clone(),
        };
        let headers = match &self.headers {
            List::Any => echo(&ACCESS_CONTROL_REQUEST_HEADERS),
            List::Some(v) => v.clone(),
        };
        h.extend(methods.map(|v| (ACCESS_CONTROL_ALLOW_METHODS, v)));
        h.extend(headers.map(|v| (ACCESS_CONTROL_ALLOW_HEADERS, v)));
        if let Some(e) = &self.expose {
            h.push((ACCESS_CONTROL_EXPOSE_HEADERS, e.clone()));
        }
        h.push((ACCESS_CONTROL_MAX_AGE, self.max_age.clone()));
        Outcome::Preflight(h)
    }

    fn allows(&self, origin: &HeaderValue) -> bool {
        match &self.origins {
            Origins::Any => true,
            Origins::Some(patterns) => {
                let Some(o) = origin.to_str().ok().and_then(Origin::parse) else { return false };
                patterns.iter().any(|p| p.matches(&o))
            }
        }
    }
}

fn join(items: &[String]) -> Result<Option<HeaderValue>, http::header::InvalidHeaderValue> {
    if items.is_empty() {
        return Ok(None);
    }
    HeaderValue::from_str(&items.join(", ")).map(Some)
}

/// A request's Origin header, parsed.
struct Origin {
    scheme: String,
    host: String,
    port: u16,
}

impl Origin {
    fn parse(s: &str) -> Option<Self> {
        let (scheme, host, port) = split_origin(s)?;
        Some(Origin { scheme, host, port })
    }
}

impl OriginPattern {
    fn parse(s: &str) -> Option<Self> {
        let (scheme, host, port) = split_origin(s)?;
        match host.strip_prefix('*') {
            Some(rest) if !rest.contains('*') => Some(OriginPattern { scheme, host: rest.to_string(), wildcard: true, port }),
            Some(_) => None,
            None if host.contains('*') => None,
            None => Some(OriginPattern { scheme, host, wildcard: false, port }),
        }
    }

    /// "*" matches any number of labels to its left, at least one character.
    fn matches(&self, o: &Origin) -> bool {
        self.scheme == o.scheme
            && self.port == o.port
            && if self.wildcard { o.host.len() > self.host.len() && o.host.ends_with(&self.host) } else { o.host == self.host }
    }
}

/// "<scheme>://<host>[:<port>]" into its parts, lowercased, with the
/// scheme's default port when there is none.
fn split_origin(s: &str) -> Option<(String, String, u16)> {
    let (scheme, rest) = s.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() || rest.contains('/') {
        return None;
    }
    let (host, port) = match rest.rsplit_once(':') {
        // An IPv6 literal without a port: the last ':' is inside the brackets.
        Some((h, p)) if !p.contains(']') => (h, p.parse().ok()?),
        _ => (rest, default),
    };
    Some((scheme, host.to_ascii_lowercase(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(origins: &[&str], methods: &[&str], headers: &[&str], creds: bool) -> Cors {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect();
        Cors::new(&CorsPolicy {
            allow_origins: v(origins),
            allow_methods: v(methods),
            allow_headers: v(headers),
            expose_headers: v(&["x-header-3", "x-header-4"]),
            allow_credentials: creds,
            max_age_seconds: 0,
        })
        .unwrap()
    }

    fn req(method: &str, headers: &[(&str, &str)]) -> http::request::Parts {
        let mut b = http::Request::builder().method(method).uri("/cors");
        for (n, v) in headers {
            b = b.header(*n, *v);
        }
        b.body(()).unwrap().into_parts().0
    }

    fn get<'a>(h: &'a [(HeaderName, HeaderValue)], name: &HeaderName) -> Option<&'a str> {
        h.iter().find(|(n, _)| n == name).map(|(_, v)| v.to_str().unwrap())
    }

    #[test]
    fn origin_patterns() {
        let c = policy(&["https://www.foo.com", "https://*.bar.com", "http://x.org:8080"], &[], &[], false);
        let ok = |o: &str| c.allows(&HeaderValue::from_str(o).unwrap());
        assert!(ok("https://www.foo.com"));
        assert!(ok("HTTPS://WWW.FOO.COM:443"));
        assert!(ok("https://www.bar.com"));
        assert!(ok("https://xpto.www.bar.com"));
        assert!(!ok("https://bar.com"));
        assert!(!ok("http://www.bar.com"));
        assert!(!ok("https://foobar.com"));
        assert!(!ok("https://www.foo.com:8443"));
        assert!(ok("http://x.org:8080"));
        assert!(!ok("http://x.org"));
        assert!(!ok("null"));
        assert!(OriginPattern::parse("https://a.*.com").is_none());
        assert!(OriginPattern::parse("ftp://a.com").is_none());
    }

    #[test]
    fn preflight_lists() {
        let c = policy(&["https://www.foo.com"], &["GET", "OPTIONS"], &["x-header-1", "x-header-2"], true);
        let r = req(
            "OPTIONS",
            &[("origin", "https://www.foo.com"), ("access-control-request-method", "GET"), ("access-control-request-headers", "x-header-1")],
        );
        let Outcome::Preflight(h) = c.outcome(&r) else { panic!("not a preflight") };
        assert_eq!(get(&h, &ACCESS_CONTROL_ALLOW_ORIGIN), Some("https://www.foo.com"));
        assert_eq!(get(&h, &ACCESS_CONTROL_ALLOW_METHODS), Some("GET, OPTIONS"));
        assert_eq!(get(&h, &ACCESS_CONTROL_ALLOW_HEADERS), Some("x-header-1, x-header-2"));
        assert_eq!(get(&h, &ACCESS_CONTROL_EXPOSE_HEADERS), Some("x-header-3, x-header-4"));
        assert_eq!(get(&h, &ACCESS_CONTROL_MAX_AGE), Some("5"));
        assert_eq!(get(&h, &ACCESS_CONTROL_ALLOW_CREDENTIALS), Some("true"));
    }

    #[test]
    fn preflight_wildcards_echo_the_request() {
        let c = policy(&["*"], &["*"], &["*"], true);
        let r = req(
            "OPTIONS",
            &[("origin", "https://other.foo.com"), ("access-control-request-method", "PUT"), ("access-control-request-headers", "x-a, x-b")],
        );
        let Outcome::Preflight(h) = c.outcome(&r) else { panic!("not a preflight") };
        assert_eq!(get(&h, &ACCESS_CONTROL_ALLOW_ORIGIN), Some("https://other.foo.com"));
        assert_eq!(get(&h, &ACCESS_CONTROL_ALLOW_METHODS), Some("PUT"));
        assert_eq!(get(&h, &ACCESS_CONTROL_ALLOW_HEADERS), Some("x-a, x-b"));

        // Without Access-Control-Request-Headers there is nothing to echo.
        let r = req("OPTIONS", &[("origin", "https://a.com"), ("access-control-request-method", "PUT")]);
        let Outcome::Preflight(h) = c.outcome(&r) else { panic!("not a preflight") };
        assert_eq!(get(&h, &ACCESS_CONTROL_ALLOW_HEADERS), None);
    }

    #[test]
    fn origin_not_allowed() {
        let c = policy(&["https://www.foo.com"], &["GET"], &[], false);
        let pre = req("OPTIONS", &[("origin", "https://foobar.com"), ("access-control-request-method", "GET")]);
        let Outcome::Preflight(h) = c.outcome(&pre) else { panic!("not a preflight") };
        assert_eq!(get(&h, &ACCESS_CONTROL_ALLOW_ORIGIN), None);
        assert_eq!(c.outcome(&req("GET", &[("origin", "https://foobar.com")])), Outcome::None);
    }

    #[test]
    fn actual_request() {
        let c = policy(&["https://www.foo.com"], &["GET"], &[], false);
        let Outcome::Actual(h) = c.outcome(&req("GET", &[("origin", "https://www.foo.com")])) else { panic!("no headers") };
        assert_eq!(get(&h, &ACCESS_CONTROL_ALLOW_ORIGIN), Some("https://www.foo.com"));
        assert_eq!(get(&h, &ACCESS_CONTROL_ALLOW_CREDENTIALS), None);
        assert_eq!(get(&h, &ACCESS_CONTROL_EXPOSE_HEADERS), Some("x-header-3, x-header-4"));
        assert_eq!(get(&h, &ACCESS_CONTROL_ALLOW_METHODS), None);
        // No Origin: not a CORS request. OPTIONS without the request-method
        // header is an ordinary request.
        assert_eq!(c.outcome(&req("GET", &[])), Outcome::None);
        assert!(matches!(c.outcome(&req("OPTIONS", &[("origin", "https://www.foo.com")])), Outcome::Actual(_)));
    }
}
