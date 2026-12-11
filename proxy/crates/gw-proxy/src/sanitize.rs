//! What the proxy does to a request before it is routed, so that routing
//! and the backend see the same request, a client cannot undo what a route
//! adds, the backend learns who the client is, and the request has an id to
//! find it by in the logs of both.

use std::cell::RefCell;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::net::IpAddr;

use gw_match::path::{self, Normalized};
use http::header::{CONNECTION, CONTENT_TYPE, HOST, HeaderName, HeaderValue};
use http::uri::PathAndQuery;
use http::{Method, Uri};
use pingora::http::RequestHeader;
use pingora::http::authority::{RawTargetAuthority, raw_target_authority};

const X_FORWARDED_FOR: &str = "x-forwarded-for";
const X_FORWARDED_PROTO: &str = "x-forwarded-proto";
pub const X_REQUEST_ID: &str = "x-request-id";

/// Prepares a request for routing, once [`path`] let it go on. `client` is
/// the address the connection came from and `https` whether the listener
/// terminated TLS.
pub fn request(req: &mut RequestHeader, client: Option<IpAddr>, https: bool) {
    drop_nominated_headers(req);
    forwarded(req, client, https);
    request_id(req);
}

/// What becomes of a request once its path is normalized.
#[derive(Debug, PartialEq, Eq)]
pub enum Path {
    /// Route it, with the normalized path.
    Go,
    /// Answer 307 with this Location: the normalized path and the query.
    Redirect(HeaderValue),
    /// Answer 400.
    Refuse,
}

/// Normalizes the request's path before anything reads it, so that routing
/// and the backend see the same one (see `gw_match::path`). gRPC clients do
/// not follow redirects, so a gRPC request that would be redirected is
/// refused, as Envoy does.
///
/// Only a request target that is a path is routed (see [`origin_form`]).
pub fn path(req: &mut RequestHeader, options: path::Options) -> Path {
    if !origin_form(req) {
        return Path::Refuse;
    }
    match path::normalize(req.uri.path(), options) {
        Normalized::Unchanged => Path::Go,
        Normalized::Reject => Path::Refuse,
        Normalized::Changed(path) => match with_path(&req.uri, &path) {
            Some(uri) => {
                req.set_uri(uri);
                Path::Go
            }
            // Not a URI any more: rather no request than one routed by a
            // path the backend reads differently.
            None => Path::Refuse,
        },
        Normalized::Redirect(path) => {
            let grpc = req.headers.get(CONTENT_TYPE).is_some_and(|t| t.as_bytes().starts_with(b"application/grpc"));
            let location = match req.uri.query() {
                Some(q) => format!("{path}?{q}"),
                None => path,
            };
            // A Location starting with `//` names another host. The path
            // has no `\` left, but may keep `//` when slashes are not merged.
            match HeaderValue::from_str(&location) {
                Ok(location) if !grpc && !location.as_bytes().starts_with(b"//") => Path::Redirect(location),
                _ => Path::Refuse,
            }
        }
    }
}

/// Makes the request target one the backend reads as the path that is
/// routed; false when it cannot be, and the request is to be refused.
///
/// For a target that is not a path, Pingora routes by `/` but sends the
/// target on as it came. A backend may read a path into it: Go's net/http
/// serves `GET x:/admin` as `/admin`, past a route that keeps `/admin` away.
/// So the only targets let through are a path (origin-form), `*` for
/// OPTIONS, and an `http` or `https` URL (absolute-form, which clients send
/// to proxies), whose path and query Pingora keeps in the URI and which goes
/// on in origin-form, as Envoy sends it. RFC 9112 section 3.2 allows nothing
/// else outside CONNECT, which is not served.
fn origin_form(req: &mut RequestHeader) -> bool {
    let target = req.raw_path();
    if target.first() == Some(&b'/') {
        return true;
    }
    if target == b"*" {
        return req.method == Method::OPTIONS;
    }
    let url = matches!(raw_target_authority(target),
        RawTargetAuthority::Absolute { scheme, .. } if scheme.eq_ignore_ascii_case(b"http") || scheme.eq_ignore_ascii_case(b"https"));
    if url {
        // Pingora has checked the authority against Host; the URI holds the
        // path and query alone, and setting it drops the target as it came.
        let uri = req.uri.clone();
        req.set_uri(uri);
    }
    url
}

/// Whether the request names its host the way every party reads alike;
/// false when it does not, and the request is to be refused.
///
/// Routing takes the name up to the last colon and compares its end with a
/// wildcard hostname. A backend may read the same value another way: an
/// application that parses `http://` followed by the Host field as a URL
/// takes the name up to the first `/`, `?` or `#`, and some URL parsers
/// decode escapes in it, as curl's does. So `api.example.com/.example.com`
/// was routed by the rules of `*.example.com` and served as
/// `api.example.com`, past the rules for that name; and a value with two
/// colons has no one reading at all. Pingora refuses a second Host field,
/// userinfo, and a Host that differs from the `:authority` or the URL of the
/// request; what the one value is made of is checked here.
///
/// Let through: a name of letters, digits, `-`, `.` and `_`, or an IP
/// address in brackets, with at most a port of digits; and an empty Host,
/// which names nothing. A hostname of a listener or a route can be nothing
/// else. Envoy refuses a Host with a space, `/`, `?`, `#` or `\` as well
/// (`http.invalid_authority`) but lets `%`, `,` and more colons through.
/// RFC 9112 section 3.2 has a request with an invalid Host answered 400.
pub fn host(req: &RequestHeader) -> bool {
    let authority = req.uri.authority().map(|a| a.as_str().as_bytes());
    let header = req.headers.get(HOST).map(|h| h.as_bytes());
    authority.is_none_or(valid_host) && header.is_none_or(valid_host)
}

fn valid_host(value: &[u8]) -> bool {
    let (name, port) = if value.first() == Some(&b'[') {
        let Some(end) = value.iter().position(|&b| b == b']') else { return false };
        let address = &value[1..end];
        if address.is_empty() || !address.iter().all(|&b| b.is_ascii_hexdigit() || b == b':' || b == b'.') {
            return false;
        }
        (address, &value[end + 1..])
    } else {
        let end = value.iter().position(|&b| b == b':').unwrap_or(value.len());
        let name = &value[..end];
        if !name.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')) {
            return false;
        }
        (name, &value[end..])
    };
    match port {
        [] => true,
        [b':', digits @ ..] => !name.is_empty() && digits.len() <= 5 && digits.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

/// What becomes of a request with an underscore in the name of a header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Underscores {
    /// The request is refused (400).
    Reject,
    /// Those headers are removed and the rest of the request goes on.
    Drop,
    /// Nothing: the headers reach the backend.
    Allow,
}

impl Underscores {
    /// From the word in GW_HEADERS_WITH_UNDERSCORES.
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "reject" => Some(Self::Reject),
            "drop" => Some(Self::Drop),
            "allow" => Some(Self::Allow),
            _ => None,
        }
    }
}

/// Deals with headers that have an underscore in their name as `action`
/// says; false when the request is to be refused. Call before
/// [`request`], and before anything reads the headers.
///
/// Much software hands headers to the application as variables named
/// after them, with `-` turned into `_` (CGI, and what follows it: WSGI,
/// PHP, Rack). There `X_Forwarded_For` and `X-Forwarded-For` are one name,
/// and a client that sends the first can pass for another address, or undo
/// a header a route sets, past a proxy that only knows the second. Envoy
/// Gateway refuses such requests unless told otherwise, and nginx drops
/// the headers.
pub fn underscores(req: &mut RequestHeader, action: Underscores) -> bool {
    let has = |name: &HeaderName| name.as_str().contains('_');
    if action == Underscores::Allow || !req.headers.keys().any(has) {
        return true;
    }
    if action == Underscores::Reject {
        return false;
    }
    let names: Vec<HeaderName> = req.headers.keys().filter(|n| has(n)).cloned().collect();
    for name in &names {
        req.remove_header(name);
    }
    true
}

thread_local! {
    /// Where request ids come from: a generator per thread, seeded with
    /// what the system gives the standard library for its hash maps, so
    /// that two proxies, or two threads of one, do not make the same ids.
    static IDS: RefCell<fastrand::Rng> = RefCell::new(fastrand::Rng::with_seed(RandomState::new().build_hasher().finish()));
}

/// Gives the request an X-Request-Id unless it came with one.
///
/// The id goes to the backend and into the access log, which is how a line
/// there is matched with the backend's own log. One that came with the
/// request is kept: whoever sent it, a load balancer or the client, has
/// logged it as well. An id is a label, not a credential, and nothing in
/// the proxy depends on its being unique.
fn request_id(req: &mut RequestHeader) {
    if req.headers.get(X_REQUEST_ID).is_some_and(|id| !id.is_empty()) {
        return;
    }
    let id = uuid(IDS.with_borrow_mut(|ids| ids.u128(..)));
    // Hex digits and hyphens: a valid value.
    if let Ok(id) = HeaderValue::from_bytes(&id) {
        let _ = req.insert_header(X_REQUEST_ID, id);
    }
}

/// A version 4 (random) UUID in its usual form, from 128 random bits.
fn uuid(random: u128) -> [u8; 36] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    // The 13th digit is the version, the top two bits of the 17th the variant.
    let n = (random & !(0xf << 76) | 0x4 << 76) & !(0x3 << 62) | 0x2 << 62;
    let mut out = [b'-'; 36];
    let mut at = 0;
    for digit in 0..32 {
        if matches!(digit, 8 | 12 | 16 | 20) {
            at += 1;
        }
        out[at] = HEX[(n >> (124 - 4 * digit) & 0xf) as usize];
        at += 1;
    }
    out
}

/// Tells the backend where the request came from.
///
/// The client's address goes to the end of X-Forwarded-For, after whatever
/// the request already carried: a load balancer in front of the gateway may
/// have put the real client there. The last address is therefore the only
/// one this proxy vouches for; the ones before it are the client's word.
/// X-Forwarded-Proto is the listener's protocol, whatever the client sent.
/// A route's filters run later and can change both.
///
/// This runs for every request, and what it allocates shows in the
/// throughput: the address is written to the stack, and the names are
/// given as static strings, which Pingora keeps without copying them.
fn forwarded(req: &mut RequestHeader, client: Option<IpAddr>, https: bool) {
    if let Some(client) = client {
        // Room for the longest IPv6 address.
        let mut address = [0u8; 45];
        let mut rest = &mut address[..];
        let _ = write!(rest, "{}", client.to_canonical());
        let free = rest.len();
        let address = &address[..address.len() - free];
        // Bytes of header values and an address: a valid value.
        let chain = if req.headers.contains_key(X_FORWARDED_FOR) {
            let mut chain = Vec::with_capacity(64);
            for earlier in req.headers.get_all(X_FORWARDED_FOR) {
                chain.extend_from_slice(earlier.as_bytes());
                chain.extend_from_slice(b", ");
            }
            chain.extend_from_slice(address);
            HeaderValue::from_bytes(&chain)
        } else {
            HeaderValue::from_bytes(address)
        };
        if let Ok(chain) = chain {
            let _ = req.insert_header(X_FORWARDED_FOR, chain);
        }
    }
    let proto = HeaderValue::from_static(if https { "https" } else { "http" });
    let _ = req.insert_header(X_FORWARDED_PROTO, proto);
}

/// Connection options that are not left to this module: the ones about the
/// connection itself, the hop-by-hop headers Pingora removes on its own
/// when it writes the upstream request, and Host, which like the
/// X-Forwarded-* headers it refuses to see nominated (it answers 400).
const LEFT_TO_PINGORA: [&str; 12] = [
    "close",
    "keep-alive",
    "upgrade",
    "connection",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "http2-settings",
    "host",
];

/// Removes the headers the request's Connection header names, and their
/// names from it.
///
/// A client may name any header there to have it end at the proxy. Pingora
/// honours that, but only when it writes the upstream request, after the
/// route's filters ran: `Connection: x-user` would then also remove an
/// `x-user` header a filter had just set. Removing the client's headers
/// first leaves the filters' alone.
fn drop_nominated_headers(req: &mut RequestHeader) {
    if !req.headers.contains_key(CONNECTION) {
        return;
    }
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    for value in req.headers.get_all(CONNECTION) {
        for option in value.as_bytes().split(|b| *b == b',').map(|o| o.trim_ascii()).filter(|o| !o.is_empty()) {
            match HeaderName::from_bytes(option) {
                Ok(name) if !LEFT_TO_PINGORA.contains(&name.as_str()) && !name.as_str().starts_with("x-forwarded-") => {
                    dropped.push(name);
                }
                // Also what is no header name: Pingora rejects it.
                _ => kept.push(option.to_vec()),
            }
        }
    }
    if dropped.is_empty() {
        return;
    }
    for name in &dropped {
        req.remove_header(name);
    }
    match HeaderValue::from_bytes(&kept.join(&b", "[..])) {
        Ok(v) if !kept.is_empty() => {
            let _ = req.insert_header(CONNECTION, v);
        }
        _ => {
            req.remove_header(&CONNECTION);
        }
    }
}

/// The URI with another path, its authority and query kept.
fn with_path(uri: &Uri, path: &str) -> Option<Uri> {
    let path_and_query = match uri.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    };
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(PathAndQuery::try_from(path_and_query).ok()?);
    Uri::from_parts(parts).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(headers: &[(&'static str, &str)]) -> RequestHeader {
        let mut r = RequestHeader::build("GET", b"/", None).unwrap();
        for (n, v) in headers {
            r.append_header(*n, *v).unwrap();
        }
        r
    }

    #[test]
    fn a_host_is_a_name_or_an_address_with_at_most_a_port() {
        for value in [
            "api.example.com",
            "API.Example.com.",
            "api.example.com:8443",
            "api.example.com:",
            "my_service:8080",
            "xn--bcher-kva.example",
            "192.0.2.1:80",
            "[2001:db8::1]",
            "[2001:db8::1]:8443",
            "[::ffff:192.0.2.1]",
            "",
        ] {
            assert!(host(&req(&[("host", value)])), "{value:?}");
        }
        for value in [
            // More than a name and a port: routing read up to the last colon.
            "api.example.com:80:x.example.com",
            "api.example.com:x.example.com",
            "x.example.com:api.example.com",
            "api.example.com:80x",
            "api.example.com:123456",
            ":80",
            // The end of a URL's host for whoever parses one from it.
            "api.example.com/.example.com",
            "api.example.com?.example.com",
            "api.example.com#.example.com",
            "api.example.com\\.example.com",
            // Decoded by some URL parsers.
            "%61pi.example.com",
            "api.example.com,x.example.com",
            "api.example.com x.example.com",
            "api.example.com\tx.example.com",
            "user@api.example.com",
            "[api.example.com]",
            "[::1",
            "[]",
            "[::1]x",
            "[::1]:80:80",
            "[fe80::1%25eth0]",
            "*.example.com",
        ] {
            assert!(!host(&req(&[("host", value)])), "{value:?}");
        }
        // No Host at all is for routing to answer: there is no table for it.
        assert!(host(&req(&[])));

        // The authority of an HTTP/2 request is held to the same.
        let h2 = |authority: &str| {
            let mut r = req(&[]);
            r.set_uri(Uri::builder().scheme("https").authority(authority).path_and_query("/").build().unwrap());
            r
        };
        assert!(host(&h2("api.example.com:8443")));
        assert!(!host(&h2("api.example.com,x.example.com")));
    }

    #[test]
    fn headers_with_an_underscore_are_refused_dropped_or_let_through() {
        let headers = [("x_forwarded_for", "10.0.0.1"), ("x-forwarded-for", "10.0.0.2"), ("x_a", "1"), ("x_a", "2")];
        let mut r = req(&headers);
        assert!(!underscores(&mut r, Underscores::Reject));
        assert!(underscores(&mut r, Underscores::Allow));
        assert_eq!(r.headers.len(), 4);
        assert!(underscores(&mut r, Underscores::Drop));
        assert_eq!(r.headers.len(), 1);
        assert_eq!(r.headers["x-forwarded-for"], "10.0.0.2");

        // Nothing to do for a request without one, whatever the setting.
        let mut r = req(&[("x-forwarded-for", "10.0.0.2"), ("accept", "a_b")]);
        assert!(underscores(&mut r, Underscores::Reject));
        assert_eq!(r.headers.len(), 2);

        assert_eq!(Underscores::parse("reject"), Some(Underscores::Reject));
        assert_eq!(Underscores::parse("drop"), Some(Underscores::Drop));
        assert_eq!(Underscores::parse("allow"), Some(Underscores::Allow));
        assert_eq!(Underscores::parse("yes"), None);
    }

    #[test]
    fn removes_the_headers_the_client_nominates() {
        let mut r = req(&[("connection", "close, X-User"), ("connection", "x-trace"), ("x-user", "eve"), ("x-trace", "1"), ("x-other", "1")]);
        drop_nominated_headers(&mut r);
        assert_eq!(r.headers[CONNECTION], "close");
        assert!(!r.headers.contains_key("x-user") && !r.headers.contains_key("x-trace"));
        assert!(r.headers.contains_key("x-other"));

        // Nothing left to say about the connection.
        let mut r = req(&[("connection", "x-user"), ("x-user", "eve")]);
        drop_nominated_headers(&mut r);
        assert!(!r.headers.contains_key(CONNECTION) && !r.headers.contains_key("x-user"));
    }

    #[test]
    fn leaves_to_pingora_what_it_handles_or_refuses() {
        for options in ["keep-alive", "Upgrade", "TE, close", "host", "X-Forwarded-For", "x-forwarded-proto", "\"x-user\""] {
            let mut r = req(&[("connection", options), ("x-user", "eve"), ("te", "trailers")]);
            drop_nominated_headers(&mut r);
            assert_eq!(r.headers[CONNECTION], options);
            assert!(r.headers.contains_key("x-user") && r.headers.contains_key("te"), "{options}");
        }
    }

    #[test]
    fn appends_the_client_to_x_forwarded_for_and_sets_the_protocol() {
        let client = Some("192.0.2.7".parse().unwrap());
        let mut r = req(&[]);
        forwarded(&mut r, client, false);
        assert_eq!(r.headers[X_FORWARDED_FOR], "192.0.2.7");
        assert_eq!(r.headers[X_FORWARDED_PROTO], "http");

        // What came with the request stays in front, in one value; the
        // protocol is the listener's, not the client's claim.
        let mut r = req(&[("x-forwarded-for", "203.0.113.1"), ("x-forwarded-for", "10.0.0.1"), ("x-forwarded-proto", "http")]);
        forwarded(&mut r, client, true);
        assert_eq!(r.headers.get_all(X_FORWARDED_FOR).iter().collect::<Vec<_>>(), ["203.0.113.1, 10.0.0.1, 192.0.2.7"]);
        assert_eq!(r.headers.get_all(X_FORWARDED_PROTO).iter().collect::<Vec<_>>(), ["https"]);

        let mut r = req(&[]);
        forwarded(&mut r, Some("::ffff:192.0.2.7".parse().unwrap()), false);
        assert_eq!(r.headers[X_FORWARDED_FOR], "192.0.2.7");
        let mut r = req(&[]);
        forwarded(&mut r, Some("2001:db8::1".parse().unwrap()), false);
        assert_eq!(r.headers[X_FORWARDED_FOR], "2001:db8::1");

        // No address to give (not a TCP client): the header is left as it is.
        let mut r = req(&[("x-forwarded-for", "203.0.113.1")]);
        forwarded(&mut r, None, false);
        assert_eq!(r.headers[X_FORWARDED_FOR], "203.0.113.1");
    }

    #[test]
    fn gives_a_request_an_id_unless_it_has_one() {
        let mut r = req(&[]);
        request_id(&mut r);
        let id = r.headers[X_REQUEST_ID].to_str().unwrap().to_string();
        assert_eq!(id.len(), 36);
        for (i, c) in id.chars().enumerate() {
            match i {
                8 | 13 | 18 | 23 => assert_eq!(c, '-', "{id}"),
                14 => assert_eq!(c, '4', "{id}"),
                19 => assert!("89ab".contains(c), "{id}"),
                _ => assert!(c.is_ascii_digit() || ('a'..='f').contains(&c), "{id}"),
            }
        }
        let mut other = req(&[]);
        request_id(&mut other);
        assert_ne!(other.headers[X_REQUEST_ID], id);

        let mut r = req(&[("x-request-id", "from-the-client")]);
        request_id(&mut r);
        assert_eq!(r.headers.get_all(X_REQUEST_ID).iter().collect::<Vec<_>>(), ["from-the-client"]);

        // An empty one is none.
        let mut r = req(&[("x-request-id", "")]);
        request_id(&mut r);
        assert_eq!(r.headers[X_REQUEST_ID].len(), 36);
    }

    #[test]
    fn formats_random_bits_as_a_uuid() {
        assert_eq!(&uuid(0), b"00000000-0000-4000-8000-000000000000");
        assert_eq!(&uuid(u128::MAX), b"ffffffff-ffff-4fff-bfff-ffffffffffff");
        assert_eq!(&uuid(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef), b"01234567-89ab-4def-8123-456789abcdef");
    }

    fn get(target: &str) -> RequestHeader {
        RequestHeader::build("GET", target.as_bytes(), None).unwrap()
    }

    #[test]
    fn routes_the_normalized_path_with_the_query() {
        let o = path::Options::default();
        for (target, want) in [
            ("/a/../b?x=../y", "/b?x=../y"),
            // Pingora keeps only the path of an absolute-form target in the
            // URI; routing goes by Host.
            ("http://example.com/a/../b?x=1", "/b?x=1"),
            ("//%61dmin", "/admin"),
            ("/a/b?x=../y", "/a/b?x=../y"),
        ] {
            let mut r = get(target);
            assert_eq!(path(&mut r, o), Path::Go, "{target}");
            assert_eq!(r.uri.to_string(), want, "{target}");
        }
    }

    #[test]
    fn routes_only_a_request_target_that_is_a_path() {
        let o = path::Options::default();
        // Neither a path nor an http(s) URL: Pingora would send these on as
        // they came, and routes most of them by "/".
        for target in ["x:/admin", "x:/admin?a=b", "foo:bar", "admin", "myproto://example.com/admin", "ws://example.com/a", "?a=b", "*"] {
            let mut r = get(target);
            assert_eq!(path(&mut r, o), Path::Refuse, "{target}");
        }
        assert_eq!(get("x:/admin").uri.path(), "/");

        // A path goes on as it came.
        let mut r = get("/a/b?x=1");
        assert_eq!(path(&mut r, o), Path::Go);
        assert_eq!(r.raw_path(), b"/a/b?x=1");

        // An http(s) URL goes on in origin-form, with the path it is routed by.
        for (target, want) in [("http://example.com/a/b?x=1", &b"/a/b?x=1"[..]), ("HTTPS://example.com", b"/"), ("http://example.com/a/../b", b"/b")] {
            let mut r = get(target);
            assert_eq!(path(&mut r, o), Path::Go, "{target}");
            assert_eq!(r.raw_path(), want, "{target}");
        }

        // `*` is for OPTIONS.
        let mut r = RequestHeader::build("OPTIONS", b"*", None).unwrap();
        assert_eq!(path(&mut r, o), Path::Go);
        assert_eq!(r.raw_path(), b"*");
    }

    #[test]
    fn redirects_escaped_slashes_unless_the_client_speaks_grpc() {
        let o = path::Options::default();
        let mut r = get("/public/..%2Fadmin?x=1");
        assert_eq!(path(&mut r, o), Path::Redirect(HeaderValue::from_static("/admin?x=1")));
        // The request itself is left as it came: it is not routed.
        assert_eq!(r.uri.path(), "/public/..%2Fadmin");

        let mut r = get("/pkg.Service/..%2FMethod");
        r.insert_header(CONTENT_TYPE, "application/grpc+proto").unwrap();
        assert_eq!(path(&mut r, o), Path::Refuse);

        let reject = path::Options { escaped_slashes: path::EscapedSlashes::Reject, ..o };
        assert_eq!(path(&mut get("/a%2Fb"), reject), Path::Refuse);

        // Never a redirect to another host, whatever the path keeps.
        let unmerged = path::Options { merge_slashes: false, ..o };
        for target in ["//evil.example/..%2Fx", "//evil.example%2Fx", "/%2Fevil.example/x", "/%5Cevil.example/x"] {
            assert_eq!(path(&mut get(target), unmerged), Path::Refuse, "{target}");
        }
        assert_eq!(path(&mut get("//evil.example%2Fx"), o), Path::Redirect(HeaderValue::from_static("/evil.example/x")));
    }
}
