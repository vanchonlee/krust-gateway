//! What the proxy does to a request before it is routed, so that routing
//! and the backend see the same request, a client cannot undo what a route
//! adds, the backend learns who the client is, and the request has an id to
//! find it by in the logs of both.

use std::cell::RefCell;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::net::IpAddr;

use http::Uri;
use http::header::{CONNECTION, HeaderName, HeaderValue};
use http::uri::PathAndQuery;
use pingora::http::RequestHeader;

const X_FORWARDED_FOR: &str = "x-forwarded-for";
const X_FORWARDED_PROTO: &str = "x-forwarded-proto";
pub const X_REQUEST_ID: &str = "x-request-id";

/// Prepares a request for routing. `client` is the address the connection
/// came from and `https` whether the listener terminated TLS.
pub fn request(req: &mut RequestHeader, client: Option<IpAddr>, https: bool) {
    drop_nominated_headers(req);
    if let Some(uri) = normalized(&req.uri) {
        req.set_uri(uri);
    }
    forwarded(req, client, https);
    request_id(req);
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

/// The URI with `.` and `..` segments resolved in its path, None when there
/// are none.
///
/// Routes match on the path as it is written, and backends usually resolve
/// dot segments: without this, `/public/../admin` would match a rule for
/// `/public` and reach the backend's `/admin`. `%2e` counts as a dot, as it
/// does for backends that decode before they resolve. Empty segments and
/// encoded slashes are left alone.
fn normalized(uri: &Uri) -> Option<Uri> {
    let path = normalized_path(uri.path())?;
    let path_and_query = match uri.query() {
        Some(q) => format!("{path}?{q}"),
        None => path,
    };
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(PathAndQuery::try_from(path_and_query).ok()?);
    Uri::from_parts(parts).ok()
}

/// 1 for a `.` segment, 2 for `..`, with any dot written as `%2e`.
fn dots(segment: &str) -> Option<usize> {
    let mut rest = segment.as_bytes();
    let mut n = 0;
    while !rest.is_empty() {
        rest = match rest {
            [b'.', rest @ ..] => rest,
            [b'%', b'2', b'e' | b'E', rest @ ..] => rest,
            _ => return None,
        };
        n += 1;
    }
    (1..=2).contains(&n).then_some(n)
}

fn normalized_path(path: &str) -> Option<String> {
    let segments = path.strip_prefix('/')?.split('/');
    if !segments.clone().any(|s| dots(s).is_some()) {
        return None;
    }
    let mut out = Vec::new();
    let mut directory = false;
    for s in segments {
        // A dot segment at the end names a directory: "/a/b/.." is "/a/".
        directory = match dots(s) {
            Some(1) => true,
            Some(_) => {
                out.pop();
                true
            }
            None => {
                out.push(s);
                false
            }
        };
    }
    if directory {
        out.push("");
    }
    Some(format!("/{}", out.join("/")))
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

    #[test]
    fn resolves_dot_segments() {
        for (path, want) in [
            ("/a/b/../c", "/a/c"),
            ("/a/./b", "/a/b"),
            ("/public/../admin", "/admin"),
            ("/v1/../../etc/passwd", "/etc/passwd"),
            ("/..", "/"),
            ("/a/..", "/"),
            ("/a/b/..", "/a/"),
            ("/a/b/.", "/a/b/"),
            ("/a//../b", "/a/b"),
            ("/a/%2e%2E/b", "/b"),
            ("/a/.%2e/b", "/b"),
            ("/a/%2e/b", "/a/b"),
        ] {
            assert_eq!(normalized_path(path).as_deref(), Some(want), "{path}");
        }
    }

    #[test]
    fn leaves_other_paths_alone() {
        for path in ["/", "/a/b", "/a//b", "/a/...", "/a/.b", "/a/b..", "/a/%2f../b", "/a/%2e%2e%2e", "*", ""] {
            assert_eq!(normalized_path(path), None, "{path}");
        }
    }

    #[test]
    fn keeps_the_query_and_the_authority() {
        let uri = |s: &str| normalized(&s.parse().unwrap()).map(|u| u.to_string());
        assert_eq!(uri("/a/../b?x=../y").as_deref(), Some("/b?x=../y"));
        assert_eq!(uri("http://example.com/a/../b?x=1").as_deref(), Some("http://example.com/b?x=1"));
        assert_eq!(uri("/a/b?x=../y"), None);
    }
}
