use super::*;
use gw_model::v1alpha1::{HeaderMatch, PathMatch, QueryParamMatch, RouteRef};

fn rule(name: &str, m: HttpMatch) -> HttpRule {
    HttpRule {
        source: Some(RouteRef { namespace: "web".into(), name: name.into(), ..Default::default() }),
        r#match: Some(m),
        ..Default::default()
    }
}

fn path(kind: PathMatchType, value: &str) -> HttpMatch {
    HttpMatch { path: Some(PathMatch { r#type: kind.into(), value: value.into() }), ..Default::default() }
}

fn table(port: u32, hostname: &str, rules: Vec<HttpRule>) -> HttpRouteTable {
    HttpRouteTable { name: format!("{port}/{hostname}"), port, hostname: hostname.into(), rules, ..Default::default() }
}

fn req(uri: &str, host: &str) -> Parts {
    http::Request::get(uri).header(HOST, host).body(()).unwrap().into_parts().0
}

/// Name of the route the request matched, or None.
fn routed(r: &Router, port: u16, req: &Parts) -> Option<String> {
    r.lookup(port, req).map(|m| m.rule.source.as_ref().unwrap().name.clone())
}

#[test]
fn exact_host_beats_longest_wildcard_beats_any() {
    let any = || vec![rule("any", HttpMatch::default())];
    let r = Router::new([
        table(80, "*", any()),
        table(80, "*.example.com", vec![rule("wild", HttpMatch::default())]),
        table(80, "*.api.example.com", vec![rule("wild-api", HttpMatch::default())]),
        table(80, "a.example.com", vec![rule("exact", HttpMatch::default())]),
    ])
    .unwrap();

    for (host, want) in [
        ("a.example.com", "exact"),
        ("A.Example.com.", "exact"),
        ("a.example.com:8080", "exact"),
        ("b.example.com", "wild"),
        ("x.y.example.com", "wild"),
        ("v1.api.example.com", "wild-api"),
        ("example.com", "any"),
        ("other.org", "any"),
    ] {
        assert_eq!(routed(&r, 80, &req("/", host)).as_deref(), Some(want), "host {host}");
    }
}

#[test]
fn tables_are_per_port() {
    let r = Router::new([table(443, "*", vec![rule("tls", HttpMatch::default())])]).unwrap();
    assert_eq!(routed(&r, 443, &req("/", "a.example.com")).as_deref(), Some("tls"));
    assert_eq!(routed(&r, 80, &req("/", "a.example.com")), None);
}

#[test]
fn prefix_matches_whole_path_elements() {
    for prefix in ["/foo", "/foo/"] {
        let r = Router::new([table(80, "*", vec![rule("foo", path(PathMatchType::Prefix, prefix))])]).unwrap();
        for (p, want) in [("/foo", true), ("/foo/", true), ("/foo/bar", true), ("/foobar", false), ("/fo", false)] {
            assert_eq!(routed(&r, 80, &req(p, "h")).is_some(), want, "prefix {prefix}, path {p}");
        }
    }
    let root = Router::new([table(80, "*", vec![rule("root", path(PathMatchType::Prefix, "/"))])]).unwrap();
    assert!(routed(&root, 80, &req("/anything/at/all", "h")).is_some());
}

#[test]
fn exact_and_regex_paths_match_the_whole_path() {
    let r = Router::new([table(
        80,
        "*",
        vec![
            rule("exact", path(PathMatchType::Exact, "/login")),
            rule("regex", path(PathMatchType::Regex, "/v[0-9]+/items")),
        ],
    )])
    .unwrap();
    assert_eq!(routed(&r, 80, &req("/login", "h")).as_deref(), Some("exact"));
    assert_eq!(routed(&r, 80, &req("/login/", "h")), None);
    assert_eq!(routed(&r, 80, &req("/v2/items", "h")).as_deref(), Some("regex"));
    assert_eq!(routed(&r, 80, &req("/v2/items/1", "h")), None);
}

#[test]
fn first_matching_rule_wins() {
    let r = Router::new([table(
        80,
        "*",
        vec![rule("specific", path(PathMatchType::Prefix, "/api")), rule("catch-all", path(PathMatchType::Prefix, "/"))],
    )])
    .unwrap();
    assert_eq!(routed(&r, 80, &req("/api/x", "h")).as_deref(), Some("specific"));
    assert_eq!(routed(&r, 80, &req("/web", "h")).as_deref(), Some("catch-all"));
    assert_eq!(r.lookup(80, &req("/web", "h")).unwrap().index, 1);
}

#[test]
fn headers_query_and_method_must_all_match() {
    let m = HttpMatch {
        method: "POST".into(),
        headers: vec![HeaderMatch { r#type: StringMatchType::Exact.into(), name: "X-Env".into(), value: "canary".into() }],
        query_params: vec![QueryParamMatch { r#type: StringMatchType::Regex.into(), name: "v".into(), value: "[0-9]+".into() }],
        ..Default::default()
    };
    let r = Router::new([table(80, "*", vec![rule("all", m)])]).unwrap();

    let build = |method: &str, uri: &str, env: Option<&str>| {
        let mut b = http::Request::builder().method(method).uri(uri).header(HOST, "h");
        if let Some(e) = env {
            b = b.header("x-env", e);
        }
        b.body(()).unwrap().into_parts().0
    };
    assert!(routed(&r, 80, &build("POST", "/?v=2&x=1", Some("canary"))).is_some());
    assert!(routed(&r, 80, &build("GET", "/?v=2", Some("canary"))).is_none());
    assert!(routed(&r, 80, &build("POST", "/?v=two", Some("canary"))).is_none());
    assert!(routed(&r, 80, &build("POST", "/?v=2", Some("Canary"))).is_none());
    assert!(routed(&r, 80, &build("POST", "/?v=2", None)).is_none());
}

#[test]
fn query_values_are_decoded_and_first_wins() {
    let m = HttpMatch {
        query_params: vec![QueryParamMatch { r#type: StringMatchType::Exact.into(), name: "q".into(), value: "a b".into() }],
        ..Default::default()
    };
    let r = Router::new([table(80, "*", vec![rule("q", m)])]).unwrap();
    assert!(routed(&r, 80, &req("/?q=a%20b", "h")).is_some());
    assert!(routed(&r, 80, &req("/?q=a+b&q=c", "h")).is_some());
    assert!(routed(&r, 80, &req("/?q=c&q=a+b", "h")).is_none());
}

#[test]
fn host_comes_from_authority_when_present() {
    let r = Router::new([table(443, "a.example.com", vec![rule("a", HttpMatch::default())])]).unwrap();
    let h2 = http::Request::get("https://a.example.com/x").body(()).unwrap().into_parts().0;
    assert_eq!(routed(&r, 443, &h2).as_deref(), Some("a"));
    let ipv6 = req("/", "[::1]:8443");
    assert_eq!(host_of(&ipv6).as_deref(), Some("[::1]"));
}

#[test]
fn invalid_tables_are_rejected_whole() {
    let bad_regex = table(80, "*", vec![rule("r", path(PathMatchType::Regex, "("))]);
    assert!(Router::new([bad_regex]).is_err());

    let bad_header = HttpMatch {
        headers: vec![HeaderMatch { r#type: StringMatchType::Exact.into(), name: "bad header".into(), value: "x".into() }],
        ..Default::default()
    };
    assert!(Router::new([table(80, "*", vec![rule("h", bad_header)])]).is_err());

    for host in ["*example.com", "a.*.com", ""] {
        assert!(Router::new([table(80, host, vec![])]).is_err(), "hostname {host:?}");
    }
    let dup = || table(80, "a.example.com", vec![]);
    assert!(Router::new([dup(), dup()]).is_err());
    assert!(Router::new([table(70000, "*", vec![])]).is_err());
}
