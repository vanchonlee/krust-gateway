use super::*;
use gw_model::v1alpha1::{
    Endpoint, Header, HttpMatch, PathMatch, PathRewrite as PathRewriteMsg, RouteRef, UrlRewrite, WeightedBackend,
};

fn rule(path: &str, filters: Vec<HttpFilter>, backends: Vec<WeightedBackend>) -> HttpRule {
    HttpRule {
        source: Some(RouteRef { name: "r".into(), ..Default::default() }),
        r#match: Some(HttpMatch {
            path: Some(PathMatch { r#type: PathMatchType::Prefix.into(), value: path.into() }),
            ..Default::default()
        }),
        filters,
        backends,
        ..Default::default()
    }
}

fn to(name: &str, weight: u32) -> WeightedBackend {
    WeightedBackend { backend_name: name.into(), weight, ..Default::default() }
}

fn table(rules: Vec<HttpRule>) -> HttpRouteTable {
    HttpRouteTable { name: "80/*".into(), port: 80, hostname: "*".into(), rules, ..Default::default() }
}

fn backend(name: &str) -> Backend {
    Backend { name: name.into(), ..Default::default() }
}

fn endpoints(name: &str, eps: &[(&str, bool, bool, bool)]) -> EndpointSet {
    EndpointSet {
        name: name.into(),
        endpoints: eps
            .iter()
            .map(|(addr, ready, serving, terminating)| Endpoint {
                address: (*addr).into(),
                port: 8080,
                ready: *ready,
                serving: *serving,
                terminating: *terminating,
                ..Default::default()
            })
            .collect(),
    }
}

fn config(rules: Vec<HttpRule>) -> Config {
    Config::new(
        [table(rules)],
        [backend("web/a:80"), backend("web/b:80")],
        [endpoints("web/a:80", &[("10.0.0.1", true, true, false)]), endpoints("web/b:80", &[("10.0.0.2", true, true, false)])],
    )
    .unwrap()
}

fn req(uri: &str) -> http::request::Parts {
    http::Request::get(uri).header(HOST, "example.com").body(()).unwrap().into_parts().0
}

fn respond(d: Decision) -> Response {
    match d {
        Decision::Respond(r) => r,
        Decision::Forward(f) => panic!("forwarded to {}", f.upstream.backend.name),
    }
}

fn forwarded(d: Decision) -> Forward {
    match d {
        Decision::Forward(f) => f,
        Decision::Respond(r) => panic!("responded {}", r.status),
    }
}

fn redirect(r: RequestRedirect) -> HttpFilter {
    HttpFilter { kind: Some(Kind::RequestRedirect(r)) }
}

fn location(c: &Config, scheme: Scheme, uri: &str) -> (u16, String) {
    let r = respond(c.decide(80, scheme, &req(uri), 0));
    (r.status.as_u16(), r.headers[0].1.to_str().unwrap().to_string())
}

#[test]
fn not_found_unresolved_and_missing_backends() {
    let c = config(vec![rule("/unresolved", vec![], vec![to("", 1)]), rule("/missing", vec![], vec![to("web/x:80", 1)]), rule("/none", vec![], vec![])]);
    assert_eq!(respond(c.decide(81, Scheme::Http, &req("/"), 0)).status, 404);
    assert_eq!(respond(c.decide(80, Scheme::Http, &req("/other"), 0)).status, 404);
    assert_eq!(respond(c.decide(80, Scheme::Http, &req("/unresolved"), 0)).status, 500);
    assert_eq!(respond(c.decide(80, Scheme::Http, &req("/none"), 0)).status, 500);
    assert_eq!(respond(c.decide(80, Scheme::Http, &req("/missing"), 0)).status, 503);
}

#[test]
fn weights_split_traffic() {
    let c = config(vec![rule("/", vec![], vec![to("web/a:80", 3), to("web/b:80", 1)])]);
    let names: Vec<String> =
        (0..4).map(|i| forwarded(c.decide(80, Scheme::Http, &req("/"), i)).upstream.backend.name.clone()).collect();
    assert_eq!(names, ["web/a:80", "web/a:80", "web/a:80", "web/b:80"]);
}

#[test]
fn endpoints_ready_first_then_terminating() {
    let c = Config::new(
        [table(vec![rule("/", vec![], vec![to("web/a:80", 1)])])],
        [backend("web/a:80")],
        [endpoints("web/a:80", &[("10.0.0.1", true, true, false), ("10.0.0.2", true, true, false), ("10.0.0.3", false, true, true)])],
    )
    .unwrap();
    let up = forwarded(c.decide(80, Scheme::Http, &req("/"), 0)).upstream;
    let picks: Vec<String> = (0..3).map(|_| up.pick().unwrap().ip().to_string()).collect();
    assert_eq!(picks, ["10.0.0.1", "10.0.0.2", "10.0.0.1"]);

    let c = Config::new(
        [table(vec![rule("/", vec![], vec![to("web/a:80", 1)])])],
        [backend("web/a:80")],
        [endpoints("web/a:80", &[("10.0.0.3", false, true, true), ("10.0.0.4", false, false, true)])],
    )
    .unwrap();
    let up = forwarded(c.decide(80, Scheme::Http, &req("/"), 0)).upstream;
    assert_eq!(up.pick().unwrap().ip().to_string(), "10.0.0.3");

    let c = Config::new([table(vec![rule("/", vec![], vec![to("web/a:80", 1)])])], [backend("web/a:80")], []).unwrap();
    assert!(forwarded(c.decide(80, Scheme::Http, &req("/"), 0)).upstream.pick().is_none());
}

#[test]
fn redirects() {
    let r = |r: RequestRedirect| config(vec![rule("/old", vec![redirect(r)], vec![])]);
    let prefix = |v: &str| Some(PathRewriteMsg { kind: Some(RewriteKind::ReplacePrefixMatch(v.into())) });

    let c = r(RequestRedirect { scheme: "https".into(), ..Default::default() });
    assert_eq!(location(&c, Scheme::Http, "/old/x?q=1"), (302, "https://example.com/old/x?q=1".into()));

    let c = r(RequestRedirect { hostname: "new.example.com".into(), status_code: 301, ..Default::default() });
    assert_eq!(location(&c, Scheme::Http, "/old"), (301, "http://new.example.com/old".into()));

    let c = r(RequestRedirect { port: 8443, scheme: "https".into(), ..Default::default() });
    assert_eq!(location(&c, Scheme::Http, "/old").1, "https://example.com:8443/old");

    let c = r(RequestRedirect { path: prefix("/new"), status_code: 308, ..Default::default() });
    assert_eq!(location(&c, Scheme::Http, "/old/a/b"), (308, "http://example.com/new/a/b".into()));

    let c = r(RequestRedirect { path: prefix("/"), ..Default::default() });
    assert_eq!(location(&c, Scheme::Http, "/old").1, "http://example.com/");
    assert_eq!(location(&c, Scheme::Http, "/old/a").1, "http://example.com/a");
}

#[test]
fn redirect_keeps_the_listener_port_when_scheme_is_unchanged() {
    let c = Config::new(
        [HttpRouteTable {
            name: "8080/*".into(),
            port: 8080,
            hostname: "*".into(),
            rules: vec![rule("/", vec![redirect(RequestRedirect { hostname: "b.example.com".into(), ..Default::default() })], vec![])],
            ..Default::default()
        }],
        [],
        [],
    )
    .unwrap();
    let r = respond(c.decide(8080, Scheme::Http, &req("/x"), 0));
    assert_eq!(r.headers[0].1, "http://b.example.com:8080/x");
}

#[test]
fn request_and_response_edits() {
    let modifier = |set: &[(&str, &str)], add: &[(&str, &str)], remove: &[&str]| HeaderModifier {
        set: set.iter().map(|(n, v)| Header { name: (*n).into(), value: (*v).into() }).collect(),
        add: add.iter().map(|(n, v)| Header { name: (*n).into(), value: (*v).into() }).collect(),
        remove: remove.iter().map(|n| (*n).into()).collect(),
    };
    let backend_filter = HttpFilter {
        kind: Some(Kind::RequestHeaderModifier(modifier(&[("x-backend", "a")], &[], &[]))),
    };
    let mut b = to("web/a:80", 1);
    b.filters = vec![backend_filter];
    let c = config(vec![rule(
        "/api",
        vec![
            HttpFilter { kind: Some(Kind::RequestHeaderModifier(modifier(&[("x-set", "1")], &[("x-add", "2")], &["x-drop"]))) },
            HttpFilter { kind: Some(Kind::ResponseHeaderModifier(modifier(&[("x-resp", "1")], &[], &[]))) },
            HttpFilter {
                kind: Some(Kind::UrlRewrite(UrlRewrite {
                    hostname: "internal".into(),
                    path: Some(PathRewriteMsg { kind: Some(RewriteKind::ReplacePrefixMatch("/v2".into())) }),
                })),
            },
        ],
        vec![b],
    )]);

    let mut r = http::Request::get("/api/users?id=7")
        .header(HOST, "example.com")
        .header("x-drop", "1")
        .header("x-add", "1")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let f = forwarded(c.decide(80, Scheme::Http, &r, 0));
    f.edit_request(&mut r);
    assert_eq!(r.uri, "/v2/users?id=7");
    assert_eq!(r.headers[HOST], "internal");
    assert_eq!(r.headers["x-set"], "1");
    assert_eq!(r.headers.get_all("x-add").iter().collect::<Vec<_>>(), ["1", "2"]);
    assert!(!r.headers.contains_key("x-drop"));
    assert_eq!(r.headers["x-backend"], "a");

    let mut resp = http::HeaderMap::new();
    f.edit_response(&mut resp);
    assert_eq!(resp["x-resp"], "1");
}

fn mirror(backend: &str, numerator: u32, denominator: u32) -> HttpFilter {
    HttpFilter { kind: Some(Kind::RequestMirror(RequestMirror { backend_name: backend.into(), numerator, denominator })) }
}

fn mirror_names(f: &Forward, random: u64) -> Vec<String> {
    f.mirrors(|| random).iter().map(|u| u.backend.name.clone()).collect()
}

#[test]
fn mirrors_of_rule_and_backend_ref() {
    let mut b = to("web/a:80", 1);
    b.filters = vec![mirror("web/b:80", 0, 0)];
    // web/x:80 has no Backend yet: skipped, the request still goes through.
    let c = config(vec![rule("/", vec![mirror("web/a:80", 0, 0), mirror("web/x:80", 0, 0)], vec![b])]);
    let f = forwarded(c.decide(80, Scheme::Http, &req("/"), 0));
    assert_eq!(f.upstream.backend.name, "web/a:80");
    assert_eq!(mirror_names(&f, 0), ["web/a:80", "web/b:80"]);

    let c = config(vec![rule("/", vec![], vec![to("web/a:80", 1)])]);
    assert!(mirror_names(&forwarded(c.decide(80, Scheme::Http, &req("/"), 0)), 0).is_empty());
}

#[test]
fn mirror_fraction_samples_each_request() {
    let c = config(vec![rule("/", vec![mirror("web/b:80", 25, 50), mirror("web/a:80", 0, 100)], vec![to("web/a:80", 1)])]);
    let f = forwarded(c.decide(80, Scheme::Http, &req("/"), 0));
    let copied = (0..100).filter(|&r| !mirror_names(&f, r).is_empty()).count();
    assert_eq!(copied, 50);
    assert_eq!(mirror_names(&f, 24), ["web/b:80"]);
    assert!(mirror_names(&f, 25).is_empty());

    // Each sampled filter draws its own number.
    let c = config(vec![rule("/", vec![mirror("web/a:80", 1, 2), mirror("web/b:80", 1, 2)], vec![to("web/a:80", 1)])]);
    let f = forwarded(c.decide(80, Scheme::Http, &req("/"), 0));
    let mut draws = [0, 1].into_iter();
    assert_eq!(f.mirrors(|| draws.next().unwrap()).len(), 1);
}

#[test]
fn external_auth_fails_closed() {
    let auth = HttpFilter { kind: Some(Kind::ExternalAuth(Default::default())) };
    let c = config(vec![rule("/", vec![auth], vec![to("web/a:80", 1)])]);
    assert_eq!(respond(c.decide(80, Scheme::Http, &req("/"), 0)).status, 500);
}

#[test]
fn invalid_resources_are_rejected() {
    let bad_header = HttpFilter {
        kind: Some(Kind::RequestHeaderModifier(HeaderModifier {
            set: vec![Header { name: "bad name".into(), value: "x".into() }],
            ..Default::default()
        })),
    };
    assert!(Config::new([table(vec![rule("/", vec![bad_header], vec![])])], [], []).is_err());

    let bad_status = redirect(RequestRedirect { status_code: 200, ..Default::default() });
    assert!(Config::new([table(vec![rule("/", vec![bad_status], vec![])])], [], []).is_err());

    let mut exact = rule("/", vec![], vec![]);
    exact.r#match.as_mut().unwrap().path.as_mut().unwrap().r#type = PathMatchType::Exact.into();
    exact.filters = vec![redirect(RequestRedirect {
        path: Some(PathRewriteMsg { kind: Some(RewriteKind::ReplacePrefixMatch("/x".into())) }),
        ..Default::default()
    })];
    assert!(Config::new([table(vec![exact])], [], []).is_err());

    assert!(Config::new([], [backend("web/a:80")], [endpoints("web/a:80", &[("not-an-ip", true, true, false)])]).is_err());

    for (n, d) in [(1, 0), (3, 2)] {
        assert!(Config::new([table(vec![rule("/", vec![mirror("web/a:80", n, d)], vec![])])], [], []).is_err());
    }
}

#[test]
fn cors_preflight_is_answered_and_actual_requests_get_headers() {
    use gw_model::v1alpha1::CorsPolicy;
    use http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN};
    let cors = HttpFilter {
        kind: Some(Kind::Cors(CorsPolicy {
            allow_origins: vec!["https://www.foo.com".into()],
            allow_methods: vec!["GET".into()],
            ..Default::default()
        })),
    };
    let c = config(vec![rule("/", vec![cors], vec![to("web/a:80", 1)])]);
    let with = |method: &str, extra: Option<(&str, &str)>| {
        let mut b = http::Request::builder().method(method).uri("/x").header(HOST, "example.com").header(ORIGIN, "https://www.foo.com");
        if let Some((n, v)) = extra {
            b = b.header(n, v);
        }
        b.body(()).unwrap().into_parts().0
    };

    let r = respond(c.decide(80, Scheme::Http, &with("OPTIONS", Some(("access-control-request-method", "GET"))), 0));
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers.iter().any(|(n, v)| n == ACCESS_CONTROL_ALLOW_ORIGIN && v == "https://www.foo.com"));

    let f = forwarded(c.decide(80, Scheme::Http, &with("GET", None), 0));
    let mut resp = http::HeaderMap::new();
    resp.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    f.edit_response(&mut resp);
    assert_eq!(resp.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(), "https://www.foo.com");
}

#[test]
fn stream_routes_resolve_to_upstreams() {
    let c = config(vec![])
        .with_tls([TlsRouteTable {
            name: "443/*".into(),
            port: 443,
            hostname: "*".into(),
            mode: TlsMode::Terminate.into(),
            backends: vec![to("web/a:80", 1)],
            ..Default::default()
        }])
        .and_then(|c| {
            c.with_l4([L4RouteTable {
                name: "53".into(),
                port: 53,
                protocol: Protocol::Udp.into(),
                backends: vec![to("web/b:80", 1), to("web/unknown:53", 1)],
                ..Default::default()
            }])
        })
        .unwrap();
    let (mode, up) = c.tls_route(443, Some("a.example"), 0).unwrap();
    assert_eq!((mode, up.backend.name.as_str()), (TlsMode::Terminate, "web/a:80"));
    assert_eq!(c.l4_route(53, Protocol::Udp, 0).map(|u| u.backend.name.clone()).as_deref(), Some("web/b:80"));
    assert!(c.l4_route(53, Protocol::Udp, 1).is_none(), "a Backend not received yet");
    assert!(c.l4_route(53, Protocol::Tcp, 0).is_none());
}
