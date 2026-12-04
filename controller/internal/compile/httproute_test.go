package compile

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

func TestCoversAndIntersect(t *testing.T) {
	for _, c := range []struct {
		a, b   string
		covers bool
		inter  string
	}{
		{"*", "a.example.com", true, "a.example.com"},
		{"*.example.com", "a.example.com", true, "a.example.com"},
		{"*.example.com", "a.b.example.com", true, "a.b.example.com"},
		{"*.example.com", "*.b.example.com", true, "*.b.example.com"},
		{"*.example.com", "example.com", false, ""},
		{"*.example.com", "*.example.com", true, "*.example.com"},
		{"a.example.com", "*.example.com", false, "a.example.com"},
		{"*.example.com", "*.com", false, "*.example.com"},
		{"a.example.com", "b.example.com", false, ""},
		{"*.example.com", "a.example.net", false, ""},
	} {
		if got := covers(c.a, c.b); got != c.covers {
			t.Errorf("covers(%q, %q) = %v", c.a, c.b, got)
		}
		if got := intersect(c.a, c.b); got != c.inter {
			t.Errorf("intersect(%q, %q) = %q, want %q", c.a, c.b, got, c.inter)
		}
	}
}

// --- fixtures

var epoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func httpListener(name string, port int32, host string) gwv1.Listener {
	l := gwv1.Listener{Name: gwv1.SectionName(name), Port: port, Protocol: gwv1.HTTPProtocolType}
	if host != "" {
		l.Hostname = ptr(gwv1.Hostname(host))
	}
	return l
}

type routeOpt func(*gwv1.HTTPRoute)

func hostnames(hs ...string) routeOpt {
	return func(r *gwv1.HTTPRoute) {
		for _, h := range hs {
			r.Spec.Hostnames = append(r.Spec.Hostnames, gwv1.Hostname(h))
		}
	}
}

func inNamespace(ns string) routeOpt {
	return func(r *gwv1.HTTPRoute) { r.Namespace = ns }
}

func createdAt(minutes int) routeOpt {
	return func(r *gwv1.HTTPRoute) {
		r.CreationTimestamp = metav1.NewTime(epoch.Add(time.Duration(minutes) * time.Minute))
	}
}

func parent(ref gwv1.ParentReference) routeOpt {
	return func(r *gwv1.HTTPRoute) { r.Spec.ParentRefs = []gwv1.ParentReference{ref} }
}

func rules(rs ...gwv1.HTTPRouteRule) routeOpt {
	return func(r *gwv1.HTTPRoute) { r.Spec.Rules = rs }
}

func httpRoute(name string, opts ...routeOpt) *gwv1.HTTPRoute {
	r := &gwv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: name, CreationTimestamp: metav1.NewTime(epoch)},
		Spec: gwv1.HTTPRouteSpec{
			CommonRouteSpec: gwv1.CommonRouteSpec{ParentRefs: []gwv1.ParentReference{{Name: "edge"}}},
			Rules:           []gwv1.HTTPRouteRule{{BackendRefs: []gwv1.HTTPBackendRef{backendRef("svc", 80)}}},
		},
	}
	for _, o := range opts {
		o(r)
	}
	return r
}

func backendRef(svc string, port int32) gwv1.HTTPBackendRef {
	return gwv1.HTTPBackendRef{BackendRef: gwv1.BackendRef{BackendObjectReference: gwv1.BackendObjectReference{
		Name: gwv1.ObjectName(svc), Port: ptr(gwv1.PortNumber(port)),
	}}}
}

func prefix(p string) gwv1.HTTPRouteMatch {
	return gwv1.HTTPRouteMatch{Path: &gwv1.HTTPPathMatch{Type: ptr(gwv1.PathMatchPathPrefix), Value: ptr(p)}}
}

func service(ns, name string, ports ...corev1.ServicePort) *corev1.Service {
	return &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Spec: corev1.ServiceSpec{Ports: ports}}
}

func services(svcs ...*corev1.Service) map[types.NamespacedName]*corev1.Service {
	m := map[types.NamespacedName]*corev1.Service{}
	for _, s := range svcs {
		m[types.NamespacedName{Namespace: s.Namespace, Name: s.Name}] = s
	}
	return m
}

func defaultServices() map[types.NamespacedName]*corev1.Service {
	return services(service("web", "svc", corev1.ServicePort{Port: 80}))
}

func compile(listeners []gwv1.Listener, routes ...*gwv1.HTTPRoute) Output {
	return Compile(Input{Gateway: gateway(listeners...), HTTPRoutes: routes, Services: defaultServices()})
}

// tableRoutes returns, per table name, the route name of each rule in order.
func tableRoutes(out Output) map[string][]string {
	m := map[string][]string{}
	for _, t := range out.HTTPRouteTables {
		m[t.Name] = []string{}
		for _, r := range t.Rules {
			m[t.Name] = append(m[t.Name], fmt.Sprintf("%s/%d", r.Source.Name, r.Source.RuleIndex))
		}
	}
	return m
}

func assertTables(t *testing.T, out Output, want map[string][]string) {
	t.Helper()
	got := tableRoutes(out)
	if len(got) != len(want) {
		t.Errorf("tables %v, want %v", got, want)
		return
	}
	for name, w := range want {
		if g, ok := got[name]; !ok || !slices.Equal(g, w) {
			t.Errorf("table %s = %v, want %v", name, g, w)
		}
	}
}

func condition(out Output, route string, typ gwv1.RouteConditionType) RouteCondition {
	for _, c := range out.HTTPRouteStatuses[types.NamespacedName{Namespace: "web", Name: route}][0].Conditions {
		if c.Type == typ {
			return c
		}
	}
	return RouteCondition{}
}

// --- tables and precedence

func TestLessSpecificHostnamesFallThrough(t *testing.T) {
	out := compile([]gwv1.Listener{httpListener("http", 80, "")},
		httpRoute("exact", hostnames("a.example.com")),
		httpRoute("wild", hostnames("*.example.com")),
		httpRoute("any"),
	)
	assertTables(t, out, map[string][]string{
		"80/*":             {"any/0"},
		"80/*.example.com": {"wild/0", "any/0"},
		"80/a.example.com": {"exact/0", "wild/0", "any/0"},
	})
}

func TestListenersAreIsolated(t *testing.T) {
	out := compile([]gwv1.Listener{httpListener("wild", 80, "*.example.com"), httpListener("a", 80, "a.example.com")},
		httpRoute("on-wild", parent(gwv1.ParentReference{Name: "edge", SectionName: ptr(gwv1.SectionName("wild"))})),
		httpRoute("on-a", parent(gwv1.ParentReference{Name: "edge", SectionName: ptr(gwv1.SectionName("a"))})),
	)
	assertTables(t, out, map[string][]string{
		"80/*.example.com": {"on-wild/0"},
		"80/a.example.com": {"on-a/0"},
	})
	if out.ListenerStatuses[0].AttachedRoutes != 1 || out.ListenerStatuses[1].AttachedRoutes != 1 {
		t.Errorf("attached routes: %+v", out.ListenerStatuses)
	}
}

func TestIsolatedListenerWithoutRoutesStillGetsATable(t *testing.T) {
	// Requests for a.example.com must get 404, not the wildcard listener's routes.
	out := compile([]gwv1.Listener{httpListener("wild", 80, "*.example.com"), httpListener("a", 80, "a.example.com")},
		httpRoute("r", parent(gwv1.ParentReference{Name: "edge", SectionName: ptr(gwv1.SectionName("wild"))})),
	)
	assertTables(t, out, map[string][]string{
		"80/*.example.com": {"r/0"},
		"80/a.example.com": {},
	})
}

func TestRouteHostnameAsWrittenDecidesPrecedence(t *testing.T) {
	// Both intersect the listener to a.example.com. The older route would
	// win a tie, but the route that names the host exactly comes first.
	out := compile([]gwv1.Listener{httpListener("a", 80, "a.example.com")},
		httpRoute("old-wild", hostnames("*.example.com"), createdAt(0)),
		httpRoute("new-exact", hostnames("a.example.com"), createdAt(10)),
	)
	assertTables(t, out, map[string][]string{"80/a.example.com": {"new-exact/0", "old-wild/0"}})
}

func TestMatchPrecedence(t *testing.T) {
	m := func(mod func(*gwv1.HTTPRouteMatch)) gwv1.HTTPRouteRule {
		match := prefix("/api")
		mod(&match)
		return gwv1.HTTPRouteRule{Matches: []gwv1.HTTPRouteMatch{match}, BackendRefs: []gwv1.HTTPBackendRef{backendRef("svc", 80)}}
	}
	route := httpRoute("r", rules(
		m(func(*gwv1.HTTPRouteMatch) {}), // 0: prefix /api
		m(func(x *gwv1.HTTPRouteMatch) {
			x.Path = &gwv1.HTTPPathMatch{Type: ptr(gwv1.PathMatchPathPrefix), Value: ptr("/")}
		}), // 1
		m(func(x *gwv1.HTTPRouteMatch) {
			x.Path = &gwv1.HTTPPathMatch{Type: ptr(gwv1.PathMatchExact), Value: ptr("/api")}
		}), // 2
		m(func(x *gwv1.HTTPRouteMatch) {
			x.Path = &gwv1.HTTPPathMatch{Type: ptr(gwv1.PathMatchRegularExpression), Value: ptr("/a.*")}
		}), // 3
		m(func(x *gwv1.HTTPRouteMatch) { x.Method = ptr(gwv1.HTTPMethodGet) }),                          // 4
		m(func(x *gwv1.HTTPRouteMatch) { x.Headers = []gwv1.HTTPHeaderMatch{{Name: "x", Value: "1"}} }), // 5
		m(func(x *gwv1.HTTPRouteMatch) {
			x.Headers = []gwv1.HTTPHeaderMatch{{Name: "x", Value: "1"}}
			x.QueryParams = []gwv1.HTTPQueryParamMatch{{Name: "q", Value: "1"}}
		}), // 6
		m(func(x *gwv1.HTTPRouteMatch) {}), // 7: same as 0, later in the list
	))
	out := compile([]gwv1.Listener{httpListener("http", 80, "")}, route)
	assertTables(t, out, map[string][]string{"80/*": {"r/2", "r/3", "r/4", "r/6", "r/5", "r/0", "r/7", "r/1"}})
}

func TestOlderRouteThenNameBreakTies(t *testing.T) {
	out := compile([]gwv1.Listener{httpListener("http", 80, "")},
		httpRoute("b", createdAt(0)),
		httpRoute("a", createdAt(0)),
		httpRoute("old", createdAt(-5)),
	)
	assertTables(t, out, map[string][]string{"80/*": {"old/0", "a/0", "b/0"}})
}

func TestOutputDoesNotDependOnRouteOrder(t *testing.T) {
	listeners := []gwv1.Listener{httpListener("http", 80, ""), httpListener("a", 8080, "a.example.com")}
	routes := []*gwv1.HTTPRoute{
		httpRoute("x", hostnames("a.example.com", "*.example.com")),
		httpRoute("y", hostnames("*.example.com"), createdAt(3)),
		httpRoute("z"),
	}
	first := compile(listeners, routes...)
	reversed := compile(listeners, routes[2], routes[1], routes[0])
	for i := range first.HTTPRouteTables {
		if !proto.Equal(first.HTTPRouteTables[i], reversed.HTTPRouteTables[i]) {
			t.Fatalf("table %d differs:\n%v\n%v", i, first.HTTPRouteTables[i], reversed.HTTPRouteTables[i])
		}
	}
}

// --- attachment

func TestAttachmentFailures(t *testing.T) {
	listeners := []gwv1.Listener{httpListener("a", 80, "a.example.com")}
	out := Compile(Input{
		Gateway: gateway(listeners...),
		HTTPRoutes: []*gwv1.HTTPRoute{
			httpRoute("other-ns", inNamespace("team"), parent(gwv1.ParentReference{Name: "edge", Namespace: ptr(gwv1.Namespace("web"))})),
			httpRoute("no-section", parent(gwv1.ParentReference{Name: "edge", SectionName: ptr(gwv1.SectionName("nope"))})),
			httpRoute("no-host", hostnames("b.example.com")),
			httpRoute("other-gateway", parent(gwv1.ParentReference{Name: "elsewhere"})),
		},
		Services: defaultServices(),
	})
	reason := func(ns, name string) gwv1.RouteConditionReason {
		st := out.HTTPRouteStatuses[types.NamespacedName{Namespace: ns, Name: name}]
		if len(st) == 0 {
			return ""
		}
		return st[0].Conditions[0].Reason
	}
	for _, c := range []struct {
		ns, name string
		want     gwv1.RouteConditionReason
	}{
		{"team", "other-ns", gwv1.RouteReasonNotAllowedByListeners},
		{"web", "no-section", gwv1.RouteReasonNoMatchingParent},
		{"web", "no-host", gwv1.RouteReasonNoMatchingListenerHostname},
		{"web", "other-gateway", ""},
	} {
		if got := reason(c.ns, c.name); got != c.want {
			t.Errorf("%s: reason %q, want %q", c.name, got, c.want)
		}
	}
	assertTables(t, out, map[string][]string{"80/a.example.com": {}})
}

func TestNamespaceSelector(t *testing.T) {
	l := httpListener("http", 80, "")
	l.AllowedRoutes = &gwv1.AllowedRoutes{Namespaces: &gwv1.RouteNamespaces{
		From:     ptr(gwv1.NamespacesFromSelector),
		Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"gateway": "edge"}},
	}}
	ref := parent(gwv1.ParentReference{Name: "edge", Namespace: ptr(gwv1.Namespace("web"))})
	out := Compile(Input{
		Gateway:         gateway(l),
		HTTPRoutes:      []*gwv1.HTTPRoute{httpRoute("in", inNamespace("team"), ref), httpRoute("out", inNamespace("other"), ref)},
		NamespaceLabels: map[string]map[string]string{"team": {"gateway": "edge"}},
	})
	assertTables(t, out, map[string][]string{"80/*": {"in/0"}})
}

// --- backends and filters

func TestBackendResolution(t *testing.T) {
	crossNS := backendRef("api", 9000)
	crossNS.Namespace = ptr(gwv1.Namespace("team"))
	route := httpRoute("r", rules(gwv1.HTTPRouteRule{BackendRefs: []gwv1.HTTPBackendRef{
		backendRef("svc", 80),
		backendRef("missing", 80),
		crossNS,
	}}))
	in := Input{
		Gateway:    gateway(httpListener("http", 80, "")),
		HTTPRoutes: []*gwv1.HTTPRoute{route},
		Services: services(
			service("web", "svc", corev1.ServicePort{Port: 80, AppProtocol: ptr("kubernetes.io/h2c")}),
			service("team", "api", corev1.ServicePort{Port: 9000}),
		),
	}

	out := Compile(in)
	got := out.HTTPRouteTables[0].Rules[0].Backends
	if got[0].BackendName != "web/svc:80" || got[1].BackendName != "" || got[2].BackendName != "" {
		t.Errorf("backends %v", got)
	}
	if c := condition(out, "r", gwv1.RouteConditionResolvedRefs); c.Status || c.Reason != gwv1.RouteReasonBackendNotFound {
		t.Errorf("ResolvedRefs %+v", c)
	}
	if len(out.Backends) != 1 || out.Backends[0].AppProtocol != gwv1alpha1.AppProtocol_APP_PROTOCOL_H2C {
		t.Errorf("Backend resources %v", out.Backends)
	}

	in.ReferenceGrants = []*gwv1.ReferenceGrant{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "allow-web"},
		Spec: gwv1.ReferenceGrantSpec{
			From: []gwv1.ReferenceGrantFrom{{Group: gwv1.GroupName, Kind: "HTTPRoute", Namespace: "web"}},
			To:   []gwv1.ReferenceGrantTo{{Kind: "Service"}},
		},
	}}
	out = Compile(in)
	if got := out.HTTPRouteTables[0].Rules[0].Backends[2].BackendName; got != "team/api:9000" {
		t.Errorf("with ReferenceGrant: backend %q", got)
	}
}

func TestUnknownFilterAnswers500(t *testing.T) {
	route := httpRoute("r", rules(gwv1.HTTPRouteRule{
		Filters: []gwv1.HTTPRouteFilter{
			{Type: gwv1.HTTPRouteFilterRequestHeaderModifier, RequestHeaderModifier: &gwv1.HTTPHeaderFilter{Remove: []string{"x"}}},
			{Type: gwv1.HTTPRouteFilterExtensionRef, ExtensionRef: &gwv1.LocalObjectReference{Name: "magic"}},
		},
		BackendRefs: []gwv1.HTTPBackendRef{backendRef("svc", 80)},
	}))
	out := compile([]gwv1.Listener{httpListener("http", 80, "")}, route)
	rule := out.HTTPRouteTables[0].Rules[0]
	if len(rule.Filters) != 0 || len(rule.Backends) != 0 {
		t.Errorf("rule should answer 500, got %v", rule)
	}
	if c := condition(out, "r", gwv1.RouteConditionResolvedRefs); c.Status {
		t.Errorf("ResolvedRefs %+v", c)
	}
}

func TestRuleFields(t *testing.T) {
	route := httpRoute("r", rules(gwv1.HTTPRouteRule{
		Name:    ptr(gwv1.SectionName("main")),
		Matches: []gwv1.HTTPRouteMatch{{Headers: []gwv1.HTTPHeaderMatch{{Name: "X-A", Value: "1"}, {Name: "x-a", Value: "2"}}}},
		Filters: []gwv1.HTTPRouteFilter{
			{Type: gwv1.HTTPRouteFilterRequestMirror, RequestMirror: &gwv1.HTTPRequestMirrorFilter{
				BackendRef: backendRef("svc", 80).BackendObjectReference, Percent: ptr(int32(25))}},
		},
		BackendRefs: []gwv1.HTTPBackendRef{backendRef("svc", 80)},
		Timeouts:    &gwv1.HTTPRouteTimeouts{Request: ptr(gwv1.Duration("10s"))},
		Retry:       &gwv1.HTTPRouteRetry{Codes: []gwv1.HTTPRouteRetryStatusCode{503, 502, 503}},
	}))
	out := compile([]gwv1.Listener{httpListener("http", 80, "")}, route)
	r := out.HTTPRouteTables[0].Rules[0]
	want := &gwv1alpha1.HttpRule{
		Source: &gwv1alpha1.RouteRef{Kind: gwv1alpha1.RouteKind_ROUTE_KIND_HTTP_ROUTE, Namespace: "web", Name: "r", RuleName: "main"},
		Match: &gwv1alpha1.HttpMatch{
			Path:    &gwv1alpha1.PathMatch{Type: gwv1alpha1.PathMatchType_PATH_MATCH_TYPE_PREFIX, Value: "/"},
			Headers: []*gwv1alpha1.HeaderMatch{{Type: gwv1alpha1.StringMatchType_STRING_MATCH_TYPE_EXACT, Name: "X-A", Value: "1"}},
		},
		Filters: []*gwv1alpha1.HttpFilter{{Kind: &gwv1alpha1.HttpFilter_RequestMirror{RequestMirror: &gwv1alpha1.RequestMirror{
			BackendName: "web/svc:80", Numerator: 25, Denominator: 100}}}},
		Backends: []*gwv1alpha1.WeightedBackend{{BackendName: "web/svc:80", Weight: 1}},
		Timeouts: &gwv1alpha1.Timeouts{Request: duration(ptr(gwv1.Duration("10s")))},
		Retry:    &gwv1alpha1.Retry{Retries: 1, Codes: []uint32{502, 503}},
	}
	if !proto.Equal(r, want) {
		t.Errorf("rule\n got %v\nwant %v", r, want)
	}
}

// A Service used only as a mirror is still sent as a Backend, so the proxy
// gets its endpoints.
func TestMirrorBackendIsPublished(t *testing.T) {
	route := httpRoute("r", rules(gwv1.HTTPRouteRule{
		Filters: []gwv1.HTTPRouteFilter{
			{Type: gwv1.HTTPRouteFilterRequestMirror, RequestMirror: &gwv1.HTTPRequestMirrorFilter{
				BackendRef: backendRef("mirror", 8080).BackendObjectReference}},
		},
		BackendRefs: []gwv1.HTTPBackendRef{backendRef("svc", 80)},
	}))
	in := Input{
		Gateway:    gateway(httpListener("http", 80, "")),
		HTTPRoutes: []*gwv1.HTTPRoute{route},
		Services:   services(service("web", "svc", corev1.ServicePort{Port: 80}), service("web", "mirror", corev1.ServicePort{Port: 8080})),
	}
	out := Compile(in)
	var names []string
	for _, b := range out.Backends {
		names = append(names, b.Name)
	}
	if !slices.Equal(names, []string{"web/mirror:8080", "web/svc:80"}) {
		t.Errorf("backends %v", names)
	}
	if c := condition(out, "r", gwv1.RouteConditionResolvedRefs); !c.Status {
		t.Errorf("ResolvedRefs %+v", c)
	}
}

func TestCrossNamespaceCertificateWithGrant(t *testing.T) {
	cert := secret("shared")
	cert.Namespace = ptr(gwv1.Namespace("certs"))
	grants := NewGrants([]*gwv1.ReferenceGrant{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "certs", Name: "g"},
		Spec: gwv1.ReferenceGrantSpec{
			From: []gwv1.ReferenceGrantFrom{{Group: gwv1.GroupName, Kind: "Gateway", Namespace: "web"}},
			To:   []gwv1.ReferenceGrantTo{{Kind: "Secret", Name: ptr(gwv1.ObjectName("shared"))}},
		},
	}})
	got := Listeners(gateway(https("a", 443, "a.example.com", cert)), nil, grants, testSecrets)
	if len(got.Listeners) != 1 || !slices.Equal(got.Listeners[0].CertNames, []string{"certs/shared"}) {
		t.Errorf("listeners %v, statuses %+v", got.Listeners, got.Statuses)
	}
}
