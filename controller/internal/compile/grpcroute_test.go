package compile

import (
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

func grpcRoute(name string, rules ...gwv1.GRPCRouteRule) *gwv1.GRPCRoute {
	return &gwv1.GRPCRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: name, CreationTimestamp: metav1.NewTime(epoch)},
		Spec: gwv1.GRPCRouteSpec{
			CommonRouteSpec: gwv1.CommonRouteSpec{ParentRefs: []gwv1.ParentReference{{Name: "edge"}}},
			Rules:           rules,
		},
	}
}

func grpcRule(matches ...gwv1.GRPCRouteMatch) gwv1.GRPCRouteRule {
	return gwv1.GRPCRouteRule{
		Matches: matches,
		BackendRefs: []gwv1.GRPCBackendRef{{BackendRef: gwv1.BackendRef{BackendObjectReference: gwv1.BackendObjectReference{
			Name: "svc", Port: ptr(gwv1.PortNumber(80)),
		}}}},
	}
}

func method(typ gwv1.GRPCMethodMatchType, service, method string) gwv1.GRPCRouteMatch {
	m := &gwv1.GRPCMethodMatch{Type: &typ}
	if service != "" {
		m.Service = &service
	}
	if method != "" {
		m.Method = &method
	}
	return gwv1.GRPCRouteMatch{Method: m}
}

func TestGRPCMethodMatchesBecomePathMatches(t *testing.T) {
	exact, regex := gwv1.GRPCMethodMatchExact, gwv1.GRPCMethodMatchRegularExpression
	cases := []struct {
		match gwv1.GRPCRouteMatch
		typ   gwv1alpha1.PathMatchType
		path  string
	}{
		{method(exact, "pkg.Echo", "Call"), gwv1alpha1.PathMatchType_PATH_MATCH_TYPE_EXACT, "/pkg.Echo/Call"},
		{method(exact, "pkg.Echo", ""), gwv1alpha1.PathMatchType_PATH_MATCH_TYPE_REGEX, `/pkg\.Echo/[^/]+`},
		{method(exact, "", "Call"), gwv1alpha1.PathMatchType_PATH_MATCH_TYPE_REGEX, `/[^/]+/Call`},
		{method(regex, `pkg\..*`, "Ca.l"), gwv1alpha1.PathMatchType_PATH_MATCH_TYPE_REGEX, `/(?:pkg\..*)/(?:Ca.l)`},
	}
	for _, c := range cases {
		m, _ := grpcMatch(c.match)
		if m.Path == nil || m.Path.Type != c.typ || m.Path.Value != c.path {
			t.Errorf("%+v: got %v", c.match.Method, m.Path)
		}
	}
	if m, _ := grpcMatch(gwv1.GRPCRouteMatch{}); m.Path != nil {
		t.Errorf("no method match should match every path, got %v", m.Path)
	}
}

func TestGRPCPrecedenceAndH2CBackends(t *testing.T) {
	exact := gwv1.GRPCMethodMatchExact
	out := Compile(Input{
		Gateway: gateway(httpListener("http", 80, "")),
		GRPCRoutes: []*gwv1.GRPCRoute{
			grpcRoute("any", grpcRule()),
			grpcRoute("service", grpcRule(method(exact, "pkg.Echo", ""))),
			grpcRoute("both", grpcRule(method(exact, "pkg.Echo", "Call"))),
			grpcRoute("method", grpcRule(method(exact, "", "Call"))),
		},
		Services: services(service("web", "svc", corev1.ServicePort{Port: 80})),
	})
	assertTables(t, out, map[string][]string{"80/*": {"both/0", "service/0", "method/0", "any/0"}})
	if len(out.Backends) != 1 || out.Backends[0].AppProtocol != gwv1alpha1.AppProtocol_APP_PROTOCOL_H2C {
		t.Errorf("backends %v", out.Backends)
	}
	ps := out.GRPCRouteStatuses[types.NamespacedName{Namespace: "web", Name: "both"}]
	if len(ps) != 1 || !ps[0].Conditions[0].Status || !ps[0].Conditions[1].Status {
		t.Errorf("status %+v", ps)
	}
	if n := out.ListenerStatuses[0].AttachedRoutes; n != 4 {
		t.Errorf("attachedRoutes %d", n)
	}
}

func TestHTTPRouteAndGRPCRouteOfOneNameBothServe(t *testing.T) {
	out := Compile(Input{
		Gateway:    gateway(httpListener("http", 80, "")),
		HTTPRoutes: []*gwv1.HTTPRoute{httpRoute("api")},
		GRPCRoutes: []*gwv1.GRPCRoute{grpcRoute("api", grpcRule())},
		Services:   defaultServices(),
	})
	var kinds []gwv1alpha1.RouteKind
	for _, t := range out.HTTPRouteTables {
		for _, r := range t.Rules {
			kinds = append(kinds, r.Source.Kind)
		}
	}
	want := []gwv1alpha1.RouteKind{gwv1alpha1.RouteKind_ROUTE_KIND_HTTP_ROUTE, gwv1alpha1.RouteKind_ROUTE_KIND_GRPC_ROUTE}
	if !slices.Equal(kinds, want) {
		t.Errorf("rules of kinds %v, want %v", kinds, want)
	}
}

func TestGRPCRouteNotAllowedOnListenerLimitedToHTTPRoute(t *testing.T) {
	l := httpListener("http", 80, "")
	l.AllowedRoutes = &gwv1.AllowedRoutes{Kinds: []gwv1.RouteGroupKind{{Kind: "HTTPRoute"}}}
	out := Compile(Input{Gateway: gateway(l), GRPCRoutes: []*gwv1.GRPCRoute{grpcRoute("r", grpcRule())}, Services: defaultServices()})
	ps := out.GRPCRouteStatuses[types.NamespacedName{Namespace: "web", Name: "r"}]
	if len(ps) != 1 || ps[0].Conditions[0].Reason != gwv1.RouteReasonNotAllowedByListeners {
		t.Errorf("status %+v", ps)
	}
}
