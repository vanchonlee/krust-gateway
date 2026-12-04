package compile

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

func tlsListener(name string, port int32, host string, mode *gwv1.TLSModeType) gwv1.Listener {
	l := gwv1.Listener{Name: gwv1.SectionName(name), Port: gwv1.PortNumber(port), Protocol: gwv1.TLSProtocolType}
	if host != "" {
		l.Hostname = ptr(gwv1.Hostname(host))
	}
	if mode != nil {
		l.TLS = &gwv1.ListenerTLSConfig{Mode: mode}
	}
	return l
}

var passthrough = ptr(gwv1.TLSModePassthrough)

func tlsRoute(name string, minutes int, backend string, hosts ...string) *gwv1.TLSRoute {
	rt := &gwv1.TLSRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: name, CreationTimestamp: metav1.NewTime(epoch.Add(time.Duration(minutes) * time.Minute))},
		Spec: gwv1.TLSRouteSpec{
			CommonRouteSpec: gwv1.CommonRouteSpec{ParentRefs: []gwv1.ParentReference{{Name: "edge"}}},
			Rules: []gwv1.TLSRouteRule{{BackendRefs: []gwv1.BackendRef{{BackendObjectReference: gwv1.BackendObjectReference{
				Name: gwv1.ObjectName(backend), Port: ptr(gwv1.PortNumber(443)),
			}}}}},
		},
	}
	for _, h := range hosts {
		rt.Spec.Hostnames = append(rt.Spec.Hostnames, gwv1.Hostname(h))
	}
	return rt
}

func tlsServices() map[types.NamespacedName]*corev1.Service {
	return services(service("web", "a", corev1.ServicePort{Port: 443}), service("web", "b", corev1.ServicePort{Port: 443}))
}

// tlsTableBackends maps each table to the backend it sends to, "" for none.
func tlsTableBackends(out Output) map[string]string {
	got := map[string]string{}
	for _, t := range out.TLSRouteTables {
		if t.Mode != gwv1alpha1.TlsMode_TLS_MODE_PASSTHROUGH {
			got[t.Name] = "bad mode " + t.Mode.String()
			continue
		}
		got[t.Name] = ""
		if len(t.Backends) > 0 {
			got[t.Name] = t.Backends[0].BackendName
		}
	}
	return got
}

func assertMap(t *testing.T, got, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("got %v, want %v", got, want)
		return
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s: got %q, want %q (all: %v)", k, g, v, got)
		}
	}
}

func TestTLSRouteHostnamesIntersectWithTheListener(t *testing.T) {
	out := Compile(Input{
		Gateway:   gateway(tlsListener("tls", 443, "*.example.com", passthrough)),
		TLSRoutes: []*gwv1.TLSRoute{tlsRoute("exact", 1, "a", "abc.example.com"), tlsRoute("broad", 0, "b", "*.com")},
		Services:  tlsServices(),
	})
	assertMap(t, tlsTableBackends(out), map[string]string{
		"443/abc.example.com": "web/a:443",
		"443/*.example.com":   "web/b:443",
	})
	if len(out.HTTPRouteTables) != 0 {
		t.Errorf("TLS listener got HTTP tables: %v", out.HTTPRouteTables)
	}
	if l := out.Listeners[0]; l.Protocol != gwv1alpha1.Protocol_PROTOCOL_TLS || len(l.CertNames) != 0 {
		t.Errorf("listener %v", l)
	}
	if n := out.ListenerStatuses[0].AttachedRoutes; n != 2 {
		t.Errorf("attached routes %d, want 2", n)
	}
}

func TestTLSRouteSpecificHostnameBeatsOlderRoute(t *testing.T) {
	out := Compile(Input{
		Gateway: gateway(tlsListener("tls", 443, "", passthrough)),
		TLSRoutes: []*gwv1.TLSRoute{
			tlsRoute("old-wildcard", 0, "a", "*.example.com"),
			tlsRoute("new-exact", 5, "b", "abc.example.com"),
			tlsRoute("newer-same", 9, "b", "*.example.com"),
		},
		Services: tlsServices(),
	})
	assertMap(t, tlsTableBackends(out), map[string]string{
		"443/*":               "",
		"443/abc.example.com": "web/b:443",
		"443/*.example.com":   "web/a:443",
	})
}

func TestTLSListenerNeedsPassthrough(t *testing.T) {
	terminate := ptr(gwv1.TLSModeTerminate)
	for _, mode := range []*gwv1.TLSModeType{nil, terminate} {
		got := Listeners(gateway(tlsListener("tls", 443, "", mode)), nil, Grants{}, testSecrets)
		if len(got.Listeners) != 0 || got.Statuses[0].Problems[0].Reason != gwv1.ListenerReasonUnsupportedValue {
			t.Errorf("mode %v: got %v, %v", mode, got.Listeners, got.Statuses)
		}
	}
}

func TestTLSRouteStatuses(t *testing.T) {
	out := Compile(Input{
		Gateway:   gateway(tlsListener("tls", 443, "", passthrough), httpListener("http", 80, "")),
		TLSRoutes: []*gwv1.TLSRoute{tlsRoute("missing", 0, "nope", "a.example.com")},
		Services:  tlsServices(),
	})
	st := out.TLSRouteStatuses[types.NamespacedName{Namespace: "web", Name: "missing"}]
	if len(st) != 1 || !st[0].Conditions[0].Status || st[0].Conditions[1].Reason != gwv1.RouteReasonBackendNotFound {
		t.Fatalf("status %+v", st)
	}
	if b := out.TLSRouteTables; len(b) != 2 || len(b[1].Backends) != 1 || b[1].Backends[0].BackendName != "" {
		t.Errorf("tables %v", b)
	}
	if out.ListenerStatuses[1].AttachedRoutes != 0 {
		t.Errorf("TLSRoute attached to the HTTP listener")
	}

	// Only TLS listeners accept TLSRoutes.
	out = Compile(Input{
		Gateway:   gateway(httpListener("http", 80, "")),
		TLSRoutes: []*gwv1.TLSRoute{tlsRoute("r", 0, "a")},
		Services:  tlsServices(),
	})
	st = out.TLSRouteStatuses[types.NamespacedName{Namespace: "web", Name: "r"}]
	if len(st) != 1 || st[0].Conditions[0].Reason != gwv1.RouteReasonNotAllowedByListeners {
		t.Errorf("status %+v", st)
	}
}
