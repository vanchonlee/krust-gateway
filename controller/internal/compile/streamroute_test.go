package compile

import (
	"fmt"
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

var (
	passthrough = ptr(gwv1.TLSModePassthrough)
	terminate   = ptr(gwv1.TLSModeTerminate)
)

func withCerts(l gwv1.Listener, certs ...gwv1.SecretObjectReference) gwv1.Listener {
	if l.TLS == nil {
		l.TLS = &gwv1.ListenerTLSConfig{}
	}
	l.TLS.CertificateRefs = certs
	return l
}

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
// Terminated tables get a "terminate " prefix.
func tlsTableBackends(out Output) map[string]string {
	got := map[string]string{}
	for _, t := range out.TLSRouteTables {
		got[t.Name] = ""
		if len(t.Backends) > 0 {
			got[t.Name] = t.Backends[0].BackendName
		}
		if t.Mode == gwv1alpha1.TlsMode_TLS_MODE_TERMINATE {
			got[t.Name] = "terminate " + got[t.Name]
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

func TestTLSTerminateListenerNeedsItsCertificates(t *testing.T) {
	got := Listeners(gateway(
		withCerts(tlsListener("ok", 443, "a.example.com", terminate), secret("a")),
		withCerts(tlsListener("default-mode", 8443, "", nil), secret("b")),
		withCerts(tlsListener("missing", 9443, "", terminate), secret("nope")),
	), nil, Grants{}, testSecrets)
	assertListeners(t, got.Listeners, []*gwv1alpha1.Listener{
		{Name: "443", Port: 443, Protocol: gwv1alpha1.Protocol_PROTOCOL_TLS, CertNames: []string{"web/a"}},
		{Name: "8443", Port: 8443, Protocol: gwv1alpha1.Protocol_PROTOCOL_TLS, CertNames: []string{"web/b"}},
	})
	if st := got.Statuses[2]; st.Served || !st.Attachable || st.Problems[0].Reason != gwv1.ListenerReasonInvalidCertificateRef {
		t.Errorf("listener without a usable certificate: %+v", st)
	}
}

func TestTLSModesMixOnOnePort(t *testing.T) {
	out := Compile(Input{
		Gateway: gateway(
			withCerts(tlsListener("terminate", 443, "tls.example.com", terminate), secret("a")),
			tlsListener("passthrough", 443, "*.example.com", passthrough),
		),
		TLSRoutes: []*gwv1.TLSRoute{tlsRoute("t", 0, "a", "tls.example.com"), tlsRoute("p", 1, "b", "abc.example.com")},
		Secrets:   testSecrets,
		Services:  tlsServices(),
	})
	assertListeners(t, out.Listeners, []*gwv1alpha1.Listener{
		{Name: "443", Port: 443, Protocol: gwv1alpha1.Protocol_PROTOCOL_TLS, CertNames: []string{"web/a"}},
	})
	assertMap(t, tlsTableBackends(out), map[string]string{
		"443/tls.example.com": "terminate web/a:443",
		"443/abc.example.com": "web/b:443",
		"443/*.example.com":   "",
	})
	// tls.example.com also falls under the passthrough listener.
	for i, st := range out.ListenerStatuses {
		if !st.Served || len(st.Problems) != 0 || st.AttachedRoutes != int32(i+1) {
			t.Errorf("listener %s: %+v", st.Name, st)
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

func l4Listener(name string, port int32, proto gwv1.ProtocolType) gwv1.Listener {
	return gwv1.Listener{Name: gwv1.SectionName(name), Port: gwv1.PortNumber(port), Protocol: proto}
}

func tcpRoute(name string, minutes int, ref gwv1.ParentReference, backends ...gwv1.BackendRef) *gwv1.TCPRoute {
	return &gwv1.TCPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: name, CreationTimestamp: metav1.NewTime(epoch.Add(time.Duration(minutes) * time.Minute))},
		Spec: gwv1.TCPRouteSpec{
			CommonRouteSpec: gwv1.CommonRouteSpec{ParentRefs: []gwv1.ParentReference{ref}},
			Rules:           []gwv1.TCPRouteRule{{BackendRefs: backends}},
		},
	}
}

func l4Backend(name string, weight int32) gwv1.BackendRef {
	return gwv1.BackendRef{
		BackendObjectReference: gwv1.BackendObjectReference{Name: gwv1.ObjectName(name), Port: ptr(gwv1.PortNumber(443))},
		Weight:                 ptr(weight),
	}
}

// l4TableBackends maps each table to its protocol and weighted backends.
func l4TableBackends(out Output) map[string]string {
	got := map[string]string{}
	for _, t := range out.L4RouteTables {
		v := t.Protocol.String()
		for _, b := range t.Backends {
			v += fmt.Sprintf(" %s=%d", b.BackendName, b.Weight)
		}
		got[t.Name] = v
	}
	return got
}

func TestOnlyTheOldestL4RouteCarriesTraffic(t *testing.T) {
	edge := gwv1.ParentReference{Name: "edge"}
	out := Compile(Input{
		Gateway: gateway(l4Listener("tcp", 9000, gwv1.TCPProtocolType), l4Listener("idle", 9001, gwv1.TCPProtocolType)),
		TCPRoutes: []*gwv1.TCPRoute{
			tcpRoute("newer", 5, gwv1.ParentReference{Name: "edge", Port: ptr(gwv1.PortNumber(9000))}, l4Backend("missing", 1)),
			tcpRoute("older", 0, gwv1.ParentReference{Name: "edge", SectionName: ptr(gwv1.SectionName("tcp"))},
				l4Backend("a", 70), l4Backend("b", 30), l4Backend("missing", 0)),
		},
		Services: tlsServices(),
	})
	assertMap(t, l4TableBackends(out), map[string]string{
		"9000": "PROTOCOL_TCP web/a:443=70 web/b:443=30",
		"9001": "PROTOCOL_TCP",
	})
	if out.L4RouteTables[0].Source.Name != "older" || out.L4RouteTables[0].Source.Kind != gwv1alpha1.RouteKind_ROUTE_KIND_TCP_ROUTE {
		t.Errorf("source %v", out.L4RouteTables[0].Source)
	}
	if n := out.ListenerStatuses[0].AttachedRoutes; n != 2 {
		t.Errorf("attached routes %d, want both", n)
	}
	for _, name := range []string{"older", "newer"} {
		st := out.TCPRouteStatuses[types.NamespacedName{Namespace: "web", Name: name}]
		if len(st) != 1 || !st[0].Conditions[0].Status {
			t.Errorf("%s: %+v", name, st)
		}
	}
	if st := out.TCPRouteStatuses[types.NamespacedName{Namespace: "web", Name: "newer"}]; st[0].Conditions[1].Reason != gwv1.RouteReasonBackendNotFound {
		t.Errorf("newer: %+v", st)
	}

	// A parentRef without sectionName or port attaches to every listener.
	out = Compile(Input{
		Gateway:   gateway(l4Listener("one", 9000, gwv1.TCPProtocolType), l4Listener("two", 9001, gwv1.TCPProtocolType)),
		TCPRoutes: []*gwv1.TCPRoute{tcpRoute("all", 0, edge, l4Backend("a", 1))},
		Services:  tlsServices(),
	})
	assertMap(t, l4TableBackends(out), map[string]string{"9000": "PROTOCOL_TCP web/a:443=1", "9001": "PROTOCOL_TCP web/a:443=1"})
}

func TestUDPRoutesAttachOnlyToUDPListeners(t *testing.T) {
	udp := &gwv1.UDPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "dns"},
		Spec: gwv1.UDPRouteSpec{
			CommonRouteSpec: gwv1.CommonRouteSpec{ParentRefs: []gwv1.ParentReference{{Name: "edge"}}},
			Rules:           []gwv1.UDPRouteRule{{BackendRefs: []gwv1.BackendRef{l4Backend("a", 1)}}},
		},
	}
	out := Compile(Input{
		Gateway:   gateway(l4Listener("udp", 53, gwv1.UDPProtocolType), tlsListener("tls", 443, "", passthrough)),
		UDPRoutes: []*gwv1.UDPRoute{udp},
		TCPRoutes: []*gwv1.TCPRoute{tcpRoute("tcp", 0, gwv1.ParentReference{Name: "edge", SectionName: ptr(gwv1.SectionName("udp"))})},
		Services:  tlsServices(),
	})
	assertMap(t, l4TableBackends(out), map[string]string{"53": "PROTOCOL_UDP web/a:443=1"})
	if l := out.Listeners[0]; l.Protocol != gwv1alpha1.Protocol_PROTOCOL_UDP {
		t.Errorf("listener %v", l)
	}
	if n := out.ListenerStatuses[0].AttachedRoutes + out.ListenerStatuses[1].AttachedRoutes; n != 1 {
		t.Errorf("attached routes %d, want only the UDPRoute", n)
	}
	st := out.TCPRouteStatuses[types.NamespacedName{Namespace: "web", Name: "tcp"}]
	if len(st) != 1 || st[0].Conditions[0].Reason != gwv1.RouteReasonNotAllowedByListeners {
		t.Errorf("TCPRoute on a UDP listener: %+v", st)
	}
}
