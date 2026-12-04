package compile

import (
	"testing"

	"google.golang.org/protobuf/proto"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

func ptr[T any](v T) *T { return &v }

func https(name string, port int32, host string, certs ...gwv1.SecretObjectReference) gwv1.Listener {
	return gwv1.Listener{
		Name:     gwv1.SectionName(name),
		Port:     port,
		Protocol: gwv1.HTTPSProtocolType,
		Hostname: ptr(gwv1.Hostname(host)),
		TLS:      &gwv1.ListenerTLSConfig{CertificateRefs: certs},
	}
}

func secret(name string) gwv1.SecretObjectReference {
	return gwv1.SecretObjectReference{Name: gwv1.ObjectName(name)}
}

func gateway(listeners ...gwv1.Listener) *gwv1.Gateway {
	return &gwv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "edge"},
		Spec:       gwv1.GatewaySpec{Listeners: listeners},
	}
}

func TestListenersMergeByPortAndSortCerts(t *testing.T) {
	got := Listeners(gateway(
		https("b", 443, "b.example.com", secret("b-cert")),
		gwv1.Listener{Name: "http", Port: 80, Protocol: gwv1.HTTPProtocolType},
		https("a", 443, "a.example.com", secret("a-cert"), secret("b-cert")),
	), nil, Grants{}, testSecrets)

	want := []*gwv1alpha1.Listener{
		{Name: "80", Port: 80, Protocol: gwv1alpha1.Protocol_PROTOCOL_HTTP},
		{Name: "443", Port: 443, Protocol: gwv1alpha1.Protocol_PROTOCOL_HTTPS, CertNames: []string{"web/a-cert", "web/b-cert"},
			Hostnames: []string{"a.example.com", "b.example.com"}},
	}
	assertListeners(t, got.Listeners, want)
	for _, st := range got.Statuses {
		if !st.Served || len(st.Problems) != 0 {
			t.Errorf("listener %s: served=%v problems=%v", st.Name, st.Served, st.Problems)
		}
	}
}

func TestConflictingListenersAreAllLeftOut(t *testing.T) {
	got := Listeners(gateway(
		gwv1.Listener{Name: "http", Port: 80, Protocol: gwv1.HTTPProtocolType},
		https("tls-on-80", 80, "a.example.com", secret("a")),
		https("one", 443, "same.example.com", secret("a")),
		https("two", 443, "same.example.com", secret("b")),
		https("three", 443, "other.example.com", secret("c")),
	), nil, Grants{}, testSecrets)

	assertListeners(t, got.Listeners, []*gwv1alpha1.Listener{
		{Name: "443", Port: 443, Protocol: gwv1alpha1.Protocol_PROTOCOL_HTTPS, CertNames: []string{"web/c"}, Hostnames: []string{"other.example.com"}},
	})
	wantReason := map[gwv1.SectionName]gwv1.ListenerConditionReason{
		"http":      gwv1.ListenerReasonProtocolConflict,
		"tls-on-80": gwv1.ListenerReasonProtocolConflict,
		"one":       gwv1.ListenerReasonHostnameConflict,
		"two":       gwv1.ListenerReasonHostnameConflict,
	}
	for _, st := range got.Statuses {
		reason, conflicted := wantReason[st.Name]
		if st.Served == conflicted {
			t.Errorf("listener %s: served=%v", st.Name, st.Served)
		}
		if conflicted && (len(st.Problems) != 1 || st.Problems[0].Reason != reason) {
			t.Errorf("listener %s: problems %v, want %s", st.Name, st.Problems, reason)
		}
	}
}

func TestCertificateRefsOutsideTheNamespaceAreRefused(t *testing.T) {
	cross := secret("shared")
	cross.Namespace = ptr(gwv1.Namespace("other"))
	got := Listeners(gateway(
		https("mixed", 443, "a.example.com", secret("own"), cross),
		https("only-cross", 8443, "b.example.com", cross),
	), nil, Grants{}, testSecrets)

	assertListeners(t, got.Listeners, []*gwv1alpha1.Listener{
		{Name: "443", Port: 443, Protocol: gwv1alpha1.Protocol_PROTOCOL_HTTPS, CertNames: []string{"web/own"}, Hostnames: []string{"a.example.com"}},
	})
	for _, st := range got.Statuses {
		if len(st.Problems) != 1 || st.Problems[0].Reason != gwv1.ListenerReasonRefNotPermitted {
			t.Errorf("listener %s: problems %v, want RefNotPermitted", st.Name, st.Problems)
		}
	}
	if !got.Statuses[0].Served || got.Statuses[1].Served {
		t.Errorf("served = %v, %v; want true, false", got.Statuses[0].Served, got.Statuses[1].Served)
	}
}

func TestUnsupportedProtocolsAreReported(t *testing.T) {
	got := Listeners(gateway(gwv1.Listener{Name: "custom", Port: 5432, Protocol: "example.com/custom"}), nil, Grants{}, testSecrets)
	if len(got.Listeners) != 0 || got.Statuses[0].Problems[0].Reason != gwv1.ListenerReasonUnsupportedProtocol {
		t.Errorf("got %v, %v", got.Listeners, got.Statuses)
	}
}

func TestOutputDoesNotDependOnInputOrder(t *testing.T) {
	ls := []gwv1.Listener{
		https("a", 443, "a.example.com", secret("x"), secret("y")),
		https("b", 443, "b.example.com", secret("y")),
		{Name: "http", Port: 80, Protocol: gwv1.HTTPProtocolType},
	}
	first := Listeners(gateway(ls...), nil, Grants{}, testSecrets).Listeners
	reversed := Listeners(gateway(ls[2], ls[1], ls[0]), nil, Grants{}, testSecrets).Listeners
	assertListeners(t, reversed, first)
}

func assertListeners(t *testing.T, got, want []*gwv1alpha1.Listener) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d listeners %v, want %d %v", len(got), got, len(want), want)
	}
	for i := range got {
		if !proto.Equal(got[i], want[i]) {
			t.Errorf("listener %d: got %v, want %v", i, got[i], want[i])
		}
	}
}
