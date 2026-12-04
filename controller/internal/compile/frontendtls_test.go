package compile

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

func caRef(kind, ns, name string) gwv1.ObjectReference {
	r := gwv1.ObjectReference{Kind: gwv1.Kind(kind), Name: gwv1.ObjectName(name)}
	if ns != "" {
		r.Namespace = ptr(gwv1.Namespace(ns))
	}
	return r
}

func validation(mode gwv1.FrontendValidationModeType, refs ...gwv1.ObjectReference) gwv1.TLSConfig {
	return gwv1.TLSConfig{Validation: &gwv1.FrontendTLSValidation{CACertificateRefs: refs, Mode: mode}}
}

func withFrontend(gw *gwv1.Gateway, def gwv1.TLSConfig, perPort ...gwv1.TLSPortConfig) *gwv1.Gateway {
	gw.Spec.TLS = &gwv1.GatewayTLSConfig{Frontend: &gwv1.FrontendTLSConfig{Default: def, PerPort: perPort}}
	return gw
}

func problemReasons(ps []Problem) map[gwv1.ListenerConditionType]gwv1.ListenerConditionReason {
	out := map[gwv1.ListenerConditionType]gwv1.ListenerConditionReason{}
	for _, p := range ps {
		out[p.Condition] = p.Reason
	}
	return out
}

func TestFrontendValidationByPort(t *testing.T) {
	cms := caConfigMaps(t)
	other, _ := selfSigned(t, "other-ca.example.com")
	cms[types.NamespacedName{Namespace: "certs", Name: "ca"}] = &corev1.ConfigMap{Data: map[string]string{caKey: string(other)}}
	gw := withFrontend(gateway(
		https("default", 443, "", secret("a")),
		https("per-port", 8443, "b.example.com", secret("b")),
		https("missing", 7443, "", secret("a")),
		https("wrong-kind", 6443, "", secret("a")),
		https("no-grant", 5443, "", secret("a")),
		httpListener("http", 80, ""),
	),
		validation("", caRef("ConfigMap", "", "ca")),
		gwv1.TLSPortConfig{Port: 8443, TLS: validation(gwv1.AllowInsecureFallback, caRef("ConfigMap", "", "ca"))},
		gwv1.TLSPortConfig{Port: 7443, TLS: validation("", caRef("ConfigMap", "", "nope"))},
		gwv1.TLSPortConfig{Port: 6443, TLS: validation("", caRef("Service", "", "ca"))},
		gwv1.TLSPortConfig{Port: 5443, TLS: validation("", caRef("ConfigMap", "certs", "ca"))},
		// HTTP listeners never ask for client certificates.
		gwv1.TLSPortConfig{Port: 80, TLS: validation("", caRef("ConfigMap", "", "nope"))},
	)
	got := listeners(gw, nil, Grants{}, testSecrets, cms)

	byPort := map[uint32]*gwv1alpha1.Listener{}
	for _, l := range got.Listeners {
		byPort[l.Port] = l
	}
	if v := byPort[443].GetClientValidation(); v == nil || v.Mode != gwv1alpha1.ClientValidationMode_CLIENT_VALIDATION_MODE_ALLOW_VALID_ONLY {
		t.Errorf("443: default validation, got %v", v)
	}
	if v := byPort[8443].GetClientValidation(); v == nil || v.Mode != gwv1alpha1.ClientValidationMode_CLIENT_VALIDATION_MODE_ALLOW_INSECURE_FALLBACK {
		t.Errorf("8443: per-port insecure fallback, got %v", v)
	}
	if byPort[80] == nil || byPort[80].ClientValidation != nil {
		t.Errorf("80: served without validation, got %v", byPort[80])
	}
	for _, port := range []uint32{7443, 6443, 5443} {
		if byPort[port] != nil {
			t.Errorf("%d: served without a valid CA", port)
		}
	}
	if !got.InsecureFrontend {
		t.Error("InsecureFrontend not set")
	}

	want := map[string]gwv1.ListenerConditionReason{
		"missing":    gwv1.ListenerReasonInvalidCACertificateRef,
		"wrong-kind": gwv1.ListenerReasonInvalidCACertificateKind,
		"no-grant":   gwv1.ListenerReasonRefNotPermitted,
	}
	for _, st := range got.Statuses {
		r := problemReasons(st.Problems)
		reason, bad := want[string(st.Name)]
		switch {
		case bad && (r[gwv1.ListenerConditionResolvedRefs] != reason || r[gwv1.ListenerConditionAccepted] != gwv1.ListenerReasonNoValidCACertificate):
			t.Errorf("%s: want %s and NoValidCACertificate, got %v", st.Name, reason, st.Problems)
		case !bad && len(st.Problems) > 0:
			t.Errorf("%s: want no problem, got %v", st.Name, st.Problems)
		}
	}
}

func TestFrontendValidationCrossNamespaceWithGrant(t *testing.T) {
	cms := caConfigMaps(t)
	cms[types.NamespacedName{Namespace: "certs", Name: "ca"}] = cms[types.NamespacedName{Namespace: "web", Name: "ca"}]
	grants := NewGrants([]*gwv1.ReferenceGrant{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "certs", Name: "g"},
		Spec: gwv1.ReferenceGrantSpec{
			From: []gwv1.ReferenceGrantFrom{{Group: gwv1.GroupName, Kind: "Gateway", Namespace: "web"}},
			To:   []gwv1.ReferenceGrantTo{{Group: "", Kind: "ConfigMap"}},
		},
	}})
	gw := withFrontend(gateway(https("a", 443, "", secret("a"))),
		validation("", caRef("ConfigMap", "certs", "ca"), caRef("ConfigMap", "", "junk")))
	got := listeners(gw, nil, grants, testSecrets, cms)
	if len(got.Listeners) != 1 || got.Listeners[0].ClientValidation == nil {
		t.Fatalf("want the listener served with validation, got %v", got.Listeners)
	}
	// One valid reference keeps the listener; the invalid one is reported.
	r := problemReasons(got.Statuses[0].Problems)
	if r[gwv1.ListenerConditionResolvedRefs] != gwv1.ListenerReasonInvalidCACertificateRef || r[gwv1.ListenerConditionAccepted] != "" {
		t.Errorf("want only InvalidCACertificateRef, got %v", got.Statuses[0].Problems)
	}
	if got.InsecureFrontend {
		t.Error("InsecureFrontend set for AllowValidOnly")
	}
}
