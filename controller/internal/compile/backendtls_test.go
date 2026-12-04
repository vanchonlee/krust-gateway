package compile

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func tlsPolicyFor(name string, minutes int, svc, section, configMap string) *gwv1.BackendTLSPolicy {
	p := &gwv1.BackendTLSPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: name, CreationTimestamp: metav1.NewTime(epoch.Add(time.Duration(minutes) * time.Minute))},
		Spec: gwv1.BackendTLSPolicySpec{
			TargetRefs: []gwv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gwv1.LocalPolicyTargetReference{Kind: "Service", Name: gwv1.ObjectName(svc)},
			}},
			Validation: gwv1.BackendTLSPolicyValidation{
				Hostname:          gwv1.PreciseHostname(name + ".example.com"),
				CACertificateRefs: []gwv1.LocalObjectReference{{Kind: "ConfigMap", Name: gwv1.ObjectName(configMap)}},
			},
		},
	}
	if section != "" {
		p.Spec.TargetRefs[0].SectionName = ptr(gwv1.SectionName(section))
	}
	return p
}

func caConfigMaps(t *testing.T) map[types.NamespacedName]*corev1.ConfigMap {
	ca, _ := selfSigned(t, "ca.example.com")
	return map[types.NamespacedName]*corev1.ConfigMap{
		{Namespace: "web", Name: "ca"}:    {Data: map[string]string{caKey: string(ca)}},
		{Namespace: "web", Name: "empty"}: {Data: map[string]string{}},
		{Namespace: "web", Name: "junk"}:  {Data: map[string]string{caKey: "not a certificate"}},
	}
}

func tlsBackendInput(t *testing.T, policies ...*gwv1.BackendTLSPolicy) Input {
	return Input{
		Gateway: gateway(httpListener("http", 80, "")),
		HTTPRoutes: []*gwv1.HTTPRoute{httpRoute("r", rules(gwv1.HTTPRouteRule{
			BackendRefs: []gwv1.HTTPBackendRef{backendRef("secure", 443)},
		}))},
		Services: services(
			service("web", "secure", corev1.ServicePort{Name: "https", Port: 443}),
			service("web", "unused", corev1.ServicePort{Name: "https", Port: 443}),
		),
		BackendTLSPolicies: policies,
		ConfigMaps:         caConfigMaps(t),
	}
}

func policyStatus(out Output, name string) []PolicyCondition {
	return out.PolicyStatuses[types.NamespacedName{Namespace: "web", Name: name}]
}

func TestBackendTLSPolicyAppliesToTheServicePort(t *testing.T) {
	p := tlsPolicyFor("api", 0, "secure", "https", "ca")
	p.Spec.Validation.SubjectAltNames = []gwv1.SubjectAltName{
		{Type: gwv1.HostnameSubjectAltNameType, Hostname: "alt.example.com"},
		{Type: gwv1.URISubjectAltNameType, URI: "spiffe://example.com/api"},
	}
	out := Compile(tlsBackendInput(t, p, tlsPolicyFor("other", 0, "unused", "", "ca")))
	b := out.Backends[0]
	if b.Tls == nil || b.Tls.Sni != "api.example.com" || len(b.Tls.CaBundlePem) == 0 || b.Tls.SystemRoots {
		t.Fatalf("backend tls %v", b.Tls)
	}
	if sans := b.Tls.SubjectAltNames; len(sans) != 2 || sans[0].GetHostname() != "alt.example.com" || sans[1].GetUri() != "spiffe://example.com/api" {
		t.Errorf("SANs %v", sans)
	}
	st := policyStatus(out, "api")
	if len(st) != 2 || !st[0].Status || st[0].Reason != gwv1.PolicyReasonAccepted || !st[1].Status {
		t.Errorf("status %+v", st)
	}
	if _, ok := out.PolicyStatuses[types.NamespacedName{Namespace: "web", Name: "other"}]; ok {
		t.Error("a policy for a Service this Gateway does not use got status")
	}
}

func TestBackendTLSPolicyConflicts(t *testing.T) {
	older := tlsPolicyFor("older", 0, "secure", "", "ca")
	newer := tlsPolicyFor("newer", 5, "secure", "", "ca")
	out := Compile(tlsBackendInput(t, newer, older))
	if sni := out.Backends[0].Tls.GetSni(); sni != "older.example.com" {
		t.Errorf("SNI %q, want the older policy's", sni)
	}
	if st := policyStatus(out, "newer"); st[0].Status || st[0].Reason != gwv1.PolicyReasonConflicted {
		t.Errorf("newer: %+v", st)
	}
	if st := policyStatus(out, "older"); !st[0].Status {
		t.Errorf("older: %+v", st)
	}

	// A policy naming the port wins over one for the whole Service, and
	// both stay accepted.
	port := tlsPolicyFor("port", 9, "secure", "https", "ca")
	out = Compile(tlsBackendInput(t, older, port))
	if sni := out.Backends[0].Tls.GetSni(); sni != "port.example.com" {
		t.Errorf("SNI %q, want the port policy's", sni)
	}
	for _, name := range []string{"older", "port"} {
		if st := policyStatus(out, name); !st[0].Status {
			t.Errorf("%s: %+v", name, st)
		}
	}
}

func TestBackendTLSPolicyInvalidCARefsFailRequests(t *testing.T) {
	cases := []struct {
		configMap, kind string
		resolved        gwv1.PolicyConditionReason
	}{
		{"missing", "ConfigMap", gwv1.BackendTLSPolicyReasonInvalidCACertificateRef},
		{"empty", "ConfigMap", gwv1.BackendTLSPolicyReasonInvalidCACertificateRef},
		{"junk", "ConfigMap", gwv1.BackendTLSPolicyReasonInvalidCACertificateRef},
		{"ca", "Secret", gwv1.BackendTLSPolicyReasonInvalidKind},
	}
	for _, c := range cases {
		p := tlsPolicyFor("api", 0, "secure", "", c.configMap)
		p.Spec.Validation.CACertificateRefs[0].Kind = gwv1.Kind(c.kind)
		out := Compile(tlsBackendInput(t, p))
		st := policyStatus(out, "api")
		if len(st) != 2 || st[0].Status || st[0].Reason != gwv1.BackendTLSPolicyReasonNoValidCACertificate ||
			st[1].Status || st[1].Reason != c.resolved {
			t.Errorf("%s %s: status %+v", c.kind, c.configMap, st)
		}
		tls := out.Backends[0].Tls
		if tls == nil || len(tls.CaBundlePem) != 0 || tls.SystemRoots {
			t.Errorf("%s %s: backend tls %v, want one that cannot verify", c.kind, c.configMap, tls)
		}
	}

	// One valid and one invalid reference: accepted, but connections fail.
	p := tlsPolicyFor("api", 0, "secure", "", "ca")
	p.Spec.Validation.CACertificateRefs = append(p.Spec.Validation.CACertificateRefs, gwv1.LocalObjectReference{Kind: "ConfigMap", Name: "missing"})
	out := Compile(tlsBackendInput(t, p))
	if st := policyStatus(out, "api"); !st[0].Status || st[1].Status {
		t.Errorf("mixed: %+v", st)
	}
	if len(out.Backends[0].Tls.CaBundlePem) != 0 {
		t.Error("mixed: connections must fail")
	}
}

func TestBackendTLSPolicyWithSystemRoots(t *testing.T) {
	p := tlsPolicyFor("api", 0, "secure", "", "ca")
	p.Spec.Validation.CACertificateRefs = nil
	p.Spec.Validation.WellKnownCACertificates = ptr(gwv1.WellKnownCACertificatesSystem)
	out := Compile(tlsBackendInput(t, p))
	if tls := out.Backends[0].Tls; !tls.SystemRoots || len(tls.CaBundlePem) != 0 {
		t.Errorf("tls %v", tls)
	}
	if st := policyStatus(out, "api"); !st[0].Status || !st[1].Status {
		t.Errorf("status %+v", st)
	}
}
