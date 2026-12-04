package compile

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func withBackendClientCert(in Input, ref gwv1.SecretObjectReference) Input {
	in.Gateway.Spec.TLS = &gwv1.GatewayTLSConfig{Backend: &gwv1.GatewayBackendTLS{ClientCertificateRef: &ref}}
	in.Secrets = testSecrets
	return in
}

func TestBackendClientCertificateGoesToTLSBackends(t *testing.T) {
	in := withBackendClientCert(tlsBackendInput(t, tlsPolicyFor("api", 0, "secure", "", "ca")), secret("a"))
	out := Compile(in)
	if out.BackendClientCert != nil {
		t.Fatalf("problem %+v", out.BackendClientCert)
	}
	if b := out.Backends[0]; b.Tls == nil || b.Tls.ClientCertName != "web/a" {
		t.Fatalf("backend tls %v", b.Tls)
	}
	if len(out.Certs) != 1 || out.Certs[0].Name != "web/a" {
		t.Errorf("certs %v", out.Certs)
	}

	// Without a policy the backend is plaintext: no certificate to present.
	out = Compile(withBackendClientCert(tlsBackendInput(t), secret("a")))
	if out.Backends[0].Tls != nil || out.BackendClientCert != nil {
		t.Errorf("plaintext backend: %v, %+v", out.Backends[0].Tls, out.BackendClientCert)
	}
}

func TestBackendClientCertificateInvalidRefs(t *testing.T) {
	ns := gwv1.Namespace("other")
	cases := map[string]struct {
		ref    gwv1.SecretObjectReference
		grants []*gwv1.ReferenceGrant
		want   gwv1.GatewayConditionReason
	}{
		"missing":        {ref: secret("nope"), want: gwv1.GatewayReasonInvalidClientCertificateRef},
		"wrong group":    {ref: gwv1.SecretObjectReference{Group: ptr(gwv1.Group("example.com")), Name: "a"}, want: gwv1.GatewayReasonInvalidClientCertificateRef},
		"wrong kind":     {ref: gwv1.SecretObjectReference{Kind: ptr(gwv1.Kind("ConfigMap")), Name: "a"}, want: gwv1.GatewayReasonInvalidClientCertificateRef},
		"no grant":       {ref: gwv1.SecretObjectReference{Namespace: &ns, Name: "shared"}, want: gwv1.GatewayReasonRefNotPermitted},
		"granted":        {ref: gwv1.SecretObjectReference{Namespace: &ns, Name: "shared"}, grants: grantSecretsFromGateway("other")},
		"same namespace": {ref: secret("a")},
	}
	for name, tc := range cases {
		in := withBackendClientCert(tlsBackendInput(t, tlsPolicyFor("api", 0, "secure", "", "ca")), tc.ref)
		in.ReferenceGrants = tc.grants
		out := Compile(in)
		switch {
		case tc.want == "" && out.BackendClientCert != nil:
			t.Errorf("%s: unexpected problem %+v", name, out.BackendClientCert)
		case tc.want != "" && (out.BackendClientCert == nil || out.BackendClientCert.Reason != tc.want):
			t.Errorf("%s: want %s, got %+v", name, tc.want, out.BackendClientCert)
		case tc.want != "" && out.Backends[0].Tls.ClientCertName != "":
			t.Errorf("%s: invalid certificate used", name)
		}
	}
}

func grantSecretsFromGateway(ns string) []*gwv1.ReferenceGrant {
	return []*gwv1.ReferenceGrant{{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "g"},
		Spec: gwv1.ReferenceGrantSpec{
			From: []gwv1.ReferenceGrantFrom{{Group: gwv1.GroupName, Kind: "Gateway", Namespace: "web"}},
			To:   []gwv1.ReferenceGrantTo{{Group: "", Kind: "Secret"}},
		},
	}}
}
