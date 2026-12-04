package compile

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

// GatewayProblem is why a Gateway condition is False.
type GatewayProblem struct {
	Reason  gwv1.GatewayConditionReason
	Message string
}

// backendClientCert resolves the Gateway's backend client certificate
// (spec.tls.backend.clientCertificateRef), presented to backends reached
// over TLS. It returns nil and no problem when none is configured.
//
// Gateway API: a core Secret of type kubernetes.io/tls with tls.crt and
// tls.key. Anything else, or a Secret that is missing or does not parse, is
// InvalidClientCertificateRef; a Secret in another namespace needs a
// ReferenceGrant from the Gateway (RefNotPermitted). Either way the Gateway
// stays Accepted and backends are reached without a client certificate.
func backendClientCert(gw *gwv1.Gateway, grants Grants,
	secrets map[types.NamespacedName]*corev1.Secret) (*gwv1alpha1.Cert, *GatewayProblem) {
	if gw.Spec.TLS == nil || gw.Spec.TLS.Backend == nil || gw.Spec.TLS.Backend.ClientCertificateRef == nil {
		return nil, nil
	}
	ref := gw.Spec.TLS.Backend.ClientCertificateRef
	invalid := func(format string, args ...any) (*gwv1alpha1.Cert, *GatewayProblem) {
		return nil, &GatewayProblem{Reason: gwv1.GatewayReasonInvalidClientCertificateRef, Message: fmt.Sprintf(format, args...)}
	}
	if (ref.Group != nil && *ref.Group != "") || (ref.Kind != nil && *ref.Kind != "Secret") {
		return invalid("clientCertificateRef %s is not a core Secret", ref.Name)
	}
	ns := gw.Namespace
	if ref.Namespace != nil {
		ns = string(*ref.Namespace)
	}
	if !grants.Allowed(gatewayKind, gw.Namespace, secretKind, ns, string(ref.Name)) {
		return nil, &GatewayProblem{Reason: gwv1.GatewayReasonRefNotPermitted,
			Message: fmt.Sprintf("clientCertificateRef %s/%s: no ReferenceGrant allows it", ns, ref.Name)}
	}
	// Only kubernetes.io/tls Secrets are cached (see the controller's
	// SecretCache), so a Secret of another type reads as missing.
	secret := secrets[types.NamespacedName{Namespace: ns, Name: string(ref.Name)}]
	if secret == nil {
		return invalid("Secret %s/%s of type %s not found", ns, ref.Name, corev1.SecretTypeTLS)
	}
	cert, err := certFromSecret(secret)
	if err != nil {
		return invalid("Secret %s/%s: %v", ns, ref.Name, err)
	}
	return cert, nil
}
