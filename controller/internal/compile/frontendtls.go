package compile

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

var configMapKind = groupKind{"", "ConfigMap"}

// frontendTLS is a Gateway's client certificate validation
// (spec.tls.frontend), resolved once per port that uses it. It applies to
// every HTTPS listener on the port, the Gateway's and its ListenerSets'.
type frontendTLS struct {
	def    *frontendValidation
	byPort map[gwv1.PortNumber]*frontendValidation
}

// frontendValidation is one resolved validation config.
type frontendValidation struct {
	// validation is nil when no CA reference resolved: the listeners it
	// applies to are not accepted.
	validation *gwv1alpha1.ClientValidation
	// problems has a ResolvedRefs problem per invalid reference, plus the
	// Accepted problem when none is valid.
	problems []Problem
}

func newFrontendTLS(gw *gwv1.Gateway, grants Grants, configMaps map[types.NamespacedName]*corev1.ConfigMap) *frontendTLS {
	f := &frontendTLS{byPort: map[gwv1.PortNumber]*frontendValidation{}}
	if gw.Spec.TLS == nil || gw.Spec.TLS.Frontend == nil {
		return f
	}
	fe := gw.Spec.TLS.Frontend
	f.def = resolveFrontend(gw, fe.Default.Validation, grants, configMaps)
	for _, p := range fe.PerPort {
		f.byPort[p.Port] = resolveFrontend(gw, p.TLS.Validation, grants, configMaps)
	}
	return f
}

// forPort returns the validation for HTTPS listeners on a port, nil when
// clients are not asked for a certificate.
func (f *frontendTLS) forPort(port gwv1.PortNumber) *frontendValidation {
	if v, ok := f.byPort[port]; ok {
		return v
	}
	return f.def
}

// insecure reports whether any port accepts clients without a valid
// certificate, for the Gateway's InsecureFrontendValidationMode condition.
func (f *frontendTLS) insecure() bool {
	for _, v := range append([]*frontendValidation{f.def}, valuesOf(f.byPort)...) {
		if v != nil && v.validation != nil &&
			v.validation.Mode == gwv1alpha1.ClientValidationMode_CLIENT_VALIDATION_MODE_ALLOW_INSECURE_FALLBACK {
			return true
		}
	}
	return false
}

func valuesOf(m map[gwv1.PortNumber]*frontendValidation) []*frontendValidation {
	out := make([]*frontendValidation, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// resolveFrontend resolves the CA references of one validation config.
//
// Gateway API: core ConfigMaps with the bundle in "ca.crt"; any other kind
// is InvalidCACertificateKind; a missing ConfigMap, key or PEM certificate is
// InvalidCACertificateRef; another namespace needs a ReferenceGrant from the
// Gateway (RefNotPermitted). When no reference is valid the listeners are
// not accepted (NoValidCACertificate).
func resolveFrontend(gw *gwv1.Gateway, v *gwv1.FrontendTLSValidation, grants Grants,
	configMaps map[types.NamespacedName]*corev1.ConfigMap) *frontendValidation {
	if v == nil {
		return nil
	}
	out := &frontendValidation{}
	invalid := func(reason gwv1.ListenerConditionReason, format string, args ...any) {
		out.problems = append(out.problems, Problem{
			Condition: gwv1.ListenerConditionResolvedRefs,
			Reason:    reason,
			Message:   fmt.Sprintf(format, args...),
		})
	}
	var bundle []string
	for _, ref := range v.CACertificateRefs {
		if ref.Group != "" || ref.Kind != "ConfigMap" {
			invalid(gwv1.ListenerReasonInvalidCACertificateKind, "caCertificateRef %s %s is not a core ConfigMap", ref.Kind, ref.Name)
			continue
		}
		ns := gw.Namespace
		if ref.Namespace != nil {
			ns = string(*ref.Namespace)
		}
		if !grants.Allowed(gatewayKind, gw.Namespace, configMapKind, ns, string(ref.Name)) {
			invalid(gwv1.ListenerReasonRefNotPermitted, "caCertificateRef %s/%s: no ReferenceGrant allows it", ns, ref.Name)
			continue
		}
		cm := configMaps[types.NamespacedName{Namespace: ns, Name: string(ref.Name)}]
		if cm == nil {
			invalid(gwv1.ListenerReasonInvalidCACertificateRef, "ConfigMap %s/%s not found", ns, ref.Name)
			continue
		}
		pemData := cm.Data[caKey]
		if !hasCertificate(pemData) {
			invalid(gwv1.ListenerReasonInvalidCACertificateRef, "ConfigMap %s/%s: no PEM certificate in %s", ns, ref.Name, caKey)
			continue
		}
		bundle = append(bundle, strings.TrimSpace(pemData))
	}
	if len(bundle) == 0 {
		out.problems = append(out.problems, Problem{
			Condition: gwv1.ListenerConditionAccepted,
			Reason:    gwv1.ListenerReasonNoValidCACertificate,
			Message:   "no caCertificateRef of the client certificate validation is valid",
		})
		return out
	}
	mode := gwv1alpha1.ClientValidationMode_CLIENT_VALIDATION_MODE_ALLOW_VALID_ONLY
	if v.Mode == gwv1.AllowInsecureFallback {
		mode = gwv1alpha1.ClientValidationMode_CLIENT_VALIDATION_MODE_ALLOW_INSECURE_FALLBACK
	}
	out.validation = &gwv1alpha1.ClientValidation{CaBundlePem: []byte(strings.Join(bundle, "\n") + "\n"), Mode: mode}
	return out
}

// hasCertificate reports whether a PEM bundle holds at least one certificate
// and every certificate in it parses.
func hasCertificate(data string) bool {
	rest, found := []byte(data), false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return found
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		found = true
	}
}
