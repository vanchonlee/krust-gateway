package compile

import (
	"cmp"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

// PolicyCondition is one condition of a policy, for one ancestor Gateway.
type PolicyCondition struct {
	Type    gwv1.PolicyConditionType
	Status  bool
	Reason  gwv1.PolicyConditionReason
	Message string
}

// caKey is the ConfigMap key holding the CA bundle.
const caKey = "ca.crt"

// tlsPolicy is one BackendTLSPolicy, validated.
type tlsPolicy struct {
	key types.NamespacedName
	// tls is what backends it applies to get. Without a usable CA it has
	// neither a bundle nor system roots, and the proxy answers 500.
	tls        *gwv1alpha1.BackendTls
	accepted   PolicyCondition
	resolved   PolicyCondition
	conflicted bool
}

func (p *tlsPolicy) conditions() []PolicyCondition {
	accepted := p.accepted
	if p.conflicted && accepted.Status {
		accepted = PolicyCondition{Type: gwv1.PolicyConditionAccepted, Reason: gwv1.PolicyReasonConflicted,
			Message: "an older BackendTLSPolicy targets the same Service port"}
	}
	return []PolicyCondition{accepted, p.resolved}
}

// tlsTarget is a Service port a policy targets; an empty section means
// every port of the Service.
type tlsTarget struct {
	service types.NamespacedName
	section string
}

// backendTLS indexes BackendTLSPolicies by target. For each target the
// oldest policy wins (then namespace/name); the others are Conflicted. A
// policy naming a port takes precedence over one for the whole Service.
type backendTLS struct {
	winners map[tlsTarget]*tlsPolicy
	all     map[tlsTarget][]*tlsPolicy
}

func newBackendTLS(policies []*gwv1.BackendTLSPolicy, configMaps map[types.NamespacedName]*corev1.ConfigMap) *backendTLS {
	sorted := slices.Clone(policies)
	slices.SortFunc(sorted, func(a, b *gwv1.BackendTLSPolicy) int {
		if c := a.CreationTimestamp.Compare(b.CreationTimestamp.Time); c != 0 {
			return c
		}
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	idx := &backendTLS{winners: map[tlsTarget]*tlsPolicy{}, all: map[tlsTarget][]*tlsPolicy{}}
	for _, p := range sorted {
		tp := validatePolicy(p, configMaps)
		for _, ref := range p.Spec.TargetRefs {
			if ref.Group != "" || ref.Kind != "Service" {
				continue
			}
			t := tlsTarget{service: types.NamespacedName{Namespace: p.Namespace, Name: string(ref.Name)}}
			if ref.SectionName != nil {
				t.section = string(*ref.SectionName)
			}
			idx.all[t] = append(idx.all[t], tp)
			if _, taken := idx.winners[t]; taken {
				tp.conflicted = true
				continue
			}
			idx.winners[t] = tp
		}
	}
	return idx
}

// forPort returns the policy for one Service port, if any.
func (b *backendTLS) forPort(svc types.NamespacedName, port string) *tlsPolicy {
	if p := b.winners[tlsTarget{svc, port}]; p != nil && port != "" {
		return p
	}
	return b.winners[tlsTarget{service: svc}]
}

// targeting lists every policy, winning or not, that targets a Service
// port, for status.
func (b *backendTLS) targeting(svc types.NamespacedName, port string) []*tlsPolicy {
	out := slices.Clone(b.all[tlsTarget{service: svc}])
	if port != "" {
		out = append(out, b.all[tlsTarget{svc, port}]...)
	}
	return out
}

// validatePolicy resolves a policy's CA references.
//
// Gateway API: ConfigMaps (key ca.crt) in the policy's namespace; any other
// kind is InvalidKind; a missing or malformed ConfigMap is
// InvalidCACertificateRef. Any invalid reference makes connections fail
// (5xx); when none is valid the policy is also not Accepted.
func validatePolicy(p *gwv1.BackendTLSPolicy, configMaps map[types.NamespacedName]*corev1.ConfigMap) *tlsPolicy {
	tp := &tlsPolicy{key: types.NamespacedName{Namespace: p.Namespace, Name: p.Name}}
	v := p.Spec.Validation
	out := &gwv1alpha1.BackendTls{Sni: string(v.Hostname)}
	for _, san := range v.SubjectAltNames {
		switch san.Type {
		case gwv1.HostnameSubjectAltNameType:
			out.SubjectAltNames = append(out.SubjectAltNames, &gwv1alpha1.SubjectAltName{Kind: &gwv1alpha1.SubjectAltName_Hostname{Hostname: string(san.Hostname)}})
		case gwv1.URISubjectAltNameType:
			out.SubjectAltNames = append(out.SubjectAltNames, &gwv1alpha1.SubjectAltName{Kind: &gwv1alpha1.SubjectAltName_Uri{Uri: string(san.URI)}})
		}
	}

	var bundle []byte
	var invalidKind, invalidRef []string
	for _, ref := range v.CACertificateRefs {
		if ref.Group != "" || ref.Kind != "ConfigMap" {
			invalidKind = append(invalidKind, fmt.Sprintf("%s %s is not a ConfigMap", ref.Kind, ref.Name))
			continue
		}
		cm := configMaps[types.NamespacedName{Namespace: p.Namespace, Name: string(ref.Name)}]
		if cm == nil {
			invalidRef = append(invalidRef, fmt.Sprintf("ConfigMap %s not found", ref.Name))
			continue
		}
		pemData := []byte(cm.Data[caKey])
		if err := checkCABundle(pemData); err != nil {
			invalidRef = append(invalidRef, fmt.Sprintf("ConfigMap %s: %v", ref.Name, err))
			continue
		}
		bundle = append(bundle, pemData...)
		if len(pemData) > 0 && pemData[len(pemData)-1] != '\n' {
			bundle = append(bundle, '\n')
		}
	}
	system := false
	if wk := v.WellKnownCACertificates; wk != nil {
		if *wk == gwv1.WellKnownCACertificatesSystem {
			system = true
		} else {
			invalidRef = append(invalidRef, fmt.Sprintf("wellKnownCACertificates %q is not supported", *wk))
		}
	}

	tp.resolved = PolicyCondition{Type: gwv1.BackendTLSPolicyConditionResolvedRefs, Status: true, Reason: gwv1.BackendTLSPolicyReasonResolvedRefs}
	switch {
	case len(invalidKind) > 0:
		tp.resolved = PolicyCondition{Type: gwv1.BackendTLSPolicyConditionResolvedRefs, Reason: gwv1.BackendTLSPolicyReasonInvalidKind,
			Message: strings.Join(append(invalidKind, invalidRef...), "; ")}
	case len(invalidRef) > 0:
		tp.resolved = PolicyCondition{Type: gwv1.BackendTLSPolicyConditionResolvedRefs, Reason: gwv1.BackendTLSPolicyReasonInvalidCACertificateRef,
			Message: strings.Join(invalidRef, "; ")}
	}
	tp.accepted = PolicyCondition{Type: gwv1.PolicyConditionAccepted, Status: true, Reason: gwv1.PolicyReasonAccepted}
	if len(bundle) == 0 && !system {
		tp.accepted = PolicyCondition{Type: gwv1.PolicyConditionAccepted, Reason: gwv1.BackendTLSPolicyReasonNoValidCACertificate,
			Message: "no usable CA certificate"}
	}
	// Any invalid reference fails connections, valid ones included.
	if len(invalidKind) == 0 && len(invalidRef) == 0 {
		out.CaBundlePem = bundle
		out.SystemRoots = system
	}
	tp.tls = out
	return tp
}

// checkCABundle requires at least one PEM certificate and nothing else.
func checkCABundle(data []byte) error {
	if len(data) == 0 {
		return fmt.Errorf("no %s key", caKey)
	}
	n := 0
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			if len(strings.TrimSpace(string(rest))) > 0 {
				return fmt.Errorf("%s has data that is not PEM", caKey)
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("%s has a %s block", caKey, block.Type)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("%s: %v", caKey, err)
		}
		n++
	}
	if n == 0 {
		return fmt.Errorf("%s has no certificate", caKey)
	}
	return nil
}
