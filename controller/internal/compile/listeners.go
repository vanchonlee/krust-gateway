// Package compile translates Gateway API objects into gw.v1alpha1 resources.
//
// It never calls the API server: callers pass objects they already read. The
// output is deterministic: the same input gives the same resources in the
// same order, so every controller replica produces the same xDS versions.
package compile

import (
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"maps"
	"slices"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

// ListenerResult is the outcome of compiling one Gateway's listeners.
type ListenerResult struct {
	// Listeners has one entry per served port, sorted by port.
	Listeners []*gwv1alpha1.Listener
	// Statuses has one entry per Gateway listener, in spec order.
	Statuses []ListenerStatus
	// Certs has the certificates the served listeners use, sorted by name.
	Certs []*gwv1alpha1.Cert
}

// ListenerStatus is what the controller reports for one Gateway listener.
type ListenerStatus struct {
	Name gwv1.SectionName
	// Attachable is true when the listener is accepted and not in
	// conflict: routes attach to it and count in AttachedRoutes, even if
	// it cannot be served because a reference does not resolve.
	Attachable bool
	// Served is false when the listener is left out of the output.
	Served bool
	// Problems lists every condition that is not OK.
	Problems []Problem
	// AttachedRoutes counts the routes attached to the listener. Set by
	// Compile.
	AttachedRoutes int32
}

// Problem is one listener condition that is not OK.
type Problem struct {
	Condition gwv1.ListenerConditionType
	Reason    gwv1.ListenerConditionReason
	Message   string
}

// supported lists the protocols the proxy serves.
var supported = map[gwv1.ProtocolType]gwv1alpha1.Protocol{
	gwv1.HTTPProtocolType:  gwv1alpha1.Protocol_PROTOCOL_HTTP,
	gwv1.HTTPSProtocolType: gwv1alpha1.Protocol_PROTOCOL_HTTPS,
	gwv1.TLSProtocolType:   gwv1alpha1.Protocol_PROTOCOL_TLS,
	gwv1.TCPProtocolType:   gwv1alpha1.Protocol_PROTOCOL_TCP,
	gwv1.UDPProtocolType:   gwv1alpha1.Protocol_PROTOCOL_UDP,
}

// terminates reports whether the proxy terminates TLS for a listener:
// HTTPS, and TLS listeners in mode Terminate, the default.
func terminates(l *gwv1.Listener) bool {
	switch l.Protocol {
	case gwv1.HTTPSProtocolType:
		return true
	case gwv1.TLSProtocolType:
		return l.TLS == nil || l.TLS.Mode == nil || *l.TLS.Mode == gwv1.TLSModeTerminate
	}
	return false
}

type candidate struct {
	index    int
	port     uint32
	protocol gwv1alpha1.Protocol
	hostname string
	// terminates is set when the listener needs certificates to be served.
	terminates bool
	certs      []string
}

// Listeners compiles a Gateway's listeners. Listeners that share a port are
// merged; when they conflict on protocol or hostname, every conflicting
// listener is left out, as Gateway API requires for a partial accept. TLS
// listeners in modes Terminate and Passthrough may share a port: the proxy
// chooses per SNI.
//
// Certificate references to other namespaces need a ReferenceGrant, and must
// name a Secret holding a valid PEM certificate and key.
func Listeners(gw *gwv1.Gateway, grants Grants, secrets map[types.NamespacedName]*corev1.Secret) ListenerResult {
	statuses := make([]ListenerStatus, len(gw.Spec.Listeners))
	certs := map[string]*gwv1alpha1.Cert{}
	var cands []candidate

	for i, l := range gw.Spec.Listeners {
		st := &statuses[i]
		st.Name = l.Name
		proto, ok := supported[l.Protocol]
		if !ok {
			st.Problems = append(st.Problems, Problem{
				Condition: gwv1.ListenerConditionAccepted,
				Reason:    gwv1.ListenerReasonUnsupportedProtocol,
				Message:   fmt.Sprintf("protocol %s is not supported yet", l.Protocol),
			})
			continue
		}
		c := candidate{index: i, port: uint32(l.Port), protocol: proto}
		if l.Hostname != nil {
			c.hostname = string(*l.Hostname)
		}
		if terminates(&l) {
			c.terminates = true
			var found []*gwv1alpha1.Cert
			found, st.Problems = listenerCerts(gw.Namespace, l.TLS, grants, secrets, st.Problems)
			if slices.ContainsFunc(st.Problems, func(p Problem) bool { return p.Condition == gwv1.ListenerConditionAccepted }) {
				continue
			}
			for _, cert := range found {
				certs[cert.Name] = cert
				c.certs = append(c.certs, cert.Name)
			}
		}
		cands = append(cands, c)
	}

	conflicts(cands, statuses)

	byPort := map[uint32]*gwv1alpha1.Listener{}
	for _, c := range cands {
		st := &statuses[c.index]
		if slices.ContainsFunc(st.Problems, func(p Problem) bool { return p.Condition == gwv1.ListenerConditionConflicted }) {
			continue
		}
		st.Attachable = true
		if c.terminates && len(c.certs) == 0 {
			continue
		}
		st.Served = true
		out, ok := byPort[c.port]
		if !ok {
			out = &gwv1alpha1.Listener{
				Name:     strconv.FormatUint(uint64(c.port), 10),
				Port:     c.port,
				Protocol: c.protocol,
			}
			byPort[c.port] = out
		}
		out.CertNames = append(out.CertNames, c.certs...)
	}

	res := ListenerResult{Statuses: statuses}
	used := map[string]bool{}
	for _, l := range byPort {
		slices.Sort(l.CertNames)
		l.CertNames = slices.Compact(l.CertNames)
		res.Listeners = append(res.Listeners, l)
		for _, n := range l.CertNames {
			used[n] = true
		}
	}
	for _, n := range slices.Sorted(maps.Keys(used)) {
		res.Certs = append(res.Certs, certs[n])
	}
	slices.SortFunc(res.Listeners, func(a, b *gwv1alpha1.Listener) int { return cmp.Compare(a.Port, b.Port) })
	return res
}

// listenerCerts returns the certificates a terminating listener may serve,
// named "<namespace>/<secret>", and adds a problem for every reference that
// does not resolve to a usable certificate.
func listenerCerts(gatewayNS string, cfg *gwv1.ListenerTLSConfig, grants Grants,
	secrets map[types.NamespacedName]*corev1.Secret, problems []Problem) ([]*gwv1alpha1.Cert, []Problem) {
	if cfg != nil && cfg.Mode != nil && *cfg.Mode != gwv1.TLSModeTerminate {
		return nil, append(problems, Problem{
			Condition: gwv1.ListenerConditionAccepted,
			Reason:    gwv1.ListenerReasonUnsupportedProtocol,
			Message:   fmt.Sprintf("HTTPS listener with TLS mode %s", *cfg.Mode),
		})
	}
	if cfg == nil || len(cfg.CertificateRefs) == 0 {
		return nil, append(problems, Problem{
			Condition: gwv1.ListenerConditionResolvedRefs,
			Reason:    gwv1.ListenerReasonInvalidCertificateRef,
			Message:   "listener terminates TLS but has no certificateRefs",
		})
	}
	invalid := func(reason gwv1.ListenerConditionReason, format string, args ...any) {
		problems = append(problems, Problem{
			Condition: gwv1.ListenerConditionResolvedRefs,
			Reason:    reason,
			Message:   fmt.Sprintf(format, args...),
		})
	}
	var out []*gwv1alpha1.Cert
	for _, ref := range cfg.CertificateRefs {
		if (ref.Group != nil && *ref.Group != "") || (ref.Kind != nil && *ref.Kind != "Secret") {
			invalid(gwv1.ListenerReasonInvalidCertificateRef, "certificateRef %s is not a core Secret", ref.Name)
			continue
		}
		ns := gatewayNS
		if ref.Namespace != nil {
			ns = string(*ref.Namespace)
		}
		if !grants.Allowed(gatewayKind, gatewayNS, secretKind, ns, string(ref.Name)) {
			invalid(gwv1.ListenerReasonRefNotPermitted, "certificateRef %s/%s: no ReferenceGrant allows it", ns, ref.Name)
			continue
		}
		secret := secrets[types.NamespacedName{Namespace: ns, Name: string(ref.Name)}]
		if secret == nil {
			invalid(gwv1.ListenerReasonInvalidCertificateRef, "Secret %s/%s not found", ns, ref.Name)
			continue
		}
		cert, err := certFromSecret(secret)
		if err != nil {
			invalid(gwv1.ListenerReasonInvalidCertificateRef, "Secret %s/%s: %v", ns, ref.Name, err)
			continue
		}
		out = append(out, cert)
	}
	return out, problems
}

// certFromSecret reads a TLS Secret and checks that its certificate and key
// parse and match.
func certFromSecret(s *corev1.Secret) (*gwv1alpha1.Cert, error) {
	chain, key := s.Data[corev1.TLSCertKey], s.Data[corev1.TLSPrivateKeyKey]
	if len(chain) == 0 || len(key) == 0 {
		return nil, fmt.Errorf("needs %s and %s", corev1.TLSCertKey, corev1.TLSPrivateKeyKey)
	}
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	names := slices.Clone(leaf.DNSNames)
	slices.Sort(names)
	return &gwv1alpha1.Cert{
		Name:          s.Namespace + "/" + s.Name,
		CertChainPem:  chain,
		PrivateKeyPem: key,
		DnsNames:      slices.Compact(names),
	}, nil
}

// conflicts marks listeners that share a port with a different protocol, or
// share a port and hostname with another listener.
func conflicts(cands []candidate, statuses []ListenerStatus) {
	byPort := map[uint32][]candidate{}
	for _, c := range cands {
		byPort[c.port] = append(byPort[c.port], c)
	}
	mark := func(c candidate, reason gwv1.ListenerConditionReason, msg string) {
		statuses[c.index].Problems = append(statuses[c.index].Problems, Problem{
			Condition: gwv1.ListenerConditionConflicted,
			Reason:    reason,
			Message:   msg,
		})
	}
	for port, group := range byPort {
		protocols := map[gwv1alpha1.Protocol]bool{}
		for _, c := range group {
			protocols[c.protocol] = true
		}
		if len(protocols) > 1 {
			for _, c := range group {
				mark(c, gwv1.ListenerReasonProtocolConflict, fmt.Sprintf("port %d is used with more than one protocol", port))
			}
			continue
		}
		hosts := map[string]int{}
		for _, c := range group {
			hosts[c.hostname]++
		}
		for _, c := range group {
			if hosts[c.hostname] > 1 {
				mark(c, gwv1.ListenerReasonHostnameConflict, fmt.Sprintf("hostname %q is used twice on port %d", c.hostname, port))
			}
		}
	}
}
