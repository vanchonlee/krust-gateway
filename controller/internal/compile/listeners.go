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

// ListenerResult is the outcome of compiling the listeners of one Gateway and
// of the ListenerSets merged into it.
type ListenerResult struct {
	// Listeners has one entry per served port, sorted by port.
	Listeners []*gwv1alpha1.Listener
	// Statuses has one entry per Gateway listener, in spec order.
	Statuses []ListenerStatus
	// ListenerSets has one entry per ListenerSet passed to Listeners, in the
	// same order.
	ListenerSets []ListenerSetStatus
	// Certs has the certificates the served listeners use, sorted by name.
	Certs []*gwv1alpha1.Cert
	// InsecureFrontend is true when some port accepts clients without a
	// valid certificate (frontend validation mode AllowInsecureFallback).
	InsecureFrontend bool

	// merged is every listener of the Gateway and of the merged
	// ListenerSets, in precedence order.
	merged []*listenerInfo
}

// ListenerStatus is what the controller reports for one listener of a
// Gateway or ListenerSet.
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

// ListenerSetStatus is what the controller reports for one ListenerSet whose
// parentRef names the Gateway.
type ListenerSetStatus struct {
	// Rejected is why the ListenerSet's listeners are not merged into the
	// Gateway (NotAllowed or ParentNotAccepted), empty when they are.
	Rejected gwv1.ListenerSetConditionReason
	// Listeners has one entry per ListenerSet listener, in spec order, when
	// the ListenerSet is merged.
	Listeners []ListenerStatus
}

// Accepted reports whether the ListenerSet is merged and serves at least
// one listener, which makes it count as attached to the Gateway.
func (s ListenerSetStatus) Accepted() bool {
	return s.Rejected == "" && slices.ContainsFunc(s.Listeners, func(l ListenerStatus) bool { return l.Served })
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
	st       *ListenerStatus
	port     uint32
	protocol gwv1alpha1.Protocol
	hostname string
	// terminates is set when the listener needs certificates to be served.
	terminates bool
	certs      []string
	// validation is the client certificate validation of an HTTPS listener.
	validation *gwv1alpha1.ClientValidation
}

// Listeners compiles the listeners of a Gateway and of the ListenerSets
// merged into it, given in precedence order (see attachedListenerSets).
// Listeners that share a port are merged into one Listener.
//
// Listeners conflict when they share a port with a different protocol, or a
// port and hostname. Within the Gateway, or within one ListenerSet, every
// conflicting listener is left out, as Gateway API requires for a partial
// accept. A listener that conflicts with one of a parent of higher
// precedence is left out alone: the Gateway's listeners come first, then
// each ListenerSet's in order. When no Gateway listener can be served, the
// Gateway is not accepted and no ListenerSet is merged.
//
// Certificate references to another namespace than the listener's own need
// a ReferenceGrant from its parent's kind, and must name a Secret holding a
// valid PEM certificate and key.
//
// Listeners reads no ConfigMap, so a Gateway with client certificate
// validation gets its HTTPS listeners refused; Compile passes them.
func Listeners(gw *gwv1.Gateway, sets []*gwv1.ListenerSet, grants Grants,
	secrets map[types.NamespacedName]*corev1.Secret) ListenerResult {
	return listeners(gw, sets, grants, secrets, nil)
}

// listeners is Listeners with the ConfigMaps holding client CA bundles
// (Gateway spec.tls.frontend), which apply to HTTPS listeners by port.
func listeners(gw *gwv1.Gateway, sets []*gwv1.ListenerSet, grants Grants,
	secrets map[types.NamespacedName]*corev1.Secret, configMaps map[types.NamespacedName]*corev1.ConfigMap) ListenerResult {
	m := &merger{grants: grants, secrets: secrets, certs: map[string]*gwv1alpha1.Cert{},
		frontend: newFrontendTLS(gw, grants, configMaps)}
	res := ListenerResult{
		Statuses:     make([]ListenerStatus, len(gw.Spec.Listeners)),
		ListenerSets: make([]ListenerSetStatus, len(sets)),
	}
	m.add(parentKey{gatewayKind, types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}}, gw.Spec.Listeners, res.Statuses)
	gatewayAccepted := slices.ContainsFunc(res.Statuses, func(s ListenerStatus) bool { return s.Served })
	for i, ls := range sets {
		st := &res.ListenerSets[i]
		if !gatewayAccepted {
			st.Rejected = gwv1.ListenerSetReasonParentNotAccepted
			continue
		}
		specs := make([]gwv1.Listener, len(ls.Spec.Listeners))
		for j, e := range ls.Spec.Listeners {
			specs[j] = gwv1.Listener(e)
		}
		st.Listeners = make([]ListenerStatus, len(specs))
		m.add(parentKey{listenerSetKind, types.NamespacedName{Namespace: ls.Namespace, Name: ls.Name}}, specs, st.Listeners)
	}
	res.merged = m.merged
	res.InsecureFrontend = m.frontend.insecure()

	byPort := map[uint32]*gwv1alpha1.Listener{}
	for _, c := range m.accepted {
		if !c.st.Served {
			continue
		}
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
		// The same for every HTTPS listener on the port.
		out.ClientValidation = c.validation
		if c.protocol == gwv1alpha1.Protocol_PROTOCOL_HTTPS {
			out.Hostnames = append(out.Hostnames, cmp.Or(c.hostname, "*"))
		}
	}
	used := map[string]bool{}
	for _, l := range byPort {
		slices.Sort(l.CertNames)
		l.CertNames = slices.Compact(l.CertNames)
		slices.Sort(l.Hostnames)
		l.Hostnames = slices.Compact(l.Hostnames)
		res.Listeners = append(res.Listeners, l)
		for _, n := range l.CertNames {
			used[n] = true
		}
	}
	for _, n := range slices.Sorted(maps.Keys(used)) {
		res.Certs = append(res.Certs, m.certs[n])
	}
	slices.SortFunc(res.Listeners, func(a, b *gwv1alpha1.Listener) int { return cmp.Compare(a.Port, b.Port) })
	return res
}

// merger merges the listeners of a Gateway and its ListenerSets, one parent
// at a time in precedence order.
type merger struct {
	grants  Grants
	secrets map[types.NamespacedName]*corev1.Secret
	certs   map[string]*gwv1alpha1.Cert
	// frontend is the Gateway's client certificate validation.
	frontend *frontendTLS
	merged   []*listenerInfo
	// accepted holds the listeners merged so far that are not in conflict.
	accepted []candidate
}

// add merges one parent's listeners; statuses is parallel to specs.
func (m *merger) add(parent parentKey, specs []gwv1.Listener, statuses []ListenerStatus) {
	var cands []candidate
	for i := range specs {
		l, st := &specs[i], &statuses[i]
		st.Name = l.Name
		info := &listenerInfo{index: len(m.merged), parent: parent, spec: l, status: st, port: uint32(l.Port), hostname: "*"}
		if l.Hostname != nil && *l.Hostname != "" {
			info.hostname = string(*l.Hostname)
		}
		m.merged = append(m.merged, info)
		// Checked first: taking the port of a listener of higher
		// precedence is a conflict whatever the protocol, even one not
		// supported.
		if p := m.preceded(l); p != nil {
			st.Problems = append(st.Problems, *p)
			continue
		}
		if c, ok := m.candidate(parent, l, st); ok {
			cands = append(cands, c)
		}
	}

	conflicts(cands)

	for _, c := range cands {
		if slices.ContainsFunc(c.st.Problems, func(p Problem) bool { return p.Condition == gwv1.ListenerConditionConflicted }) {
			continue
		}
		c.st.Attachable = true
		c.st.Served = !c.terminates || len(c.certs) > 0
		m.accepted = append(m.accepted, c)
	}
}

// preceded returns the conflict a listener has with one merged from a parent
// of higher precedence, or nil.
func (m *merger) preceded(l *gwv1.Listener) *Problem {
	host := ""
	if l.Hostname != nil {
		host = string(*l.Hostname)
	}
	for _, a := range m.accepted {
		switch {
		case a.port != uint32(l.Port):
		case a.protocol != supported[l.Protocol]:
			return &Problem{
				Condition: gwv1.ListenerConditionConflicted,
				Reason:    gwv1.ListenerReasonProtocolConflict,
				Message:   fmt.Sprintf("port %d is used with another protocol by a listener that takes precedence", l.Port),
			}
		case a.hostname == host:
			return &Problem{
				Condition: gwv1.ListenerConditionConflicted,
				Reason:    gwv1.ListenerReasonHostnameConflict,
				Message:   fmt.Sprintf("hostname %q on port %d is used by a listener that takes precedence", host, l.Port),
			}
		}
	}
	return nil
}

// candidate checks a listener's protocol, TLS mode and certificates, and
// returns false when the listener is not accepted.
func (m *merger) candidate(parent parentKey, l *gwv1.Listener, st *ListenerStatus) (candidate, bool) {
	proto, ok := supported[l.Protocol]
	if !ok {
		st.Problems = append(st.Problems, Problem{
			Condition: gwv1.ListenerConditionAccepted,
			Reason:    gwv1.ListenerReasonUnsupportedProtocol,
			Message:   fmt.Sprintf("protocol %s is not supported yet", l.Protocol),
		})
		return candidate{}, false
	}
	c := candidate{st: st, port: uint32(l.Port), protocol: proto}
	if l.Hostname != nil {
		c.hostname = string(*l.Hostname)
	}
	if terminates(l) {
		c.terminates = true
		var found []*gwv1alpha1.Cert
		found, st.Problems = listenerCerts(parent, l.TLS, m.grants, m.secrets, st.Problems)
		if slices.ContainsFunc(st.Problems, func(p Problem) bool { return p.Condition == gwv1.ListenerConditionAccepted }) {
			return candidate{}, false
		}
		for _, cert := range found {
			m.certs[cert.Name] = cert
			c.certs = append(c.certs, cert.Name)
		}
	}
	if proto == gwv1alpha1.Protocol_PROTOCOL_HTTPS {
		if v := m.frontend.forPort(l.Port); v != nil {
			st.Problems = append(st.Problems, v.problems...)
			if v.validation == nil {
				return candidate{}, false
			}
			c.validation = v.validation
		}
	}
	return c, true
}

// listenerCerts returns the certificates a terminating listener may serve,
// named "<namespace>/<secret>", and adds a problem for every reference that does
// not resolve to a usable certificate. parent is the Gateway or ListenerSet
// defining the listener.
func listenerCerts(parent parentKey, cfg *gwv1.ListenerTLSConfig, grants Grants,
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
		ns := parent.key.Namespace
		if ref.Namespace != nil {
			ns = string(*ref.Namespace)
		}
		if !grants.Allowed(parent.kind, parent.key.Namespace, secretKind, ns, string(ref.Name)) {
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

// conflicts marks the listeners of one parent that share a port with a
// different protocol, or share a port and hostname with another listener.
func conflicts(cands []candidate) {
	byPort := map[uint32][]candidate{}
	for _, c := range cands {
		byPort[c.port] = append(byPort[c.port], c)
	}
	mark := func(c candidate, reason gwv1.ListenerConditionReason, msg string) {
		c.st.Problems = append(c.st.Problems, Problem{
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
