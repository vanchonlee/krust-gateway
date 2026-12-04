package compile

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

// Input is everything needed to compile one Gateway, already read from the
// API server. Routes that do not reference the Gateway may be included; they
// are ignored.
type Input struct {
	Gateway    *gwv1.Gateway
	HTTPRoutes []*gwv1.HTTPRoute
	GRPCRoutes []*gwv1.GRPCRoute
	TLSRoutes  []*gwv1.TLSRoute
	TCPRoutes  []*gwv1.TCPRoute
	UDPRoutes  []*gwv1.UDPRoute
	Services   map[types.NamespacedName]*corev1.Service
	// NamespaceLabels holds the labels of every namespace, for
	// allowedRoutes namespace selectors.
	NamespaceLabels map[string]map[string]string
	ReferenceGrants []*gwv1.ReferenceGrant
	// Secrets holds the Secrets listeners may reference as certificates.
	Secrets map[types.NamespacedName]*corev1.Secret
	// BackendTLSPolicies and the ConfigMaps holding their CA bundles.
	BackendTLSPolicies []*gwv1.BackendTLSPolicy
	ConfigMaps         map[types.NamespacedName]*corev1.ConfigMap
}

// Output is the compiled Gateway: resources for the proxies and status for
// the API server.
type Output struct {
	Listeners       []*gwv1alpha1.Listener
	HTTPRouteTables []*gwv1alpha1.HttpRouteTable
	TLSRouteTables  []*gwv1alpha1.TlsRouteTable
	L4RouteTables   []*gwv1alpha1.L4RouteTable
	Backends        []*gwv1alpha1.Backend
	Certs           []*gwv1alpha1.Cert

	// ListenerStatuses has one entry per Gateway listener, in spec order.
	ListenerStatuses []ListenerStatus
	// The route statuses have an entry for every route of their kind with
	// at least one parentRef to the Gateway.
	HTTPRouteStatuses map[types.NamespacedName][]ParentStatus
	GRPCRouteStatuses map[types.NamespacedName][]ParentStatus
	TLSRouteStatuses  map[types.NamespacedName][]ParentStatus
	TCPRouteStatuses  map[types.NamespacedName][]ParentStatus
	UDPRouteStatuses  map[types.NamespacedName][]ParentStatus
	// PolicyStatuses has the conditions, with this Gateway as ancestor, of
	// every BackendTLSPolicy targeting a Service port its routes use.
	PolicyStatuses map[types.NamespacedName][]PolicyCondition
}

type routeKey struct {
	kind groupKind
	name types.NamespacedName
}

// routeSource is one route of any kind, ready to compile.
type routeSource struct {
	kind       groupKind
	key        types.NamespacedName
	created    time.Time
	parentRefs []gwv1.ParentReference
	hostnames  []gwv1.Hostname
	compile    func(*resolver) (compiled, []refProblem)
}

// compiled is a route's rules: HTTP rules for HTTPRoutes and GRPCRoutes,
// one stream rule for TLSRoutes, TCPRoutes and UDPRoutes.
type compiled struct {
	http   []ruleEntry
	stream *streamRule
}

// routeSources lists the routes of every kind, oldest first, so everything
// compiled from them is deterministic.
func routeSources(in Input) []routeSource {
	var out []routeSource
	for _, rt := range in.HTTPRoutes {
		out = append(out, routeSource{
			kind: httpRouteKind, key: types.NamespacedName{Namespace: rt.Namespace, Name: rt.Name},
			created: rt.CreationTimestamp.Time, parentRefs: rt.Spec.ParentRefs, hostnames: rt.Spec.Hostnames,
			compile: func(res *resolver) (compiled, []refProblem) {
				c := &httpRouteCompiler{route: rt, res: res}
				return compiled{http: c.rules()}, c.unresolved
			},
		})
	}
	for _, rt := range in.GRPCRoutes {
		out = append(out, routeSource{
			kind: grpcRouteKind, key: types.NamespacedName{Namespace: rt.Namespace, Name: rt.Name},
			created: rt.CreationTimestamp.Time, parentRefs: rt.Spec.ParentRefs, hostnames: rt.Spec.Hostnames,
			compile: func(res *resolver) (compiled, []refProblem) {
				c := newGRPCRouteCompiler(rt, res)
				return compiled{http: c.rules()}, c.http.unresolved
			},
		})
	}
	for _, rt := range in.TLSRoutes {
		out = append(out, streamSource(tlsRouteKind, gwv1alpha1.RouteKind_ROUTE_KIND_TLS_ROUTE, rt.ObjectMeta,
			rt.Spec.CommonRouteSpec, rt.Spec.Hostnames, first(rt.Spec.Rules, func(r gwv1.TLSRouteRule) gwv1.TLSRouteRule { return r })))
	}
	for _, rt := range in.TCPRoutes {
		out = append(out, streamSource(tcpRouteKind, gwv1alpha1.RouteKind_ROUTE_KIND_TCP_ROUTE, rt.ObjectMeta,
			rt.Spec.CommonRouteSpec, nil, first(rt.Spec.Rules, func(r gwv1.TCPRouteRule) gwv1.TLSRouteRule { return gwv1.TLSRouteRule(r) })))
	}
	for _, rt := range in.UDPRoutes {
		out = append(out, streamSource(udpRouteKind, gwv1alpha1.RouteKind_ROUTE_KIND_UDP_ROUTE, rt.ObjectMeta,
			rt.Spec.CommonRouteSpec, nil, first(rt.Spec.Rules, func(r gwv1.UDPRouteRule) gwv1.TLSRouteRule { return gwv1.TLSRouteRule(r) })))
	}
	slices.SortFunc(out, func(a, b routeSource) int {
		if c := a.created.Compare(b.created); c != 0 {
			return c
		}
		if c := cmp.Compare(a.key.String(), b.key.String()); c != 0 {
			return c
		}
		return cmp.Compare(a.kind.kind, b.kind.kind)
	})
	return out
}

// streamSource is a TLSRoute, TCPRoute or UDPRoute, ready to compile.
func streamSource(kind groupKind, refKind gwv1alpha1.RouteKind, meta metav1.ObjectMeta, spec gwv1.CommonRouteSpec,
	hostnames []gwv1.Hostname, rule *gwv1.TLSRouteRule) routeSource {
	key := types.NamespacedName{Namespace: meta.Namespace, Name: meta.Name}
	created := meta.CreationTimestamp.Time
	return routeSource{
		kind: kind, key: key, created: created, parentRefs: spec.ParentRefs, hostnames: hostnames,
		compile: func(res *resolver) (compiled, []refProblem) {
			r, problems := compileStreamRoute(key, created, refKind, rule, res)
			return compiled{stream: r}, problems
		},
	}
}

// first returns a route's first rule, the only one the API allows, as a
// TLSRouteRule: TCPRoute and UDPRoute rules have the same fields.
func first[R any](rules []R, conv func(R) gwv1.TLSRouteRule) *gwv1.TLSRouteRule {
	if len(rules) == 0 {
		return nil
	}
	r := conv(rules[0])
	return &r
}

// RouteCondition is one route condition, as set on a RouteParentStatus.
type RouteCondition struct {
	Type    gwv1.RouteConditionType
	Status  bool
	Reason  gwv1.RouteConditionReason
	Message string
}

// ParentStatus is the status of a route for one of its parentRefs that
// targets the Gateway.
type ParentStatus struct {
	ParentRef  gwv1.ParentReference
	Conditions []RouteCondition
}

// tableEntry is one route attached to one listener under one route hostname.
type tableEntry struct {
	listener *listenerInfo
	host     hostPair
	rules    []ruleEntry
}

// Compile compiles a Gateway and its routes.
func Compile(in Input) Output {
	gw := in.Gateway
	grants := NewGrants(in.ReferenceGrants)
	lres := Listeners(gw, grants, in.Secrets)
	out := Output{
		Listeners:         lres.Listeners,
		Certs:             lres.Certs,
		ListenerStatuses:  lres.Statuses,
		HTTPRouteStatuses: map[types.NamespacedName][]ParentStatus{},
		GRPCRouteStatuses: map[types.NamespacedName][]ParentStatus{},
		TLSRouteStatuses:  map[types.NamespacedName][]ParentStatus{},
		TCPRouteStatuses:  map[types.NamespacedName][]ParentStatus{},
		UDPRouteStatuses:  map[types.NamespacedName][]ParentStatus{},
		PolicyStatuses:    map[types.NamespacedName][]PolicyCondition{},
	}
	tlsPolicies := newBackendTLS(in.BackendTLSPolicies, in.ConfigMaps)
	tlsUsed := map[tlsTarget]bool{}

	// Routes attach to every attachable listener and count there, but only
	// served listeners get route tables: HTTP tables for HTTP and HTTPS
	// listeners, TLS tables for TLS listeners, L4 tables for TCP and UDP.
	attachable := map[int]*listenerInfo{}
	served := map[int]*listenerInfo{}
	servedTLS := map[int]*listenerInfo{}
	servedL4 := map[int]*listenerInfo{}
	for i := range gw.Spec.Listeners {
		if !lres.Statuses[i].Attachable {
			continue
		}
		l := &gw.Spec.Listeners[i]
		info := &listenerInfo{index: i, spec: l, port: uint32(l.Port), hostname: "*"}
		if l.Hostname != nil && *l.Hostname != "" {
			info.hostname = string(*l.Hostname)
		}
		attachable[i] = info
		switch {
		case !lres.Statuses[i].Served:
		case l.Protocol == gwv1.TLSProtocolType:
			servedTLS[i] = info
		case l.Protocol == gwv1.TCPProtocolType, l.Protocol == gwv1.UDPProtocolType:
			servedL4[i] = info
		default:
			served[i] = info
		}
	}

	backends := map[string]*gwv1alpha1.Backend{}
	attached := map[int]map[routeKey]bool{}
	var entries []tableEntry
	var tlsEntries, l4Entries []streamEntry
	for _, rt := range routeSources(in) {
		var refs []gwv1.ParentReference
		for _, ref := range rt.parentRefs {
			if targetsGateway(ref, rt.key.Namespace, gw) {
				refs = append(refs, ref)
			}
		}
		if len(refs) == 0 {
			continue
		}
		rules, unresolved := rt.compile(&resolver{
			routeKind: rt.kind,
			routeNS:   rt.key.Namespace,
			services:  in.Services,
			grants:    grants,
			backends:  backends,
			tls:       tlsPolicies,
			tlsUsed:   tlsUsed,
		})
		resolved := resolvedRefs(unresolved)

		statuses := map[groupKind]map[types.NamespacedName][]ParentStatus{
			httpRouteKind: out.HTTPRouteStatuses,
			grpcRouteKind: out.GRPCRouteStatuses,
			tlsRouteKind:  out.TLSRouteStatuses,
			tcpRouteKind:  out.TCPRouteStatuses,
			udpRouteKind:  out.UDPRouteStatuses,
		}[rt.kind]
		info := routeInfo{kind: rt.kind, namespace: rt.key.Namespace, hostnames: rt.hostnames}
		seen := map[[2]string]bool{}
		for _, ref := range refs {
			atts, problem := attach(gw, attachable, in.NamespaceLabels, info, ref)
			accepted := RouteCondition{Type: gwv1.RouteConditionAccepted, Status: true, Reason: gwv1.RouteReasonAccepted}
			if problem != nil {
				accepted = *problem
			}
			statuses[rt.key] = append(statuses[rt.key], ParentStatus{
				ParentRef:  ref,
				Conditions: []RouteCondition{accepted, resolved},
			})
			for _, a := range atts {
				if attached[a.listener.index] == nil {
					attached[a.listener.index] = map[routeKey]bool{}
				}
				attached[a.listener.index][routeKey{rt.kind, rt.key}] = true
				if served[a.listener.index] == nil && servedTLS[a.listener.index] == nil && servedL4[a.listener.index] == nil {
					continue
				}
				for _, h := range a.hosts {
					// Two parentRefs may reach the same listener.
					k := [2]string{strconv.Itoa(a.listener.index), h.original}
					if seen[k] {
						continue
					}
					seen[k] = true
					switch {
					case rules.stream == nil:
						entries = append(entries, tableEntry{listener: a.listener, host: h, rules: rules.http})
					case rt.kind == tlsRouteKind:
						tlsEntries = append(tlsEntries, streamEntry{listener: a.listener, host: h, rule: rules.stream})
					default:
						l4Entries = append(l4Entries, streamEntry{listener: a.listener, host: h, rule: rules.stream})
					}
				}
			}
		}
	}

	for t := range tlsUsed {
		for _, p := range tlsPolicies.targeting(t.service, t.section) {
			out.PolicyStatuses[p.key] = p.conditions()
		}
	}
	for i := range out.ListenerStatuses {
		out.ListenerStatuses[i].AttachedRoutes = int32(len(attached[i]))
	}
	out.HTTPRouteTables = httpTables(served, entries)
	out.TLSRouteTables = tlsTables(servedTLS, tlsEntries)
	out.L4RouteTables = l4Tables(servedL4, l4Entries)
	for _, name := range slices.Sorted(maps.Keys(backends)) {
		out.Backends = append(out.Backends, backends[name])
	}
	return out
}

func resolvedRefs(problems []refProblem) RouteCondition {
	if len(problems) == 0 {
		return RouteCondition{Type: gwv1.RouteConditionResolvedRefs, Status: true, Reason: gwv1.RouteReasonResolvedRefs}
	}
	msgs := make([]string, len(problems))
	for i, p := range problems {
		msgs[i] = p.Message
	}
	return RouteCondition{
		Type:    gwv1.RouteConditionResolvedRefs,
		Reason:  problems[0].Reason,
		Message: strings.Join(msgs, "; "),
	}
}

// httpTables builds one HttpRouteTable per port and hostname.
//
// A port gets a table for every listener hostname and every effective route
// hostname on it. Each table takes its rules only from the most specific
// listener whose hostname covers the table's, so listeners stay isolated, and
// from every route on that listener whose effective hostname covers the
// table's, so less specific route hostnames fall through. Rules are sorted by
// Gateway API precedence, ranking route hostnames as written on the route.
func httpTables(served map[int]*listenerInfo, entries []tableEntry) []*gwv1alpha1.HttpRouteTable {
	hosts := map[uint32]map[string]bool{}
	add := func(port uint32, h string) {
		if hosts[port] == nil {
			hosts[port] = map[string]bool{}
		}
		hosts[port][h] = true
	}
	for _, l := range served {
		add(l.port, l.hostname)
	}
	for _, e := range entries {
		add(e.listener.port, e.host.effective)
	}

	var out []*gwv1alpha1.HttpRouteTable
	for _, port := range slices.Sorted(maps.Keys(hosts)) {
		for _, host := range slices.Sorted(maps.Keys(hosts[port])) {
			owner := owningListener(served, port, host)
			// Best route hostname per route on that listener.
			best := map[string]*tableEntry{}
			for i := range entries {
				e := &entries[i]
				if e.listener != owner || !covers(e.host.effective, host) {
					continue
				}
				if len(e.rules) == 0 {
					continue
				}
				route := e.rules[0].route
				if b, ok := best[route]; !ok || rankOf(e.host.original).compare(rankOf(b.host.original)) < 0 {
					best[route] = e
				}
			}
			var rules []ruleEntry
			for _, e := range best {
				rank := rankOf(e.host.original)
				for _, r := range e.rules {
					r.host = rank
					rules = append(rules, r)
				}
			}
			slices.SortFunc(rules, func(a, b ruleEntry) int { return compareEntries(&a, &b) })

			t := &gwv1alpha1.HttpRouteTable{
				Name:     fmt.Sprintf("%d/%s", port, host),
				Port:     port,
				Hostname: host,
			}
			for _, r := range rules {
				t.Rules = append(t.Rules, r.rule)
			}
			out = append(out, t)
		}
	}
	return out
}

// owningListener is the most specific listener on a port whose hostname
// covers host. Every table hostname has one: it is either a listener's own
// hostname or the intersection with one.
func owningListener(served map[int]*listenerInfo, port uint32, host string) *listenerInfo {
	var owner *listenerInfo
	for _, i := range slices.Sorted(maps.Keys(served)) {
		l := served[i]
		if l.port != port || !covers(l.hostname, host) {
			continue
		}
		if owner == nil || moreSpecific(l.hostname, owner.hostname) {
			owner = l
		}
	}
	return owner
}
