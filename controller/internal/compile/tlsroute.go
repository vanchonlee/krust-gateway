package compile

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"time"

	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

// tlsRule is the one rule of a TLSRoute, compiled.
type tlsRule struct {
	source   *gwv1alpha1.RouteRef
	backends []*gwv1alpha1.WeightedBackend
	created  time.Time
	route    string
}

// compileTLSRoute resolves the backends of a TLSRoute. The API allows one
// rule; a route without rules gets no backends, so its connections are
// closed.
func compileTLSRoute(rt *gwv1.TLSRoute, res *resolver) (*tlsRule, []refProblem) {
	out := &tlsRule{
		source: &gwv1alpha1.RouteRef{
			Kind:      gwv1alpha1.RouteKind_ROUTE_KIND_TLS_ROUTE,
			Namespace: rt.Namespace,
			Name:      rt.Name,
		},
		created: rt.CreationTimestamp.Time,
		route:   rt.Namespace + "/" + rt.Name,
	}
	if len(rt.Spec.Rules) == 0 {
		return out, nil
	}
	r := rt.Spec.Rules[0]
	if r.Name != nil {
		out.source.RuleName = string(*r.Name)
	}
	c := &httpRouteCompiler{res: res}
	refs := make([]gwv1.HTTPBackendRef, len(r.BackendRefs))
	for i, b := range r.BackendRefs {
		refs[i] = gwv1.HTTPBackendRef{BackendRef: b}
	}
	out.backends = c.backends(refs)
	return out, c.unresolved
}

// tlsEntry is one TLSRoute attached to one listener under one hostname.
type tlsEntry struct {
	listener *listenerInfo
	host     hostPair
	rule     *tlsRule
}

// tlsTables builds one TlsRouteTable per port and SNI hostname, like
// httpTables: the hostname's most specific listener owns it, and among that
// listener's routes whose hostname covers it, the most specific route
// hostname wins, then the oldest route. A listener hostname no route covers
// gets a table without backends, so its connections are closed rather than
// handed to a less specific listener.
func tlsTables(served map[int]*listenerInfo, entries []tlsEntry) []*gwv1alpha1.TlsRouteTable {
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

	var out []*gwv1alpha1.TlsRouteTable
	for _, port := range slices.Sorted(maps.Keys(hosts)) {
		for _, host := range slices.Sorted(maps.Keys(hosts[port])) {
			owner := owningListener(served, port, host)
			var best *tlsEntry
			for i := range entries {
				e := &entries[i]
				if e.listener != owner || !covers(e.host.effective, host) {
					continue
				}
				if best == nil || compareTLS(e, best) < 0 {
					best = e
				}
			}
			t := &gwv1alpha1.TlsRouteTable{
				Name:     fmt.Sprintf("%d/%s", port, host),
				Port:     port,
				Hostname: host,
				Mode:     gwv1alpha1.TlsMode_TLS_MODE_PASSTHROUGH,
			}
			if best != nil {
				t.Source = best.rule.source
				t.Backends = best.rule.backends
			}
			out = append(out, t)
		}
	}
	return out
}

// compareTLS orders two routes competing for one hostname: the more specific
// route hostname, then the older route, then namespace/name.
func compareTLS(a, b *tlsEntry) int {
	if c := rankOf(a.host.original).compare(rankOf(b.host.original)); c != 0 {
		return c
	}
	if c := a.rule.created.Compare(b.rule.created); c != 0 {
		return c
	}
	return cmp.Compare(a.rule.route, b.rule.route)
}
