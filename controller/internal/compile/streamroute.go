package compile

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

// streamRule is the one rule of a TLSRoute, TCPRoute or UDPRoute, compiled.
type streamRule struct {
	source   *gwv1alpha1.RouteRef
	backends []*gwv1alpha1.WeightedBackend
	created  time.Time
	route    string
}

// compileStreamRoute resolves the backends of a TLSRoute, TCPRoute or
// UDPRoute. Their rules have the same fields, and the API allows one; a
// route without one (rule nil) gets no backends, so its connections are
// closed.
func compileStreamRoute(key types.NamespacedName, created time.Time, kind gwv1alpha1.RouteKind, rule *gwv1.TLSRouteRule,
	res *resolver) (*streamRule, []refProblem) {
	out := &streamRule{
		source:  &gwv1alpha1.RouteRef{Kind: kind, Namespace: key.Namespace, Name: key.Name},
		created: created,
		route:   key.String(),
	}
	if rule == nil {
		return out, nil
	}
	if rule.Name != nil {
		out.source.RuleName = string(*rule.Name)
	}
	c := &httpRouteCompiler{res: res}
	refs := make([]gwv1.HTTPBackendRef, len(rule.BackendRefs))
	for i, b := range rule.BackendRefs {
		refs[i] = gwv1.HTTPBackendRef{BackendRef: b}
	}
	out.backends = c.backends(refs)
	return out, c.unresolved
}

// streamEntry is one stream route attached to one listener under one
// hostname ("*" and the listener's for TCPRoutes and UDPRoutes).
type streamEntry struct {
	listener *listenerInfo
	host     hostPair
	rule     *streamRule
}

// tlsTables builds one TlsRouteTable per port and SNI hostname, like
// httpTables: the hostname's most specific listener owns it, and its TLS
// mode is the table's, so one port can mix Terminate and Passthrough. Among
// that listener's routes whose hostname covers the table's, the most
// specific route hostname wins, then the oldest route. A listener hostname
// no route covers gets a table without backends, so its connections are
// closed rather than handed to a less specific listener.
func tlsTables(served map[int]*listenerInfo, entries []streamEntry) []*gwv1alpha1.TlsRouteTable {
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
			var best *streamEntry
			for i := range entries {
				e := &entries[i]
				if e.listener != owner || !covers(e.host.effective, host) {
					continue
				}
				if best == nil || compareStream(e, best) < 0 {
					best = e
				}
			}
			t := &gwv1alpha1.TlsRouteTable{
				Name:     fmt.Sprintf("%d/%s", port, host),
				Port:     port,
				Hostname: host,
				Mode:     gwv1alpha1.TlsMode_TLS_MODE_PASSTHROUGH,
			}
			if terminates(owner.spec) {
				t.Mode = gwv1alpha1.TlsMode_TLS_MODE_TERMINATE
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

// l4Tables builds one L4RouteTable per TCP or UDP listener. Only the oldest
// route attached to a listener carries its traffic; a listener without
// routes gets a table without backends, which closes connections and drops
// datagrams. Conflicts leave at most one served listener per port.
func l4Tables(served map[int]*listenerInfo, entries []streamEntry) []*gwv1alpha1.L4RouteTable {
	var out []*gwv1alpha1.L4RouteTable
	for _, i := range slices.Sorted(maps.Keys(served)) {
		l := served[i]
		t := &gwv1alpha1.L4RouteTable{
			Name:     strconv.FormatUint(uint64(l.port), 10),
			Port:     l.port,
			Protocol: gwv1alpha1.Protocol_PROTOCOL_TCP,
		}
		if l.spec.Protocol == gwv1.UDPProtocolType {
			t.Protocol = gwv1alpha1.Protocol_PROTOCOL_UDP
		}
		var best *streamEntry
		for j := range entries {
			e := &entries[j]
			if e.listener == l && (best == nil || compareStream(e, best) < 0) {
				best = e
			}
		}
		if best != nil {
			t.Source = best.rule.source
			t.Backends = best.rule.backends
		}
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b *gwv1alpha1.L4RouteTable) int { return cmp.Compare(a.Port, b.Port) })
	return out
}

// compareStream orders two routes competing for one table: the more
// specific route hostname, then the older route, then namespace/name.
func compareStream(a, b *streamEntry) int {
	if c := rankOf(a.host.original).compare(rankOf(b.host.original)); c != 0 {
		return c
	}
	if c := a.rule.created.Compare(b.rule.created); c != 0 {
		return c
	}
	return cmp.Compare(a.rule.route, b.rule.route)
}
