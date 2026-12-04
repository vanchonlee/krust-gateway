package compile

import (
	"regexp"
	"strings"

	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

// grpcRank orders GRPCRoute rules after the hostname: the longest service,
// then the longest method, then the most header matches (Gateway API
// GRPCRoute precedence).
type grpcRank struct {
	service, method int
}

// grpcRouteCompiler compiles the rules of one GRPCRoute. A gRPC call is a
// POST to "/<service>/<method>" over HTTP/2, so its rules become HttpRules
// that match on the path, and share tables with HTTPRoutes.
type grpcRouteCompiler struct {
	route *gwv1.GRPCRoute
	http  httpRouteCompiler
}

func newGRPCRouteCompiler(rt *gwv1.GRPCRoute, res *resolver) *grpcRouteCompiler {
	res.forceH2C = true
	return &grpcRouteCompiler{route: rt, http: httpRouteCompiler{res: res}}
}

// rules returns one entry per match of every rule, hostname rank unset.
func (c *grpcRouteCompiler) rules() []ruleEntry {
	rt := c.route
	var out []ruleEntry
	for ri, r := range rt.Spec.Rules {
		filters, ok := c.http.filters(httpFilters(r.Filters))
		var backends []*gwv1alpha1.WeightedBackend
		if ok {
			refs := make([]gwv1.HTTPBackendRef, len(r.BackendRefs))
			for i, b := range r.BackendRefs {
				refs[i] = gwv1.HTTPBackendRef{BackendRef: b.BackendRef, Filters: httpFilters(b.Filters)}
			}
			backends = c.http.backends(refs)
		} else {
			filters = nil
		}
		base := &gwv1alpha1.HttpRule{
			Filters:            filters,
			Backends:           backends,
			SessionPersistence: sessionPersistence(r.SessionPersistence),
		}
		ruleName := ""
		if r.Name != nil {
			ruleName = string(*r.Name)
		}
		matches := r.Matches
		if len(matches) == 0 {
			matches = []gwv1.GRPCRouteMatch{{}}
		}
		for mi, m := range matches {
			rule := cloneRule(base)
			rule.Source = &gwv1alpha1.RouteRef{
				Kind:       gwv1alpha1.RouteKind_ROUTE_KIND_GRPC_ROUTE,
				Namespace:  rt.Namespace,
				Name:       rt.Name,
				RuleIndex:  uint32(ri),
				MatchIndex: uint32(mi),
				RuleName:   ruleName,
			}
			var rank grpcRank
			rule.Match, rank = grpcMatch(m)
			out = append(out, ruleEntry{
				rule:     rule,
				grpc:     &rank,
				headers:  len(rule.Match.Headers),
				created:  rt.CreationTimestamp.Time,
				route:    rt.Namespace + "/" + rt.Name,
				ruleIdx:  ri,
				matchIdx: mi,
			})
		}
	}
	return out
}

// grpcMatch turns a method match into a path match: both names exact give
// an exact path, anything else a regex over the whole path. No method
// matches every call.
func grpcMatch(m gwv1.GRPCRouteMatch) (*gwv1alpha1.HttpMatch, grpcRank) {
	out := &gwv1alpha1.HttpMatch{}
	var rank grpcRank
	if mm := m.Method; mm != nil {
		service, method := "", ""
		if mm.Service != nil {
			service = *mm.Service
		}
		if mm.Method != nil {
			method = *mm.Method
		}
		rank = grpcRank{service: len(service), method: len(method)}
		regex := mm.Type != nil && *mm.Type == gwv1.GRPCMethodMatchRegularExpression
		switch {
		case !regex && service != "" && method != "":
			out.Path = &gwv1alpha1.PathMatch{Type: gwv1alpha1.PathMatchType_PATH_MATCH_TYPE_EXACT, Value: "/" + service + "/" + method}
		case service != "" || method != "":
			part := func(v string) string {
				switch {
				case v == "":
					return "[^/]+"
				case regex:
					return "(?:" + v + ")"
				default:
					return regexp.QuoteMeta(v)
				}
			}
			out.Path = &gwv1alpha1.PathMatch{Type: gwv1alpha1.PathMatchType_PATH_MATCH_TYPE_REGEX, Value: "/" + part(service) + "/" + part(method)}
		}
	}
	seen := map[string]bool{}
	for _, h := range m.Headers {
		key := strings.ToLower(string(h.Name))
		if seen[key] {
			continue
		}
		seen[key] = true
		t := gwv1alpha1.StringMatchType_STRING_MATCH_TYPE_EXACT
		if h.Type != nil && *h.Type == gwv1.GRPCHeaderMatchRegularExpression {
			t = gwv1alpha1.StringMatchType_STRING_MATCH_TYPE_REGEX
		}
		out.Headers = append(out.Headers, &gwv1alpha1.HeaderMatch{Type: t, Name: string(h.Name), Value: h.Value})
	}
	return out, rank
}

// httpFilters converts GRPCRoute filters to the HTTPRoute filters with the
// same meaning. Unknown types are kept as an unknown type, so the rule
// answers an error rather than skipping the filter.
func httpFilters(fs []gwv1.GRPCRouteFilter) []gwv1.HTTPRouteFilter {
	out := make([]gwv1.HTTPRouteFilter, 0, len(fs))
	for _, f := range fs {
		h := gwv1.HTTPRouteFilter{Type: gwv1.HTTPRouteFilterType(f.Type)}
		switch f.Type {
		case gwv1.GRPCRouteFilterRequestHeaderModifier:
			h.RequestHeaderModifier = f.RequestHeaderModifier
		case gwv1.GRPCRouteFilterResponseHeaderModifier:
			h.ResponseHeaderModifier = f.ResponseHeaderModifier
		case gwv1.GRPCRouteFilterRequestMirror:
			h.RequestMirror = f.RequestMirror
		case gwv1.GRPCRouteFilterExtensionRef:
			h.ExtensionRef = f.ExtensionRef
		}
		out = append(out, h)
	}
	return out
}
