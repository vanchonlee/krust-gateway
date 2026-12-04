package compile

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

// ruleEntry is one HttpRule with what it needs for precedence sorting.
// Hostname rank is per table and set when the entry is placed in one.
type ruleEntry struct {
	rule *gwv1alpha1.HttpRule
	host hostnameRank
	path pathRank
	// grpc is set for GRPCRoute rules, which rank by service and method
	// instead of path, method and query.
	grpc     *grpcRank
	method   bool
	headers  int
	query    int
	created  time.Time
	route    string // "<namespace>/<name>"
	ruleIdx  int
	matchIdx int
}

// pathRank orders path matches: Exact, then RegularExpression, then the
// longest PathPrefix. Gateway API leaves regex precedence to the
// implementation; putting it ahead of prefixes keeps "/" from hiding it.
type pathRank struct {
	kind   int // 0 exact, 1 regex, 2 prefix
	length int
}

// compareEntries orders rules by Gateway API precedence; negative means a
// is evaluated before b.
func compareEntries(a, b *ruleEntry) int {
	if c := a.host.compare(b.host); c != 0 {
		return c
	}
	if (a.grpc == nil) != (b.grpc == nil) {
		// HTTPRoute and GRPCRoute rules on one hostname: HTTPRoute first,
		// so the order is fixed. Their matches rarely overlap.
		if a.grpc == nil {
			return -1
		}
		return 1
	}
	if a.grpc != nil {
		if a.grpc.service != b.grpc.service {
			return b.grpc.service - a.grpc.service
		}
		if a.grpc.method != b.grpc.method {
			return b.grpc.method - a.grpc.method
		}
		if a.headers != b.headers {
			return b.headers - a.headers
		}
		return compareTies(a, b)
	}
	if a.path.kind != b.path.kind {
		return a.path.kind - b.path.kind
	}
	if a.path.length != b.path.length {
		return b.path.length - a.path.length
	}
	if a.method != b.method {
		if a.method {
			return -1
		}
		return 1
	}
	if a.headers != b.headers {
		return b.headers - a.headers
	}
	if a.query != b.query {
		return b.query - a.query
	}
	return compareTies(a, b)
}

// compareTies orders rules of equal precedence: the oldest route, then by
// namespace/name, then in the order written.
func compareTies(a, b *ruleEntry) int {
	if c := a.created.Compare(b.created); c != 0 {
		return c
	}
	if c := strings.Compare(a.route, b.route); c != 0 {
		return c
	}
	if a.ruleIdx != b.ruleIdx {
		return a.ruleIdx - b.ruleIdx
	}
	return a.matchIdx - b.matchIdx
}

// httpRouteCompiler compiles the rules of one HTTPRoute.
type httpRouteCompiler struct {
	route *gwv1.HTTPRoute
	res   *resolver
	// unresolved lists every reference that did not resolve, for the
	// ResolvedRefs condition.
	unresolved []refProblem
}

func (c *httpRouteCompiler) problem(p refProblem) {
	c.unresolved = append(c.unresolved, p)
}

// rules returns one entry per match of every rule, hostname rank unset.
func (c *httpRouteCompiler) rules() []ruleEntry {
	rt := c.route
	var out []ruleEntry
	for ri, r := range rt.Spec.Rules {
		filters, ok := c.filters(r.Filters)
		var backends []*gwv1alpha1.WeightedBackend
		if ok {
			backends = c.backends(r.BackendRefs)
		} else {
			// A filter that cannot be applied must not be skipped: the rule
			// answers 500 instead.
			filters = nil
		}
		base := &gwv1alpha1.HttpRule{
			Filters:            filters,
			Backends:           backends,
			Timeouts:           timeouts(r.Timeouts),
			Retry:              retry(r.Retry),
			SessionPersistence: sessionPersistence(r.SessionPersistence),
		}
		ruleName := ""
		if r.Name != nil {
			ruleName = string(*r.Name)
		}

		matches := r.Matches
		if len(matches) == 0 {
			matches = []gwv1.HTTPRouteMatch{{}}
		}
		for mi, m := range matches {
			rule := cloneRule(base)
			rule.Source = &gwv1alpha1.RouteRef{
				Kind:       gwv1alpha1.RouteKind_ROUTE_KIND_HTTP_ROUTE,
				Namespace:  rt.Namespace,
				Name:       rt.Name,
				RuleIndex:  uint32(ri),
				MatchIndex: uint32(mi),
				RuleName:   ruleName,
			}
			var e ruleEntry
			rule.Match, e.path = httpMatch(m)
			e.rule = rule
			e.method = rule.Match.Method != ""
			e.headers = len(rule.Match.Headers)
			e.query = len(rule.Match.QueryParams)
			e.created = rt.CreationTimestamp.Time
			e.route = rt.Namespace + "/" + rt.Name
			e.ruleIdx, e.matchIdx = ri, mi
			out = append(out, e)
		}
	}
	return out
}

// cloneRule copies the per-rule fields shared by every match. The nested
// messages are shared, never modified after compile.
func cloneRule(r *gwv1alpha1.HttpRule) *gwv1alpha1.HttpRule {
	return &gwv1alpha1.HttpRule{
		Filters:            r.Filters,
		Backends:           r.Backends,
		Timeouts:           r.Timeouts,
		Retry:              r.Retry,
		SessionPersistence: r.SessionPersistence,
	}
}

func httpMatch(m gwv1.HTTPRouteMatch) (*gwv1alpha1.HttpMatch, pathRank) {
	out := &gwv1alpha1.HttpMatch{}
	pathType, value := gwv1.PathMatchPathPrefix, "/"
	if m.Path != nil {
		if m.Path.Type != nil {
			pathType = *m.Path.Type
		}
		if m.Path.Value != nil {
			value = *m.Path.Value
		}
	}
	var rank pathRank
	switch pathType {
	case gwv1.PathMatchExact:
		out.Path = &gwv1alpha1.PathMatch{Type: gwv1alpha1.PathMatchType_PATH_MATCH_TYPE_EXACT, Value: value}
		rank = pathRank{kind: 0, length: len(value)}
	case gwv1.PathMatchRegularExpression:
		out.Path = &gwv1alpha1.PathMatch{Type: gwv1alpha1.PathMatchType_PATH_MATCH_TYPE_REGEX, Value: value}
		rank = pathRank{kind: 1, length: len(value)}
	default:
		out.Path = &gwv1alpha1.PathMatch{Type: gwv1alpha1.PathMatchType_PATH_MATCH_TYPE_PREFIX, Value: value}
		rank = pathRank{kind: 2, length: len(value)}
	}

	// Gateway API: only the first entry for a name counts. Header names
	// compare case-insensitively, query parameter names exactly.
	seen := map[string]bool{}
	for _, h := range m.Headers {
		key := strings.ToLower(string(h.Name))
		if seen[key] {
			continue
		}
		seen[key] = true
		t := gwv1alpha1.StringMatchType_STRING_MATCH_TYPE_EXACT
		if h.Type != nil && *h.Type == gwv1.HeaderMatchRegularExpression {
			t = gwv1alpha1.StringMatchType_STRING_MATCH_TYPE_REGEX
		}
		out.Headers = append(out.Headers, &gwv1alpha1.HeaderMatch{Type: t, Name: string(h.Name), Value: h.Value})
	}
	clear(seen)
	for _, q := range m.QueryParams {
		if seen[string(q.Name)] {
			continue
		}
		seen[string(q.Name)] = true
		t := gwv1alpha1.StringMatchType_STRING_MATCH_TYPE_EXACT
		if q.Type != nil && *q.Type == gwv1.QueryParamMatchRegularExpression {
			t = gwv1alpha1.StringMatchType_STRING_MATCH_TYPE_REGEX
		}
		out.QueryParams = append(out.QueryParams, &gwv1alpha1.QueryParamMatch{Type: t, Name: string(q.Name), Value: q.Value})
	}
	if m.Method != nil {
		out.Method = string(*m.Method)
	}
	return out, rank
}

// filters compiles route or backendRef filters. ok is false when a filter
// cannot be applied, in which case the caller must not forward the request.
func (c *httpRouteCompiler) filters(fs []gwv1.HTTPRouteFilter) (out []*gwv1alpha1.HttpFilter, ok bool) {
	ok = true
	for _, f := range fs {
		switch f.Type {
		case gwv1.HTTPRouteFilterRequestHeaderModifier:
			if f.RequestHeaderModifier != nil {
				out = append(out, &gwv1alpha1.HttpFilter{Kind: &gwv1alpha1.HttpFilter_RequestHeaderModifier{
					RequestHeaderModifier: headerModifier(f.RequestHeaderModifier)}})
			}
		case gwv1.HTTPRouteFilterResponseHeaderModifier:
			if f.ResponseHeaderModifier != nil {
				out = append(out, &gwv1alpha1.HttpFilter{Kind: &gwv1alpha1.HttpFilter_ResponseHeaderModifier{
					ResponseHeaderModifier: headerModifier(f.ResponseHeaderModifier)}})
			}
		case gwv1.HTTPRouteFilterRequestRedirect:
			if f.RequestRedirect != nil {
				out = append(out, &gwv1alpha1.HttpFilter{Kind: &gwv1alpha1.HttpFilter_RequestRedirect{
					RequestRedirect: redirect(f.RequestRedirect)}})
			}
		case gwv1.HTTPRouteFilterURLRewrite:
			if f.URLRewrite != nil {
				rw := &gwv1alpha1.UrlRewrite{Path: pathRewrite(f.URLRewrite.Path)}
				if f.URLRewrite.Hostname != nil {
					rw.Hostname = string(*f.URLRewrite.Hostname)
				}
				out = append(out, &gwv1alpha1.HttpFilter{Kind: &gwv1alpha1.HttpFilter_UrlRewrite{UrlRewrite: rw}})
			}
		case gwv1.HTTPRouteFilterRequestMirror:
			if f.RequestMirror == nil {
				continue
			}
			name, p := c.res.backend(f.RequestMirror.BackendRef)
			if p != nil {
				// A mirror only copies traffic; leaving it out does not change
				// what the client gets, so the rule keeps working.
				c.problem(*p)
				continue
			}
			out = append(out, &gwv1alpha1.HttpFilter{Kind: &gwv1alpha1.HttpFilter_RequestMirror{
				RequestMirror: mirror(name, f.RequestMirror)}})
		case gwv1.HTTPRouteFilterCORS:
			if f.CORS != nil {
				out = append(out, &gwv1alpha1.HttpFilter{Kind: &gwv1alpha1.HttpFilter_Cors{Cors: cors(f.CORS)}})
			}
		case gwv1.HTTPRouteFilterExternalAuth:
			if f.ExternalAuth == nil {
				continue
			}
			name, p := c.res.backend(f.ExternalAuth.BackendRef)
			if p != nil {
				c.problem(*p)
				ok = false
				continue
			}
			out = append(out, &gwv1alpha1.HttpFilter{Kind: &gwv1alpha1.HttpFilter_ExternalAuth{
				ExternalAuth: externalAuth(name, f.ExternalAuth)}})
		default:
			// ExtensionRef and filter types this implementation does not know.
			c.problem(refProblem{gwv1.RouteReasonInvalidKind, fmt.Sprintf("filter type %s is not supported", f.Type)})
			ok = false
		}
	}
	return out, ok
}

func (c *httpRouteCompiler) backends(refs []gwv1.HTTPBackendRef) []*gwv1alpha1.WeightedBackend {
	var out []*gwv1alpha1.WeightedBackend
	for _, ref := range refs {
		weight := int32(1)
		if ref.Weight != nil {
			weight = *ref.Weight
		}
		if weight <= 0 {
			continue
		}
		wb := &gwv1alpha1.WeightedBackend{Weight: uint32(weight)}
		name, p := c.res.backend(ref.BackendObjectReference)
		if p != nil {
			// An empty name keeps this backend's share of traffic, which
			// answers 500.
			c.problem(*p)
		} else if filters, ok := c.filters(ref.Filters); ok {
			wb.BackendName = name
			wb.Filters = filters
		}
		out = append(out, wb)
	}
	return out
}

func headerModifier(f *gwv1.HTTPHeaderFilter) *gwv1alpha1.HeaderModifier {
	out := &gwv1alpha1.HeaderModifier{Remove: slices.Clone(f.Remove)}
	for _, h := range f.Set {
		out.Set = append(out.Set, &gwv1alpha1.Header{Name: string(h.Name), Value: h.Value})
	}
	for _, h := range f.Add {
		out.Add = append(out.Add, &gwv1alpha1.Header{Name: string(h.Name), Value: h.Value})
	}
	return out
}

func redirect(f *gwv1.HTTPRequestRedirectFilter) *gwv1alpha1.RequestRedirect {
	out := &gwv1alpha1.RequestRedirect{Path: pathRewrite(f.Path), StatusCode: 302}
	if f.Scheme != nil {
		out.Scheme = *f.Scheme
	}
	if f.Hostname != nil {
		out.Hostname = string(*f.Hostname)
	}
	if f.Port != nil {
		out.Port = uint32(*f.Port)
	}
	if f.StatusCode != nil {
		out.StatusCode = uint32(*f.StatusCode)
	}
	return out
}

func pathRewrite(p *gwv1.HTTPPathModifier) *gwv1alpha1.PathRewrite {
	if p == nil {
		return nil
	}
	switch {
	case p.Type == gwv1.FullPathHTTPPathModifier && p.ReplaceFullPath != nil:
		return &gwv1alpha1.PathRewrite{Kind: &gwv1alpha1.PathRewrite_ReplaceFullPath{ReplaceFullPath: *p.ReplaceFullPath}}
	case p.Type == gwv1.PrefixMatchHTTPPathModifier && p.ReplacePrefixMatch != nil:
		return &gwv1alpha1.PathRewrite{Kind: &gwv1alpha1.PathRewrite_ReplacePrefixMatch{ReplacePrefixMatch: *p.ReplacePrefixMatch}}
	}
	return nil
}

func mirror(backend string, f *gwv1.HTTPRequestMirrorFilter) *gwv1alpha1.RequestMirror {
	out := &gwv1alpha1.RequestMirror{BackendName: backend}
	switch {
	case f.Fraction != nil:
		out.Numerator = uint32(f.Fraction.Numerator)
		out.Denominator = 100
		if f.Fraction.Denominator != nil {
			out.Denominator = uint32(*f.Fraction.Denominator)
		}
	case f.Percent != nil:
		out.Numerator, out.Denominator = uint32(*f.Percent), 100
	}
	return out
}

func cors(f *gwv1.HTTPCORSFilter) *gwv1alpha1.CorsPolicy {
	out := &gwv1alpha1.CorsPolicy{MaxAgeSeconds: uint32(max(f.MaxAge, 0))}
	if f.AllowCredentials != nil {
		out.AllowCredentials = *f.AllowCredentials
	}
	for _, o := range f.AllowOrigins {
		out.AllowOrigins = append(out.AllowOrigins, string(o))
	}
	for _, m := range f.AllowMethods {
		out.AllowMethods = append(out.AllowMethods, string(m))
	}
	for _, h := range f.AllowHeaders {
		out.AllowHeaders = append(out.AllowHeaders, string(h))
	}
	for _, h := range f.ExposeHeaders {
		out.ExposeHeaders = append(out.ExposeHeaders, string(h))
	}
	return out
}

func externalAuth(backend string, f *gwv1.HTTPExternalAuthFilter) *gwv1alpha1.ExternalAuth {
	out := &gwv1alpha1.ExternalAuth{BackendName: backend}
	switch f.ExternalAuthProtocol {
	case gwv1.HTTPRouteExternalAuthGRPCProtocol:
		out.Protocol = gwv1alpha1.ExternalAuthProtocol_EXTERNAL_AUTH_PROTOCOL_GRPC
		if f.GRPCAuthConfig != nil {
			out.AllowedRequestHeaders = slices.Clone(f.GRPCAuthConfig.AllowedRequestHeaders)
		}
	case gwv1.HTTPRouteExternalAuthHTTPProtocol:
		out.Protocol = gwv1alpha1.ExternalAuthProtocol_EXTERNAL_AUTH_PROTOCOL_HTTP
		if f.HTTPAuthConfig != nil {
			out.Path = f.HTTPAuthConfig.Path
			out.AllowedRequestHeaders = slices.Clone(f.HTTPAuthConfig.AllowedRequestHeaders)
			out.AllowedResponseHeaders = slices.Clone(f.HTTPAuthConfig.AllowedResponseHeaders)
		}
	}
	if f.ForwardBody != nil {
		out.ForwardBodyMaxBytes = uint32(max(f.ForwardBody.MaxSize, 0))
	}
	return out
}

// duration converts a Gateway API duration. The API server validates the
// format, so a value that does not parse is treated as unset.
func duration(d *gwv1.Duration) *durationpb.Duration {
	if d == nil {
		return nil
	}
	v, err := time.ParseDuration(string(*d))
	if err != nil {
		return nil
	}
	return durationpb.New(v)
}

func timeouts(t *gwv1.HTTPRouteTimeouts) *gwv1alpha1.Timeouts {
	if t == nil || (t.Request == nil && t.BackendRequest == nil) {
		return nil
	}
	return &gwv1alpha1.Timeouts{Request: duration(t.Request), BackendRequest: duration(t.BackendRequest)}
}

func retry(r *gwv1.HTTPRouteRetry) *gwv1alpha1.Retry {
	if r == nil {
		return nil
	}
	// The API defaults attempts to 1; an object that skipped defaulting
	// gets the same.
	out := &gwv1alpha1.Retry{Retries: 1, Backoff: duration(r.Backoff)}
	if r.Attempts != nil {
		out.Retries = uint32(max(*r.Attempts, 0))
	}
	for _, code := range r.Codes {
		out.Codes = append(out.Codes, uint32(code))
	}
	slices.Sort(out.Codes)
	out.Codes = slices.Compact(out.Codes)
	return out
}

// sessionPersistence reads the HTTPRoute rule field. Gateway API v1.7.0
// deprecates it in favour of the experimental Backend resource (GEP-4894);
// it is still served, so it is still honoured.
func sessionPersistence(s *gwv1.SessionPersistence) *gwv1alpha1.SessionPersistence {
	if s == nil {
		return nil
	}
	out := &gwv1alpha1.SessionPersistence{
		Type:            gwv1alpha1.SessionPersistenceType_SESSION_PERSISTENCE_TYPE_COOKIE,
		AbsoluteTimeout: duration(s.AbsoluteTimeout),
	}
	if s.Type != nil && *s.Type == gwv1.HeaderBasedSessionPersistence {
		out.Type = gwv1alpha1.SessionPersistenceType_SESSION_PERSISTENCE_TYPE_HEADER
		if s.Header != nil {
			out.Name = string(s.Header.Name)
		}
		return out
	}
	if s.Cookie != nil {
		if s.Cookie.Name != nil {
			out.Name = string(*s.Cookie.Name)
		}
		if s.Cookie.Path != nil {
			out.CookiePath = *s.Cookie.Path
		}
		out.PermanentCookie = s.Cookie.LifetimeType != nil && *s.Cookie.LifetimeType == gwv1.PermanentCookieLifetimeType
	}
	return out
}
