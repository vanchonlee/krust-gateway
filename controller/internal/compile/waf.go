package compile

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	paramsv1 "github.com/vanchonlee/krust-gateway/controller/api/v1alpha1"
	gwv1alpha1 "github.com/vanchonlee/krust-gateway/controller/gen/gw/v1alpha1"
)

// MaxWAFProfiles is how many different rule sets one Gateway's proxies may
// hold. Each costs a proxy about 15 MiB and 100 to 200 ms to compile.
const MaxWAFProfiles = 8

// wafTarget is an object a WAFPolicy names. section is a listener name for
// a Gateway and a rule name for a route; empty for the whole object.
type wafTarget struct {
	kind    string
	name    types.NamespacedName
	section string
}

// wafPolicy is one WAFPolicy, with its profile and what became of it on
// this Gateway.
type wafPolicy struct {
	key     types.NamespacedName
	profile *gwv1alpha1.WafProfile // nil for mode Disabled
	targets []wafTarget
	// relevant: at least one target is this Gateway, one of its listeners,
	// or a route served on it.
	relevant bool
	// used: it decided some rule's profile.
	used bool
	// problems, by reason, for the targets that apply to nothing here.
	problems []PolicyCondition
	// rejected: accepting it would take the Gateway over MaxWAFProfiles.
	rejected bool
}

// wafPolicies resolves WAFPolicies for one Gateway's rules: by target the
// oldest policy wins (then namespace/name), and for a rule the most specific
// winning policy applies whole (GEP-713 Atomic defaults).
type wafPolicies struct {
	enabled bool
	gateway types.NamespacedName
	winners map[wafTarget]*wafPolicy
	all     []*wafPolicy
	// profiles in use, by name.
	profiles map[string]bool
}

func newWAFPolicies(gw *gwv1.Gateway, enabled bool, policies []*paramsv1.WAFPolicy) *wafPolicies {
	sorted := slices.Clone(policies)
	slices.SortFunc(sorted, func(a, b *paramsv1.WAFPolicy) int {
		if c := a.CreationTimestamp.Compare(b.CreationTimestamp.Time); c != 0 {
			return c
		}
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	w := &wafPolicies{
		enabled:  enabled,
		gateway:  types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name},
		winners:  map[wafTarget]*wafPolicy{},
		profiles: map[string]bool{},
	}
	for _, p := range sorted {
		wp := &wafPolicy{key: types.NamespacedName{Namespace: p.Namespace, Name: p.Name}, profile: wafProfile(&p.Spec)}
		w.all = append(w.all, wp)
		for _, ref := range p.Spec.TargetRefs {
			t := wafTarget{kind: string(ref.Kind), name: types.NamespacedName{Namespace: p.Namespace, Name: string(ref.Name)}}
			if ref.SectionName != nil {
				t.section = string(*ref.SectionName)
			}
			if string(ref.Group) != gwv1.GroupName {
				continue
			}
			wp.targets = append(wp.targets, t)
			if _, ok := w.winners[t]; !ok {
				w.winners[t] = wp
			}
		}
	}
	return w
}

func targetName(t wafTarget) string {
	if t.section == "" {
		return t.name.Name
	}
	return t.name.Name + "/" + t.section
}

// found marks p relevant for target t, which is here, and reports whether
// an older policy took t.
func (w *wafPolicies) found(p *wafPolicy, t wafTarget) {
	p.relevant = true
	if older := w.winners[t]; older != p {
		p.problems = append(p.problems, PolicyCondition{Type: gwv1.PolicyConditionAccepted, Reason: gwv1.PolicyReasonConflicted,
			Message: fmt.Sprintf("WAFPolicy %s, older, applies to %s %s", older.key, t.kind, targetName(t))})
	}
}

// gatewayTargets marks the policies on this Gateway relevant, and reports
// listener names that are not the Gateway's.
func (w *wafPolicies) gatewayTargets(gw *gwv1.Gateway) {
	for _, p := range w.all {
		for _, t := range p.targets {
			if t.kind != "Gateway" || t.name != w.gateway {
				continue
			}
			if t.section != "" && !slices.ContainsFunc(gw.Spec.Listeners, func(l gwv1.Listener) bool { return string(l.Name) == t.section }) {
				p.relevant = true
				p.problems = append(p.problems, PolicyCondition{Type: gwv1.PolicyConditionAccepted, Reason: gwv1.PolicyReasonTargetNotFound,
					Message: fmt.Sprintf("Gateway %s has no listener %s", t.name.Name, t.section)})
				continue
			}
			w.found(p, t)
		}
	}
}

// routeKinds maps the RouteRef kinds to the targetRef kinds.
var routeKinds = map[gwv1alpha1.RouteKind]string{
	gwv1alpha1.RouteKind_ROUTE_KIND_HTTP_ROUTE: "HTTPRoute",
	gwv1alpha1.RouteKind_ROUTE_KIND_GRPC_ROUTE: "GRPCRoute",
}

// routes marks the policies on the routes served here relevant, and
// reports rule names the routes do not have.
func (w *wafPolicies) routes(tables []*gwv1alpha1.HttpRouteTable) {
	type route struct {
		kind string
		name types.NamespacedName
	}
	rules := map[route]map[string]bool{}
	for _, t := range tables {
		for _, r := range t.Rules {
			kind, ok := routeKinds[r.GetSource().GetKind()]
			if !ok {
				continue
			}
			k := route{kind, types.NamespacedName{Namespace: r.Source.Namespace, Name: r.Source.Name}}
			if rules[k] == nil {
				rules[k] = map[string]bool{}
			}
			rules[k][r.Source.RuleName] = true
		}
	}
	for _, p := range w.all {
		for _, t := range p.targets {
			names, ok := rules[route{t.kind, t.name}]
			if !ok {
				continue
			}
			if t.section != "" && !names[t.section] {
				p.relevant = true
				p.problems = append(p.problems, PolicyCondition{Type: gwv1.PolicyConditionAccepted, Reason: gwv1.PolicyReasonTargetNotFound,
					Message: fmt.Sprintf("%s %s has no rule %s", t.kind, t.name.Name, t.section)})
				continue
			}
			w.found(p, t)
		}
	}
}

// decide sets the profile of a rule served on listener l: the most
// specific policy's, if any.
func (w *wafPolicies) decide(l *listenerInfo, r *gwv1alpha1.HttpRule) *gwv1alpha1.HttpRule {
	if !w.enabled {
		return r
	}
	var candidates []wafTarget
	if kind, ok := routeKinds[r.GetSource().GetKind()]; ok {
		route := types.NamespacedName{Namespace: r.Source.Namespace, Name: r.Source.Name}
		if r.Source.RuleName != "" {
			candidates = append(candidates, wafTarget{kind: kind, name: route, section: r.Source.RuleName})
		}
		candidates = append(candidates, wafTarget{kind: kind, name: route})
	}
	// Listeners of ListenerSets take their Gateway's policy.
	if l.parent.kind == gatewayKind {
		candidates = append(candidates, wafTarget{kind: "Gateway", name: w.gateway, section: string(l.spec.Name)})
	}
	candidates = append(candidates, wafTarget{kind: "Gateway", name: w.gateway})
	for _, t := range candidates {
		p := w.winners[t]
		if p == nil || p.rejected {
			continue
		}
		if p.profile != nil && !w.profiles[p.profile.Name] {
			if len(w.profiles) == MaxWAFProfiles {
				p.rejected = true
				continue
			}
			w.profiles[p.profile.Name] = true
		}
		p.used = true
		if p.profile == nil {
			return r
		}
		// A rule may be served on several listeners, with other profiles.
		r = proto.Clone(r).(*gwv1alpha1.HttpRule)
		r.Waf = p.profile
		return r
	}
	return r
}

// statuses are the conditions, with this Gateway as ancestor, of the
// policies that concern it.
func (w *wafPolicies) statuses() map[types.NamespacedName][]PolicyCondition {
	out := map[types.NamespacedName][]PolicyCondition{}
	for _, p := range w.all {
		if !p.relevant {
			continue
		}
		accepted := PolicyCondition{Type: gwv1.PolicyConditionAccepted, Status: true, Reason: gwv1.PolicyReasonAccepted}
		switch {
		case !w.enabled:
			accepted = PolicyCondition{Type: gwv1.PolicyConditionAccepted, Reason: gwv1.PolicyReasonInvalid,
				Message: "the Gateway's GatewayParameters have no spec.waf: its proxies run no rules"}
		case p.rejected:
			accepted = PolicyCondition{Type: gwv1.PolicyConditionAccepted, Reason: gwv1.PolicyReasonInvalid,
				Message: fmt.Sprintf("the Gateway's routes would need more than %d different WAF settings", MaxWAFProfiles)}
		case !p.used && len(p.problems) > 0:
			accepted = p.problems[0]
			msgs := make([]string, len(p.problems))
			for i, c := range p.problems {
				msgs[i] = c.Message
			}
			accepted.Message = strings.Join(msgs, "; ")
		}
		out[p.key] = []PolicyCondition{accepted}
	}
	return out
}

// wafTechnologies maps the API's technologies to the proxy's.
var wafTechnologies = []struct {
	api   paramsv1.WAFTechnology
	proxy gwv1alpha1.WafTechnology
}{
	{paramsv1.WAFTechnologySQL, gwv1alpha1.WafTechnology_WAF_TECHNOLOGY_SQL},
	{paramsv1.WAFTechnologyPHP, gwv1alpha1.WafTechnology_WAF_TECHNOLOGY_PHP},
	{paramsv1.WAFTechnologyJava, gwv1alpha1.WafTechnology_WAF_TECHNOLOGY_JAVA},
	{paramsv1.WAFTechnologyNodeJS, gwv1alpha1.WafTechnology_WAF_TECHNOLOGY_NODEJS},
	{paramsv1.WAFTechnologyUnix, gwv1alpha1.WafTechnology_WAF_TECHNOLOGY_UNIX},
	{paramsv1.WAFTechnologyWindows, gwv1alpha1.WafTechnology_WAF_TECHNOLOGY_WINDOWS},
}

// wafProfile is what the proxy gets for a policy; nil for mode Disabled.
func wafProfile(s *paramsv1.WAFPolicySpec) *gwv1alpha1.WafProfile {
	if s.Mode == paramsv1.WAFModeDisabled {
		return nil
	}
	p := &gwv1alpha1.WafProfile{
		DetectionOnly: s.Mode == paramsv1.WAFModeDetectionOnly,
		ParanoiaLevel: uint32(min(max(s.ParanoiaLevel, 1), 4)),
		PassLargeBodies: s.Mode == paramsv1.WAFModeDetectionOnly ||
			s.BodyLimitAction == paramsv1.WAFBodyLimitPass,
	}
	if s.Scope == paramsv1.WAFScopeRCE {
		p.Scope = gwv1alpha1.WafScope_WAF_SCOPE_RCE
	}
	if s.Technologies != nil {
		for _, t := range wafTechnologies {
			if !slices.Contains(s.Technologies, t.api) {
				p.Without = append(p.Without, t.proxy)
			}
		}
	}
	for _, e := range s.Exclusions {
		x := &gwv1alpha1.WafExclusion{Tags: slices.Clone(e.Tags), Target: e.Target}
		for _, id := range e.RuleIDs {
			x.RuleIds = append(x.RuleIds, uint32(id))
		}
		p.Exclusions = append(p.Exclusions, x)
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(p)
	if err != nil {
		panic(err) // a message of known fields always marshals
	}
	sum := sha256.Sum256(b)
	p.Name = hex.EncodeToString(sum[:8])
	return p
}
