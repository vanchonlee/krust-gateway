package compile

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	paramsv1 "github.com/vanchonlee/krust-gateway/controller/api/v1alpha1"
	gwv1alpha1 "github.com/vanchonlee/krust-gateway/controller/gen/gw/v1alpha1"
)

// wafPolicyFor makes a WAFPolicy for one target ("Gateway/edge",
// "HTTPRoute/r/rule", ...), paranoia level pl.
func wafPolicyFor(name string, minutes int, target string, pl int32, mode paramsv1.WAFMode) *paramsv1.WAFPolicy {
	parts := strings.Split(target, "/")
	ref := gwv1.LocalPolicyTargetReferenceWithSectionName{LocalPolicyTargetReference: gwv1.LocalPolicyTargetReference{
		Group: gwv1.GroupName, Kind: gwv1.Kind(parts[0]), Name: gwv1.ObjectName(parts[1]),
	}}
	if len(parts) == 3 {
		ref.SectionName = ptr(gwv1.SectionName(parts[2]))
	}
	return &paramsv1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: name, CreationTimestamp: metav1.NewTime(epoch.Add(time.Duration(minutes) * time.Minute))},
		Spec: paramsv1.WAFPolicySpec{
			TargetRefs:    []gwv1.LocalPolicyTargetReferenceWithSectionName{ref},
			Mode:          mode,
			ParanoiaLevel: pl,
		},
	}
}

func wafInput(policies ...*paramsv1.WAFPolicy) Input {
	return Input{
		Gateway: gateway(httpListener("http", 80, ""), httpListener("admin", 8080, "")),
		HTTPRoutes: []*gwv1.HTTPRoute{
			httpRoute("r", rules(
				gwv1.HTTPRouteRule{Name: ptr(gwv1.SectionName("api")), Matches: []gwv1.HTTPRouteMatch{prefix("/api")}, BackendRefs: []gwv1.HTTPBackendRef{backendRef("svc", 80)}},
				gwv1.HTTPRouteRule{Name: ptr(gwv1.SectionName("web")), Matches: []gwv1.HTTPRouteMatch{prefix("/")}, BackendRefs: []gwv1.HTTPBackendRef{backendRef("svc", 80)}},
			)),
			httpRoute("other", rules(gwv1.HTTPRouteRule{Matches: []gwv1.HTTPRouteMatch{prefix("/other")}, BackendRefs: []gwv1.HTTPBackendRef{backendRef("svc", 80)}})),
		},
		Services:    defaultServices(),
		WAF:         true,
		WAFPolicies: policies,
	}
}

// paranoia gives, per table and route rule, the paranoia level of its
// profile, or 0 without one.
func paranoia(out Output) map[string]uint32 {
	m := map[string]uint32{}
	for _, t := range out.HTTPRouteTables {
		for _, r := range t.Rules {
			m[fmt.Sprintf("%s %s/%s", t.Name, r.Source.Name, r.Source.RuleName)] = r.GetWaf().GetParanoiaLevel()
		}
	}
	return m
}

func wafStatus(out Output, name string) PolicyCondition {
	c := out.WAFPolicyStatuses[types.NamespacedName{Namespace: "web", Name: name}]
	if len(c) != 1 {
		return PolicyCondition{Reason: "none"}
	}
	return c[0]
}

func TestWAFMostSpecificPolicyApplies(t *testing.T) {
	out := Compile(wafInput(
		wafPolicyFor("gw", 0, "Gateway/edge", 1, paramsv1.WAFModeEnforce),
		wafPolicyFor("admin", 0, "Gateway/edge/admin", 2, paramsv1.WAFModeEnforce),
		wafPolicyFor("route", 0, "HTTPRoute/r", 3, paramsv1.WAFModeEnforce),
		wafPolicyFor("rule", 0, "HTTPRoute/r/api", 4, paramsv1.WAFModeEnforce),
	))
	got := paranoia(out)
	want := map[string]uint32{
		"80/* r/api": 4, "80/* r/web": 3, "80/* other/": 1,
		"8080/* r/api": 4, "8080/* r/web": 3, "8080/* other/": 2,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: paranoia %d, want %d (all: %v)", k, got[k], v, got)
		}
	}
	for _, name := range []string{"gw", "admin", "route", "rule"} {
		if c := wafStatus(out, name); !c.Status || c.Reason != gwv1.PolicyReasonAccepted {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

func TestWAFDisabledOnARouteLeavesItWithoutRules(t *testing.T) {
	out := Compile(wafInput(
		wafPolicyFor("gw", 0, "Gateway/edge", 1, paramsv1.WAFModeEnforce),
		wafPolicyFor("off", 0, "HTTPRoute/other", 1, paramsv1.WAFModeDisabled),
	))
	got := paranoia(out)
	if got["80/* other/"] != 0 || got["80/* r/api"] != 1 {
		t.Errorf("profiles %v", got)
	}
	if c := wafStatus(out, "off"); !c.Status {
		t.Errorf("off: %+v", c)
	}
}

func TestWAFOlderPolicyWinsATarget(t *testing.T) {
	out := Compile(wafInput(
		wafPolicyFor("newer", 5, "HTTPRoute/r", 3, paramsv1.WAFModeEnforce),
		wafPolicyFor("older", 1, "HTTPRoute/r", 2, paramsv1.WAFModeEnforce),
	))
	if got := paranoia(out); got["80/* r/api"] != 2 {
		t.Errorf("profiles %v", got)
	}
	if c := wafStatus(out, "newer"); c.Status || c.Reason != gwv1.PolicyReasonConflicted {
		t.Errorf("newer: %+v", c)
	}
	if c := wafStatus(out, "older"); !c.Status {
		t.Errorf("older: %+v", c)
	}
}

func TestWAFUnknownSectionIsNotFound(t *testing.T) {
	out := Compile(wafInput(
		wafPolicyFor("listener", 0, "Gateway/edge/nope", 1, paramsv1.WAFModeEnforce),
		wafPolicyFor("rule", 0, "HTTPRoute/r/nope", 1, paramsv1.WAFModeEnforce),
		wafPolicyFor("elsewhere", 0, "HTTPRoute/not-here", 1, paramsv1.WAFModeEnforce),
	))
	for _, name := range []string{"listener", "rule"} {
		if c := wafStatus(out, name); c.Status || c.Reason != gwv1.PolicyReasonTargetNotFound {
			t.Errorf("%s: %+v", name, c)
		}
	}
	// A route this Gateway does not serve is another Gateway's business.
	if c := wafStatus(out, "elsewhere"); c.Reason != "none" {
		t.Errorf("elsewhere: %+v", c)
	}
	for k, v := range paranoia(out) {
		if v != 0 {
			t.Errorf("%s has a profile", k)
		}
	}
}

func TestWAFWithoutGatewayParametersIsInvalid(t *testing.T) {
	in := wafInput(wafPolicyFor("gw", 0, "Gateway/edge", 1, paramsv1.WAFModeEnforce))
	in.WAF = false
	out := Compile(in)
	if c := wafStatus(out, "gw"); c.Status || c.Reason != gwv1.PolicyReasonInvalid {
		t.Errorf("gw: %+v", c)
	}
	for k, v := range paranoia(out) {
		if v != 0 {
			t.Errorf("%s has a profile", k)
		}
	}
}

func TestWAFProfileLimit(t *testing.T) {
	var policies []*paramsv1.WAFPolicy
	var routes []*gwv1.HTTPRoute
	for i := range MaxWAFProfiles + 1 {
		name := fmt.Sprintf("r%d", i)
		routes = append(routes, httpRoute(name, rules(gwv1.HTTPRouteRule{
			Matches: []gwv1.HTTPRouteMatch{prefix("/" + name)}, BackendRefs: []gwv1.HTTPBackendRef{backendRef("svc", 80)},
		})))
		p := wafPolicyFor(name, i, "HTTPRoute/"+name, 1, paramsv1.WAFModeEnforce)
		// Each a different profile.
		p.Spec.Exclusions = []paramsv1.WAFExclusion{{RuleIDs: []int32{int32(942100 + i)}}}
		policies = append(policies, p)
	}
	in := wafInput(policies...)
	in.HTTPRoutes = routes
	out := Compile(in)
	rejected := 0
	for i := range MaxWAFProfiles + 1 {
		if c := wafStatus(out, fmt.Sprintf("r%d", i)); c.Reason == gwv1.PolicyReasonInvalid {
			rejected++
		}
	}
	if rejected != 1 {
		t.Errorf("%d policies rejected, want 1: %v", rejected, out.WAFPolicyStatuses)
	}
	names := map[string]bool{}
	for _, t := range out.HTTPRouteTables {
		for _, r := range t.Rules {
			if r.Waf != nil {
				names[r.Waf.Name] = true
			}
		}
	}
	if len(names) != MaxWAFProfiles {
		t.Errorf("%d profiles, want %d", len(names), MaxWAFProfiles)
	}
}

func TestWAFProfile(t *testing.T) {
	p := wafProfile(&paramsv1.WAFPolicySpec{
		Mode: paramsv1.WAFModeDetectionOnly, ParanoiaLevel: 2,
		Technologies: []paramsv1.WAFTechnology{paramsv1.WAFTechnologySQL, paramsv1.WAFTechnologyUnix},
		Exclusions:   []paramsv1.WAFExclusion{{RuleIDs: []int32{942100}, Target: "ARGS:q"}},
	})
	want := []gwv1alpha1.WafTechnology{
		gwv1alpha1.WafTechnology_WAF_TECHNOLOGY_PHP, gwv1alpha1.WafTechnology_WAF_TECHNOLOGY_JAVA,
		gwv1alpha1.WafTechnology_WAF_TECHNOLOGY_NODEJS, gwv1alpha1.WafTechnology_WAF_TECHNOLOGY_WINDOWS,
	}
	if !p.DetectionOnly || p.ParanoiaLevel != 2 || fmt.Sprint(p.Without) != fmt.Sprint(want) ||
		len(p.Exclusions) != 1 || p.Exclusions[0].Target != "ARGS:q" || len(p.Name) != 16 {
		t.Errorf("profile %v", p)
	}
	// No technologies listed: every rule.
	if all := wafProfile(&paramsv1.WAFPolicySpec{Mode: paramsv1.WAFModeEnforce, ParanoiaLevel: 1}); len(all.Without) != 0 {
		t.Errorf("without %v", all.Without)
	}
	if wafProfile(&paramsv1.WAFPolicySpec{Mode: paramsv1.WAFModeDisabled}) != nil {
		t.Error("Disabled has a profile")
	}
	again := wafProfile(&paramsv1.WAFPolicySpec{
		Mode: paramsv1.WAFModeDetectionOnly, ParanoiaLevel: 2,
		Technologies: []paramsv1.WAFTechnology{paramsv1.WAFTechnologyUnix, paramsv1.WAFTechnologySQL},
		Exclusions:   []paramsv1.WAFExclusion{{RuleIDs: []int32{942100}, Target: "ARGS:q"}},
	})
	if again.Name != p.Name {
		t.Errorf("the same settings in another order have another name: %s, %s", again.Name, p.Name)
	}
}

func TestWAFBodyLimitAction(t *testing.T) {
	for _, c := range []struct {
		mode   paramsv1.WAFMode
		action paramsv1.WAFBodyLimitAction
		pass   bool
	}{
		{paramsv1.WAFModeEnforce, "", false},
		{paramsv1.WAFModeEnforce, paramsv1.WAFBodyLimitReject, false},
		{paramsv1.WAFModeEnforce, paramsv1.WAFBodyLimitPass, true},
		// DetectionOnly denies nothing, a body too long to inspect neither.
		{paramsv1.WAFModeDetectionOnly, "", true},
		{paramsv1.WAFModeDetectionOnly, paramsv1.WAFBodyLimitReject, true},
	} {
		p := wafProfile(&paramsv1.WAFPolicySpec{Mode: c.mode, ParanoiaLevel: 1, BodyLimitAction: c.action})
		if p.PassLargeBodies != c.pass {
			t.Errorf("%s %q: pass large bodies %v", c.mode, c.action, p.PassLargeBodies)
		}
	}
	rce := wafProfile(&paramsv1.WAFPolicySpec{Mode: paramsv1.WAFModeEnforce, ParanoiaLevel: 1, Scope: paramsv1.WAFScopeRCE})
	if rce.Scope != gwv1alpha1.WafScope_WAF_SCOPE_RCE {
		t.Errorf("scope %v", rce.Scope)
	}
	reject := wafProfile(&paramsv1.WAFPolicySpec{Mode: paramsv1.WAFModeEnforce, ParanoiaLevel: 1})
	pass := wafProfile(&paramsv1.WAFPolicySpec{Mode: paramsv1.WAFModeEnforce, ParanoiaLevel: 1, BodyLimitAction: paramsv1.WAFBodyLimitPass})
	if reject.Name == pass.Name {
		t.Error("profiles that differ in the body limit action have the same name")
	}
}

func TestWAFGRPCRouteRules(t *testing.T) {
	named := grpcRule()
	named.Name = ptr(gwv1.SectionName("echo"))
	in := Input{
		Gateway:     gateway(httpListener("http", 80, "")),
		GRPCRoutes:  []*gwv1.GRPCRoute{grpcRoute("g", named, grpcRule(method(gwv1.GRPCMethodMatchExact, "other.Svc", "Do")))},
		Services:    defaultServices(),
		WAF:         true,
		WAFPolicies: []*paramsv1.WAFPolicy{wafPolicyFor("g", 0, "GRPCRoute/g", 2, paramsv1.WAFModeEnforce), wafPolicyFor("echo", 0, "GRPCRoute/g/echo", 3, paramsv1.WAFModeEnforce)},
	}
	out := Compile(in)
	levels := map[string]uint32{}
	for _, tb := range out.HTTPRouteTables {
		for _, r := range tb.Rules {
			levels[r.Source.RuleName] = r.GetWaf().GetParanoiaLevel()
		}
	}
	if levels["echo"] != 3 || levels[""] != 2 {
		t.Errorf("levels %v", levels)
	}
	// An HTTPRoute of the same name is another object.
	in.WAFPolicies = []*paramsv1.WAFPolicy{wafPolicyFor("h", 0, "HTTPRoute/g", 2, paramsv1.WAFModeEnforce)}
	for k, v := range paranoia(Compile(in)) {
		if v != 0 {
			t.Errorf("%s has a profile from an HTTPRoute policy", k)
		}
	}
}

// A policy applies to objects of its own namespace only.
func TestWAFPolicyInAnotherNamespace(t *testing.T) {
	p := wafPolicyFor("gw", 0, "Gateway/edge", 1, paramsv1.WAFModeEnforce)
	p.Namespace = "other"
	r := wafPolicyFor("r", 0, "HTTPRoute/r", 1, paramsv1.WAFModeEnforce)
	r.Namespace = "other"
	out := Compile(wafInput(p, r))
	for k, v := range paranoia(out) {
		if v != 0 {
			t.Errorf("%s has a profile from another namespace", k)
		}
	}
	if len(out.WAFPolicyStatuses) != 0 {
		t.Errorf("statuses %v", out.WAFPolicyStatuses)
	}
}

func TestWAFTargetOfAnotherGroupIsIgnored(t *testing.T) {
	p := wafPolicyFor("gw", 0, "Gateway/edge", 1, paramsv1.WAFModeEnforce)
	p.Spec.TargetRefs[0].Group = "example.com"
	out := Compile(wafInput(p))
	for k, v := range paranoia(out) {
		if v != 0 {
			t.Errorf("%s has a profile", k)
		}
	}
}

// Listeners of a ListenerSet are not the Gateway's: a policy on a Gateway
// listener of the same name does not reach them, the Gateway's does.
func TestWAFListenerSetListeners(t *testing.T) {
	gw := allowingListeners(gwv1.NamespacesFromSame, httpListener("http", 80, "a.example.com"))
	in := Input{
		Gateway:      gw,
		ListenerSets: []*gwv1.ListenerSet{listenerSet("web", "set", 0, fromAll(httpListener("http", 8080, "")))},
		HTTPRoutes:   []*gwv1.HTTPRoute{httpRoute("r", parent(lsParent("web", "set", "")))},
		Services:     defaultServices(),
		WAF:          true,
		WAFPolicies: []*paramsv1.WAFPolicy{
			wafPolicyFor("listener", 0, "Gateway/edge/http", 4, paramsv1.WAFModeEnforce),
			wafPolicyFor("gw", 0, "Gateway/edge", 2, paramsv1.WAFModeEnforce),
		},
	}
	got := paranoia(Compile(in))
	if len(got) == 0 {
		t.Fatal("no rules served")
	}
	for k, v := range got {
		if v != 2 {
			t.Errorf("%s: paranoia %d, want the Gateway's 2", k, v)
		}
	}
}

// One policy, two targets: one taken by an older policy, the other its
// own. It applies where it can and is Accepted.
func TestWAFPolicyWithAConflictedTargetAndAnother(t *testing.T) {
	both := wafPolicyFor("both", 5, "HTTPRoute/r", 3, paramsv1.WAFModeEnforce)
	both.Spec.TargetRefs = append(both.Spec.TargetRefs, wafPolicyFor("", 0, "HTTPRoute/other", 0, "").Spec.TargetRefs...)
	out := Compile(wafInput(wafPolicyFor("older", 0, "HTTPRoute/r", 2, paramsv1.WAFModeEnforce), both))
	got := paranoia(out)
	if got["80/* r/api"] != 2 || got["80/* other/"] != 3 {
		t.Errorf("profiles %v", got)
	}
	if c := wafStatus(out, "both"); !c.Status {
		t.Errorf("both: %+v", c)
	}
	// With nothing of its own left, it is Conflicted.
	alone := wafPolicyFor("alone", 5, "HTTPRoute/r", 3, paramsv1.WAFModeEnforce)
	out = Compile(wafInput(wafPolicyFor("older", 0, "HTTPRoute/r", 2, paramsv1.WAFModeEnforce), alone))
	if c := wafStatus(out, "alone"); c.Status || c.Reason != gwv1.PolicyReasonConflicted || !strings.Contains(c.Message, "web/older") {
		t.Errorf("alone: %+v", c)
	}
}

// Policies with the same settings share one profile, and Disabled is none:
// neither counts twice towards the limit.
func TestWAFProfileLimitCountsDistinctProfiles(t *testing.T) {
	var policies []*paramsv1.WAFPolicy
	var routes []*gwv1.HTTPRoute
	for i := range 3 * MaxWAFProfiles {
		name := fmt.Sprintf("r%d", i)
		routes = append(routes, httpRoute(name, rules(gwv1.HTTPRouteRule{
			Matches: []gwv1.HTTPRouteMatch{prefix("/" + name)}, BackendRefs: []gwv1.HTTPBackendRef{backendRef("svc", 80)},
		})))
		mode := paramsv1.WAFModeEnforce
		if i%2 == 0 {
			mode = paramsv1.WAFModeDisabled
		}
		policies = append(policies, wafPolicyFor(name, i, "HTTPRoute/"+name, int32(1+i%4), mode))
	}
	in := wafInput(policies...)
	in.HTTPRoutes = routes
	out := Compile(in)
	for p, c := range out.WAFPolicyStatuses {
		if !c[0].Status {
			t.Errorf("%s: %+v", p, c[0])
		}
	}
}

// The newest policy is the one left out over the limit, whatever the order
// of the input.
func TestWAFProfileLimitDropsTheNewest(t *testing.T) {
	var policies []*paramsv1.WAFPolicy
	var routes []*gwv1.HTTPRoute
	for i := range MaxWAFProfiles + 1 {
		name := fmt.Sprintf("r%d", i)
		routes = append(routes, httpRoute(name, rules(gwv1.HTTPRouteRule{
			Matches: []gwv1.HTTPRouteMatch{prefix("/" + name)}, BackendRefs: []gwv1.HTTPBackendRef{backendRef("svc", 80)},
		})))
		p := wafPolicyFor(name, i, "HTTPRoute/"+name, 1, paramsv1.WAFModeEnforce)
		p.Spec.Exclusions = []paramsv1.WAFExclusion{{RuleIDs: []int32{int32(942100 + i)}}}
		policies = append([]*paramsv1.WAFPolicy{p}, policies...) // newest first
	}
	in := wafInput(policies...)
	in.HTTPRoutes = routes
	out := Compile(in)
	newest := fmt.Sprintf("r%d", MaxWAFProfiles)
	for i := range MaxWAFProfiles + 1 {
		name := fmt.Sprintf("r%d", i)
		if c := wafStatus(out, name); c.Status == (name == newest) {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

// Compile must not change its input: routes are shared by every Gateway
// compiled in one reconcile.
func TestWAFLeavesTheInputAlone(t *testing.T) {
	in := wafInput(wafPolicyFor("gw", 0, "Gateway/edge", 3, paramsv1.WAFModeEnforce))
	before := in.HTTPRoutes[0].DeepCopy()
	out := Compile(in)
	if !equalRoutes(before, in.HTTPRoutes[0]) {
		t.Error("route changed")
	}
	// Two compiles of one input give the same profiles.
	if fmt.Sprint(paranoia(out)) != fmt.Sprint(paranoia(Compile(in))) {
		t.Error("not deterministic")
	}
	// Rules without a profile are the compiled rules themselves, unchanged.
	in.WAF = false
	for _, tb := range Compile(in).HTTPRouteTables {
		for _, r := range tb.Rules {
			if r.Waf != nil {
				t.Error("profile without spec.waf")
			}
		}
	}
}

func equalRoutes(a, b *gwv1.HTTPRoute) bool { return reflect.DeepEqual(a, b) }

func TestWAFProfileFields(t *testing.T) {
	for _, c := range []struct {
		pl   int32
		want uint32
	}{{0, 1}, {1, 1}, {4, 4}, {9, 4}} {
		if p := wafProfile(&paramsv1.WAFPolicySpec{ParanoiaLevel: c.pl}); p.ParanoiaLevel != c.want {
			t.Errorf("paranoia %d: %d", c.pl, p.ParanoiaLevel)
		}
	}
	// Every technology listed runs every rule, as none listed does: one
	// profile.
	all := []paramsv1.WAFTechnology{}
	for _, tc := range wafTechnologies {
		all = append(all, tc.api)
	}
	if p := wafProfile(&paramsv1.WAFPolicySpec{Technologies: all}); len(p.Without) != 0 ||
		p.Name != wafProfile(&paramsv1.WAFPolicySpec{}).Name {
		t.Errorf("all technologies: %v", p)
	}
	// An empty list (not absent): every technology left out.
	if p := wafProfile(&paramsv1.WAFPolicySpec{Technologies: []paramsv1.WAFTechnology{}}); len(p.Without) != len(wafTechnologies) {
		t.Errorf("empty technologies: %v", p.Without)
	}
	// Each setting changes the name.
	base := paramsv1.WAFPolicySpec{ParanoiaLevel: 1}
	names := map[string]string{"base": wafProfile(&base).Name}
	for label, s := range map[string]paramsv1.WAFPolicySpec{
		"detection": {ParanoiaLevel: 1, Mode: paramsv1.WAFModeDetectionOnly},
		"paranoia":  {ParanoiaLevel: 2},
		"tech":      {ParanoiaLevel: 1, Technologies: []paramsv1.WAFTechnology{paramsv1.WAFTechnologySQL}},
		"exclusion": {ParanoiaLevel: 1, Exclusions: []paramsv1.WAFExclusion{{Tags: []string{"attack-xss"}}}},
		"target":    {ParanoiaLevel: 1, Exclusions: []paramsv1.WAFExclusion{{Tags: []string{"attack-xss"}, Target: "ARGS:q"}}},
	} {
		n := wafProfile(&s).Name
		for other, m := range names {
			if m == n {
				t.Errorf("%s and %s have one name", label, other)
			}
		}
		names[label] = n
	}
}
