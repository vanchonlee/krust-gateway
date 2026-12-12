package compile

import (
	"fmt"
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
