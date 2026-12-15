package controller

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	paramsv1 "github.com/vanchonlee/krust-gateway/controller/api/v1alpha1"
	gwv1alpha1 "github.com/vanchonlee/krust-gateway/controller/gen/gw/v1alpha1"
	"github.com/vanchonlee/krust-gateway/controller/internal/xds"
)

func TestDetectWAFPolicy(t *testing.T) {
	gwapi := map[string][]string{"gateway.networking.k8s.io/v1": {"gatewayclasses", "gateways", "httproutes"}}
	for _, c := range []struct {
		own  []string
		want Kinds
	}{
		{nil, Kinds{}},
		{[]string{"gatewayparameters"}, Kinds{GatewayParameters: true}},
		{[]string{"gatewayparameters", "wafpolicies", "wafpolicies/status"}, Kinds{GatewayParameters: true, WAFPolicy: true}},
	} {
		groups := map[string][]string{}
		for k, v := range gwapi {
			groups[k] = v
		}
		if c.own != nil {
			groups[paramsv1.GroupVersion.String()] = c.own
		}
		k, err := DetectKinds(discoveryOf(groups))
		if err != nil || k != c.want {
			t.Errorf("%v: %+v, %v; want %+v", c.own, k, err, c.want)
		}
	}
}

func TestWAFPolicyIsWatchedAndCachedInGatewayNamespaces(t *testing.T) {
	watches := func(k Kinds) bool {
		for _, o := range k.watched() {
			if _, ok := o.(*paramsv1.WAFPolicy); ok {
				return true
			}
		}
		return false
	}
	if watches(Kinds{}) || !watches(Kinds{WAFPolicy: true}) {
		t.Error("WAFPolicy watched without the kind, or not with it")
	}
	opts := Kinds{WAFPolicy: true}.CacheOptions([]string{"web"}, []string{"backends"})
	for o, by := range opts.ByObject {
		if _, ok := o.(*paramsv1.WAFPolicy); ok {
			if _, ok := by.Namespaces["web"]; !ok || len(by.Namespaces) != 1 {
				t.Errorf("WAFPolicy cached in %v, want web only", by.Namespaces)
			}
			return
		}
	}
	t.Error("no cache options for WAFPolicy")
}

func TestWAFSettingFollowsTheParameters(t *testing.T) {
	r := &Reconciler{}
	waf := &paramsv1.WAFSettings{RuleSet: paramsv1.WAFRuleSetCoreRuleSet}
	for _, c := range []struct {
		class, gateway *paramsv1.WAFSettings
		want           bool
	}{
		{nil, nil, false},
		{waf, nil, true},
		{nil, waf, true},
		// A Gateway's parameters without waf do not turn the class's off:
		// fields not set are the class's.
		{waf, &paramsv1.WAFSettings{}, true},
	} {
		s := r.defaultSettings()
		s.apply(&paramsv1.GatewayParametersSpec{WAF: c.class})
		s.apply(&paramsv1.GatewayParametersSpec{WAF: c.gateway})
		if s.waf != c.want {
			t.Errorf("class %v, gateway %v: waf %v", c.class, c.gateway, s.waf)
		}
	}
}

// A full reconcile: the policy's profile reaches the xDS cache, and its
// status is written with the Gateway as ancestor, next to another
// controller's.
func TestReconcileWritesWAFPolicyStatus(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gwv1.Install, paramsv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	class := &gwv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "krust"}, Spec: gwv1.GatewayClassSpec{ControllerName: "example.com/gw"}}
	params := &paramsv1.GatewayParameters{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "waf"},
		Spec:       paramsv1.GatewayParametersSpec{WAF: &paramsv1.WAFSettings{RuleSet: paramsv1.WAFRuleSetCoreRuleSet}},
	}
	gw := &gwv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "edge", Generation: 1},
		Spec: gwv1.GatewaySpec{
			GatewayClassName: "krust",
			Listeners:        []gwv1.Listener{{Name: "http", Port: 80, Protocol: gwv1.HTTPProtocolType}},
			Infrastructure:   &gwv1.GatewayInfrastructure{ParametersRef: paramsRef("waf")},
		},
	}
	route := &gwv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "app"},
		Spec: gwv1.HTTPRouteSpec{
			CommonRouteSpec: gwv1.CommonRouteSpec{ParentRefs: []gwv1.ParentReference{{Name: "edge"}}},
			Rules:           []gwv1.HTTPRouteRule{{}},
		},
	}
	other := gwv1.PolicyAncestorStatus{
		AncestorRef:    gwv1.ParentReference{Name: "elsewhere"},
		ControllerName: "example.com/other",
		Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted",
			LastTransitionTime: metav1.Now()}},
	}
	policy := &paramsv1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "app", Generation: 3},
		Spec: paramsv1.WAFPolicySpec{
			TargetRefs: []gwv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gwv1.LocalPolicyTargetReference{
				Group: gwv1.GroupName, Kind: "HTTPRoute", Name: "app"}}},
			Mode: paramsv1.WAFModeEnforce, ParanoiaLevel: 2,
		},
		Status: gwv1.PolicyStatus{Ancestors: []gwv1.PolicyAncestorStatus{other}},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(class, params, gw, route, policy).
		WithStatusSubresource(&gwv1.GatewayClass{}, &gwv1.Gateway{}, &gwv1.HTTPRoute{}, &paramsv1.WAFPolicy{}).Build()
	r := &Reconciler{Client: c, Cache: xds.NewGatewayCache(), ControllerName: "example.com/gw", ProxyImage: "proxy:test",
		Kinds: Kinds{GatewayParameters: true, WAFPolicy: true}}
	ctx := context.Background()
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
		t.Fatal(err)
	}

	tables, err := r.Cache.Resources("web/edge", xds.HTTPRouteTableType)
	if err != nil || len(tables) != 1 {
		t.Fatalf("tables %v, %v", tables, err)
	}
	for _, res := range tables {
		rules := res.(*gwv1alpha1.HttpRouteTable).Rules
		if len(rules) != 1 || rules[0].GetWaf().GetParanoiaLevel() != 2 {
			t.Errorf("rules %v", rules)
		}
	}

	var got paramsv1.WAFPolicy
	if err := c.Get(ctx, client.ObjectKeyFromObject(policy), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Status.Ancestors) != 2 {
		t.Fatalf("ancestors %+v", got.Status.Ancestors)
	}
	var ours *gwv1.PolicyAncestorStatus
	for i, a := range got.Status.Ancestors {
		if a.ControllerName == "example.com/gw" {
			ours = &got.Status.Ancestors[i]
		} else if a.AncestorRef.Name != "elsewhere" {
			t.Errorf("another controller's ancestor changed: %+v", a)
		}
	}
	if ours == nil || ours.AncestorRef.Name != "edge" || len(ours.Conditions) != 1 ||
		ours.Conditions[0].Status != metav1.ConditionTrue || ours.Conditions[0].ObservedGeneration != 3 {
		t.Errorf("ours %+v", ours)
	}
	// A second reconcile changes nothing.
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	var again paramsv1.WAFPolicy
	if err := c.Get(ctx, client.ObjectKeyFromObject(policy), &again); err != nil {
		t.Fatal(err)
	}
	if again.ResourceVersion != got.ResourceVersion {
		t.Error("status written again with nothing changed")
	}
}
