package controller

import (
	"context"
	"maps"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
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

func paramsRef(name string) *gwv1.LocalParametersReference {
	return &gwv1.LocalParametersReference{Group: gwv1.Group(paramsv1.GroupVersion.Group), Kind: paramsv1.GatewayParametersKind, Name: name}
}

func TestGatewayParametersOverrideTheClassFieldByField(t *testing.T) {
	r := &Reconciler{ProxyReplicas: 2, ProxyNodeSelector: map[string]string{"pool": "edge"}}
	lb, local := corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal
	class := &paramsv1.GatewayParametersSpec{
		Replicas:    ptr(int32(3)),
		Tolerations: []corev1.Toleration{{Key: "edge", Operator: corev1.TolerationOpExists}},
		Service:     &paramsv1.ProxyService{Type: &lb, Annotations: map[string]string{"a": "class", "b": "class"}},
	}
	gw := &paramsv1.GatewayParametersSpec{
		Resources: &corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("1Gi")}},
		Service:   &paramsv1.ProxyService{ExternalTrafficPolicy: &local, Annotations: map[string]string{"b": "gateway"}},
	}
	s := r.defaultSettings()
	s.apply(class)
	s.apply(gw)
	if s.replicas != 3 || s.nodeSelector["pool"] != "edge" || len(s.tolerations) != 1 {
		t.Errorf("replicas %d, nodeSelector %v, tolerations %v", s.replicas, s.nodeSelector, s.tolerations)
	}
	if s.resources.Limits.Memory().String() != "1Gi" {
		t.Errorf("resources %v", s.resources)
	}
	if s.serviceType != lb || s.externalTrafficPolicy != local || s.serviceAnnotations["a"] != "class" || s.serviceAnnotations["b"] != "gateway" {
		t.Errorf("service %+v", s)
	}
	if class.Service.Annotations["b"] != "class" {
		t.Error("applying a Gateway's parameters changed its class's")
	}
}

func TestParametersRefs(t *testing.T) {
	params := parameters{{Namespace: "web", Name: "big"}: {Spec: paramsv1.GatewayParametersSpec{Replicas: ptr(int32(4))}}}
	gw := withAddresses()
	gw.Spec.Infrastructure = &gwv1.GatewayInfrastructure{ParametersRef: paramsRef("big")}
	if spec, msg := gatewayParameters(gw, params); msg != "" || *spec.Replicas != 4 {
		t.Errorf("found: %v %q", spec, msg)
	}
	gw.Spec.Infrastructure.ParametersRef = paramsRef("missing")
	if _, msg := gatewayParameters(gw, params); msg == "" {
		t.Error("missing GatewayParameters accepted")
	}
	gw.Spec.Infrastructure.ParametersRef = paramsRef("big")
	if _, msg := gatewayParameters(gw, nil); msg == "" {
		t.Error("accepted without the CRD")
	}

	ns := gwv1.Namespace("web")
	gc := &gwv1.GatewayClass{Spec: gwv1.GatewayClassSpec{ParametersRef: &gwv1.ParametersReference{
		Group: gwv1.Group(paramsv1.GroupVersion.Group), Kind: paramsv1.GatewayParametersKind, Name: "big", Namespace: &ns}}}
	if spec, msg := classParameters(gc, params); msg != "" || *spec.Replicas != 4 {
		t.Errorf("class: %v %q", spec, msg)
	}
	gc.Spec.ParametersRef.Namespace = nil
	if _, msg := classParameters(gc, params); msg == "" {
		t.Error("class ref without a namespace accepted")
	}
	gc.Spec.ParametersRef = &gwv1.ParametersReference{Kind: "ConfigMap", Name: "x", Namespace: &ns}
	if _, msg := classParameters(gc, params); msg == "" {
		t.Error("ConfigMap accepted")
	}
}

func TestProxyServiceFollowsTheParameters(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gwv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	gw := &gwv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "edge", UID: "uid-1"}}
	r := &Reconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(gw).Build(), ProxyImage: "proxy:test", ProxyReplicas: 2}
	listeners := []*gwv1alpha1.Listener{{Name: "http", Port: 80, Protocol: gwv1alpha1.Protocol_PROTOCOL_HTTP}}
	ctx := context.Background()

	s := r.defaultSettings()
	lb, local := corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal
	s.apply(&paramsv1.GatewayParametersSpec{
		Replicas:          ptr(int32(5)),
		PriorityClassName: "edge-critical",
		Service: &paramsv1.ProxyService{Type: &lb, ExternalTrafficPolicy: &local,
			Annotations: map[string]string{"lb.example.com/internal": "true"}, LoadBalancerClass: ptr("example.com/lb")},
	})
	dep, svc, err := r.provision(ctx, gw, listeners, nil, s)
	if err != nil {
		t.Fatal(err)
	}
	if *dep.Spec.Replicas != 5 || dep.Spec.Template.Spec.PriorityClassName != "edge-critical" {
		t.Errorf("deployment replicas %d priority %q", *dep.Spec.Replicas, dep.Spec.Template.Spec.PriorityClassName)
	}
	if svc.Spec.Type != lb || svc.Spec.ExternalTrafficPolicy != local || *svc.Spec.LoadBalancerClass != "example.com/lb" ||
		svc.Annotations["lb.example.com/internal"] != "true" {
		t.Errorf("service %+v %v", svc.Spec, svc.Annotations)
	}

	// The API server gives node ports; they are kept on the next update.
	svc.Spec.Ports[0].NodePort = 31080
	if err := r.Update(ctx, svc); err != nil {
		t.Fatal(err)
	}
	if _, svc, err = r.provision(ctx, gw, listeners, nil, s); err != nil {
		t.Fatal(err)
	}
	if svc.Spec.Ports[0].NodePort != 31080 {
		t.Errorf("node port %d, want 31080 kept", svc.Spec.Ports[0].NodePort)
	}

	// No path settings: the proxy's defaults, without a variable for them.
	for _, name := range []string{"GW_ESCAPED_SLASHES", "GW_MERGE_SLASHES"} {
		if v, ok := env(dep.Spec.Template.Spec.Containers[0], name); ok {
			t.Errorf("%s=%q without path settings", name, v)
		}
	}

	// Back to ClusterIP: no node port, traffic policy or load balancer class.
	if _, svc, err = r.provision(ctx, gw, listeners, nil, r.defaultSettings()); err != nil {
		t.Fatal(err)
	}
	if svc.Spec.Type != corev1.ServiceTypeClusterIP || svc.Spec.Ports[0].NodePort != 0 || svc.Spec.ExternalTrafficPolicy != "" || svc.Spec.LoadBalancerClass != nil {
		t.Errorf("cluster IP service %+v", svc.Spec)
	}
}

func TestPathSettingsReachTheProxy(t *testing.T) {
	r := &Reconciler{}
	keep, forward := paramsv1.EscapedSlashesKeepUnchanged, paramsv1.EscapedSlashesUnescapeAndForward
	for _, c := range []struct {
		class, gateway *paramsv1.PathSettings
		want           map[string]string
	}{
		{nil, nil, map[string]string{}},
		{&paramsv1.PathSettings{EscapedSlashesAction: &keep}, nil, map[string]string{"GW_ESCAPED_SLASHES": "keep"}},
		// Field by field: the Gateway's action, the class's slashes.
		{&paramsv1.PathSettings{EscapedSlashesAction: &keep, DisableMergeSlashes: ptr(true)},
			&paramsv1.PathSettings{EscapedSlashesAction: &forward},
			map[string]string{"GW_ESCAPED_SLASHES": "forward", "GW_MERGE_SLASHES": "false"}},
		{nil, &paramsv1.PathSettings{DisableMergeSlashes: ptr(false)}, map[string]string{"GW_MERGE_SLASHES": "true"}},
	} {
		s := r.defaultSettings()
		s.apply(&paramsv1.GatewayParametersSpec{Path: c.class})
		s.apply(&paramsv1.GatewayParametersSpec{Path: c.gateway})
		got := map[string]string{}
		for _, e := range s.pathEnv() {
			got[e.Name] = e.Value
		}
		if !maps.Equal(got, c.want) {
			t.Errorf("class %+v, gateway %+v: env %v, want %v", c.class, c.gateway, got, c.want)
		}
	}

	// On the proxy container.
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gwv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	gw := &gwv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "edge", UID: "uid-1"}}
	r = &Reconciler{Client: fake.NewClientBuilder().WithScheme(scheme).Build(), ProxyImage: "proxy:test"}
	s := r.defaultSettings()
	reject := paramsv1.EscapedSlashesRejectRequest
	s.apply(&paramsv1.GatewayParametersSpec{Path: &paramsv1.PathSettings{EscapedSlashesAction: &reject}})
	listeners := []*gwv1alpha1.Listener{{Name: "http", Port: 80, Protocol: gwv1alpha1.Protocol_PROTOCOL_HTTP}}
	dep, _, err := r.provision(context.Background(), gw, listeners, nil, s)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := env(dep.Spec.Template.Spec.Containers[0], "GW_ESCAPED_SLASHES"); v != "reject" {
		t.Errorf("GW_ESCAPED_SLASHES=%q, want reject", v)
	}
}

func TestWAFBundleReachesTheProxy(t *testing.T) {
	bundle := &paramsv1.WAFBundle{
		URL: "https://rules.example.com/waf.bundle", PublicKeys: []string{"a", "b"},
		PollInterval: &metav1.Duration{Duration: time.Minute}, TrialPeriod: &metav1.Duration{Duration: 1500 * time.Millisecond},
	}
	r := &Reconciler{}
	s := r.defaultSettings()
	s.apply(&paramsv1.GatewayParametersSpec{WAF: &paramsv1.WAFSettings{RuleSet: paramsv1.WAFRuleSetCoreRuleSet, Bundle: bundle}})
	// A Gateway that only turns the WAF on keeps its class's bundle.
	s.apply(&paramsv1.GatewayParametersSpec{WAF: &paramsv1.WAFSettings{RuleSet: paramsv1.WAFRuleSetCoreRuleSet}})

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gwv1.Install} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	gw := &gwv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "edge", UID: "uid-1"}}
	// With xDS authentication, whose token has a volume too.
	r = &Reconciler{Client: fake.NewClientBuilder().WithScheme(scheme).Build(), ProxyImage: "proxy:test", XDSCA: []byte("ca")}
	listeners := []*gwv1alpha1.Listener{{Name: "http", Port: 80, Protocol: gwv1alpha1.Protocol_PROTOCOL_HTTP}}
	dep, _, err := r.provision(context.Background(), gw, listeners, nil, s)
	if err != nil {
		t.Fatal(err)
	}
	spec := dep.Spec.Template.Spec
	for name, want := range map[string]string{
		"GW_WAF_BUNDLE_URL": bundle.URL, "GW_WAF_BUNDLE_KEYS": "a,b", "GW_WAF_BUNDLE_DIR": wafBundleDir,
		"GW_WAF_BUNDLE_POLL_SECONDS": "60", "GW_WAF_TRIAL_SECONDS": "2",
	} {
		if v, _ := env(spec.Containers[0], name); v != want {
			t.Errorf("%s=%q, want %q", name, v, want)
		}
	}
	if len(spec.Volumes) != 2 || spec.Volumes[1].EmptyDir == nil {
		t.Errorf("volumes %+v", spec.Volumes)
	}
	if m := spec.Containers[0].VolumeMounts; len(m) != 2 || m[1].MountPath != wafBundleDir || m[1].ReadOnly {
		t.Errorf("mounts %+v", m)
	}

	// Without one the proxy fetches and writes nothing.
	dep, _, err = r.provision(context.Background(), gw, listeners, nil, r.defaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := env(dep.Spec.Template.Spec.Containers[0], "GW_WAF_BUNDLE_URL"); ok || len(dep.Spec.Template.Spec.Volumes) != 1 {
		t.Errorf("GW_WAF_BUNDLE_URL=%q, volumes %+v without a bundle", v, dep.Spec.Template.Spec.Volumes)
	}
}

// A Gateway whose parametersRef names nothing is not accepted, but keeps
// being served, and its proxy objects are left as they are.
func TestInvalidParametersKeepServing(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gwv1.Install, paramsv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	class := &gwv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "krust"}, Spec: gwv1.GatewayClassSpec{ControllerName: "example.com/gw"}}
	gw := &gwv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "edge", Generation: 1},
		Spec: gwv1.GatewaySpec{
			GatewayClassName: "krust",
			Listeners:        []gwv1.Listener{{Name: "http", Port: 80, Protocol: gwv1.HTTPProtocolType}},
			Infrastructure:   &gwv1.GatewayInfrastructure{ParametersRef: paramsRef("typo")},
		},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(class, gw).
		WithStatusSubresource(&gwv1.GatewayClass{}, &gwv1.Gateway{}).Build()
	r := &Reconciler{Client: c, Cache: xds.NewGatewayCache(), ControllerName: "example.com/gw", ProxyImage: "proxy:test",
		Kinds: Kinds{GatewayParameters: true}}
	ctx := context.Background()
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	if listeners, _ := r.Cache.Resources("web/edge", xds.ListenerType); len(listeners) != 1 {
		t.Errorf("served listeners %d, want 1", len(listeners))
	}
	var got gwv1.Gateway
	if err := c.Get(ctx, client.ObjectKeyFromObject(gw), &got); err != nil {
		t.Fatal(err)
	}
	if a := meta.FindStatusCondition(got.Status.Conditions, string(gwv1.GatewayConditionAccepted)); a == nil ||
		a.Status != metav1.ConditionFalse || a.Reason != string(gwv1.GatewayReasonInvalidParameters) {
		t.Errorf("accepted %+v", a)
	}
	var dep appsv1.Deployment
	if err := c.Get(ctx, client.ObjectKey{Namespace: "web", Name: "krust-edge"}, &dep); err == nil {
		t.Error("proxy Deployment created from invalid parameters")
	}
}
