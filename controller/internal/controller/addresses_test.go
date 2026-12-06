package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/krust-gateway/controller/gen/gw/v1alpha1"
)

func addr(typ gwv1.AddressType, value string) gwv1.GatewaySpecAddress {
	a := gwv1.GatewaySpecAddress{Value: value}
	if typ != "" {
		a.Type = &typ
	}
	return a
}

func withAddresses(addrs ...gwv1.GatewaySpecAddress) *gwv1.Gateway {
	return &gwv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "edge", Generation: 2},
		Spec:       gwv1.GatewaySpec{Addresses: addrs},
	}
}

var clusterServices = []corev1.Service{
	{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-dns"}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.10", ClusterIPs: []string{"10.96.0.10"}}},
	{ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "lb"}, Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{
		Ingress: []corev1.LoadBalancerIngress{{IP: "172.18.0.50"}},
	}}},
	// The Gateway's own proxy Service never conflicts with it.
	{ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "krust-edge"}, Spec: corev1.ServiceSpec{ExternalIPs: []string{"172.18.0.200"}}},
}

func TestPlanAddresses(t *testing.T) {
	cases := map[string]struct {
		gw                    *gwv1.Gateway
		static                []string
		unsupported, unusable bool
	}{
		"none":                  {gw: withAddresses()},
		"any IP, no value":      {gw: withAddresses(addr(gwv1.IPAddressType, ""))},
		"static":                {gw: withAddresses(addr("", "172.18.0.200"), addr(gwv1.IPAddressType, "172.18.0.201")), static: []string{"172.18.0.200", "172.18.0.201"}},
		"duplicate":             {gw: withAddresses(addr("", "172.18.0.200"), addr("", "172.18.0.200")), static: []string{"172.18.0.200"}},
		"hostname":              {gw: withAddresses(addr(gwv1.HostnameAddressType, "gw.example.com")), unsupported: true},
		"unknown type":          {gw: withAddresses(addr("test/fake-invalid-type", "x"), addr("", "172.18.0.200")), static: []string{"172.18.0.200"}, unsupported: true},
		"not an IP":             {gw: withAddresses(addr(gwv1.IPAddressType, "nope")), unsupported: true},
		"cluster IP of another": {gw: withAddresses(addr("", "10.96.0.10"), addr("", "172.18.0.200")), static: []string{"172.18.0.200"}, unusable: true},
		"LB address of another": {gw: withAddresses(addr("", "172.18.0.50")), unusable: true},
	}
	for name, tc := range cases {
		p := planAddresses(tc.gw, clusterServices)
		if (p.unsupported != "") != tc.unsupported || (p.unusable != "") != tc.unusable || !equalStrings(p.static, tc.static) {
			t.Errorf("%s: got %+v", name, p)
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestApplyAddresses(t *testing.T) {
	gw := withAddresses(addr("", "10.96.0.10"), addr("", "172.18.0.200"))
	st := gwv1.GatewayStatus{Addresses: []gwv1.GatewayStatusAddress{{Type: ptr(gwv1.IPAddressType), Value: "10.96.1.1"}}}
	setCondition(&st.Conditions, string(gwv1.GatewayConditionProgrammed), true, string(gwv1.GatewayReasonProgrammed), "", 2)
	applyAddresses(&st, gw, planAddresses(gw, clusterServices), true)
	if c := meta.FindStatusCondition(st.Conditions, string(gwv1.GatewayConditionProgrammed)); c.Status != metav1.ConditionFalse || c.Reason != string(gwv1.GatewayReasonAddressNotUsable) {
		t.Errorf("programmed %+v", c)
	}
	if len(st.Addresses) != 1 || st.Addresses[0].Value != "172.18.0.200" || *st.Addresses[0].Type != gwv1.IPAddressType {
		t.Errorf("addresses %v: want only the usable static one, not the cluster IP", st.Addresses)
	}

	// Without static addresses the cluster IP stays.
	st = gwv1.GatewayStatus{Addresses: []gwv1.GatewayStatusAddress{{Value: "10.96.1.1"}}}
	applyAddresses(&st, withAddresses(addr(gwv1.IPAddressType, "")), addressPlan{}, true)
	if len(st.Addresses) != 1 || st.Addresses[0].Value != "10.96.1.1" {
		t.Errorf("addresses %v", st.Addresses)
	}
}

func TestInvalidParametersRejectTheGateway(t *testing.T) {
	gw := withAddresses()
	if _, msg := gatewayParameters(gw, nil); msg != "" {
		t.Fatal("no parametersRef, still invalid")
	}
	gw.Spec.Infrastructure = &gwv1.GatewayInfrastructure{ParametersRef: &gwv1.LocalParametersReference{Group: "invalid.io", Kind: "InvalidParameters", Name: "invalid"}}
	_, msg := gatewayParameters(gw, parameters{})
	if msg == "" {
		t.Fatal("parametersRef accepted")
	}
	var st gwv1.GatewayStatus
	rejectGateway(&st, gw, gwv1.GatewayReasonInvalidParameters, msg)
	c := meta.FindStatusCondition(st.Conditions, string(gwv1.GatewayConditionAccepted))
	if c == nil || c.Status != metav1.ConditionFalse || c.Reason != string(gwv1.GatewayReasonInvalidParameters) || c.ObservedGeneration != 2 {
		t.Errorf("accepted %+v", c)
	}
}

func TestProvisionCopiesInfrastructureMetadataAndStaticAddresses(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gwv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	gw := &gwv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "edge", UID: "uid-1"},
		Spec: gwv1.GatewaySpec{Infrastructure: &gwv1.GatewayInfrastructure{
			Labels:      map[gwv1.LabelKey]gwv1.LabelValue{"key2": "value2", gatewayLabel: "not-mine"},
			Annotations: map[gwv1.AnnotationKey]gwv1.AnnotationValue{"key1": "value1"},
		}},
	}
	r := &Reconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(gw).Build(), ProxyImage: "proxy:test"}
	listeners := []*gwv1alpha1.Listener{{Name: "80", Port: 80, Protocol: gwv1alpha1.Protocol_PROTOCOL_HTTP}}
	dep, svc, err := r.provision(context.Background(), gw, listeners, []string{"172.18.0.200"}, r.defaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	var sa corev1.ServiceAccount
	if err := r.Get(context.Background(), types.NamespacedName{Namespace: "web", Name: "krust-edge"}, &sa); err != nil {
		t.Fatal(err)
	}
	for what, m := range map[string][2]map[string]string{
		"serviceaccount": {sa.Labels, sa.Annotations},
		"deployment":     {dep.Labels, dep.Annotations},
		"pod":            {dep.Spec.Template.Labels, dep.Spec.Template.Annotations},
		"service":        {svc.Labels, svc.Annotations},
	} {
		if m[0]["key2"] != "value2" || m[0][gatewayLabel] != "edge" || m[1]["key1"] != "value1" {
			t.Errorf("%s: labels %v annotations %v", what, m[0], m[1])
		}
	}
	if dep.Spec.Template.Annotations["prometheus.io/scrape"] != "true" {
		t.Errorf("pod annotations %v lost the scrape annotations", dep.Spec.Template.Annotations)
	}
	// The proxy pod meets the "restricted" Pod Security Standard.
	pod, proxy := dep.Spec.Template.Spec.SecurityContext, dep.Spec.Template.Spec.Containers[0].SecurityContext
	if !*pod.RunAsNonRoot || pod.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault ||
		*proxy.AllowPrivilegeEscalation || !*proxy.ReadOnlyRootFilesystem || len(proxy.Capabilities.Drop) != 1 || proxy.Capabilities.Drop[0] != "ALL" {
		t.Errorf("security context: pod %+v, proxy %+v", pod, proxy)
	}
	if len(dep.Spec.Selector.MatchLabels) != 2 || len(svc.Spec.Selector) != 2 {
		t.Errorf("selectors %v %v must hold only the controller's labels", dep.Spec.Selector.MatchLabels, svc.Spec.Selector)
	}
	if len(svc.Spec.ExternalIPs) != 1 || svc.Spec.ExternalIPs[0] != "172.18.0.200" {
		t.Errorf("externalIPs %v", svc.Spec.ExternalIPs)
	}
}
